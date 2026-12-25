//! Safe Frame interface contract (`§6.2`, `DEC-02`, `FRM.04`, `FRM.08`).
//!
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies (Doctrine C1 & C2).
//! Permanently excluded from `registries/unsafe-crates.toml`: Nucleus crates consume only
//! this safe interface and `fos-frame-sync`, never Frame's architecture crates directly (§32.1).
//!
//! Modules:
//! - [`acpi`]: `FRM.10` tables both architectures read alike: the SRAT and SLIT that place
//!   processors and memory in NUMA nodes (`FRM.07`), and the refusal every table parser reports.
//! - [`granule16k`]: `FRM.15` 16 KiB page tables with 32 MiB L2 blocks (no L1 blocks), 4 KiB ELF
//!   permission separation, versioned firmware handoff retries, subpage BAR/locality mediation,
//!   heterogeneous P/E topology with delayed CPUs, Apple DART isolation, and G5 cell reconciliation.
//! - [`iommu`]: `FRM.09` Intel VT-d EIM, AMD-Vi 128-bit GA/XT, and Arm SMMUv3 isolation/reset
//!   groups, firmware reserved windows (`RMRR`/`IVMD`), rights- and cache-coherent `DmaRegion`,
//!   synchronous host+ATC invalidation, interrupt remapping, and persistent charged quarantine.
//! - [`mm`]: `FRM.04` typed physical frame accounting, range overlap resolution (`fos-a1jl`),
//!   fallible size-class slab heap with per-CPU magazines & refill rollback (`fos-8yod`),
//!   hot-path zero-allocation probe (§9.11), and independent `FrameCensusOracle`.
//! - [`mmu`]: `FRM.05` compile-time W^X `Perm`, `Granule`, private-field `TableEntry`,
//!   generation-bound `RetirementToken`, `x86_64` PCID ownership/rollover, `aarch64` ASID
//!   isolation/BBM, active/idle CPU shootdown retirement, separate `sync_icache_for_exec`,
//!   and Break-Before-Make huge-page splits across 4 KiB and 16 KiB granules.
//! - [`power`]: `FRM.14` safe-root pre-idle inbox recheck, cancelled-wake handling while idle,
//!   conservative `MWAIT` fallback (`OQ-62`), and platform shutdown/reboot planning (`fos-uf3v8`).
//! - [`seam`]: `FRM.17` unified Frame seam conformance vector runner comparing Simulated,
//!   `x86_64`, and `aarch64` backends with distinct `Unsupported` classification.
//! - [`space`]: page tables, pages and flushes for the address spaces of Nucleus (`fos-gmu0o.3.3`).
//! - [`time`]: `FRM.06` provenance-tagged monotonic `Clock`, TSC-deadline / calibrated LAPIC /
//!   paravirtual / AArch64 timer calibration (`fos-1kc`), masked one-shot `DeadlineTimer`
//!   (`fos-dan`), O(1) generation-checked `TimerWheel`, allocation-free `IrqLine`/`IrqCx`,
//!   and independent `TimeOracle`.
//! - [`smp`]: `FRM.07` secondary membership report word (`slot`, `SmpReport`),
//!   preemption-guarded `PerCpu<T, N>` / `PreemptGuard`, and typed `Ipi` / `IpiBus`
//!   with probed non-maskable watchdog delivery (`WatchdogProbe`).
//! - [`threads`]: which processor is on which kernel thread's stack (`fos-gmu0o.3.2`): the
//!   word of a stack and the steps of a switch that both architectures share.
//! - [`trap`]: `FRM.08` `UserContext` canonicality/privilege validation (`fos-10ij`),
//!   sealed native gateway routing (§10.1), eager vector/watchpoint/PAC migration engine
//!   (`fos-zpsb`, `fos-vggb`), x86_64 SMAP/SWAPGS/nested-NMI and watchdog retirement state
//!   machine (`fos-n1sn`, `fos-yr6x`), and independent `TrapOracle`.
//! - [`unwind`]: `FRM.16` two-way component stack pivot, NMI-visible ownership transitions,
//!   allocation-free hold retirement (`fos-3ujm`), and separate user-only bounded unwind
//!   table parser/walker (`fos-c288`).
//! - [`virt`]: `FRM.12` save-state-coupled VM capabilities, default-deny CPUID/MSR/port
//!   filtering, Arm EL2/VHE (`OQ-11`) exception-return isolation, synchronous second-stage
//!   page-table/IRQ retirement, and VMX/SVM cross-CPU context migration.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod acpi;
pub mod granule16k;
pub mod iommu;
pub mod mm;
pub mod mmu;
pub mod power;
pub mod seam;
pub mod smp;
pub mod space;
pub mod threads;
pub mod time;
pub mod trap;
pub mod unwind;
pub mod virt;

/// Provenance tag carried by backend-originated measurements and capabilities (§6.2).
/// Evidence from one embedding is never reported as evidence from another (Doctrine C5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provenance {
    Native,
    Hosted,
    Simulated,
}
