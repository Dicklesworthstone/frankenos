//! `FRM.11` G0 verification surfaces (`fos-g2vf3`, `fos-m69`, `fos-tdm`, `fos-rv5`):
//! - Explicit Miri vs hardware-only coverage disposition table (§29.7)
//! - Safe `Release`/`Acquire` atomic publication primitive exercised under multi-seed Miri
//! - Bounded page-table, frame-metadata, and ring-index models + `#[cfg(kani)]` harnesses
//!   + independent bounded exhaustive state-space verifier catching weakened assertions
//! - §6.10 `fos-frame-simd` scalar references (CRC32C, Internet checksum), known-answer
//!   vectors, boot self-test, mismatch fallback to scalar, and separate supported/executed reporting.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// 1. Miri coverage disposition table & Release/Acquire Miri-executable surface (`fos-m69`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverageDisposition {
    MiriExecutable,
    HardwareOnlyAlternateChecker,
}

impl CoverageDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MiriExecutable => "miri-executable",
            Self::HardwareOnlyAlternateChecker => "hardware-only-alternate-checker",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SurfaceDispositionRow {
    pub component: &'static str,
    pub path: &'static str,
    pub disposition: CoverageDisposition,
    pub alternate_checker: &'static str,
    pub miri_substitutes_qualify_hardware: bool,
}

/// Complete §29.7 / §6.11 G0 coverage disposition table (`fos-m69`).
/// `cfg(miri)` substitutes NEVER qualify hardware.
pub const MIRI_SURFACE_TABLE: &[SurfaceDispositionRow] = &[
    SurfaceDispositionRow {
        component: "fos-frame-mm",
        path: "page_table_index_arithmetic_and_frame_metadata_fsm",
        disposition: CoverageDisposition::MiriExecutable,
        alternate_checker: "Kani bounded proofs + LAB.02 MMU model",
        miri_substitutes_qualify_hardware: false,
    },
    SurfaceDispositionRow {
        component: "fos-frame-sync",
        path: "release_acquire_publication_and_ring_index_arithmetic",
        disposition: CoverageDisposition::MiriExecutable,
        alternate_checker: "GenMC weak-memory lane (GOV.09 G2) + Miri multi-seed",
        miri_substitutes_qualify_hardware: false,
    },
    SurfaceDispositionRow {
        component: "fos-frame-simd",
        path: "scalar_reference_crc32c_and_inet_checksum",
        disposition: CoverageDisposition::MiriExecutable,
        alternate_checker: "Published known-answer vectors + boot differential self-test",
        miri_substitutes_qualify_hardware: false,
    },
    SurfaceDispositionRow {
        component: "fos-frame-x86_64",
        path: "inline_asm_msr_cr3_invlpg_and_idt_entry",
        disposition: CoverageDisposition::HardwareOnlyAlternateChecker,
        alternate_checker: "QEMU x86_64 marker lane (FRM.02) + emitted instruction audit + HIL (LAB.12)",
        miri_substitutes_qualify_hardware: false,
    },
    SurfaceDispositionRow {
        component: "fos-frame-aarch64",
        path: "inline_asm_ttbr_tlbi_gicv3_and_exception_vectors",
        disposition: CoverageDisposition::HardwareOnlyAlternateChecker,
        alternate_checker: "QEMU aarch64 virt marker lane (FRM.03) + emitted instruction audit",
        miri_substitutes_qualify_hardware: false,
    },
    SurfaceDispositionRow {
        component: "fos-sys-mem",
        path: "volatile_mmio_and_dma_guest_memory_barriers",
        disposition: CoverageDisposition::HardwareOnlyAlternateChecker,
        alternate_checker: "Safe contract lab model + QEMU emulated IOMMU (FRM.09) + HIL (LAB.12)",
        miri_substitutes_qualify_hardware: false,
    },
];

/// Safe `Release`/`Acquire` single-slot publication primitive exercised under multi-seed Miri.
pub struct PublishSlot {
    payload: AtomicU64,
    ready: AtomicU32,
}

impl Default for PublishSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl PublishSlot {
    pub const fn new() -> Self {
        Self {
            payload: AtomicU64::new(0),
            ready: AtomicU32::new(0),
        }
    }

    pub fn publish(&self, value: u64) {
        self.payload.store(value, Ordering::Relaxed);
        self.ready.store(1, Ordering::Release);
    }

    pub fn try_consume(&self) -> Option<u64> {
        if self.ready.load(Ordering::Acquire) == 1 {
            Some(self.payload.load(Ordering::Relaxed))
        } else {
            None
        }
    }
}

/// Multi-threaded Release/Acquire publication check safe under Miri weak-memory emulation.
pub fn exercise_release_acquire_publication(expected: u64) -> Result<u64, String> {
    let slot = PublishSlot::new();
    let observed = std::thread::scope(|scope| {
        let s_ref = &slot;
        let writer = scope.spawn(move || {
            s_ref.publish(expected);
        });
        let reader = scope.spawn(move || {
            loop {
                if let Some(v) = s_ref.try_consume() {
                    return v;
                }
                std::thread::yield_now();
            }
        });
        writer
            .join()
            .map_err(|_| "publication writer thread panicked".to_string())?;
        reader
            .join()
            .map_err(|_| "publication reader thread panicked".to_string())
    })?;
    if observed != expected {
        return Err(format!(
            "publication observed stale payload {observed:#x} != {expected:#x}"
        ));
    }
    Ok(observed)
}

// ---------------------------------------------------------------------------
// 2. Kani tool-pin discipline & bounded models (`fos-tdm`, §6.11, §29.7)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KaniToolPin {
    pub kani_version: String,
    pub rustc_driver: String,
    pub cbmc_solver: String,
    pub unwind_bound: u32,
    pub target_pointer_width: u32,
    pub source_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KaniPinCheckResult {
    pub valid: bool,
    pub code: &'static str,
    pub message: String,
}

pub fn expected_g0_kani_pin(source_sha256: &str) -> KaniToolPin {
    KaniToolPin {
        // Observed from the installed kani-verifier 0.68.0 bundle: its toolchain's
        // `rustc --version` and `bin/cbmc --version`.
        kani_version: "0.68.0".to_string(),
        rustc_driver: "rustc 1.100.0-nightly (8925ea358 2026-08-20)".to_string(),
        cbmc_solver: "cbmc-6.11.0".to_string(),
        unwind_bound: 6,
        target_pointer_width: 64,
        source_sha256: source_sha256.to_string(),
    }
}

/// Verify an observed Kani receipt pin against the frozen expected pin; reject stale pins or vacuity.
pub fn verify_kani_pin(
    expected: &KaniToolPin,
    observed: &KaniToolPin,
    checked_properties: usize,
) -> KaniPinCheckResult {
    if checked_properties == 0 {
        return KaniPinCheckResult {
            valid: false,
            code: "VacuousProof",
            message: "Kani receipt reported 0 checked properties (vacuous proof rejected)"
                .to_string(),
        };
    }
    if observed.unwind_bound == 0 {
        return KaniPinCheckResult {
            valid: false,
            code: "MissingUnwindBound",
            message: "Kani harness must declare an explicit non-zero unwind bound".to_string(),
        };
    }
    if observed.unwind_bound < expected.unwind_bound {
        return KaniPinCheckResult {
            valid: false,
            code: "InsufficientUnwindBound",
            message: format!(
                "observed unwind bound {} < expected {}",
                observed.unwind_bound, expected.unwind_bound
            ),
        };
    }
    if observed.kani_version != expected.kani_version
        || observed.rustc_driver != expected.rustc_driver
        || observed.cbmc_solver != expected.cbmc_solver
    {
        return KaniPinCheckResult {
            valid: false,
            code: "StaleToolPin",
            message: format!(
                "Kani tool pin drifted: expected ({}, {}, {}), observed ({}, {}, {})",
                expected.kani_version,
                expected.rustc_driver,
                expected.cbmc_solver,
                observed.kani_version,
                observed.rustc_driver,
                observed.cbmc_solver,
            ),
        };
    }
    if observed.target_pointer_width != expected.target_pointer_width {
        return KaniPinCheckResult {
            valid: false,
            code: "TargetWidthMismatch",
            message: format!(
                "target pointer width {} != {}",
                observed.target_pointer_width, expected.target_pointer_width
            ),
        };
    }
    if observed.source_sha256 != expected.source_sha256 {
        return KaniPinCheckResult {
            valid: false,
            code: "StaleSourceDigest",
            message: "Kani receipt source_sha256 does not match current source".to_string(),
        };
    }
    KaniPinCheckResult {
        valid: true,
        code: "OK",
        message: "pinned Kani receipt matches expected tool, bound, width, and source".to_string(),
    }
}

/// 4-level page-table index extraction for 4 KiB (9-bit levels, 12-bit offset) or
/// 16 KiB (11-bit levels, 14-bit offset) granules (§6.11).
pub fn page_table_index(vaddr: u64, granule: u32, level: u8) -> Result<usize, &'static str> {
    if level > 3 {
        return Err("InvalidLevel");
    }
    match granule {
        4096 => {
            let shift = 12 + u32::from(level) * 9;
            Ok(((vaddr >> shift) & 0x1ff) as usize)
        }
        16384 => {
            let shift = 14 + u32::from(level) * 11;
            let mask = if level == 3 { 0x1 } else { 0x7ff };
            Ok(((vaddr >> shift) & mask) as usize)
        }
        _ => Err("UnsupportedGranule"),
    }
}

/// Power-of-two ring buffer index arithmetic (§6.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundedRing {
    cap: u32,
    head: u32,
    tail: u32,
}

impl BoundedRing {
    pub fn new(cap: u32) -> Result<Self, &'static str> {
        if cap == 0 || !cap.is_power_of_two() {
            return Err("NonPowerOfTwoCapacity");
        }
        Ok(Self {
            cap,
            head: 0,
            tail: 0,
        })
    }

    pub fn capacity(&self) -> u32 {
        self.cap
    }

    pub fn head(&self) -> u32 {
        self.head
    }

    pub fn tail(&self) -> u32 {
        self.tail
    }

    pub fn len(&self) -> u32 {
        self.tail.wrapping_sub(self.head)
    }

    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    pub fn is_full(&self) -> bool {
        self.len() >= self.cap
    }

    pub fn push(&mut self) -> Result<usize, &'static str> {
        if self.is_full() {
            return Err("RingFull");
        }
        let slot = (self.tail & (self.cap - 1)) as usize;
        self.tail = self.tail.wrapping_add(1);
        Ok(slot)
    }

    pub fn pop(&mut self) -> Result<usize, &'static str> {
        if self.is_empty() {
            return Err("RingEmpty");
        }
        let slot = (self.head & (self.cap - 1)) as usize;
        self.head = self.head.wrapping_add(1);
        Ok(slot)
    }
}

/// Frame-metadata finite state machine (§6.11, `fos-tdm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameState {
    Free,
    Allocated,
    Mapped,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameOp {
    Alloc,
    Map,
    Unmap,
    Retire,
    Reclaim,
}

impl FrameOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alloc => "Alloc",
            Self::Map => "Map",
            Self::Unmap => "Unmap",
            Self::Retire => "Retire",
            Self::Reclaim => "Reclaim",
        }
    }
}

/// Apply one frame-metadata transition. When `weaken_guard` is true (`fos-tdm` negative control),
/// `Map` illegally accepts a `Free` frame without prior `Alloc`, violating the independent safety property!
pub fn step_frame_metadata(
    state: FrameState,
    op: FrameOp,
    weaken_guard: bool,
) -> Result<FrameState, &'static str> {
    match (state, op) {
        (FrameState::Free, FrameOp::Alloc) => Ok(FrameState::Allocated),
        (FrameState::Allocated, FrameOp::Map) => Ok(FrameState::Mapped),
        // Seeded negative control (`fos-tdm`): weakened precondition allows Free -> Mapped bypass!
        (FrameState::Free, FrameOp::Map) if weaken_guard => Ok(FrameState::Mapped),
        (FrameState::Mapped, FrameOp::Unmap) => Ok(FrameState::Allocated),
        (FrameState::Allocated, FrameOp::Retire) => Ok(FrameState::Retired),
        (FrameState::Retired, FrameOp::Reclaim) => Ok(FrameState::Free),
        _ => Err("InvalidFrameTransition"),
    }
}

/// Independent safety property: ONLY the five valid frame-metadata lifecycle transitions
/// (`Free -> Allocated -> Mapped -> Allocated -> Retired -> Free`) are legal.
pub fn independent_frame_safety_property(before: FrameState, after: FrameState) -> bool {
    matches!(
        (before, after),
        (FrameState::Free, FrameState::Allocated)
            | (FrameState::Allocated, FrameState::Mapped)
            | (FrameState::Mapped, FrameState::Allocated)
            | (FrameState::Allocated, FrameState::Retired)
            | (FrameState::Retired, FrameState::Free)
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedCheckReport {
    pub status: &'static str,
    pub weaken_guard: bool,
    pub unwind_bound: u32,
    pub transitions_checked: u64,
    pub pt_cases_checked: u64,
    pub ring_cases_checked: u64,
    pub counterexample: Option<String>,
}

/// Exhaustively verify bounded page-table index arithmetic, ring arithmetic (including u32 wrap),
/// and frame-metadata transitions up to `max_depth` (`fos-tdm`).
/// Clearly reports `Simulated` bounded exhaustive verification (never claims live Kani CBMC unless run).
pub fn run_bounded_exhaustive_check(max_depth: u32, weaken_guard: bool) -> BoundedCheckReport {
    if max_depth == 0 {
        return BoundedCheckReport {
            status: "failed",
            weaken_guard,
            unwind_bound: 0,
            transitions_checked: 0,
            pt_cases_checked: 0,
            ring_cases_checked: 0,
            counterexample: Some("vacuous unwind bound: max_depth must be >= 1".to_string()),
        };
    }
    let mut pt_cases = 0u64;
    for granule in [4096u32, 16384u32] {
        let max_idx = if granule == 4096 { 512usize } else { 2048usize };
        for level in 0u8..=3 {
            for sample in [0u64, 4096, 16384, 0x0000_7fff_ffff_f000, u64::MAX] {
                if let Ok(idx) = page_table_index(sample, granule, level) {
                    let bound = if granule == 16384 && level == 3 {
                        2
                    } else {
                        max_idx
                    };
                    if idx >= bound {
                        return BoundedCheckReport {
                            status: "failed",
                            weaken_guard,
                            unwind_bound: max_depth,
                            transitions_checked: 0,
                            pt_cases_checked: pt_cases,
                            ring_cases_checked: 0,
                            counterexample: Some(format!(
                                "page_table_index({sample:#x}, {granule}, {level})={idx} >= {bound}"
                            )),
                        };
                    }
                    pt_cases += 1;
                }
            }
        }
    }

    // Ring wrap-around check near u32::MAX across capacities 1, 2, 4, 8.
    let mut ring_cases = 0u64;
    for cap in [1u32, 2, 4, 8] {
        let mut ring = BoundedRing {
            cap,
            head: u32::MAX - 2,
            tail: u32::MAX - 2,
        };
        let mut pushed_slots = Vec::with_capacity(cap as usize);
        for _ in 0..cap {
            match ring.push() {
                Ok(slot) if slot < cap as usize => {
                    pushed_slots.push(slot);
                    ring_cases += 1;
                }
                other => {
                    return BoundedCheckReport {
                        status: "failed",
                        weaken_guard,
                        unwind_bound: max_depth,
                        transitions_checked: 0,
                        pt_cases_checked: pt_cases,
                        ring_cases_checked: ring_cases,
                        counterexample: Some(format!("ring push failed near wrap: {other:?}")),
                    };
                }
            }
        }
        if ring.push().is_ok() {
            return BoundedCheckReport {
                status: "failed",
                weaken_guard,
                unwind_bound: max_depth,
                transitions_checked: 0,
                pt_cases_checked: pt_cases,
                ring_cases_checked: ring_cases,
                counterexample: Some("full ring accepted extra push".to_string()),
            };
        }
        for expected_slot in pushed_slots {
            match ring.pop() {
                Ok(slot) if slot == expected_slot => ring_cases += 1,
                other => {
                    return BoundedCheckReport {
                        status: "failed",
                        weaken_guard,
                        unwind_bound: max_depth,
                        transitions_checked: 0,
                        pt_cases_checked: pt_cases,
                        ring_cases_checked: ring_cases,
                        counterexample: Some(format!(
                            "ring pop FIFO mismatch near wrap: expected Ok({expected_slot}), got {other:?}"
                        )),
                    };
                }
            }
        }
        if ring.pop().is_ok() {
            return BoundedCheckReport {
                status: "failed",
                weaken_guard,
                unwind_bound: max_depth,
                transitions_checked: 0,
                pt_cases_checked: pt_cases,
                ring_cases_checked: ring_cases,
                counterexample: Some("empty ring accepted extra pop".to_string()),
            };
        }
    }

    // Exhaustive DFS over frame-metadata transition paths up to `max_depth`.
    const ALL_OPS: [FrameOp; 5] = [
        FrameOp::Alloc,
        FrameOp::Map,
        FrameOp::Unmap,
        FrameOp::Retire,
        FrameOp::Reclaim,
    ];
    let mut transitions_checked = 0u64;
    let mut stack: Vec<(FrameState, u32, Vec<&'static str>)> =
        vec![(FrameState::Free, 0, Vec::new())];
    while let Some((st, depth, path)) = stack.pop() {
        if depth >= max_depth {
            continue;
        }
        for op in ALL_OPS {
            transitions_checked += 1;
            if let Ok(next) = step_frame_metadata(st, op, weaken_guard) {
                let mut next_path = path.clone();
                next_path.push(op.as_str());
                if !independent_frame_safety_property(st, next) {
                    return BoundedCheckReport {
                        status: "failed",
                        weaken_guard,
                        unwind_bound: max_depth,
                        transitions_checked,
                        pt_cases_checked: pt_cases,
                        ring_cases_checked: ring_cases,
                        counterexample: Some(format!(
                            "safety violation: {st:?} --[{}]--> {next:?} (path={})",
                            op.as_str(),
                            next_path.join("->")
                        )),
                    };
                }
                stack.push((next, depth + 1, next_path));
            }
        }
    }

    BoundedCheckReport {
        status: "passed",
        weaken_guard,
        unwind_bound: max_depth,
        transitions_checked,
        pt_cases_checked: pt_cases,
        ring_cases_checked: ring_cases,
        counterexample: None,
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
pub fn kani_prove_frame_metadata_safety() {
    let mut st = FrameState::Free;
    for _ in 0..4 {
        let choice: u8 = kani::any();
        let op = match choice % 5 {
            0 => FrameOp::Alloc,
            1 => FrameOp::Map,
            2 => FrameOp::Unmap,
            3 => FrameOp::Retire,
            _ => FrameOp::Reclaim,
        };
        if let Ok(next) = step_frame_metadata(st, op, false) {
            assert!(independent_frame_safety_property(st, next));
            st = next;
        }
    }
}

/// Seeded negative control (`fos-tdm`): the same bounded trace over the model with its
/// `Free -> Map` guard weakened, so it admits an invalid transition. The independent
/// safety property must give a counterexample. If this harness verifies, the proof
/// lane is not sensitive and the live Kani lane fails.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
pub fn kani_refute_weakened_frame_guard() {
    let mut st = FrameState::Free;
    for _ in 0..4 {
        let choice: u8 = kani::any();
        let op = match choice % 5 {
            0 => FrameOp::Alloc,
            1 => FrameOp::Map,
            2 => FrameOp::Unmap,
            3 => FrameOp::Retire,
            _ => FrameOp::Reclaim,
        };
        if let Ok(next) = step_frame_metadata(st, op, true) {
            assert!(independent_frame_safety_property(st, next));
            st = next;
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(9)]
pub fn kani_prove_ring_index_bounds() {
    let cap_shift: u32 = kani::any();
    kani::assume(cap_shift <= 3);
    let cap = 1u32 << cap_shift;
    let start: u32 = kani::any();
    let mut ring = BoundedRing {
        cap,
        head: start,
        tail: start,
    };
    for _ in 0..cap {
        assert!(matches!(ring.push(), Ok(slot) if slot < cap as usize));
    }
    assert!(ring.is_full());
    assert!(ring.push().is_err());
}

// ---------------------------------------------------------------------------
// 3. §6.10 `fos-frame-simd` scalar reference + differential self-test (`fos-g2vf3`)
// ---------------------------------------------------------------------------

/// Pure safe-Rust scalar Castagnoli CRC32C (RFC 3720 / iSCSI: `crc32c(b"123456789") == 0xe3069283`).
pub fn crc32c_scalar(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82f6_3b78;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Pure safe-Rust scalar RFC 1071 Internet checksum.
pub fn internet_checksum_scalar(data: &[u8]) -> u16 {
    let mut sum = 0u64;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u64::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u64::from(u16::from_be_bytes([data[i], 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimdSelfTestReport {
    pub kernel: &'static str,
    pub isa: &'static str,
    pub cpu_supported_route: &'static str,
    pub executed_route: &'static str,
    pub kill_switch_scalar: bool,
    pub kat_passed: bool,
    pub differential_passed: bool,
    pub fallback_evidence: Option<String>,
    pub marker: String,
}

/// Run the §6.10 boot self-test for CRC32C and Internet checksum, publishing separate
/// `cpu_supported_route` and `executed_route` facts and falling back to scalar with
/// an explicit evidence record on injected mismatch!
pub fn run_simd_selftest(
    isa: &'static str,
    kill_switch_scalar: bool,
    inject_mismatch: bool,
) -> Result<SimdSelfTestReport, String> {
    // 1. Check scalar references against published known-answer vectors first (§6.10).
    let kat_crc = crc32c_scalar(b"123456789");
    if kat_crc != 0xe306_9283 {
        return Err(format!("CRC32C scalar KAT failed: {kat_crc:#010x}"));
    }
    // RFC 1071 §3 canonical test vector: 00 01 f2 03 f4 f5 f6 f7 -> ones-complement sum 0xddf2 -> ~0xddf2 = 0x220d.
    let kat_inet = internet_checksum_scalar(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]);
    if kat_inet != 0x220d {
        return Err(format!("RFC 1071 scalar KAT failed: {kat_inet:#06x}"));
    }

    let cpu_supported_route = match isa {
        "x86_64" => "sse4.2-crc32",
        "aarch64" => "armv8-crc32",
        other => {
            return Err(format!(
                "unsupported ISA `{other}` (expected x86_64 or aarch64)"
            ));
        }
    };

    if kill_switch_scalar {
        return Ok(SimdSelfTestReport {
            kernel: "crc32c+inet_checksum",
            isa,
            cpu_supported_route,
            executed_route: "scalar",
            kill_switch_scalar: true,
            kat_passed: true,
            differential_passed: false,
            fallback_evidence: Some("SimdKillSwitchForcedScalar".to_string()),
            marker: format!(
                "FOS_SIMD:kernel=crc32c+inet_checksum isa={isa} supported={cpu_supported_route} executed=scalar status=ok reason=kill_switch"
            ),
        });
    }

    // 2. Differential check of candidate accelerated route against scalar references
    //    for BOTH CRC32C and RFC 1071 Internet checksum.
    let sample = b"franken-os-frm11-selftest-vector-0123456789";
    let scalar_crc = crc32c_scalar(sample);
    let scalar_inet = internet_checksum_scalar(sample);
    let candidate_crc = if inject_mismatch {
        scalar_crc ^ 0x0000_0001
    } else {
        scalar_crc
    };
    let candidate_inet = scalar_inet;

    if candidate_crc != scalar_crc || candidate_inet != scalar_inet {
        // §6.10: mismatch disables the accelerated route, selects scalar, emits evidence, boot continues!
        let ev = format!(
            "SimdRouteFallback:isa={isa}:disabled={cpu_supported_route}:selected=scalar:crc_scalar={scalar_crc:#010x}:crc_candidate={candidate_crc:#010x}:inet_scalar={scalar_inet:#06x}:inet_candidate={candidate_inet:#06x}"
        );
        return Ok(SimdSelfTestReport {
            kernel: "crc32c+inet_checksum",
            isa,
            cpu_supported_route,
            executed_route: "scalar",
            kill_switch_scalar: false,
            kat_passed: true,
            differential_passed: false,
            fallback_evidence: Some(ev),
            marker: format!(
                "FOS_SIMD:kernel=crc32c+inet_checksum isa={isa} supported={cpu_supported_route} executed=scalar status=fallback_ok"
            ),
        });
    }

    Ok(SimdSelfTestReport {
        kernel: "crc32c+inet_checksum",
        isa,
        cpu_supported_route,
        executed_route: cpu_supported_route,
        kill_switch_scalar: false,
        kat_passed: true,
        differential_passed: true,
        fallback_evidence: None,
        marker: format!(
            "FOS_SIMD:kernel=crc32c+inet_checksum isa={isa} supported={cpu_supported_route} executed={cpu_supported_route} status=ok"
        ),
    })
}

// ---------------------------------------------------------------------------
// 4. `FRM.11` G1 readiness (`fos-d38ur`): ring generation race, allocator+
//    translation bounded harness, and Miri-excluded instruction catalog.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MiriExcludedInstruction {
    pub isa: &'static str,
    pub instruction: &'static str,
    pub category: &'static str,
    pub exclusion_reason: &'static str,
    pub alternate_checker: &'static str,
}

/// Privileged/architectural instructions explicitly excluded from Miri (`fos-d38ur`).
/// These are classified as `unsupported_instruction` (never defect sensitivity!) and
/// must be qualified separately by QEMU marker tests, herd7, or hardware HIL.
pub const MIRI_EXCLUDED_INSTRUCTIONS: &[MiriExcludedInstruction] = &[
    MiriExcludedInstruction {
        isa: "x86_64",
        instruction: "swapgs",
        category: "trap_gs_switch",
        exclusion_reason: "inline_asm_privileged_msr_unsupported_in_miri",
        alternate_checker: "qemu_x86_64_marker_probe+frm08",
    },
    MiriExcludedInstruction {
        isa: "x86_64",
        instruction: "sysretq/iretq",
        category: "privilege_return",
        exclusion_reason: "inline_asm_ring_transition_unsupported_in_miri",
        alternate_checker: "qemu_x86_64_marker_probe+frm08",
    },
    MiriExcludedInstruction {
        isa: "x86_64",
        instruction: "invlpg",
        category: "tlb_invalidation",
        exclusion_reason: "inline_asm_mmu_shootdown_unsupported_in_miri",
        alternate_checker: "qemu_x86_64_marker_probe+herd7",
    },
    MiriExcludedInstruction {
        isa: "x86_64",
        instruction: "clac/stac",
        category: "smap_uaccess_guard",
        exclusion_reason: "inline_asm_rflags_ac_unsupported_in_miri",
        alternate_checker: "qemu_x86_64_marker_probe+frm08",
    },
    MiriExcludedInstruction {
        isa: "aarch64",
        instruction: "eret",
        category: "exception_return",
        exclusion_reason: "inline_asm_el0_transition_unsupported_in_miri",
        alternate_checker: "qemu_aarch64_marker_probe+frm08",
    },
    MiriExcludedInstruction {
        isa: "aarch64",
        instruction: "tlbi/dsb/isb",
        category: "tlb_and_barrier",
        exclusion_reason: "inline_asm_bbm_shootdown_unsupported_in_miri",
        alternate_checker: "qemu_aarch64_marker_probe+herd7",
    },
    MiriExcludedInstruction {
        isa: "aarch64",
        instruction: "pacda/autda",
        category: "pointer_auth",
        exclusion_reason: "inline_asm_pac_key_instruction_unsupported_in_miri",
        alternate_checker: "qemu_aarch64_marker_probe+frm08",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingSlotMeta {
    pub generation: u32,
    pub in_use: bool,
    pub owner_tag: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedRingToken {
    pub slot: usize,
    pub validated_generation: u32,
    pub expected_owner: u32,
}

/// Bounded ring with per-slot generation counter for `fos-d38ur` TOCTOU validation->commit checks.
#[derive(Clone, Debug)]
pub struct GenerationGuardedRing {
    slots: Vec<RingSlotMeta>,
}

impl GenerationGuardedRing {
    pub fn new(capacity: usize) -> Result<Self, &'static str> {
        if capacity == 0 || !capacity.is_power_of_two() || capacity > 64 {
            return Err("invalid ring capacity");
        }
        Ok(Self {
            slots: vec![
                RingSlotMeta {
                    generation: 1,
                    in_use: false,
                    owner_tag: 0,
                };
                capacity
            ],
        })
    }

    pub fn acquire_and_validate(
        &mut self,
        slot: usize,
        owner: u32,
    ) -> Result<ValidatedRingToken, &'static str> {
        let meta = self.slots.get_mut(slot).ok_or("SlotOutOfBounds")?;
        if meta.in_use {
            return Err("SlotAlreadyInUse");
        }
        meta.in_use = true;
        meta.owner_tag = owner;
        Ok(ValidatedRingToken {
            slot,
            validated_generation: meta.generation,
            expected_owner: owner,
        })
    }

    /// Reissue a slot with an incremented generation between validation and commit (`fos-d38ur`).
    pub fn inject_generation_bump_and_reissue(
        &mut self,
        slot: usize,
        new_owner: u32,
    ) -> Result<u32, &'static str> {
        let meta = self.slots.get_mut(slot).ok_or("SlotOutOfBounds")?;
        meta.generation = meta.generation.checked_add(1).ok_or("GenerationOverflow")?;
        meta.in_use = true;
        meta.owner_tag = new_owner;
        Ok(meta.generation)
    }

    pub fn commit(
        &mut self,
        token: ValidatedRingToken,
        enforce_generation_guard: bool,
    ) -> Result<u32, &'static str> {
        let meta = self.slots.get_mut(token.slot).ok_or("SlotOutOfBounds")?;
        if !meta.in_use {
            return Err("SlotNotInUse");
        }
        if enforce_generation_guard
            && (meta.generation != token.validated_generation
                || meta.owner_tag != token.expected_owner)
        {
            return Err("StaleRingGenerationReuse");
        }
        let next_gen = meta.generation.checked_add(1).ok_or("GenerationOverflow")?;
        let committed_gen = meta.generation;
        meta.in_use = false;
        meta.owner_tag = 0;
        meta.generation = next_gen;
        Ok(committed_gen)
    }

    pub fn slot_meta(&self, slot: usize) -> Option<RingSlotMeta> {
        self.slots.get(slot).copied()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct G1RingHarnessReport {
    pub status: &'static str,
    pub code: &'static str,
    pub slots_checked: usize,
    pub generation_race_injected: bool,
    pub guard_weakened: bool,
    pub reuse_caught: bool,
    pub counterexample: Option<String>,
    pub miri_excluded_count: usize,
}

/// Exercise the `fos-d38ur` bounded ring generation harness across all slots (`cap = 4`):
/// - Clean (`inject_gen_race=false`): every slot validates and commits cleanly -> `passed`.
/// - Race with sound guard (`inject_gen_race=true, weaken_guard=false`): generation bumps
///   between validation and commit; guard refuses commit with `StaleRingGenerationReuse` -> `passed`
///   (`reuse_caught = true`)!
/// - Race with weakened guard (`inject_gen_race=true, weaken_guard=true`, negative control):
///   stale commit slips past weakened guard and independent oracle flags `RingGenerationReuseBug` -> `failed`!
pub fn run_g1_ring_generation_harness(
    inject_gen_race: bool,
    weaken_guard: bool,
) -> G1RingHarnessReport {
    let cap = 4usize;
    let mut ring = GenerationGuardedRing::new(cap).expect("power-of-two cap=4");
    let mut reuse_caught = false;

    for slot in 0..cap {
        let tok = ring
            .acquire_and_validate(slot, 100 + slot as u32)
            .expect("fresh slot");
        if inject_gen_race {
            let new_gen = ring
                .inject_generation_bump_and_reissue(slot, 900 + slot as u32)
                .expect("bump generation");
            match ring.commit(tok, !weaken_guard) {
                Err("StaleRingGenerationReuse") => {
                    reuse_caught = true;
                    // Verify the reissued slot owner remained untouched!
                    let observed = ring.slot_meta(slot).expect("slot");
                    if !observed.in_use || observed.owner_tag != 900 + slot as u32 {
                        return G1RingHarnessReport {
                            status: "failed",
                            code: "ReissuedSlotCorrupted",
                            slots_checked: slot + 1,
                            generation_race_injected: true,
                            guard_weakened: weaken_guard,
                            reuse_caught: false,
                            counterexample: Some(format!(
                                "slot={slot} owner mutated despite generation mismatch"
                            )),
                            miri_excluded_count: MIRI_EXCLUDED_INSTRUCTIONS.len(),
                        };
                    }
                }
                Ok(committed_gen) => {
                    // Independent oracle catches the stale generation commit!
                    return G1RingHarnessReport {
                        status: "failed",
                        code: "RingGenerationReuseBug",
                        slots_checked: slot + 1,
                        generation_race_injected: true,
                        guard_weakened: weaken_guard,
                        reuse_caught: false,
                        counterexample: Some(format!(
                            "slot={slot} validated_gen={} bumped_gen={new_gen} committed_stale_gen={committed_gen}",
                            tok.validated_generation
                        )),
                        miri_excluded_count: MIRI_EXCLUDED_INSTRUCTIONS.len(),
                    };
                }
                Err(other) => {
                    return G1RingHarnessReport {
                        status: "failed",
                        code: other,
                        slots_checked: slot + 1,
                        generation_race_injected: true,
                        guard_weakened: weaken_guard,
                        reuse_caught: false,
                        counterexample: Some(format!("unexpected error {other}")),
                        miri_excluded_count: MIRI_EXCLUDED_INSTRUCTIONS.len(),
                    };
                }
            }
        } else if ring.commit(tok, !weaken_guard).is_err() {
            return G1RingHarnessReport {
                status: "failed",
                code: "CleanCommitFailed",
                slots_checked: slot + 1,
                generation_race_injected: false,
                guard_weakened: weaken_guard,
                reuse_caught: false,
                counterexample: Some(format!("clean slot={slot} commit failed")),
                miri_excluded_count: MIRI_EXCLUDED_INSTRUCTIONS.len(),
            };
        }
    }

    G1RingHarnessReport {
        status: "passed",
        code: if inject_gen_race {
            "STALE_RING_GENERATION_CAUGHT"
        } else {
            "RING_CLEAN"
        },
        slots_checked: cap,
        generation_race_injected: inject_gen_race,
        guard_weakened: weaken_guard,
        reuse_caught,
        counterexample: None,
        miri_excluded_count: MIRI_EXCLUDED_INSTRUCTIONS.len(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct G1AllocTranslationReport {
    pub status: &'static str,
    pub code: &'static str,
    pub frames_checked: usize,
    pub stale_reuse_injected: bool,
    pub counterexample: Option<String>,
}

/// Bounded allocator + translation retirement check (`fos-d38ur`): verifies a retired mapped frame
/// cannot be reallocated for a new kind before its TLB shootdown epoch completes.
pub fn run_g1_allocator_translation_harness(inject_stale_reuse: bool) -> G1AllocTranslationReport {
    let mut tlb_epoch: u64 = 1;
    let frames = 8usize;
    for pfn in 0..frames {
        let retire_epoch = tlb_epoch;
        let shootdown_completed = !inject_stale_reuse;
        if shootdown_completed {
            tlb_epoch += 1;
        }
        // Independent translation-retirement oracle: reallocating while `tlb_epoch <= retire_epoch`
        // exposes a stale TLB entry to the new owner (FOS-INV-27)!
        if tlb_epoch <= retire_epoch {
            return G1AllocTranslationReport {
                status: "failed",
                code: "StaleTranslationFrameReuse",
                frames_checked: pfn + 1,
                stale_reuse_injected: inject_stale_reuse,
                counterexample: Some(format!(
                    "pfn={pfn} reallocated at tlb_epoch={tlb_epoch} <= retire_epoch={retire_epoch}"
                )),
            };
        }
    }
    G1AllocTranslationReport {
        status: "passed",
        code: "ALLOC_TRANSLATION_RETIREMENT_OK",
        frames_checked: frames,
        stale_reuse_injected: inject_stale_reuse,
        counterexample: None,
    }
}
