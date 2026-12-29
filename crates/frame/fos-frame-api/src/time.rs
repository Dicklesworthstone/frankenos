//! `FRM.06` (`fos-qoppz`, `fos-1kc`, `fos-dan`, `docs/spec/time-and-irq.md`):
//! Safe `#![no_std]` provenance-tagged `MonotonicClock`, TSC-deadline / calibrated LAPIC /
//! paravirtual / AArch64 generic-timer calibration (`fos-1kc`), per-CPU one-shot
//! `DeadlineTimer` with masked already-due exact-once wake (`fos-dan`), O(1) generation-checked
//! `TimerWheel` with slack coalescing (§8.10), allocation-free `IrqLine`/`IrqCx` (§6.2),
//! and independent `TimeOracle`.
#![forbid(unsafe_code)]

use crate::Provenance;
use crate::trap::Isa;

pub const MAX_TIME_CPUS: usize = 8;
pub const MAX_WHEEL_TIMERS: usize = 64;
pub const MAX_IRQ_VECTORS: usize = 255; // 0..=254 valid; 0xff is broadcast (§6.5)
pub const BROADCAST_VECTOR: u16 = 0xFF;
pub const MAX_DEFERRED_IRQS: usize = 64;
pub const MAX_RECORDED_FIRES: usize = 64;
pub const NS_PER_SEC: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeError {
    NoTrustedClockSource,
    InvalidCalibrationSample,
    TimeOutOfRange,
    CalibrationDriftExceeded {
        measured_hz: u64,
        expected_hz: u64,
        ppm_error: u128,
    },
    EarlyDeadlineObservation {
        target_delta_ns: u64,
        observed_ref_ns: u64,
    },
    DeadlineToleranceExceeded {
        target_delta_ns: u64,
        observed_ref_ns: u64,
        ppm_error: u128,
        max_ppm: u64,
    },
    InvalidCpu,
    ClockRegressed {
        previous_ticks: u64,
        observed_ticks: u64,
    },
    WheelFull,
    StaleTimerToken,
    ReservedBroadcastVector,
    InvalidVector,
    VectorAlreadyAllocated,
    VectorNotAllocated,
    DeferredQueueFull,
    /// The hardware of a [`OneShot`] did not do what it was asked.
    OneShotFault(&'static str),
}

impl TimeError {
    /// Whether a boot must end here: without a clock nothing after this can be
    /// timed (plan §33, `FRM.06`).
    pub const fn stops_boot(self) -> bool {
        matches!(self, Self::NoTrustedClockSource)
    }

    /// Fixed boot diagnostics for the loaded window. A device's own
    /// description, if any, stays in Frame.
    pub const fn loaded_clock_reason(self) -> &'static str {
        match self {
            Self::ClockRegressed { .. } => "reason=clock_raw_back",
            Self::TimeOutOfRange => "reason=clock_range",
            _ => "reason=clock_source",
        }
    }
}

/// Add the time spent in one transfer to user mode to the counter shared
/// across all loaded images on the boot CPU. The caller must end the run
/// if the transfer interval or the cumulative charge is invalid.
pub fn loaded_user_ns(charged: u64, before: u64, after: u64) -> Result<u64, &'static str> {
    let elapsed = after.checked_sub(before).ok_or("reason=clock_entry_back")?;
    charged.checked_add(elapsed).ok_or("reason=clock_range")
}

/// Hardware or simulated timer backing route (§6.5, §6.6, `fos-1kc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockSource {
    X86TscDeadline,
    X86CalibratedLapicHpet,
    X86CalibratedLapicAcpiPm,
    X86Paravirtual,
    Arm64GenericTimer,
    Simulated,
}

/// Probed platform timer capabilities (`fos-1kc`, §6.5, §6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTimerCaps {
    pub isa: Isa,
    /// `CPUID.01H:ECX[24]` on x86_64 (`false` forces calibrated LAPIC one-shot!).
    pub cpuid_tsc_deadline: bool,
    pub invariant_tsc: bool,
    pub cpuid_tsc_hz: Option<u64>,
    pub hpet_hz: Option<u64>,
    pub acpi_pm_hz: Option<u64>,
    pub paravirt_hz: Option<u64>,
    pub arm_cntfrq_hz: Option<u64>,
    pub provenance: Provenance,
}

/// Paired reference-clock and local-timer sample used to calibrate LAPIC one-shot (`fos-1kc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalibrationSample {
    pub ref_ticks: u64,
    pub ref_hz: u64,
    pub local_ticks: u64,
}

impl CalibrationSample {
    /// Whether this sample gives the local timer a higher rate than `other`
    /// does. Both count on the same reference.
    pub fn is_faster_than(&self, other: &Self) -> bool {
        u128::from(self.local_ticks) * u128::from(other.ref_ticks)
            > u128::from(other.local_ticks) * u128::from(self.ref_ticks)
    }

    /// The counts [`Self::of_one_shot`] asks for.
    pub const PROBES: [u32; 2] = [100_000, 400_000];

    /// How late a probe is seen at most, if the host does not hold it up.
    const LATE_NS: u128 = 100_000;

    /// `local_ticks` in `passed_ns` of a reference that runs at `ref_hz`.
    pub fn over(local_ticks: u64, passed_ns: u64, ref_hz: u64) -> Result<Self, TimeError> {
        let ref_ticks = (u128::from(passed_ns) * u128::from(ref_hz)).div_ceil(1_000_000_000);
        let ref_ticks = u64::try_from(ref_ticks).map_err(|_| TimeError::TimeOutOfRange)?;
        Ok(Self {
            ref_ticks,
            ref_hz,
            local_ticks,
        })
    }

    /// The rate of a one-shot timer. `probe` arms it with a count and says how
    /// many ns of the reference passed until its interrupt was seen.
    ///
    /// It is always seen a little late, on a hypervisor by some microseconds.
    /// One probe alone makes the timer look slow by that, and every deadline
    /// then comes early (`fos-qoppz.1`). A short probe and a long one are late
    /// by the same, so their difference is not. A host that stops the processor
    /// makes a probe longer and never shorter, so the least of a few counts.
    ///
    /// A busy host can hold up all of them, and then the difference says
    /// nothing. Either probe still gives a rate that the timer has at least,
    /// and the higher of the two is taken. The caller can correct that one by
    /// what later interrupts show ([`OneShot::corrected`]).
    pub fn of_one_shot(
        ref_hz: u64,
        mut probe: impl FnMut(u32) -> Result<u64, TimeError>,
    ) -> Result<Self, TimeError> {
        let mut least = [u64::MAX; 2];
        let mut spent = 0_u64;
        for _ in 0..8 {
            for (least, count) in least.iter_mut().zip(Self::PROBES) {
                let passed = probe(count)?;
                *least = passed.min(*least);
                spent = spent.saturating_add(passed);
            }
            // Eight rounds take 64 ms at 62.5 MHz. A slow timer gets fewer.
            if spent > 100_000_000 {
                break;
            }
        }
        let ([short, long], [few, many]) = (least, Self::PROBES.map(u64::from));
        // What both are late by, if it is the same: times `many - few`.
        let late = (u128::from(many) * u128::from(short))
            .checked_sub(u128::from(few) * u128::from(long))
            .filter(|late| *late <= Self::LATE_NS * u128::from(many - few));
        match (late, long.checked_sub(short)) {
            (Some(_), Some(passed)) => Self::over(many - few, passed, ref_hz),
            _ => {
                // Two looks at the clock can miss one count of it.
                let alone = |count, passed| {
                    let mut sample = Self::over(count, passed, ref_hz)?;
                    sample.ref_ticks = sample.ref_ticks.saturating_add(1);
                    Ok(sample)
                };
                let (short, long) = (alone(few, short)?, alone(many, long)?);
                if short.is_faster_than(&long) {
                    Ok(short)
                } else {
                    Ok(long)
                }
            }
        }
    }

    /// Compute calibrated local frequency in Hz using exact 128-bit integer arithmetic.
    pub fn compute_local_hz(&self) -> Result<u64, TimeError> {
        if self.ref_ticks == 0 || self.ref_hz == 0 || self.local_ticks == 0 {
            return Err(TimeError::InvalidCalibrationSample);
        }
        let num = u128::from(self.local_ticks).saturating_mul(u128::from(self.ref_hz));
        let hz = num / u128::from(self.ref_ticks);
        if hz == 0 || hz > u128::from(u64::MAX) {
            return Err(TimeError::InvalidCalibrationSample);
        }
        Ok(hz as u64)
    }

    /// Verify calibrated local frequency against an independent reference within `max_ppm`.
    pub fn verify_tolerance(
        measured_hz: u64,
        expected_hz: u64,
        max_ppm: u64,
    ) -> Result<u64, TimeError> {
        if measured_hz == 0 || expected_hz == 0 {
            return Err(TimeError::InvalidCalibrationSample);
        }
        let diff = measured_hz.abs_diff(expected_hz);
        let ppm = (u128::from(diff) * 1_000_000).div_ceil(u128::from(expected_hz));
        if ppm > u128::from(max_ppm) {
            return Err(TimeError::CalibrationDriftExceeded {
                measured_hz,
                expected_hz,
                ppm_error: ppm,
            });
        }
        Ok(ppm as u64)
    }
}

/// Provenance-tagged monotonic timestamp (§6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    pub ns: u64,
    pub source: ClockSource,
    pub provenance: Provenance,
}

/// Provenance-tagged one-shot deadline comparison against an independent reference clock (`fos-1kc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeadlineComparison {
    pub source: ClockSource,
    pub provenance: Provenance,
    pub target_delta_ns: u64,
    pub programmed_timer_ticks: u64,
    pub expected_timer_ns: u64,
    pub observed_ref_ns: u64,
    pub ppm_error: u64,
}

/// Calibrated monotonic clock across up to `MAX_TIME_CPUS` CPUs (`fos-1kc`).
pub struct MonotonicClock {
    cpu_count: usize,
    source: ClockSource,
    provenance: Provenance,
    counter_hz: u64,
    timer_hz: u64,
    per_cpu_last_ticks: [u64; MAX_TIME_CPUS],
    global_watermark_ns: u64,
}

impl MonotonicClock {
    /// The route of a processor with these capabilities (plan §6.5). The
    /// deadline bit counts only beside an invariant counter, and where that is
    /// hidden the hypervisor's own clock comes before every other.
    pub fn route(caps: &CpuTimerCaps) -> Result<ClockSource, TimeError> {
        let has = |hz: Option<u64>| hz.is_some_and(|hz| hz > 0);
        let known = has(caps.cpuid_tsc_hz) || has(caps.hpet_hz) || has(caps.acpi_pm_hz);
        let (source, qualifies) = match caps.isa {
            Isa::Aarch64 => (ClockSource::Arm64GenericTimer, has(caps.arm_cntfrq_hz)),
            Isa::X86_64 if caps.invariant_tsc && caps.cpuid_tsc_deadline => {
                (ClockSource::X86TscDeadline, known)
            }
            Isa::X86_64 if !caps.invariant_tsc && has(caps.paravirt_hz) => {
                (ClockSource::X86Paravirtual, true)
            }
            Isa::X86_64 if has(caps.hpet_hz) => (ClockSource::X86CalibratedLapicHpet, true),
            Isa::X86_64 if has(caps.acpi_pm_hz) => (ClockSource::X86CalibratedLapicAcpiPm, true),
            Isa::X86_64 => (ClockSource::X86Paravirtual, has(caps.paravirt_hz)),
        };
        if qualifies {
            Ok(source)
        } else {
            Err(TimeError::NoTrustedClockSource)
        }
    }

    /// Select and calibrate the platform clock + one-shot timer source (`fos-1kc`).
    /// When x86_64 `cpuid_tsc_deadline == false`, MUST select calibrated LAPIC one-shot
    /// against HPET or ACPI PM timer (or fail closed if no trusted reference exists).
    ///
    /// The sample gives the rate of the timer of [`Self::route`] against that
    /// route's own reference: the paravirtual clock, or HPET or the PM timer.
    pub fn calibrate(
        cpu_count: usize,
        caps: CpuTimerCaps,
        lapic_sample: Option<CalibrationSample>,
    ) -> Result<Self, TimeError> {
        if cpu_count == 0 || cpu_count > MAX_TIME_CPUS {
            return Err(TimeError::InvalidCpu);
        }
        let source = Self::route(&caps)?;
        // The timer's rate by the sample, which must be against one of these.
        let against = |references: [Option<u64>; 2]| {
            lapic_sample
                .filter(|sample| references.contains(&Some(sample.ref_hz)))
                .ok_or(TimeError::InvalidCalibrationSample)?
                .compute_local_hz()
        };
        let tsc_hz = caps.cpuid_tsc_hz.filter(|&hz| hz > 0 && caps.invariant_tsc);
        let (counter_hz, timer_hz) = match source {
            ClockSource::X86TscDeadline => {
                let hz = match tsc_hz {
                    Some(hz) => hz,
                    None => against([caps.hpet_hz, caps.acpi_pm_hz])?,
                };
                (Some(hz), hz)
            }
            ClockSource::X86Paravirtual => (caps.paravirt_hz, against([caps.paravirt_hz, None])?),
            ClockSource::X86CalibratedLapicHpet => {
                (tsc_hz.or(caps.hpet_hz), against([caps.hpet_hz, None])?)
            }
            ClockSource::X86CalibratedLapicAcpiPm => (
                tsc_hz.or(caps.acpi_pm_hz),
                against([caps.acpi_pm_hz, None])?,
            ),
            ClockSource::Arm64GenericTimer | ClockSource::Simulated => {
                (caps.arm_cntfrq_hz, caps.arm_cntfrq_hz.unwrap_or(0))
            }
        };
        let counter_hz = counter_hz.ok_or(TimeError::NoTrustedClockSource)?;

        Ok(Self {
            cpu_count,
            source,
            provenance: caps.provenance,
            counter_hz,
            timer_hz,
            per_cpu_last_ticks: [0; MAX_TIME_CPUS],
            global_watermark_ns: 0,
        })
    }

    pub const fn source(&self) -> ClockSource {
        self.source
    }

    pub const fn provenance(&self) -> Provenance {
        self.provenance
    }

    pub const fn counter_hz(&self) -> u64 {
        self.counter_hz
    }

    pub const fn timer_hz(&self) -> u64 {
        self.timer_hz
    }

    /// Convert raw counter ticks without silently pinning the clock at its limit.
    pub fn ticks_to_ns(&self, ticks: u64) -> Result<u64, TimeError> {
        elapsed_ns(ticks, self.counter_hz)
    }

    /// Convert a nanosecond delta into calibrated local one-shot timer ticks (rounding UP
    /// so hardware timers NEVER fire early!).
    pub fn ns_to_timer_ticks_ceil(&self, delta_ns: u64) -> Result<u64, TimeError> {
        let num = u128::from(delta_ns) * u128::from(self.timer_hz);
        u64::try_from(num.div_ceil(u128::from(NS_PER_SEC))).map_err(|_| TimeError::TimeOutOfRange)
    }

    /// Convert calibrated local timer ticks back into elapsed nanoseconds for reference comparison.
    pub fn timer_ticks_to_ns(&self, ticks: u64) -> Result<u64, TimeError> {
        elapsed_ns(ticks, self.timer_hz)
    }

    /// Compare an observed one-shot deadline firing against an independent reference clock
    /// (`fos-1kc`): rejects early firings (`observed_ref_ns < target_delta_ns`) and drift
    /// exceeding `max_ppm`.
    pub fn compare_oneshot_to_reference(
        &self,
        target_delta_ns: u64,
        observed_ref_ticks: u64,
        ref_hz: u64,
        max_ppm: u64,
    ) -> Result<DeadlineComparison, TimeError> {
        if target_delta_ns == 0 || ref_hz == 0 || observed_ref_ticks == 0 {
            return Err(TimeError::InvalidCalibrationSample);
        }
        let programmed_timer_ticks = self.ns_to_timer_ticks_ceil(target_delta_ns)?;
        let expected_timer_ns = self.timer_ticks_to_ns(programmed_timer_ticks)?;
        let observed_ref_ns = elapsed_ns(observed_ref_ticks, ref_hz)?;
        // Compare in the common denominator before dropping sub-ns fractions.
        // After the early check, the difference is at most u64::MAX * 10^9,
        // so scaling it by 10^6 still fits u128.
        let observed = u128::from(observed_ref_ticks) * u128::from(NS_PER_SEC);
        let target = u128::from(target_delta_ns) * u128::from(ref_hz);
        if observed < target {
            return Err(TimeError::EarlyDeadlineObservation {
                target_delta_ns,
                observed_ref_ns,
            });
        }
        let ppm_error = ((observed - target) * 1_000_000).div_ceil(target);
        if ppm_error > u128::from(max_ppm) {
            return Err(TimeError::DeadlineToleranceExceeded {
                target_delta_ns,
                observed_ref_ns,
                ppm_error,
                max_ppm,
            });
        }
        Ok(DeadlineComparison {
            source: self.source,
            provenance: self.provenance,
            target_delta_ns,
            programmed_timer_ticks,
            expected_timer_ns,
            observed_ref_ns,
            ppm_error: ppm_error as u64,
        })
    }

    /// Read monotonic timestamp on `cpu` from `raw_ticks`; fails closed on per-CPU backward
    /// counter regression while tolerating small cross-CPU skew via `global_watermark_ns`.
    pub fn sample(&mut self, cpu: usize, raw_ticks: u64) -> Result<Timestamp, TimeError> {
        if cpu >= self.cpu_count {
            return Err(TimeError::InvalidCpu);
        }
        let previous_ticks = self.per_cpu_last_ticks[cpu];
        if raw_ticks < previous_ticks {
            return Err(TimeError::ClockRegressed {
                previous_ticks,
                observed_ticks: raw_ticks,
            });
        }
        let observed = self.ticks_to_ns(raw_ticks)?;
        self.per_cpu_last_ticks[cpu] = raw_ticks;
        // Guarantee cross-CPU monotonic non-decreasing visibility without falsely rejecting
        // subsequent forward ticks on a slightly skewed CPU.
        let reported = observed.max(self.global_watermark_ns);
        self.global_watermark_ns = reported;
        Ok(Timestamp {
            ns: reported,
            source: self.source,
            provenance: self.provenance,
        })
    }
}

/// The readings a [`WrappingClock`] takes at most before it starts.
const CALIBRATION_READS: u32 = 10_000_000;

/// A clock over a counter that wraps, the ACPI PM timer (`fos-mgrdz`). A cycle
/// counter that does not wrap, but whose rate nobody vouches for, tells how
/// often the timer wrapped between two readings. Its rate is taken from what
/// both counted since the start, so readings may be as far apart as that rate
/// errs by less than half a wrap (2.3 s at 24 bits).
pub struct WrappingClock {
    clock: MonotonicClock,
    /// The bits of the timer that count.
    mask: u64,
    /// The cycle counter and the timer at the start.
    start: (u64, u32),
    /// The cycle counter, and the timer's ticks since the start, at the last
    /// reading.
    last: (u64, u64),
}

impl WrappingClock {
    /// Start a clock at zero with a hundredth of a second of readings. `read`
    /// returns the cycle counter and the timer, read together.
    pub fn start(
        caps: CpuTimerCaps,
        bits: u8,
        mut read: impl FnMut() -> (u64, u32),
    ) -> Result<Self, TimeError> {
        if caps.isa != Isa::X86_64 {
            return Err(TimeError::NoTrustedClockSource);
        }
        let hz = caps
            .acpi_pm_hz
            .filter(|&h| h > 0)
            .ok_or(TimeError::NoTrustedClockSource)?;
        let min_ticks = (hz / 100).max(1);
        let mask = if bits >= 32 {
            u64::from(u32::MAX)
        } else {
            (1 << 24) - 1
        };
        let start = read();
        let mut last = (start.0, 0);
        for _ in 0..CALIBRATION_READS {
            let (cycles, count) = read();
            last = (cycles, u64::from(count.wrapping_sub(start.1)) & mask);
            if last.1 >= min_ticks {
                break;
            }
        }
        if last.0 <= start.0 || last.1 < min_ticks {
            return Err(TimeError::InvalidCalibrationSample);
        }
        // Force ACPI-PM-only calibration so `clock.counter_hz() == hz` and never divides
        // PM ticks by a TSC/HPET/paravirt rate.
        let pm_caps = CpuTimerCaps {
            isa: Isa::X86_64,
            cpuid_tsc_deadline: false,
            invariant_tsc: false,
            cpuid_tsc_hz: None,
            hpet_hz: None,
            acpi_pm_hz: Some(hz),
            paravirt_hz: None,
            arm_cntfrq_hz: None,
            provenance: caps.provenance,
        };
        let sample = CalibrationSample {
            ref_ticks: last.1,
            ref_hz: hz,
            local_ticks: last.0 - start.0,
        };
        let mut clock = MonotonicClock::calibrate(1, pm_caps, Some(sample))?;
        // Seed the monotonic watermark to the calibration endpoint so the first `sample()`
        // cannot accept a backwards jump or zero out `self.last.1`.
        let _ = clock.sample(0, last.1)?;
        Ok(Self {
            clock,
            mask,
            start,
            last,
        })
    }

    /// The time at a reading of both counters. One that went back is refused
    /// and changes nothing.
    pub fn sample(&mut self, cycles: u64, count: u32) -> Result<Timestamp, TimeError> {
        let (before, ticks) = self.last;
        let regressed = TimeError::ClockRegressed {
            previous_ticks: before,
            observed_ticks: cycles,
        };
        let since = cycles.checked_sub(before).ok_or(regressed)?;
        let rate = (u128::from(ticks), u128::from(before - self.start.0));
        let guess = rate.0 + u128::from(since) * rate.0 / rate.1;
        // Of the counts that end in the bits the timer shows, the nearest.
        let wrap = u128::from(self.mask) + 1;
        let low = u128::from(u64::from(count.wrapping_sub(self.start.1)) & self.mask);
        let most = guess + wrap / 2;
        let now = most.checked_sub((most + wrap - low) % wrap);
        let now = u64::try_from(now.ok_or(regressed)?).map_err(|_| TimeError::TimeOutOfRange)?;
        if now < ticks {
            return Err(TimeError::ClockRegressed {
                previous_ticks: ticks,
                observed_ticks: now,
            });
        }
        let time = self.clock.sample(0, now)?;
        self.last = (cycles, now);
        Ok(time)
    }
}

// All clock constructors and reference comparisons reject zero frequencies.
fn elapsed_ns(ticks: u64, hz: u64) -> Result<u64, TimeError> {
    let ns = u128::from(ticks) * u128::from(NS_PER_SEC) / u128::from(hz);
    u64::try_from(ns).map_err(|_| TimeError::TimeOutOfRange)
}

/// Recorded timer firing observation audited by `TimeOracle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerFire {
    pub deadline_ns: u64,
    pub fired_at_ns: u64,
    pub source: ClockSource,
    pub provenance: Provenance,
    pub delivered_while_masked: bool,
}

/// Per-CPU one-shot deadline timer enforcing masked exact-once wake (`fos-dan`),
/// zero early fires (`fos-1kc`), and tickless idle (§8.10).
pub struct DeadlineTimer {
    source: ClockSource,
    provenance: Provenance,
    armed_deadline_ns: Option<u64>,
    irq_masked: bool,
    pending_due_deadline_ns: Option<u64>,
    deliveries: u64,
    history: [Option<TimerFire>; MAX_RECORDED_FIRES],
    history_len: usize,
}

impl DeadlineTimer {
    pub const fn new(source: ClockSource, provenance: Provenance) -> Self {
        Self {
            source,
            provenance,
            armed_deadline_ns: None,
            irq_masked: false,
            pending_due_deadline_ns: None,
            deliveries: 0,
            history: [None; MAX_RECORDED_FIRES],
            history_len: 0,
        }
    }

    pub const fn is_masked(&self) -> bool {
        self.irq_masked
    }

    pub const fn deliveries(&self) -> u64 {
        self.deliveries
    }

    /// Next hardware deadline to program; `None` means idle CPU takes ZERO periodic ticks (§8.10).
    pub const fn next_hardware_deadline(&self) -> Option<u64> {
        self.armed_deadline_ns
    }

    pub const fn has_pending_masked_wake(&self) -> bool {
        self.pending_due_deadline_ns.is_some()
    }

    pub fn history_slice(&self) -> &[Option<TimerFire>] {
        &self.history[..self.history_len]
    }

    /// Arm one-shot deadline. If already due (`deadline_ns <= now_ns`):
    /// - while masked: latches pending wake, emits ZERO wakes until unmask (`fos-dan`).
    /// - while unmasked: delivers immediately (1 wake) and disarms.
    pub fn arm(&mut self, deadline_ns: u64, now_ns: u64) -> Option<TimerFire> {
        self.pending_due_deadline_ns = None;
        if deadline_ns <= now_ns {
            self.armed_deadline_ns = None;
            if self.irq_masked {
                self.pending_due_deadline_ns = Some(deadline_ns);
                None
            } else {
                Some(self.record_fire(deadline_ns, now_ns, false))
            }
        } else {
            self.armed_deadline_ns = Some(deadline_ns);
            None
        }
    }

    pub fn disarm(&mut self) {
        self.armed_deadline_ns = None;
        self.pending_due_deadline_ns = None;
    }

    /// Advance hardware time to `now_ns`. Never fires early (`now_ns < deadline_ns`).
    pub fn advance_clock(&mut self, now_ns: u64) -> Option<TimerFire> {
        let deadline = self.armed_deadline_ns?;
        if now_ns < deadline {
            return None;
        }
        self.armed_deadline_ns = None;
        if self.irq_masked {
            self.pending_due_deadline_ns = Some(deadline);
            None
        } else {
            Some(self.record_fire(deadline, now_ns, false))
        }
    }

    /// Mask or unmask timer IRQ delivery (`fos-dan`): unmasking delivers **exactly one**
    /// wake if a deadline became due while masked, and clears the latch atomically!
    pub fn set_masked(&mut self, masked: bool, now_ns: u64) -> Option<TimerFire> {
        self.irq_masked = masked;
        if masked {
            return None;
        }
        if let Some(due_deadline) = self.pending_due_deadline_ns.take() {
            self.armed_deadline_ns = Some(due_deadline);
        }
        self.advance_clock(now_ns)
    }

    /// Seeded fault helper for negative oracle tests: records a synthetic early fire!
    pub fn inject_early_fire_for_test(&mut self, deadline_ns: u64, early_now_ns: u64) {
        let _ = self.record_fire(deadline_ns, early_now_ns, false);
    }

    /// Seeded fault helper for negative oracle tests: records a spurious masked delivery!
    pub fn inject_masked_fire_for_test(&mut self, deadline_ns: u64, now_ns: u64) {
        let _ = self.record_fire(deadline_ns, now_ns, true);
    }

    /// Seeded fault helper for negative oracle tests: records an out-of-order firing timestamp!
    pub fn inject_out_of_order_fire_for_test(&mut self, deadline_ns: u64, earlier_fired_ns: u64) {
        let _ = self.record_fire(deadline_ns, earlier_fired_ns, false);
    }

    fn record_fire(
        &mut self,
        deadline_ns: u64,
        fired_at_ns: u64,
        delivered_while_masked: bool,
    ) -> TimerFire {
        self.deliveries = self.deliveries.saturating_add(1);
        let fire = TimerFire {
            deadline_ns,
            fired_at_ns,
            source: self.source,
            provenance: self.provenance,
            delivered_while_masked,
        };
        if self.history_len < MAX_RECORDED_FIRES {
            self.history[self.history_len] = Some(fire);
            self.history_len += 1;
        }
        fire
    }
}

/// O(1) generation-checked cancellation token for `TimerWheel` (§8.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerToken {
    pub slot: usize,
    pub generation: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WheelEntry {
    active: bool,
    generation: u32,
    deadline_ns: u64,
    slack_ns: u64,
    payload: u64,
}

impl WheelEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            generation: 0,
            deadline_ns: 0,
            slack_ns: 0,
            payload: 0,
        }
    }

    // Issue a generation only on insertion. After the last one, retire
    // this slot permanently instead of making an old token valid again.
    const fn try_arm(&mut self, deadline_ns: u64, slack_ns: u64, payload: u64) -> Option<u32> {
        if self.active {
            return None;
        }
        let Some(generation) = self.generation.checked_add(1) else {
            return None;
        };
        *self = Self {
            active: true,
            generation,
            deadline_ns,
            slack_ns,
            payload,
        };
        Some(generation)
    }
}

// Exercise the actual slot transition at the boundary without exposing a
// generation setter or performing billions of arm/cancel cycles.
#[cfg(test)]
const _: () = {
    let mut slot = WheelEntry::empty();
    slot.generation = u32::MAX - 1;
    assert!(matches!(slot.try_arm(1, 0, 1), Some(u32::MAX)));
    slot.active = false;
    assert!(slot.try_arm(2, 0, 2).is_none());
    assert!(!slot.active && slot.generation == u32::MAX);
};

/// `#![no_std]` zero-allocation per-CPU timer wheel with O(1) generation cancellation
/// and slack coalescing (§8.10).
pub struct TimerWheel {
    entries: [WheelEntry; MAX_WHEEL_TIMERS],
    active_count: usize,
}

impl Default for TimerWheel {
    fn default() -> Self {
        Self::new()
    }
}

impl TimerWheel {
    pub const fn new() -> Self {
        Self {
            entries: [WheelEntry::empty(); MAX_WHEEL_TIMERS],
            active_count: 0,
        }
    }

    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    pub fn insert(
        &mut self,
        deadline_ns: u64,
        slack_ns: u64,
        payload: u64,
    ) -> Result<TimerToken, TimeError> {
        for (slot, entry) in self.entries.iter_mut().enumerate() {
            if let Some(generation) = entry.try_arm(deadline_ns, slack_ns, payload) {
                self.active_count += 1;
                return Ok(TimerToken { slot, generation });
            }
        }
        Err(TimeError::WheelFull)
    }

    /// O(1) cancellation by generation token (§8.10). Rejects stale/duplicate cancel!
    pub fn cancel(&mut self, token: TimerToken) -> Result<u64, TimeError> {
        let entry = self
            .entries
            .get_mut(token.slot)
            .ok_or(TimeError::StaleTimerToken)?;
        if !entry.active || entry.generation != token.generation {
            return Err(TimeError::StaleTimerToken);
        }
        entry.active = false;
        self.active_count -= 1;
        Ok(entry.payload)
    }

    /// Earliest requested deadline, before applying any slack (§8.10).
    /// Returns `None` when wheel is empty -> tickless idle CPU!
    pub fn earliest_deadline(&self) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        for entry in &self.entries {
            if entry.active {
                let d = entry.deadline_ns;
                earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
            }
        }
        earliest
    }

    /// Coalesced wake target: latest time `<= min(deadline_i + slack_i)` that satisfies the
    /// earliest active timer without missing any timer's slack window (never early!).
    pub fn coalesced_wake_target(&self) -> Option<u64> {
        let mut min_deadline: Option<u64> = None;
        let mut min_latest: Option<u64> = None;
        for entry in &self.entries {
            if entry.active {
                let d = entry.deadline_ns;
                let latest = entry.deadline_ns.saturating_add(entry.slack_ns);
                min_deadline = Some(min_deadline.map_or(d, |cur| cur.min(d)));
                min_latest = Some(min_latest.map_or(latest, |cur| cur.min(latest)));
            }
        }
        let earliest = min_deadline?;
        let cap = min_latest?;
        // Pick the largest deadline in [earliest, cap] so all timers within that slack coalesce!
        let mut target = earliest;
        for entry in &self.entries {
            if entry.active && entry.deadline_ns >= earliest && entry.deadline_ns <= cap {
                target = target.max(entry.deadline_ns);
            }
        }
        Some(target)
    }

    /// Pop the next due timer (`deadline_ns <= now_ns`) in strictly non-decreasing deadline order.
    pub fn pop_next_due(&mut self, now_ns: u64) -> Option<(u64, u64)> {
        let mut best_slot: Option<(usize, u64)> = None;
        for (slot, entry) in self.entries.iter().enumerate() {
            if entry.active
                && entry.deadline_ns <= now_ns
                && best_slot.is_none_or(|(_, bd)| entry.deadline_ns < bd)
            {
                best_slot = Some((slot, entry.deadline_ns));
            }
        }
        let (slot, deadline) = best_slot?;
        let entry = &mut self.entries[slot];
        entry.active = false;
        self.active_count -= 1;
        Some((deadline, entry.payload))
    }
}

/// One interrupt of a [`OneShot`], in nanoseconds of the reference clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupt {
    /// When the timer was set to go off, by its own count and rate. A busy host
    /// hands an interrupt over late and so hides that it was asked for too early.
    /// It cannot move this.
    pub set_ns: u64,
    /// The clock as read at once when the interrupt was there.
    pub seen_ns: u64,
}

/// A one-shot timer in hardware and the clock it is timed on (`fos-5530c`).
pub trait OneShot {
    /// The reference clock.
    fn now(&mut self) -> Result<u64, TimeError>;

    /// Ask for one interrupt after `delay_ns`, which is not zero, and take it.
    /// Refuse anything but one delivery.
    fn fire(&mut self, delay_ns: u64) -> Result<Interrupt, TimeError>;

    /// Whether an interrupt since the last question showed that the rate of
    /// the timer had been measured too low. The timer has the better rate now.
    /// A rate that was not measured cannot be corrected.
    fn corrected(&mut self) -> bool {
        false
    }
}

/// The page through which KVM tells a processor the time, as four little-endian
/// words (<https://docs.kernel.org/virt/kvm/x86/msr.html>,
/// `MSR_KVM_SYSTEM_TIME_NEW`): the version in the low half of the first, the
/// counter and the time in ns at the last update, then the factor in 32 bits,
/// the shift in 8 and the flags.
#[repr(C, align(64))]
pub struct ParavirtualPage(pub [core::sync::atomic::AtomicU64; 4]);

impl ParavirtualPage {
    /// Its time counts nanoseconds.
    pub const HZ: u64 = NS_PER_SEC;

    pub const fn new() -> Self {
        Self([const { core::sync::atomic::AtomicU64::new(0) }; 4])
    }

    /// The time at the count that `cycles` reads. An odd version is an update
    /// under way and a changed one an update in between, so look again. A page
    /// nothing has written has no time.
    pub fn now(&self, mut cycles: impl FnMut() -> u64) -> Result<u64, TimeError> {
        use core::sync::atomic::{Ordering, fence};
        for _ in 0..64 {
            let version = self.0[0].load(Ordering::Acquire) as u32;
            let [at, time, scale] =
                [1, 2, 3].map(|word: usize| self.0[word].load(Ordering::Acquire));
            let count = cycles();
            fence(Ordering::SeqCst);
            let same = self.0[0].load(Ordering::Acquire) as u32 == version;
            if version == 0 {
                return Err(TimeError::NoTrustedClockSource);
            }
            if same && version.is_multiple_of(2) {
                return Self::at(count, at, time, scale);
            }
        }
        Err(TimeError::OneShotFault("clock_page"))
    }

    fn at(count: u64, at: u64, time: u64, scale: u64) -> Result<u64, TimeError> {
        let passed = count.checked_sub(at).ok_or(TimeError::ClockRegressed {
            previous_ticks: at,
            observed_ticks: count,
        })?;
        let [_, _, _, _, shift, ..] = scale.to_le_bytes();
        let shift = i32::from(shift as i8);
        let passed = u128::from(passed);
        // The count has 64 bits and the factor 32, so 31 more still fit.
        let passed = match shift {
            0..=31 => passed << shift,
            -63..0 => passed >> -shift,
            _ => return Err(TimeError::InvalidCalibrationSample),
        };
        let ns = (passed * u128::from(scale as u32)) >> 32;
        let ns = u64::try_from(ns).ok().and_then(|ns| time.checked_add(ns));
        ns.ok_or(TimeError::TimeOutOfRange)
    }
}

impl Default for ParavirtualPage {
    fn default() -> Self {
        Self::new()
    }
}

/// One wake of [`fire_deadlines`]. The times count from its start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wake {
    /// The place of the deadline in the list that was armed.
    pub id: usize,
    pub due_ns: u64,
    pub at_ns: u64,
}

/// What [`fire_deadlines`] saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeadlineRun<const N: usize> {
    pub wakes: [Wake; N],
    /// Interrupts taken. There are more than wakes if one came early.
    pub irqs: usize,
    /// How early the worst interrupt came, in ppm of the delay to its deadline.
    pub early_ppm: u64,
    /// The runs it took until the rate of the timer was right, at most eight.
    pub tries: u32,
}

impl<const N: usize> core::fmt::Display for DeadlineRun<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut mark = "wakes=";
        for wake in &self.wakes {
            write!(f, "{mark}{}:{}:{}", wake.id, wake.due_ns, wake.at_ns)?;
            mark = ",";
        }
        write!(
            f,
            " irqs={} early_ppm={} tries={}",
            self.irqs, self.early_ppm, self.tries
        )
    }
}

/// Arm all deadlines at once, in the given order, on one one-shot timer and
/// wait for each. The wheel says which is next. An interrupt before its
/// deadline wakes nobody: the timer is armed again for the rest, at most eight
/// times per deadline.
///
/// If an interrupt came more than [`MAX_EARLY_PPM`] early and that corrected
/// the rate of the timer, all of it runs once more. A timer that is early at
/// the right rate too stays early in every run.
pub fn fire_deadlines<const N: usize>(
    hw: &mut impl OneShot,
    source: ClockSource,
    provenance: Provenance,
    delays_ns: [u64; N],
) -> Result<DeadlineRun<N>, TimeError> {
    let mut run = fire_once(hw, source, provenance, delays_ns)?;
    while run.early_ppm > MAX_EARLY_PPM && run.tries < 8 && hw.corrected() {
        let tries = run.tries + 1;
        run = fire_once(hw, source, provenance, delays_ns)?;
        run.tries = tries;
    }
    Ok(run)
}

fn fire_once<const N: usize>(
    hw: &mut impl OneShot,
    source: ClockSource,
    provenance: Provenance,
    delays_ns: [u64; N],
) -> Result<DeadlineRun<N>, TimeError> {
    let start = hw.now()?;
    let mut wheel = TimerWheel::new();
    for (id, delay) in delays_ns.into_iter().enumerate() {
        let due = start.checked_add(delay).ok_or(TimeError::TimeOutOfRange)?;
        wheel.insert(due, 0, id as u64)?;
    }
    let mut timer = DeadlineTimer::new(source, provenance);
    let mut run = DeadlineRun {
        wakes: [Wake::default(); N],
        irqs: 0,
        early_ppm: 0,
        tries: 1,
    };
    for wake in &mut run.wakes {
        let mut now = hw.now()?;
        let Some(due) = wheel.earliest_deadline() else {
            break;
        };
        let delay = due.saturating_sub(now);
        let mut fire = timer.arm(due, now);
        while fire.is_none() {
            if run.irqs == N * 8 {
                return Err(TimeError::OneShotFault("early"));
            }
            let interrupt = hw.fire(due - now)?;
            run.irqs += 1;
            now = interrupt.seen_ns;
            let early = due.saturating_sub(now.min(interrupt.set_ns));
            let ppm = if early == 0 {
                0
            } else if delay == 0 {
                u64::MAX
            } else {
                u64::try_from((u128::from(early) * 1_000_000).div_ceil(u128::from(delay)))
                    .unwrap_or(u64::MAX)
            };
            run.early_ppm = run.early_ppm.max(ppm);
            if now < due {
                now = hw.now()?;
            }
            fire = timer.advance_clock(now);
        }
        if let Some((due, id)) = wheel.pop_next_due(now) {
            *wake = Wake {
                id: id as usize,
                due_ns: due - start,
                at_ns: now - start,
            };
        }
    }
    Ok(run)
}

/// What a guest arms at boot, out of order.
pub const BOOT_DELAYS_NS: [u64; 3] = [6_000_000, 2_000_000, 4_000_000];

/// How early an interrupt may come, in ppm of the delay to its deadline, before
/// the rate of its timer is wrong (`OQ-TIME-01`).
pub const MAX_EARLY_PPM: u64 = 5_000;

/// Write the `FOS_CLOCK:paravirt` line of a guest that keeps its time by the
/// hypervisor's clock: how far that and the reference went in the same while.
pub fn write_clock_check(
    out: &mut impl core::fmt::Write,
    arch: &str,
    attempt: &str,
    clock_ns: u64,
    ref_ns: u64,
) -> core::fmt::Result {
    let same = CalibrationSample::verify_tolerance(clock_ns, ref_ns, MAX_EARLY_PPM);
    let ok = if same.is_ok() { "ok" } else { "fail" };
    writeln!(
        out,
        "FOS_CLOCK:paravirt arch={arch} attempt={attempt} clock_ns={clock_ns} ref_ns={ref_ns} {ok}"
    )
}

/// Write the `FOS_TIMER:deadlines` line of a guest.
pub fn write_deadlines<const N: usize>(
    out: &mut impl core::fmt::Write,
    arch: &str,
    attempt: &str,
    run: &Result<(ClockSource, DeadlineRun<N>), TimeError>,
) -> core::fmt::Result {
    write!(out, "FOS_TIMER:deadlines arch={arch} attempt={attempt} ")?;
    let ok = match run {
        Ok((source, run)) => {
            write!(out, "source={source:?} {run}")?;
            run.early_ppm <= MAX_EARLY_PPM
        }
        Err(e) => {
            let reason = match e {
                TimeError::OneShotFault(reason) => reason,
                TimeError::NoTrustedClockSource => "no_reference",
                _ => "clock",
            };
            write!(out, "reason={reason}")?;
            false
        }
    };
    writeln!(out, " {}", if ok { "ok" } else { "fail" })
}

/// Restricted interrupt-handler context (§6.2, `FOS-INV-09`): ONLY acknowledge, mask, and
/// bounded allocation-free deferred enqueue exist on this type, and it is strictly `!Send` and
/// `!Sync` so an interrupt frame can never escape the interrupted CPU.
///
/// Blocking or allocating on `IrqCx` is rejected at compile time:
///
/// ```compile_fail,E0599
/// use fos_frame_api::time::IrqCx;
/// fn bad_alloc(cx: &mut IrqCx<'_>) {
///     let _ = cx.alloc(64);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use fos_frame_api::time::IrqCx;
/// fn bad_block(cx: &mut IrqCx<'_>) {
///     cx.block_until_ready();
/// }
/// ```
///
/// ```compile_fail,E0277
/// use fos_frame_api::time::IrqCx;
/// fn assert_send<T: Send>() {}
/// assert_send::<IrqCx<'static>>();
/// ```
///
/// ```compile_fail,E0277
/// use fos_frame_api::time::IrqCx;
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<IrqCx<'static>>();
/// ```
pub struct IrqCx<'a> {
    vector: u16,
    acknowledged: &'a mut bool,
    masked: &'a mut bool,
    deferred_ring: &'a mut [u64; MAX_DEFERRED_IRQS],
    deferred_len: &'a mut usize,
    not_send_sync: core::marker::PhantomData<*const ()>,
}

impl IrqCx<'_> {
    pub const fn vector(&self) -> u16 {
        self.vector
    }

    pub fn acknowledge(&mut self) {
        *self.acknowledged = true;
    }

    pub fn mask_line(&mut self) {
        *self.masked = true;
    }

    /// Enqueue a deferred work tag into the CPU-local bounded ring (zero allocation, non-blocking).
    pub fn enqueue_deferred(&mut self, tag: u64) -> Result<(), TimeError> {
        if *self.deferred_len >= MAX_DEFERRED_IRQS {
            return Err(TimeError::DeferredQueueFull);
        }
        self.deferred_ring[*self.deferred_len] = tag;
        *self.deferred_len += 1;
        Ok(())
    }
}

/// Allocated MSI/MSI-X vector handle (§6.2, §6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqLine {
    pub vector: u16,
    pub target_cpu: usize,
}

#[derive(Clone, Copy)]
struct IrqSlot {
    allocated: bool,
    masked: bool,
    target_cpu: usize,
    deliveries: u64,
    handler: Option<fn(&mut IrqCx<'_>)>,
}

impl IrqSlot {
    const fn empty() -> Self {
        Self {
            allocated: false,
            masked: false,
            target_cpu: 0,
            deliveries: 0,
            handler: None,
        }
    }
}

/// MSI/MSI-X interrupt vector allocator and allocation-free dispatcher (§6.2, §6.5).
pub struct IrqController {
    slots: [IrqSlot; MAX_IRQ_VECTORS],
    deferred_ring: [u64; MAX_DEFERRED_IRQS],
    deferred_len: usize,
}

impl Default for IrqController {
    fn default() -> Self {
        Self::new()
    }
}

impl IrqController {
    pub const fn new() -> Self {
        Self {
            slots: [IrqSlot::empty(); MAX_IRQ_VECTORS],
            deferred_ring: [0; MAX_DEFERRED_IRQS],
            deferred_len: 0,
        }
    }

    /// Allocate an MSI/MSI-X vector (`0..=254`, rejecting `0xff` broadcast per §6.5).
    pub fn allocate_vector(
        &mut self,
        vector: u16,
        target_cpu: usize,
        handler: fn(&mut IrqCx<'_>),
    ) -> Result<IrqLine, TimeError> {
        if vector == BROADCAST_VECTOR {
            return Err(TimeError::ReservedBroadcastVector);
        }
        let idx = vector as usize;
        let slot = self.slots.get_mut(idx).ok_or(TimeError::InvalidVector)?;
        if slot.allocated {
            return Err(TimeError::VectorAlreadyAllocated);
        }
        slot.allocated = true;
        slot.masked = false;
        slot.target_cpu = target_cpu;
        slot.deliveries = 0;
        slot.handler = Some(handler);
        Ok(IrqLine { vector, target_cpu })
    }

    /// Release a previously allocated MSI/MSI-X vector back to the free pool (§6.12).
    pub fn release_vector(&mut self, line: IrqLine) -> Result<(), TimeError> {
        if line.vector == BROADCAST_VECTOR {
            return Err(TimeError::ReservedBroadcastVector);
        }
        let slot = self
            .slots
            .get_mut(line.vector as usize)
            .ok_or(TimeError::InvalidVector)?;
        if !slot.allocated {
            return Err(TimeError::VectorNotAllocated);
        }
        if line.target_cpu != slot.target_cpu {
            return Err(TimeError::InvalidCpu);
        }
        *slot = IrqSlot::empty();
        Ok(())
    }

    pub fn mask(&mut self, line: IrqLine) -> Result<(), TimeError> {
        self.set_masked(line, true)
    }

    pub fn unmask(&mut self, line: IrqLine) -> Result<(), TimeError> {
        self.set_masked(line, false)
    }

    fn set_masked(&mut self, line: IrqLine, masked: bool) -> Result<(), TimeError> {
        if line.vector == BROADCAST_VECTOR {
            return Err(TimeError::ReservedBroadcastVector);
        }
        let slot = self
            .slots
            .get_mut(line.vector as usize)
            .ok_or(TimeError::InvalidVector)?;
        if !slot.allocated {
            return Err(TimeError::VectorNotAllocated);
        }
        if line.target_cpu != slot.target_cpu {
            return Err(TimeError::InvalidCpu);
        }
        slot.masked = masked;
        Ok(())
    }

    /// Monotonic per-vector delivery sequence counter (`irq_seq`, §8.10).
    pub fn irq_seq(&self, vector: u16) -> Result<u64, TimeError> {
        if vector == BROADCAST_VECTOR {
            return Err(TimeError::ReservedBroadcastVector);
        }
        let slot = self
            .slots
            .get(vector as usize)
            .ok_or(TimeError::InvalidVector)?;
        if !slot.allocated {
            return Err(TimeError::VectorNotAllocated);
        }
        Ok(slot.deliveries)
    }

    /// Deliver an interrupt to its registered handler inside `IrqCx`. Returns `Ok(true)` if
    /// delivered & acknowledged, `Ok(false)` if line was masked.
    pub fn deliver(&mut self, vector: u16) -> Result<bool, TimeError> {
        if vector == BROADCAST_VECTOR {
            return Err(TimeError::ReservedBroadcastVector);
        }
        let idx = vector as usize;
        let slot = self.slots.get_mut(idx).ok_or(TimeError::InvalidVector)?;
        if !slot.allocated {
            return Err(TimeError::VectorNotAllocated);
        }
        if slot.masked {
            return Ok(false);
        }
        let handler = slot.handler.ok_or(TimeError::VectorNotAllocated)?;
        let mut acknowledged = false;
        let mut masked = slot.masked;
        {
            let mut cx = IrqCx {
                vector,
                acknowledged: &mut acknowledged,
                masked: &mut masked,
                deferred_ring: &mut self.deferred_ring,
                deferred_len: &mut self.deferred_len,
                not_send_sync: core::marker::PhantomData,
            };
            handler(&mut cx);
        }
        slot.masked = masked;
        slot.deliveries = slot.deliveries.saturating_add(1);
        Ok(acknowledged)
    }

    pub fn deferred_slice(&self) -> &[u64] {
        &self.deferred_ring[..self.deferred_len]
    }

    pub fn clear_deferred(&mut self) {
        self.deferred_len = 0;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeOracleFault {
    EarlyTimerFire {
        index: usize,
        deadline_ns: u64,
        fired_at_ns: u64,
    },
    OutOfOrderFire {
        index: usize,
        prev_fired_ns: u64,
        fired_ns: u64,
    },
    SpuriousMaskedDelivery(usize),
    HistoryTruncated {
        deliveries: u64,
        recorded: usize,
    },
}

/// Independent timer & delivery oracle (`FRM.06`, `fos-1kc`, `fos-dan`).
pub struct TimeOracle;

impl TimeOracle {
    pub fn verify_timer(timer: &DeadlineTimer) -> Result<(), TimeOracleFault> {
        if timer.deliveries() > timer.history_slice().len() as u64 {
            return Err(TimeOracleFault::HistoryTruncated {
                deliveries: timer.deliveries(),
                recorded: timer.history_slice().len(),
            });
        }
        let mut prev_fired_ns = 0u64;
        for (index, maybe_fire) in timer.history_slice().iter().enumerate() {
            let Some(fire) = maybe_fire else {
                continue;
            };
            if fire.delivered_while_masked {
                return Err(TimeOracleFault::SpuriousMaskedDelivery(index));
            }
            if fire.fired_at_ns < fire.deadline_ns {
                return Err(TimeOracleFault::EarlyTimerFire {
                    index,
                    deadline_ns: fire.deadline_ns,
                    fired_at_ns: fire.fired_at_ns,
                });
            }
            if index > 0 && fire.fired_at_ns < prev_fired_ns {
                return Err(TimeOracleFault::OutOfOrderFire {
                    index,
                    prev_fired_ns,
                    fired_ns: fire.fired_at_ns,
                });
            }
            prev_fired_ns = fire.fired_at_ns;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// `FRM.06` cross-CPU monotonicity & ordered CPU-pair audit (`fos-i1e28`)
// ---------------------------------------------------------------------------

/// Maximum online CPUs tracked in the static cross-CPU clock pair matrix.
pub const MAX_CROSS_CPU_CLOCK_CPUS: usize = 16;

/// Stable `LockClass::IrqShared` lock ID for the cross-CPU clock audit (`docs/spec/locking.md`).
pub const CLOCK_AUDIT_LOCK_ID: u64 = 0x4652_4D30_3643_4C4B;

/// Bounded summary emitted by [`CrossCpuClockAudit`] — carries counts and pair
/// coverage only, never raw hardware timestamps (`fos-i1e28`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossCpuClockSummary {
    pub online_cpus: usize,
    pub expected_cpus: usize,
    pub samples_per_cpu_target: u32,
    pub total_samples: u64,
    pub per_cpu_min: u32,
    pub pairs_observed: usize,
    pub pairs_expected: usize,
    pub min_pair_count: u32,
    pub max_pair_count: u32,
    pub backward_steps: u64,
    pub unlocked_reads: u64,
    pub wraps: u64,
    pub first_backward_pair: Option<(usize, usize)>,
    pub first_missing_pair: Option<(usize, usize)>,
    pub lock_acquires: u64,
    pub lock_contended: u64,
    pub lock_spins: u64,
}

impl CrossCpuClockSummary {
    /// True iff all expected CPUs participated, zero backward steps occurred,
    /// zero unlocked reads occurred, every CPU met the fixed sample floor, and
    /// every ordered distinct pair of online CPUs was observed at least once.
    pub const fn passed(&self) -> bool {
        self.online_cpus >= 1
            && self.online_cpus == self.expected_cpus
            && self.backward_steps == 0
            && self.unlocked_reads == 0
            && self.per_cpu_min >= self.samples_per_cpu_target
            && self.pairs_observed == self.pairs_expected
            && self.first_missing_pair.is_none()
            && self.first_backward_pair.is_none()
    }
}

/// Lock-serialized cross-CPU monotonicity & ordered-pair coverage tracker
/// (`fos-i1e28`, `#![no_std]`, `#![forbid(unsafe_code)]`, const-init for BSS).
///
/// Uses atomic fields with relaxed/acquire-release accesses so the struct can live
/// directly inside `fos_frame_sync::IrqSpinLock<CrossCpuClockAudit>` (which grants
/// `&CrossCpuClockAudit` under exclusive ticket lock with `#![forbid(unsafe_code)]`).
pub struct CrossCpuClockAudit {
    online_cpus: core::sync::atomic::AtomicUsize,
    samples_per_cpu: core::sync::atomic::AtomicU32,
    counter_mask: core::sync::atomic::AtomicU64,
    has_last: core::sync::atomic::AtomicBool,
    last_cpu: core::sync::atomic::AtomicUsize,
    last_raw: core::sync::atomic::AtomicU64,
    total_samples: core::sync::atomic::AtomicU64,
    wraps: core::sync::atomic::AtomicU64,
    backward_steps: core::sync::atomic::AtomicU64,
    unlocked_reads: core::sync::atomic::AtomicU64,
    has_first_backward: core::sync::atomic::AtomicBool,
    first_backward_from: core::sync::atomic::AtomicUsize,
    first_backward_to: core::sync::atomic::AtomicUsize,
    per_cpu_samples: [core::sync::atomic::AtomicU32; MAX_CROSS_CPU_CLOCK_CPUS],
    pair_counts:
        [[core::sync::atomic::AtomicU32; MAX_CROSS_CPU_CLOCK_CPUS]; MAX_CROSS_CPU_CLOCK_CPUS],
}

impl CrossCpuClockAudit {
    /// Const-construct an idle audit table suitable for static BSS inside an `IrqSpinLock`.
    pub const fn new(online_cpus: usize, samples_per_cpu: u32, counter_mask: u64) -> Self {
        use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize};
        let cpus = if online_cpus > MAX_CROSS_CPU_CLOCK_CPUS {
            MAX_CROSS_CPU_CLOCK_CPUS
        } else {
            online_cpus
        };
        let mask = if counter_mask == 0 {
            u64::MAX
        } else {
            counter_mask
        };
        Self {
            online_cpus: AtomicUsize::new(cpus),
            samples_per_cpu: AtomicU32::new(samples_per_cpu),
            counter_mask: AtomicU64::new(mask),
            has_last: AtomicBool::new(false),
            last_cpu: AtomicUsize::new(0),
            last_raw: AtomicU64::new(0),
            total_samples: AtomicU64::new(0),
            wraps: AtomicU64::new(0),
            backward_steps: AtomicU64::new(0),
            unlocked_reads: AtomicU64::new(0),
            has_first_backward: AtomicBool::new(false),
            first_backward_from: AtomicUsize::new(0),
            first_backward_to: AtomicUsize::new(0),
            per_cpu_samples: [const { AtomicU32::new(0) }; MAX_CROSS_CPU_CLOCK_CPUS],
            pair_counts: [const { [const { AtomicU32::new(0) }; MAX_CROSS_CPU_CLOCK_CPUS] };
                MAX_CROSS_CPU_CLOCK_CPUS],
        }
    }

    /// Reinitialize the audit table for a new run with fixed `online_cpus`,
    /// per-CPU sample floor `samples_per_cpu`, and counter width mask `counter_mask`.
    /// Must be called under exclusive lock ownership.
    pub fn reset(&self, online_cpus: usize, samples_per_cpu: u32, counter_mask: u64) {
        use core::sync::atomic::Ordering::Relaxed;
        let cpus = online_cpus.min(MAX_CROSS_CPU_CLOCK_CPUS);
        let mask = if counter_mask == 0 {
            u64::MAX
        } else {
            counter_mask
        };
        self.online_cpus.store(cpus, Relaxed);
        self.samples_per_cpu.store(samples_per_cpu, Relaxed);
        self.counter_mask.store(mask, Relaxed);
        self.has_last.store(false, Relaxed);
        self.last_cpu.store(0, Relaxed);
        self.last_raw.store(0, Relaxed);
        self.total_samples.store(0, Relaxed);
        self.wraps.store(0, Relaxed);
        self.backward_steps.store(0, Relaxed);
        self.unlocked_reads.store(0, Relaxed);
        self.has_first_backward.store(false, Relaxed);
        self.first_backward_from.store(0, Relaxed);
        self.first_backward_to.store(0, Relaxed);
        for slot in &self.per_cpu_samples {
            slot.store(0, Relaxed);
        }
        for row in &self.pair_counts {
            for cell in row {
                cell.store(0, Relaxed);
            }
        }
    }

    pub fn online_cpus(&self) -> usize {
        self.online_cpus.load(core::sync::atomic::Ordering::Relaxed)
    }

    pub fn samples_per_cpu(&self) -> u32 {
        self.samples_per_cpu
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Record a hardware clock reading taken **inside** the shared lock by `cpu`.
    ///
    /// Returns `Ok(true)` if the reading did not step backward relative to the
    /// published watermark, `Ok(false)` if a backward step occurred (recording the
    /// offending `(prev_cpu, cpu)` pair without lowering the watermark), or
    /// `Err(TimeError::InvalidCpu)` if `cpu` is outside `0..online_cpus`.
    pub fn record_locked(&self, cpu: usize, raw: u64) -> Result<bool, TimeError> {
        use core::sync::atomic::Ordering::Relaxed;
        let n = self.online_cpus.load(Relaxed);
        if cpu >= n || cpu >= MAX_CROSS_CPU_CLOCK_CPUS {
            return Err(TimeError::InvalidCpu);
        }
        let mask = self.counter_mask.load(Relaxed);
        let masked = raw & mask;
        self.total_samples
            .store(self.total_samples.load(Relaxed).saturating_add(1), Relaxed);
        self.per_cpu_samples[cpu].store(
            self.per_cpu_samples[cpu].load(Relaxed).saturating_add(1),
            Relaxed,
        );

        if !self.has_last.load(Relaxed) {
            self.has_last.store(true, Relaxed);
            self.last_cpu.store(cpu, Relaxed);
            self.last_raw.store(masked, Relaxed);
            return Ok(true);
        }

        let prev_cpu = self.last_cpu.load(Relaxed);
        let prev_raw = self.last_raw.load(Relaxed);
        let pair_cell = &self.pair_counts[prev_cpu][cpu];
        pair_cell.store(pair_cell.load(Relaxed).saturating_add(1), Relaxed);

        let delta = masked.wrapping_sub(prev_raw) & mask;
        let half = (mask >> 1).saturating_add(1);
        self.last_cpu.store(cpu, Relaxed);

        if delta >= half {
            self.backward_steps
                .store(self.backward_steps.load(Relaxed).saturating_add(1), Relaxed);
            if !self.has_first_backward.load(Relaxed) {
                self.has_first_backward.store(true, Relaxed);
                self.first_backward_from.store(prev_cpu, Relaxed);
                self.first_backward_to.store(cpu, Relaxed);
            }
            // Keep `self.last_raw` at the highest monotonic watermark.
            return Ok(false);
        }

        if masked < prev_raw {
            self.wraps
                .store(self.wraps.load(Relaxed).saturating_add(1), Relaxed);
        }
        self.last_raw.store(masked, Relaxed);
        Ok(true)
    }

    /// Record a negative-control violation where a clock read was taken outside the lock.
    pub fn record_unlocked_violation(&self) {
        use core::sync::atomic::Ordering::Relaxed;
        self.unlocked_reads
            .store(self.unlocked_reads.load(Relaxed).saturating_add(1), Relaxed);
    }

    /// Ordered pair count for `(prev_cpu, cur_cpu)`.
    pub fn pair_count(&self, prev_cpu: usize, cur_cpu: usize) -> u32 {
        use core::sync::atomic::Ordering::Relaxed;
        let n = self.online_cpus.load(Relaxed);
        if prev_cpu < n && cur_cpu < n {
            self.pair_counts[prev_cpu][cur_cpu].load(Relaxed)
        } else {
            0
        }
    }

    /// Number of samples recorded by `cpu`.
    pub fn cpu_samples(&self, cpu: usize) -> u32 {
        use core::sync::atomic::Ordering::Relaxed;
        if cpu < self.online_cpus.load(Relaxed) {
            self.per_cpu_samples[cpu].load(Relaxed)
        } else {
            0
        }
    }

    /// Whether `cpu` is to take a sample now: it has not reached
    /// `samples_per_cpu`, or it is the one that [`Self::next_missing_partner`]
    /// names. Ask it under the lock. A processor that was named and then
    /// waited for the lock may no longer be, and its sample would come between
    /// the two that were to close a pair. Several such processors can keep
    /// that up for as long as the probe runs.
    pub fn wants(&self, cpu: usize) -> bool {
        self.cpu_samples(cpu) < self.samples_per_cpu() || self.next_missing_partner() == Some(cpu)
    }

    /// True once every online CPU has reached `samples_per_cpu` AND every ordered
    /// distinct pair `(a, b)` (`a != b`) has been observed at least once.
    pub fn is_complete(&self) -> bool {
        use core::sync::atomic::Ordering::Relaxed;
        let n = self.online_cpus.load(Relaxed);
        let floor = self.samples_per_cpu.load(Relaxed);
        if n == 0 {
            return false;
        }
        for slot in self.per_cpu_samples.iter().take(n) {
            if slot.load(Relaxed) < floor {
                return false;
            }
        }
        self.next_missing_partner().is_none()
    }

    /// Hint for which CPU should acquire the lock next to close any still-unobserved
    /// ordered pair `(a, b)` (`a != b`) without starving under round-robin TCG.
    pub fn next_missing_partner(&self) -> Option<usize> {
        use core::sync::atomic::Ordering::Relaxed;
        let n = self.online_cpus.load(Relaxed);
        if !self.has_last.load(Relaxed) || n < 2 {
            return None;
        }
        let from = self.last_cpu.load(Relaxed);
        for (b, cell) in self.pair_counts[from].iter().enumerate().take(n) {
            if b != from && cell.load(Relaxed) == 0 {
                return Some(b);
            }
        }
        for (a, row) in self.pair_counts.iter().enumerate().take(n) {
            for (b, cell) in row.iter().enumerate().take(n) {
                if a != b && cell.load(Relaxed) == 0 {
                    return Some(a);
                }
            }
        }
        None
    }

    /// Compute the bounded summary with zero raw timestamps.
    pub fn summary(
        &self,
        expected_cpus: usize,
        lock_acquires: u64,
        lock_contended: u64,
        lock_spins: u64,
    ) -> CrossCpuClockSummary {
        use core::sync::atomic::Ordering::Relaxed;
        let n = self.online_cpus.load(Relaxed);
        let per_cpu_min = if n == 0 {
            0
        } else {
            let mut m = u32::MAX;
            for slot in self.per_cpu_samples.iter().take(n) {
                let s = slot.load(Relaxed);
                if s < m {
                    m = s;
                }
            }
            m
        };
        let pairs_expected = n.saturating_mul(n.saturating_sub(1));
        let mut pairs_observed = 0usize;
        let mut min_pair_count = if pairs_expected > 0 { u32::MAX } else { 0 };
        let mut max_pair_count = 0u32;
        let mut first_missing_pair = None;
        for (a, row) in self.pair_counts.iter().enumerate().take(n) {
            for (b, cell) in row.iter().enumerate().take(n) {
                if a == b {
                    continue;
                }
                let cnt = cell.load(Relaxed);
                if cnt > 0 {
                    pairs_observed += 1;
                } else {
                    first_missing_pair.get_or_insert((a, b));
                }
                if cnt < min_pair_count {
                    min_pair_count = cnt;
                }
                if cnt > max_pair_count {
                    max_pair_count = cnt;
                }
            }
        }
        let first_backward_pair = self.has_first_backward.load(Relaxed).then(|| {
            (
                self.first_backward_from.load(Relaxed),
                self.first_backward_to.load(Relaxed),
            )
        });
        CrossCpuClockSummary {
            online_cpus: n,
            expected_cpus,
            samples_per_cpu_target: self.samples_per_cpu.load(Relaxed),
            total_samples: self.total_samples.load(Relaxed),
            per_cpu_min,
            pairs_observed,
            pairs_expected,
            min_pair_count,
            max_pair_count,
            backward_steps: self.backward_steps.load(Relaxed),
            unlocked_reads: self.unlocked_reads.load(Relaxed),
            wraps: self.wraps.load(Relaxed),
            first_backward_pair,
            first_missing_pair,
            lock_acquires,
            lock_contended,
            lock_spins,
        }
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    struct BrokenResetTimer {
        now: u64,
        fired: bool,
    }

    impl OneShot for BrokenResetTimer {
        fn now(&mut self) -> Result<u64, TimeError> {
            Ok(self.now)
        }

        fn fire(&mut self, wait_ns: u64) -> Result<Interrupt, TimeError> {
            if !self.fired {
                self.fired = true;
                let seen = self.now.saturating_add(wait_ns);
                self.now = seen;
                // Broken timer reports set_ns = 0 at huge uptime, which previously wrapped
                // `(u128::from(early) * 1_000_000).div_ceil(delay) as u64` modulo 2^64 to 384.
                Ok(Interrupt {
                    set_ns: 0,
                    seen_ns: seen,
                })
            } else {
                let seen = self.now.saturating_add(wait_ns);
                self.now = seen;
                Ok(Interrupt {
                    set_ns: seen,
                    seen_ns: seen,
                })
            }
        }
    }

    #[test]
    fn fire_deadlines_saturates_u128_early_ppm_instead_of_wrapping() {
        let mut hw = BrokenResetTimer {
            now: 18_446_744_073_708_552,
            fired: false,
        };
        let run = fire_deadlines(
            &mut hw,
            ClockSource::X86TscDeadline,
            Provenance::Simulated,
            [1_000],
        )
        .unwrap();
        assert_eq!(run.early_ppm, u64::MAX);
    }
}
