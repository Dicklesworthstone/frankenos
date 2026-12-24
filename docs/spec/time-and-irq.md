# Timers, clocks and interrupt context

## Scope

This specification fixes the `FRM.06` safe Frame contract for `Clock`, `DeadlineTimer`, `TimerWheel`, `IrqLine` and `IrqCx` (`fos-qoppz`, `fos-1kc`, `fos-dan`, `fos-qhr`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.2, 6.5, 6.6 and 8.10, `DEC-02` and `DEC-30`. First gate: `G1`.

* **Principal:** Kernel Frame (`fos-frame-api` safe calibration, deadline, wheel and `IrqCx` contracts; hardware register access isolated in `fos-frame-x86_64` and `fos-frame-aarch64`), called by Nucleus scheduler ([sched.md](sched.md)) and device drivers via MSI/MSI-X vectors.
* **Supported increment:** Provenance-tagged monotonic `Clock`, TSC-deadline vs calibrated LAPIC one-shot fallback (`CPUID.01H:ECX[24]` masked, calibrated against HPET / ACPI PM timer / paravirtual clock / AArch64 `CNTFRQ_EL0`, `fos-1kc`), per-CPU one-shot `DeadlineTimer` with masked already-due delivery firing **exactly once** on unmask (`fos-dan`), tickless idle with zero periodic ticks (§8.10), generation-checked O(1) timer cancellation and slack coalescing, MSI/MSI-X vector allocation (`0..=254`, reserving `0xff` broadcast, §6.5), and allocation-free/non-blocking `IrqCx`.
* **Exclusions:** Legacy PIC/IOAPIC IRQ routing (`DEC-30`), hardware reference-machine jitter certification (`LAB.12`, `G3`), and runtime firmware `GetTime` quarantine (`FRM.13`).

## Objects and transitions

1. **Calibrated clock (`MonotonicClock`, `ClockSource`, `Timestamp`).**
   * *Owner:* Frame time subsystem, shared read-only across CPUs with per-CPU monotonic watermarks.
   * *Precondition:* Calibration selects `X86TscDeadline` when `CPUID.01H:ECX[24]=1` and invariant TSC is present (validating any fallback calibration sample's `ref_hz` against HPET or ACPI PM when `cpuid_tsc_hz` is absent), selects `X86Paravirtual` when a hypervisor hides invariant TSC (`invariant_tsc=false`) and exposes a paravirtual clock (§6.5), falls back deterministically to `X86CalibratedLapicHpet` or `X86CalibratedLapicAcpiPm` when `CPUID.01H:ECX[24]=0` (`fos-1kc`), or `Arm64GenericTimer` (`CNTFRQ_EL0`) on aarch64. Rejects zero-frequency, uncalibrated, early, or out-of-tolerance reference clocks fail-closed via `compare_oneshot_to_reference`.
   * *Linearization point:* Each `sample(cpu, raw_ticks)` converts ticks via 128-bit arithmetic, enforces per-CPU and cross-CPU monotonic order, and emits a `Timestamp { ns, source, provenance }`.
   * *Terminal state:* Clock remains monotonic across the lifetime of the boot; backward raw jumps fail closed with `TimeError::ClockRegressed`.
   * Compare raw ticks before conversion, including changes smaller than a nanosecond. Refuse an unrepresentable timestamp or countdown. A refused sample leaves both watermarks unchanged.
   * A ppm limit is inclusive. Compare the exact elapsed reference ticks to the requested interval before truncating to nanoseconds. Round a nonzero fractional ppm up for reporting and admission. Round a hardware countdown up to whole ticks.
   * *Recovery path:* Uncalibrated or failed reference sources prevent timer bring-up before scheduling starts (`FOS_BOOT:timer ... fail`).
   * *Loaded programs (`fos-mgrdz`):* `LoadedStep::Clock` reads the clock on the boot CPU. On Arm it is the generic counter at `CNTFRQ_EL0`. On x86_64 it is KVM's clock if the guest took that route and the clock passed its check. Otherwise it is the ACPI PM timer, which wraps after 4.7 s at 24 bits, so `WrappingClock` extends it. The TSC only tells how often the timer wrapped between two readings, at the rate that both counted since the start, so no rate of it has to be trusted. A wrap is lost only if that rate errs by half a wrap (2.3 s) between two readings. The first hundredth of a second of readings sets the rate. If the timer or the TSC stands still then, or the loader found no PM timer in I/O space, there is no clock. A counter that goes back is refused (`reason=clock`).
   * *Cross-CPU monotonicity (`fos-i1e28`):* After secondary CPUs come online (`FOS_SMP:start`), every online CPU repeatedly acquires one dedicated leaf `IrqSpinLock` (`CLOCK_AUDIT_LOCK_ID`, [locking.md](locking.md)), reads its hardware counter (`lfence; rdtsc` on x86_64, `isb; cntpct_el0` on aarch64: without the barrier a processor may read the counter before it holds the lock, which emulation never shows, and neither read may be marked `nomem`), checks the wrap-aware reading against the published monotonic watermark (`CrossCpuClockAudit`), publishes its reading, and releases. CPUs stagger startup and pause mid-run so late-starting and post-idle interleavings occur across every ordered distinct pair `(a, b)` of online CPUs (`N * (N - 1)` pairs). Once a CPU has its fixed number of samples, it samples only when it is the one that can close a missing pair, and it decides that while it holds the lock (`CrossCpuClockAudit::wants`): a choice made before it waited for the lock may be out of date, and CPUs that act on such choices can keep a pair open until the probe gives up. Any backward step or missing pair fails (`FOS_CLOCK:cross_cpu ... fail`); raw timestamps are never printed, only bounded sample/pair/lock counts. Dedicated non-default test-only features `lab-clock-skew` (small negative offset on CPU 1) and `lab-clock-unlocked` (clock read outside the lock) verify both negative controls on live guests. `test_frm06_cross_cpu_e2e.py --kvm` runs the image on real processors, with the TSC-deadline and invariant-TSC bits each shown and hidden, and requires the timer route that the shown bits call for. On AMD processors `lfence` holds `rdtsc` back only while it is dispatch-serializing. The start does not check that yet.

   * A Linux process on the boot CPU (`fos-1sq19`) gets a turn in the
     loaded window. `LoadedStep::CpuClock` reads the same clock and the
     nanoseconds Frame has counted around transfers to user mode and back.
     Both span image changes. The kernel takes their differences for each
     turn and charges the elapsed time less the user time to the kernel
     work of that process. It stops the turn before swapping images or
     waiting for a wake, even when the same process wakes next. A backwards
     counter or more user time than elapsed time stops the run (`reason=clock`).
     This includes the cost of entering and leaving user mode in the user
     interval, synchronous work in calls in the kernel interval, and time
     the host takes away from the virtual CPU in whichever interval it falls.

2. **One-shot deadline timer (`DeadlineTimer`).**
   * *Owner:* Single CPU (paired with its `CpuRunQueue` in [sched.md](sched.md)).
   * *Precondition:* Calibrated clock frequency > 0; one-shot hardware countdown or deadline comparator programmed to earliest of wheel expiry, timeslice end, and timed-lane deadline (§8.10).
   * *Linearization point:* `arm(deadline_ns, now_ns)`:
     * If `deadline_ns > now_ns`: stores `armed_deadline_ns = Some(deadline_ns)`.
     * If `deadline_ns <= now_ns` (already due) and `irq_masked`: latches `pending_due_irq = true` and emits zero wakes until `set_masked(false, now_ns)` fires **exactly one** wake (`fos-dan`).
     * If `deadline_ns <= now_ns` and `!irq_masked`: fires immediately and disarms.
   * *Terminal state:* Idle CPU with `armed_deadline_ns == None && !pending_due_irq` programs no periodic tick.
   * *Recovery path:* Re-arming overwrites any prior pending deadline cleanly without leaking duplicate deliveries.
   * If unmask observes a time before the latched deadline, keep that deadline armed. It may wake once the clock reaches the deadline.
   * On the Arm boot CPU, validate the counter frequency before enabling the physical timer. Program the masked probe for at least 5 ms (minimum 1,000 ticks) and worker turns for at least 4 ms. Use the same frequency for both, reject a changed frequency before starting a turn, and keep each relative count within the positive signed 32-bit range. These checks cover programming and interrupt delivery only. They do not measure jitter or establish agreement between CPUs.
   * On both GIC versions, sample `CNTP_CTL_EL0` at the timer interrupt before disabling the timer. Count a wake only with ENABLE and ISTATUS set and IMASK clear. A matching interrupt ID alone cannot advance a worker. A bad status or counter overflow invalidates the boot attempt even if a later interrupt is valid. Deassert the timer and acknowledge the interrupt on failure too. Require exactly one delivery per arm. This checks the timer's own expiry signal at handler entry, without an independent clock.
   * *In the guests (`fos-5530c`):* after the `timer` stage and before any other processor starts, Frame arms 6, 2 and 4 ms, in that order, on its real one-shot timer (`fire_deadlines`). The `TimerWheel` says which is next. For each it programs the hardware, sees the interrupt pending while masked, reads the clock, and takes exactly one interrupt. An interrupt before its deadline wakes nobody: the timer is armed again for the rest, at most eight times per deadline. The `FOS_TIMER:deadlines` line gives each wake as `id:due:at` in nanoseconds from the start, the interrupts taken and `early_ppm`, how early the worst interrupt came as a share of the delay to its deadline. A busy host hands interrupts over late, which hides a timer that was set too early. So the time it was set to counts as well: the compare value on Arm, the programmed count at the measured rate on x86_64. More than `OQ-TIME-01` allows means that the timer's rate is wrong, and the line ends in `fail`. `tries` counts the runs: a rate that was measured can be corrected by an early interrupt, and then all three deadlines run once more, at most eight times. The boot goes on. `scripts/test_frm02_e2e.py`, `scripts/test_frm03_e2e.py` and `scripts/test_frm06_e2e.py` judge the line of every boot that reaches `ready` (`fos-n9k1f`), and it is the last run that must be right.
     * On x86_64 the guest's own CPUID picks the route (`MonotonicClock::route`, `fos-qoppz.1`), and the ACPI PM timer times every route. The x2APIC timer gets its rate from a short and a long probe, each the least of up to eight. The difference between them is free of the delay until an interrupt is seen. A single probe counts that delay, about 13 µs under KVM, as timer time, and its interrupts came up to 5,122 ppm early.
     * A busy host can delay all eight: in one of 40 boots of the same image on a Mac at load 230 the rate was 15 % too low. If the two probes are not late by the same, or by more than 100 µs, their difference says nothing, and the higher rate of the two alone is taken, which is never too high. No interrupt comes before its ticks are over, so each one gives an upper bound for the time of a tick, and Frame takes the best bound so far. A timer that is early at that rate too stays early in each run. What this cannot see: a single interrupt that comes early for another reason raises the rate, and later ones are then late, which no line judges. `tries` above 1 is the only trace of it.
     * With the invariant TSC hidden, KVM's clock is the time. A second line, `FOS_CLOCK:paravirt`, gives how far it and the PM timer went from before the calibration until after the last deadline. If they differ by more than `OQ-TIME-01` allows, the line ends in `fail` and the guest gives the clock back.
     * If no clock qualifies, the line says `reason=no_reference` and the guest powers off.
     * On Arm the generic timer is timed on the counter it compares with. This shows order, delivery and conversion, and nothing about the counter's own rate.
     * How late a wake comes is printed and not judged. That is jitter, and belongs to `LAB.12`.

3. **Generation-checked timer wheel (`TimerWheel`, `TimerToken`).**
   * *Owner:* Per-CPU timer queue (`#![no_std]`, zero heap allocations).
   * *Precondition:* Callers insert `(deadline_ns, slack_ns, payload)` and receive a linear-generation `TimerToken { slot, generation }`.
   * *Linearization point:* `cancel(token)` validates `generation` in O(1) and marks the slot inactive; `pop_due(now_ns)` returns expired timers in strictly non-decreasing deadline order (coalescing timers within `slack_ns` ONLY when `now_ns >= deadline_ns` — never early!).
   * *Terminal state:* Fired or cancelled entries never fire again; stale `TimerToken` cancellation fails closed with `TimeError::StaleTimerToken`.

4. **MSI/MSI-X vector and interrupt context (`IrqController`, `IrqLine`, `IrqCx`).**
   * *Owner:* Frame interrupt controller (`0..=254` assignable physical vectors; `0xff` permanently rejected as broadcast, §6.5).
   * *Precondition:* Handler closures take `&mut IrqCx<'_>` whose surface is restricted to `acknowledge()`, `mask_line()`, and bounded lock-free/alloc-free `enqueue_deferred(tag)`, and `IrqCx<'_>` is structurally `!Send` and `!Sync` (`PhantomData<*const ()>`, zero `unsafe`).
   * *Linearization point:* Interrupt delivery invokes the bound handler with `IrqCx`, increments per-vector `irq_seq`, records acknowledgement, and leaves deferred tags in the CPU-local bounded ring for post-IRQ draining.
   * *Terminal state:* Masked lines suppress re-delivery until explicitly unmasked; deferred ring overflow fails closed with `TimeError::DeferredQueueFull` without blocking or allocating.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `fos-frame-api::time` is `#![forbid(unsafe_code)]`; hardware MSR/LAPIC/GIC accesses live strictly inside ledgered `fos-frame-x86_64`/`fos-frame-aarch64` `hw.rs`. | `registry-check` (`GOV.02`). |
| `FOS-INV-08` | One-shot deadlines fire in order and never stall behind masked unmask transitions, guaranteeing bounded scheduler preemption turns. | `fos-1kc`, `fos-dan`, and [sched.md](sched.md) preemption tests. |
| No plan invariant (§6.5) | `IrqCx` exposes zero blocking, sleeping-lock, or heap-allocation methods and is `!Send`/`!Sync` (`docs/spec/locking.md` IRQ context discipline). | Rust `compile_fail` doctests + standalone `rustc` compile-fail controls in `scripts/test_frm06_e2e.py` + `TimeOracle` + allocation-free probe (`docs/spec/memory.md`). |

## Failures

* **Missing or uncalibrated reference clock (`fos-1kc`):** Masking both TSC-deadline and all trusted calibration references (HPET, ACPI PM, paravirtual, AArch64 `CNTFRQ_EL0`) fails closed with `TimeError::NoTrustedClockSource`.
* **Excessive calibration drift:** A reference calibration sample yielding zero ticks or drifting past configured tolerance fails closed with `TimeError::CalibrationDriftExceeded`.
* **Backward clock regression:** A raw counter moving backwards fails closed with `TimeError::ClockRegressed` rather than emitting non-monotonic timestamps.
* **Early firing or duplicate masked wake (`fos-dan`):** A seeded early fire (`fired_at_ns < deadline_ns`) or duplicate wake after unmasking is caught by `TimeOracle::verify` (`TimeOracleFault::EarlyTimerFire` / `TimeOracleFault::SpuriousMaskedDelivery`).
* **Broadcast vector or invalid MSI target:** Attempting to allocate vector `0xff` or an out-of-range vector fails closed with `TimeError::ReservedBroadcastVector` / `TimeError::InvalidVector`.

## Nerve interface

`FRM.06` is an internal Frame clock and interrupt mechanism with no external Nerve RPC surface.

* **Caller:** Kernel scheduler (`fos-nucleus-sched`), early boot bring-up (`fos-boot`), and device IRQ routing.
* **Rights & effects:** Kernel-internal (`R1` confined to CPU-local timer and deferred IRQ state).
* **Evidence & fields exposed:** Clock readings carry `Provenance::{Native, Hosted, Simulated}`; calibration diagnostics report `isa`, `source`, `cpuid_tsc_deadline`, `calibrated_hz`, and tolerance error — never secret entropy state or untrusted user payloads.

## Lab scenarios

1. **Masked TSC-deadline fallback and reference calibration (`fos-1kc`):** Mask `CPUID.01H:ECX[24] = 0`, calibrate the LAPIC one-shot timer against HPET and ACPI PM timer references, arm ordered one-shot deadlines, compare firing times against the independent reference clock within tolerance, verify AArch64 `CNTFRQ_EL0` route and paravirtual fallback, verify zero-reference refusal, and confirm `TimeOracle` catches a seeded early fire and a seeded backward clock jump.
2. **Masked already-due delivery and tickless idle (`fos-dan`):** Mask timer delivery, arm an already-due deadline (`deadline_ns <= now_ns`), advance time, verify **0** deliveries while masked, unmask and require **exact 1** wake, verify repeated unmasking/advancing produces **0** extra wakes, exercise O(1) generation cancellation and slack coalescing in `TimerWheel`, verify idle CPU requests no periodic tick (`next_hardware_deadline() == None`), and verify `IrqCx` enqueue/ack/mask runs with zero heap allocations inside `AllocProbe`.

## Open questions

* **`OQ-TIME-01` (default, owner: kernel):** Default calibration drift tolerance in parts per million (ppm) for simulated and QEMU timer lanes (`G1`). Default: `5_000` ppm (`0.5%`) for virtualized QEMU guests (`G1`), tightened independently for bare-metal `LAB.12` (`G3`).
