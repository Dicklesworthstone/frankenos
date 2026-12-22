# Shutdown, reboot, and low-power idle

## Scope

This specification fixes the `FRM.14` shutdown, reboot, and low-power idle contract (`fos-uf3v8`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.12, 8.10, 9.6, 30.1 and `DEC-02`, `OQ-62`. First gate: `G1`.

* **Principal:** Kernel Frame (`fos-frame-api::power`, `fos-frame-x86_64`, `fos-frame-aarch64`), invoked by the scheduler idle loop and system power manager after quiescing active work.
* **Supported increment:**
  * Pre-idle safety protocol (`IdleController`): installs the safe replacement translation context (`KERNEL_ONLY_ROOT`, §9.6), arms a generation-stamped wake deadline, rechecks the CPU inbox before halting, and handles cancellation of a pending wake while one vCPU idles without losing the next live wake event (`fos-uf3v8`).
  * Enumerated `MWAIT` substate admission with deterministic conservative fallback to `IdleMethod::PlainHalt` (`HLT` on `x86_64`, `WFI` on `aarch64`) when firmware, invariant timer behavior, measured wake bounds, or policy (`OQ-62`) do not authorize deeper states; reports actual idle residency and chosen method.
  * Platform power-off and reset planner (`PowerController`): selects `AcpiFadtReset` or explicit `LastResort` fallback on `x86_64` and `PsciSystemOff` / `PsciSystemReset` on `aarch64`, enforces quiesced-system preconditions before power transitions, and tracks bounded reboot-loop counts.
  * Dual-ISA QEMU E2E verifier (`scripts/test_frm14_e2e.py`) confirming clean QEMU exit on shutdown, a 3-iteration reboot loop on both `x86_64` and `aarch64`, bounded host CPU time on idle shutdown, and live-captured negative controls.
* **Exclusions:** ACPI AML bytecode deeper C-states / S-states (`DRV.11`, G4), bare-metal Intel/AMD boost-headroom ABBA campaigns (§30.1), and multi-CPU coordinated ACPI S3 suspend/resume.

## Objects and transitions

1. **Per-CPU idle state machine (`IdleController`, `IdleMethod`, `WakeToken`).**
   * *Owner:* Frame idle boundary (`fos-frame-api::power`).
   * *Precondition:* Caller must install `KERNEL_ONLY_ROOT` (`safe_root_installed == true`) and verify the CPU inbox is empty before entering halt/MWAIT.
   * *Linearization point:* `prepare_idle` validates `KERNEL_ONLY_ROOT`, arms a generation-stamped wake source, rechecks inbox emptiness, and selects `IdleMethod::Mwait(substate)` or conservative `IdleMethod::PlainHalt`. `cancel_pending_wake` retires a stale wake token while idle without waking early; `deliver_wake` transitions back to `Active` only on a live (non-cancelled) event or matching live generation.
   * *Terminal state:* CPU returns to `Active` with updated residency counters (`idle_entries`, `cancelled_wakes`, `live_wakes`, `halt_ticks`) and zero missed inbox deliveries.
   * *Recovery path:* Attempting idle without `KERNEL_ONLY_ROOT` fails with `PowerError::SafeRootNotInstalled`; finding a pending inbox item on recheck returns `PowerError::InboxNonEmpty` without halting; a cancelled wake leaves the CPU safely idle until the next live event arrives.

2. **Platform shutdown & reboot coordinator (`PowerController`, `ShutdownMethod`, `ResetMethod`).**
   * *Owner:* Kernel Frame power transition seam (`fos-frame-api::power`).
   * *Precondition:* System must be quiesced (`active_regions == 0`, `unflushed_writes == 0`); platform descriptor supplies either ACPI FADT reset/shutdown capability (`x86_64`) or validated PSCI conduit (`aarch64`).
   * *Linearization point:* `request_shutdown` / `request_reset` validates quiescence and selects the primary or fallback platform method (`AcpiFadtReset` vs `LastResort`, `PsciSystemOff` vs `PsciSystemReset`), recording the exact method for boot/exit markers.
   * *Terminal state:* Clean power-off exit (`PowerState::PoweredOff`) or bounded reboot cycle completion (`completed_reboots == target_reboots`).
   * *Recovery path:* Unquiesced requests fail closed with `PowerError::SystemNotQuiesced`; missing Arm PSCI conduit fails with `PowerError::UnsupportedPlatformMethod` without jumping to an invalid conduit.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `fos-frame-api::power` is `#![forbid(unsafe_code)]`, pure `#![no_std]`, zero external dependencies. | `registry-check` (`GOV.02`) and MIR unsafe gate (`GOV.09`). |
| No plan invariant (§8.10) | `IdleController` enforces inbox recheck before halting and generation-checked wake cancellation so no wake is silently lost and cancelled wakes do not spuriously terminate idle. | `fos_uf3v8_idle_cancel_wake_mwait_fallback_and_power_transitions` unit control. |
| `FOS-INV-27` | `IdleController::prepare_idle` refuses entry unless `KERNEL_ONLY_ROOT` (`RootId(0)`) is installed, preserving §9.6 idle TLB-shootdown safety. | `SafeRootNotInstalled` negative control in `tests/frm14_power.rs`. |

## Failures

* **Idle without safe root (`SafeRootNotInstalled`):** Refused immediately before arming wake or halting.
* **Concurrent inbox arrival before halt (`InboxNonEmpty`):** Caught by the mandatory pre-halt inbox recheck; CPU stays active and dispatches work immediately with zero lost wakeup.
* **Cancelled wake while idle (`fos-uf3v8`):** Stale/cancelled wake token delivery returns `WakeDelivery::IgnoredCancelled` and keeps the CPU idle until the next live event (`WakeDelivery::WokeLive`).
* **Unquiesced shutdown/reboot (`SystemNotQuiesced`) or missing PSCI conduit (`UnsupportedPlatformMethod`):** Refused fail-closed before touching power hardware.
* **QEMU hang / incomplete reboot loop (`scripts/test_frm14_e2e.py`):** Timeout or exit code mismatch fails the E2E run immediately; missing EFI binaries yield strict Doctrine C5 exit `2` (`did_not_run`).

## Nerve interface

`FRM.14` is an internal Frame power/idle mechanism with no external Nerve RPC endpoint.

* **Caller:** Scheduler idle loop (`fos-nucleus-sched`), Frame bring-up (`fos-boot`), and `scripts/test_frm14_e2e.py`.
* **Rights & effects:** Kernel-internal (`R0` residency/method query; `R1` bounded idle-state transition; `R3` platform power-off/reset execution in ledgered `hw.rs`).
* **Evidence & fields exposed:** Machine-readable JSONL events carry `run_id`, `attempt`, `case_id`, `step`, `embedding`, `isa`, `idle_method`, `reset_method`, `reboot_iterations`, `host_cpu_ms`, `expected`, `observed`, and `first_divergence`.

## Lab scenarios

1. **`fos-uf3v8` (Idle cancel-wake, MWAIT fallback & power transitions in `tests/frm14_power.rs`):** Refuse idle without `KERNEL_ONLY_ROOT` and when inbox is non-empty; enter idle with a pending timer wake, cancel that pending wake while idle, verify delivering the cancelled token keeps the CPU idle (`IgnoredCancelled`), then deliver a fresh live wake event and verify clean wakeup (`WokeLive`) and exact residency accounting; verify `MWAIT` falls back to `PlainHalt` whenever any eligibility gate fails (`OQ-62`); verify x86_64 FADT reset vs `LastResort` and aarch64 PSCI `SYSTEM_OFF` / `SYSTEM_RESET` + unquiesced refusal.
2. **`scripts/test_frm14_e2e.py` (Dual-ISA QEMU shutdown, 3-step reboot loop & idle host-CPU check):** Run live `x86_64` (`q35`) and `aarch64` (`virt`) QEMU boots confirming clean QEMU exit with `FOS_BOOT:ready ... idle=1 ok`, complete a 3-iteration reboot loop on both architectures, verify host CPU time stays within the declared harness bound, and verify live-captured negative controls (hung/non-zero exit, missing `idle=1`, short reboot loop, and missing-EFI subprocess exit 2).

## Open questions

* **`OQ-62` (resolved default, owner: kernel):** Keep static deeper idle states behind explicit CPUID/firmware/policy checks with `PlainHalt` (`HLT`/`WFI`) as the deterministic conservative fallback; deeper AML states wait for `DRV.11` at G4, and lanes always report actual idle method and residency.
