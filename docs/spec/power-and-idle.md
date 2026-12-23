# Shutdown, reboot, and low-power idle

## Scope

This specification fixes the `FRM.14` shutdown, reboot, and low-power idle contract (`fos-uf3v8`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.12, 8.10, 9.6, 30.1 and `DEC-02`, `OQ-62`. First gate: `G1`.

* **Principal:** the boot processor of the EFI image, after the `FOS_BOOT:ready` line. Every device is given back by then and every other processor is parked.
* **Supported increment:**
  * One idle phase of a requested length. The processor halts on the kernel's own root (§9.6) with a timer armed, and a wake that was cancelled too late to stop its interrupt does not end the phase.
  * Power-off and reset of the machine, by a method chosen from what the platform tables say.
  * `scripts/test_frm14_e2e.py`, which judges both guests from outside: QEMU's own events and the processor time of the QEMU process.
* **Exclusions:**
  * The scheduler's idle loop (§8.10) does not use this yet, and the boot image gives its processors no inbox, so the inbox recheck has a unit test and no Native evidence.
  * `MWAIT` stays off (`OQ-62`): nobody has measured the wake of a deeper state. `MwaitCaps::select_idle_method` is the rule for the day somebody has.
  * Sleep states and AML (`DRV.11`, G4). The value written for S5 is the one of QEMU's q35, and a reset register in memory or PCI configuration space is not used.
  * Bare-metal power measurements (§30.1).

## Objects and transitions

1. **Idle phase (`IdleController`, `rest`).**
   * *Owner:* the processor that rests.
   * *Precondition:* the root in use, read back from `CR3` or `TTBR0_EL1`, is `KERNEL_ONLY_ROOT`, and the inbox is empty.
   * *Linearization point:* `prepare_idle` checks both, gives the wake a generation and chooses the method. A wake counts only while its generation is the armed one.
   * *Terminal state:* `Active` again, with the time rested, the number of halts and the number of ignored wakes.
   * *Recovery path:* an interrupt that nobody asked for leads to another halt. After 1000 halts without the live wake the phase fails with `never_woke`, so a storm of interrupts cannot hold the machine.

   `HLT` runs in the shadow of `STI`, and `WFI` runs with IRQs masked, so an interrupt that comes just before the halt still ends it.

2. **End of the machine (`PowerCaps::plan`, `after_ready`).**
   * *Owner:* the boot processor, which does nothing else afterwards.
   * *Precondition:* the guest came to be ready. A guest that failed is never reset: it would fail again, for ever. It powers off.
   * *Method:* on `x86_64`, power-off through the PM1a control port and reset through the FADT's reset register if that is an I/O port, else through port `0xCF9`. On `aarch64`, PSCI `SYSTEM_OFF` and `SYSTEM_RESET` through `HVC`, if the platform description names that conduit.
   * *Terminal state:* the machine is off or starts again. Nothing in memory survives a reset, so the guest keeps no count of its resets.
   * *Recovery path:* if the machine goes on after the FADT's register, port `0xCF9` follows. If it goes on after the last method, the guest says so and powers off.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `fos-frame-api::power` forbids unsafe code. The five hardware sites are at the end of both `hw.rs` files. | `registry-check` and the unsafe ledger, `SITE-X86-080` and `-081`, `SITE-ARM-070` to `-072`. |
| `FOS-INV-27` | `prepare_idle` refuses every root but `KERNEL_ONLY_ROOT`. | `SafeRootNotInstalled` and `not_kernel_root` controls in `tests/frm14_power.rs`. |
| No plan invariant (§8.10) | Only the armed generation ends an idle phase. | `fos_uf3v8_a_cancelled_wake_never_ends_the_rest`; the `early` guest in the harness. |

## Failures

* **Foreign root or pending inbox:** the phase is refused before a timer is armed.
* **Dead clock, or no live wake after 1000 halts:** the phase fails with its reason. The guest still ends as asked, because it came to be ready.
* **Guest not ready:** no idle phase and no reset. The line says `not_quiesced`, and the machine powers off.
* **No PSCI conduit:** `no_method`. Nothing jumps to a conduit that nobody named.
* **A method without effect:** `went_on`, then the next method, then power-off.

## Nerve interface

There is no Nerve endpoint. The end of the machine is an `R3` effect, limited to the machine that the guest runs on.

`BOOT.CFG` on the boot volume carries three optional keys. Without them the guest powers off and prints no `FOS_POWER:` line.

| Key | Values | Meaning |
|---|---|---|
| `idle` | `1` to `60000` | Rest this many milliseconds once the guest is ready |
| `idle_defect` | `spin`, `early` | Seed a defect that the harness must catch. Refused without `idle` |
| `power` | `off`, `reset` | How to end |

An unknown value refuses the whole file, as for every other key. Each step prints one line, which carries the architecture and the attempt:

* `FOS_POWER:rest … asked_ms=N ok` before the first halt.
* `FOS_POWER:idle … method=halt idle_us=N halts=N ignored=N ok` after the live wake, or `reason=… fail`.
* `FOS_POWER:end … want=off|reset method=… ok` before the method is carried out. This is the plan: only an observer outside the machine sees the end. `reason=not_quiesced|no_method|went_on fail` reports a refusal or a machine that went on.

## Lab scenarios

1. **`tests/frm14_power.rs` (Simulated).** The state machine and its refusals; the whole sequence after `ready` on a simulated machine whose timer, root and power controls can fail: late and spurious interrupts, a storm, a foreign root, a dead clock, a register that does nothing, and a guest that failed.
2. **`scripts/test_frm14_e2e.py` (Native, QEMU q35 and virt).** Per architecture:

| Case | Passes when |
|---|---|
| `idle-off`, `idle-off-smp4` | While the guest rested, for as long as asked, QEMU used at most a tenth of one processor and at most a third of what a process got that spun beside it; one cancelled wake was ignored; QEMU reports a power-off by the guest and exits 0 |
| `reset-loop` | In one QEMU process the guest resets the machine four times, by its own reset according to QEMU's events, and each of the four boots comes to be ready |
| `neg-spin` | The harness refuses a guest that waits in a loop, by its processor time alone |
| `neg-early` | The harness refuses a guest that a cancelled wake woke |
| `neg-no-reset` | The harness refuses a guest that powers off where a reset was due |
| `neg-failed` | A guest that fails before `ready` with `power=reset` does not reset and powers off |

In every boot as many processors must start and do work as QEMU was given, by the guest's `FOS_TOPO:cpus`, `FOS_SMP:start`, `FOS_MM:smp` and `FOS_SCHED:smp` lines. The guest must acknowledge exactly the rest that `BOOT.CFG` on its disk asks for, once, after `ready` and before the rest is over. The harness replays two records that contradict this, a boot with one processor under `-smp 4` and another rest than the one asked for, and its judge must refuse both. The replays are `Static` evidence, not guest runs.

The limit on processor time is a harness threshold that tells rest from spinning. It is no performance claim. A missing image, QEMU or firmware gives exit 2: nothing ran. So does a host that gives the spinning process less than a twentieth of a processor: that case did not run.

## Open questions

* **`OQ-62` (resolved default, owner: kernel):** deeper idle states stay behind CPUID, firmware and policy checks, with `HLT` or `WFI` as the fallback. Every lane reports the method in use and the time rested.
