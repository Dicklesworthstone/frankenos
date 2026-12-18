# fos-reference

The lab owns this single-threaded, std-only model of [object lifetimes](../../../docs/spec/nucleus-objects.md). It accepts a trusted driver's operations on an in-memory world. No real grants, host I/O, native service, unsafe boundary, shared decision code or persistent state. The caller pays for model memory. Start a fresh world to replay.

Each step either updates the simulation or reports a typed refusal without mutation. Cancellation fences admission, permits rollback and requires explicit drain and retirement. Audit grant conservation, handle generations, ownership and terminal decisions under FOS-INV-02 through -07. Deterministic observations support comparison, never evidence of a kernel execution.

The trusted driver supplies cost and CPU grants, priority ceilings and absolute logical deadlines. Sample virtual time with `AdvanceTo` before work at each tick. Due regions enter Closing before a same-tick commit. A timed drain has one pending member and its own absolute cutoff. Sampling that cutoff fences unfinished cleanup before a same-tick abort.

Under §7.5, carve I/O bytes, I/O operations, network bytes and audit-record bytes with the other grants. All four default to zero. `Charge` and `ChargeGuest` account for a single driver-supplied vector against the open home or the current guest scope respectively. Apply the Fail policy to each counter. A shortfall in any counter refuses the entire charge. The model simulates accounting only, with no device or network operation. There is no escrow for these counters. On retirement return the unused amounts once and add cumulative spend to the parent's spend. Retain the historical grant and spend on the tombstone.

`Model::with_budget` and `Model::with_funded_close` reject a root memory guarantee above its limit. Children carve guarantees and inherit the tighter limit. Each home object and each owned entry uses one normalized unit until retirement. Check a transfer against both owners and every shared ancestor in one step. The [memory rules](../../../docs/spec/nucleus-objects.md#memory-guarantees-and-limits-75-dec-51) specify the Fail policy and the scope of these charges.

`CarveWithGrace` withholds part of the CPU grant from ordinary work for user cleanup. Use `DrainUntil` and charge each cleanup slice with `SpendCleanup`. Zero grace fences on drain entry. Consuming the final unit fences immediately. The driver may signal CPU exhaustion directly only for scenarios without metered grace. The model cannot force the member out or certify FOS-INV-08.

In a timed drain, `FinishCleanup` requests a clean finish and can return Busy. `ExitMember` observes actual user exit. It returns the number of live permits abandoned and refunds each one exactly once. Each leaked permit retains its kind, sole member, charged region and amount on the original ticket. Every leak fails the lab run under FOS-INV-06. This model covers one member per region and no kernel-owned obligations.

`Model::with_funded_close` reserves CPU inside each grant for fixed teardown and every live object, entry and permit under the [funded close rules](../../../docs/spec/nucleus-objects.md#funded-close-75). Refuse admission atomically if either cost or CPU would be short. Return unused protection on ordinary settlement and charge actual simulated teardown once. User grace remains separate.

In that profile the driver may also report preauthorized guest scopes. Each active frame reserves one unit from the entered region and prevents both endpoints from finalizing. Only the current frame can spend CPU or leave. Home exit retires outbound frames without discharging inbound guests. This exercises the kernel-profile guest distinction in §7.11 without implementing IPC authorization or forced detachment.

During a timed drain the local member can finish before the last visiting guest. `GuestsUntil` retains the deadline while fencing local cleanup. Return or home exit before the cutoff completes the wait when the last guest leaves. Expiry with guests present survives every later departure.

`QueueService` requires the funded profile. Reserve one protected CPU unit from the open member at home or from the current guest's entered region before exposing a pending turn (§7.5). The lab scheduler holds this zero-cost ticket. Its identity and payer survive cancellation and member exit. A user permit cannot retire it. The liable account cannot finalize while the ticket is pending. `FinishService` returns the unit exactly once on completion, including a typed refusal. `Retired` describes scheduler cleanup and says nothing about the effect. `AbandonService` spends the reserved unit and records a terminal `Leaked` fault. Neither operation grants permission to dispatch.

`kernel_profile` (`src/kernel_profile.rs`) encodes all eight plan §7.11 divergences registered in `registries/divergences.toml` (`DIV-ASY-01`..`DIV-ASY-08`, tested 1:1 in `tests/divergences.rs`) using only `std` maps and integers with zero Nucleus imports: forced finalization at trap boundaries (`force_finalize_at_trap`), user fault `Outcome::Panicked` and component-boundary panic containment (`fault_user_thread`, `kernel_panic_at`), ordering-attribute `Budget::meet_attributes` plus cross-call `donate_priority`, counted guest scopes, resource-dimension vector plus preemptive `Timeslice`, coarse `Cx` `EffectMask` paired with per-object handles (`authorize_handle_op`), `IrqCx` deferred-event enqueueing only, and bounded synchronous kernel finalizers during `Finalizing` separated from user cleanup during `Draining`.

## Contract metadata

- **Package:** `fos-reference`
- **Purpose:** Independent, executable sequential specification model of the Nucleus object, capability handle, rights attenuation, revocation, funded region tree, obligation linearity, and budget conservation semantics (`NUC.01`, `NUC.02`, `LAB.11`).
- **Layer:** lab
- **Principal:** Caller-owned reference model library (consumed by `fos-lab`, `fos-oracle-readiness`, and `fos-refine`; never imported by Nucleus or Frame production crates).
- **Provided Interfaces:** `Model`, region/object/handle/obligation/budget transition APIs, `Budget::meet_attributes`, `kernel_profile` (`KernelProfile`, `Outcome`, `ContainmentResult`, `ForcedFinalizeRecord`, `CallId`, `Timeslice`, `TimesliceStep`, `EffectMask`, `Cx`, `IrqCx`, `IrqEvent`, `KernelFinalizer`), and census inspection methods (`src/lib.rs`, `src/kernel_profile.rs`).
- **Consumed Interfaces:** none (root workspace `std`-only crate, zero external crates).
- **Grants:** none (caller-supplied — pure in-memory reference state machine with zero I/O, clock, or OS authority).
- **Effects:** R0 (census and state inspection), R1 (pure in-memory state transitions with atomic rollback on refusal).
- **Payer:** Host operator / caller harness memory and CPU budget.
- **Limits:** Bounded slot generations retiring permanently before wrap, checked arithmetic preventing `u64` wrap on carve/debit/credit, finite per-region budgets.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02` (`src/lib.rs` — rights never grow), `FOS-INV-03` (`src/lib.rs` — retired slot generations and revoked objects permanently refused), `FOS-INV-04` (`src/lib.rs` — quiescence at `Closed`), `FOS-INV-05` (`src/lib.rs` — single region-tree ownership), `FOS-INV-06` (`src/lib.rs` — linear obligations block close even at zero cost), `FOS-INV-07` (`src/lib.rs` — exact hierarchical budget conservation).
- **Refusal:** Fails closed on shortfall, rights violation, stale generation, expired deadline, or premature close without mutating any state or counter.
- **Cancellation:** Models cooperative cancel/drain/finalize cutoffs, protected cleanup budgets, and guest departure fencing deterministically.
- **Recovery:** Ephemeral in-memory reference model reconstructed cleanly per test or differential run.
- **Evidence Class:** Static, Simulated
- **Determinism:** Fully deterministic pure sequential state machine.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Reference specification model only; never ships in kernel or service images and never proves concurrent hardware memory ordering.
