# Component context retirement and separate user unwinding

## Scope

This specification fixes the `FRM.16` component stack-pivot, safe context retirement, and separate user-only unwinding contract (`fos-odegf`: `fos-3ujm`, `fos-c288`, `fos-yo9a`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.5, 7.9, 17.5 and `DEC-02`, `DEC-32`. First gate: `G1`.

* **Principal:** Kernel Frame (`fos-frame-api::unwind`) owns allocation-free component context retirement and bounded stack transitions. The compact user walker belongs to `crates/sys/fos-frame-unwind` (§6.5). Only user runtimes and verification harnesses may link it. No kernel crate may depend on it.
* **Supported increment:**
  * Two-way component stack and address-space pivot (`ComponentPivot`, `ComponentStackPool`) enforcing zero held core locks on entry, bounded nesting depth and stack margin checks before either pivot, NMI-visible transition phases, `core_depth` elevation only after pivoting to the bounded kernel stack, and `(instance_id, prev_core_depth, core_continuation, saved_root, stack_id, generation)` frames (`fos-3ujm`).
  * Allocation-free abandonment at every ownership-change transition point: atomically marks the instance `Faulted`, denies further entry, retires every core-owned hold on the thread hold list at most once, skips retired component activations back to `core_continuation`, forbids a retired component stack from returning (`RetiredStackCannotReturn`), and forbids reusing a stack while any reference remains (`StackStillReferenced`).
  * Pure safe `#![no_std]` user-only unwind table parser and walker (`UserUnwindTable`, `UserUnwinder`) validating bounded frame descriptors, rejecting corrupt/truncated/overlapping/cyclic tables fail-closed before running any destructor, unwinding through multiple user frames with exact destructor counts, stopping cleanly at a `ProtectedBoundary` without privileged unwinding, and aborting immediately on double panic (`fos-c288`).
  * Integrated dual-ISA E2E verifier (`scripts/test_frm16_e2e.py`, `fos-yo9a`) joining `fos-3ujm`, `fos-c288`, zero-kernel-unwind dependency verification, and live dual-ISA QEMU guard-stack and user-retirement markers.
* **Exclusions:** Hardware CET shadow-stack (`SHSTK`) / Arm `PAC` assembly instruction emission on bare metal, the Rust panic runtime ports (`RTM.02`, `RTM.08`), platform signal delivery and general DWARF interpretation. The compact walker consumes caller-supplied frame records. Running its tests in a host process gives no evidence of panic delivery in a guest.

## Objects and transitions

1. **Component stack pool (`ComponentStackPool`, `StackHandle`).**
   * *Owner:* Kernel Frame (`fos-frame-api::unwind`).
   * *Precondition:* Fixed-capacity stack pool with generation-stamped slots; a stack slot moves `Free -> Active { instance_id, generation, ref_count >= 1 } -> RetiredWaitingRendezvous { ref_count > 0 } -> Free` (only after `ref_count == 0` and scrubbing).
   * *Linearization point:* `acquire` advances the slot generation and records the instance and its generation. Only one activation may use that stack. A sibling pin is a separate, single-use reference. Retirement denies both new pins and execution. The owner reclaims only a retired, detached stack after the last sibling has released its pin and the backing storage has been scrubbed. Failed scrubbing leaves the slot unavailable.
   * *Terminal state:* All retired component stacks drained to `Free` with zero leaked holds and monotonically advancing generations. A successful instance-wide drain closes admission for that generation before the first release. Repeating the drain releases nothing. A clean close remains distinct from a fault. A new generation waits for the last scrub. A failed rendezvous leaves a clean instance open.
   * *Recovery path:* Attempting to resume a retired stack returns `ComponentError::RetiredStackCannotReturn`; attempting to reuse a stack with `ref_count > 0` returns `ComponentError::StackStillReferenced`.

2. **Component boundary pivot (`ComponentPivot`, `TransitionPhase`, `CoreHoldLedger`).**
   * *Owner:* Per-thread Frame activation coordinator (`fos-frame-api::unwind`).
   * *Precondition:* Core holds zero locks (`held_core_locks == 0`), is outside interrupt context (`in_interrupt == false`), and has sufficient stack margin and nesting headroom (`depth < MAX_COMPONENT_DEPTH`).
   * *Linearization point:* From `CoreIdle` or a protected callback, enter through `EnteringComponent` into `InComponent`. A callback crosses `PivotingToCore -> InCoreCall -> ReturningToComponent -> InComponent`. Raise `core_depth` only on the bounded kernel stack. Check a deferred stop before admitting a nested call and before either return to component code. Validate owner, generation and stack before removing a continuation. A fault of A inside A → B → A retires both A stacks, preserves B and stops the outer A at its protected return. Faulting B must never revive A. A core hold is unique within its instance generation.
   * *Terminal state:* Either clean return to `core_continuation` with `core_depth == 0`, or bounded allocation-free abandonment (`AbandonmentReport`) fencing the instance and returning to `core_continuation` without executing component instructions. The stack pool owns the hold ledger. It quarantines partial and complete holds until all activations have detached and all siblings have acknowledged the stop, then releases each identity once. No stack with outstanding holds may be reclaimed. An absent acknowledgment keeps storage charged.
   * *Recovery path:* Interrupt/NMI injected at any ownership change while `core_depth == 0` abandons cleanly; an interrupt while `core_depth > 0` defers component stop until the protected transition completes without walking a mutating hold list.

3. **User unwind table & walker (`UserUnwindTable`, `UserUnwinder`).**
   * *Owner:* User-mode runtime caller (never invoked in kernel privileged context).
   * *Precondition:* The caller supplies the compact little-endian table (magic `0x554E_5731`, 1–32 entries) and an immutable capture of at most 32 frames, innermost first. The 24-byte entries contain sorted disjoint half-open PC ranges, a positive eight-byte-aligned CFA offset, a destructor ID, a kind and a zero reserved byte. ID zero means no destructor.
   * *Linearization point:* Validate the entire table, then validate the captured user prefix before invoking any destructor. Each frame has a mapped PC and an eight-byte-aligned stack pointer. A user frame's canonical frame address is its stack pointer plus its CFA offset with checked arithmetic. When a caller is present, its stack pointer must equal that address. A boundary is a stopping record. Never compute a caller address for it, execute its destructor or inspect the records beyond it.
   * *Effects:* Visit each validated user frame once in capture order. Repeated PCs are permitted for recursion. Stop immediately if a destructor reports a second panic. A privileged request fails before any lookup or callback. The package dependency check keeps the walker out of the kernel independently of this refusal.
   * *Terminal state:* `StoppedAtProtectedBoundary { unwound_frames, destructors_run }`, `StoppedAtRoot`, or `AbortedDoublePanic`.
   * *Recovery path:* A malformed table, missing user PC, overflowing or inconsistent CFA, cycle or excessive capture length returns a typed `UnwindError` with zero destructor calls.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `fos-frame-api::unwind` is `#![forbid(unsafe_code)]`, pure `#![no_std]`, zero external dependencies. | `registry-check` (`GOV.02`) and MIR unsafe gate (`GOV.09`). |
| `FOS-INV-08` | `ComponentPivot` refuses entry from interrupt context or with held core locks and enforces bounded stack margin and nesting limits before every pivot; `UserUnwinder` never crosses a `ProtectedBoundary` into privileged frames. | Phase-by-phase NMI/fault injection controls (`fos-3ujm`) and protected-boundary unwind tests (`fos-c288`). |
| `FOS-INV-48` | Every external hold in `CoreHoldLedger` is retired at most once during allocation-free abandonment; retired component stacks cannot return and cannot be reused while `ref_count > 0`. | `fos_3ujm_interrupt_stack_pivot_at_every_ownership_change` and repeated abandonment census checks verifying zero leaks and zero double-releases. |

## Failures

* **Entry with held core lock, interrupt context, or insufficient stack margin (`fos-3ujm`):** Refused before any pivot (`CoreLockHeld`, `InterruptContextForbidden`, `InsufficientStackMargin`, `MaxNestingExceeded`) with zero state mutation.
* **Fault or NMI at each ownership change (`fos-3ujm`):** At `core_depth == 0` triggers allocation-free abandonment, retiring every hold once and marking the stack retired; at `core_depth > 0` records `pending_stop` and completes abandonment cleanly at the protected return boundary before resuming component code.
* **Retired stack return or referenced stack reuse (`fos-3ujm`):** `resume_component` on a retired stack returns `RetiredStackCannotReturn`. `try_reuse_slot` refuses an owned slot with `StackStillReferenced`. A failed return preserves the frame for fault handling.
* **Corrupt user unwind table or double panic (`fos-c288`):** Truncated bytes, bad magic, unsorted or overlapping PC ranges, cyclic links and invalid CFA arithmetic fail before any destructor executes. A second panic returns `UnwindOutcome::AbortedDoublePanic` immediately.

## Nerve interface

`FRM.16` is an internal Frame activation-retirement and user-unwinding contract with no external Nerve RPC surface.

* **Caller:** Kernel Frame/Nucleus component boundaries (`fos-boot`, future Graft confined components) and user runtimes (`RTM.02`, `RTM.08`).
* **Rights & effects:** Kernel-internal activation transitions (`R0` inspection; `R1` bounded in-memory stack/hold retirement). User unwinding executes strictly unprivileged (`R1` confined to caller thread).
* **Evidence & fields exposed:** Machine-readable JSONL events from `scripts/test_frm16_e2e.py` carry `run_id`, `attempt`, `case_id`, `step`, `embedding`, `isa`, `expected`, `observed`, `first_divergence`, and redacted replay commands. Keep raw stack bytes and secrets out of logs.

## Lab scenarios

1. **`fos-3ujm` (Stack pivot interruption & retired-stack safety):** Inject an interrupt/abandonment at EVERY ownership-change phase (`EnteringComponent`, `InComponent`, `PivotingToCore`, `InCoreCall`, `ReturningToComponent`). Verify (a) `core_depth > 0` defers stop until transition exit without corrupting the hold list, (b) every core hold is retired exactly once with zero allocations, (c) attempting to return through a retired component stack fails with `RetiredStackCannotReturn`, (d) attempting to reuse the stack while a sibling reference remains (`ref_count > 0`) fails with `StackStillReferenced`, and (e) releasing the final sibling reference allows clean scrub and reuse with an incremented generation.
   Under `fos-lab`, pause a second CPU holding a stack pin. On a stop, compare the actual continuation, retired hold identities, outstanding references and surviving instance against independent expectations. Inject a wrong continuation, a duplicate release paired with a leaked hold, a lost stop and premature reuse. Require the first wrong transition to be identified. A normal callback must resume the component once.

   On both QEMU guests the restricted view may map only the entry and fault code, indispensable exception state, bounded transfer state and the component's own pages. On aarch64 `TCR_EL1.EPD1` is set for as long as the view is there, so the entry part of `EntryPart` (`docs/spec/trap-and-user.md`) is not in it. Verify the stack and active root on both sides of a genuine callback. The fault path must work even with the component stack pointer in its guard. Prime a core-private sentinel, require a translation fault from the component, then check the sentinel and continue in core. Interrupt each of the five ownership phases and repeat with a new generation. Never log addresses, stack bytes or protected register values.

   On Arm keep the boot caller on SP_EL1 with a fixed frame. Use SP_EL0 at EL1 for the bounded core trial and the isolated stack in turn. The current-EL exception vector must capture the interrupted SP_EL0 in a register and select a dedicated landing page before its first stack access. Never dereference the boot stack in the isolated view. Restore both banked stack pointers, the translation root, interrupt masks and exception vectors on return. Keep the direct call to the trial visible to the EFI stack checker.

   The first native caller is the boot processor before timer and secondary startup. Its fixed integer component receives one word bound to the boot attempt. It saves the word on its own stack and its seven-bit left rotation in its arena. Core checks the callback argument against that rotation and returns its complement. The isolated continuation must consume the saved stack and arena values to finish. A second instance may fault during the callback. Core must catch that fault on the inner boundary and resume the untouched outer caller. With the same translation tag, probe the previous arena after switching instances. Deny the previous arena, a core-only page and the guard individually. Record the observed fault phase, disposition, callback and return counts, release identities, scrub and new generation on each attempt. A synchronous breakpoint exercises an ownership cut. It carries no evidence about asynchronous watchdog delivery or unsupported shadow-stack features.

2. **`fos-c288` (User unwinding without a privileged unwinder):** Parse a valid binary user unwind table with two user frames above a `ProtectedBoundary` frame; unwind cleanly through both user frames, verify `unwound_frames == 2`, `destructors_run == 2`, and termination AT the protected boundary without touching privileged frames; verify corrupt-table refusal (zero destructors run) across bad magic, truncated table, overlapping PC range, and cyclic frame; verify double-panic abort stops immediately.
3. **`fos-yo9a` (Integrated dual-ISA E2E verifier `scripts/test_frm16_e2e.py`):** Run each named component and user unwind test and require its exact successful libtest result. Require a separate two-CPU lab execution. Verify `fos-boot` has zero dependency on privileged unwinding crates. Boot both `x86_64` and `aarch64` QEMU guests, requiring the component observations above, unmapped fault/guard stacks (`guards=2`, `stack_mapped=1`) and clean user context retirement (`user=1`, `isolated=1`, `retired=1`) across fresh-attempt repeats. Include live-captured negative controls and a missing-EFI subprocess exit-2 check. Missing executables, timeouts and zero executed cases receive no credit. Preserve the original redacted observations and keep unit, lab and guest verdicts distinct.

   Exercise the same x86_64 image with SMAP masked and the same Arm image
   on a Cortex-A53 without PAN. Each must validate the signed input, refuse
   at handoff for exactly the absent feature and leave its disk unchanged.
   Between loader success and refusal require the configured machine's
   topology and, on x86_64, the preceding MADT, FADT and HPET reports.
   No component crossing, processor startup or user execution is permitted
   after refusal. Bind the machine, CPU, input image and ordered trace to
   the attempt. A missing binary or a timeout cannot erase a failure
   already observed in another case or earlier in the same test process.
   Keep private input paths out of prerequisite diagnostics.

For each FRM.02 and FRM.03 landing observation, retain the interleaved
`FOS_BOOT` and `FOS_COMPONENT` lines in capture order. Check the attempt,
architecture and integer result again during offline replay. A refusal
before trap setup must contain no component crossing. A guest that passes
trap setup must contain all nine crossings in order immediately before
timer setup. A later timeout cannot hide a completed contradiction.

## Open questions

* **`OQ-UNWIND-01` (default, owner: kernel):** Whether `RTM.02`/`RTM.08` add full DWARF `.eh_frame` CIE/FDE bytecode alongside the compact table. G1 uses the default bounded fixed-record format in safe `#![no_std]` Rust. The separate user crate lets the kernel build with `panic = "abort"` and zero unwind dependencies.
