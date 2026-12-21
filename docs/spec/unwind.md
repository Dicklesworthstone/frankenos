# Component context retirement and separate user unwinding

## Scope

This specification fixes the `FRM.16` component stack-pivot, safe context retirement, and separate user-only unwinding contract (`fos-odegf`: `fos-3ujm`, `fos-c288`, `fos-yo9a`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.5, 7.9, 17.5 and `DEC-02`, `DEC-06`. First gate: `G1`.

* **Principal:** Kernel Frame (`fos-frame-api::unwind`) for allocation-free component context retirement and bounded stack-pivot state tracking, and separate user-mode runtimes (`RTM.02`, `RTM.08`, future standalone `fos-frame-unwind` extraction) for DWARF/compact user-table unwinding. The kernel never links a privileged unwinder.
* **Supported increment:**
  * Two-way component stack and address-space pivot (`ComponentPivot`, `ComponentStackPool`) enforcing zero held core locks on entry, bounded nesting depth and stack margin checks before either pivot, NMI-visible transition phases, `core_depth` elevation only after pivoting to the bounded kernel stack, and `(instance_id, prev_core_depth, core_continuation, saved_root, stack_id, generation)` frames (`fos-3ujm`).
  * Allocation-free abandonment at every ownership-change transition point: atomically marks the instance `Faulted`, denies further entry, retires every core-owned hold on the thread hold list at most once, skips retired component activations back to `core_continuation`, forbids a retired component stack from returning (`RetiredStackCannotReturn`), and forbids reusing a stack while any reference remains (`StackStillReferenced`).
  * Pure safe `#![no_std]` user-only unwind table parser and walker (`UserUnwindTable`, `UserUnwinder`) validating bounded frame descriptors, rejecting corrupt/truncated/overlapping/cyclic tables fail-closed before running any destructor, unwinding through multiple user frames with exact destructor counts, stopping cleanly at a `ProtectedBoundary` without privileged unwinding, and aborting immediately on double panic (`fos-c288`).
  * Integrated dual-ISA E2E verifier (`scripts/test_frm16_e2e.py`, `fos-yo9a`) joining `fos-3ujm`, `fos-c288`, zero-kernel-unwind dependency verification, and live dual-ISA QEMU guard-stack and user-retirement markers.
* **Exclusions:** Hardware CET shadow-stack (`SHSTK`) / Arm `PAC` assembly instruction emission on bare metal (tracked separately on arch `hw.rs`), and extraction of the user-mode unwinder into a standalone `fos-frame-unwind` crate for `RTM.02`/`RTM.08` user runtimes.

## Objects and transitions

1. **Component stack pool (`ComponentStackPool`, `StackLease`).**
   * *Owner:* Kernel Frame (`fos-frame-api::unwind`).
   * *Precondition:* Fixed-capacity stack pool with generation-stamped slots; a stack slot moves `Free -> Active { instance_id, generation, ref_count >= 1 } -> RetiredWaitingRendezvous { ref_count > 0 } -> Free` (only after `ref_count == 0` and scrubbing).
   * *Linearization point:* `acquire_stack` increments generation and sets `ref_count = 1`; `retire_stack` marks `retired = true` immediately so no resume can return into it; `release_stack_ref` decrements `ref_count` and frees/scrubs the slot only when `retired && ref_count == 0`.
   * *Terminal state:* All retired component stacks drained to `Free` with zero leaked holds and monotonically advancing generations.
   * *Recovery path:* Attempting to resume a retired stack returns `ComponentError::RetiredStackCannotReturn`; attempting to reuse a stack with `ref_count > 0` returns `ComponentError::StackStillReferenced`.

2. **Component boundary pivot (`ComponentPivot`, `TransitionPhase`, `CoreHoldLedger`).**
   * *Owner:* Per-thread Frame activation coordinator (`fos-frame-api::unwind`).
   * *Precondition:* Core holds zero locks (`held_core_locks == 0`), is outside interrupt context (`in_interrupt == false`), and has sufficient stack margin and nesting headroom (`depth < MAX_COMPONENT_DEPTH`).
   * *Linearization point:* Transition phases `CoreIdle -> EnteringComponent -> InComponent -> PivotingToCore -> InCoreCall -> ReturningToComponent -> CoreIdle`. `core_depth` rises only after the pivot to the bounded kernel stack completes and drops before rechecking `faulted` and `instance_gen`.
   * *Terminal state:* Either clean return to `core_continuation` with `core_depth == 0`, or bounded allocation-free abandonment (`AbandonmentReport`) retiring every core hold exactly once and returning to `core_continuation` without executing component instructions.
   * *Recovery path:* Interrupt/NMI injected at any ownership change while `core_depth == 0` abandons cleanly; an interrupt while `core_depth > 0` defers component stop until the protected transition completes without walking a mutating hold list.

3. **User unwind table & walker (`UserUnwindTable`, `UserUnwinder`).**
   * *Owner:* User-mode runtime caller (never invoked in kernel privileged context).
   * *Precondition:* Caller supplies a bounded binary unwind table (`MAGIC = 0x554E_5731`, sorted non-overlapping PC ranges, valid CFA/return offsets, acyclic parent links) and an initial user call chain.
   * *Linearization point:* `UserUnwindTable::parse` validates every header and entry before returning a parsed table; `UserUnwinder::unwind` walks frames one by one, running each user frame's destructor once and terminating immediately upon reaching `FrameKind::ProtectedBoundary` or a double panic.
   * *Terminal state:* `StoppedAtProtectedBoundary { unwound_frames, destructors_run }`, `StoppedAtRoot`, or `AbortedDoublePanic`.
   * *Recovery path:* Corrupt table input returns `Err(UnwindError::CorruptTable)` with zero destructors invoked; double panic aborts immediately without touching further frames.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `fos-frame-api::unwind` is `#![forbid(unsafe_code)]`, pure `#![no_std]`, zero external dependencies. | `registry-check` (`GOV.02`) and MIR unsafe gate (`GOV.09`). |
| `FOS-INV-08` | `ComponentPivot` refuses entry from interrupt context or with held core locks and enforces bounded stack margin and nesting limits before every pivot; `UserUnwinder` never crosses a `ProtectedBoundary` into privileged frames. | Phase-by-phase NMI/fault injection controls (`fos-3ujm`) and protected-boundary unwind tests (`fos-c288`). |
| `FOS-INV-48` | Every external hold in `CoreHoldLedger` is retired at most once during allocation-free abandonment; retired component stacks cannot return and cannot be reused while `ref_count > 0`. | `fos_3ujm_interrupt_stack_pivot_at_every_ownership_change` and repeated abandonment census checks verifying zero leaks and zero double-releases. |

## Failures

* **Entry with held core lock, interrupt context, or insufficient stack margin (`fos-3ujm`):** Refused before any pivot (`CoreLockHeld`, `InterruptContextForbidden`, `InsufficientStackMargin`, `MaxNestingExceeded`) with zero state mutation.
* **Fault or NMI at each ownership change (`fos-3ujm`):** At `core_depth == 0` triggers allocation-free abandonment, retiring every hold once and marking the stack retired; at `core_depth > 0` records `pending_stop` and completes abandonment cleanly at the protected return boundary before resuming component code.
* **Retired stack return or referenced stack reuse (`fos-3ujm`):** `resume_component` on a retired stack returns `RetiredStackCannotReturn`; `allocate_specific` or `reclaim_stack` while `ref_count > 0` returns `StackStillReferenced`.
* **Corrupt user unwind table or double panic (`fos-c288`):** Truncated bytes, bad magic, unsorted/overlapping PC ranges, cyclic links, or out-of-bounds offsets fail with `UnwindError::CorruptTable` before any destructor executes; a panic inside a destructor returns `UnwindOutcome::AbortedDoublePanic` immediately.

## Nerve interface

`FRM.16` is an internal Frame activation-retirement and user-unwinding contract with no external Nerve RPC surface.

* **Caller:** Kernel Frame/Nucleus component boundaries (`fos-boot`, future Graft confined components) and user runtimes (`RTM.02`, `RTM.08`).
* **Rights & effects:** Kernel-internal activation transitions (`R0` inspection; `R1` bounded in-memory stack/hold retirement). User unwinding executes strictly unprivileged (`R1` confined to caller thread).
* **Evidence & fields exposed:** Machine-readable JSONL events from `scripts/test_frm16_e2e.py` carry `run_id`, `attempt`, `case_id`, `step`, `embedding`, `isa`, `expected`, `observed`, `first_divergence`, and redacted replay commands. Keep raw stack bytes and secrets out of logs.

## Lab scenarios

1. **`fos-3ujm` (Stack pivot interruption & retired-stack safety):** Inject an interrupt/abandonment at EVERY ownership-change phase (`EnteringComponent`, `InComponent`, `PivotingToCore`, `InCoreCall`, `ReturningToComponent`). Verify (a) `core_depth > 0` defers stop until transition exit without corrupting the hold list, (b) every core hold is retired exactly once with zero allocations, (c) attempting to return through a retired component stack fails with `RetiredStackCannotReturn`, (d) attempting to reuse the stack while a sibling reference remains (`ref_count > 0`) fails with `StackStillReferenced`, and (e) releasing the final sibling reference allows clean scrub and reuse with an incremented generation.
2. **`fos-c288` (User unwinding without a privileged unwinder):** Parse a valid binary user unwind table with two user frames above a `ProtectedBoundary` frame; unwind cleanly through both user frames, verify `unwound_frames == 2`, `destructors_run == 2`, and termination AT the protected boundary without touching privileged frames; verify corrupt-table refusal (zero destructors run) across bad magic, truncated table, overlapping PC range, and cyclic frame; verify double-panic abort stops immediately.
3. **`fos-yo9a` (Integrated dual-ISA E2E verifier `scripts/test_frm16_e2e.py`):** Join `fos-3ujm` + `fos-c288`, verify `fos-boot` has zero dependency on privileged unwinding crates, boot both `x86_64` and `aarch64` QEMU guests verifying unmapped fault/guard stacks (`guards=2`, `stack_mapped=1`) and clean user context retirement (`user=1`, `isolated=1`, `retired=1`) across fresh-attempt repeats, plus live-captured negative controls and missing-EFI subprocess exit-2 check.

## Open questions

* **`OQ-UNWIND-01` (default, owner: kernel):** Whether standalone `fos-frame-unwind` extraction (`RTM.02`/`RTM.08`) adds full DWARF `.eh_frame` CIE/FDE bytecode alongside the compact binary table format. Default for `G1`: bounded fixed-record compact unwind table verified in pure safe `#![no_std]` Rust (`fos-frame-api::unwind`), keeping kernel builds strictly `panic = "abort"` with zero unwind dependencies.
