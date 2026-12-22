# Hybrid Process Support (`RTM.01 G1`)

## Scope

This specification covers work item `RTM.01` (`fos-y1h26`, first gate `G1`, decision `DEC-09`), specifying Hybrid process execution, native control-page cancellation dispatch without leaking access to pure Linux processes, and `clone`/`fork`/`vfork` control-page identity and pre-`exec` gateway fencing (`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§14.6, 17.1–17.2).

* Implementation module: `crates/nucleus/fos-nucleus-region/src/hybrid_rtm.rs`
* Integrated E2E harness: `scripts/test_rtm01_e2e.py`
* Frozen unit beads: `fos-pq3p`, `fos-zl1b`, `fos-g9o8`

## Objects and transitions

* **`HybridWorker`:** Per-thread execution state binding `(pid, tid, persona, parked_on_native, control_page_id, control_gen, tls_tp, tls_sentinel, vfork_parent_pid, vfork_exec_completed)`.
* **`ControlPageSlot`:** Kernel-owned per-thread control page `(control_page_id, generation, owner_pid, owner_tid, cancel_pending, woken_count, gateway_fenced)` allocated uniquely per thread and re-minted with a strictly higher `generation` across `fork` and post-`vfork` `exec`.
* **Transitions:**
  * `spawn_hybrid` / `spawn_pure_linux` → creates initial worker with persona-gated native gateway access.
  * `park_on_native_work` → marks a `Hybrid` worker parked awaiting native completion; `cancel_hybrid_worker` marks `cancel_pending = true` on its current `(control_page_id, control_gen)` and wakes it cleanly (`parked_on_native = false`, `woken_count += 1`).
  * `clone_thread` → allocates distinct thread TLS and distinct control page within the same Hybrid process.
  * `fork_hybrid` → allocates a new `control_page_id` and strictly higher `control_gen` for the child before its first TLS read.
  * `vfork_hybrid` → suspends parent and sets `gateway_fenced = true` on the `vfork` child until `exec_after_vfork` installs a fresh address space and control-page generation (or child exits).

## Invariants

* `FOS-INV-04`: Cancelling a parked Hybrid worker delivers wake strictly through its current `(control_page_id, control_gen)` and never leaves an unowned parked wait.
* `FOS-INV-10`, with `DEC-35` for the gateway: `PureLinux` processes never acquire native gateway entry or Hybrid control-page attachment (`PureLinuxGatewayDenied`).
* No plan invariant (§17.1): Every `fork` child observes a strictly higher `control_gen` and distinct `control_page_id` on its first TLS read, and every `vfork` child is unconditionally fenced from native gateway entry until `exec` completes (`VforkGatewayFencedBeforeExec`).

## Failures

* `PureLinuxGatewayDenied`: Any pure Linux process attempting native gateway entry, native parking, or Hybrid control-page dispatch is refused fail-closed.
* `VforkGatewayFencedBeforeExec`: A `vfork` child attempting native gateway entry before `exec` completes is refused fail-closed to protect the parent's live address space and control page.
* `StaleControlGeneration`: Cancellation or control-page access carrying a retired `control_gen` is refused fail-closed.
* `WorkerNotFound` / `DuplicateWorker` / `InvalidTransition`: Malformed worker identity or invalid lifecycle transitions fail closed.

## Nerve interface

`RTM.01` G1 readiness exposes the Hybrid process lifecycle and control-page cancellation controls via `fos-nucleus-region rtm01 <case>` (`scripts/test_rtm01_e2e.py`), supplying the Hybrid runtime foundation consumed by `RTM.07`, `STO.01`, `NET.02`, and `STA.02`.

## Lab scenarios

* `fos-pq3p`: Spawn both a `Hybrid` worker and a `PureLinux` worker, park the `Hybrid` worker on native work, verify `PureLinux` cannot attach or enter the native gateway (`PureLinuxGatewayDenied`), cancel the parked `Hybrid` worker through its current `(control_page_id, control_gen)` (refusing a stale generation first), and confirm exact wake (`parked == false`, `cancel_pending == true`, `woken_count == 1`).
* `fos-zl1b`: Clone a Hybrid thread confirming distinct TLS and control-page identity; `fork` a Hybrid child and probe its first TLS read confirming a distinct `control_page_id` and strictly higher `control_gen > parent.control_gen`; `vfork` a child and verify native gateway access is fenced (`VforkGatewayFencedBeforeExec`) before `exec`, then verify `exec_after_vfork` unblocks the parent and grants the post-exec Hybrid child a fresh control-page generation (while a post-exec `PureLinux` image remains permanently denied).

## Open questions

None at G1. Native x86_64/aarch64 real-ELF Hybrid service execution follows in `RTM.07` integration and `LAB.07`.
