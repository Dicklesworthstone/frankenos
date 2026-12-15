# Filesystem-server protocol

## Scope

This specification covers work item `STO.04`, design decision `DEC-77`, and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§18.5, §9.8).

* **Principal:** Nucleus VFS core and pager communicating with a per-mount filesystem server (`ffsd` or a simulated null/lab server) over per-shard ring pairs.
* **Supported increment:** Versioned mount-owned shared decision table keyed by `(mount_gen, server_gen, request_id, slot_gen)`, frozen `Prepared(staging_ref)` publication references, single-CAS commit vs abort linearization, contiguous ascending LSN apply and sync barriers across shards, `min_visible_lsn` cache-miss gating, independent and atomic `MetaBatch` modes, generation-bound write-back tickets with sticky error tracking, and G1 fail-stop server reconciliation.
* **Exclusions:** G3 transparent `PersistentMvccStore` redo replay (`STO.17`, `UCR-35`), direct-read extent layout leases (`PL-fsdata`), and live FrankenFS ext4 integration (`STO.05`).

## Objects and transitions

* **`DecisionSlot` (mount-owned, Nucleus exclusive writer):** Keyed by `(mount_gen, server_gen, slot_id, slot_gen, request_id)`.
  * `Free -> Pending`: Reserved by Nucleus before admitting a namespace mutation (`Create`, `Mkdir`, `Unlink`, `Rename`, `MetaBatch`). Recycling a slot increments `slot_gen` monotonically.
  * `Pending -> Committed { staging_ref, lsn }`: Winning single release CAS by Nucleus after verifying `slot_gen`, `server_gen`, frozen `staging_ref` checksum and invalidation digest, and base versions. Atomically assigns the next contiguous mount namespace `lsn`, publishes the typed VFS delta and immutable reply, and schedules engine apply.
  * `Pending -> Aborted`: Competing cancellation, timeout, forced region close, or stale server fence wins the CAS without contacting the server. Consumes zero LSN, publishes zero delta, and emits zero notifications.
* **`StagingRef` (frozen private preparation):** Immutable record binding `(slot_id, slot_gen, request_id, base_version, mutation_kind, invalidation_digest, reply_status, content_digest)`. Any attempt to alter the frozen invalidation set or delta before publication fails closed without altering visible namespace state.
* **`ShardApplyQueue` & `NamespaceFrontiers`:**
  * `committed_lsn`: highest LSN assigned by a winning `commit_cas`.
  * `applied_lsn`: highest contiguous LSN applied across all shards (`1..=applied_lsn` each applied exactly once). Out-of-order verdict `n+1` received before `n` is parked without advancing `applied_lsn` or allowing `SyncNode`/`SyncFs` to cross the gap.
  * `durable_lsn`: highest contiguous LSN confirmed durable on media (`committed_lsn >= applied_lsn >= durable_lsn`).
* **`WriteTicket` (§9.8):** Generation-bound write-back ticket binding `(mount_gen, server_gen, node_id, node_gen, range, staged_epoch, frame_gen)`. Epochs satisfy `staged >= visible >= durable`. Stale completions after truncate, redirty, or server restart are rejected without clearing dirty state; write-back errors are sticky until delivered to every open holder.
* **Fail-stop reconciliation (G1):** On server kill at any message boundary, Nucleus revokes direct layouts, fences new admissions, bumps `server_gen`, preserves sticky write-back errors and committed verdict history, and marks the mount failed for clean supervisor remount.

## Invariants

* **`FOS-INV-16` (G1):** At one committed observation cut, `read` and coherent mappings see one logical page version; staged, visible, and durable epochs satisfy `staged >= visible >= durable`. Enforced by `FsProtoMount` and checked by `verify_invariants`.
* **`FOS-INV-31` (G1):** Write-back errors remain sticky until reported to every open file holder; dirty pages or unbacked versions are never silently dropped as clean; only evidence matching the covered generation discharges persistence debt. Enforced by `WriteTicket` settlement and checked by `verify_invariants`.
* **`FOS-INV-50` (G1):** One mount generation publishes at most one version and result per request. A winning cancellation bars later publication and replay. Cache misses respect `min_visible_lsn` without installing stale negative entries, and journal apply/sync preserve a contiguous applied prefix. Enforced by `DecisionSlot` CAS, `LookupMiss` gating, and `ShardApplyQueue` and checked by `verify_invariants`.

## Failures

* **Stale staging slot reuse (`StaleSlotGeneration`):** Delivering a predecessor's `Prepared(staging_ref)` after slot recycling fails closed without settling the active request.
* **Tampered frozen delta (`FrozenDeltaMutated`):** Altering a frozen delta's invalidation set or digest fails closed with zero namespace mutation and zero notifications.
* **Cancellation vs commit race (`AlreadyAborted` / `AlreadyCommitted`):** Forced close before commit CAS wins `Aborted` and rejects late server commit; forced close after commit CAS preserves the single published verdict and rejects duplicate apply on resume.
* **Out-of-order verdict gap (`GapBlocksSync` / `AlreadyApplied`):** Verdict `n+1` before `n` holds `applied_lsn` and refuses sync across the gap; duplicate verdict replay is refused.
* **Premature lookup miss (`WaitVisibleLsn`):** Lookup miss at `min_visible_lsn > applied_lsn` parks cleanly and never installs a negative cache entry.
* **Stale write ticket or server loss (`StaleWriteTicket` / `ServerFenced`):** Completions from retired `server_gen` or superseded `node_gen`/`frame_gen` fail closed; server kill leaves kernel invariants intact.

## Nerve interface

* **Caller:** Nucleus VFS core and pager acting on behalf of a caller's delegated `Cx` (foreground) or surviving mount `Cx` (write-back).
* **Rights:** Mount capability (`READ`, `WRITE`, `ADMIN` for `Freeze`/`Thaw`/`Shutdown`). No untyped control calls (`DEC-10`).
* **Effects:** R0 (`Hello`, `Lookup`, `ReadDirPlus`, `ReadPages`, `StatFs`), R1/R2 (`Create`, `Rename`, `Unlink`, `MetaBatch`, `WritePages`, `SyncNode`, `SyncFs`), R3 (`Shutdown`, `Freeze`).
* **Evidence:** Structured per-case records carrying `mount_gen`, `server_gen`, `request_id`, `slot_gen`, `committed_lsn`, `applied_lsn`, `durable_lsn`, `staged_epoch`, `visible_epoch`, `durable_epoch`, and sticky error counts with protected payload bytes redacted.

## Lab scenarios

Executed via `fos-nucleus-region sto04` and orchestrated by `scripts/test_sto04_e2e.py` (`Simulated` embedding):

* **`fos-9zk6`:** Recycle a staging slot and deliver the predecessor's `Prepared` reference; verify old generation rejection while the active request remains unsettled and later commits cleanly.
* **`fos-l2xr`:** Attempt to mutate a frozen delta's invalidation set before publication; verify refusal with unchanged visible namespace and zero emitted notifications.
* **`fos-az9f`:** Pause `Rename` before and after the commit CAS through forced close; verify exactly one matching outcome per branch and zero late or duplicate mutation on resume.
* **`fos-vac5`:** Deliver verdict `n+1` before `n` on separate shards; verify apply and sync cannot cross the gap, then apply each exactly once in contiguous order and advance durability.
* **`fos-j88i`:** Delay application of a committed `Create` and force a lookup miss at its `min_visible_lsn`; verify no stale negative entry is installed and lookup succeeds once applied.
* **`fos-23an`:** Integrated E2E reconciliation joining all five unit rows, write-back ticket fencing, sticky errors, `MetaBatch` independent vs atomic modes, server-kill recovery, and clean-fixture replay.

## Open questions

* **Owner (`UCR-37`):** Final FrankenFS precommit hook signature in `ffs-core` is tracked under `STO.05`; safe G1 default in `STO.04` is the mount-owned `DecisionSlot` + detached `StagingRef` protocol specified here.
