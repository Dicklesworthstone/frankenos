# Path leases with fencing (`STO.14`)

## Scope

* **Work item:** `STO.14` (`fos-50rjk`: `fos-isds`, `fos-ynad`, `fos-ae5k`)
* **Decision:** none of its own; plan §18.10 governs (`DEC-69`; fenced path leases bound to holder region/generation, draining prior accepted writes before admitting a successor, blocking alias/ancestor/hard-link bypasses)
* **First gate:** `G2`
* **Plan references:** [§18.10 Path leases with fencing (STO.14)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#1810-path-leases-with-fencing-sto14), [§23.7 Mail and leases](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#237-mail-and-leases), [§19.2 Stage 1: the format-independent overlay (STO.08)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#192-stage-1-the-format-independent-overlay-sto08)
* **Principal:** `ffsd` mount server (`crates/services/ffsd/src/lease_fence.rs`) mediating lease admission, glob/bind-alias resolution, mapped-write drain, and fencing token advancement over `Ext4JournalVolume`.
* **Supported increment:**
  1. Overlapping glob, bind-alias, hard-link, and ancestor-rename fencing (`fos-isds`): resolves bind mounts and hard-link aliases to canonical paths/inodes, refusing non-holder ancestor renames above an active glob lease, renames into or out of a leased subtree, cross-boundary hard links, external mutations of a frozen base tree, and non-holder threads/processes sharing an address space while identifying the conflicting fence (`lease_why`).
  2. Drain-before-successor write-back ordering (`fos-ynad`): delays an accepted mapped write from a holder beyond lease expiry, preserves its accepted bytes to durable `Ext4JournalVolume`, and withholds any successor grant (`DrainInProgress`) until every dirty node written by the prior holder is synced.
  3. Boot-epoch fencing, region close, and lost-CLI retry safety (`fos-ae5k`): holder-region close releases leases and advances tokens strictly once; reboot/remount increments `boot_epoch` so prior numeric tokens can never authorize writes after restart; retrying an acquisition key after a lost reply distinguishes the historical grant receipt from live binding status and never silently reacquires after expiry.
* **Exclusions:** Native kernel `mmap` PTE shootdown hardware enforcement (`FRM.05`/`NUC.05` native kernel wiring under `AGT.16`); hosted profile reports advisory vs simulated fencing honestly (`FOS-INV-18`).

## Objects and transitions

* **`LeaseToken`:** Composite `(boot_epoch: u64, mount_gen: u64, seq: u64)` minted monotonically on admission. A reboot or remount bumps `boot_epoch` or `mount_gen`, permanently invalidating all prior tokens even if `seq` is reused numerically.
* **`ActiveLease`:** Bound to `(token, holder_region_id, holder_thread_id, canonical_glob, expiry_tick, internal_base_lock, state: Active | Draining | Released | Revoked | Expired)`. Internal base-tree leases (held by the branch layer under §19.2) have no expiry and cannot be acquired or released through external caller interfaces.
* **`BindAlias` & `AcceptedMappedWrite`:** Bind mounts map alias prefixes to canonical roots; every path operation canonicalizes through the live alias table before lease overlap checks. Accepted mapped writes record `(token, path, data, synced)`; release/revocation/expiry transitions the lease to `Draining` until all accepted writes for that token are flushed durably to `Ext4JournalVolume`.
* **`LeaseAcquireReceipt`:** Keyed by `(caller_session, idempotency_key)` recording historical grant outcome separately from live lease state so lost-CLI retries never silently mint a second lease after expiry.

## Invariants

* **FOS-INV-18:** No write under a leased path succeeds without the current live binding—not through a different thread sharing an address space, inherited mapping, bind alias, ancestor rename, cross-boundary hard link, delayed queued store, or numeric token reused across reboot/remount (`fos-isds`, `fos-ynad`).
* **FOS-INV-18:** Every write accepted from an authorized holder before release, revocation, or expiry is drained and synced before a successor lease is admitted; no accepted write is lost (`fos-ynad`).
* **FOS-INV-18:** Holder-region close releases and advances lease tokens once; a revoked or expired token is never resurrected across restart or retry.

## Failures

* **Non-holder ancestor rename through bind alias (`fos-isds`):** Fails closed with `AncestorRenameFenced` identifying the conflicting fence token and glob (`fos lease why` diagnostic without leaking foreign principal text).
* **Cross-boundary hard link or subtree rename:** Fails closed with `CrossBoundaryHardLinkFenced` / `SubtreeRenameFenced`.
* **External mutation of frozen base tree:** Fails closed with `FrozenBaseImmutable` while any dependent branch holds the internal base lease.
* **Non-holder thread in shared address space / stale mapping / post-reboot token:** Fails closed with `NonHolderWriteRefused` / `StaleLeaseFence`.
* **Successor acquisition during prior holder's pending write-back drain (`fos-ynad`):** Fails closed with `SuccessorBlockedPendingDrain` until `drain_and_sync_token` flushes all accepted bytes durably.
* **Lost-CLI retry after expiry:** Returns historical grant receipt with `live_binding: false` and `status: Expired`; never silently reacquires.

## Nerve interface

* **Callers:** `ffsd` CLI (`ffsd sto14`), `AGT.07` Workspaces, VFS `STO.03`, and `scripts/test_sto14_e2e.py`.
* **Operations:** `lease.acquire`, `lease.renew`, `lease.release`, `lease.revoke`, `lease.why`, `lease.write_check`, `lease.drain_sync`, `lease.region_close`.

## Lab scenarios

1. `fos_isds_bind_alias_ancestor_rename_hardlink_and_frozen_base_fenced`: Exercises glob lease acquisition, bind-alias ancestor rename refusal naming the conflicting fence, subtree rename refusal, cross-boundary hard-link refusal, non-holder shared-address-space thread refusal, and frozen-base mutation refusal.
2. `fos_ynad_delayed_mapped_write_survives_expiry_and_blocks_successor_until_sync`: Accepts a holder's mapped write, expires the lease while write-back is delayed, verifies successor admission is refused until drain completes, flushes accepted bytes durably to `Ext4JournalVolume`, and then admits the successor reading the exact preserved bytes.
3. `fos_ae5k_region_close_reboot_token_fence_lost_cli_retry_and_e2e_harness`: Exercises single-advance holder-region close, post-reboot numeric token reuse rejection, lost-CLI retry returning historical receipt without reacquisition, and runs `scripts/test_sto14_e2e.py` across two clean attempts.

## Open questions

* None beyond plan §18.10; hosted mediation stays explicitly typed as `Simulated+Hosted` until kernel `mmap` PTE fencing wires in `AGT.16`.
