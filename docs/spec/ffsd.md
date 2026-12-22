# Filesystem server (`ffsd`) and ext4 root (`STO.05`)

## Scope

* **Work item:** `STO.05` (`fos-7tr81`: `fos-by1f`, `fos-cn1w`, `fos-ea7s`, `fos-g6br`, `fos-gknz`, `fos-h3x2`, `fos-mhng`, `fos-x7yw`, `fos-3gdx`)
* **Decision:** `DEC-12` (ext4 is the G1 read-write root format; full-data journaling first, zero-allocation dirty-RAM drain, private `UCR-37` prepare/publish/discard staging)
* **First gate:** `G1`
* **Plan references:** [§18.5 The filesystem-server protocol](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#185-the-filesystem-server-protocol-sto04), [§18.6 `ffsd`: FrankenFS as a server](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#186-ffsd-frankenfs-as-a-server-sto05-sto09), [§18.7 Designing for metadata-heavy workloads](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#187-designing-for-metadata-heavy-workloads), [§18.12 The crash and fault campaign](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#1812-the-crash-and-fault-campaign-sto10)
* **Principal:** Isolated `ffsd` mount server process (one instance per mounted filesystem) embedding the `UCR-37` private-staging ext4 engine and `ByteDevice` block adapter (`crates/services/ffsd`).
* **Supported increment:**
  1. Per-client mount activation isolation: interleaving two clients' mount requests and cancelling one attributes every poll and downstream block charge exclusively to its own activation (`fos-by1f`).
  2. `ByteDevice` adapter & write-back ticket settlement: redirtying a page before an older block completion arrives preserves the newer dirty version and settles only the covered ticket (`fos-cn1w`); injecting a write error on a pre-cutoff page while later writes succeed causes `fsync` to report the uncovered error (`fos-h3x2`).
  3. Zero-allocation dirty-RAM drain: exhausting reclaimable memory with dirty pages drains them through the pre-reserved working-set pool with zero new heap allocations and no recursive reclaim (`fos-gknz`).
  4. `UCR-37` private prepare / publish / discard staging: aborting a privately prepared rename and resuming its preparer preserves both old names and releases all staged reservations (`fos-x7yw`); stale mount generations or cancelled requests never publish (`FOS-INV-50`).
  5. Full-data journaled ext4 root and crash-cut remount: cutting power between journal writes and replaying verifies that the authenticated journal watermark and recovered namespace describe the same contiguous committed prefix (`fos-ea7s`); stopping `ffsd` before publication and after commit with a lost notification separates original disposition from recovered durable state (`fos-g6br`); remounting the disposable ext4 root matches independent offline recovery byte-for-byte (`fos-mhng`).
* **Exclusions:** G3 transparent `PersistentMvccStore` restart deduplication (`STO.17`, `UCR-35`), direct-read extent layout leases (`PL-fsdata`), btrfs snapshots, and bare-metal NVMe power cuts (`LAB.12`).

## Objects and transitions

* **`MountActivation`:** Owned per client mount session (`client_id`, `mount_gen`, `cancelled`, `poll_count`, `charged_bytes`). Every poll and `ByteDevice` write charges solely the originating activation; cancellation transitions `cancelled = true` and prevents future publication.
* **`ReservedDrainPool`:** Fixed-capacity pre-allocated buffer ring sized at mount time. Under memory exhaustion (`reclaimable_bytes == 0`), `drain_dirty_pages` flushes dirty pages strictly using pre-reserved slots, tracking `allocations_during_drain == 0` and `recursive_reclaim_depth == 0` (`fos-gknz`).
* **`WritebackTicket` & `DirtyPage`:** Each dirty page holds a monotonic `version` and `dirty_since_epoch`. Submitting write-back mints a ticket bound to `(inode, page_idx, submitted_version)`. A redirty bumps `version`; when the old completion arrives, it settles ONLY the covered ticket and keeps the page dirty at the newer version (`fos-cn1w`). Any failed pre-cutoff write latches `uncovered_error` until surfaced by `fsync` (`fos-h3x2`).
* **`PrivateStagingTx` (`UCR-37`):** Private prepared mutation (`op_id`, `mount_gen`, `staging_ref`, `ops`, `decision_slot: Pending | Published | Aborted`). Publishing requires an active `mount_gen` and non-aborted slot; aborting before publication releases all staged locks/reservations and leaves the live namespace untouched even if the preparer subsequently resumes (`fos-x7yw`, `FOS-INV-50`).
* **`Ext4JournalVolume` (`ByteDevice`):** 4 KiB block volume with a real on-disk ext4-layout superblock (`EXT4_SUPER_MAGIC = 0xEF53`), journal ring (authenticated BLAKE3 commit markers + contiguous LSN), and home-sector namespace/data blocks. Independent offline replay recovers strictly the contiguous committed prefix (`fos-ea7s`, `fos-mhng`).

## Invariants

* **FOS-INV-16 and FOS-INV-31:** No acknowledged `fsync` or committed journal prefix loses durability; pre-cutoff page write errors are never masked by later successful writes (`fos-h3x2`, `fos-ea7s`).
* **FOS-INV-50:** Crash recovery yields a structurally valid ext4 namespace matching a contiguous prefix of journal order with atomic rename semantics (`fos-ea7s`, `fos-mhng`).
* **FOS-INV-50:** A single mount generation publishes at most one version and result per request; a committed cancellation excludes publication and replay; journal commits preserve a contiguous applied prefix (`fos-by1f`, `fos-x7yw`, `fos-g6br`).

## Failures

* **Cancelled preparation resumed (`fos-x7yw`):** Resuming a preparer after abort fails closed with `TxAborted`, preserving both old names and zero staged debt.
* **Uncovered pre-cutoff write error (`fos-h3x2`):** Even if subsequent writes succeed, `fsync` fails closed with `UncoveredWriteError` naming the failed page.
* **Memory exhaustion during dirty drain (`fos-gknz`):** Drain proceeds strictly on `ReservedDrainPool` with `allocations == 0` and `recursive_reclaim == 0`; attempting an unreserved allocation fails the test oracle.
* **Crash before publication vs after commit with lost reply (`fos-g6br`):** Pre-publication kill recovers zero delta; post-commit lost-notification kill recovers the exact committed durable state while preserving the caller's original `Unknown` disposition until reconciled.
* **Journal partial/corrupt tail (`fos-ea7s`):** Uncommitted or torn journal tail entries are discarded cleanly so authenticated watermark and namespace describe the exact same contiguous committed prefix.

## Nerve interface

* **Callers:** VFS / `STO.04` filesystem-server protocol, `ffsd` CLI (`ffsd sto05`, `ffsd ext4-*`, `ffsd serve`, `ffsd client`), and `scripts/test_sto05_e2e.py`.
* **Operations:** `mount.open`, `fs.prepare`, `fs.publish`, `fs.abort`, `fs.write_page`, `fs.fsync`, `fs.drain_dirty`, `fs.remount_recover`. Every response records `op_id`, `mount_gen`, `visible_lsn`, `durable_lsn`, `bytes`, and `debt`.
* **Live Unix-socket ext4 daemon (`ffsd serve` / `ffsd client`):** Serves a real Linux-interoperable 4 KiB extent-based ext4 volume (`crates/services/ffsd/src/ext4_fs.rs`, validated by Linux `e2fsck -fn` when available) over a local Unix socket with fail-closed startup `fsck_validate()`, per-client activation accounting and cancellation (`ACTIVATION_CANCELLED`), strict `mount_gen` fencing (`STALE_MOUNT_GEN`), per-mount-generation `op_id` deduplication (`replayed: true` / `IDEMPOTENCY_CONFLICT`), and `File::sync_all()` durability across daemon restarts.

## Lab scenarios

* **Embedding:** `Simulated` (deterministic `SimByteDevice` with crash-cut & error injection) and `Hosted` (disposable ext4 image file on host disk for clean remount & independent offline recovery comparison).
* **Frozen case matrix (`crates/services/ffsd/tests/sto05.rs` and `scripts/test_sto05_e2e.py`):**
  1. `fos-by1f`: interleave two clients' mount requests, cancel one, verify isolated poll/charge attribution.
  2. `fos-cn1w`: redirty a page before old completion arrives, preserve newer dirty version, settle only covered ticket.
  3. `fos-ea7s`: cut power between journal writes, verify authenticated watermark == contiguous committed namespace prefix.
  4. `fos-g6br`: kill `ffsd` before publication and after commit with lost notification, compare disposition vs durable recovery.
  5. `fos-gknz`: exhaust reclaimable RAM with dirty pages, drain with zero allocations and zero recursive reclaim.
  6. `fos-h3x2`: inject pre-cutoff page write error while later writes succeed, require `fsync` to surface uncovered error.
  7. `fos-mhng`: remount disposable ext4 root after journal cut and match independent offline recovery.
  8. `fos-x7yw`: abort privately prepared rename, resume preparer, preserve both old names and release staged reservations.
  9. `fos-3gdx`: two clean-fixture E2E attempts + seeded negative controls.

## Open questions

* **OQ-STO05-01 (Owner: `UCR-37` / `frankenfs`):** Upstream `ffs-core` exposing a private `prepare_rename` token directly is tracked by `UCR-37`; `crates/services/ffsd` has a local model of that staging contract and of an ext4 journaled volume for its own tests. The model does not replace `UCR-37`: plan C9 and §3.6 admit no substitute, so G1 waits for the upstream change.
