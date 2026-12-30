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
  6. The library behind the socket (`fos-by1f`): `ffsd serve` serves an ext4 image that has a journal, such as the one a plain `mkfs.ext4` makes, through FrankenFS `ffs-core` and its `UCR-37` boundary. Supported: `mkdir`, `write` (create or replace), `append`, `rm`, `rmdir`, `mv`, `cat`, `ls`, `stat`, `fsync` and `check`, as for images without a journal. `mv` follows `rename(2)`, so a directory may replace an empty one, which the local engine refuses. Not yet: `--trace` and the dishonest flush profiles (refused), restart deduplication (`UCR-35`), `blockd` as the device, and the zero-allocation drain (item 3 is still shown on the model).
* **Exclusions:** G3 transparent `PersistentMvccStore` restart deduplication (`STO.17`, `UCR-35`), direct-read extent layout leases (`PL-fsdata`), btrfs snapshots, and bare-metal NVMe power cuts (`LAB.12`).

## Objects and transitions

* **`MountActivation`:** Owned per client mount session (`client_id`, `mount_gen`, `cancelled`, `poll_count`, `charged_bytes`). Every poll and `ByteDevice` write charges solely the originating activation; cancellation transitions `cancelled = true` and prevents future publication.
* **`ReservedDrainPool`:** Fixed-capacity pre-allocated buffer ring sized at mount time. Under memory exhaustion (`reclaimable_bytes == 0`), `drain_dirty_pages` flushes dirty pages strictly using pre-reserved slots, tracking `allocations_during_drain == 0` and `recursive_reclaim_depth == 0` (`fos-gknz`).
* **`WritebackTicket` & `DirtyPage`:** Each dirty page holds a monotonic `version` and `dirty_since_epoch`. Submitting write-back mints a ticket bound to `(inode, page_idx, submitted_version)`. A redirty bumps `version`; when the old completion arrives, it settles ONLY the covered ticket and keeps the page dirty at the newer version (`fos-cn1w`). Any failed pre-cutoff write latches `uncovered_error` until surfaced by `fsync` (`fos-h3x2`).
* **`PrivateStagingTx` (`UCR-37`):** Private prepared mutation (`op_id`, `mount_gen`, `staging_ref`, `ops`, `decision_slot: Pending | Published | Aborted`). Publishing requires an active `mount_gen` and non-aborted slot; aborting before publication releases all staged locks/reservations and leaves the live namespace untouched even if the preparer subsequently resumes (`fos-x7yw`, `FOS-INV-50`).
* **`Ext4JournalVolume` (`ByteDevice`):** 4 KiB block volume with a real on-disk ext4-layout superblock (`EXT4_SUPER_MAGIC = 0xEF53`), journal ring (authenticated BLAKE3 commit markers + contiguous LSN), and home-sector namespace/data blocks. Independent offline replay recovers strictly the contiguous committed prefix (`fos-ea7s`, `fos-mhng`).
* **`ServedVolume`:** What the socket server needs of a filesystem. `Ext4Volume` is the local engine, for images without a journal. `FfsCoreVolume` is the library, for images with one. The image decides: a journal selects the library, and a volume that it cannot open is not served. There is no way from one engine to the other.
* **`FfsCoreVolume`:** One `ffs-core` mount of one image file, which it holds under an exclusive lock, with full-data journaling. It owns the publication sequence. On the hosted plane there is no kernel to decide, so this object takes that part:
  1. `prepare(changes)` stages one change, or several as one atomic batch, and freezes them. No reader sees them and nothing reaches the image.
  2. The result is a `Prepared`, which can be used once. `publish` takes it and gives it the next log sequence number; `abort` takes it and drops it. Whoever takes it has decided.
  3. After `publish` every reader sees the change, and a crash can still undo it. `sync` runs a journal boundary and returns only when the library reports the last published number as durable. A request over the socket does both before its reply, so a client that has its answer cannot lose the change.
* **Lineage and generation:** The filesystem's UUID names the history, `mount_gen` is the server generation. The key that seals the watermark is derived from the UUID, so on the hosted plane the seal finds damage and mix-ups but no forgery. A kernel supplies a secret key.
* **Files without a name:** A file can lose its last name while somebody has it open, and its server can die before the last close. The next server opens the image, recovers the journal and gives the inodes and blocks of such files back before it serves anyone. Nobody has them open after a restart. A failure of that step refuses the image.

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
* **Library volume (`FfsCoreVolume`):**
  * An older `mount_gen` than the image records: `StaleMountGeneration`, and nothing is served.
  * A change that needs a block of an open preparation: `Conflict`. Nothing of it remains and it may be tried again after the verdict.
  * A change larger than the journal takes in one transaction: refused before anything is staged for publication.
  * A verdict on a `Prepared` of another volume: `TxNotFound`. It touches nothing here, and the volume that made the preparation keeps its blocks until it is closed.
  * A published change that cannot be applied, or whose journal boundary fails: the outcome of that request is unknown. The volume stops: it refuses every further operation, also reads, until the image is opened again, because a restart may take back what a reader would see. The client reads its answer from the reopened image.
  * A name in the root that belongs to the library (`.ffs-publication`): absent from listings, and refused as a path.
* **Local volume without a journal (`Ext4Volume`):** After a crash between flushes a volume without a journal can have wrong bitmaps or counters, and opening it for writing refuses it until it is repaired with `e2fsck`. Moving a directory to another parent keeps a name alive across its four flushes, and a crash mid-move leaves the volume refused until repaired. If a `sync` fails, that request answers `OUTCOME_UNKNOWN`; the volume stops and refuses every further read, write, check, and sync, also at `shutdown`, with `OUTCOME_UNKNOWN` without writing again, so the client reads its answer from the reopened image.
* **Socket server (`ffsd serve`):** It serves up to `--max-clients` connections at a time (1 to 256, default 16) and runs their requests on the volume one after another. A connection carries one request. The whole request has to arrive within 30 seconds, otherwise the answer is `IO_TIMEOUT`.
  * Every place is taken: `SERVER_BUSY`. The request did not run and may be sent again.
  * The server is ending: `SERVER_SHUTTING_DOWN`. The request did not run.
  * A field exceeds its length limit (`client_id` or `target_client` over 256 bytes, `op_id` over 512 bytes, `path`, `dst`, or `reason` over 4096 bytes): `BAD_REQUEST`. Nothing changed and the request did not run.
  * A request panics: `OUTCOME_UNKNOWN`. The server then ends with an error, because its state in memory can no longer be trusted. The client reads its answer from the reopened image.

## Nerve interface

* **Callers:** VFS / `STO.04` filesystem-server protocol, `ffsd` CLI (`ffsd sto05`, `ffsd ext4-*`, `ffsd serve`, `ffsd client`), and `scripts/test_sto05_e2e.py`.
* **Operations:** `mount.open`, `fs.prepare`, `fs.publish`, `fs.abort`, `fs.write_page`, `fs.fsync`, `fs.drain_dirty`, `fs.remount_recover`. Every response records `op_id`, `mount_gen`, `visible_lsn`, `durable_lsn`, `bytes`, and `debt`.
* **Live Unix-socket ext4 daemon (`ffsd serve` / `ffsd client`):** Serves a real Linux-interoperable 4 KiB extent-based ext4 volume (`crates/services/ffsd/src/ext4_fs.rs`, validated by Linux `e2fsck -fn` when available) over a local Unix socket with fail-closed startup `fsck_validate()`, per-client activation accounting and cancellation (`ACTIVATION_CANCELLED`), strict `mount_gen` fencing (`STALE_MOUNT_GEN`), per-mount-generation `op_id` deduplication (`replayed: true` / `IDEMPOTENCY_CONFLICT`), and `File::sync_all()` durability across daemon restarts. An image with a journal is served by `FfsCoreVolume` with the same requests and replies. There, `check` reads every reachable directory and inode through the library and compares the counts with the superblock; it does not look for lost inodes or doubly used blocks, which `e2fsck` does.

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
* **Library cases (`crates/services/ffsd/tests/ffs_core.rs`, `Hosted`):** the image comes from `mkfs.ext4`; a model in the test says what each path must hold, and `e2fsck -fn` judges every image. Without those tools the cases fail; they do not pass unrun.
  1. The socket requests on a journaled image give the model's answers, and again after a restart with the next `mount_gen`.
  2. A second reader sees the old state while a change is prepared, and the new one after `publish`.
  3. Two threads want one `Prepared`, one to publish and one to abort. One wins. If the abort won, no reader and no block of the image shows the change, also after a remount.
  4. A rename that competes with a prepared one gets `Conflict`, and succeeds after an abort.
  5. One verdict for a batch: all of it or none. One verdict per item: a refused item leaves the others.
  6. The power fails after every write and flush of a run. Each reopened image holds a prefix of the published changes that includes every one that was acknowledged.
  7. An older `mount_gen` is refused.
  8. Two preparations are open. The second is published and made durable while the first is stalled. The first can then be published, with the next number, or aborted.
  9. The image fails during a journal boundary. Nothing is served until it is opened again, and then the file holds its old or its new content.
  10. Control: a volume that replies before its journal boundary fails case 6.
  11. An image from `ffsd ext4-format --journal-blocks` is clean for `e2fsck` and passes case 6. Without the first block of its journal it is refused.

## Open questions

* **OQ-STO05-01 (Owner: `UCR-37` / `frankenfs`):** `UCR-37` tracks private preparation in `ffs-core`. The library has it (`ffs_core::publication`), and `FfsCoreVolume` uses it. `crates/services/ffsd` also has a local model of that staging contract and of an ext4 journaled volume for its own tests. The model does not replace `UCR-37`: plan C9 and §3.6 admit no substitute, and G1 waits until the library serves the root through `blockd`.
* **OQ-STO05-02:** `ffsd ext4-format --journal-blocks <N>` makes an image with a journal, which the library serves. Without that flag the image has none and the local engine serves it. That engine leaves `ffsd serve` once the shell (`fos-sh`) and the recovery judge (`scripts/sto_recovery_judge.py`) use images with a journal. The formatter makes one block group of 128 MiB at most, with 128 inodes, and gives images of the same size and label the same UUID. A formatter for real disks is `UCR-08`.
