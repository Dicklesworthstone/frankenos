# Storage crash and fault campaign (`STO.10`)

## Scope

* **Work item:** `STO.10` (`fos-3uj6m`: `fos-zhab`, `fos-iyxc`, `fos-8het`, `fos-vt0q`)
* **Decision:** none of its own; plan §18.12 governs (`DEC-69`; exhaustive write/flush crash-cut campaign over a frozen root corpus; truthful durability vs protected dishonest-primary recovery with same-device replica rejection)
* **First gate:** `G1`
* **Plan references:** [§18.12 The crash and fault campaign](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#1812-the-crash-and-fault-campaign-sto10), [§18.14 The v1.0 data-loss stance](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#1814-the-v10-data-loss-stance)
* **Principal:** Exhaustive crash-cut campaign harness inside `crates/services/ffsd` executing against disposable ext4 root images and independent recovery oracles.
* **Supported increment:**
  1. Frozen G1 root workload corpus & reference image digests (`fos-zhab`): predeclares bounded workloads (`create_write_fsync`, `atomic_rename_over_existing`, `unlink_and_recreate`, `truncate_and_rewrite`, `multi_file_barrier`) with exact count and BLAKE3 reference digests; removing one workload or altering reference bytes is detected before awarding campaign credit.
  2. Exhaustive write-and-flush cut matrix (`fos-iyxc`): cuts after EVERY numbered device write and flush (including partial/torn multi-sector writes and independent persistence permutations of journal data, commit marker, and overwritten home sectors), matching every recovered image to allowed model prefixes and failing coverage on any omitted cut.
  3. Dishonest-primary flush & replica-placement checks (`fos-8het`): acknowledges a lost primary flush while placing a replica on the same physical device ID -> rejects durability credit (`SAME_DEVICE_REPLICA_FORBIDDEN`) and contrasts recovery against an independent-device replica that preserves the committed prefix.
  4. Integrated two-attempt E2E campaign runner (`scripts/test_sto10_e2e.py`, `fos-vt0q`).
* **Exclusions:** G2 cross-volume `StorageTx` campaign (`STO.10` G2), G2 Graft `mmap` curated suite, and G3 hardware power-cut relay tests (`LAB.12`).

## Objects and transitions

* **`FrozenCorpus`:** Immutable manifest of predeclared G1 root workloads with `expected_workload_count` and per-workload BLAKE3 `reference_image_digest`. `verify_corpus_integrity` fails closed (`CorpusCountMismatch` or `CorpusDigestMismatch`) if any workload is removed or altered before campaign credit is evaluated (`fos-zhab`).
* **`CutRecorderDevice`:** Wraps `Ext4JournalVolume` and records every numbered `WriteBlock(seq, lba, data)` and `Flush(seq)` I/O operation, permitting replay up to any cut point `k` (`0..=total_ops`), torn-sector splits, and independent persistence subsets `(persist_journal_data, persist_commit_marker, persist_home_sectors)` (`fos-iyxc`).
* **`CrashOracle`:** Evaluates all six §18.12 crash-contract clauses on every recovered image: (a) structural ext4 consistency (`EXT4_SUPER_MAGIC` + valid journal/inode/dirent graph), (b) presence of every acknowledged `fsync`/`SyncDir`/`SyncFs`, (c) contiguous journal prefix order, (d) atomic rename (old or new, never neither or mixture), (e) no uninitialized/unwritten bytes exposed, (f) independent per-file unsynced data presence/absence.
* **`ReplicaTopology`:** Pair of primary + replica devices tagged with `physical_device_id`. Same-device replicas (`primary.device_id == replica.device_id`) fail closed (`SameDeviceReplicaForbidden`, `durability_credit = false`); distinct-device replicas survive a dishonest primary flush loss (`fos-8het`).

## Invariants

* **FOS-INV-17:** Every single write and flush cut in the frozen corpus recovers to an allowed prefix satisfying all six §18.12 crash-contract clauses; zero omitted cuts are tolerated (`fos-iyxc`, `fos-zhab`).
* **FOS-INV-16:** Truthful `fsync` durability survives power cuts; dishonest primary flush loss without an independent physical replica never receives durability credit (`fos-8het`).

## Failures

* **Altered or missing corpus workload (`fos-zhab`):** Removing one workload or flipping one reference byte triggers `CorpusMismatch` and blocks campaign credit.
* **Omitted cut point (`fos-iyxc`):** Skipping any numbered write or flush cut `k` in `1..=N` triggers `OmittedCutPoint(k)` and fails campaign coverage.
* **Seeded out-of-order apply or torn rename (`fos-iyxc`):** Any violation of §18.12 clauses (a)–(f) fails the oracle immediately with the exact cut sequence number and first diverging clause.
* **Same-device replica with lost primary flush (`fos-8het`):** Explicitly rejects durability credit (`SameDeviceReplicaForbidden`) while contrasting with independent-replica recovery.

## Nerve interface

* **Callers:** `ffsd sto10` CLI and `scripts/test_sto10_e2e.py`.
* **Outputs:** Machine-readable JSON report recording `corpus_count`, `corpus_digest`, `total_cuts_expected`, `total_cuts_executed`, `omitted_cuts`, `oracle_failures`, `dishonest_same_device_rejected`, `independent_replica_recovered`, and `first_divergence`.

## Lab scenarios

* **Embedding:** `Simulated` (exhaustive deterministic cut-matrix on `CutRecorderDevice`) and `Hosted` (disposable ext4 root image files verified independently on disk).
* **Frozen case matrix (`crates/services/ffsd/tests/sto10.rs` and `scripts/test_sto10_e2e.py`):**
  1. `fos-zhab`: verify frozen 5-workload corpus passes integrity check; remove one workload and alter one reference byte -> both fail before awarding credit.
  2. `fos-iyxc`: exhaustively cut after EVERY numbered write and flush (plus journal-data / marker / home-sector permutations); verify 100% of cuts satisfy all 6 crash-contract clauses; prove omitting a single cut fails coverage!
  3. `fos-8het`: simulate lost primary flush with same-device replica (must reject durability credit!) vs independent-device replica (must recover committed prefix cleanly!).
  4. `fos-vt0q`: two clean-fixture E2E attempts verify determinism, zero omitted cuts, and rejection of all negative controls.
* **The journaled image (`crates/services/ffsd/tests/sto10_journal.rs`, `Hosted`).** The cases above cut the
  older `Ext4JournalVolume`. This campaign cuts the disk below `FfsCoreVolume`, the volume that `ffsd` serves: an
  ext4 image with a JBD2 journal.
  1. **Corpus:** four workloads in `[sto10_crash_corpus]` of `registries/thresholds.toml`, with their digest and the
     sampling limits. A workload that is missing or changed does not match the row.
  2. **Cuts:** after every numbered write and flush. Between two flushes, writes may reach the disk in any
     combination: all combinations up to 12 writes, and beyond that a sample whose size and seed the row fixes. One
     write may be torn at each 512-byte sector. A second cut is made at each point while the journal is replayed.
  3. **Judges:** `e2fsck -fn` and `debugfs` read each distinct recovered image, and what they see must equal what
     `FfsCoreVolume` serves. The six clauses are checked against the operations that were issued and synced.
     Without these two programs the campaign did not run, and the test fails.
  4. **Replay:** `FOS_STO10_REPLAY=<workload>:<cut>` runs one cut. A name that selects no cut fails.
  5. **Not covered:** extended attributes, preallocation, hard links, and a mount by a Linux kernel. Three of the
     workloads sync after each operation, so only the first has several unsynced changes at a cut.

## Open questions

* **OQ-STO10-01 (Owner: Operator):** Whether on-device v1.0 ext4 checking runs an external `e2fsck` inside a confined Linux zone or requires a pure-Rust checker upstream before G3 remains open per plan §18.12; G1 verifies the ext4 layout with an independent pure-Rust structural checker in `crates/services/ffsd`.
