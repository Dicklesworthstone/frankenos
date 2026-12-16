# Contract: `ffsd` (`STO.05` & `STO.10` G1)

- **Purpose:** Isolated filesystem server (`ffsd`, `STO.05` G1, `plan §18.5–§18.7`) implementing per-client mount activation isolation, `ByteDevice` write-back ticket settlement, zero-allocation dirty-RAM drain, `UCR-37` private prepare/publish/abort staging, and full-data journaled 4 KiB ext4 root recovery, together with the exhaustive write/flush crash-cut campaign engine (`STO.10` G1, `plan §18.12`).
- **Layer / Principal:** Service (`ffsd` principal, one isolated instance per mounted filesystem; zero network capability; zero ambient authority outside its mount volume capability).
- **Provided and Consumed Interfaces:**
  - **Provided Interfaces:** `fos.ffsd@1` mount/staging/durability interface (`mount.open`, `fs.prepare`, `fs.publish`, `fs.abort`, `fs.write_page`, `fs.fsync`, `fs.drain_dirty`, `fs.remount_recover`) and CLI `ffsd <sto05|sto10>`.
  - **Consumed Interfaces:** `ByteDevice` block abstraction backed by `Simulated` (`SimByteDevice` / `CutRecorderDevice`) or `Hosted` disposable image files, plus pure-Rust BLAKE3 hashing from `depotd::blake3_hex`.
- **Capability:** Single mounted volume capability (`volume(rw)`), bounded pre-reserved dirty-RAM drain pool (`ReservedDrainPool`), and mount-generation authority token. Concrete generated manifest grants: `block_volume(root, rw)`, `drain_pool(reserved_fixed)`.
- **Effects, Payers, and Budgets:** Read/remount queries are R0; private prepares, publishes, page writes, and `fsync` are R1 charged strictly to the originating client's `MountActivation` budget. Dirty-RAM drain under memory exhaustion allocates zero new bytes (`allocations_during_drain == 0`, `recursive_reclaim_depth == 0`).
- **Invariants:** `FOS-INV-16` (uncovered pre-cutoff write errors surfaced on `fsync`; truthful vs dishonest-primary durability), `FOS-INV-17` (all six §18.12 crash-contract clauses across every numbered write/flush cut), `FOS-INV-50` (at most one publication per request per mount generation; committed cancellation excludes publication/replay; contiguous journal applied prefix).
- **Error and Cancellation Behavior:** Aborting a privately prepared mutation before publication preserves old namespace state and releases all staged reservations even if the preparer resumes (`TxAborted`). Stale mount generations fail closed (`StaleMountGeneration`). Same-device replicas on dishonest primaries fail closed (`SameDeviceReplicaForbidden`).
- **Persistent State and Restart Behavior:** Full-data journaled 4 KiB ext4-layout image (`EXT4_SUPER_MAGIC = 0xEF53`, BLAKE3-authenticated journal commit records). Killing `ffsd` before publication yields zero visible delta; killing after commit with lost notification recovers the exact committed durable prefix on remount.
- **Evidence and Determinism:** Strictly typed by embedding (`Simulated` exhaustive cut-matrix vs `Hosted` disposable image file remount). Zero external crates outside the locked workspace.
- **Unsafe Boundary:** `#![forbid(unsafe_code)]` across the entire crate (zero `unsafe` sites).
- **Exclusions:** G2 cross-volume `StorageTx`, G2 Graft `mmap` suite, G3 `UCR-35` restart deduplication (`STO.17`), and G3 hardware power-cut relays (`LAB.12`).

## Contract metadata

- **Package:** `ffsd`
- **Purpose:** Isolated per-mount filesystem server (`STO.05`, `STO.07`, `STO.08`, `STO.10`, `STO.14`, `STO.15`, `AGT.07`) providing mount activation isolation, zero-allocation dirty-RAM drain, `UCR-37` private staging, journaled ext4 recovery, branch layers, path leases, change notifications, secondary read-only formats, and exhaustive write/flush crash-cut verification.
- **Layer:** services
- **Principal:** Service principal: `ffsd` (one isolated instance per mounted filesystem; zero network capability).
- **Provided Interfaces:** `fos.ffsd@1` mount/staging/branch/lease/notify/durability interface and CLI `ffsd`.
- **Consumed Interfaces:** `depotd`.
- **Grants:** `block_volume(root, rw)` (reason: perform block I/O and explicit flush barriers strictly within the mounted volume), `drain_pool(reserved_fixed, rw)` (reason: guarantee zero-allocation dirty-RAM writeback progress under memory exhaustion).
- **Manifest Grants:** `block_volume(root, rw)`, `drain_pool(reserved_fixed, rw)`
- **Effects:** R0 (reads, secondary read-only mounts, remount/journal inspection), R1 (private prepare/publish/abort, page writes, copy-up, lease/branch mutations), R2 (`fsync` durability barriers and compaction/promotion cuts).
- **Payer:** Originating client `MountActivation` and workspace region budgets; fixed reserved drain pool for emergency writeback.
- **Limits:** Fixed `ReservedDrainPool` (`allocations_during_drain == 0`, `recursive_reclaim_depth == 0`), bounded watcher queues with explicit `RescanRequired` overflow, strict per-branch copy-up quota ceilings.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-16` (`src/lib.rs` — uncovered pre-cutoff write errors surfaced on `fsync`), `FOS-INV-17` (`src/lib.rs` — §18.12 crash-contract consistency across all numbered write/flush cuts), `FOS-INV-50` (`src/lib.rs` — at-most-once publication per mount generation and contiguous journal applied prefix).
- **Refusal:** Fails closed on `TxAborted`, `StaleMountGeneration`, quota overflow, revoked path lease, dishonest same-device replica, or write attempt on read-only secondary media with zero device mutations.
- **Cancellation:** Aborting a privately prepared mutation before publication preserves old namespace state and releases all staged reservations; mount cancellation isolates sibling activations.
- **Recovery:** Full-data journaled 4 KiB ext4 recovery, crash-recoverable whiteout/compaction journals, and boot-epoch path-lease token fencing recover cleanly across power cuts at any write/flush cut.
- **Evidence Class:** Static, Simulated, Hosted
- **Determinism:** Bit-for-bit deterministic in `Simulated` crash-cut campaigns; disposable-image ext4 remount verified in `Hosted` mode.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Never opens raw host block devices; native virtio/NVMe `blockd` transport integration and upstream `frankenfs` UCR closures remain separate native obligations.
