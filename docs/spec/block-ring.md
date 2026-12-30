# Block Service Ring Protocol and Volume Capabilities (`STO.01 G1`)

## Scope

This specification covers work item `STO.01` (`fos-4prdv`, first gate `G1`, decision `DEC-13`), specifying the `blockd` volume capability model, GPT partition parsing, fixed numeric submission/completion ring protocol, per-core shards, budget admission, flush/FUA ordering, and driver-loss fencing (`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§18.2, 11.5, 11.12).

* Implementation module: `crates/nucleus/fos-nucleus-region/src/block_ring.rs`
* Integrated E2E harness: `scripts/test_sto01_e2e.py`
* Frozen unit beads: `fos-lnzf`, `fos-bvm7`, `fos-gla2`, `fos-r8vi`, `fos-cg3i`

## Objects and transitions

* **`BlockSqe` (64-byte numeric submission queue entry):** Fixed layout `(op: u8, flags: u8, priority: u8, volume_slot: u16, volume_gen: u64, lba: u64, blocks: u32, buf_id: u32, buf_offset: u32, region_id: u64, trace_id: u64, user_data: u64)`. Operations: `Read = 1`, `Write = 2`, `Flush = 3`, `Discard = 4`, `WriteZeroes = 5`, `Info = 6`. Flags: `FUA = 1`, `PREFLUSH = 2`. Priority classes: `Cleanup = 0`, `Deadline = 1`, `Normal = 2`.
* **`BlockCqe` (32-byte numeric completion queue entry):** Fixed layout `(user_data: u64, status: BlockStatus, error_lba: u64, bytes_transferred: u32, provenance: EvidenceProvenance)`. Status codes: `Ok = 0`, `MediaError = 1`, `OutOfRange = 2`, `Denied = 3`, `Cancelled = 4`, `Throttled = 5`, `DeviceGone = 6`, `NoMemory = 7`.
* **`VolumeCapability`:** Binds `(boot_gen, device_id, slot_idx, volume_gen, start_lba, block_count, rights_mask, exclusive_writer_gen)`. Reusing a partition slot ALWAYS bumps `volume_gen`; retired generations fail closed even when the LBA lies inside the new range.
* **`BlockShard`:** One per-core queue pair owning pending submissions ordered strictly `Cleanup > Deadline > Normal` and tracking uncommitted shard writes for cross-shard `Flush` ordering.
* **`BlockBackend` (`fos-g5l9f`, DRV.03 hosted in `blockd`):** where the blocks live. `BlockDeviceRuntime<N, B>` runs over `N`-byte blocks on backend `B`; the device size is the backend's. The backend only reads and writes whole blocks at absolute LBAs the runtime has already bounded, and a write is durable when it returns `Ok`. Every check above stays in the runtime: generations, rights, budgets, priority, shard flush holds and driver-loss fencing. The default is `SimDisk`, the lab's 64-byte in-memory disk (`SIM_BLOCK_BYTES`), so `try_new` and the fixtures are unchanged. `virtio_ring_io::VirtioBlkBackend` drives a virtio-blk disk with 512-byte sectors. A backend can also remember where its device has failed (`fos-hs0yo.2`): `pass_over` names blocks that the device has refused, or that do not hold what was written, and whoever needs a free block asks `has_failed` and takes these last. `reads_are_durable` says of one block whether a write of the bytes that it shows could be left out. The defaults remember nothing and vouch for nothing; the kernel's cache in front of the data volume does both.
* **`read_gpt` (`fos-op9q`):** reads the primary GPT from a backend for `parse_gpt_slice`. The header at LBA 1 must name itself at LBA 1 and an array of 1 to 128 entries of 128 bytes that starts at LBA 2 or later and ends at or before its first usable block, so the read is bounded before anything is allocated. It then reads exactly the array's blocks, once each. A backend refusal stops the read where it happens and returns `BlockError::Backend`.
* **`DriverState`:** `Active` → `LostFencing` (all new submissions fenced, derived capabilities revoked, successor writers refused while hardware transfers remain in flight) → `Quarantined` (on uncertain transfer retirement) or `Active` (new `driver_gen` only after every in-flight transfer is proven retired).

### Write and flush lifetime (§18.2)

Before reading any partition entries, check that the entire usable range
named by the primary header lies on the device. A malformed range stops
the probe at the header, even when its checksum is correct.

Only writes accept FUA and PREFLUSH. Refuse unsupported flags with
`Denied` before charging the region, touching a buffer or dispatching I/O.

Fund the completion, dispatch record and any pending transfer or flush before
charging the region or accessing the device. A refused allocation leaves the
operation retryable. Hold completion space until delivery, including across
unrelated submissions. Flushes charge the same region budget as reads and writes.

A flush covers the earlier writes of its volume generation on all shards.
Later writes cannot extend the wait or invalidate a delivered flush. Confirm
each delayed transfer once, while its volume and driver are current. A failed
device confirmation retains the transfer for retry. Do not let another write
overtake an outstanding write to the same block, or a preflush write overtake
any outstanding write to its volume. Return `OutstandingTransferNotRetired`
before admission so the caller can retry after the earlier write drains.

A run of blocks can be written at once (`submit_write`, `fos-i2zcc`). It is
held to the same rights, range, budget and order, and is stable when it
completes, so it never waits as an outstanding transfer. When it fails, any of
its blocks may have been written.

Even an acknowledged write can still reach storage. Until it is stable, keep
its slot and writer fenced against replacement. A successful volume read
must see acknowledged bytes, even while the underlying media still contains
the previous data. A pending write without an acknowledgement is invisible.
Do not forward any bytes on a failed read. On driver loss, finish
unanswered writes and flushes once with `DeviceGone` and retain the transfer
until hardware retirement is proven for that fenced generation. This status
does not establish whether the device performed the write. Neither retirement
nor a successor driver can replay the old payload.

## Invariants

* `FOS-INV-02`: Every `Read`, `Write`, `Discard`, and `WriteZeroes` checks `lba.checked_add(blocks) <= volume.block_count` and exact `(volume_slot, volume_gen)` before touching storage or destination buffers; range escapes return `OutOfRange` with original `user_data` and untouched destination bytes.
* `FOS-INV-07` and `FOS-INV-19`: Every I/O request charges its caller region's I/O budget; exhausted regions receive `Throttled` without starving cleanup work.
* `FOS-INV-24`: Buffer bounds and authorized transfer directions are validated before device transfer; overlapping `WRITE` capabilities (including whole-device aliases) are refused (`at-most-one` writer).
* `FOS-INV-25`: Cleanup/cancellation requests dispatch ahead of deadline and normal requests when shard queues contend.

## Failures

* `OutOfRange`: Volume-relative `[lba, lba + blocks)` exceeds `volume.block_count` (or overflows `u64`); destination buffer remains byte-for-byte untouched and `user_data` is echoed verbatim.
* `Denied`: Retired `volume_gen`, revoked capability, missing right (`READ`/`WRITE`/`FLUSH`/`DISCARD`), or conflicting second writer on overlapping LBA range.
* `Throttled`: Region I/O budget exhausted; admission refused without corrupting queue state.
* `DeviceGone`: Driver lost or volume quarantined after uncertain hardware retirement; no successor writer may attach until old writer is fenced and all in-flight transfers are retired.
* `MediaError`: Injected bad sector LBA returns typed error preserving request `user_data`. A backend refusal is also completed as `MediaError` at the request's first block, whatever status the backend gave, except `DeviceGone` and `NoMemory`, which stay what they are. A refused read zeroes the destination range, so no device byte remains. A refused write records no transfer. A refused write during `confirm_shard_persistence` returns `BlockError::Backend` and changes nothing: the transfer stays unpersisted, and every flush it holds stays held.
* `NoMemory` (`fos-hs0yo.2`): The driver had no memory for the request. Whoever asked is told of the memory and not of a disk error. The request may still have reached the disk, because a write is one transfer and its flush another. So this counts as a failed write: some of the blocks may have been written, and the disk may show them without having stored them.
* `InvalidGpt`: Bad signature, CRC32 mismatch, out-of-bounds partition range, or overlapping GPT entries fail partition parsing closed. `read_gpt` also refuses a header not at LBA 1, entries other than 128 bytes, no entries or more than 128, and an array before LBA 2, past the first usable block or wrapping, each after reading the header alone.

## Nerve interface

`STO.01` G1 readiness exposes the block ring and GPT partition controls via `fos-nucleus-region sto01 <case>` (`scripts/test_sto01_e2e.py`) and defines the exact binary SQE/CQE contract shared between `blockd`, `ffsd`, and `fos-lab` simulated devices.

## Lab scenarios

* `fos-lnzf`: Parse a real CRC32-verified GPT partition table, mint a volume on partition slot 0, replace slot 0 with a smaller volume bumping `volume_gen`, and verify a request bearing the retired generation is refused even for an LBA inside the new range; also verify a second overlapping writer (including whole-device alias) is refused.
* `fos-bvm7`: Submit a two-block read starting at the last permitted block of a volume; verify `BlockStatus::OutOfRange` with exact original `user_data` and untouched destination buffer; verify region I/O budget exhaustion returns `Throttled` and `Cleanup > Deadline > Normal` dispatch order.
* `fos-gla2`: Issue a write on shard 0 whose persistence is delayed, submit a volume `Flush` on shard 1, verify the `Flush` completion is HELD until shard 0 confirms media stability, and verify both completions arrive matched to their exact original `user_data`.
* `fos-g5l9f` (`nuc19_blockd_*`):
  * A volume write over virtio-blk reaches the device's disk as a write and a flush before it completes, and so does a run of eight blocks (`submit_write`). What is refused reaches no register. A ten-block read takes one session of two requests.
  * Refusals the runtime makes reach no register.
  * Device errors complete as `MediaError`, with no device byte kept even from an earlier session.
  * A silent device is `DeviceGone`.
  * A device whose reset never completes is never touched again.
  * A delayed write reaches the device only when confirmed, and a refused confirmation keeps its flush held.
  * A backend that reports `Ok` or `Throttled` as a refusal still completes as `MediaError`.
  * `SimDisk` moves real bytes through its last block.
* `fos-op9q` (`nuc19_blockd_reads_the_gpt_through_the_virtio_disk`): `read_gpt` over the virtio-blk model reads the header, then each entry block once, and returns the table. Each header bound above is refused after reading LBA 1 alone, even with both CRCs right; four entries read one entry block. A damaged entry array or header and overlapping partitions are still refused by the parser. A device error stops the read at the failing block. Natively, the boot path runs `blockd` over the disk Frame lends it (`drivers.md`).
* `fos-r8vi`: Lose the block driver while a write transfer is in flight; verify new submissions are fenced (`DeviceGone`), successor writer registration is refused while the transfer remains unretired, uncertain retirement quarantines the volume, and successor admission succeeds only after proven hardware retirement.

## Open questions

None at G1. Native NVMe multi-queue hardware binding follows at G3 (plan §18.2).
