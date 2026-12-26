# Physical memory, slab and fallible kernel heap

## Scope

This specification fixes the `FRM.04` physical frame allocator and fallible kernel heap contract (`fos-vxx35`, `fos-a1jl`, `fos-8yod`, `fos-uuj3`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.2, 6.11 and 9.11, `DEC-02`, `DEC-04`, `DEC-19` and `DEC-28`. First gate: `G1` (with `FRM.01` bootstrap `BootFrames` already exercising live order-zero ownership under `G0`).

* **Principal:** Kernel Frame (`fos-frame-mm`, `fos-frame-api`), invoked by Nucleus subsystems (`fos-nucleus-object`, `fos-nucleus-region`, `fos-nucleus-sched`, `fos-nucleus-vm`) and early bring-up after `ExitBootServices`.
* **Supported increment:** Typed `FrameKind` ownership (`Untyped`, `Anon`, `PageTable`, `Dma`, `Sealed`, `Guest`), reserved/boot/free range accounting without double admission (`fos-a1jl`), per-CPU order-zero frame caches, size-class slab allocator with per-CPU magazines and per-node pools over any `FrameSource`, fallible allocation with zero panics under refill exhaustion (`fos-8yod`), counting-allocator allocation-free probe for hot paths (§9.11), and an independent frame-census oracle verifying zero leaks, zero double-frees, and zero published allocations on failed refills.
* **Exclusions:** Multi-order buddy compaction, automatic NUMA page migration, swap/compression (`STO.13`, `G4`), and hardware MTE tag assignment (`FRM.13`). Direct physical-address-to-reference casts never cross above Frame (§6.2).

### The kernel's heap (FRM.01 and FRM.04)

The kernel borrows one contiguous 64-page window from the live
4 KiB frame pool after the root switch. The reserved image holds allocator
metadata. All data pages come from ordinary write-back RAM. Check the
entire proposed window against the new page tables while they are pristine.
Check ownership again at checkout. Zero the window before enabling allocation.
Use one magazine of `KernelSlabHeap` for the smallest size class covering both
size and alignment. Serve larger requests from the same page bitmap. Reject
reentry, non-page-compatible alignment and failed refills without publishing
storage. One lock (`BOOT_HEAP_LOCK_ID`, [locking.md](locking.md)) admits one
CPU at a time. IRQ handlers cannot allocate.

At shutdown disable new allocation, drain magazines and check all slab and
whole-page ownership. Keep the window out of circulation on any failed drain.
Clear and check all bytes before returning the pages. Confirm the original
free count and bitmap. The identity mapping and memory kind remain fixed
throughout.

**Growth (`fos-7pojb`).** The window is the first *block* of the heap
(`KernelHeap`). There are at most `HEAP_BLOCKS` = 16. A block covers 64 page
addresses in a row, and one word says which of these pages belong to it: all
of them in the first block, perhaps fewer in a later one. Each block has its
own page bitmap, page tags and slabs. So a block in which nothing lives can go
without any effect on another.

* **Taking a block.** An allocation tries the blocks in the order of the table.
  If none can serve it, the CPU gives the heap's lock back and asks the pool
  for a block. This must have as many free pages in a row as the request needs.
  The pool offers the highest group of 64 free pages, because single pages
  come from the lowest ones. If no group is entirely free, it offers the one
  with the most free pages among those with a long enough run. The CPU zeroes
  the pages, takes the heap's lock again, adds the block and serves the request
  from it before it gives the lock back, so no other CPU can use the
  pages up in between. If another CPU has made room meanwhile, the request is
  served there and the new block goes back unused. One allocation takes
  at most one block.
* **Giving a block back.** A release can leave a block without anything alive.
  If that is not the first block and another later block is already empty, the
  heap lets the one that is later in the table go. The CPU gives the heap's lock
  back, zeroes the pages and returns them to the pool. One empty block stays, so
  that a caller at the border does not move a block at every call.
  `trim` returns that one too. Whoever counts the pages of the pool calls it
  first.
* **Refusal.** An allocation fails when no block can serve it and the table is
  full or the pool has no suitable group, or when it asks for more than 64
  pages. A failed allocation changes nothing. It can also fail while another
  CPU is still bringing the last block that the pool had. Every caller has
  to cope with a refusal, so this needs no waiting.
* **Locks.** No CPU ever holds the heap's lock and the pool's lock at once. Both
  remain leaves. An allocation is therefore allowed wherever it was before,
  also below another lock and with interrupts masked.
* **Mapping.** The heap can get any page of the pool's window. So the kernel
  checks at the root switch that the new tables map all of them, writable
  and never executable, and does not start otherwise.
* **Shutdown.** First every empty later block goes back. If one is
  left, something in it is alive and the boot fails with `reason=heap_leak`.
  Pages that could not be zeroed stay out of the pool, and the final count then
  fails with `reason=heap_frame_leak`.

Later work adds a magazine for each CPU, pools for each NUMA node, remapping and
the charge of slab bytes to regions.

## Objects and transitions

1. **Frame range ledger (`FrameRange`, `BootFrames`, `TypedFramePool`).**
   * *Owner:* Frame physical memory manager (`fos-frame-mm` / `fos-frame-api`).
   * *Precondition:* Every admitted conventional RAM range is page-aligned (`4 KiB` or `16 KiB` granule per active architecture), non-empty, disjoint from every reserved, loader, runtime, MMIO and non-WB range, and within the configured physical window (`fos-a1jl`). Overlapping or unaligned ranges fail closed before publishing a single frame.
   * *Linearization point:* Atomic or CPU-local bitmap bit clear on `allocate(kind)` and bit set on `release(frame)` after zeroing when transitioning kinds.
   * *Terminal state:* All frames returned to the free set; census total equals `free + allocated + quarantined` at every quiescent boundary.
   * *Recovery path:* Any allocation failure leaves `available` and bitmap state unchanged.

2. **Typed frame token (`FrameToken<K>` / `TypedFrame`).**
   * *Owner:* Caller region or kernel slab backing store.
   * *Precondition:* Acquired from a live `FrameSource` with matching granule and `FrameKind`. Kind transitions (`Untyped -> Anon | PageTable | Dma | Sealed | Guest`, or reuse back to `Untyped`) require prior zeroing (`§6.2`) and, for mapped frames, prior TLB shootdown (`FOS-INV-27`).
   * *Linearization point:* Transition from `Free` -> `Allocated(kind)` -> `Retired` -> `Free`.
   * *Terminal state:* Released exactly once back to its issuing pool; double-release is detected and rejected fail-closed.

3. **Size-class slab cache (`SlabClass`, `SlabPage`, `CpuMagazine`, `KernelSlabHeap`).**
   * *Owner:* Per-CPU `CpuMagazine` (lock-free CPU-local fast path) backed by per-node slab pools (`LockClass::Pool` under [locking.md](locking.md)).
   * *Precondition:* Request size fits within supported power-of-two/size classes (`16, 32, 64, 128, 256, 512, 1024, 2048` bytes for 4 KiB pages; larger allocations acquire whole frames directly). Callers supply an `AllocBudget` / `Cx` budget check before refill.
   * *Linearization point:* Magazine pop/push on the fast path; slab refill acquires one backing `FrameToken` from `FrameSource` BEFORE carving object slots and publishes the slab to the class only after full initialization.
   * *Terminal state:* Empty slabs return backing frames to `FrameSource` on drain/teardown so total frame capacity is conserved (`fos-8yod`).
   * *Recovery path:* If `FrameSource::alloc_frame` or `AllocBudget::charge` fails during a slab refill, no partial slab is published, no object pointer/handle is returned, and every previously reserved slot or frame is rolled back cleanly.

4. **Allocation counter (`AllocProbeGuard`).**
   * *Owner:* Caller hot path (`page-cache hit`, `ring submission`, `direct-switch call`, IRQ handlers).
   * *Precondition:* Enters a scoped zero-allocation window on the current CPU.
   * *Linearization point:* Any slab or frame allocation attempted while `forbid_alloc_depth > 0` increments the violation counter and fails closed with `AllocError::AllocationForbidden`.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `fos-frame-api` is `#![forbid(unsafe_code)]`; any raw backing-memory access lives solely inside ledgered `fos-frame-mm` (`registries/unsafe-crates.toml`). | `registry-check` (`GOV.02`) and MIR post-expansion unsafe audit (`GOV.09`). |
| `FOS-INV-07` | Every slab refill and frame request checks budget before allocating and rolls back completely on failure. | Exhaustion & refill-failure tests (`fos-8yod`) verifying zero leaked frames and exact conservation. |
| `FOS-INV-09` | Per-CPU magazines take no cross-CPU lock; per-node refills respect `LockClass` ordering in [locking.md](locking.md). | `CpuLockState` enforcement + Miri tests. |
| `FOS-INV-11` | `FrameKind::PageTable` and writable slab/anon frames are never simultaneously executable; W^X forbids RWX transitions. | Mapping audit and typed kind-transition oracle. |
| `FOS-INV-27` | Frames marked mapped or DMA-pinned enter quarantine until TLB/DMA retirement is acknowledged before returning to `Free`. | Stale-reuse negative control in `FrameCensusOracle`. |
| `FOS-INV-48` | Component/arena teardown releases each slab object and backing frame at most once and leaks zero frames across repeated abandonment cycles. | `FrameCensusOracle` census equality check before and after repeated alloc/free/refill-fail cycles. |

## Failures

* **Overlapping or reserved range admission (`fos-a1jl`):** Any overlap between reserved/boot ranges and free conventional RAM fails range construction with `MmError::OverlappingRange` (or excludes the exact reserved subrange before admitting free pages so every frame is accounted for at most once).
* **Slab refill exhaustion (`fos-8yod`):** Every slab refill path returns `Err(MmError::OutOfMemory)` without panicking, without publishing a half-initialized slab, and without losing any frame capacity.
* **Double free or foreign frame release:** Returning a frame or slab slot that is already free, belongs to another class, or has an invalid generation returns `Err(MmError::DoubleFree)` / `Err(MmError::InvalidSlot)` and is caught by `FrameCensusOracle`.
* **Allocation inside a forbidden hot path:** Attempting to allocate inside an `AllocProbeGuard` window returns `Err(MmError::AllocationForbidden)` without consuming backing frames.
* **Interrupted/partial refill:** Refill is staged locally and linked into the pool only after backing frame acquisition and metadata initialization succeed; interruption before publication frees the backing frame back to `FrameSource`.

## Nerve interface

`FRM.04` is an internal Frame memory mechanism with no direct external Nerve RPC surface.

* **Caller:** Kernel Nucleus (`fos-nucleus-*`) and Frame bring-up (`fos-boot`, `fos-frame-x86_64`, `fos-frame-aarch64`).
* **Rights & effects:** Kernel-internal only; effects are memory-budget-bounded (`R1` reversible within the caller's region).
* **Evidence & fields exposed:** The `FOS_BOOT:ready` line exposes the granule, frame census, heap page count, slab-use flag and reclaimed page count. Keep physical addresses, pointers and untrusted payload bytes off the console (`docs/spec/boot.md`).

## Lab scenarios

1. **Reserved/boot overlap accounting (`fos-a1jl`):** Feed overlapping reserved, loader, and conventional RAM ranges into the range normalizer; assert every physical frame is classified into at most one disjoint state (reserved, boot-used, or free), invalid overlaps are refused or carved deterministically, and a seeded double-counted range fails `FrameCensusOracle`.
2. **Slab refill failure & exhaustion (`fos-8yod`):** Configure a bounded `FrameSource` and inject failure at every single slab refill site (`1..=N`) across all size classes (`16..=2048` B) plus per-CPU magazine flush/drain; verify zero published allocations on failure, zero lost frames after full free, exact byte-pattern integrity across reuse, and Miri clean (zero UB, zero leaks).
3. **Hot-path zero-allocation probe (§9.11):** Enter `AllocProbeGuard` and verify hot-path operations allocate zero times while a seeded allocation attempt inside the guard is refused and reported.
4. **Native QEMU census (`fos-uuj3`):** Exhaust and restore all live free frames twice on both `x86_64` and `aarch64` guests, then exercise the slab allocator over live `BootFrames` with exact before/after frame restoration. Keep Simulated (lab/Miri) and Native (QEMU) observations strictly separated.
5. **Growth of the heap (`fos-7pojb`):** The real `KernelHeap` and the real `BootFrames`, each behind its real lock, on two to four virtual CPUs. They allocate and release runs and small objects in a seeded order. A model knows every page and every allocation. It accepts no overlap of two live allocations, no allocation in a page that the heap does not hold, no page that heap and pool both have, no page that goes back unzeroed or with something alive in it, and at the end no missing page. With enough memory it also accepts no refusal. Small pools and fragmented ones produce refusals, and after each run every page is back. Four planted defects must be found: a block returned while it is in use, one returned without zeroing, one that the pool hands out twice, and one that the heap took in vain and loses. Unit tests cover the full table, blocks with gaps, blocks returned in any order, and a wrong release.
6. **Growth in the guest (`fos-7pojb`):** After its run of programs the kernel takes runs of 64 pages until the heap refuses, compares what it has written into each, and releases them. The `FOS_VM:programs` line names the number of runs (`runs=`). It has to be 16, because nothing else lives on the heap then, and no page of the pool may be missing afterwards.

## Open questions

* **`OQ-MM-01` (default, owner: kernel):** Whether 16 KiB granule builds (`FRM.15`) add a `4096`-byte slab class in addition to `16..=2048` bytes. Default for `G1` (`4 KiB` granule): size classes `16, 32, 64, 128, 256, 512, 1024, 2048` bytes, with `> 2048` bytes served directly by whole frames.
* **`OQ-MM-02` (default, owner: kernel):** Per-CPU magazine batch size (`16` objects default for `G1`; tunable later under adaptive decision contract C7 with fixed `16` as deterministic fallback).

---

## NUC.09 — Memory objects, pager protocol and single page cache

### Scope

Fixes the `NUC.09 G1` contract (`fos-hs0yo`: `fos-4izm`, `fos-unu8`, `fos-5njt`, `fos-zr6d`, `fos-a5k7`, `fos-ivw8`, `fos-ejlt`, `fos-fu4x`, `fos-hpjh`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§9.2, 9.7, 9.8, 9.9 and 9.10, `DEC-12`, `FOS-INV-16`, and `FOS-INV-31`.

* **Owner:** Kernel Nucleus (`fos-nucleus-region::page_cache`), strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
* **Supported G1 increment:** Typed memory objects (`Anonymous`, `PagerBacked`, `Physical`, `SealedDepot`, `SealedFileSnapshot`, `SealedAnonymous`) with monotone `NO_DUMP` and preserved creator `home_zone` attribution (`fos-4izm`); generation-bound pager faults `(object_id, object_gen, mount_gen)` rejecting stale remount replies (`fos-unu8`); fault coalescing without holding cache locks over pager IPC plus single-waiter cancellation (`fos-5njt`); single coherent page cache uniting shared mappings and descriptor reads with distinct private COW and snapshot versions (`fos-zr6d`); stable frozen writeback images that preserve concurrent redirties and propagate sticky writeback errors to every holder (`fos-a5k7`); contiguous prefix durability `staged >= visible >= durable` (`fos-ivw8`); truncate/revocation access fencing with pinned-frame quarantine until all references retire (`fos-ejlt`); and preallocated zero-allocation S3-FIFO + reserved-writeback reclaim under dirty-RAM saturation without ever evicting `SealedAnonymous` frames (`fos-fu4x`).
* **Exclusions:** G4 swap/compression (`STO.13`), adaptive reclaim/readahead tuning (`NUC.15` G2), and multi-node NUMA migration.

### Invariants (`NUC.09`)

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-16` | Single `CacheFrame` per `(vmo_id, page_index)` shared across `read` and coherent mappings; private COW and `SealedFileSnapshot` retain distinct frames; `durable_epoch` advances only across contiguous durable write prefixes (`staged >= visible >= durable`). | `PageCacheRuntime::verify_invariants()` + `fos-zr6d` / `fos-ivw8` lab controls. |
| `FOS-INV-31` | Failed writeback keeps `dirty = true` and bumps `sticky_error_epoch` until reported to every live holder; redirty during stalled writeback (`dirty_gen > frozen_dirty_gen`) prevents old ACK from clearing dirty debt; `SealedAnonymous` and unbacked `SealedFileSnapshot` frames are never discarded clean or evicted. | Dirty-page census in `verify_invariants()` + `fos-a5k7` / `fos-4izm` / `fos-fu4x` controls. |

### Failure, cancellation and zero-allocation rules (`NUC.09`)

* **Sealed immutability:** Writes and truncates through any sealed VMO or alias (including handles created prior to sealing) return `CacheError::SealedImmutable` while preserving exact bytes and `home_zone` charge.
* **Stale pager reply:** A reply whose `(object_id, object_gen, mount_gen)` disagrees with the live VMO or pending request returns `CacheError::StalePagerGeneration` without publishing any frame.
* **Fault waiter cancellation:** Cancelling one waiter on a coalesced page fault leaves surviving waiters intact and never holds any cache lock across pager IPC.
* **Truncate/revocation quarantine:** Truncated or revoked frames with `pin_count > 0` enter `QuarantinedPinned`, fail all new accesses with `CacheError::AccessFenced`, and cannot be reused until `pin_count` drops to zero (scrubbing `no_dump` frames before returning to the free list).
* **Dirty-RAM saturation (§9.10):** Emergency reclaim executes solely over preallocated reserve writeback slots and preallocated S3-FIFO / free-frame storage with zero heap allocations (`AllocBudget::new(0)`), respecting per-zone dirty quotas and preserving `SealedAnonymous` frames. It frees clean pages and stages dirty ones. A staged page stays dirty and its epoch is not durable until the pager reports a successful write; after a failure the page is kept and every holder sees `CacheError::StickyWritebackError`. While all progress depends on writes in flight, reclaim returns `CacheError::ReserveExhausted`.

### Lab scenarios (`fos-hpjh`)

Joined by `scripts/test_nuc09_e2e.py` (clean-fixture double-run deterministic replay) covering all eight frozen rows: `fos-4izm`, `fos-unu8`, `fos-5njt`, `fos-zr6d`, `fos-a5k7`, `fos-ivw8`, `fos-ejlt`, and `fos-fu4x`.
