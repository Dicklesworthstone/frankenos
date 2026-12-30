# Physical memory, slab and fallible kernel heap

## Scope

This specification fixes the `FRM.04` physical frame allocator and fallible kernel heap contract (`fos-vxx35`, `fos-a1jl`, `fos-8yod`, `fos-uuj3`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.2, 6.11 and 9.11, `DEC-02`, `DEC-04`, `DEC-19` and `DEC-28`. First gate: `G1` (with `FRM.01` bootstrap `BootFrames` already exercising live order-zero ownership under `G0`).

* **Principal:** Kernel Frame (`fos-frame-mm`, `fos-frame-api`), invoked by Nucleus subsystems (`fos-nucleus-object`, `fos-nucleus-region`, `fos-nucleus-sched`, `fos-nucleus-vm`) and early bring-up after `ExitBootServices`.
* **Supported increment:** Typed `FrameKind` ownership (`Untyped`, `Anon`, `PageTable`, `Dma`, `Sealed`, `Guest`), reserved/boot/free range accounting without double admission (`fos-a1jl`), a cache of single pages for each CPU, a size-class slab allocator over any `FrameSource` with a cache of objects for each CPU (no pools for each NUMA node yet), fallible allocation with zero panics under refill exhaustion (`fos-8yod`), counting-allocator allocation-free probe for hot paths (§9.11), and an independent frame-census oracle verifying zero leaks, zero double-frees, and zero published allocations on failed refills.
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
CPU at a time to the slabs and pages. In front of them each CPU has a cache
(below). IRQ handlers cannot allocate.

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
  served there and the new block goes back unused. At most one block joins the
  heap for one allocation.
* **Giving a block back.** A release can leave a block without anything alive.
  If that is not the first block and another later block is already empty, the
  heap lets the one that is later in the table go. The CPU gives the heap's lock
  back, zeroes the pages and returns them to the pool. So one empty block stays,
  and a caller at the border does not move a block at every call. More than one
  can stay after the caches were emptied (see "Blocks" below). `trim` returns all
  of them. Whoever counts the pages of the pool calls it first.
* **Refusal.** An allocation fails when no block can serve it and the table is
  full or the pool has no suitable group. Before that the caller has emptied the
  caches and given the empty blocks back to the pool (see "Running short" below).
  A request for more than 64 pages is refused at once and moves no memory.
* **Pages under way.** While a CPU brings a block or takes one away, nobody else
  can use its pages. A CPU that asks the pool for the last time just then can be
  refused, although they are free before and after. Waiting would be worse: the
  caller may hold a lock that the other CPU needs. Every caller has to cope with a
  refusal anyway.
* **Locks.** No CPU ever holds the heap's lock and the pool's lock at once.
  Beneath either of them only the lock of one cache is taken. An allocation is
  therefore allowed wherever it was before, also below another lock and with
  interrupts masked.
* **Mapping.** The heap can get any page of the pool's window. So the kernel
  checks at the root switch that the new tables map all of them, writable
  and never executable, and does not start otherwise.
* **Shutdown.** First every empty later block goes back. If one is
  left, something in it is alive and the boot fails with `reason=heap_leak`.
  Pages that could not be zeroed stay out of the pool, and the final count then
  fails with `reason=heap_frame_leak`.

### Caches for each processor (FRM.04, `fos-gmu0o.20`)

A program that touches new memory needs a page, and a system call needs a few
small objects. Two programs on two processors must not wait for each other
there. So each processor keeps some free pages and some free objects of its own.
The pool and the heap stay the owners of everything. A cache is a loan that they
can call back at any time.

**Common to both.** There is a cache for each processor number below 128. A
processor with a higher number works without one. A cache has a lock of its own
and is open or closed. It is closed at first. Only an open cache takes something
in. A closed one is empty, or somebody is emptying it. "Own" means the cache of
the processor on which the caller runs. The caller masks interrupts before it
asks for the number. The wrong cache would do no harm, because its lock protects
it, but it would make processors share a lock.

The pool's lock and the heap's lock are called the *common* locks here.

* **Order.** Whoever holds a common lock may take one lock of a cache beneath it,
  and gives it back before it takes the next. Beneath the lock of a cache no
  other lock is ever taken. So nobody who holds a cache waits for anybody.
* **Moving.** Something goes from the owner into a cache, or back, only while
  both locks are held. It is never on its way, where neither a count nor a search
  could see it.
* **Second look.** A processor that finds its cache empty, full or closed gives
  that lock back before it takes the common one. Somebody else may use the cache
  in between. So it looks at the cache again once it has both locks.
* **Interrupts.** The locks mask interrupts, and no handler allocates. If the mask
  does not hold, the pool refuses the call with `IrqNotMaskedWhileHeld` and
  changes nothing. The heap's locks serve the call and count the violation
  (`irq_violations`).

**Pages.** A cache has room for 32 page numbers.

* **Taking one.** The last page that came in leaves first. The caller takes only
  the lock of its own cache. If that is empty or closed, the caller takes the
  pool's lock once: it gets the lowest free page, and up to 15 more move into the
  cache.
* **Giving one back.** The page goes into the own cache. If that is full or
  closed, the caller takes the pool's lock once. From a full cache it returns the
  16 pages that have been there for the longest time, and the page goes in. A
  closed one opens for it, or the page goes into the pool. A mapped page goes
  into quarantine as before, through the pool.
* **How often.** After a refill 15 pages are in the cache, and after a return 17.
  So at least 15 further requests need no lock but the own one. That does not
  hold if the pool has too few pages for a whole refill, or if somebody empties
  the caches.
* **Which state.** The pool has one more bit for each page of its window: `lent`.
  It says that somebody has the page and that it is neither mapped nor in
  quarantine. So a page has the bit `free`, `lent`, `mapped` or `quarantined`, or
  none of them if it is in a cache, and never two. One atomic step sets or clears
  `lent`, while the pool's lock or that of a cache is held. Clearing it is the
  release. Of two releases of one page only the first finds the bit set, on
  whichever processors they run. The second goes to the pool, which looks why, and
  is refused with `DoubleFree`. That holds until somebody gets the page again. From
  then on a number that is too old cannot be told from the right one, as before.
  The other three bits change only under the pool's lock.
* **When a cache may be filled.** The pool must have 16 free pages for each
  processor number up to the highest whose cache has been open, or up to the
  own one if that is higher. The page of the call itself does not count.
  Otherwise a closed cache stays closed and an open one gets no refill. The
  caller itself is served in any case.
* **Running short.** A caller that finds no page in the pool still holds the
  pool's lock. It visits the caches one after the other, moves their pages back
  into the pool and closes them. That is at most 32 pages under each of these
  locks. Then it looks again. No cache opens without the pool's lock, so at this
  moment every free page is in the pool. The caller is refused only if there is
  none. As long as all caches are closed, the next refusal needs no second visit.
  Because of the rule above, requests for any single page cause the next visit
  only after at least as many trips to the pool as there are caches to visit. A
  request for a block, or for a page above some address, can be refused while the
  pool has many other pages. Then a cache may open right after it, and the next
  such request visits the caches again. Above the window the pool can lend 64
  pages at the same time and no more, so there a request can be refused although
  a page is free.
* **Who else needs that.** A request for a page above some address, and one for a
  block of the heap, do the same before they are refused. So do the steps that
  need the pool in one piece: the census, the first window of the heap and its
  return, and the place for the page records. The check of all invariants does it
  too. After its visit no page is in a cache, so each page must have exactly one
  of the four bits, even while other processors go on.
* **Counting.** The number of free pages is what the pool has, plus the length of
  each cache. The caller holds the pool's lock and reads the lengths without the
  locks of the caches. Nothing moves between the pool and a cache meanwhile. So a
  page that is free for the whole count stays where it is and is counted once. One
  that somebody takes or gives back meanwhile may be missing, or be seen in two
  caches one after the other. The work does not grow with the size of the memory.
* **Contents.** A cached page has the bytes of its last owner, as one in the pool
  does. Whoever promises zeros writes them after it has taken the page.

**Objects of the heap.** A cache has a stack for each size class: 16 objects for
classes up to 512 bytes, 8 for 1024 and 4 for 2048. Larger requests take
whole pages under the heap's lock, as before.

* **Allocating.** The last object that came in leaves first, under the own lock
  alone. If there is none, the caller takes the heap's lock once. It serves the
  request, and as many further objects as half a stack holds move into the cache.
  Those come only from slabs that exist already, in the block that served the
  request. A refill never begins a slab or asks the pool for a block.
* **Releasing.** An object goes into the stack of its class in the own cache, no
  matter which processor allocated it. If the stack is full or the cache is closed,
  the caller takes the heap's lock once. From a full stack it returns the older
  half, and the object goes in. It stops early if a block leaves the heap by that.
  The block goes back to the pool after both locks are free, as above. A closed
  cache opens for the object, or the object goes into its slab.
* **When a cache opens.** Nobody may want all caches empty at that moment. The
  heap also needs a free page for each cache number up to the highest that has ever
  been open, or up to the own one if that is higher. 32 free pages are always
  enough. Otherwise the cache stays closed, and the heap serves only the call
  itself.
* **Wrong releases.** The heap has a map that can be read and changed without a
  lock. For each page of a block it has a word with the page's address and the size
  class of its objects, and for each object a bit that says whether somebody
  outside the heap and the caches has it. A release looks for the word with its own
  address and class, and clears the bit before it does anything else. If there is
  no such word, or if the bit was not set, the heap ends as before and gives
  nothing any more. An allocation asks for that before it looks into its cache, so
  one that has just asked can still get an object there. A wrong release is not
  noticed if somebody has got an object of that class at that address anew by
  then. It takes that away from its new owner. The word and the bit are two steps.
  If the page or the block changes between them, a wrong release can take any
  object at that place of the table.
* **Which block.** Blocks come and go under the heap's lock while others release
  without it. Two blocks can have one address and different pages. So a release may
  not put together what it read about a block in several steps. The one word is
  enough: no page is in two blocks, and nobody takes the block away in which an
  object lies that its owner has not given back.
* **Running short.** If the heap's blocks are too full, the caller asks the pool
  for a block first. If the pool has none, or the table of blocks is full, the
  caller closes and empties the caches of all processors and tries again. It
  holds the heap's lock only for one stack at a time, because there can be many
  objects. The heap counts the callers that are doing this, and no cache opens
  meanwhile. So at this try nothing is in any cache. If it is served, the caller
  takes at most one empty block back to the pool. If not, it takes all of them
  back, one after the other, looks at the heap again and asks the pool once more,
  whether it had a block to give back or not. Some pages of a block and some of the
  pool can make up the run that was missing, and another caller can have brought
  something back since the first time. A caller zeroes up to 17 blocks: 15 empty
  ones, and one from the pool each time that it asks there. As long as the table is
  full, it does not ask the pool. As long as all caches are closed, the next
  refusal need not visit them again.
* **A caller that is stopped there.** If the caller had interrupts on, they are on
  between these steps. If it loses its CPU, no cache opens until it goes on. A
  closed one then costs the others the heap's lock for each call, but nobody waits
  for the caller.
* **Blocks.** An object in a cache keeps its slab, and so its block. Up to 15
  blocks can stay in the heap because of that although nothing lives in them.
  `trim`, `finish` and a request that the heap would otherwise refuse empty the
  caches. After such a request was served up to 14 empty blocks can stay. One goes
  whenever a release empties a further one. A request to the pool for a page takes
  nothing from the heap. It can be refused while the heap has such blocks.

**What this does not promise.** It says which locks a call takes and how often. It
makes no claim about time. Pools for each NUMA node, larger groups of pages,
remapping and the charge of slab bytes to regions come later.

### Pages kept for the volume (`fos-hs0yo.2`)

A write to a file stays in memory until somebody syncs the file. The last
`close` and the end of a program write it back, and nobody can do that again
later. So a program that fills the kernel's memory must not cost another one its
bytes. The heap keeps 64 pages in a row for this, the *kept block*.

* **When there is one.** The kernel takes the block from the pool when it has mounted
  a data volume and before it runs the programs of the slot. If the pool has none,
  the boot ends with `reason=heap_kept_block`. A guest without such a volume has no
  kept block. Its pages have left the pool by the time the kernel counts what the
  programs can have. `trim` leaves the block alone. `finish` zeroes it and gives it
  back.
* **Who gets a page of it.** One user at a time, for one step. A step is one loan of
  the disk: one look at the volume, one change of it, or one record of the audit
  log, with all that the disk's driver asks for meanwhile. The kernel lends the disk
  to a program's calls in a single function, and the step begins and ends there. So
  a new operation cannot be forgotten. A step within a step belongs to it. Nobody
  else gets a page of the block, however short memory is.
* **First, not last.** While the step runs, each of its requests gets whole pages of
  the kept block, a small one too. So the block serves at most 64 requests at a
  time. The heap's blocks and caches are asked only if the kept block cannot serve
  one. So a step takes the same way with a full heap and with an empty one, and each
  ordinary run tests it.
* **How many are enough.** The heap counts the most pages that were out at once,
  and the requests that the block could not serve. After such a request a boot that
  went well otherwise fails at the end with `reason=heap_kept_small`, also if the heap
  had enough memory that time. So a new buffer that no longer fits is found with
  memory to spare. The kernel prints both numbers in the line `FOS_HEAP:kept`.
* **What may lie there.** Only what is gone when the step ends. A page that is still
  out then would be missing in the next one. The heap counts these pages, and a boot
  that went well otherwise fails at the end with `reason=heap_kept`. What the kernel
  remembers of the disk lives longer, so none of it lies there. The copies of blocks
  and the list for the [way back](trap-and-user.md) of a change are taken at the
  mount, before there is a kept block, and used again and again. The first block of
  the kept program is taken between two steps, from the ordinary heap.
* **What lies outside of the step.** A change of the volume asks the program's policy
  before it and settles with it afterwards. That needs no memory, because each table
  of the policy has room for one more entry than it holds. The start of the program
  makes that room. A call that leaves an effect open for longer, such as the
  beginning of a connection, first makes room for its own entry and one more. Either
  can be refused, before it has done anything.
* **Releasing.** The address says that a page belongs to the kept block, because the
  block does not move from the mount to the end. A release ends the heap if no such
  page is out, or if it names another number of pages. That is all it compares. As
  with the objects above, a wrong release is not noticed if somebody has got the same
  page anew by then.
* **Lock.** The map of the block's pages lies behind the heap's lock. The block
  needs no lock of its own, and nobody waits for it.
* **Who the user is.** Loaded programs run on the boot processor, and no other
  thread runs there meanwhile. So today the user is that processor. A step waits for
  the disk without giving it up. When Linux programs run on every processor (step 8 of
  `fos-gmu0o.3.12`), the user is the thread that holds the volume's lock, on
  whichever processor it runs. The lock then makes the others wait. Without it a
  second user is refused, and its step uses the ordinary heap. Whoever ends a step
  that is not its own ends the heap.

A disk that refuses a write is another matter. Then the step fails as before, and
the audit log says which bytes are lost
([trap-and-user.md](trap-and-user.md)).

## Objects and transitions

1. **Frame range ledger (`FrameRange`, `BootFrames`, `TypedFramePool`).**
   * *Owner:* Frame physical memory manager (`fos-frame-mm` / `fos-frame-api`).
   * *Precondition:* Every admitted conventional RAM range is page-aligned (`4 KiB` or `16 KiB` granule per active architecture), non-empty, disjoint from every reserved, loader, runtime, MMIO and non-WB range, and within the configured physical window (`fos-a1jl`). Overlapping or unaligned ranges fail closed before publishing a single frame.
   * *Linearization point:* The `lent` bit of a page is set on allocation and cleared on release, under the pool's lock or that of a cache. A refusal takes effect while the pool's lock is held, every cache is closed and no page is free.
   * *Terminal state:* All frames returned to the free set; census total equals `free + allocated + quarantined` once the caches are empty.
   * *Recovery path:* Any allocation failure leaves `available` and bitmap state unchanged.

2. **Typed frame token (`FrameToken<K>` / `TypedFrame`).**
   * *Owner:* Caller region or kernel slab backing store.
   * *Precondition:* Acquired from a live `FrameSource` with matching granule and `FrameKind`. Kind transitions (`Untyped -> Anon | PageTable | Dma | Sealed | Guest`, or reuse back to `Untyped`) require prior zeroing (`§6.2`) and, for mapped frames, prior TLB shootdown (`FOS-INV-27`).
   * *Linearization point:* Transition from `Free` -> `Allocated(kind)` -> `Retired` -> `Free`.
   * *Terminal state:* Released exactly once back to its issuing pool; double-release is detected and rejected fail-closed.

3. **Size-class slab cache (`SlabClass`, `SlabPage`, `CpuMagazine`, `KernelSlabHeap`).**
   * *Owner:* The kernel's heap, whose slabs lie behind its one lock. The cache of a CPU (`HeapCache`) borrows objects from them and has a lock of its own ([locking.md](locking.md)).
   * *Precondition:* Request size fits within supported power-of-two/size classes (`16, 32, 64, 128, 256, 512, 1024, 2048` bytes for 4 KiB pages; larger allocations acquire whole frames directly). Callers supply an `AllocBudget` / `Cx` budget check before refill.
   * *Linearization point:* For an allocation the pop from the cache, or the slot in the slab when the heap serves the request itself. For a release the step that clears the object's bit decides which of two releases counts, and the push into the cache or the return to the slab makes the object free for others; slab refill acquires one backing `FrameToken` from `FrameSource` BEFORE carving object slots and publishes the slab to the class only after full initialization.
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
| `FOS-INV-09` | A request that a CPU's own cache serves takes no lock but that cache's. The lock of a cache is the innermost one, beneath at most the pool's or the heap's ([locking.md](locking.md)). | For the pool the lab reads from the real locks which of them each CPU holds at every switch (scenario 7). For the heap it notes each lock that a call takes and gives back (scenario 8). In both it compares the locks of an allocation or a release with the rule. |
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
7. **Caches of pages (`fos-gmu0o.20`):** The real `BootFrames` on two to four virtual CPUs. They take and return single pages, pages above an address and blocks, map pages and put them into quarantine, and count what is free. There are large pools, where the caches do most of the work, and small ones, which run short all the time. A model knows who has each page. For each call it knows the least number of pages that were certainly free at any moment of it. The model accepts no page that somebody has already, no refusal if that number was above zero, and no count that leaves out a page that was free throughout or has more than were free at its beginning and came back since. In a race of its own one processor gives a page back while another one does the same, gives back the block to which it belongs, or puts it into quarantine, and only one of them may succeed. At each switch the lab reads from the locks which CPU holds them. It accepts nothing, the own cache, the pool, or the pool with one cache beneath it. In a quiet pool it does each kind of call from each state of the caches and compares the locks taken with a table: the own cache alone if that can serve the call, and the pool's lock once if not. Planted defects must be found: a refill that leaves its pages in the pool too, a return that loses one, a refusal without a visit to the caches, a visit that leaves the caches open, a count without the caches, a page that goes into a cache while it is in another one, a release that reads the bits of `lent` and writes them back in a second step, and a mask that does not hold.
8. **Caches of objects (`fos-gmu0o.20`):** Scenario 5 runs with the caches. In addition two to four callers use the real `KernelHeap` and its real caches with only one block, most of which is in use. By turns each of them wants many small objects of every size class and only a few, and now and then some whole pages. They also give back what others got. Two callers can be threads of one CPU, so that one goes on between two steps of the other, and one can be on a CPU without a cache. The model knows who has each object, and since when nothing has been in a page of the heap. In a page in which somebody has had an object all the time it also knows since when each place has been free. It accepts no overlap. It counts what was certainly free during the whole call, one object for each empty page and the free places of its class in the others. It accepts no refusal of a small object if that is more than the other requests under way can have taken. It judges the refusal of whole pages if no other request is under way at its end. It accepts no refusal at all if the pool could have given a group with enough pages in a row during the whole call, and none before the pool was asked twice. Pages on their way between heap and pool do not count as free. For each call it compares the locks with the rule: the own cache alone if that can serve the call, and otherwise the heap's lock once with the own cache beneath it. Only a call that needs the pool goes on after that. At the end no object is marked as in use, `finish` empties the caches, and then every page is back. A caller does not change its CPU within a call here. Planted defects must be found: an object that moves to the stack of another class, one that lies in a stack twice, one that is lost when half a stack goes back, a refusal after a visit to the own cache alone, and a cache that is changed without its lock. A unit test covers an object that comes back twice.
9. **Two calls of the heap in every gap (`fos-gmu0o.20`):** The real heap, caches and pool as in scenario 8. One caller stops once, before each of its steps in turn, while another one does all that it wants or gets as far as a lock that the first one holds. In the first setting two blocks of the heap have one address, and the pool has a whole block. The calls are a release, an allocation of an object, of three pages and of a whole block, `trim`, and the exchange of one of the two blocks for another. This is for a release that puts the address and the pages of a block together from two looks. The test insists that between the two a block with another address took the place at which a release was looking. In the second setting two pages in a row are free but for an object in a cache. The calls are an allocation of these pages and one of an object. A planted defect must be found there: caches that open again before the last try. Random schedules hardly ever show it.
10. **Pages kept for the volume (`fos-hs0yo.2`):** The real heap, caches and pool as in scenario 8, with a pool that gives the kept block and only six pages more. Two to four callers, two of them threads of one CPU in some runs, take what they can get. By turns one of them makes a step under the volume's lock: it asks for objects and runs, up to eight pages at once and six things at a time, gives them back, and gives back what it had before the step. The model accepts no refusal within a step, no page of the kept block for anybody else, and no other page for the step. It insists that others were refused something while a step went on. The user is the caller here, not its CPU. Planted defects must be found: every caller has the same number, a user that changes its number within a step, a request of a step that is refused while the block has room, a step that never ends, a page that outlives its step, and a kept block that does not come back. Here nobody gives back what another caller got, and each request of a step fits. Unit tests cover a request that does not fit, a wrong release, and a step that somebody else ends.

## Open questions

* **`OQ-MM-01` (default, owner: kernel):** Whether 16 KiB granule builds (`FRM.15`) add a `4096`-byte slab class in addition to `16..=2048` bytes. Default for `G1` (`4 KiB` granule): size classes `16, 32, 64, 128, 256, 512, 1024, 2048` bytes, with `> 2048` bytes served directly by whole frames.
* **`OQ-MM-02` (default, owner: kernel):** Size of the caches for each CPU (`32` pages and `16` objects of a class up to 512 bytes, half of that in one move; default for `G1`; tunable later under adaptive decision contract C7 with these fixed numbers as deterministic fallback).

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
