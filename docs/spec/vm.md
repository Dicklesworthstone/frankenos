# Address spaces, areas and mappings

## Scope

This specification covers the `NUC.05` G1 virtual-memory model (`fos-ovzy`, `fos-i2be`, `fos-r0w8`, `fos-5z37`, `fos-bjud`, `fos-urkl`, `fos-molk`, `fos-71g2`; parent `fos-rsvl8`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§9.1–9.6, 9.10 and 9.12, Appendix A.3–A.4, `DEC-20`, `DEC-25`, `FOS-INV-11` and `FOS-INV-27`. First gate: `G1`. The plan retains precedence.

* **Principal:** Nucleus virtual memory (`fos-nucleus-vm`), called by the native ABI dispatcher (`vm_map`, `vm_unmap`, `vm_protect`, `vm_move`, `area_create`, `area_destroy`, `vmo_create`, `vmo_seal`, `vmo_clone`, `as_clone`) and by region close. Hardware page-table register writes and physical IPIs live in Frame arch crates, not in this model.
* **Supported increment:**
  * address spaces over a fixed canonical user range at both 4 KiB (4-level, 512-slot) and 16 KiB (3-level, 2048-slot, Arm64) granules, each with a tree of attenuated areas (`MAP`, `UNMAP`, `PROTECT`, `SUBDIVIDE`);
  * mappings linked on both their owning region's mapping list and their backing object's per-object reverse index, with fixed G1 per-space and per-region limits, budget charges, mapping rules (§9.3 rules 1–4), and a per-frame writable-and-executable census;
  * sparse page-table companions (`table.rs`) and base-page demand faults (`fault.rs`) including pinned backing (`vmo_pin`);
  * per-root-slot lock-ordered multi-root range edits (`locking.rs`, `vm_move`, `fos-r0w8`) with zero whole-address-space lock (`DEC-20`) and atomic rollback on last-slot failure;
  * two-phase generation-revalidated reverse walks outside mapping locks (`reverse.rs`, `fos-5z37`);
  * separate per-CPU execute publication (`exec_pub.rs`, `sync_icache_for_exec`, `fos-bjud`) with parked-CPU exclusion and re-entry barriers;
  * frame pin/external-writer tracking, `FrameEpoch` COW freeze with delayed-writer shootdown and competing-fault parking (`cow.rs`, `fos-molk`), and safe pinned/unpinned cloning (`clone.rs`, `vmo_clone`, `as_clone`, `WIPE_ON_CLONE`, monotone `NO_DUMP`, `fos-urkl`);
  * interleaved protect, unmap, move, fault, region-close and teardown histories checked against an independent flat reference at both 4 KiB and 16 KiB granules (`fos-71g2`).
* **Exclusions:** These remain outside this model or deferred to their own work items:
  * hardware `CR3`/`TTBR0` programming, real SMP IPI delivery, and the QEMU G1 boot fault/clone stress suite (`FRM.05`, `fos-pcex`, `fos-rsvl8` native verification);
  * pager-backed objects (`NUC.09`);
  * huge pages, per-CPU address ranges and NUMA (`NUC.06`);
  * `CODEGEN` areas and rules 4–5 (`SEC.09`, `GFT.12`);
  * second-stage guest mappings (`VMM.01`);
  * the loaded program of `fos-jotdz` ([trap and user](trap-and-user.md)). Frame maps its segments `R`, `RX` or `RW`, user, non-global and never writable and executable, in one fixed 2 MiB range of its own over frames it holds for that purpose, not through an area or mapping of this model.

  This crate models deterministic single-threaded and interleaved multi-CPU protocol histories in `Simulated` evidence. It makes no claim about live hardware TLBs, SMP cache-coherence timing, or the `PL-vm` hypothesis.

## Objects and transitions

1. **Address space (`AddressSpace`).**
   * *Owner:* the process, through its root area. The address space's home region pays for area records and page tables.
   * *Precondition:* the user range is granule-aligned, nonempty and inside the canonical lower half (`[0x1000, 1 << 47)`). Supported granules are `Granule::K4` (4 KiB pages, 4 levels, 512 slots/table, L4 slot = 512 GiB) and `Granule::K16` (16 KiB pages, 3 levels, 2048 slots/table, L3 slot = 64 GiB). Objects mapped into a space must match its granule (`Range` on mismatch; permissions are never unioned across sub-pages).
   * *Linearization point:* creation publishes the root area with all four rights and allocates the root table.
   * *Terminal state:* destruction removes the root area and everything beneath it in one operation, unlinks every mapping from its region list and reverse index, clears translations and execute-publication proofs, frees all tables and refunds every charge.
2. **Area (`Area`).**
   * *Owner:* the holder of the area handle. The area tree is the only authority to change a range (§9.1); there is no ambient `mmap`.
   * *Precondition:*
     * `area_create` needs `SUBDIVIDE` on the parent.
     * The child range is page-aligned, nonempty, inside the parent, and disjoint from every sibling area and mapping.
     * The child's rights are a subset of the parent's.
     * The area limit and the home budget both have capacity.
   * *Linearization point:* the child is inserted into the parent's ordered child list after every check and the charge succeed.
   * *Terminal state:* `area_destroy` (needs `UNMAP` on the parent) removes the subtree, its mappings and their region links, and refunds the charges. The root area cannot be destroyed through `area_destroy`.
   * *Recovery path:* a refused operation leaves the tree, every region list and every budget unchanged.
3. **Memory object (`MemoryObject`).**
   * *Owner:* its home region. The handle carries object rights (Appendix A.4).
   * *Kinds:*
     * **Anonymous:** zero-filled, writable through `MAP_WRITE`, never executable.
     * **Physical:** fixed frames from a device grant, never executable.
     * **Sealed:** immutable; `vmo_seal` needs `READ` on the source and returns a new sealed object without converting the source in place. The new handle carries `EXECUTE` only when the caller states executable admission (§22.9 decides it). It never has a writable mapping.
   * *Pinned backing (`vmo_pin`):*
     * A physical or sealed object can stand over frames that already exist at a page-aligned physical base: a verified program image, a boot page or a device window.
     * A fault installs exactly `base + page × PAGE` and never allocates or charges a frame.
     * A pinned sealed object carries `EXECUTE` only when the caller states admission, as with `vmo_seal`. An anonymous kind is refused with `Rule`.
     * Pinned extents of live objects never overlap (`Overlap`), so each physical frame belongs to one object and a sealed frame has no writable alias. `vmo_seal` refuses a pinned source for the same reason.
   * *Precondition:* the size is a nonzero whole number of pages.
   * *Terminal state:* `NO_DUMP` is monotone; sealing and later clones keep it.
4. **Mapping (`Mapping`).**
   * *Owner:* the owning region, through its mapping list (§7.3). The area that contains it bounds who may unmap or protect it.
   * *Precondition:* `vm_map` needs `MAP` on the area. The checks are:
     * the range is page-aligned, nonempty, inside the area, and disjoint from every child area and mapping;
     * `offset + length` is within the object without overflow;
     * the permission is one of `NONE`, `R`, `RW`, `RX`;
     * `R` needs `MAP_READ`, `RW` also needs `MAP_WRITE`, and `RX` needs `MAP_READ` and `EXECUTE`;
     * the mapping rules below hold;
     * the address space and region mapping limits and the region budget have capacity.
   * *Linearization point:* the mapping is inserted into the area and linked on the region list in one step after every check and the charge (`MAPPING_BYTES` = 32) succeed.
   * *Terminal state:* `vm_unmap` (needs `UNMAP`) removes whole mappings inside the range. Partial unmap of one mapping splits it, and the split charge is checked before anything changes. Region close removes every mapping on the region's list from every address space.
   * *Recovery path:* every refusal is detected before mutation. Nothing is partially inserted, linked or charged.

5. **Fault (`Vm::fault`, §9.4).**
   * *Owner:* the faulting thread's address space.
   * *Precondition:* the address lies in a live mapping of that space and the access is allowed by its permission (read needs any permission but `NONE`, write needs `RW`, execute needs `RX`). Otherwise the result is a fault event (`NoMapping` or `Permission`) for the thread, and nothing changes.
   * *Linearization point:* the translation is installed and, on first touch, the object page is committed in one step. An anonymous page is charged `PAGE` bytes to the object's home region when committed, not when mapped. Sealed and physical pages are pinned elsewhere and are not charged here.
   * *Terminal state:* a committed page stays with its object for the object's life. `vm_unmap`, `vm_protect`, `area_destroy`, region close and address-space destruction remove the affected translations; a later fault reinstalls them with the current permission.
   * *Recovery path:* budget exhaustion returns `NoMemory`, and an allocation failure at either insertion rolls back the other. Neither leaves a translation, a commit or a charge.

6. **Page-table companions (`table.rs`, §9.5).** The page table is the index.
   * *Shape:* 4 KiB four-level (512 slots/table) and 16 KiB three-level (2048 slots/table) geometries covering `[0, 128 TiB)`. A slot either records the mapping that owns its whole span or points at a child table one level down, never both. Each address space owns one root table (`level = granule.levels()`).
   * *Sparse rule:* a mapping that covers an entry's whole span is recorded in that upper-level slot. A child table exists only where a range boundary falls inside an entry, or after a fault needs a leaf. A 2 MiB-aligned reservation (4 KiB granule) or 32 MiB-aligned reservation (16 KiB granule) allocates no leaf table.
   * *Linearization point:* every change has two phases. Phase one makes each range boundary a slot boundary at every level. It may allocate, but each new child repeats its parent's owner, so it never changes which mapping owns a page; on failure every table it created is released. Phase two assigns owners over the range and never allocates. A fault that will install a translation splits a whole-entry owner above level 1 the same way, down to a leaf. A fault event or parked fault never splits, and a fault refused during or after its split releases the tables it made and refunds them, so a fault that installs nothing leaves no table and no charge.
   * *Terminal state:* a table whose slots are all empty is released at once, along with every table beneath a slot that is reassigned whole.
   * *Charging (§9.10):* each table costs `granule.page_size()` from the address space's home region, checked before it is created and refunded when it is released. `space_create` checks the root area and root table together. The budget census counts tables with areas and mappings.

7. **Per-root-slot locking and atomic multi-root moves (`locking.rs`, `vm_move`, §9.5, `fos-r0w8`).**
   * *Lock hierarchy (`DEC-20`):* there is no whole-address-space lock. Every operation acquires only the root slots covering its range in strict ascending `(space, slot)` order (rank 1), before any `ObjectReverse(object)` (rank 2), before any `FrameGuard(frame)` (rank 3). Disjoint root slots take disjoint `RootSlot` locks.
   * *Atomic `vm_move`:* acquires all involved source and destination root slots in strict ascending order, preallocates destination boundaries before mutating any slot, installs destination slots before clearing `src \ dst` (preserving shared leaf tables on same-leaf or overlapping moves), invalidates old translations, bumps `mapping.generation`, and updates the object's reverse entry. Failure on any boundary allocation leaves the source mapping, tables, and reverse index unchanged.

8. **Reverse mapping index and reverse walks (`reverse.rs`, §9.5, `fos-5z37`).**
   * *Owner:* each backing object's reverse list indexes every live mapping `(mapping_id, space, start, end, offset, generation)`.
   * *Two-phase protocol:* `reverse_walk_begin` acquires `ObjectReverse(object)`, snapshots candidate entries, and releases `ObjectReverse` completely before returning. Each `reverse_walk_step` acquires the target space's `RootSlot` locks in ascending order and revalidates `(mapping_id, space, object, start, end, generation)`; if the mapping was removed or replaced at the same address, the step returns `SkippedStale` and leaves the replacement untouched.

9. **Separate execute publication (`exec_pub.rs`, §9.3 & §9.6, `fos-bjud`).**
   * *Independent generations:* each `(space, page)` tracks `(mapping_gen, exec_gen)` independently of per-CPU instruction-stream sync proofs (`cpu_exec_sync`).
   * *Publication barrier:* `fault_on_cpu(..., Access::Execute)` installs the translation and records `exec_gen`, but returns `FaultEvent::ExecNotPublished { required_gen }` until `sync_icache_for_exec(space, addr, cpu)` certifies that specific CPU after verifying the CPU is not parked, no writable mapping or active writable TLB aliases the backing `(object, page)`, and no pending COW freeze writers exist. A local sync on CPU 0 never certifies CPU 1.
   * *Parked CPUs and PTE changes:* `cpu_park` strips a CPU's execute-sync proofs and rejects `sync_icache_for_exec` with `Busy` until `cpu_reenter` plus a fresh sync. Any invalidation (`vm_protect`, `vm_unmap`, `vm_move`, teardown) removes stale proofs and monotonically advances `next_exec_gen`.

10. **Frame pin/writer metadata and `FrameEpoch` COW freeze (`cow.rs`, §9.4 & §9.6, `fos-molk`, `fos-urkl`).**
    * *Pins and external writers:* `frame_pin` materializes a private zeroed frame (charging `object.home`) before pinning a shared zero page and increments `pin_count`; `vmo_seal` refuses pinned sources with `Busy`. `external_writer_begin`/`drain` track active DMA/device writers on pinned `Mutable` frames.
    * *`FrameEpoch` state machine:* `begin_cow_freeze` enumerates all CPUs holding active writable TLB entries for `frame` (failing closed with `Limit` above `MAX_PENDING_CPUS` before mutating state), publishes `Mutable(g) -> Freezing(g)` before downgrading writable translations, seals enumeration, and transitions to `Frozen(g, frozen_content)` only once every pending CPU sends a matching-generation `ack_shootdown` and `external_writers == 0`.
    * *Delayed writers and COW break:* while `Freezing`, competing write faults park (`Resolved::Parked { frame, freeze_gen }`) without allocating leaf tables, while a delayed writer's `late_store_via_stale_tlb` before its ACK updates `meta.content` and is captured in `frozen_content`. Stale-generation ACKs and post-ACK late stores return `Stale`. Once `Frozen`, a write fault breaks COW into a new `Mutable(g + 1)` frame initialized from `frozen_content` and reclaims + refunds the old `Frozen` frame when its last committed reference leaves.

11. **Safe cloning (`clone.rs`, `vmo_clone`, `as_clone`, §9.4, `fos-urkl`, `fos-molk`).**
    * *Pinned private frames:* cloning while `pin_count > 0 && external_writers > 0` refuses with `Busy` before any state mutation. Once drained/stabilized, `vmo_clone` eagerly copies the pinned frame into a new private frame charged to `child_home`, leaving the parent's pinned frame untouched so later device writes stay directed to the parent.
    * *Unpinned private, shared, and `WIPE_ON_CLONE`:* unpinned private frames enter `begin_cow_freeze` and share COW; `Sharing::Shared` mappings stay shared against the same object; `wipe_on_clone` mappings receive a fresh zeroed anonymous object in the child; `no_dump` propagates monotonically to cloned objects and copied frames. Any allocation or budget failure rolls back all newly created spaces, objects, frames, and charges cleanly.

**Mapping rules (`FOS-INV-11`, `DEC-25`).** These hold per memory object page, across every address space:

1. `RX` requires a sealed object and `EXECUTE` on the handle.
2. A sealed object has no `RW` mapping.
3. `vm_protect` needs `PROTECT`. It applies to whole mappings: a range that cuts a mapping is refused with `Range` in this increment. It cannot raise a permission beyond the handle rights recorded at map time, and it produces `RX` only under rule 1.
4. A physical object is never `RX`.

Because only sealed objects are executable and sealed objects are never writable, no object page is writable through one mapping while executable through another. The census below checks this independently over all live mappings.

**Limits.** These are fixed at address-space creation:
* areas per address space: 64;
* mappings per address space: 256;
* mappings per region: 256.

These are G1 values for the bootstrap image and the lab, chosen so the limit refusal can be reached in tests. Each limit refusal returns `Limit`, never `NoMemory`, so a caller can tell a structural limit from budget exhaustion.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-11` | `vm_map` and `vm_protect` apply rules 1–4 before publication | Census over every live mapping in every address space: for each (object, page) no writable mapping coexists with an executable one, and no sealed page is writable |
| `FOS-INV-07` (memory) | Every area and mapping record is charged once to its payer before insertion and refunded once on removal | Budget conservation: the charged bytes equal `AREA_BYTES` × live areas plus `MAPPING_BYTES` × live mappings, per payer |
| Region list | A mapping is linked on its owning region's list in the same step that inserts it | Two-way census: every mapping in an area appears exactly once on its region list and vice versa |
| Tree shape | Children are disjoint, ordered and inside their parent; child rights ⊆ parent rights | A sequential reference model (a flat list of ranges with owners) agrees with the tree after every operation |
| Page-table index | Two-phase changes keep each page owned by exactly the mapping that covers it | Each space has one root; every other table hangs from exactly one parent slot at the right level and base and is not empty; each owner is a live mapping of the space covering the slot's span; each mapping's slots cover exactly its pages |
| Stale translation (`FOS-INV-27` precursor) | Every operation that removes or changes a mapping removes the translations in its range | Every translation lies in a live mapping of its space, carries that mapping's permission and names the frame committed for that object page, or its pinned frame |
| Pinned frames (`FOS-INV-11` on frames) | `vmo_pin` refuses an overlapping extent; `vmo_seal` refuses a pinned source | Pinned extents of live objects are pairwise disjoint |
| Lock hierarchy (`DEC-20`, `fos-r0w8`, `fos-5z37`) | Every VM operation acquires only its covered `RootSlot`s in ascending order (rank 1) before `ObjectReverse` (rank 2) before `FrameGuard` (rank 3); reverse walks release `ObjectReverse` before taking `RootSlot` | `LockOracle` checks every acquire against held ranks and keys (`CensusFault::LockOrder`) and exposes `root_slots_disjoint` |
| Reverse index (`fos-5z37`, `fos-r0w8`) | Every `vm_map`, `vm_move`, `vm_unmap`, `drop_mapping` maintains the object's reverse list in lockstep with `mappings` | Independent two-way `census_reverse_index`: every live mapping appears once with exact `(space, start, end, offset, generation)` and no stale entry survives |
| Execute publication (`FOS-INV-11`, `fos-bjud`) | `fault_on_cpu` gates `Access::Execute` on matching per-CPU `exec_gen`; `sync_icache_for_exec` verifies no writable alias, no pending freeze writers, and non-parked CPU | `census_exec_publication`: no CPU retains a sync proof for a parked CPU, missing/non-executable mapping, mismatched `exec_gen`/`mapping_gen`, or writable alias |
| COW freeze & frame lifecycle (`FOS-INV-27`, `fos-molk`, `fos-urkl`) | `begin_cow_freeze` publishes `Freezing` before downgrading translations and seals `Frozen` only after all matching-generation shootdown ACKs and `external_writers == 0`; last-ref COW break reclaims old frozen frames | `census_frames`: every `Frozen` frame has zero active writable TLBs, zero external writers, and `frozen_content == content`; no external writer exists without a pin; no orphaned `Model` frame remains unreferenced |

## Failures

* **Refusal:** each operation returns one typed error and changes nothing:
  * `Rights`: a missing area or object right;
  * `Range`: unaligned, empty, outside the parent or overflowing;
  * `Overlap`;
  * `Rule`: a mapping-rule violation;
  * `Limit`;
  * `NoMemory`: budget or allocation failure;
  * `Stale`: an unknown or destroyed area, object or region;
  * `Busy`: region close while the region still homes an address space or a memory object, which need their own teardown first.
* **Cancellation:** operations are short and synchronous (kind S) in this increment and have no wait. Cancellation is observed before the operation starts.
* **Interruption:** none. A future preemptible bulk unmap must keep the commit-or-abort rule of §9.5.
* **Ambiguity:** none. The caller observes either the full effect or none.
* **Retry:** a refused operation may be retried unchanged after its cause is removed. A retry of a successful `vm_map` creates a second mapping only if its range is free, so a duplicate retry at a fixed address is refused with `Overlap`.

## Nerve interface

The native ABI calls `vm_map`, `vm_unmap`, `vm_protect`, `area_create`, `area_destroy`, `vmo_create` and `vmo_seal` (Appendix A.3). Each names objects only by handle (`FOS-INV-02`). Effects are bounded to the caller's address space, the named region's mapping list and the named payer budgets. Evidence is the typed result plus census results in the lab. No Nerve command exposes physical addresses, frame numbers or another region's mappings.

## Lab scenarios

The model test `nuc05` fixes these cases before execution. Each has an expected answer and a seeded wrong model that must fail it.

1. **Tree and attenuation:**
   * A root `[0x1000_0000, 0x2000_0000)` with all rights accepts a child `[0x1000_0000, 0x1010_0000)` with `MAP | UNMAP`.
   * A grandchild requesting `PROTECT` is refused with `Rights`, and so is a child created through an area without `SUBDIVIDE`.
   * *Seeded fault:* a model that skips the subset check accepts the grandchild and fails the test.
2. **Map checks:** each of the following is refused with no state change:
   * an overlapping map;
   * a map outside the area;
   * an unaligned length;
   * `offset + length` past the object;
   * `offset` near `u64::MAX`;
   * `RW` without `MAP_WRITE`.

   *Seeded fault:* an accepted overlap fails the sequential-model differential.
3. **W^X rules:**
   * `RX` of an anonymous object, `RW` of a sealed object, `RX` of a physical object and `RX` without `EXECUTE` are each refused with `Rule` or `Rights`.
   * `vm_protect` from `R` to `RX` on an anonymous mapping is refused.
   * The same sealed object mapped `RX` in two address spaces and `R` in a third passes the census.
   * *Seeded fault:* a model that lets `vm_protect` produce `RX` for an anonymous object that is also mapped `RW` elsewhere fails the census.
4. **Region lists:**
   * Closing a region removes exactly its mappings from two address spaces and refunds its budget. The other region's mappings and charges are unchanged.
   * *Seeded fault:* a model that forgets the unlink fails the two-way census.
5. **Limits and budget:**
   * The 257th mapping in an address space is refused with `Limit`.
   * A mapping whose charge exceeds the region budget is refused with `NoMemory`.
   * Both leave every census green.
   * Destroying an area refunds every record beneath it.

6. **Faults:**
   * A 64-page `RW` reservation commits nothing. The first write fault commits one page and charges the object's home region one page. A read in a second space, and through an alias at another address and object offset, returns the same frame with no new charge.
   * A write to `R`, an execute of `RW`, and an address outside every mapping are each a fault event with no state change.
   * After `vm_protect` to `R` the translation is gone and a write is a `Permission` event. After `vm_unmap` the translation is gone, the page stays committed and its charge stays.
   * Budget exhaustion at commit, and an allocation failure at either insertion, leave nothing behind.
   * *Seeded fault:* an unmap that keeps translations fails the stale-translation census.

7. **Page-table companions:**
   * A 4 MiB reservation at a 2 MiB-aligned address allocates one level-3 and one level-2 table and no leaf table. The first fault adds exactly one leaf table; a second fault in the same 2 MiB adds none.
   * An unaligned one-page mapping needs a leaf table at once; unmapping it releases that table. Removing every mapping releases every table below the root.
   * An allocation failure while creating tables leaves no table, mapping or charge behind.
   * A fault that installs nothing leaves no table and no charge behind. This covers a write to a 2 MiB `R` reservation, a commit the home region cannot pay once the leaf table is charged, and an allocation failure at each growth site. It also covers a fault under a 1 GiB owner, refused either part way through the split or at commit after both new tables.
   * *Seeded fault:* an area destroy that leaves its slots behind fails the table census.

8. **Pinned backing, as the x86_64 boot user image:**
   * The program and gateway pages are pinned sealed with admission and mapped `RX`. The two stack pages are one pinned physical object mapped `RW`, then `R`. The boot information page is pinned sealed without admission and mapped `R`.
   * Each fault installs exactly the physical frame and permission that Frame installs, with no commit and no charge.
   * Writable code, executable physical memory and executable unadmitted bytes are refused by handle rights, with the mapping rule behind them. Overlapping pins, unaligned or overflowing bases, an anonymous pin and sealing a pinned source are refused with no state change.
   * A write to the read-only stack page, an execute of the stack and an access past the boot information page are fault events.
   * *Seeded faults:* an accepted overlapping pin fails the census with `PinnedAlias`. A kept translation with the right permission and the old frame fails the stale-translation census.

9. **Multi-root atomicity and disjoint root-slot locks (`fos-r0w8`):**
   * Mappings in distinct 512 GiB root slots acquire strictly disjoint `RootSlot` locks with zero lock violations.
   * Cross-root `vm_map` and `vm_move` roll back completely on last-slot region-budget exhaustion and at every `AllocBudget::fail_on(nth)` growth site, preserving slot 0 tables and reverse entries. Same-leaf and overlapping 2 MiB-aligned/unaligned `vm_move` preserve shared leaf tables and pass full table/coverage census.
   * *Seeded fault:* `PartialMultiRootCommit` skips slot-0 unsplit on slot-1 failure and fails the table census.

10. **Reverse walks outside mapping locks (`fos-5z37`):**
    * A reverse walk snapshots mappings across two spaces and releases `ObjectReverse`. While paused, one mapping is unmapped and replaced at the exact same address by another object. Stepping the walk skips the stale entry (preserving the replacement) and unmaps only the unchanged second-space mapping, with zero lock violations.
    * *Seeded faults:* `ReverseWalkLockInversion` fails `CensusFault::LockOrder(LockViolation::Inversion)`; `SkipReverseGenerationCheck` clobbers the same-address replacement.

11. **Separate execute publication (`fos-bjud`):**
    * Installing an `RX` translation blocks `Access::Execute` on CPU 0 with `ExecNotPublished { required_gen }`. Calling `sync_icache_for_exec` on CPU 0 certifies only CPU 0 while CPU 1 remains blocked. Parking CPU 1 strips its proof and refuses sync until `cpu_reenter` + fresh sync. `vm_protect` `RX -> R -> RX` advances `exec_gen` and forces re-sync.
    * *Seeded fault:* `SkipExecSyncCheck` permits execution on an unsynchronized CPU.

12. **Safe pinned and unpinned cloning (`fos-urkl`):**
    * Pinning an uncommitted `no_dump` zero page materializes a private zeroed frame; sealing it returns `Busy`. Starting an external DMA write causes `vmo_clone` and `as_clone` to refuse with `Busy` and zero state change. After draining the external write, `as_clone` eagerly copies the pinned frame for the child while keeping the parent's pinned device frame intact (later DMA writes reach only the parent), zeroes `WIPE_ON_CLONE` mappings while preserving `no_dump`, and keeps `Sharing::Shared` mappings shared.
    * *Seeded faults:* `AllowUnstabilizedPinnedClone` permits cloning under an active external write; `RedirectParentPinnedFrame` visibly steals the parent's pinned frame.

13. **COW freeze with delayed writer shootdown (`fos-molk`):**
    * CPU 1 writes `0xAAAA` to a private page; `as_clone` transitions the frame to `Freezing` waiting on CPU 1's shootdown ACK. Competing COW write fault on CPU 2 parks (`Resolved::Parked`). A stale-generation ACK is refused. CPU 1 performs a late store (`0xBBBB`) via its stale writable TLB before ACKing; its matching ACK seals `Frozen(0xBBBB)` and refuses post-ACK late stores. CPU 2's retry breaks COW into a `Mutable(g + 1)` frame initialized with `0xBBBB`; writing `0xCCCC` leaves parent's `0xBBBB` intact; when parent also breaks COW, the unreferenced frozen frame is reclaimed and refunded immediately.
    * *Seeded fault:* `SkipFreezeFence` lets CPU 2 copy stale `0xAAAA` before CPU 1's late store lands.

14. **Interleaved protect, unmap, close, and teardown at 4 KiB and 16 KiB granules (`fos-71g2`):**
    * Runs interleaved map, multi-CPU fault, cross-root protect, split unmap, region close, and space teardown at both `Granule::K4` and `Granule::K16` (including 16 KiB alignment/object-granule enforcement and 32 MiB sparse L2 reservation), matching an independent flat page reference at every step with zero surviving translations, tables, or lock violations.

15. **What planted defects showed to be unchecked (`fos-gmu0o.7`):**
    * Each allocation of map, move, split, pin, fault, seal, sync, `vmo_clone` and `as_clone` is refused in turn. A refusal leaves the whole model as it was, apart from used-up ids and generation numbers. A clone refused with `Busy`, `Rule`, `Limit` or `Stale` uses up none of these either.
    * The home region pays before a pinned page is copied, a page is pinned for the first time or a frozen page is written. A region that is gone can own no clone.
    * Every operation leaves exactly its own locks on record. A lock too many for the record is a `CapacityExceeded` violation.
    * A clone has the same tree of areas, a moved mapping belongs to its new area, and no mapping or publication number is used twice.
    * A processor that parks or comes back has no instruction-sync proof. A reverse walk removes the translations of what it protects.
    * *Seeded faults:* `ForgetMappingCount` fails only the count census and `ForgetReverseUnlink` only the reverse-index census.

*Stopping rule:* every case runs once, deterministically. *Evidence boundary:* this is Simulated evidence about the model only. It makes no claim about hardware translations, live SMP concurrency, or the `PL-vm` hypothesis.

## Open questions

* **Limit values:** the G1 values above are placeholders sized for tests. *Owner:* `NUC.05`. *Safe default:* the values above, refused with `Limit`.
* **Payer for area records:** the address space's home region versus the creating caller. *Owner:* `NUC.05` with `NUC.02`. *Safe default:* the home region, as §9.10 charges page tables there.
* **Root area rights after bootstrap:** whether the kernel-placed gateway and control pages (§10.1) sit in a separate area without `UNMAP` or `PROTECT`. *Owner:* `NUC.17`. *Safe default:* yes, a child area with `MAP` only, created at spawn.
