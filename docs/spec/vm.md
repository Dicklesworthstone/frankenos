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
  * interleaved protect, unmap, move, fault, region-close and teardown histories checked against an independent flat reference at both 4 KiB and 16 KiB granules (`fos-71g2`);
  * address spaces that several CPUs change at the same time (`shared.rs`, `VmCore`, `fos-i2be`): map, unmap, protect, fault, region close and teardown behind one lock per root slot, with the TLB shootdown outside the locks.
* **Exclusions:** These remain outside this model or deferred to their own work items:
  * hardware `CR3`/`TTBR0` programming, real SMP IPI delivery, and the QEMU G1 boot fault/clone stress suite (`FRM.05`, `fos-pcex`, `fos-rsvl8` native verification);
  * pager-backed objects (`NUC.09`);
  * huge pages, per-CPU address ranges and NUMA (`NUC.06`);
  * `CODEGEN` areas and rules 4–5 (`SEC.09`, `GFT.12`);
  * second-stage guest mappings (`VMM.01`);
  * the loaded program of `fos-jotdz` ([trap and user](trap-and-user.md)). Frame maps its segments `R`, `RX` or `RW`, user, non-global and never writable and executable, in one fixed 2 MiB range of its own over frames it holds for that purpose, not through an area or mapping of this model.

  `Vm` is a sequential model: every operation has the whole model to itself, and `LockOracle` records which locks it would take. `VmCore` is the code that several CPUs run at once. It follows the rules of `Vm`, and `Vm` is the reference that judges it. These parts of `Vm` have no counterpart in `VmCore` yet, so a kernel that uses `VmCore` must refuse them: areas below the root area (`fos-ovzy`), `vm_move` (`fos-r0w8`), sealing, pins, cloning and copy-on-write (`fos-urkl`, `fos-molk`), reverse walks (`fos-5z37`) and the publication of instructions (`fos-bjud`).

  All evidence is `Simulated`. It makes no claim about live hardware TLBs, SMP cache-coherence timing, or the `PL-vm` hypothesis.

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

12. **Address spaces that several CPUs change (`shared.rs`, `VmCore`, §9.5 & §9.6, `fos-i2be`).**
    * *Places:* a `VmCore` is made with a fixed number of places for address spaces, objects and regions, and no lock covers more than one root slot or one object. Its maker also says how many root slots each space has, 256 at most. That is what a place costs when nothing is mapped. A space that reaches further is refused with `Limit`. An id names a place and its generation, so an old id is `Stale` for ever. Each place has one atomic word with its state, its generation and its counts: the mappings that need it, and what else holds it. Whoever has something charged to a region is counted in it, from before the charge until after the refund: a mapping, a space, an object, and also a call that has a page at hand and has not used it yet. So a region ends when nobody is counted in it any more, and then it has no charge. A region is home to at most 8,191 spaces and objects, which leaves room for the calls. A map raises the counts of mappings, which fails once the place is closing. A fault raises none in its space or its object. It reads the word of its space under the lock of its root slot. A teardown changes the word first and takes every lock after that, so one of the two sees the other.
    * *What a lock covers:* each root slot of a space has its own lock. Behind it are the slot's page tables with their companions, its mapping records and its fences. A mapping that reaches over several root slots has a record in each of them, and each record names the whole range of the mapping. A fault takes the lock of one root slot, and beneath it the lock of one object.
    * *Which CPU:* these calls run with interrupts open, so a thread can go on on another CPU in the middle of one. The number of a CPU that a call has is that of its start. A lock only records it, and the machine asks for the CPU itself once interrupts are masked. The interrupt mask is always that of the CPU which asks (`IrqMask`), so the thread masks where it runs then.
    * *Order:* root slots of one space in ascending order, then one object. Locks are given back in the opposite order, because each one restores the interrupt mask that it found. One operation reaches over at most eight root slots, 4 TiB with 4 KiB pages (`Limit`). An unmap that finds a mapping reaching further gives all locks back and starts again with the larger set, so it can be refused with `Limit` for the mapping's sake.
    * *Nothing is allocated or freed under these locks.* An operation first looks at what it lacks: page tables, a frame, room for a record. It gives the locks back, gets that, takes the locks and checks everything again. What it does not need in the end goes back to the pool. The list of a root slot has at most 32,768 records and fences, because a slot of a companion names one of them in two bytes. An operation that needs a longer list is refused with `Limit` before it changes anything.
    * *Linearization point:* the moment in which an operation holds all its locks and has everything it needs. A map, an unmap or a protect takes effect in all its root slots there, so no fault sees a part of it. Region close and the teardown of a space are no single step. Nothing new gets in from the moment in which the word says `Closing`. Then the mappings go one after the other, each in one step.
    * *Fence:* an unmap does not empty the tables in that step. It puts a fence over its range in each root slot. From then on a fault there is a `NoMapping` event, and a new mapping there is refused with `Busy` until the fence is gone. The record of a mapping that goes as a whole becomes its own fence, so that needs no memory. This fence holds the object and the region until the end. If a mapping only loses a part, the unmap itself holds the object once more.
    * *End of an unmap:* it empties the range in steps of at most one page table for each time that it takes the lock, and unlinks each table that has nothing left. If two operations empty one table together, the one that takes its last entry unlinks it. Then it holds no lock and has every CPU drop its translations. Only after that do the unlinked tables go back to the pool. Frame's tables keep the page of a cleared entry out of the pool until somebody says that a flush has come (`Spaces`, [page-tables-and-seam.md](page-tables-and-seam.md)), so the operation goes over the range once more. Then the fences disappear, and the object and the region lose the references. A protect, a copy and a fork clear entries too and do not go back to them: the next access or unmap there settles them, or the end of their table.
    * *Protect* changes the records in its step, then clears the translations in the same small steps and has every CPU drop its own. It returns after that. It needs no fence, because the pages behind the range stay the same. A protect that finds no mapping does nothing. It does not wait for an unmap that is still running there.
    * *The hardware tables are a cache of the companions.* An operation may drop an entry at any time under the slot's lock. So two operations over the same range may both clear it. An entry that is present is only ever replaced by one for the same frame, so Arm needs no break-before-make here.
    * *Shootdown:* `Hardware::flush` returns when no CPU uses a translation or walks a table that was taken out before the call. It waits for other CPUs, so it is called with no lock held and interrupts open. An operation always calls it, also when it found nothing to clear: another one may have cleared the entry and not flushed yet.
    * *Fault:* the page is committed under the object's lock. Two CPUs that fault on one page both bring a frame if there is none yet. The second one finds the page committed, uses it and gives its own frame back, so one page is charged in the end. If the region that has to pay is gone when the fault asks for a frame, then so is the mapping. The fault looks again and is a `NoMapping` event. The nodes of the object's index are not charged. There are at most a few for each page.
    * *Code:* `code_create` makes an object of pages that are linked into the image. It is sealed, and the signature of the image admits it, so its handle has `READ`, `MAP_READ` and `EXECUTE`. Its pages are there already: nobody is charged for one, and no fault commits one. The rules below apply to the kind of the object, also in a protect. No space owns it, so it stays the same one on both sides of a fork. A page that the image does not have is refused with `Range`.
    * *Region close and teardown of a space:* the word says `Closing` first, and no new mapping gets in. Then every mapping goes as with an unmap of its whole range, which allocates nothing. If an operation of another CPU still holds something at the end, the answer is `Busy` and the place stays closed. The caller lets others run and calls again. Whoever finds no record left ends it, exactly once. A program may run in a space that is torn down. It loses its mappings and stops, and the teardown returns when no CPU is inside any more.
    * *Going in (`VmCore::enter`):* a key names one space, and the hardware knows only its place. So the machine asks, once it has said that its CPU is inside, whether the key still names an open space. Nobody runs a program in a space without that question.
    * *Time under a lock:* a split gives one half of the mapping a new record and renames its entries in the companions, on the side with fewer pages. That time grows with the number of page tables there. `NUC.06` replaces the one lock per root slot, and this with it.

13. **`fork` when several CPUs run (`shared.rs`, `VmCore::fork`, §9.4, `fos-gmu0o.3.3`).**
    * *Private objects:* an object belongs to one space from the start, or to none. One that belongs to a space can be mapped only there (`Rule`), and a map needs that nothing else maps it (`Busy`). So each of its pages has at most one address, and a page that gets another frame has one translation to lose. A fork gives the new space its own object with the same pages. An object of no space stays the same one on both sides.
    * *Holders:* one frame can be in several objects. The page pool counts its holders, so sharing needs no memory for each page, only the nodes of the new index. All of them have the same home, because the new object takes the home of the old one. So the frame is charged once, whoever goes first, and the last holder refunds it.
    * *While a fork runs,* the space says so. Whoever changes a mapping or resolves a fault in a private object looks at that under the lock of the root slot. A map, an unmap, a protect, a close and a second fork answer `Busy`, and the fault answers `Parked`: nothing has changed, and the thread tries again. The fork sets the mark and then takes the lock of each root slot once. After that the mappings and the private pages stay as they are. No lock is held for longer than one page table or one node of an index. If an unmap or a copied page is still under way in the space, the fork answers `Busy`.
    * *Order:* first the mark. Then all translations of private objects go, also those that should be read-only, because a protect may still be running. Then one shootdown. Only now does a frame get a second holder. So nobody writes to a page that two spaces have.
    * *Linearization point:* the end of the fork, before the mark goes. Everything that can be refused comes earlier. The space still has to be open at that point, or else the answer is `Stale`. All pages have the contents of that one moment, also if other threads run in the space. A refusal takes back the new space and its objects.
    * *Translations of a frame with several holders are read-only,* whatever the mapping allows. A write to a page whose frame has no other holder takes it as it is. Only its own object could give it another holder, and that needs the lock which the fault has. Nobody is told when a page gets more rights. The CPU on which the program stopped has dropped its own translation of that address, which may allow less ([page-tables-and-seam.md](page-tables-and-seam.md), item 6).
    * *Copy:* a write to a frame with other holders first gets a new frame. Then it takes the old one out of the object, clears the translation and gives the locks back. The page is away now, and a fault there answers `Parked`. It copies the contents and has every CPU drop its translations of the page. Under the locks again it puts the new frame in if the mapping is still there, and otherwise the old one. The one that is not needed loses this holder after that, also a copy that came too late: it is no page of zeros any more, so no other page may get it. So no CPU of the space sees the old contents after another one has seen a new value, and no other space can take the old frame over while somebody here still reads it. The fault holds the space and the object meanwhile, so both answer `Busy` to their end.
    * *A copy needs memory at the time of the write.* If the home cannot pay, the fault is refused with `NoMemory`. `Vm` copies also for the last holder, which gives the same contents and the same charge.
    * *Not here yet:* pins, `WIPE_ON_CLONE` and areas below the root area. The kernel has no DMA into the pages of a program so far. `Vm` has the rules for all three.

14. **Loading a program (`shared.rs`, `VmCore::{object_write, object_seal}`, §9.3 rule 1, `DEC-25`, `fos-gmu0o.3.3`).**
    * *Write:* `object_write` puts bytes into an anonymous object that nothing maps. It commits the pages it needs, and the home of the object pays for them as for a fault. While it runs, it counts as a mapping of the object: a map of a private object, a destroy and a seal answer `Busy`. A mapped object is refused with `Busy`, a sealed one and a page that another object has too with `Rule`. A sealed one is refused with `Rule` also while it is mapped: `Busy` would tell the caller to try again, and that never helps. A refusal in the middle leaves the pages before it written.
    * *Seal:* `object_seal` makes an anonymous object that nothing maps a sealed one. From the first step on it has the object to itself, and every other call on it answers `Busy`. So what it has checked stays true, and an object that is refused is what it was before. The answer is a new key with `READ`, `MAP_READ` and `EXECUTE`. The old one is `Stale` from the linearization point on, so no handle from before can write or map for writing. A map that looked at the object before the seal has the old key and is refused with it. The sealed object belongs to no space, so it is the same one on both sides of a fork. It has the same pages as before, and its home goes on paying for them until it is destroyed. (In `Vm`, a sealed object is a new one beside its source, and nobody is charged for it.)
    * *All pages have to be there* (`Range`). So no fault commits a page of a sealed object, and every page that a program can execute was there when it was sealed.
    * *No other object may have one of the pages* (`Rule`), and no entry may name one (`Busy`: another call has cleared it and is about to settle it).
    * *Page by page:* `Hardware::seal` takes the kernel's own right to write from each page, and one `Hardware::flush_sealed` for all of them follows. After it no CPU can write to one of the pages, through whatever translation, and every CPU that fetches from them gets what has been written there, also if the page was code before with other contents. `install` refuses `RX` for a page without that, so the core cannot forget it ([page-tables-and-seam.md](page-tables-and-seam.md), item 6, *Code*). Only then does the new key exist. So a program needs no step of its own before it executes a page.
    * *The way back:* a sealed page goes to the pool when its object is destroyed and no entry names it any more. The kernel has to be able to write there again on every CPU first. So `object_destroy` ends with `Hardware::reclaim`, without a lock. No other call needs that: a sealed object lives until its last mapping is out and settled, and only it holds its pages. It flushes once if there are such pages, and does nothing otherwise. When the call returns, its pages are in the pool, or another call that is still running brings them there.
    * *Executable admission is the caller's.* The core knows no signature and no policy of a zone. Whoever seals an object for execution has asked for that before (plan §22.9).
    * *Not here yet:* sealing a part of an object, and the way back to a writable one. Both are for zones with the JIT allowance (`GFT.08`). Without it, `mprotect` with `PROT_EXEC` on memory that was writable is refused with `EACCES` (plan §14.9).

15. **Copies between the kernel and a program (`shared.rs`, `VmCore::{read, write}`, `fos-gmu0o.3.3`).**
    * *A copy is an access of the program.* For each page it takes the way of a fault: the same locks, the same checks of the mapping and its permission, the same commit, the same copy of a page with other holders. Then it copies the bytes of that one page while it has both locks. So it never reads or writes a page that the program could not, and no fork and no unmap can come between the check and the bytes.
    * *Linearization:* each page is a step of its own, in ascending order. The copy as a whole is none, like one that the program makes itself while other threads run.
    * *The answer* tells how many bytes are done and why it stopped there: at the end, at an address that the program cannot use that way (`Event`), or because a fork or another copy of the page is running (`Parked`). After `Parked` the caller lets others run and goes on from there.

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

| Shared index (`fos-i2be`) | Every change of a root slot happens under its lock; a multi-root step holds all of them | `VmCore::census`, with every CPU at rest: each companion slot names a live record that covers it, each record's slots cover exactly its pages, no empty table and no fence is left, each present hardware entry agrees with its record and object, and every count and charge follows from the records |
| One step for all (`fos-i2be`) | One linearization point under the whole lock set | The history in the order of those points, run through `Vm`, gives every answer again, and the same mappings, charges and page tables at the end |
| No use after return (`FOS-INV-27`, `fos-i2be`) | Shootdown before `vm_unmap`, `vm_protect`, a close or a teardown returns, and before a table or a frame goes back to the pool | The reference, changed at each linearization point. It marks each translation in a TLB or a table that it no longer has. A CPU uses a marked one only while the operation that revoked it still runs. When an operation returns, no translation in its range is left that was marked up to its own point. No CPU reads a table or a frame that is in the pool |
| One moment for a fork (`fos-gmu0o.3.3`) | No frame gets a second holder before the shootdown, and no translation to a frame with several holders is writable | Each page of an object has a value in the reference, which copies them all at the point of the fork. Every read compares, and no write reaches a frame with two holders. At rest a frame has as many holders as objects have it, and it is charged once. Each time a holder gives a frame back, no more spaces reach it from a TLB than it has holders left |

## Failures

* **Refusal:** each operation returns one typed error and changes nothing:
  * `Rights`: a missing area or object right;
  * `Range`: unaligned, empty, outside the parent or overflowing;
  * `Overlap`;
  * `Rule`: a mapping-rule violation;
  * `Limit`;
  * `NoMemory`: budget or allocation failure;
  * `Stale`: an unknown or destroyed area, object or region;
  * `Busy`: region close while the region still homes an address space or a memory object, which need their own teardown first. In `VmCore` also: a map into a range that another CPU is still emptying, the end of an object that a mapping or an unfinished unmap needs, and a close or a teardown while another CPU still holds something of it. The caller lets others run and calls again. The other CPU holds nothing that this one has to give.
* **Refusals under contention:** `VmCore` may refuse with `Limit` or `NoMemory` because of room that another operation has reserved and then does not use. Without a limit in reach, it gives the same answers as `Vm`. If several rules refuse one operation, either may name another of them.
* **Cancellation:** operations are short and synchronous (kind S) in this increment and have no wait. Cancellation is observed before the operation starts.
* **Interruption:** `Vm` has none. In `VmCore` an unmap, a protect, a close and a teardown can be interrupted between their steps, but only after their linearization point. They have to be carried to the end by the same thread. Until then the fence keeps the range closed.
* **Waiting for a fork or a copy:** `Parked` is no refusal and no fault event. The thread runs others, with interrupts open, and faults again. The CPU that it waits for needs nothing from it but the answer to a shootdown.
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
   * An unmap in the middle of a mapping keeps the tables of the pages that stay mapped. A space pays the same whether a fault beside the hole came before the unmap or after it.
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

16. **Several CPUs in one address space (`fos-i2be`):**
    * `crates/lab/fos-fuzz/tests/nuc05_smp_lab.rs` drives `VmCore` on two to four `fos-lab` CPUs. Each has a TLB. A page walk reads one table at a time, and other CPUs run between two reads. A shootdown is a request that each CPU answers with interrupts open.
    * *Race of two faults:* a sparse range of two root slots is reserved, and no leaf table exists. Two CPUs fault on the same page. Both get the same frame, one page is charged, and a frame that was too many is back in the pool.
    * *Pairs:* two CPUs, one mapping over the border of two root slots, and on each CPU one of twelve operations. Both have used two of its pages before, so each has their translations and remembers their leaf tables. The operations: read these two pages with their translations, with the tables alone or with neither, touch a new page, unmap all or the middle, protect, put a mapping of another region in the place of this one, close the region of the mapping, destroy the space, resolve a fault while no thread is there, or take away the object with the region that pays for its pages and make a new region in that place. All 144 pairs run, once for each step before which the first CPU can stop: before each lock, under it, before each supply, each release of a count and each shootdown. Then the second CPU runs to its end or until it has to wait, and from there on the two change at every step. A region with a page at hand waits until the page is back, the next region there starts with nothing charged, and the fault finds no mapping.
    * *Mixed campaign:* seeded maps, unmaps, protects, faults, reads, writes, region closes and teardowns in two spaces that share objects. Ranges lie across the border of two root slots, share leaf tables or cover whole tables. The checks are the three rows above. After each run nothing is left in any pool, count or budget.
    * *Lock sets:* two CPUs in different root slots, with different objects, have no lock in common, and no operation holds a lock while it waits for a shootdown.
    * *Short supply:* the same campaign with few frames and small budgets. Refusals change nothing.
    * *Full region:* a region that is home to a space and 8,190 objects refuses one more with `Limit`, and still pays for the page of a fault.
    * *Small core:* one place for a space and one for an object. More of them are refused with `Limit`, and code that the image does not have with `Range`. An address beyond the last root slot has no mapping. Afterwards the region closes, so no refused call has kept anything.
    * *Inside a space:* the answer that a CPU gets on its way in is compared with the reference each time. It is yes only while this very space lives.
    * *Seeded faults:* the machine or a caller makes a mistake that the judge has to find by the rule meant for it: no shootdown; none when nothing was cleared; a call with interrupts masked, as under another lock; a table back in the pool before the shootdown; a step for each root slot instead of one for all; `Busy` taken for the end of a close; a second page counted for one place.

17. **`fork` with several CPUs (`fos-gmu0o.3.3`):**
    * The same machine as in case 16. Every page of the pool has a value, and each write stores a new one.
    * *Pairs:* two CPUs, a space with one private and one shared mapping, two pages written before. On each CPU one of thirteen operations: write a page that both have, write one that only the parent has, resolve such a write while no thread is there and then read the page, read all three with their translations or with the tables alone, fork and use the new space, unmap everything or the middle, protect, close the region of the mappings, end the space with its object, put another private object in the place of the first and end that one, or write a page of the shared object. The second CPU works in the same space or in the child of an earlier fork. All 338 cases run as in case 16, once for each step before which the first CPU can stop. A CPU with a writable translation from before the fork writes until it has answered the shootdown, and that value is in both spaces. Two CPUs that write to one shared page get one copy.
    * *Mixed and short supply:* forks take part in the campaigns of case 16, with children that fork again. A fork that is refused at any of its allocations leaves nothing behind.
    * *Seeded faults:* the machine keeps writable translations over a fork; a frame goes back to the pool although it has another holder; a copy has not the contents of its page.

18. **Loaded programs and copies from the kernel (`fos-gmu0o.3.3`):**
    * The same machine as in case 16. A CPU fetches instructions through a cache of its own that never forgets by itself, and what that gets from memory is the contents at the last publication. So both a page that was written back too late and an instruction cache that kept an old page show as a wrong value.
    * *Pairs:* two CPUs and a space that has forked, with a program of three pages over the border of two root slots, which both have run, and an object for a second program without a page. On each CPU one of fourteen operations: load the second program, seal and run it; seal it too early, then load the rest and seal it; map its object for writing and write there; end that object; put a new program in the place of the first and run it; write or read three pages from the kernel, of which the child has two; fork and do that in both spaces; unmap or protect these pages, or let the program write and read them; run the first program; end the space with its objects; or close the region of the mappings. All 196 cases run as in case 16, once for each step before which the first CPU can stop.
    * *Judge:* each page that the core reads or writes is the one that the reference has at this address or in this object then, for the bytes that belong there. A copy says how far it came, and the bytes after that are untouched. No page of a sealed object can ever be written, and only such a page or one of the image is executable. A program finds the value that was loaded, also in a page that was code of another program before.
    * *Mixed and short supply:* loads, seals, programs and copies at any address take part in the campaigns of case 16.
    * *A large program:* one CPU loads a program that needs two nodes of the object's index and every page of the pool. While its last page is missing, the seal is refused with `Range`. Then it is sealed, and each page runs.
    * *Refused seals:* one CPU alone is refused with `Rule` when the machine cannot seal every page, when a fork has a page too, and when the object is sealed already or part of the image. The object keeps its contents each time. Once nothing speaks against the seal any more, it succeeds.
    * *Seeded faults:* instruction fetches do not get what was written to a sealed page; the kernel can still write to it; the flush for sealed pages asks nobody, does not wait, or leaves old instructions in the caches of the CPUs; the kernel cannot write again to a page that was sealed; the machine loses the second holder of a page that a copy writes; a copied page is empty.

*Stopping rule:* cases 1 to 15 run once, deterministically. Cases 16 to 18 run a fixed set of seeds, and each seed gives the same history again. *Evidence boundary:* this is Simulated evidence about the model only. It makes no claim about hardware translations, live SMP concurrency, or the `PL-vm` hypothesis.

## Open questions

* **Eight root slots for one operation:** programs that reserve more than 4 TiB in one piece are refused by `VmCore`, among them those built with AddressSanitizer on x86_64. *Owner:* `NUC.06`. *Safe default:* the refusal with `Limit`.
* **Memory for an object's index:** nobody is charged for the nodes that find the pages of an object, or for the records of a root slot beyond `MAPPING_BYTES`. *Owner:* `NUC.06`. *Safe default:* uncharged, because there are at most a few nodes for each committed page.
* **Limit values:** the G1 values above are placeholders sized for tests. *Owner:* `NUC.05`. *Safe default:* the values above, refused with `Limit`.
* **Payer for area records:** the address space's home region versus the creating caller. *Owner:* `NUC.05` with `NUC.02`. *Safe default:* the home region, as §9.10 charges page tables there.
* **Root area rights after bootstrap:** whether the kernel-placed gateway and control pages (§10.1) sit in a separate area without `UNMAP` or `PROTECT`. *Owner:* `NUC.17`. *Safe default:* yes, a child area with `MAP` only, created at spawn.
