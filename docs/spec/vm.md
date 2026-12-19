# Address spaces, areas and mappings

## Scope

This specification fixes the first `NUC.05` increment (`fos-ovzy`, parent `fos-rsvl8`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§9.1–9.3, 9.10 and 9.12, Appendix A.3–A.4, `DEC-25` and `FOS-INV-11`. First gate: `G1`. The plan retains precedence.

* **Principal:** Nucleus virtual memory (`fos-nucleus-vm`), called by the native ABI dispatcher (`vm_map`, `vm_unmap`, `vm_protect`, `area_create`, `area_destroy`, `vmo_create`, `vmo_seal`) and by region close. Frame installs no translation from this increment.
* **Supported increment:** one address space per process with a fixed user range and a tree of areas. Each area has rights `MAP`, `UNMAP`, `PROTECT` and `SUBDIVIDE`. A child area holds a subset of its parent's rights. Mappings record range, memory object, offset, permission, sharing mode and owning region, and are linked on that region's mapping list. Anonymous, physical and sealed memory objects are supported. Map limits are fixed per address space and per region. Every area and mapping record is charged to a named budget. The mapping rules of §9.3 rules 1–3 and a per-frame writable-and-executable census are included.
* **Exclusions:** These are deferred to their own work items:
  * the cursor protocol and second-level table locks (`fos-i2be`, `fos-r0w8`). The slot arrays themselves are included (item 6);
  * reverse walks (`fos-5z37`);
  * concurrent faults (`fos-i2be`). The sequential base-page fault path below is included;
  * copy-on-write, `as_clone` and `vmo_clone` (`fos-urkl`, `fos-molk`);
  * separate execute publication (`fos-bjud`);
  * concurrent unmap, protect and teardown with shootdown (`fos-71g2`);
  * pager-backed objects (`NUC.09`);
  * huge pages, per-CPU address ranges and NUMA (`NUC.06`);
  * `CODEGEN` areas and rules 4–5 (`SEC.09`, `GFT.12`);
  * second-stage guest mappings (`VMM.01`);
  * the loaded program of `fos-jotdz` ([trap and user](trap-and-user.md)). Frame maps its segments `R`, `RX` or `RW`, user, non-global and never writable and executable, in one fixed 2 MiB range of its own over frames it holds for that purpose, not through an area or mapping of this model.

  Operations here are single-threaded and atomic in the model. Committed pages stay with their object and are never reused, so frame reuse (`FOS-INV-27`) is not reachable yet. Removing a translation is its invalidation on the model's single CPU.

## Objects and transitions

1. **Address space (`AddressSpace`).**
   * *Owner:* the process, through its root area. The address space's home region pays for area records.
   * *Precondition:* the user range is page-aligned, nonempty and inside the canonical lower half (x86_64 `[0x1000, 1 << 47)`; Arm64 the same 48-bit TTBR0 range). The granule is 4 KiB. The 16 KiB geometry of §6.6 is a later variant.
   * *Linearization point:* creation publishes the root area with all four rights.
   * *Terminal state:* destruction removes the root area and everything beneath it in one operation, unlinks every mapping from its region list and refunds every charge.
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
   * *Shape:* x86_64 four-level geometry with 4 KiB base pages; each table has 512 slots. A slot either records the mapping that owns its whole span or points at a child table one level down, never both. Each address space owns one level-4 root.
   * *Sparse rule:* a mapping that covers an entry's whole span is recorded in that upper-level slot. A child table exists only where a range boundary falls inside an entry, or after a fault needs a leaf. A 2 MiB-aligned reservation allocates no leaf table.
   * *Linearization point:* every change has two phases. Phase one makes each range boundary a slot boundary at every level. It may allocate, but each new child repeats its parent's owner, so it never changes which mapping owns a page; on failure the empty tables it made are released. Phase two assigns owners over the range and never allocates. A fault that will install a translation splits a whole-entry owner above level 1 the same way, down to a leaf. A fault event never splits, and a fault refused during or after its split releases the tables it made and refunds them, so a fault that installs nothing leaves no table and no charge.
   * *Terminal state:* a table whose slots are all empty is released at once, along with every table beneath a slot that is reassigned whole.
   * *Charging (§9.10):* each table costs `PAGE` from the address space's home region, checked before it is created and refunded when it is released. `space_create` checks the root area and root table together. The budget census counts tables with areas and mappings.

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

*Stopping rule:* every case runs once, deterministically. *Evidence boundary:* this is Simulated evidence about the model only. It makes no claim about hardware translations, concurrency or the `PL-vm` hypothesis.

## Open questions

* **Limit values:** the G1 values above are placeholders sized for tests. *Owner:* `NUC.05`. *Safe default:* the values above, refused with `Limit`.
* **Payer for area records:** the address space's home region versus the creating caller. *Owner:* `NUC.05` with `NUC.02`. *Safe default:* the home region, as §9.10 charges page tables there.
* **Root area rights after bootstrap:** whether the kernel-placed gateway and control pages (§10.1) sit in a separate area without `UNMAP` or `PROTECT`. *Owner:* `NUC.17`. *Safe default:* yes, a child area with `MAP` only, created at spawn.
