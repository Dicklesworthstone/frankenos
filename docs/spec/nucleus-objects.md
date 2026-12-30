# Objects and retirement

## Scope

This is the object and region contract of NUC.01 and NUC.02, first due at G0 under DEC-51 (budget contents) and DEC-52 (object homes). The LAB.11 reference scenarios exercise §§7.1–7.6 and 33.2 for a single simulated process with nested regions, consumable cost and normalized CPU units. A trusted driver supplies virtual time, guest entries and CPU slices. The model does not implement the kernel, IPC delegation, DMA, forced finalization, selective revocation, hardware timers or a memory allocator.

## Objects and transitions

* Open a child by moving cost, normalized CPU, I/O bytes, I/O operations, network bytes and audit-record bytes out of the parent's free balances in one transition. Refuse the entire carve if any dimension is short. A cost-only carve requests zero in all other consumables and inherits both attributes. Take the earlier deadline and lower priority ceiling at each edge (DEC-34, DEC-51). Only cost has reservation escrow here. Each grant stays in the parent's child totals until retirement. The root cannot retire in this scenario.
* The trusted driver supplies a `Traffic` vector in the order I/O bytes, I/O operations, network bytes and audit bytes. `Charge` spends from an open home while its member is present. `ChargeGuest` spends from the current guest scope while both endpoints are open. Check all four free balances before spending any of them. Use the Fail policy. These operations model accounting only. No device, packet or audit record is produced.
* Start at tick zero. `AdvanceTo` accepts equal or later absolute ticks. Before any work at that tick, move each still-open region whose effective deadline has arrived to Closing with first cause Deadline (§7.5). This includes inherited deadlines, the last representable tick and a root initially due at zero. Never reset an earlier cancellation, change a settled result or spend cleanup grace by advancing the work clock. Reject an already-due child before debiting its parent. An explicit cancel records User for the target and ParentCancelled for still-open descendants. Only the first cause is modeled.
* Each live slot holds its owner, generation, object and rights. A duplicate requires DUPLICATE and gets the intersection with the request. Reuse advances the generation. Retire an exhausted slot. A write requires WRITE. Whole-object revocation invalidates all aliases, while closing one entry leaves siblings intact.
* Transfer requires TRANSFER and an open destination. Move the entry atomically, invalidate its source identity, preserve rights and object identity, and leave the object's home unchanged (DEC-52). Closing the receiver retires its entries. Closing the home revokes surviving foreign aliases. A revoked entry can still be released.
* In Draining allow cleanup reads, writes and revocation through existing rights on the model's local value cells. Block fresh authority, reservations, transfers and commits. This models the admitted cleanup subset only. No additional external effects are authorized. Finalizing fences access even from another region. Once the entry owner reaches Finalizing, only Close can retire its remaining entries. A separate active owner can still discard its own entry after the home finalizes.
* Reserving an operation moves free cost to escrow. A successful commit spends it. An abort returns it. Keep the terminal record for duplicate detection. In this scenario a user reservation has no external effect before commit.
* Cancellation moves Open to Closing and propagates to descendants. Notification completes at Draining. Commit cannot win after cancellation in this scenario. Abort remains available during admitted cleanup. Finalizing requires all children closed and user reservations resolved. Release owned handles and objects, transfer only the unused balance back, add spend once and leave a Closed tombstone. Count tombstones separately from live members.
* The scheduler can query the earliest finite open grant or pending member
  or guest cleanup cutoff. An unlimited grant alone does not program a wake.
  A sample at the last representable tick still applies the deadline rule.
  The scheduler observes the same transitions as the scheduler-free model.
* `Drain` models cooperative cleanup without a timer. `DrainUntil` instead records one remaining member and a separately funded absolute cleanup deadline. Neither can restart a drain. While that member is pending, Finalize returns Busy even if the balance and ticket list are empty. Before the cutoff, the member can settle its tickets and call `FinishCleanup`. Refuse this voluntary completion while any reservation remains, including one for zero units. Once complete, fence user cleanup even if a child is still retiring.
* `ExitMember` observes the actual exit of that one pending member (§7.4). It cannot be refused for holding a reservation. Each cost reservation is a `SemaphorePermit` held by the region's sole modeled member. Record the holder and charged region at admission. On exit, return each still-reserved amount once, mark the ticket `Leaked` even at zero cost, and report the number of leaks. Preserve prior decisions and other holders' reservations. The member is finished. Reject a duplicate exit or an exit after expiry. G0 cannot observe forced termination.
* `CarveWithGrace(parent, grant, grace)` sets aside user grace **inside** the CPU grant at creation (§7.5). Refuse a set-aside larger than the grant without charging either dimension. Only the remainder funds ordinary work and child carves. This scenario has one member. Require `DrainUntil` before user cleanup, including release and rollback after cancellation. Zero grace expires on entry. A live pending member may request a `SpendCleanup` slice up to the remaining grace. Refuse larger requests atomically. Each accepted slice moves that much grace to CPU spent. The last unit fences cleanup immediately. On cooperative close return ordinary free CPU plus unused grace once.
* At or past the cutoff, `DrainUntil` or `AdvanceTo` atomically latches expiry for a pending member. In the scenarios without a modeled CPU set-aside, `ExpireDrain` can signal earlier exhaustion from the driver. It cannot override a metered allowance. Fence the member's access, release and rollback, and access through foreign aliases of its home objects. Another owner may still discard its own alias. Finalization now reports `ForcedFinalizationRequired`. Preserve outstanding work and balances at this G0 boundary. G1 NUC.20 must separately demonstrate forced retirement.

### NUC.01 object kinds and lifetime linearization points (`fos-vet`, §§7.1–7.3, §A.3)

`fos-nucleus-object` enforces the reconciled §7.1 / §A.3 object-kind table. Generic rights (`DUPLICATE`, `TRANSFER`, `INSPECT`, `WAIT`, `DERIVE_REVOCABLE`) are gated by per-kind restrictions; `REHOME` is minted **only** at creation on the §A.3 allowlist (`File`, ordinary `Directory`, anonymous or shared `MemoryObject`, ordinary `ChannelEndpoint`, and `Socket` with transferable charges), and is always denied on pinned or custody-bound instances, handles derived through a revocation cell, and every non-allowlist kind (`Process`, `Thread`, `Region`, `Budget`, `Principal`, `Zone`, `Cx`, `AddressSpace`, `Area`, `FrameSpan`, `Ring`, `Port`, `Event`, `Timer`, `PtyKeeper`, `PtyMaster`, `PtySlave`, `DeviceGrant`, `Interrupt`, `IommuDomain`, `Vm`, `Vcpu`, `Lease`, `Permit`, `Grant`, `EvidenceRing`, `Team`, `Template`, `GraftInstance`, `Revoker`, `Pacer`, `ReplyToken`, `DelegationToken`, and local model `ValueCell`). `EXECUTE` is never added to an existing handle; it is set only at sealed executable creation (FOS-INV-03).

Every handle table separates `SlotGeneration` from `ObjectGeneration` (`fos-s4e`). Each slot tracks a strictly monotonic high-water generation starting at 1 on first allocation and preserved across release, close, and snapshot/restore. Once a slot reaches the table's maximum representable generation, releasing it retires that slot permanently (`RetiredExhausted`); a live lineage never wraps, and restore rejects any snapshot whose high-water counter would wrap or reuse a retired lineage. Allocation fails closed with `SlotsExhausted` when no fresh slot remains.

Every lookup enforces pre-state admissibility in fixed order (`fos-07u`): (1) live slot and matching `SlotGeneration` (`StaleHandle`), (2) matching `ObjectGeneration` and active object (`Revoked`), (3) bounded revocation-cell ancestry walk (`Revoked`), (4) owner and home region phase check (`RegionClosing`), (5) expected `ObjectKind` (`WrongObjectKind`), and (6) required `Rights` subset (`RightsDenied`).

A lookup resolves only through the caller's own table, so a bare `ObjectId`, or a handle number from another table, grants nothing (`fos-vet`). Whole-object revocation by ID is private to the manager and is reached only from an authorized handle or from home close.

Exact linearization points:

1. **Object creation (`ObjectCreated`)**: verify home region is `Open`, reserve home object and entry memory plus teardown liabilities, allocate object at `ObjectGeneration = 1` with `refcount = 1`, and publish the initial slot. Refusal mutates no balance, slot, or generation.
2. **Entry publication (`HandlePublished`)**: on `duplicate`, `replace`, `derive_revocable`, or persistent consumer registration, acquire the object transition guard, revalidate object generation, full revocation-cell ancestry, and region phases immediately before publishing the slot or reverse-index entry (`fos-heu`). If revocation linearized first, fail with `Revoked` without installing any entry or consumer.
3. **Transfer (`HandleTransferred`)**: validate source handle and regions before destination; reserve destination slot and entry liability before publishing; install the destination entry with preserved object identity, object home (`DEC-52`), attenuated/preserved rights, and full revocation chain; atomically retire the source slot and refund the source entry liability.
4. **Entry promotion (`HandleRehomed`)**: separate from `object_rehome`; requires a surviving `Open` same-process ancestor holding `ACCEPT_ENTRY`, sufficient ancestor entry/teardown reserves, and a transferable, unbound, non-borrowed, non-per-activation, non-one-shot, non-registered, non-custody-bound entry. Moves only slot liability, leaving object home and all generations intact. Memory is charged by subtree. A move from a descendant leaves the ancestor's load as it was, except when the descendant uses less than its guarantee: its share stays the same, and the ancestor's load rises by the entry. The ancestor's free teardown reserve and the memory limits from there upwards can refuse the move: `BudgetExhausted`, with no state change.
5. **Object rehome (`ObjectRehomed`)**: requires `REHOME`, an eligible unpinned non-custody object, and an empty revocation chain. Locks old and new home regions in the order of [locking.md](locking.md), revalidates both regions `Open`, object generation, pin/custody status, and destination memory plus teardown reserves, then moves home ownership and object/page charges atomically (`fos-574`). Unfunded destination fails synchronously with `BudgetExhausted`. Foreign consumer teardown tickets stay charged to their creators.
6. **Whole-object revocation (`ObjectRevoked`)**: under the object transition guard, increments `ObjectGeneration` in O(1), marks the object revoked, and walks registered foreign consumers in bounded preemption slices, claiming each consumer's unique prepaid teardown ticket once so no mapping survives in the census (`fos-heu`).
7. **Selective revocation (`CellRevoked`)**: requires `DUPLICATE | DERIVE_REVOCABLE` at derivation, strips `REHOME`, bounds nesting at `MAX_REVOCATION_CHAIN_DEPTH = 4` (refusing deeper derivation with `RevocationDepthExceeded`), and requires `UNMAPS` on every cell in a handle's chain before authorizing persistent mappings or I/O/DMA registrations (`fos-58i`). `handle_revoke` atomically fences admission under the transition guard and returns `Retired` or `Draining` with a sticky `RETIRED` signal; bounded teardown steps claim each consumer's unique prepaid teardown ticket once, racing safely with home close and consumer close.
8. **Final retirement (`FinalReferenceRetired`)**: occurs once all handle references and registered consumers have drained. Nobody can reach the object again, and at that moment its home stops paying for it (`fos-1zh46`). If the home has closed already, its close has settled the charge.

### Protection granules in the G0 differential (fos-40qly)

The fifteen-step cost trace has no page charges. Keep its cross-profile equality check and replay each profile independently. Exercise page size separately through the registered buffer rule in Appendix A.5. Run the same requests against a fresh ring at each granule. Frame numbers are relative to that profile. The header occupies frame 11 and completions occupy frame 21. A writable interval ending at the first protected byte is legal. Extending it by one byte must refuse the entire registration without consuming a slot. Read-only coverage does not confer write access.

In particular, 4,097 writable bytes starting at frame 10 overlap the header at 4 KiB and fit at 16 KiB. Compare every registration and the resulting slot prefix to the independent lab byte-interval model. Force the small granule into the large profile and require the first mismatch on this second request. This covers simulated buffer registration and leaves the abstract memory accounting and native mapping obligations unchanged.

### Object differential coverage (`fos-93u`)

`fos-refine` drives `fos-nucleus-object` through `RegionRuntime` against `fos-reference` at 4 KiB and 16 KiB. Every reference operation has a Nucleus translation; the match is exhaustive. The reference does not model `replace`, the selective tier (`derive_revocable`, `revoke_cell`), foreign consumers (`register_consumer`, `quiesce_consumer_dma`), `handle_rehome`, table snapshot and restore, or `RegionOp::ReserveKind`. The NUC.01 unit tests and the scripted rows in `scripts/test_nuc01_e2e.py` cover them instead. A divergence is replayed from its seed and shrunk to a 1-minimal input. The duplicate rights-union mutant shrinks to `Carve`, `Create`, `Duplicate` and first differs at the `Duplicate`.

### LAB.10 inputs (UCR-21)

For M1, map Cancel, Drain, Finalize and Close to the region phases of asupersync v4 §3.3 `CLOSE-BEGIN`, `CLOSE-CANCEL-CHILDREN`, `CLOSE-CHILDREN-DONE` and `CLOSE-COMPLETE`. The model propagates cancellation at request time and requires user reservations resolved before Finalizing. For M2, feed the owner and home phases into handle access and apply whole-object revocation at home close. The handle rules come from §7.2. The upstream scalar budget meet (maximum priority) and cooperative `CANCEL-DRAIN` cannot establish vector conservation, carve ceilings or forced termination. These local examples remain inputs to the requested kernel annex and bounded checks.

Map Reserve, Commit and Abort to `RESERVE`, `COMMIT` and `ABORT` in asupersync v4. The exit of a member still holding permits triggers `LEAK` for each one. The model returns the held capacity as §7.4 requires. The retained terminal ticket is the fault record. No separate abort can settle it again.

For the LAB.11 twelve-unit fixture, compare all fifteen replies and oracle verdicts in order at each page size. The root keeps seven units free and zero spent from the five-unit carve through Finalizing, including the refused eight-unit carve. After spending two and reserving one in the child, create the value 42 and a read-only alias. A denied write through that alias must leave 42 readable. Cancel, drain, abort the permit, finalize and close. Close returns three and charges two once. Both original generations must then read as stale.

For the LAB.04 transferred-handle fixture, count every operation from the first carve. Transfer the attenuated alias from slot 1 to slot 2 at step 5. Inject the rights gain only in a copy. Release the transferred handle at 6. The two creates at 7 and 8 reuse slots 1 and 2 respectively, both at generation 2. The original generation-1 read of slot 2 must fail at 9. Check every clean transition before testing its corrupted counterpart.

In the bounded M1/M2 projection, map Closing to CancelRequested and treat M2 home revocation, both entry releases and M1 retirement as one observed Close. M2 requires a live entry to revoke, so perform revocation first within this boundary and admit no interleaving. Compare the root balances and child phase at every observation. Require a readable issued alias when checking the denied write, and an issued, retired entry for each stale read. M2 has no value cells or object reclamation transition. Check the value, census and tombstone separately in the fixture. This trace does not exercise slot reuse or transfer. Those remain mandatory in the independent LAB.10 history.

For one permit with metered grace, keep Cancel, DrainUntil and ExitMember ordered. Interleave one commit, one abort and a sample at the cleanup cutoff in all 120 orders. The first settlement before cancellation wins (24 commits and 24 aborts). After cancellation only rollback during a pending drain can settle it voluntarily (10 more aborts). In the remaining orders, exit first reports a leak (15), or the cutoff wins and the permit stays reserved (47). These are sequential model histories.

## Service admission (§§7.5, 13.5 and 29.2)

The lab driver can bind the simulated service backend to a model and one member or guest frame. Use the model's clock and the selected payer for the lifetime of the binding. Only an open member at home or the current guest with both endpoints open can dispatch. Report cancellation on close, denial for an invalid, suspended or stale scope, and exhaustion for a budget shortfall. Never fall back to the home when a guest cannot pay. The standalone seam fixtures have their own clock and exercise the request contract without a region grant.

Check request cancellation and the per-call ceiling before resource admission. At the selected turn, determine the transfer that fits the simulated file or queue, then charge before changing data. Each admitted read or write costs one operation and the number of bytes transferred. An EOF read, an empty write and a sync each cost one operation and zero bytes. Each end of a stream pays for the bytes it sends or receives. Space in the queue can shorten a transfer. Budget exhaustion refuses that entire transfer. No call invents an audit record. Entropy, child polling and IPC check the same lifetime with zero traffic.

A refused operation leaves all balances, caller buffers, queues, endpoints and file contents unchanged. Refusing sync preserves the last successful sync point. A crash restores that image without refunding prior charges. Polling a ticket spends nothing. Executing a ticket twice cannot charge twice.

Before publishing a metered service turn, protect one CPU unit in the liable region (§7.5). Submission spends no traffic. The scheduler holds the ticket through cancellation and member exit. Check cancellation again before callback entry. Completion, including a typed refusal, returns the protected unit once. Abandonment spends it and records a leak. The issuing model and ticket number together identify the obligation, even if the callback replaces its backend. Finalization waits for retirement. Retirement alone gives no evidence about the effect.

## Memory guarantees and limits (§7.5, DEC-51)

Count one normalized memory unit per home object that an entry or a registered consumer still names, and one per occupied entry at its current owner. The home gets an object's charge back, with the pages, when the last of them is gone, also for a revoked object. A revoked object that is still named retains its charge until then or until home close. A foreign entry remains charged until its own release or owner close. These are the model's only memory charges. No pages, reclaim, swap or hardware capacity are modeled. Use the Fail policy.

* Reject a guarantee above the requested limit. At each carve cap the limit at the parent's effective limit. Children can share a limit, but their guarantees come out of the parent's guarantee. The unassigned portion equals the grant less live direct child guarantees. Local charges use this share first. Only its unused part may fund a new child guarantee.
* For admission, count local charges plus each child's larger of its guarantee and its subtree load. Enforce every ancestor limit, including when reserving a new guarantee. This protects a sibling's unused guarantee. Use zero guarantee and the maximum limit for unconstrained requests.
* Admit memory together with all consumables. A transfer moves only the entry charge. Account for source and recipient simultaneously at shared ancestors. A refusal changes no balance, slot or generation. Close removes local charges and returns the guarantee once. Keep historical grants on tombstones. Check all charges from entry ownership and object homes independently at every prefix.

## Funded close (§7.5)

In the funded profile, every live account including the root withholds one CPU unit for fixed teardown of the region and its single member. Reserve one additional unit per home object, live handle entry and pending permit, even for a zero-cost permit. These are fixed simulated charges for local objects, with no timing or hardware bound. Every descendant inherits this profile. Refuse a shortfall before publishing a child, slot, generation, object or ticket. Ordinary work, user cleanup and child carves cannot draw on these units.

Creation funds both object and entry. Duplication funds another entry. Transfer moves only the entry liability, with the receiver paying before the source is released. A move within the same owner keeps its one unit. Revocation leaves the object and its entries in the census. Explicit release, commit and abort retire one liability and return its unit to ordinary free CPU. So does the end of the last entry or consumer that names an object, for the object's own unit at its home. A home that is already in Finalizing spends that unit instead, because there it belongs to the close. On holder exit spend one protected unit for each permit recovered by the model. Expiry alone spends none. At Close charge all remaining protected units once, including home objects with foreign aliases. Keep the receiver's liability until its own release or close. Carry the child's cumulative spend into the parent and leave zero protected units on the tombstone.

Kernel memory for the records of a close is paid for in the same way (`fos-gmu0o.19`). In the kernel's region runtime (`fos-nucleus-region`), opening a region reserves the slots of its close event and its cancel evidence, and taking a permit or queuing a service turn reserves the slot of its leak record. A reservation that finds no memory refuses the opening, the permit or the turn, and changes nothing. So with a full heap every open region still reports its leaks, closes and returns its unused grant. `verify_invariants` counts these slots and refuses a runtime that lacks one (`CloseNotPaidFor`).

Removing the handles, consumers and objects of a region has to look at every handle table, consumer and object, so it can take long. A driver can have it done in slices (`fos-gmu0o.3.11`, §8.2). In Finalizing, `RegionRuntime::clean` looks at a given number of places, remembers where it stopped and says whether the region is clean. It goes through the handle slots, the objects, the cells and the consumers once each, and every place costs the same small amount of work. Home objects are revoked before their cells are fenced and their consumers end, so nobody can use one in between. Nothing can be missed behind the place, because a region that ends gets no new handle, home object, cell or consumer, and no table from before the cleanup is restored for it. `verify_invariants` checks it (`CleanupMissed`). For the same reason each list, and each handle table, is read only as far as it went when its turn came, so others who go on creating objects cannot keep a region from closing. Close does what is left and only then publishes `Closed`, so without slices it does everything itself. The place names the first consumer that a device still used. At the end the cleanup goes back to it. If the device still works, both answer `Busy`, and the next slice begins there.

The original cost and user-grace experiments omit teardown charges. Neither profile simulates kernel-owned I/O, forced termination or the preemption bound. The end by force on several processors has a section of its own below.

## Cooperative guest scopes (§§7.3, 7.6 and 7.11)

In a funded world the trusted driver can report an already authorized entry by a home region's sole member into another open region. Model only the lifetime and CPU consequences of that entry. The driver supplies authorization outside this model. Region numbers confer no authority. This subset excludes IPC adoption, label changes, forced detachment and kernel proof.

* Record each successful entry with a fresh index, immutable home and entered region. The entered region prepays one protected unit. Leave every balance and index unchanged on refusal. Reject self-entry and unfunded profiles. Nested scopes must descend one child edge at a time, so depth is bounded by the region tree. An outer frame still counts while suspended.
* While away, the member cannot use ordinary home operations, handles, settlement or cleanup. Only the top frame may spend guest CPU or traffic, charged to its entered region. Closing either endpoint blocks new work. Return in stack order, including during cancellation. Reject a repeated return as stale. A foreign guest can leave after the entered region expires, but an expired home cannot resume its member.
* Keep both the home and entered region out of Finalizing until departure. A completed local member cannot remove inbound guests. Cooperative leave returns its one unit. On an observed home member exit, retire only its own active frames and spend one protected unit per frame in the entered region. Existing home permits follow the leak rule independently. No timeout invents a departure.
* When the local member finishes or exits during a timed drain with inbound guests, retain the original cutoff as `GuestsUntil`. Fence further local cleanup. Only the last departure before the cutoff completes this wait, whether by return or home exit. A child alone cannot keep the guest timer alive. Sampling at or past the cutoff with a guest present latches `Expired`, as does external exhaustion in an unmetered drain. A later departure settles its frame once and leaves `ForcedFinalizationRequired` in force.

## Several processors (`fos-twuo4`, `fos-nljx8`)

Any processor may use any region, object or handle table at any time. No lock covers all of them. The kernel, the lab and `fos-refine` run the same code. The runtime for one user at a time is replaced, not kept beside it.

### Two records, two locks

* There are two kinds of records, **objects** and **regions**, and each record has one lock. Everything else is plain data in one of them. No word of a record is read without its lock.

| Record | What lies in it |
|---|---|
| Region | its budgets, load, deadline and phase, its cause and cleanup state, its handle tables, its permits, its threads with their guest frames, what is left of it when it is Closed, and lists of its children, home objects, consumers, guests, timers and of the entries that it owns |
| Object | its kind, home, rights to move, value and marks, the number of its entries, its revocation cells and its consumers |

* The records live in pools of chunks that never move and are never given back. The list of a pool's chunks has a fixed size and is made with the first of them. A record holds a lock, a generation and what is in the object. The content of a region is larger, so it has memory of its own, which goes back when the place does. An identifier is a place and a generation, 32 bits each. The generation rises when the place is given back, and only then. Whoever takes a lock by an old identifier finds another generation and is refused. A place that has used up its generations is not used again. The `ObjectGeneration` that a revocation raises (point 6 above) is a different number, and an entry carries both.
* Regions have a pool for each depth, and the upper five bits of the place hold 31 minus the depth. So the depth of a region is known before anything is locked, and ascending places have the deepest regions first. The root has depth 0. `MAX_REGION_DEPTH` is 32 levels, and opening a region below that is refused with `TooDeep`. Linux processes lie side by side under a launch region (§14.3), so a chain of forks does not get deeper.
* A list belongs to one region and lies in its record. What it names remembers its position in the list, so it is taken out without a search. New things go to the front.
* A handle table belongs to a region and is protected by that region's lock. The owner of an entry is that region or one beneath it, and a call that asks for something else is refused. A region can have several tables. They go with it. It has fewer than 2^32 slots with fewer than 2^32 generations each, so every handle fits into the 64 bits that a program gets. The slots come in chunks, and levels of 64-bit words say which are free, so the lowest free slot is found without a search. A table that grows gets a chunk, and nothing is copied.

### One step

A call is one step or a fixed row of steps. A step does this:

1. It takes the memory and the free places that it may need. Without them it is refused.
2. It takes its locks: first at most two objects by ascending place, then regions by ascending place, which means the deepest first. It waits for each lock in turn and tells the kernel about it, so that the lab can check the order (`Host::locked`).
3. It reads the clock and brings each region that it holds up to date: a deadline that has passed cancels the region with cause Deadline, and a cutoff that has passed ends its cleanup.
4. It checks everything in the fixed order of the rules above.
5. It writes everything or nothing.
6. It gives the locks back in the opposite order, and what is left of step 1 after that. Records of evidence, wake-ups and shootdowns come after the last lock.

**Why this is right.** At the moment when a step holds all its locks, nobody else can see or change what it has read, and it takes effect at that moment. So the steps on each record have an order, and it agrees with real time. Everybody takes the locks in the same order, so nobody waits in a circle. Nothing is allocated, freed or awaited beneath a lock.

**Finding the locks.** The place alone gives each lock its position in the order. A call by handle first reads the entry beneath the lock of the table's region, lets go, and then takes its locks: the object, whose record names the home, and the regions. If the entry has changed by then, it begins again. Somebody else has changed that entry in the meantime, so the calls together get on.

**How long.** A step touches a fixed number of entries and at most two objects and 66 regions: two ways up that end in the same root, and three more regions whose phase counts. Two of them are the owner and the home of a second entry. That does not depend on the size of anything. How long a processor waits for a lock depends on the others, which are served in the order of arrival. Interrupts are off while it waits. No handler takes one of these locks. What a handler finds to do, it leaves to a thread.

**On the stack.** What a step locks, reads and compares needs a few kilobytes. A kernel thread has 16 KiB, and an interrupt takes about half of that from the same stack. So each try of steps 2 to 6 has a frame of its own, and interrupts are off from before it begins until after it has gone. The memory of step 1 comes between two tries. A try that finds a list full ends, fetches one more chunk for that list and begins again. The list keeps the chunk, so a step never holds memory for more than one list.

**How far a charge goes up.** Each region keeps its load: its own charges, plus for each child the larger of the child's guarantee and load. A charge locks the region that pays. If that changes what the region counts for at its parent, it locks the parent too, and so on. It keeps all of these locks until every limit has been checked. Then it writes all the new loads, or none. If a step concerns two regions, it goes up level by level and takes both regions of a level before the next one, so a common ancestor sees the sum of both changes. A refund goes up the same way and cannot be refused. The other budgets do not go up: opening a region moves them from the parent, and its close returns the rest.

**Why the deepest first.** Only the payer's own numbers show whether its parent is concerned. *Rejected:* by ascending region number, as in an earlier version of plan §7.3. Every charge would have to lock the root first, whether it concerns it or not. *Rejected:* one region at a time, with the charge taken back if an ancestor refuses. Meanwhile another processor would see a charge that never happened and could refuse its own because of it.

*Rejected for now:* lookups that take no lock, and a cancel that is one mark which every call reads up to the root. They need versions, a second reading, marks that others wait for and a proof about memory order for each kind of call. The answers are the same. If a measurement shows that these locks are what limits a real workload, a lookup without a lock can come behind the same interface.

### Which locks a step takes

"And up" means the way up of a charge, as far as it goes.

| Step | Objects | Regions |
|---|---|---|
| use a handle: look up, read or write a value, seal | the object, for a revoker also the object behind it | table, owner, home |
| resume a device's use | the object | table, owner, home, the consumer's region, which must be Open |
| create an object | the new one, which nobody knows yet | table, owner and up |
| duplicate, replace | the object | table, owner and up, home |
| derive | the object, the new revoker | table, owner and up, home |
| transfer, duplicate into another table | the object | both tables, both owners and up, home |
| promote an entry (`handle_rehome`) | the object, the Region object | table, owner and new owner and up, home, owner and home of the entry for the Region object |
| release an entry | the object, for a revoker also the object behind it | table, owner and up, for the last one also the home and up, and the region that a Region object names |
| re-home an object | the object | table, owner, both homes and up |
| revoke an object | the object | table, owner, home |
| revoke through a revoker, ask it | the revoker, the object behind it | table, owner, home of the revoker |
| register a consumer | the object | table, owner, home, the consumer's region and up |
| consumer: installed, device done, claim | the object | its region |
| consumer: end | the object | its region and up, for the last one also the home and up |
| open a region | its Region object, if the caller wants a handle | the new region, the parent and up, with a handle also table, owner and up |
| make a table, add or tell a thread, timers, spend, reserve, commit, abort, read the result | none | the region |
| cancel a region or read its result by a handle | the Region object | table, owner, home, the region |
| enter or leave as a guest | none | home, entered region, the one it comes from |
| cut a stay short | none | home, entered region |
| spend as a guest, queue a turn as a guest | none | home, entered region |
| cancel or change the phase of a region | none | the region |
| cancel or tell a child | none | the child, then the child and its parent |
| cleanup of an entry, a home object or a consumer | the object | as for release, revoke or end, and the region that is cleaned. To give back a Region object also the region that it names |
| publish Closed | none | the region, its parent and up |
| give up a name of a region | none | the region, for the last one also the parent |

Whoever releases a handle is told whether the object went with it, because nobody else names or uses it. Looking for the object afterwards could not tell: its place may be another one's by then.

Neither a Region object nor a revoker can be re-homed. Snapshot and restore of a table need the region stopped and are not part of this.

### Handles to regions

* **Opening.** Whoever opens a region can ask for a handle to it. One step then makes the region, its Region object and the first entry, or none of them. The parent is the region of the caller. The object's home is the owner of the entry, which pays for the object and the entry as for any other object. The parent pays for no name of its own here, because the object is the name.
* **What the object names.** A Region object names its region for as long as the object has its place. When the last entry goes or the cleanup of the home gives the object back, the same step takes the name from the region. If the region is Closed and nobody else names it, its place is free. If it is still open, it stays, and its parent closes it like any other child.
* **Cancel by handle.** The step that marks the region also checks the handle, so a handle that was revoked before it cancels nothing. The right is `WRITE`. The walk below the region goes on by its identifier, because the request is then already made.
* **Result by handle.** The right is `READ`, and it needs the phase Closed as before.
* **Promotion (`handle_rehome`).** The caller names an entry that has `TRANSFER` and a handle to a region with `ACCEPT_ENTRY`, both in the same table. The entry then belongs to that region. The region has to be Open and above the present owner, and it must be one that can own entries of this table, so it is the table's region or lies below it. It pays for the entry and its teardown, and the old owner gets back what it paid. The handle keeps its value, generation, rights and restrictions, and the home of the object stays. An entry that is borrowed, per activation, one-shot, registered, custody-bound or nondelegable is refused.

The plan asks for an ancestor "of the same process". The table stands for the process: a process has one table, which belongs to its root region, so an ancestor that can own entries of the table is in the process. *Rejected:* a process number in each region. It says the same twice, and the two could differ.

### The programs on the boot's processor

The kernel keeps the programs that the boot's processor runs in one tree of this kind (`fos-gmu0o.3.3`). Each program has a region right below the root. The region begins with the program's one thread and has one handle table, the only one that the program's calls can reach.

* **Letting a program in.** The region comes first, then its table, and only then the handle that the root moves there. A region with a guarantee has to be opened before the root's own handles use the memory for it. The object behind that handle stays at home in the root, so the end of the program does not end it.
* **A handle call** (`RegionTree::handle_call`) closes, duplicates or replaces one handle in one step. The program gives the 64 bits of a handle and a mask. The kernel adds the thread and the table, so no program can name another one's table. A refusal has changed nothing, and there is one place that says which error of the native ABI stands for which reason.
* **The end.** The kernel cancels the region, drains it without a cutoff, finalizes it, cleans it in slices and closes it. Before that it compares what the region has spent with the calls that it has counted, and afterwards the result with both. The table goes with all its handles in it, so the kernel does not try them one by one: a call with one of them finds no table, and once the name of the region is given up, no region. When all programs have ended, a full recount has to find nothing but the root.
* **Address spaces.** The address space of a program is an object of its region, and the use of its tables by the processors is a consumer of that object, of the same kind as a mapping. So its end is paid for before a thread can enter, and there is one claim on it. Whoever has the claim destroys the space, and ends the consumer only with the proof that this very space is gone. The proof is a value that only the last step of that destruction can make. In the close the cleanup hands out the claim, whoever cancelled the region: the kernel, a parent or the region's own deadline. When the last space is gone, the kernel gives back the region's memory objects, and only then the region is Closed. That step comes for each region, because a start that failed can leave objects without a space. If it fails, the region stays in Finalizing, and the next close does it again. A space whose destruction fails keeps its region open for good, because its claim is used up. The kernel keeps a handle in the root's table for a program that changes its space and stays. *Rejected:* a list of attached spaces in the record of a region. It would have needed its own charge, its own rule for a second caller and its own place in the model, and consumers have all three. *Rejected:* that the kernel destroys the spaces before it cancels the region. A deadline or a parent can come first, and then the region admits no revocation any more. *Rejected:* that the cleanup calls the kernel for each consumer in the middle of a slice. That call could not be cut into slices, and it stood on the same stack.
* **The recount asks for no memory at the end.** It copies the lists of one region at a time into tables that the kernel keeps from one count to the next. They grow with the most that was ever there to count, so the counts after a program's exit find room enough. If one of them had to ask for a page, a program that took the last one could keep the kernel from proving that its region is gone.
* **Numbers.** A region's identifier is a place and a generation, and both are used again. Records and lines name a program's region by a number that the kernel counts up instead. The root has 0.

### Threads

A region has its threads in a list. The first one comes with the region, and others join while it is Open. A thread leaves in a step of its own, after it has booked the processor time that it used. Any thread may go while another one stays. The last one may go only in a drain with a cutoff and before that time, and then the drain waits for nobody but guests. After a drain without a cutoff the last one stays on the list, as the one member did before. Finalizing accepts that one and no other. When the time of a region is up, the kernel ends every thread, and then the last one may go too. A thread that is still exiting does not count as one that stays, or two threads that exit at once would each count the other and leave the region without any. What the rules above say about the one member of a region holds for each of its threads. Each guest frame and each permit names the thread that holds it, and a call says which thread makes it. A thread that is away as a guest cannot use the handles of its own region, but the others there can.

When a thread exits, its rights end in the first step. Then its guest frames are given back from the top and its permits one after the other, each as a leak of its own. That is one step for each, and a last one takes the thread off the list. The permits of the other threads stay as they are.

The kernel ends threads only at points that it chooses. In a call of several steps there are two such points: between two regions in the walk of a cancel, and between two consumers when the thread has claimed none.

### Cancel and deadline

* The effective deadline of a region is the earlier one of its own and its parent's, fixed when the region is opened. Each step compares it with the clock, so nobody walks over regions when time passes. Three things make sure that somebody looks: a thread that sleeps sets its timer to the deadline or the cutoff of its region if that comes first, a time slice ends there at the latest, and a region in Draining has a timer in the finalizer lane. All three ask the region (`next_look`): it names its deadline while it is Open, its cutoff while it drains, and nothing otherwise.
* A region keeps two requests, its own and the one for those below it. Each cancel strengthens the first with its request and the second with `for_descendant` of it. A `ComponentFault` is kept as a mark of its own beside both, because it ends all grace and a stronger request must not hide it. The region's own deadline adds nothing to the second: each child has its own.
* A cancel does this at the region that it names, in one step. Then it goes down: each child gets the request for those below in a step of its own, and so does everything below it. **The call returns only when all that lies below has been told.** After that, nothing in there can happen any more that the cancel forbids. While the call goes on, a child can still work for a moment after its parent was cancelled. Nothing can be opened below a cancelled region, so the walk ends.
* The walk needs no memory of its own. For each child, thread, guest and timer the list keeps the request that it was last told. The walk takes the first one that was not told the present request, lets go, tells it and everything below it, and only then writes that down and moves it to the end of the list. It writes that only if the request is still the same. So the ones that have been told are always at the end, and when the first one has been told, all have. Several walks at once share the work, and a stronger cancel begins again at the front. A walk that no longer finds the region where it stands goes back to the one above.
* A thread is told by waking it. A thread that goes to sleep first says so to the scheduler and then looks at its region. A cancel first changes the region and then wakes. So one of the two sees the other. Waking twice does no harm.
* A wide region takes long, so a thread may be ended in the middle of the walk. For that case the kernel puts the region into the finalizer lane (`fos-gmu0o.3.11`) before the first step and takes it out after the walk. The lane goes on with the walk in slices. A slice begins at the top and ends when it has told a given number of threads, guests and children, so it has at most two steps more for each level. It counts what it has told and not its steps, because a slice that ends on the way down leaves nothing behind for the next one. The same holds for a drain that begins without any time (`begin_drain`, below).
* A region enters Draining when it is cancelled and the first one of each of these lists has been told. The call that drains it does what is left of the walk before. A cancel that began further down in the meantime has a walk of its own, and the drain does not wait for that one. Finalizing needs that no child, guest and permit is left, and no thread but the one that may not leave.

In the history a cancel is one step for each region, from the top down, as plan §7.3 describes it. `fos-reference` takes the same steps.

### When the time is up (`NUC.20`, `fos-24zq`)

The time of a region in Draining is up when its cutoff passes, when its grace is used up or when somebody says so (`expire_drain`). From then on only the kernel acts there. Plan §7.3 calls what follows forced finalization.

* **Everybody hears of it.** That the time is up is part of what a thread, a guest and a child are told, beside the request. So the walk of a cancel finds all of them untold again and goes to each once more, in the same slices and without memory. Whoever looks at the region at its cutoff begins this walk, and so does whoever ends its time in another way: with `expire_drain`, with the last of the grace or with a cancel that leaves a draining region none of it, which is one for a component fault or a Shutdown. As long as a region with a grace has threads of its own, they spend it, and `expire_drain` is refused. Once only guests are left, nobody spends it. From then on `expire_drain` ends their time in such a region, too, and a cancel that leaves no grace does the same. For a thread that hears of it the kernel gets another call than for a cancel (`Host::time_is_up`). It makes the thread enter the kernel, also one that computes and never asks.
* **It goes down.** Once a child that drains hears of it, its time is up as well, whatever its own cutoff says and also if it has a grace. Otherwise a child could keep its parent open for as long as it likes. There are two exceptions. A child whose own threads and guests have all gone in time stays Finished and only passes the news on. A child that is still Closing keeps it, and its threads hear nothing of it yet. Its drain then begins without any time, and that call tells everybody there before it returns, because the walk that came from above has long gone on. `begin_drain` ends before that walk and says whether there has to be one. Then the finalizer lane has to go on with it in slices, and so it has when a thread that drains is ended in the middle. So when `tell` says that nobody is left to tell, that is true of each region below that drained before the news came. For one that drains later, its drain says so.
* **The cutoff counts for all that lies below.** A region whose own threads and guests have all gone before its cutoff is Finished and can never expire. But its children can have a later cutoff or a grace. So the region keeps the cutoff of its drain, `next_look` names it as long as there are children, and when it has passed, the time of those below is up in the same way. It makes no difference which of them began to drain first.
* **Threads.** The kernel ends a thread at its next kernel entry. Each one may go then, the last one too, and what it held is given back step by step as in any other exit. A thread cannot finish by itself any more.
* **Guests.** A guest belongs to another region, so its thread is not ended. At its next kernel entry the kernel cuts the stay short (`cut_short`): one step takes it from the thread and from the region. The unit for its teardown is spent, because the kernel did the work. A guest that still leaves by itself gets it back for the region. The thread goes on in the stay before this one, or at home. Only the present stay can end. If a thread has several, the regions of the later ones lie below, and they end one after the other. A later one in a region that is still Closing has to wait for the drain of that region. A thread that is ended leaves all its stays with that. They have no record of their own, and the regions of these stays do not count them. The record of the thread says that it went by force.
* **Finalizing.** No thread, guest, child, permit and turn may be left. While a thread or a guest is there, the answer is `ForcedFinalizationRequired`, because the kernel has to end them. After that it is `Busy` until the rest has gone.
* **How long.** Take R regions that all drain when the time is up, with T threads of their own and P permits of these threads. G is the number of all stays in these regions, by their own threads and by others. In one piece the walk takes at most 2(T + G) + 4(R − 1) + 1 steps. A slice begins at the top again and needs up to two more for each level down to where it goes on. The ends of the threads and stays take at most 2T + P + G, and one more for each stay that one of the T threads has in a region beside these. Not among these are finalizing, cleanup and close, whose steps depend on what a region owns, and the drain of a region that was still Closing, which has a walk of its own through that region. Each stay and each permit has paid for its end when it came. The two steps for the thread itself are paid for by nobody, as in any other exit. No step needs memory or waits for a program. How long a thread takes to its next kernel entry is a matter of the scheduler.

*Rejected:* ending a stay from another processor while its thread may run in the region. The region could then be Closed while a program still works with its rights. *Rejected:* one step that ends all stays of a region. It would need the locks of all their homes. *Rejected:* a drain that takes no later cutoff than the parent has. The child can have drained before its parent, and then nobody would shorten its time.

### Consumers

The work of a consumer, a mapping or a registration with a device, cannot be done beneath a lock. So a consumer has states, which change only beneath the locks of its object and its region:

| State | Meaning |
|---|---|
| Installing | registered and paid for, the work is not done yet |
| Installed | in use |
| Claimed | somebody takes it down |

The consumer's region pays, and it need not be the region of the caller. Before the step the kernel has checked that the caller may use it for this, for example because the address space of the mapping belongs to it.

Beside the state there is a mark that a device is working. Registering or resuming a device's use sets it, and the driver's `done` takes it away in any state. `done` names the consumer by its identifier, needs no handle and is allowed in any phase of the region.

* **Installing.** After its work the registering call takes a second step. If neither the object nor a cell above the consumer has been revoked in between, the consumer is Installed. Otherwise the call takes its own work back, ends the consumer and answers `Revoked`. Everybody else treats a consumer that is Installing like one whose device still works. A cancel in between changes nothing here: the consumer was registered before it, and the close takes it down.
* **Taking down.** One step claims the consumer. The work follows, with its own shootdown up to the last answer. The last step ends the consumer: its teardown ticket is spent, its charge goes back, its record is free. Only who has claimed it does this work, so an unmap by the holder claims it too. Everybody else finds `Claimed` and answers `Busy`. In the code a claim is a value that cannot be copied, and the last step takes it. It holds the value of the object, so it says what has to go even when no handle leads there any more. The work can take as many slices as it needs, and the claim is kept from one to the next. No thread is ended while it has one, so each claim comes to its end.
* **What can be claimed comes first.** A consumer lies in the list of its object, in that of each cell above it and in that of its region. In all of them those that can be claimed come before the others: they are Installed, and no device works. Each step that changes this moves the consumer. So the first one of a list says whether any of them can be claimed.
* **A consumer whose device works** cannot be claimed. A device's use can be resumed only while the consumer is Installed, its region is Open and neither its cells nor its object are revoked. It has to be a use of the kind `DeviceDma`. Only a thread of the consumer's region can resume it, with a handle to the object that has `DMA_READ` and leads through the same cell. Otherwise somebody else who can reach the object could keep that region from closing.
* **One consumer stands for one mapping call.** If a part of the range is unmapped, the consumer stays. It ends with the last part.
* **A use lasts longer than the call.** So `register` keeps to what the handle is bound to. With a borrowed, per-activation, custody-bound or nondelegable handle, or for a custody-bound object, the consumer's region has to be the owner of the handle. A one-shot handle registers nothing. Both are refused with `Denied`.
* **A Region object has no consumers.** There is nothing in it that a mapping or a device could use, so `register` refuses it with `WrongKind`. The end of a consumer therefore never takes a name from a region.
* **Revoking through a revoker** changes the state of one cell. It is the same call as revoking an object: with the handle of a revoker it revokes the cell, with any other handle the object. Every use through a cell derived from it checks the cells above too, at most four. The step that does this answers `Retired` or `Draining`. After that the caller takes the consumers below the cell down one at a time, as many as it likes. If some are left and none of them can be claimed, it hears `InUse` and asks again later. Revoking the whole object works the same way with the list of the object, and the close of its home takes down what the caller leaves. The revoker says `Retired` when the cell, one above it or the object is revoked and no consumer is left below the cell, and also when the object has been given back. It never says so earlier, because a buffer is used again on the strength of it (§7.2). A cell is free when no entry, consumer, revoker or derived cell names it.

### Close

In Finalizing nothing is added to a region any more. The cleanup goes through its lists, a fixed number of steps in each slice:

1. It releases the entries that the region owns.
2. It revokes all home objects before anything else happens to them. A revoked one goes to the end of the list.
3. It claims the consumers of the region and those of its home objects, one after the other. With each claim the slice ends, and whoever cleans takes the consumer down before they go on. The cleanup does not do that work itself. The end of an address space can take longer than a slice, waits for other processors and has no room on the same stack. An object whose consumers cannot be claimed now goes to the end of the list. The region counts how many it has found like that in a row, from one slice to the next, so a slice that is shorter than the list gets to its end too. When a whole round has found only such objects and consumers, the answer is `InUse`, and the next slice begins another round. Something can have become free in the meantime, so the caller asks again after a while and does not wait for a message.
4. It gives back the objects. An entry that still names one is refused with `Revoked` and can be released.

This replaces the cleanup that looks at all lists (Funded close above). `RegionAccounting`, the interface between objects and budgets, goes with the old runtime, and with it the zone table's and the simple ledger's own forms of it. Both use the new core. A region becomes Closed in one step together with its parent: the lists are empty, the grant goes back, the parent has the number of its leaks, and it is no longer among the children.

**When places are free again.** An object's place is free when its last entry and consumer are gone or the cleanup of its home has given it back. A region's place is free when it is Closed and nobody names it. A region counts its names. Opening a region makes its Region object in the same step, and each Region object is a name. When the kernel opens one without a handle, the parent holds the name, pays one unit of memory for it and nothing else, and gives it up when the kernel has read the result or in its own close at the latest. So the result, the balances and the leaked permits stay for as long as somebody can ask for them (§7.3), and one that never asks runs out of its own budget and of nobody else's. A permit that is settled gives its record back. Its identifier carries the kind, so a second commit or abort still gets `Denied` for the wrong kind and `Settled` otherwise.

### Evidence

A step that breaks a promise or closes a region leaves a record. The kernel gets it once, after the last lock of the step (`Host::record`).

| Record | When | What it says | Class (plan §7.10) |
|---|---|---|---|
| Leaked | a thread exits with this permit, or the scheduler gives up this turn | the permit with its kind, holder and region, and the amount | Audit, from the reserve for teardown |
| Forced | the kernel ends a thread or cuts a stay short because the time of the region is up | the region, the thread and, for a stay, which one | Audit, from the reserve for teardown |
| Closed | a region becomes Closed | the region, its parent and the result with cause, outcome, leaks and forced ends | Telemetry |

* Each leak, each thread that is ended and each stay that is cut short has a record of its own. A step that is refused or begins again has none.
* A record holds all that the reader needs, because the region that it names can be gone by then. It needs no memory in the core. The kernel writes it into a ring that got its room at the start. If the ring is full, the kernel counts what it drops and goes on.
* The core keeps the number of leaks in the books of the region and hands it to the parent at the close, so a record that was dropped can be missed. Every result says how many leaks there were, and how many threads were ended and how many stays were cut short in the region itself.
* No thread is ended between the last lock and the record. Records of two processors can come in another order than their steps. The number of leaks in Closed tells the reader whether one of them is still on its way.

*Rejected:* lists of leaks, closes and causes in the core, as the runtime for one user keeps them. They grow with each region that ever was, and every permit and every opening has to find memory for them first.

A revocation is an Audit record too (plan §7.10), but not part of this. The one who revokes has to pay for it, or a loop that makes and revokes objects fills the reserve for teardown, and then the kernel refuses all R2 and R3 permits.

### What the lab has to show

Two to four processors open, fund, use, share, revoke, cancel and close regions at random. The steps on each record are linearizable, refusals included. At quiet points a recount from the records gives the stored loads, counts and lists. The steps in the order in which they took effect end in the same state on `fos-reference`. While one processor holds the locks of one region, another one opens, uses and closes a region beside it. At the end of each run every region but the root is Closed, whatever its threads and guests did, and in a tree full of threads and guests that never leave by themselves the walk and the ends take no more steps than given above, and every region there closes.

Each of these mistakes is found:

* a lock given back before the last write, regions locked from the root down, a region pool with mixed depths, an entry that is not read again after the locks were taken,
* a charge written before a later limit is checked, a common ancestor that sees one of two changes, a handle published before it is paid for,
* a generation that does not rise, a place given back while somebody names it, an entry in the table of a region that is not above its owner,
* a child told before what lies below it, `told` written although the request has changed, a cancel that returns after the first step, a fault that a stronger cancel hides, a deadline handed down as a cancel, a deadline that is not compared, a region that does not name its deadline or cutoff, a thread that looks at its region before it says that it sleeps, a walk that nobody finishes, a slice of it that ends on the way down or says too early that all is done,
* a thread, a guest or a child that does not hear that the time is up, a drain that gives a child its time back or tells nobody that there is none, a cutoff that is forgotten once the threads and guests of the region have gone, a last thread that may not go, a guest who stays alone in a region with a grace and that nobody can end, a stay cut short while there is time, one below the present stay, one whose unit is not spent, a region finalized by force while a guest is there, a forced end without a record or with two,
* a consumer Installed after its object was revoked, a ticket spent twice, a claim while a device works, a device resumed for a closing region, `Retired` while a consumer is left, a cleanup that stops at the first one that it cannot claim, short slices that never get past what is in use,
* a thread that joins a region that is not Open, two threads that exit at once and leave an Open region without one, a region finalized while a thread still exits, Closed published while a thread or a consumer is left, a leak that nobody counts,
* a name that stays when its Region object ends or is taken away twice, a parent that pays for a name that it does not hold, a failed opening that leaves a place behind, a cancel or a result by a handle without the right, a consumer on a Region object,
* an entry promoted without `ACCEPT_ENTRY`, to a region that is not above its owner, that is not Open or that cannot own entries of the table, one that nobody pays for or that stays on the old owner's list, and one that was replaced while the call looked for the way up,
* a leak or a close without a record, a record handed over beneath a lock, twice, only after the next step or with another kind, amount or result.

## Invariants

Check FOS-INV-02 through FOS-INV-07 on each trace prefix. A live region's grant equals free plus direct child grants plus escrow plus spent. A closed region's historical grant and spend are excluded from live totals. Each entry has one live owner. Its object has a separate home that can close first, leaving an inert entry until release. A successful duplicate can only remove rights. Check the returned value of every successful read, the target and value of every write, and the generation of every released entry. A terminal obligation stays terminal. No failed operation changes state.

## Failures

Distinguish a stale slot, revoked object, missing right, exhausted budget, elapsed deadline, backwards tick, closing region, busy finalization and duplicate settlement. Refuse a premature finalizer without changing its input. A close request alone does not establish user exit. Fail the lab run on `ObligationLeaked` at the exit step, naming the first ticket in allocation order, its kind, holder, region and amount. Balanced accounts and subsequent retirement cannot hide the fault.

## Nerve interface

The trace driver is a development client of a Rust model. Region and obligation numbers in its output are diagnostic aliases. The future R0 inspection binding must require INSPECT and report state at one cut. A display alias never authorizes a mutation.

## Lab scenarios

Bind the object trace to the caller's validated tree label, or `unbound` when absent. Verify a single seed against the independently supplied seed and tree in the replayer. Require the header, all 64 operations and replies in order, and the complete terminal counts. Reject the aggregate summary as a single-seed trace. Identify the first differing line including a missing line or extra suffix. A label supplies attribution only.

From (cost 12, CPU 6, ceiling 4, deadline 90), request (5, 4, 9, 70). Expect (7, 2) left and effective attributes (4, 70). Refuse both (8, 1) and (1, 3) without debit. Spend (2, 1), return (3, 3) and require (10, 5) free and (2, 1) spent. Separately exhaust user cleanup during drain with one reserved unit. No charge disappears and the home remains Draining.

For each step decide admissibility from the **pre-state**. Check stale generation before object revocation, lifetime before rights, the source before a transfer destination, and an already settled ticket before cancellation. Release needs a current slot even for a revoked object. An invalid region or ticket must be distinguished from an exhausted or busy one. No refusal may substitute for an admissible operation. A successful operation must return its own reply kind. Cancellation reaches exactly the requested subtree, leaving siblings and already retiring descendants at their original phases. A zero-value obligation still blocks finalization. Keep the high-water generation of free slots through release and close. A new entry must advance just its own generation by one, starting at one.

Repeat the budget vector with two of the child's four CPU units reserved for cleanup. After one unit of work and one of cleanup the child holds one ordinary unit and one grace unit, with two spent. Rollback and close yield four free and two spent at the root. In a separate run take the last grace unit before the cutoff. Require three spent in the child, one free, no grace, the reservation still outstanding and no refund to the root. Check each partition even when a corrupt observation preserves the total.

For the extended `objects-v1` run, freeze all inputs before the first transition. Use seeds 0 through 16,383, each with 64 steps in a fresh world. Vary grant splits, access masks, amounts and the order of competing transfers, writes, revocation, settlement and cancellation. Exercise a nested child and a sibling. Require successful and refused operations, both commit and abort, both orders of home and receiver retirement, and no checker failure. Report the first bad seed, step, input prefix, reply and before/after states. Reproduce a single seed separately. This run stresses the model and independent checks. The separate LAB.11 comparison must also execute Nucleus.

Start with 12, carve 5, refuse 8, spend 2 and reserve 1. Create a writable object, duplicate read-only, deny a write and preserve the original value. Cancel, drain, abort, finalize, close and probe the retired handle. Require 10 free, 2 spent, zero outstanding charges and one child tombstone. If commit wins before cancel, require 9 free and 3 spent. The [seam campaign](seam.md) checks all orders. Vary amounts, exhaust a budget, reuse a slot, revoke aliases and close nested children out of order.

### Fresh schedules for LAB.02 (§29.4)

For the landing sample require eight distinct `objects-v1` operation
orders, 64 steps each, with zero oracle failures [TARGET, G0]. Freeze
the eight seeds before dispatch. For slots 0 through 7 hash the ASCII
string `objects-v1/TREE/RUN/SLOT` with SHA-256 using the lowercase Git
tree, canonical run UUID and decimal slot. Interpret the first eight
bytes as big endian and set the high bit to exclude the fixed corpus.
Use the same SplitMix64 draws and shuffle as the single-seed fixture.
Count operation orders without operands, seed labels or results.
An order collision leaves coverage incomplete. Do not resample.

Require two fresh captures per seed and byte-identical replay. Refuse a
different requested seed at the header and an altered first grant at
step one. Recompute the schedule, check the initial allocations and
settlement race, and distinguish revocation after home close from a stale
handle after receiver close. Recount every reply and check terminal
balances of the two tickets. The fixed corpus separately requires both
race outcomes. A single fresh sample need not contain both. This exercises
the reference model under the simulator, independent of the Nucleus lane.

### Linux descriptor aliases (`fos-37ycc`, G2)

Graft maps Linux file descriptors (`Fd`) onto Nucleus handles through per-process descriptor tables and Open File Descriptions (OFDs) without weakening any Nucleus invariant (Doctrine C12, `FOS-INV-02`, `FOS-INV-03`, `DEC-52`).

* **Intra-process aliases (`dup` / `dup2`):** `dup` allocates the lowest free descriptor slot referencing the same OFD and Nucleus handle, checking that the handle is live, unrevoked, and carries `DUPLICATE`. `dup2(oldfd, newfd)` validates `oldfd` before mutating `newfd`, returns `newfd` unchanged when `oldfd == newfd`, and atomically closes a previously occupied `newfd` before installing the alias. Each descriptor slot tracks its own `FD_CLOEXEC` bit and monotonic slot generation; closing one alias leaves siblings live and turns the closed slot into `BadFd`, while closing the last alias on an OFD releases the underlying Nucleus handle (`StaleHandle` on any cached raw handle value) and refunds its entry charge.
* **Process inheritance (`fork` / `exec`):** `fork` copies every open parent descriptor (preserving shared-OFD grouping and `FD_CLOEXEC` flags) into a child process's own `HandleTable` and `RegionId` via `duplicate` + `transfer`, preserving exact rights attenuation and full revocation-cell ancestry while leaving object homes in the original home region (`DEC-52`). Any refusal (`RightsDenied`, `Revoked`, `BudgetExhausted`, `SlotsExhausted`, `OutOfMemory`) rolls back every handle already installed in the child table so zero handles, charges, or OFDs leak. `exec_cloexec` closes every descriptor marked `FD_CLOEXEC`, releasing any OFD whose last descriptor closed.
* **Cross-process passing (`SCM_RIGHTS`):** `scm_send_fd` duplicates and transfers the underlying handle (subject to `DUPLICATE | TRANSFER`, monotonic attenuation, and full revocation-cell ancestry) into a bounded AF_UNIX flight `HandleTable` owned by the channel's flight region. Closing the sender's descriptor while the handle is in flight keeps the object alive until receipt or channel close. `scm_recv_fd` transfers the in-flight handle into the receiver's `HandleTable` and `RegionId`, failing closed on revocation (`Revoked`), full descriptor/handle table, or budget shortfall without leaking charges or handles; if revoked in flight, the inert flight handle is retired cleanly. Closing the channel releases all unread in-flight handles.
* **Revocation and stale-slot enforcement through every alias:** Tier-1 whole-object revocation, home-region close, and Tier-2 selective cell revocation immediately fence every alias reached through `dup`/`dup2`, `fork`, and `SCM_RIGHTS` (including paused recipients and in-flight `SCM_RIGHTS` descriptors), tear down every persistent consumer registered through any alias, and leave unrelated sibling aliases intact. Closed descriptors return `BadFd`, and every pre-close or pre-reuse raw `HandleValue` fails with `StaleHandle`, including when underlying handle slots retire at `max_generation`.

## Open questions

G0 `NUC.01` fixes `MAX_REVOCATION_CHAIN_DEPTH = 4` and `MAX_FOREIGN_CONSUMERS = 65536`, and qualifies generation exhaustion and non-wrapping slot retirement under snapshot/restore in the simulated `fos-nucleus-object` model. G2 `fos-37ycc` qualifies simulated Linux descriptor aliases (`dup`/`dup2`, `fork`/`exec` `FD_CLOEXEC`, and `SCM_RIGHTS`) over `ObjectManager`; no simulated success implies native kernel mapping or hardware-restore admission. G1 `NUC.05` (`fos-71g2`) repeats revocation races on real mappings.
