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
4. **Entry promotion (`HandleRehomed`)**: separate from `object_rehome`; requires a surviving `Open` same-process ancestor holding `ACCEPT_ENTRY`, sufficient ancestor entry/teardown reserves, and a transferable, unbound, non-borrowed, non-per-activation, non-one-shot, non-registered, non-custody-bound entry. Moves only slot liability, leaving object home and all generations intact. Memory is charged by subtree, so a move from a descendant never changes the ancestor's load. Only the ancestor's free teardown reserve can refuse the move: `BudgetExhausted`, with no state change.
5. **Object rehome (`ObjectRehomed`)**: requires `REHOME`, an eligible unpinned non-custody object, and an empty revocation chain. Locks old and new home regions in strict ascending `RegionId` order, revalidates both regions `Open`, object generation, pin/custody status, and destination memory plus teardown reserves, then moves home ownership and object/page charges atomically (`fos-574`). Unfunded destination fails synchronously with `BudgetExhausted`. Foreign consumer teardown tickets stay charged to their creators.
6. **Whole-object revocation (`ObjectRevoked`)**: under the object transition guard, increments `ObjectGeneration` in O(1), marks the object revoked, and walks registered foreign consumers in bounded preemption slices, claiming each consumer's unique prepaid teardown ticket once so no mapping survives in the census (`fos-heu`).
7. **Selective revocation (`CellRevoked`)**: requires `DUPLICATE | DERIVE_REVOCABLE` at derivation, strips `REHOME`, bounds nesting at `MAX_REVOCATION_CHAIN_DEPTH = 4` (refusing deeper derivation with `RevocationDepthExceeded`), and requires `UNMAPS` on every cell in a handle's chain before authorizing persistent mappings or I/O/DMA registrations (`fos-58i`). `handle_revoke` atomically fences admission under the transition guard and returns `Retired` or `Draining` with a sticky `RETIRED` signal; bounded teardown steps claim each consumer's unique prepaid teardown ticket once, racing safely with home close and consumer close.
8. **Final retirement (`FinalReferenceRetired`)**: occurs once all handle references and registered consumers have drained and final home charges are released or transferred at home close.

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

Count one normalized memory unit per live home object and one per occupied entry at its current owner. A revoked object retains its charge until home close. A foreign entry remains charged until its own release or owner close. These are the model's only memory charges. No pages, reclaim, swap or hardware capacity are modeled. Use the Fail policy.

* Reject a guarantee above the requested limit. At each carve cap the limit at the parent's effective limit. Children can share a limit, but their guarantees come out of the parent's guarantee. The unassigned portion equals the grant less live direct child guarantees. Local charges use this share first. Only its unused part may fund a new child guarantee.
* For admission, count local charges plus each child's larger of its guarantee and its subtree load. Enforce every ancestor limit, including when reserving a new guarantee. This protects a sibling's unused guarantee. Use zero guarantee and the maximum limit for unconstrained requests.
* Admit memory together with all consumables. A transfer moves only the entry charge. Account for source and recipient simultaneously at shared ancestors. A refusal changes no balance, slot or generation. Close removes local charges and returns the guarantee once. Keep historical grants on tombstones. Check all charges from entry ownership and object homes independently at every prefix.

## Funded close (§7.5)

In the funded profile, every live account including the root withholds one CPU unit for fixed teardown of the region and its single member. Reserve one additional unit per home object, live handle entry and pending permit, even for a zero-cost permit. These are fixed simulated charges for local objects, with no timing or hardware bound. Every descendant inherits this profile. Refuse a shortfall before publishing a child, slot, generation, object or ticket. Ordinary work, user cleanup and child carves cannot draw on these units.

Creation funds both object and entry. Duplication funds another entry. Transfer moves only the entry liability, with the receiver paying before the source is released. A move within the same owner keeps its one unit. Revocation leaves the object and its entries in the census. Explicit release, commit and abort retire one liability and return its unit to ordinary free CPU. On holder exit spend one protected unit for each permit recovered by the model. Expiry alone spends none. At Close charge all remaining protected units once, including home objects with foreign aliases. Keep the receiver's liability until its own release or close. Carry the child's cumulative spend into the parent and leave zero protected units on the tombstone.

The original cost and user-grace experiments omit teardown charges. Neither profile simulates kernel-owned I/O, forced termination or the preemption bound.

## Cooperative guest scopes (§§7.3, 7.6 and 7.11)

In a funded world the trusted driver can report an already authorized entry by a home region's sole member into another open region. Model only the lifetime and CPU consequences of that entry. The driver supplies authorization outside this model. Region numbers confer no authority. This subset excludes IPC adoption, label changes, forced detachment and kernel proof.

* Record each successful entry with a fresh index, immutable home and entered region. The entered region prepays one protected unit. Leave every balance and index unchanged on refusal. Reject self-entry and unfunded profiles. Nested scopes must descend one child edge at a time, so depth is bounded by the region tree. An outer frame still counts while suspended.
* While away, the member cannot use ordinary home operations, handles, settlement or cleanup. Only the top frame may spend guest CPU or traffic, charged to its entered region. Closing either endpoint blocks new work. Return in stack order, including during cancellation. Reject a repeated return as stale. A foreign guest can leave after the entered region expires, but an expired home cannot resume its member.
* Keep both the home and entered region out of Finalizing until departure. A completed local member cannot remove inbound guests. Cooperative leave returns its one unit. On an observed home member exit, retire only its own active frames and spend one protected unit per frame in the entered region. Existing home permits follow the leak rule independently. No timeout invents a departure.
* When the local member finishes or exits during a timed drain with inbound guests, retain the original cutoff as `GuestsUntil`. Fence further local cleanup. Only the last departure before the cutoff completes this wait, whether by return or home exit. A child alone cannot keep the guest timer alive. Sampling at or past the cutoff with a guest present latches `Expired`, as does external exhaustion in an unmetered drain. A later departure settles its frame once and leaves `ForcedFinalizationRequired` in force.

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

## Open questions

G0 `NUC.01` fixes `MAX_REVOCATION_CHAIN_DEPTH = 4` and `MAX_FOREIGN_CONSUMERS = 65536`, and qualifies generation exhaustion and non-wrapping slot retirement under snapshot/restore in the simulated `fos-nucleus-object` model. No simulated success implies native kernel mapping, descriptor-alias, or hardware-restore admission; G1 `NUC.05` repeats revocation races on real mappings and G2 adds Linux descriptor aliases.
