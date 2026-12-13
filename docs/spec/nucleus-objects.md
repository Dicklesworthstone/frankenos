# Objects and retirement

## Scope

The first LAB.11 reference scenario exercises §§7.1–7.5 and 33.2 for a single simulated process with nested regions, consumable cost and normalized CPU units. CPU cleanup is separately funded. A trusted driver supplies virtual time and reports cleanup expiry. The model does not implement the kernel, foreign guests, DMA, forced finalization, selective revocation, hardware timers or a memory allocator.

## Objects and transitions

* Open a child by moving both consumable grants out of the parent's free balances in one transition. Refuse the entire carve if either dimension is short. A cost-only carve requests zero CPU and inherits both attributes. Take the earlier deadline and lower priority ceiling at each edge (DEC-34, DEC-51). Only cost has reservation escrow here. Both grants stay in the parent's child totals until retirement. The root cannot retire in this scenario.
* Start at tick zero. `AdvanceTo` accepts equal or later absolute ticks. Before any work at that tick, move each still-open region whose effective deadline has arrived to Closing with first cause Deadline (§7.5). This includes inherited deadlines, the last representable tick and a root initially due at zero. Never reset an earlier cancellation, change a settled result or spend cleanup grace by advancing the work clock. Reject an already-due child before debiting its parent. An explicit cancel records User for the target and ParentCancelled for still-open descendants. Only the first cause is modeled.
* Each live slot holds its owner, generation, object and rights. A duplicate requires DUPLICATE and gets the intersection with the request. Reuse advances the generation. Retire an exhausted slot. A write requires WRITE. Whole-object revocation invalidates all aliases, while closing one entry leaves siblings intact.
* Transfer requires TRANSFER and an open destination. Move the entry atomically, invalidate its source identity, preserve rights and object identity, and leave the object's home unchanged (DEC-52). Closing the receiver retires its entries. Closing the home revokes surviving foreign aliases. A revoked entry can still be released.
* In Draining allow cleanup reads, writes and revocation through existing rights on the model's local value cells. Block fresh authority, reservations, transfers and commits. This models the admitted cleanup subset only. No additional external effects are authorized. Finalizing fences access even from another region. Once the entry owner reaches Finalizing, only Close can retire its remaining entries. A separate active owner can still discard its own entry after the home finalizes.
* Reserving an operation moves free cost to escrow. A successful commit spends it. An abort returns it. Keep the terminal record for duplicate detection. In this scenario a user reservation has no external effect before commit.
* Cancellation moves Open to Closing and propagates to descendants. Notification completes at Draining. Commit cannot win after cancellation in this scenario. Abort remains available. Finalizing requires all children closed and user reservations resolved. Release owned handles and objects, transfer only the unused balance back, add spend once and leave a Closed tombstone. Count tombstones separately from live members.
* `Drain` models cooperative cleanup without a timer. `DrainUntil` instead records one remaining member and a separately funded absolute cleanup deadline. Neither can restart a drain. While that member is pending, Finalize returns Busy even if the balance and ticket list are empty. Before the cutoff, the member can settle its tickets and call `FinishCleanup`. Refuse this voluntary completion while any reservation remains, including one for zero units. Once complete, fence user cleanup even if a child is still retiring.
* At or past the cutoff, `DrainUntil` or `AdvanceTo` atomically latches expiry for a pending member. `ExpireDrain` can also signal earlier exhaustion of the CPU allowance. Fence the member's access, release and rollback, and access through foreign aliases of its home objects. Another owner may still discard its own alias. Finalization now reports `ForcedFinalizationRequired`. Preserve outstanding work and balances at this G0 boundary. G1 NUC.20 must separately demonstrate forced retirement.

### LAB.10 inputs (UCR-21)

For M1, map Cancel, Drain, Finalize and Close to the region phases of asupersync v4 §3.3 `CLOSE-BEGIN`, `CLOSE-CANCEL-CHILDREN`, `CLOSE-CHILDREN-DONE` and `CLOSE-COMPLETE`. The model propagates cancellation at request time and requires user reservations resolved before Finalizing. For M2, feed the owner and home phases into handle access and apply whole-object revocation at home close. The handle rules come from §7.2. The upstream scalar budget meet (maximum priority) and cooperative `CANCEL-DRAIN` cannot establish vector conservation, carve ceilings or forced termination. These local examples remain inputs to the requested kernel annex and bounded checks.

## Invariants

Check FOS-INV-02 through FOS-INV-07 on each trace prefix. A live region's grant equals free plus direct child grants plus escrow plus spent. A closed region's historical grant and spend are excluded from live totals. Each entry has one live owner. Its object has a separate home that can close first, leaving an inert entry until release. A successful duplicate can only remove rights. Check the returned value of every successful read, the target and value of every write, and the generation of every released entry. A terminal obligation stays terminal. No failed operation changes state.

## Failures

Distinguish a stale slot, revoked object, missing right, exhausted budget, elapsed deadline, backwards tick, closing region, busy finalization and duplicate settlement. Refuse a premature finalizer without changing its input. Explicit user exit with a live reservation requires the leak scenario of §7.4 before kernel qualification. A close request alone is not user exit.

## Nerve interface

The trace driver is a development client of a Rust model. Region and obligation numbers in its output are diagnostic aliases. The future R0 inspection binding must require INSPECT and report state at one cut. A display alias never authorizes a mutation.

## Lab scenarios

Bind the object trace to the caller's validated tree label, or `unbound` when absent. Verify a single seed against the independently supplied seed and tree in the replayer. Require the header, all 64 operations and replies in order, and the complete terminal counts. Reject the aggregate summary as a single-seed trace. Identify the first differing line including a missing line or extra suffix. A label supplies attribution only.

From (cost 12, CPU 6, ceiling 4, deadline 90), request (5, 4, 9, 70). Expect (7, 2) left and effective attributes (4, 70). Refuse both (8, 1) and (1, 3) without debit. Spend (2, 1), return (3, 3) and require (10, 5) free and (2, 1) spent. Separately exhaust user cleanup during drain with one reserved unit. No charge disappears and the home remains Draining.

For each step decide admissibility from the **pre-state**. Check stale generation before object revocation, lifetime before rights, the source before a transfer destination, and an already settled ticket before cancellation. Release needs a current slot even for a revoked object. An invalid region or ticket must be distinguished from an exhausted or busy one. No refusal may substitute for an admissible operation. A successful operation must return its own reply kind. Cancellation reaches exactly the requested subtree, leaving siblings and already retiring descendants at their original phases. A zero-value obligation still blocks finalization. Keep the high-water generation of free slots through release and close. A new entry must advance just its own generation by one, starting at one.

For the extended `objects-v1` run, freeze all inputs before the first transition. Use seeds 0 through 16,383, each with 64 steps in a fresh world. Vary grant splits, access masks, amounts and the order of competing transfers, writes, revocation, settlement and cancellation. Exercise a nested child and a sibling. Require successful and refused operations, both commit and abort, both orders of home and receiver retirement, and no checker failure. Report the first bad seed, step, input prefix, reply and before/after states. Reproduce a single seed separately. This run stresses the model and independent checks. The separate LAB.11 comparison must also execute Nucleus.

Start with 12, carve 5, refuse 8, spend 2 and reserve 1. Create a writable object, duplicate read-only, deny a write and preserve the original value. Cancel, drain, abort, finalize, close and probe the retired handle. Require 10 free, 2 spent, zero outstanding charges and one child tombstone. If commit wins before cancel, require 9 free and 3 spent. The [seam campaign](seam.md) checks all orders. Vary amounts, exhaust a budget, reuse a slot, revoke aliases and close nested children out of order.

## Open questions

NUC.01 must set the revocation-chain bound and qualify generation exhaustion under restore before enabling selective derivation. No simulated success implies such admission.
