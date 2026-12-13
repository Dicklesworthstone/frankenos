# fos-reference

The lab owns this single-threaded, std-only model of [object lifetimes](../../../docs/spec/nucleus-objects.md). It accepts a trusted driver's operations on an in-memory world. No real grants, host I/O, native service, unsafe boundary, shared decision code or persistent state. The caller pays for model memory. Start a fresh world to replay.

Each step either updates the simulation or reports a typed refusal without mutation. Cancellation fences admission, permits rollback and requires explicit drain and retirement. Audit grant conservation, handle generations, ownership and terminal decisions under FOS-INV-02 through -07. Deterministic observations support comparison, never evidence of a kernel execution.

The trusted driver supplies cost and CPU grants, priority ceilings and absolute logical deadlines. Sample virtual time with `AdvanceTo` before work at each tick. Due regions enter Closing before a same-tick commit. A timed drain has one pending member and its own absolute cutoff. Sampling that cutoff fences unfinished cleanup before a same-tick abort.

Under §7.5, carve I/O bytes, I/O operations, network bytes and audit-record bytes with the other grants. All four default to zero. `Charge` and `ChargeGuest` account for a single driver-supplied vector against the open home or the current guest scope respectively. Apply the Fail policy to each counter. A shortfall in any counter refuses the entire charge. The model simulates accounting only, with no device or network operation. There is no escrow for these counters. On retirement return the unused amounts once and add cumulative spend to the parent's spend. Retain the historical grant and spend on the tombstone.

`Model::with_budget` and `Model::with_funded_close` reject a root memory guarantee above its limit. Children carve guarantees and inherit the tighter limit. Each home object and each owned entry uses one normalized unit until retirement. Check a transfer against both owners and every shared ancestor in one step. The [memory rules](../../../docs/spec/nucleus-objects.md#memory-guarantees-and-limits-75-dec-51) specify the Fail policy and the scope of these charges.

`CarveWithGrace` withholds part of the CPU grant from ordinary work for user cleanup. Use `DrainUntil` and charge each cleanup slice with `SpendCleanup`. Zero grace fences on drain entry. Consuming the final unit fences immediately. The driver may signal CPU exhaustion directly only for scenarios without metered grace. The model cannot force the member out or certify FOS-INV-08.

In a timed drain, `FinishCleanup` requests a clean finish and can return Busy. `ExitMember` observes actual user exit. It returns the number of live permits abandoned and refunds each one exactly once. Each leaked permit retains its kind, sole member, charged region and amount on the original ticket. Every leak fails the lab run under FOS-INV-06. This model covers one member per region and no kernel-owned obligations.

`Model::with_funded_close` reserves CPU inside each grant for fixed teardown and every live object, entry and permit under the [funded close rules](../../../docs/spec/nucleus-objects.md#funded-close-75). Refuse admission atomically if either cost or CPU would be short. Return unused protection on ordinary settlement and charge actual simulated teardown once. User grace remains separate.

In that profile the driver may also report preauthorized guest scopes. Each active frame reserves one unit from the entered region and prevents both endpoints from finalizing. Only the current frame can spend CPU or leave. Home exit retires outbound frames without discharging inbound guests. This exercises the kernel-profile guest distinction in §7.11 without implementing IPC authorization or forced detachment.

During a timed drain the local member can finish before the last visiting guest. `GuestsUntil` retains the deadline while fencing local cleanup. Return or home exit before the cutoff completes the wait when the last guest leaves. Expiry with guests present survives every later departure.
