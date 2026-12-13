# fos-reference

The lab owns this single-threaded, std-only model of [object lifetimes](../../../docs/spec/nucleus-objects.md). It accepts a trusted driver's operations on an in-memory world. No real grants, host I/O, native service, unsafe boundary, shared decision code or persistent state. The caller pays for model memory. Start a fresh world to replay.

Each step either updates the simulation or reports a typed refusal without mutation. Cancellation fences admission, permits rollback and requires explicit drain and retirement. Audit grant conservation, handle generations, ownership and terminal decisions under FOS-INV-02 through -07. Deterministic observations support comparison, never evidence of a kernel execution.

The trusted driver supplies cost and CPU grants, priority ceilings and absolute logical deadlines. Sample virtual time with `AdvanceTo` before work at each tick. Due regions enter Closing before a same-tick commit. A timed drain has one pending member and its own absolute cutoff. Sampling that cutoff fences unfinished cleanup before a same-tick abort.

`CarveWithGrace` withholds part of the CPU grant from ordinary work for user cleanup. Use `DrainUntil` and charge each cleanup slice with `SpendCleanup`. Zero grace fences on drain entry. Consuming the final unit fences immediately. The driver may signal CPU exhaustion directly only for scenarios without metered grace. The model cannot force the member out or certify FOS-INV-08.
