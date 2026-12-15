# First contracts

These are proposed details under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md), §§7, 23, 29 and 32.8. The plan retains precedence pending acceptance (DEC-69).

* [Objects and retirement](nucleus-objects.md) defines the model inputs and balances.
* [Service seam and lab](seam.md) defines observations, replay and the first schedule census.
* [Locking and preemption](locking.md) orders Frame and Nucleus guards and defines when a CPU may wait.
* [Threads and scheduling](sched.md) fixes per-CPU run queues, three-lane dispatch, fair-share balancing, slots and budget charging.
* [Graft](graft.md) fixes the first clean-room Linux probes and their coverage limits.
* [Nerve](nerve.md) defines the bindings and rejection cases.
* [Agent evaluation](agent-eval.md) defines the paired baseline, independent outcome checks and orientation replay (`AGT.14`).
* [Registry checks](registries.md) specifies the first GOV.02 failure controls.
* [Security](security.md) maps principals and effect boundaries to independent observations.
* [Boot and handoff](boot.md) defines `BootInfo` ownership, signed image verification, and early marker grammar.
* [Physical memory, slab and fallible kernel heap](memory.md) fixes typed frame range accounting, fallible size-class slabs, and allocation-free probes.
* [Address spaces, areas and mappings](vm.md) fixes the first `NUC.05` increment: area trees, region mapping lists, map limits and the writable-or-executable rules.
* [Context switch, user entry and trap boundary](trap-and-user.md) fixes `UserContext` validation, gateway routing, extended-state migration, and SMAP/SWAPGS/NMI entry windows.
* [Timers, clocks and interrupt context](time-and-irq.md) fixes trusted clock calibration, one-shot masked deadlines, timer wheels, and allocation-free `IrqCx`.
* [Depot content-addressed store](depot.md) fixes BLAKE3 sealing, sharing domains, provisional pin WAL recovery, `ReopenDepotPins` fencing, and mark/sweep collection (`STA.05`).
* [VFS](vfs.md) covers directory capabilities, mount generations, leases and file locks (`STO.03`).
* [Network protocols](net.md) covers packet ownership, datagram reassembly and deterministic TCP timers (`NET.01`).
* [Init and service supervision](init.md) defines sealed startup, manifest validation and service dependencies (`RTM.07`).
* [Witness](witness.md) defines the append-only log, hash chain and recovery checks (`STA.01`).
* [Block ring and volumes](block-ring.md) fixes `blockd` volume capabilities, GPT parsing, ring protocol, per-core shards and driver-loss fencing (`STO.01`).
* [Graft Tier 0 syscalls](graft-tier0.md) defines clean-room Tier 0 trap dispatch, pipes, epoll reuse, signals, console ioctls and Hybrid gateway separation (`GFT.03`).
* [Hybrid process support](hybrid.md) specifies Hybrid control-page cancellation dispatch, `fork` control-generation identity and `vfork` pre-`exec` gateway fencing (`RTM.01`).
* [Network daemon shards](netd-shards.md) fixes keyed RSS ownership, sequenced poll-to-interrupt arming, SNAT spillover, isolated shard restart and persistent `TIME-WAIT` (`NET.02`).
* [Native socket objects](sockets.md) defines capability-scoped datagram allowlists, DMA pin supervision on region close, loopback/peer exchange and cancellation races (`NET.03`).
* [Virtio driver core](virtio.md) fixes the first `DRV.02`/`DRV.03`/`DRV.04` lab increments: block and network feature selection, truthful durability reporting, framing and completion validation over hostile device models, and the translated-mode split ring.
* [Filesystem-server protocol](fsproto.md) defines the mount-owned shared decision table, frozen `StagingRef` publication, contiguous shard LSN apply/sync, `min_visible_lsn` cache-miss gating, and §9.8 write-back tickets (`STO.04`).
* [Memory filesystem, pipes, and native device nodes](memfs.md) fixes region-budgeted memory files and pipes, persistent mount device-node refusal, and capability-backed pseudo-device target lifetimes (`STO.06`).
* [Driver framework](drivers.md) specifies typestate driver sessions, conservative isolation/reset groups, subpage granule mediated doorbells, non-coherent bidirectional DMA cache sync, sequenced IRQ arming, and trusted-reset quarantine retirement (`DRV.01`).
* [Atlas service and schema](atlas.md) fixes deterministic Witness batch projection, single-appender transactor reconciliation, never-skippable schema-version halts, and scope-first compiled query visibility (`STA.03`).
* [MCP gateway](mcp-gateway.md) specifies channel-scoped Nerve tool discovery, catalogue search, compatibility alias envelope equivalence, and flagged-tool vs protocol error separation (`AGT.04`).
* [Agent mail and path leases](mail-leases.md) defines `Cx`-authenticated idempotent mail delivery, durable inbox cursors across restarts, object-authority path leases across aliases, clearance-safe conflict errors, and post-reboot token invalidation (`AGT.06`).
* [Agent sessions and journal](sessions.md) specifies unique per-session principals and isolated execution zones, causal Witness journals invariant under timestamp interleaving, clearance-enforced prompt redaction on replay/explain, and local handoff budget fencing (`AGT.05`).
* [Graft stream sockets](graft-sockets.md) defines clean-room POSIX network byte order, `shutdown` half-close unread-byte drain and `poll` readiness transitions, and fragmented BusyBox TCP echo and HTTP/1.1 fetch clients (`GFT.07`).

## Specification template

Use the following sections, in order. Link the work item, decision and first gate under Scope.

1. **Scope** identifies the principal, supported increment and exclusions.
2. **Objects and transitions** names each owner, precondition, linearization point, terminal state and recovery path.
3. **Invariants** gives the Appendix C IDs, enforcement site and independent check.
4. **Failures** covers refusal, cancellation, interruption, ambiguity and retry.
5. **Nerve interface** identifies the caller, rights, effects, evidence, contracts consumed and fields exposed.
6. **Lab scenarios** fixes the input, expected answer, negative controls, stopping rule and evidence boundary before execution.
7. **Open questions** records the decision owner and safe default for unresolved choices.

## Crate CONTRACT.md template

State purpose, layer, principal, provided and consumed interfaces, and each capability with its reason. List method effects, payers and budgets, invariants, error and cancellation behavior, persistent state and restart behavior, evidence and determinism class, unsafe boundary and exclusions. A library with no independent principal names its caller. A service must declare the concrete grants used by its generated manifest before admission.
