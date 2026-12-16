# `fos-nucleus-region` Contract (`NUC.02` G0 and kernel/lab mechanism modules)

Safe `#![no_std]` + `alloc` Nucleus region tree, hierarchical budgets, obligations, cooperative cancellation/draining, and verified kernel/lab mechanism modules ([nucleus objects spec](../../../docs/spec/nucleus-objects.md), [label flow spec](../../../docs/spec/label-flow.md), [memory reclaim spec](../../../docs/spec/memory-reclaim.md), [PTY custody spec](../../../docs/spec/pty-custody.md)).

## Contract metadata

- **Package:** `fos-nucleus-region`
- **Purpose:** Implement funded region trees, resource-budget carving and conservation, linear obligations, cooperative cancel/drain/finalize quiescence (`NUC.02`), virtio transport/ring-IO guards (`NUC.19`), label-flow enforcement (`NUC.14`), memory accounting/reclaim (`NUC.15`), PTY custody (`NUC.24`), and verified G1/G2 mechanism models pending `fos-i265b` service/Graft extraction.
- **Layer:** nucleus
- **Principal:** Caller-owned kernel library (`fos-boot`, kernel syscall gateway, and lab/differential harnesses supply `AllocBudget`, region IDs, and virtual/boot ticks).
- **Provided Interfaces:** `RegionManager`, `RegionBudget`, `Obligation`, `CancellationState`, `virtio_transport`, `virtio_ring_io`, `label_flow`, `reclaim_ctrl`, `pty_custody`, and additional verified mechanism modules exported in `src/lib.rs` (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** `fos-frame-sync`, `fos-nucleus-collections`, `fos-nucleus-object`.
- **Grants:** none (caller-supplied — enforces region funding, capability rights, and label ceilings on caller-supplied handles and budgets; holds no ambient authority).
- **Effects:** R0 (budget/census/label inspection), R1 (bounded in-memory region, obligation, handle, and ring-guard state transitions).
- **Payer:** Parent/home region `AllocBudget` and carved child budgets (with reserved cleanup/finalizer budgets protected from ordinary spend).
- **Limits:** Strict conservation of carved budgets without overflow, bounded child trees and guest scopes, bounded ring/queue depths, zero-allocation writeback/teardown reserve paths, fallible allocation only.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02` (`src/gateway.rs`, `src/label_flow.rs`), `FOS-INV-03` (`src/lib.rs`, `src/pty_custody.rs`), `FOS-INV-04` (`src/lib.rs` — quiescence at `Closed`: zero live members, guests, handles, or pending obligations survive), `FOS-INV-05` (`src/lib.rs` — single tree ownership), `FOS-INV-06` (`src/lib.rs` — obligation linearity; zero-cost obligations still block retirement), `FOS-INV-07` (`src/lib.rs`, `src/reclaim_ctrl.rs` — exact budget conservation and single home charge).
- **Refusal:** Fails closed on budget overdraft, invalid carve, premature close with live obligations/guests, resurrection of closed regions, label egress escalation, or hostile virtio ring descriptors; refused calls mutate zero balances.
- **Cancellation:** Hierarchical request/drain/finalize protocol propagates strictly downward within the cancelled subtree, protects reserved cleanup budgets, and fences late guest departures without erasing drain cutoffs.
- **Recovery:** Ephemeral kernel in-memory state; tombstones preserve retired identities within one boot incarnation and reset cleanly on cold boot.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Fully deterministic state machines given identical call sequences, budgets, and virtual clock samples.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Service policy/protocol and Graft modules currently co-hosted for lab verification are tracked for extraction under `fos-i265b` (`GOV.02` G1); hardware MMIO/traps remain outside Nucleus in Frame.
