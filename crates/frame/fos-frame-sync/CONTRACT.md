# `fos-frame-sync` Contract (`FRM.18` G0 / `fos-4moud`)

`#![no_std]` + `alloc` kernel synchronization primitives backing Frame and Nucleus lock discipline, deferred epoch reclamation, lock-free remote wake inboxes, and fallible allocation budgets ([locking spec](../../../docs/spec/locking.md)).

## Contract metadata

- **Package:** `fos-frame-sync`
- **Purpose:** Provide `PubCell` release/acquire publication, Vyukov bounded lock-free `MpscInbox`, epoch-based deferred reclamation (`EpochDomain`, `ReadGuard`, `ReclaimQueue`), IRQ-safe lock ordering (`CpuLockState`, `LockClass`, `IrqSpinLock`), a lock that owns plain data (`IrqSpinMutex`), several of them that one CPU holds (`IrqSpinMutexSet`), a cell that is filled once and read without a lock (`OnceSlot`), priority-inheritance donation, and `AllocBudget` fallible accounting (`§8.1`, `FRM.18`).
- **Layer:** frame
- **Principal:** Caller-owned library (Frame, Nucleus, and lab models instantiate locks, inboxes, and epoch domains with explicit caller budgets).
- **Provided Interfaces:** `PubCell`, `MpscInbox`, `EpochDomain`, `ReadGuard`, `ReclaimQueue`, `CpuLockState`, `LockClass`, `IrqSpinLock`, `IrqSpinMutex`, `IrqSpinMutexSet`, `OnceSlot`, `AllocBudget`, `YieldHook`, `SyncError` (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** none (pure `#![no_std]` + `alloc` library, zero external crates).
- **Grants:** none (caller-supplied — callers supply memory budgets, yield hooks, and CPU lock state; no ambient hardware or OS authority).
- **Effects:** R0 (lock-free reads, epoch checks, inbox inspection), R1 (bounded atomic slot transitions, lock-stack tracking, and budget reservation/refund).
- **Payer:** Caller region / kernel `AllocBudget` passed explicitly to every fallible constructor or enqueue.
- **Limits:** Fixed-capacity `MpscInbox` ring, bounded lock-nesting stack, bounded epoch reclaim batch, zero unbounded allocation on lock acquisition or IRQ paths.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![deny(unsafe_code)]` with 7 ledgered sites, three each of `IrqSpinMutex` and `OnceSlot` and one of `IrqSpinMutexSet`, inside its `registries/unsafe-crates.toml` privileged admission), `FOS-INV-08` (`src/lib.rs` — strict lock-class ordering and IRQ/NMI non-reentrancy), `FOS-INV-09` (`src/lib.rs` — release/acquire publication, bounded MPSC conservation, and epoch reclamation safety).
- **Refusal:** Fails closed with typed `SyncError` on lock-order inversion, double run-queue lock, inbox full backpressure, allocation exhaustion, or reclaim budget refusal without mutating live slots or leaking guards.
- **Cancellation:** Fallible reservations roll back cleanly on cancellation or allocation failure; `ReadGuard` drop exits epoch deterministically and never frees slots pinned by an active epoch reader.
- **Recovery:** Stateless across restarts; in-memory synchronization structures reconstruct cleanly on boot.
- **Evidence Class:** Static, Simulated
- **Determinism:** Deterministic single- and multi-actor execution under explicit `YieldHook` scheduling.
- **Unsafe Boundary:** `admitted(lib:fos_frame_sync, privileged)` in `registries/unsafe-crates.toml` (7 `unsafe` sites in `src/lib.rs`, `SITE-SYNC-001` to `SITE-SYNC-007` in `registries/unsafe_ledger.toml`; `src/main.rs` enforces `#![forbid(unsafe_code)]`).
- **Exclusions:** Does not execute hardware interrupt-disable instructions directly (callers supply IRQ masking) and does not provide cross-address-space futexes or userspace locks.
