# `fos-nucleus-collections` Contract (`NUC.21` G0 / `fos-4sup2`)

Fallible `#![no_std]` + `alloc` kernel collections (`FallibleVec`, `FallibleMap`, concurrent epoch-reclaimed `RadixTree`, and `slots` that never move) enforcing strict pre-operation rollback under allocation failure (`§9.11`, `NUC.21`).

## Contract metadata

- **Package:** `fos-nucleus-collections`
- **Purpose:** Provide fallible, budget-checked kernel data structures (`FallibleVec`, `FallibleMap`, sparse 2-level `RadixTree`, and `Slots` and `Chain` for records behind a lock, where no call allocates or frees and each takes a fixed number of steps) that never panic on OOM and roll back cleanly to the exact pre-operation state when `AllocBudget` refuses growth.
- **Layer:** nucleus
- **Principal:** Caller-owned library (Nucleus crates and lab tests supply explicit `AllocBudget` and `EpochDomain` instances).
- **Provided Interfaces:** `FallibleVec`, `FallibleMap`, `RadixTree`, `CollectionError`, `Refused` (`src/lib.rs`, `src/main.rs`), `Slots`, `Room`, `Chain`, `ChainRoom`, `Own` (`src/slots.rs`).
- **Consumed Interfaces:** `fos-frame-sync`.
- **Grants:** none (caller-supplied — operates strictly on caller-owned memory budgets and epoch domains; zero ambient authority).
- **Effects:** R0 (lock-free radix lookups, sorted map/vector reads), R1 (bounded, fallible in-memory insertions, removals, and epoch-deferred node retirement).
- **Payer:** Caller region / kernel `AllocBudget`.
- **Limits:** Explicit key-range bounds on `RadixTree`, strict `try_reserve`/`try_reserve_exact` capacity caps under `AllocBudget`, zero allocation on `RadixTree` read path.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-07` (`src/lib.rs` — every allocation charges caller `AllocBudget` and rolls back completely on OOM), `FOS-INV-09` (`src/lib.rs` — concurrent radix lookup linearizability and generation-checked epoch reclamation).
- **Refusal:** Fails closed with `CollectionError` (`OutOfMemory`, `KeyOutOfBounds`, `CapacityExceeded`) leaving collection contents, lengths, and accounting balances unchanged.
- **Cancellation:** Synchronous fallible operations roll back atomically on error; deferred radix node reclamation respects active `ReadGuard` lifetimes.
- **Recovery:** Stateless library; callers rebuild in-memory indices cleanly on restart.
- **Evidence Class:** Static, Simulated
- **Determinism:** Deterministic collection transitions and deterministic OOM-rollback behavior given identical inputs and budget ceilings.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Does not manage physical page frames or virtual address translations; never calls panicking standard-library growth paths.
