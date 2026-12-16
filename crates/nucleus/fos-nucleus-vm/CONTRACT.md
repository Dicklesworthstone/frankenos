# `fos-nucleus-vm` Contract (`NUC.05` G1 / `fos-ovzy`)

Safe `#![no_std]` + `alloc` Nucleus virtual memory subsystem managing address-space area trees, region-linked mappings, anonymous/physical/sealed memory objects, map limits, and `W^X` enforcement ([VM spec](../../../docs/spec/vm.md)).

## Contract metadata

- **Package:** `fos-nucleus-vm`
- **Purpose:** Manage per-address-space area trees without a single global address-space lock, track per-region mapping lists, enforce `W^X` rules and per-page censuses, commit demand faults with sparse companion splitting, and model pinned boot user images (`NUC.05`, `§9`).
- **Layer:** nucleus
- **Principal:** Caller-owned kernel library (Nucleus callers and lab differential models supply `AllocBudget`, `RegionId`, `Rights`, and backing descriptors).
- **Provided Interfaces:** Address-space area trees, mapping creation/attenuation/unmap/destroy, demand-fault commitment, sparse companion splitting, pinned backing, and independent census oracles (`src/lib.rs`, `src/fault.rs`, `src/table.rs`).
- **Consumed Interfaces:** `fos-frame-sync`, `fos-nucleus-collections`, `fos-nucleus-object`.
- **Grants:** none (caller-supplied — every map/protect/fault operation checks caller-supplied capability `Rights` and `RegionId` ownership; zero ambient authority).
- **Effects:** R0 (area/mapping lookup, page census verification), R1 (bounded in-memory area tree, mapping list, and fault-state transitions).
- **Payer:** Named mapping payer region `AllocBudget` (checked before any area or table mutation).
- **Limits:** `PAGE = 4096` granule alignment, bounded multi-level area trees (`LEVELS`), explicit per-region map limits, fallible allocation via `AllocBudget` only.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02` (`src/lib.rs` — area attenuation never grows rights), `FOS-INV-04` (`src/lib.rs` — region close removes every mapping owned by that region), `FOS-INV-07` (`src/lib.rs` — map-limit and budget conservation with full rollback on refusal), `FOS-INV-11` (`src/lib.rs`, `src/fault.rs` — strict `W^X` enforcement and per-page census agreement).
- **Refusal:** Fails closed on `W^X` violation, rights mismatch, overlapping area, map-limit exceedance, or allocation failure; every check runs before mutation so refusals leave the address space completely unchanged.
- **Cancellation:** Region close cleanly tears down exactly that region's mappings and restores census balances; fault commitment aborts cleanly on allocation refusal.
- **Recovery:** Ephemeral in-memory address-space structures reconstructed on boot or zone startup.
- **Evidence Class:** Static, Simulated
- **Determinism:** Fully deterministic state transitions matching the sequential reference model on differential inputs.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Does not manipulate hardware `CR3`/`TTBR0` registers or execute TLB shootdown instructions; hardware page-table writes live in Frame arch crates.
