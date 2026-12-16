# `fos-nucleus-object` Contract (`NUC.01` G0 / `fos-zkltf`)

Safe `#![no_std]` + `alloc` Nucleus object manager, capability handle tables, rights attenuation, whole-object and selective revocation, and atomic `handle_rehome`/`object_rehome` ([nucleus objects spec](../../../docs/spec/nucleus-objects.md)).

## Contract metadata

- **Package:** `fos-nucleus-object`
- **Purpose:** Implement kernel capability objects, generation-tagged handle slots, monotonic rights attenuation, Tier-1 whole-object and Tier-2 selective revocation chains, and separated `handle_rehome` vs `object_rehome` semantics (`NUC.01`, `§7`).
- **Layer:** nucleus
- **Principal:** Caller-owned kernel library (Nucleus region/VM/boot code and lab harnesses supply `AllocBudget`, `CpuLockState`, and region identities).
- **Provided Interfaces:** `ObjectTable`, `HandleTable`, `ObjectKind`, `Rights`, `RegionId`, `HandleValue`, `RevocationCell`, capability lookup/duplicate/replace/transfer/revoke/rehome APIs (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** `fos-frame-sync`, `fos-nucleus-collections`.
- **Grants:** none (caller-supplied — enforces capability rights checks on every caller-supplied handle; holds no ambient authority).
- **Effects:** R0 (capability lookup, rights verification, census inspection), R1 (bounded in-memory handle-table mutations, attenuation, revocation, and rehoming).
- **Payer:** Caller region `AllocBudget` (entry funding moves atomically on `handle_rehome` without moving object home).
- **Limits:** `MAX_REVOCATION_CHAIN_DEPTH = 4`, `MAX_FOREIGN_CONSUMERS = 65_536`, bounded slot generation counters retiring permanently before wrap, fallible table growth only.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02` (`src/lib.rs` — rights never grow across duplicate, replace, transfer, or rehome), `FOS-INV-03` (`src/lib.rs` — stale generations and revoked objects/cells are permanently refused without slot wrap), `FOS-INV-05` (`src/lib.rs` — single object home distinct from handle entry owner).
- **Refusal:** Fails closed on `BAD_HANDLE`, insufficient rights, stale generation, exhausted generation counter, max revocation depth, or OOM without mutating handle tables, rights, or foreign consumer counts.
- **Cancellation:** Allocation failures during duplicate/transfer/rehome roll back atomically; whole-object and selective revocations fence concurrent foreign consumers before retirement.
- **Recovery:** In-memory kernel object state; rebuilt from clean boot state on restart.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Fully deterministic state machine for identical operation sequences and budget limits.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Does not manage region lifecycle/cancellation budgets (`fos-nucleus-region`), thread scheduling (`fos-nucleus-sched`), or virtual memory mappings (`fos-nucleus-vm`).
