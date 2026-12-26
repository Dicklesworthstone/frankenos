# `fos-nucleus-vm` Contract (`NUC.05` G1 / `fos-rsvl8`)

Safe `#![no_std]` + `alloc` Nucleus virtual memory subsystem managing address-space area trees, region-linked and object-reverse-indexed mappings, anonymous/physical/sealed memory objects, 4 KiB and 16 KiB sparse page-table companions, per-root-slot locking, separate execute publication, `FrameEpoch` COW freeze, safe pinned/unpinned cloning, map limits, and `W^X` enforcement ([VM spec](../../../docs/spec/vm.md)).

## Contract metadata

- **Package:** `fos-nucleus-vm`
- **Purpose:** Manage per-address-space area trees without a single global address-space lock (`DEC-20`), track per-region mapping lists and per-object reverse indexes, enforce `W^X` rules and separate per-CPU execute publication, commit demand faults with sparse 4 KiB / 16 KiB companion splitting, run `FrameEpoch` COW freeze and safe pinned/unpinned cloning, and verify every invariant via independent census oracles (`NUC.05`, `§9`).
- **Layer:** nucleus
- **Principal:** Caller-owned kernel library (Nucleus callers and lab differential models supply `AllocBudget`, `RegionId`, `Rights`, `CpuId`, and backing descriptors).
- **Provided Interfaces:** Address-space area trees, mapping creation/attenuation/move/unmap/destroy, demand-fault commitment, sparse 4 KiB / 16 KiB companion splitting, per-root-slot lock oracle, two-phase reverse walks, per-CPU execute publication (`sync_icache_for_exec`), `FrameEpoch` COW freeze and shootdown ACKs, safe cloning (`vmo_clone`, `as_clone`, `WIPE_ON_CLONE`), pinned backing, the core that several CPUs change at once over a `Hardware` (`VmCore`, `src/shared.rs`: spaces, objects, mappings, `fork` and sealing an object into code), and independent census oracles (`src/lib.rs`, `src/fault.rs`, `src/table.rs`, `src/locking.rs`, `src/reverse.rs`, `src/exec_pub.rs`, `src/cow.rs`, `src/clone.rs`).
- **Consumed Interfaces:** `fos-frame-api`, `fos-frame-sync`, `fos-nucleus-collections`, `fos-nucleus-object`.
- **Grants:** none (caller-supplied — every map/protect/move/clone/fault operation checks caller-supplied capability `Rights` and `RegionId` ownership; zero ambient authority).
- **Effects:** R0 (area/mapping/reverse/frame lookup, page and lock census verification), R1 (bounded in-memory area tree, mapping list, reverse index, execute-publication, and COW/clone state transitions).
- **Payer:** Named mapping/home payer region `AllocBudget` (checked before any area, frame, or table mutation).
- **Limits:** `Granule::K4` (`PAGE = 4096`, 4 levels, 512 slots) and `Granule::K16` (`PAGE_16K = 16384`, 3 levels, 2048 slots) alignment, bounded multi-level area trees (`MAX_AREAS`), explicit per-space/per-region map limits (`MAX_SPACE_MAPPINGS`, `MAX_REGION_MAPPINGS`), bounded pending shootdown CPUs (`MAX_PENDING_CPUS`), fallible allocation via `AllocBudget` only.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02` (`src/lib.rs` — area attenuation never grows rights), `FOS-INV-04` (`src/lib.rs` — region close removes every mapping owned by that region), `FOS-INV-07` (`src/lib.rs`, `src/fault.rs` — map-limit and budget conservation with full rollback on refusal and unreferenced frozen frame reclamation), `FOS-INV-11` (`src/lib.rs`, `src/fault.rs`, `src/exec_pub.rs` — strict `W^X` enforcement, separate per-CPU execute publication, and per-page census agreement; `src/shared.rs` — memory becomes code only as a whole object that nothing maps, after the kernel's own right to write it is gone everywhere), `FOS-INV-27` (`src/cow.rs`, `src/fault.rs`, `src/reverse.rs` — `FrameEpoch` COW freeze before writer shootdown completion and stale-translation census).
- **Refusal:** Fails closed on `W^X` violation, rights mismatch, overlapping area, map-limit exceedance, or allocation failure; every check runs before mutation so refusals leave the address space completely unchanged.
- **Cancellation:** Region close cleanly tears down exactly that region's mappings and restores census balances; fault commitment aborts cleanly on allocation refusal.
- **Recovery:** Ephemeral in-memory address-space structures reconstructed on boot or zone startup.
- **Evidence Class:** Static, Simulated
- **Determinism:** Fully deterministic state transitions matching the sequential reference model on differential inputs.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Does not manipulate hardware `CR3`/`TTBR0` registers or execute TLB shootdown instructions; hardware page-table writes live in Frame arch crates.
