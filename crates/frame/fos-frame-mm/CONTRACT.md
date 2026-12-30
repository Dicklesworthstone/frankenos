# `fos-frame-mm` Contract (`FRM.04` G1 SMP physical frame allocator)

SMP-safe order-zero physical frame ownership allocator behind an `IrqSpinLock`, with a cache of single frames for each CPU in front of it, covering conventional RAM above 512 MiB and enforcing map/unmap/quarantine lifecycle invariants (`§6.2`, [memory spec](../../../docs/spec/memory.md), [locking spec](../../../docs/spec/locking.md)).

## Contract metadata

- **Package:** `fos-frame-mm`
- **Purpose:** Track SMP-safe single-owner 4 KiB physical frames across all conventional RAM (1 GiB dense bitmap window plus overflow conventional extents above 1 GiB), isolate loader scratch from conventional RAM, enforce map/unmap/quarantine retirement (`FOS-INV-27`), serialize multi-CPU access through an `IrqSpinLock` for the pool and one for each CPU's cache with locked-cost accounting, and conserve every frame across early heap allocation, concurrent SMP exercise, and reclamation.
- **Layer:** frame
- **Principal:** Caller-owned library (`fos-boot`, arch bring-up code, and `fos-lab`/`fos-fuzz` multi-CPU verifiers share `&BootFrames` or `SMP_BOOT_FRAMES` across CPUs).
- **Provided Interfaces:** `BootFrames`, `SMP_BOOT_FRAMES`, `Frame`, `FrameId`, `FrameError`, `FreeOutcome`, `FrameCensus`, `AllocFault`, `SmpCheckReport`, `LoaderScratch`, `BootInput`, `BootPages`, `BootStacks`, `PAGE`, `HEAP_PAGES`, `HEAP_BYTES`, `WINDOW`, `HIGH_RAM_THRESHOLD`, `FRAME_ALLOC_LOCK_ID`, `FRAME_CACHE_LOCK_ID`, `FrameLock`, `PAGE_CACHES`, `CACHE_PAGES`, `CACHE_BATCH` (`src/lib.rs`).
- **Consumed Interfaces:** `fos-frame-sync` (`IrqSpinLock`, `IrqMask`, `AlreadyMaskedIrq`, `UnmaskedFaultIrq`, `IrqSpinStats`, `YieldHook`, `NoopYield`, `CpuLockState`, `AllocBudget`, `SyncError`).
- **Grants:** none (caller-supplied — frames identify physical addresses only and never grant raw pointers or virtual mappings).
- **Effects:** R0 (frame census, lock-cost statistics, and retired-scratch inspection), R1 (bounded `IrqSpinLock`-serialized bitmap and extent state updates for allocation, map, unmap, quarantine, retirement, and reclamation).
- **Payer:** Static BSS memory (`SMP_BOOT_FRAMES`) or caller-owned `BootFrames` storage (zero dynamic heap allocation on allocator paths).
- **Limits:** `1 GiB` dense bitmap window (`4096`-byte page granularity) plus bounded overflow conventional RAM extents above `1 GiB`, `HEAP_PAGES = 64` pages for the heap's first block, further blocks of up to 64 pages each out of the window (`take_block`, `give_block`), a cache of `CACHE_PAGES = 32` pages for each of the first `PAGE_CACHES = 128` CPUs, zero dynamic allocation on allocation/free paths.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]` with 0 active unsafe sites inside its `registries/unsafe-crates.toml` privileged admission), `FOS-INV-08` (`src/lib.rs` — the pool's `IrqSpinLock` and at most one cache's lock beneath it, with IRQ masking before acquisition), `FOS-INV-11` (`src/lib.rs` — each frame is owned at most once across all CPUs; bad ranges and lost pages are detected before handoff), `FOS-INV-27` (`src/lib.rs` — mapped or quarantined frames cannot be reallocated until retirement completes).
- **Refusal:** Fails closed on out-of-window/overflowing, misaligned, overlapping, or double-freed ranges, unmasked IRQ backends, and invalid state transitions; returns `None`/`FrameError` on exhaustion without mutating existing frame ownership.
- **Cancellation:** Bounded `IrqSpinLock` critical sections with zero blocking or waits inside lock hold; no partial state transitions on error.
- **Recovery:** Reinitializes cleanly in place on cold boot from the validated EFI memory map; quarantine blocks reuse until explicit shootdown retirement.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Fully deterministic under deterministic EFI descriptor sequences and `fos-lab` virtual-CPU schedules.
- **Unsafe Boundary:** `admitted(lib:fos_frame_mm, privileged)` in `registries/unsafe-crates.toml` (0 active `unsafe` sites today; `src/lib.rs` enforces `#![forbid(unsafe_code)]`).
- **Exclusions:** Does not manage virtual page tables or NUMA migration policies; hardware page-table writes live in `fos-frame-x86_64` and `fos-frame-aarch64`. Everything that a CPU's own cache cannot serve goes through the one lock of the pool.
