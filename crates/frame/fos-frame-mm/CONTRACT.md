# `fos-frame-mm` Contract (`FRM.04` early bootstrap)

Single-CPU order-zero bootstrap physical frame ownership tracker for early boot bring-up (`§6.2`, [memory spec](../../../docs/spec/memory.md)).

## Contract metadata

- **Package:** `fos-frame-mm`
- **Purpose:** Track single-owner 4 KiB physical bootstrap frames inside the early 512 MiB window, isolate loader scratch from conventional RAM, and conserve every frame across early heap allocation and reclamation.
- **Layer:** frame
- **Principal:** Caller-owned library (`fos-boot` and arch bring-up code own the `BootFrames` bitmap on the boot CPU).
- **Provided Interfaces:** `BootFrames`, `LoaderScratch`, `PAGE`, `HEAP_PAGES`, `HEAP_BYTES`, `WINDOW`, frame claim/release/restoration verification (`src/lib.rs`).
- **Consumed Interfaces:** none (pure `#![no_std]`, zero external dependencies, no heap allocator dependency).
- **Grants:** none (caller-supplied — frames identify physical addresses only and never grant raw pointers or virtual mappings).
- **Effects:** R0 (frame census and retired-scratch inspection), R1 (bounded in-memory bitmap state updates for single-CPU bootstrap allocation/reclamation).
- **Payer:** Boot CPU static BSS memory (fixed bitmap covering `512 MiB / 4 KiB` frames).
- **Limits:** Fixed `512 MiB` window, `4096`-byte page granularity, `HEAP_PAGES = 64` early heap loan ceiling, zero dynamic allocation.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, currently `#![forbid(unsafe_code)]` with 0 unsafe sites inside its `registries/unsafe-crates.toml` privileged admission), `FOS-INV-11` (`src/lib.rs` — each bootstrap frame is owned at most once; bad ranges and lost pages are detected before handoff).
- **Refusal:** Fails closed on out-of-window, misaligned, overlapping, or double-freed ranges; returns `None`/error on exhaustion without mutating existing frame ownership.
- **Cancellation:** Atomic single-step bitmap updates on one CPU; no asynchronous cancellation or partial state transitions.
- **Recovery:** Ephemeral bootstrap tracker discarded once full Nucleus/Frame memory management takes over; cold reboot initializes a fresh bitmap from the validated EFI memory map.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Fully deterministic bitmap operations given identical EFI descriptor sequences.
- **Unsafe Boundary:** `admitted(lib:fos_frame_mm, privileged)` in `registries/unsafe-crates.toml` (0 active `unsafe` sites today; `src/lib.rs` currently enforces `#![forbid(unsafe_code)]`).
- **Exclusions:** Does not manage virtual page tables, SMP frame caches, or NUMA domains; hardware page-table writes live in `fos-frame-x86_64` and `fos-frame-aarch64`.
