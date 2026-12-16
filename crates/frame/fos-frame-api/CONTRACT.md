# `fos-frame-api` Contract (`FRM.04`, `FRM.06`, `FRM.07`, `FRM.08`)

Safe `#![no_std]` Frame facade defining physical memory accounting, trusted monotonic time/IRQ context, and user-context trap boundary contracts consumed by Nucleus and Frame ([memory spec](../../../docs/spec/memory.md), [time/IRQ spec](../../../docs/spec/time-and-irq.md), [SMP spec](../../../docs/spec/smp.md), [trap/user spec](../../../docs/spec/trap-and-user.md)).

## Contract metadata

- **Package:** `fos-frame-api`
- **Purpose:** Provide the safe, zero-dependency `#![no_std]` Frame interface boundary (`acpi`, `mm`, `smp`, `time`, `trap`, the last with the loaded program's window, image, steps and record: `LoadedWindow`, `LoadedImage`, `LoadedStep`, `LoadedRecord`, `fos-jotdz`) so Nucleus consumes only safe Frame abstractions without touching unsafe architecture crates (`§6.2`, `§32.1`, `DEC-02`).
- **Layer:** frame
- **Principal:** Caller-owned library (kernel Frame/Nucleus callers and lab tests supply state, budgets, and execution context).
- **Provided Interfaces:** `acpi` (the SRAT and SLIT parsers both architectures share, processor affinity by APIC ID or GICC UID, `TableError` with the offset that refused a table, and the `Nodes` view and `nodes_line` writer behind each architecture's `FOS_TOPO:numa` line), `mm` (typed physical frame range accounting, overlap resolution, fallible size-class slab heap with per-CPU magazines, hot-path zero-alloc probe, `FrameCensusOracle`), `smp` (the generation-stamped report word through which a started secondary joins, decided once by compare-and-swap, and `SmpReport`, the start's count and line fields), `time` (provenance-tagged monotonic `Clock`, timer calibration, masked one-shot `DeadlineTimer`, `TimerWheel`, `IrqCx`, `TimeOracle`), and `trap` (`UserContext` validation, native gateway routing, vector/watchpoint/PAC migration, SMAP/SWAPGS/NMI/watchdog state machine, `TrapOracle`).
- **Consumed Interfaces:** none (pure `#![no_std]` + `alloc`, zero external dependencies).
- **Grants:** none (caller-supplied — caller owns physical frame ranges, clock calibration samples, and user context buffers; zero ambient authority).
- **Effects:** R0 (census inspection, clock reads, context validation), R1 (bounded in-memory allocator, timer wheel, and trap-state transitions).
- **Payer:** Caller kernel memory budget / slab magazine reservation.
- **Limits:** Fixed-capacity frame descriptors, bounded size-class slab magazines with explicit refill failure rollback, zero heap allocation inside `IrqCx` and hot-path probes, and at most 512 SRAT processors, 64 memory ranges and 64 domains.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`, permanently excluded from `registries/unsafe-crates.toml`), `FOS-INV-08` (`src/trap.rs` — canonical return state, gateway-only dispatch, SMAP/SWAPGS/NMI nesting), `FOS-INV-09` (`src/time.rs` — monotonic clock progression and allocation-free IRQ context), `FOS-INV-11` (`src/mm.rs` — single-owner frame conservation and overlap refusal).
- **Refusal:** Fails closed on overlapping boot/reserved ranges, slab exhaustion (rolling back partial refills), non-canonical user return states, off-gateway traps, invalid timer calibration samples, or an SRAT or SLIT it cannot vouch for (a typed `TableError` naming the offset that refused it).
- **Cancellation:** Allocation refills roll back atomically on budget refusal; abandoned watchdog/NMI transitions retire without corrupting outer state.
- **Recovery:** Stateless library definitions; callers reconstruct per-CPU magazines and timer wheels from clean boot state on restart.
- **Evidence Class:** Static, Simulated
- **Determinism:** Fully deterministic state machines across repeated invocations with identical inputs.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; permanently excluded from `registries/unsafe-crates.toml`).
- **Exclusions:** Executes no hardware instructions (`MSR`, `CPUID`, `INVLPG`, `IRETQ`, `ERET`); hardware execution lives exclusively in ledgered arch crates (`fos-frame-x86_64`, `fos-frame-aarch64`).
