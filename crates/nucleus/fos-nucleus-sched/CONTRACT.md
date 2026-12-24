# `fos-nucleus-sched` Contract (`NUC.03` G1 / `fos-8jmrg`)

Safe `#![no_std]` + `alloc` per-CPU Nucleus scheduler implementing lock-free remote wake inboxes, three-lane dispatch, fair-share balancing, slots, budget charging, and tickless timer ports ([scheduler spec](../../../docs/spec/sched.md), [locking spec](../../../docs/spec/locking.md)).

## Contract metadata

- **Package:** `fos-nucleus-sched`
- **Purpose:** Schedule kernel and user threads across per-CPU run queues with zero global run-queue lock (`DEC-19`), supporting priority inheritance, cancel-first EDF ordering, capped demand-weight fairness, finalizer floor/ceiling tickets, donated-budget caller-debt accounting, try-lock work stealing, and monotonic one-shot and periodic timer ports (`NUC.03`, `NUC.10`, `NUC.22`).
- **Layer:** nucleus
- **Principal:** Caller-owned kernel library (`fos-boot`, kernel timer/trap entry, and lab scheduler harnesses own per-CPU scheduler state and invoke ticks/wakes).
- **Provided Interfaces:** Per-CPU run-queue scheduler, lock-sharded multicore `SmpScheduler` (`src/smp.rs`), `TimerPort`, `TimerHandle`, `PortPacket`, remote wake `MpscInbox` drain, slot handoff, work-stealing APIs, and the lane of a CPU for the cleanup of closed regions (`FinalizerLane`: reserve, close, move, slices) (`src/lib.rs`, `src/smp.rs`, `src/port.rs`, `src/timer.rs`, `src/finalizers.rs`).
- **Consumed Interfaces:** `fos-frame-sync`, `fos-nucleus-collections`, `fos-nucleus-region` (timer admission, deadline sampling and cancellation).
- **Grants:** none (caller-supplied — operates strictly on caller-owned run queues, thread descriptors, and `AllocBudget`; zero ambient hardware authority).
- **Effects:** R0 (ready-queue inspection, deadline computation), R1 (bounded per-CPU run-queue, timer-wheel, and slot-handoff state transitions).
- **Payer:** Caller region / thread `AllocBudget` and donated caller-debt accounts (`FOS-INV-34`). `refill_thread` adds CPU time that the caller grants to a thread's own budget and wakes a throttled thread; a refused refill changes nothing.
- **Limits:** Fixed `PRIORITY_LEVELS = 8`, bounded per-CPU `MpscInbox` capacity, single-queue lock discipline (try-lock stealing never holds two run-queue locks), fallible allocation only.
- **Invariants:** `FOS-INV-01` (forbid unsafe code), `FOS-INV-07` (single-ticket finalizer debit and donated budget conservation), `FOS-INV-08` and `FOS-INV-25` (bounded cancellation sweeps, protected finalizer service and streak breaks), `FOS-INV-09` (deterministic replay of dispatch, wake and timer transitions), `FOS-INV-34` (donated budget never throttles the server and records caller debt).
- **Refusal:** A reservation above the group's own part of the finalizer floor is refused with `FinalizerOvercommitted` and changes nothing for other groups. Fails closed on allocation failure, double run-queue lock attempt, simultaneous/stale slot handoff, or non-monotonic timer input without corrupting run queues or losing wakeups.
- **Cancellation:** Cancel-storm cohorts freeze cleanly, preserve holder progress on one-slot queues, and never delay accepted cleanup beyond its window. Whoever opens a region reserves its cleanup first, so a close is never refused. Timer cancellation releases the generation in O(1). Queue growth first reclaims stale entries in the destination. At grant expiry, fund only surviving timers, then cancel closing owners before promotion. This preserves live deadline and slot order, packet sequences and the region clock on refusal. An idle rebalance with no groups records the same sample without allocating an unused demand vector.
- **Recovery:** Ephemeral kernel scheduling state; re-initializes empty per-CPU run queues cleanly on boot.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Deterministic scheduling and stealing decisions given identical tick sequences, wake orders, and budget grants.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Performs no hardware context switching (`IRETQ`/`ERET`) or LAPIC/GIC MMIO programming; architecture-specific traps and timers live in Frame.
