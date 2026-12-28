# `fos-lab-asupersync`

asupersync's `LabRuntime` under the one seeded scheduler of `fos-lab` (`LAB.02` at G1, plan §29.2, `fos-tdc8x`).
It is a workspace of its own, so that no kernel crate and not `fos-lab` itself sees asupersync's closure.

Replay one seed in a fresh process with `fos-lab-asupersync SEED`. It prints the trace of the case `tied`: a timer, an I/O
event and a virtual CPU that wakes a task, all due in the same tick. The planted mistake is
`WokenBy::ForeignThread`. It has to end with `ForeignRunner` under every seed.

Two things pass the lab's scheduler by, because asupersync 0.7.0 gives no hook for them: a task that another task starts
through its `Cx`, and a cancellation. The runtime queues both by itself. They get turns, but which ready task runs in
such a turn is the choice of `LabRuntime`, from the same seed.

## Contract metadata

- **Package:** `fos-lab-asupersync`
- **Purpose:** Let the lab's seeded scheduler order the timers, I/O events and task wakes of asupersync's `LabRuntime` together with the virtual CPUs, and replay each run from its seed.
- **Layer:** lab
- **Principal:** Caller-owned library and command-line driver, run by `cargo test`.
- **Provided Interfaces:** `Runtime::{new, spawn, io, faults}`, `tied`, `WokenBy`, `DUE`, and the program `fos-lab-asupersync SEED`.
- **Consumed Interfaces:** `fos-lab` (`explore_unified`, `SchedulerHandle`), `asupersync` 0.7.0 without its default features (`LabRuntime`, `LabReactor`, `Cx`).
- **Grants:** none (a run touches no file and no network, and the simulated reactor never uses the descriptor that it is given).
- **Effects:** R0 (reads its arguments and prints the trace).
- **Payer:** Host operator CPU and memory budget.
- **Limits:** A run that needs more steps than its caller allows `explore_unified` (1,000 in `tied`) ends with `Stop::TurnLimit`. The number of tasks is not limited here.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `src/main.rs`, `#![forbid(unsafe_code)]`).
- **Refusal:** A wake from a host thread that does not hold the turn ends the run with `SchedulerStop::ForeignRunner`. `spawn` and `faults` from within a task return `Stop::Incomplete`.
- **Cancellation:** Not put in order by the lab's scheduler, see above. An interrupted run gives no trace and no verdict.
- **Recovery:** Stateless across invocations.
- **Evidence Class:** Simulated
- **Determinism:** Equal seeds give equal traces, also in a fresh process (`fos_tdc8x_a_fresh_process_replays_every_order`).
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites in this crate; asupersync has its own).
- **Exclusions:** Not part of any image. Says nothing about the native reactor, real time or a real network.
