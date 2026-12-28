# `fos-lab-asupersync`

asupersync's `LabRuntime` under the one seeded scheduler of `fos-lab` (`LAB.02` at G1, plan §29.2, `fos-tdc8x`).
It is a workspace of its own, so that no kernel crate and not `fos-lab` itself sees asupersync's closure.

Replay one seed in a fresh process with `fos-lab-asupersync SEED`. It prints the linked runtime and the case `tied`: a
timer, an I/O event and a virtual CPU that wakes a task, all due in the same tick. The lines that begin with `runtime`
come from the trace that asupersync keeps itself. The planted mistake is `WokenBy::ForeignThread`. It has to end with
`ForeignRunner` under every seed. `fos-lab-asupersync SEED --foreign` replays it and ends with 1. So does
`fos-lab-asupersync SEED --lost`, where nobody wakes the task and the runtime is left with faults.

Two things pass the lab's scheduler by, because asupersync 0.7.0 gives no hook for them: a task that another task starts
through its `Cx`, and a cancellation. The runtime queues both by itself. They get turns, but which ready task runs in
such a turn is the choice of `LabRuntime`, from the same seed. A wake of a started task from another host thread is not noticed.

## Contract metadata

- **Package:** `fos-lab-asupersync`
- **Purpose:** Let the lab's seeded scheduler order the timers, I/O events and task wakes of asupersync's `LabRuntime` together with the virtual CPUs, and replay each run from its seed.
- **Layer:** lab
- **Principal:** Caller-owned library and command-line driver, run by `cargo test`.
- **Provided Interfaces:** `Runtime::{new, spawn, io, close, record, faults}`, `tied`, `replay_tied`, `Tied`, `WokenBy`, `DUE`, `linked`, `LOCK`, `ADMISSIONS`, `NOT_ADMITTED`, and the program `fos-lab-asupersync SEED [FILE | --foreign | --lost]`.
- **Consumed Interfaces:** `fos-lab` (`explore_unified`, `replay_unified`, `SchedulerHandle`), `asupersync` 0.7.0 without its default features (`LabRuntime` with its trace, `LabReactor`, `Cx`).
- **Grants:** none (a run touches no network, and the simulated reactor never uses the descriptor that it is given).
- **Effects:** R0 (reads its arguments and `FILE`, and prints the trace).
- **Payer:** Host operator CPU and memory budget.
- **Limits:** A run that needs more steps than its caller allows `explore_unified` (1,000 in `tied`) ends with `Stop::TurnLimit`. The number of tasks is not limited here.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `src/main.rs`, `#![forbid(unsafe_code)]`).
- **Refusal:** A wake of a task of `Runtime::spawn` from a host thread that does not hold the turn ends the run with `SchedulerStop::ForeignRunner`. `replay_tied` ends with `SchedulerStop::ReplayMismatch` at the first decision that is not the recorded one. `spawn`, `close`, `record` and `faults` from within a task return `Stop::Incomplete`, and so does `close` while a task has not ended. The program ends with 1 if the run was stopped or left the runtime with a fault, and with 2 and "did not run" if `linked` finds that `constellation.lock` does not admit the asupersync of the lock file, or that a package comes from elsewhere than it should: the four of this repository from a path, every other one from crates.io. If `constellation.lock` admits no commit of asupersync at all, each test that starts the program fails with a row `lab02-g1-unrun`, and the gate reads those rows as "did not run". Every other refusal is a failure there.
- **Cancellation:** Not put in order by the lab's scheduler, see above. An interrupted run gives no trace and no verdict.
- **Recovery:** Stateless across invocations.
- **Evidence Class:** Simulated
- **Determinism:** Equal seeds give equal traces, also in a fresh process (`fos_tdc8x_a_fresh_process_replays_every_order`). A model that calls neither the lab nor asupersync works out the same trace and the same lines of the runtime from the seed (`fos_v2lyy_every_trace_is_the_one_that_the_rules_give`).
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites in this crate; asupersync has its own).
- **Exclusions:** Not part of any image. Says nothing about the native reactor, real time or a real network.
