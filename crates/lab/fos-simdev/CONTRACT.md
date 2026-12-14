# fos-simdev

- **Purpose:** Deterministic `LAB.03` G0 simulated virtual clock, interrupt controller, scenario-fed entropy tape, device fault-class table, and replayable boot fault-plan runner (`fos-e26jf`, `fos-8x4`, `fos-f7f`, `fos-beg`; plan §§11.11, 29.2).
- **Layer:** Lab (`crates/lab/fos-simdev`, standalone `std`-only workspace; zero external crates, zero wall clock, zero host randomness, zero C/C++).
- **Principal:** Development simulator and gate harness tool; excluded from all shipped kernel and service images.
- **Provided and consumed interfaces:**
  - CLI subcommands: `boot-clean`, `entropy-exhaust`, `drop-boot-response`, `replay-fault-plan`, `fault-table`, `simultaneous-timers`.
  - Consumes and emits deterministic fault plans (`fault_plan.json`) and canonical SHA-256 trace digests.
- **Capabilities and reason:** Reads/writes caller-specified fault-plan fixture files only; never accesses host clock or host entropy.
- **Effects, payers and budgets:** Purely deterministic in-memory simulation (`R0`); optional fault-plan export writes caller-selected scratch files (`R1`).
- **Invariants:** Enforces §29.2 determinism (`f(build, config, seed, fault_plan)`). Identical inputs produce bit-for-bit identical event traces and digests across independent processes. Exhausted entropy tape fails closed (`EntropyExhausted`) without ever consulting host randomness.
- **Error and cancellation behavior:** Maps every device fault class on both sides of completion to its earliest externally visible typed response; dropped boot responses leave explicit missing-completion records reproducible from the saved fault plan.
- **Persistent state and restart behavior:** Stateless; replayable fault plans serialize the full seed, tape, and fault rules.
- **Evidence and determinism class:** `Simulated` only; never claims hardware or QEMU evidence.
- **Unsafe boundary and exclusions:** `#![forbid(unsafe_code)]` at crate root; excluded from shipped images.
