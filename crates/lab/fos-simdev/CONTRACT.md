# fos-simdev

- **Purpose:** Deterministic `LAB.03` G0 simulated virtual clock, interrupt controller, scenario-fed entropy tape, device fault-class table, and replayable boot fault-plan runner (`fos-e26jf`, `fos-8x4`, `fos-f7f`, `fos-beg`; plan §§11.11, 29.2).
- **Layer:** Lab (`crates/lab/fos-simdev`, standalone `std`-only workspace; zero external crates, zero wall clock, zero host randomness, zero C/C++).
- **Principal:** Development simulator and gate harness tool; excluded from all shipped kernel and service images.
- **Provided and consumed interfaces:**
  - The CLI runs `boot-clean`, `entropy-exhaust`, `drop-boot-response`, `post-completion-fault`, `replay-fault-plan` and `fault-table`.
  - Fault plans use canonical line-oriented text. Both timers expire at tick 10 during a clean boot.
- **Capabilities and reason:** Reads/writes caller-specified fault-plan fixture files only; never accesses host clock or host entropy.
- **Effects, payers and budgets:** Purely deterministic in-memory simulation (`R0`); optional fault-plan export writes caller-selected scratch files (`R1`).
- **Invariants:** Enforces §29.2 determinism (`f(build, config, seed, fault_plan)`). Identical inputs produce bit-for-bit identical event traces and digests across independent processes. Exhausted entropy tape fails closed (`EntropyExhausted`) without ever consulting host randomness.
- **Error and cancellation behavior:** Maps every device fault class on both sides of completion to its earliest externally visible typed response; dropped boot responses leave explicit missing-completion records reproducible from the saved fault plan.
- **Persistent state and restart behavior:** Stateless; replayable fault plans serialize the full seed, tape, and fault rules.
- **Evidence and determinism class:** `Simulated` only; never claims hardware or QEMU evidence.
- **Unsafe boundary and exclusions:** `#![forbid(unsafe_code)]` at crate root; excluded from shipped images.

## Replay the G0 device checks

From the exported source tree, set `TREE` to its Git tree ID and `BIN` to the matching executable. Use Python 3.10+.

```sh
python3 -IB scripts/test_lab03_e2e.py --tree "$TREE" --bin "$BIN"
```

Each run uses fresh scratch space and retains the plans and redacted JSONL
with replay commands. Child processes exit before the next case starts.
No service needs teardown. Exit 0 requires all cases, 1 means a discrepancy
and 2 means missing observations. Verify the executable digest against the
build receipt separately from the harness tree.

In `tests/lab03.rs`, `fos_8x4_simultaneous_timers_delayed_irq_and_entropy_exhaustion`
covers clean boot, timer ties, masking and the entropy cases.
`fos_f7f_fault_table_and_saved_fault_plan_boot_replay` covers the table,
dropped response and saved plan cases.
`pass1_event_driven_ticks_short_deadline_and_post_completion_faults`
checks time and completion boundaries. The integrated test exercises each
of the ten faults twice and checks missing-plan refusal.

## Contract metadata

- **Package:** `fos-simdev`
- **Purpose:** Deterministic `LAB.03` G0 simulated virtual clock, interrupt controller, scenario-fed entropy tape, device fault-class table, and replayable boot fault-plan runner (`fos-e26jf`, `fos-8x4`, `fos-f7f`, `fos-beg`).
- **Layer:** lab
- **Principal:** Caller-owned simulator library and CLI (`fos-simdev`, invoked by `cargo test` and `scripts/test_lab03_e2e.py`; excluded from shipping OS images).
- **Provided Interfaces:** Virtual clock, IRQ delivery controller, entropy tape, fault-plan serializer/replayer, and CLI subcommands (`boot-clean`, `entropy-exhaust`, `drop-boot-response`, `post-completion-fault`, `replay-fault-plan`, `fault-table`) (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** none (standalone `std`-only crate, zero external crates).
- **Grants:** Caller-directed read/write access to caller-specified fault-plan fixture files only (reason: deterministic boot fault-plan replay with zero host clock or host entropy access).
- **Effects:** R0 (pure in-memory virtual device simulation), R1 (optional fault-plan serialization to caller scratch file).
- **Payer:** Host operator CPU and memory budget.
- **Limits:** Bounded virtual ticks, finite scenario entropy tapes, deterministic fixed-order simultaneous timer firing.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-09` (`src/lib.rs` — deterministic virtual clock, IRQ ordering, and bit-for-bit replayable fault plans; exhausted entropy tape never consults host RNG).
- **Refusal:** Fails closed with `EntropyExhausted` on empty tape and maps every pre-/post-completion device fault class to its earliest typed refusal.
- **Cancellation:** Dropped boot responses emit explicit missing-completion records reproducible from the saved fault plan without silent retry.
- **Recovery:** Stateless across invocations; saved canonical fault plans reproduce full event traces and SHA-256 digests deterministically.
- **Evidence Class:** Static, Simulated
- **Determinism:** Bit-for-bit deterministic `f(build, config, seed, fault_plan)` across independent processes.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Supplies Simulated virtual-device evidence only; never claims QEMU or real hardware interrupt/clock evidence.
