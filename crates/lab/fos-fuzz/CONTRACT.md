# fos-fuzz

- **Purpose:** Deterministic `LAB.09` G0 readiness fuzzer, versioned `BootInfo` v1 and capability `HandleOp` v1 grammar encoders/parsers, delta-debugging defect minimizer, and corpus replay harness (`fos-4xmfd`, `fos-4rf`, `fos-2ii`, `fos-6f8`; plan §§29.8, 29.10).
- **Layer:** Lab (`crates/lab/fos-fuzz`, standalone `std`-only workspace; zero external crates, zero wall clock, zero host entropy, zero C/C++).
- **Principal:** Development and gate verification tool; never linked into shipped kernel or service images.
- **Provided and consumed interfaces:**
  - The CLI runs `corpus-replay`, `route-seed`, `minimize`, `fuzz-campaign`, `emit-fixtures`, and `nuc10` (`sorted-list-diff`, `timer-ports-diff`, `oom-and-exhaustion`, `negative-controls`). The corpus report includes coverage for both targets.
  - Consumes the original readiness fixtures (`FOSBOOT1` and `FOSHOPS1`) and deterministic `u64` seeds. The distinct `loader-replay <x86_64|aarch64> <file>` command exercises the safe `fos-boot` decoder used in EFI on actual `FOSBINFO` v1 bytes. It confers no image authority.
  - A loader corpus begins with `FOSLAB09` and a little-endian u16 count (1 to 4096). Each record contains a little-endian u16 length (0 to 536), the expected acceptance byte (0 or 1) and those wire bytes. Report the first disagreement with its one-based position, input hash and actual reason. Reject malformed framing. The Python driver owns the expected outcomes, coverage and mutation controls. The trace digest covers ordered acceptance bytes.
- **Capabilities and reason:** Reads caller-specified seed/corpus files and writes optional crashpacks to caller-specified paths only.
- **Effects, payers and budgets:** Read-only parsing and in-memory simulation (`R0`); optional crashpack export writes caller-selected scratch files (`R1`). All fuzz campaigns run under explicit iteration and byte-length bounds.
- **Invariants:** Enforces §29.8 determinism (`f(build, config, seed)`) and coverage denominator honesty (a target with zero executed inputs or missing denominator is reported `UnfuzzedTarget`, never clean). Independent failure signatures (`target`, `error_code`, semantic replay digest) remain invariant under delta minimization.
- **Error and cancellation behavior:** Fails closed on truncated headers, unknown versions, overflowing extents (`ExtentOverflow`), stale handle generations (`StaleHandleGeneration`), rights escalation, trailing garbage, or missing coverage denominators.
- **Persistent state and restart behavior:** Stateless; crashpacks carry deterministic SHA-256 digests and replay commands.
- **Evidence and determinism class:** `Simulated` / `Static` readiness fixtures only; never substitutes for Nucleus or bootloader integration evidence.
- **Unsafe boundary and exclusions:** `#![forbid(unsafe_code)]` at crate root; excluded from all shipped images.

## Replay the G0 grammar checks

From the exported source tree, set `TREE` to its Git tree ID and `BIN` to the matching executable. Use Python 3.10+.

```sh
python3 -IB scripts/test_lab09_e2e.py --tree "$TREE" --bin "$BIN"
```

Each invocation starts in fresh scratch space and retains the seeds,
minimized inputs and redacted JSONL with replay commands. Each process
exits before the next starts. No service needs teardown. The harness tree
and binary digest are separate. Verify the latter against the build receipt.
Exit 0 requires all cases, 1 means a discrepancy and 2 means missing coverage.

In `tests/lab09.rs`, `frozen_corpus_covers_both_targets_deterministically`
covers the corpus and campaign controls.
`fos_4rf_valid_4k_and_16k_boot_info_and_valid_handle_ops_pass` and
`fos_4rf_overflowing_extent_and_stale_generation_route_to_distinct_parsers`
cover the clean and defective seed routes.
`pass1_fresh_eyes_regressions_boot_info_and_handle_ops` covers the
64-bit value and range checks.
`fos_2ii_padded_defects_minimize_preserving_classification_and_replay_digest`
covers both minimizations and their fresh-process replays. The integrated
test also checks one-byte truncations, rights and a missing corpus target.

## Contract metadata

- **Package:** `fos-fuzz`
- **Purpose:** Deterministic mutation fuzzer, frozen G0 corpus replayer, and crash minimizer targeting `BootInfo` wire parsing (4 KiB and 16 KiB) and Nucleus capability handle operations (`LAB.09`, `fos-i9eez`).
- **Layer:** lab
- **Principal:** Caller-owned fuzzing/replay harness (invoked by `cargo test` and `scripts/test_lab09_e2e.py`; never ships in OS images).
- **Provided Interfaces:** `boot_info`, `handle_ops`, `nuc10`, `nuc05`, `nuc02_smp`, `frm04`, `frm05`, `threads`, and `programs` deterministic corpus/differential/address-space/region/SMP-allocator/page-table/kernel-thread/program runners, mutation/minimization engine, and `fos-fuzz` CLI (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** `fos-boot`, `fos-frame-aarch64`, `fos-frame-api`, `fos-frame-mm`, `fos-frame-sync`, `fos-frame-x86_64`, `fos-lab`, `fos-nucleus-collections`, `fos-nucleus-region`, `fos-nucleus-sched`, `fos-nucleus-vm`, and `fos-reference`.
- **Grants:** Caller-directed read-only corpus inputs and scratch artifact emission when invoked via harness (reason: deterministic fuzz replay and defect minimization with zero network or ambient writes).
- **Effects:** R0 (pure in-memory parsing, handle-op simulation, and deterministic minimization).
- **Payer:** Host operator CPU and memory budget.
- **Limits:** Fixed mutation budgets, bounded corpus input sizes, explicit shrink step limits preserving defect classification and replay digest.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02`, `FOS-INV-03` (`src/lib.rs`, `tests/lab09.rs` — handle-op fuzzing forbids rights gain and stale-generation acceptance), `FOS-INV-09` (`tests/lab09.rs` — deterministic corpus replay and balanced idle timer wakeup checks), `FOS-INV-27` (`tests/nuc05_smp_lab.rs` — no CPU reaches a revoked translation after the call that revoked it has returned; `tests/frm05_smp_lab.rs` and `tests/programs_lab.rs` — no page is in the pool while a translation or an entry leads to it), `FOS-INV-11` (`tests/processes_lab.rs` — no page of a loaded program can be written anywhere while it runs anywhere).
- **Refusal:** Fails closed on malformed/truncated/trailing `BootInfo` inputs, overflowing extents, stale generations, or classification drift during minimization.
- **Cancellation:** Stateless per fuzz run; interrupted executions emit no passing summary.
- **Recovery:** Purely in-memory; frozen corpora replay deterministically by digest across fresh processes.
- **Evidence Class:** Static, Simulated
- **Determinism:** Bit-for-bit deterministic corpus execution, mutation schedule, and crash minimization.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Supplies Simulated fuzzing evidence only; does not execute raw hardware interrupts or qualify bare-metal UEFI firmware.
