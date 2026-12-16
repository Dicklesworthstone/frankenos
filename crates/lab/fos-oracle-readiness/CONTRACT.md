# `fos-oracle-readiness` Contract (`LAB.11` `fos-t6oo6`, `LAB.04` `fos-3iml4`)

- **Purpose**: Independent readiness fixture driver and verifier for `LAB.11` G0 (`fos-t6oo6`) and `LAB.04` G0 (`fos-3iml4` / `fos-vfw` / `fos-1iq` / `fos-lt0` / `fos-ofj` / `fos-wse`), executing the real `fos-reference::Model` and real `fos-lab::oracle::check` across 4 KiB and 16 KiB page sizes with positive controls and seeded single-step defect mutations.
- **Layer**: Lab verification fixture (`crates/lab/fos-oracle-readiness`); never ships in kernel or service images.
- **Principal**: Unprivileged local test driver.
- **Provided and consumed interfaces** — Consumes `fos-reference` and `fos-lab::oracle`. Run `python3 -IB scripts/test_lab11_e2e.py --bin "$BIN"` and `python3 -IB scripts/test_lab04_e2e.py --bin "$BIN"` with the built reporter. Both check `lab11-trace` and `lab04-row` against the fixed operations, replies, states, first fault locations and trace digests. Replays compare stdout bytes across processes. Page size identifies a fixture input, with no memory allocator in this model.
- **Bounded refinement** — With Java and the pinned `FOS_TLC_JAR`, add `--tlc` to the LAB.11 command to require both M1/M2 projections. Replay a retained report with `python3 -IB scripts/fos_refine.py --lab11 "$DIR/history.json"`. Exit 1 rejects a mismatch. Exit 2 indicates missing coverage. Keep the JSONL and TLC scratch for replay. No services need setup or teardown.
- **Mutation tests** — Run `python3 -IB scripts/test_fos_refine.py --bin "$BIN" -v` to exercise the same checker on altered reports. For the separate LAB.04 transfer vector use `python3 -IB scripts/fos_refine.py --lt0 clean`. The three-object fixture accepts nine operations. The `rights` and `stale` variants must fail at steps 5 and 9 respectively.
- **Capability / Effects / Budgets**: Pure `Simulated` in-memory execution; zero host network, clock, or entropy calls; zero mutations to repository state.
- **Invariants**: Exercises `FOS-INV-02` through `FOS-INV-07`, `FOS-INV-09`, and `FOS-INV-20` independently without consulting Nucleus.
- **Cancellation / Restart**: Stateless per invocation; deterministic byte-for-byte replay across fresh processes.
- **Evidence**: Strictly `Simulated` readiness evidence; does not claim Nucleus integration or native hardware verification.
- **Unsafe boundary**: `#![forbid(unsafe_code)]`; zero `unsafe` blocks, zero external crates.

## Contract metadata

- **Package:** `fos-oracle-readiness`
- **Purpose:** Verify `LAB.04` conservation, rights-monotonicity, quiescence, and obligation-linearity oracles alongside the `LAB.11` hand-worked 12-unit two-granule trace and seeded mutant controls against `fos-reference` and `fos-lab` (`fos-t6oo6`, `fos-vfw`, `fos-1iq`, `fos-lt0`, `fos-ofj`).
- **Layer:** lab
- **Principal:** Caller-owned readiness harness library and CLI (`fos-oracle-readiness`, invoked by `cargo test`, `scripts/test_lab04_e2e.py`, and `scripts/test_lab11_e2e.py`).
- **Provided Interfaces:** Oracle readiness control suite and CLI runner (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** `fos-lab`, `fos-reference`.
- **Grants:** none (caller-supplied — pure in-memory oracle and mutant verification; zero network or ambient filesystem writes).
- **Effects:** R0 (deterministic oracle verification and mutant detection).
- **Payer:** Host operator CPU and memory budget.
- **Limits:** Bounded scenario step counts, fixed 4 KiB and 16 KiB granule checks, zero external threads or unbounded memory growth.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02`, `FOS-INV-03`, `FOS-INV-04`, `FOS-INV-05`, `FOS-INV-06`, `FOS-INV-07` (`src/lib.rs`, `tests/lab04_lab11.rs` — verifies each oracle detects seeded rights resurrection, double refund, premature close, leaked obligation, and foreign reference loss).
- **Refusal:** Fails closed on any missed mutant, census discrepancy, or unmodeled granule mismatch.
- **Cancellation:** Stateless per run; interrupted executions emit no passing summary.
- **Recovery:** Purely in-memory; deterministic across fresh invocations.
- **Evidence Class:** Static, Simulated
- **Determinism:** Bit-for-bit deterministic traces and oracle verdicts.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Supplies Simulated oracle-readiness evidence only; never replaces real Nucleus differential runs (`fos-refine`) or Native hardware execution.
