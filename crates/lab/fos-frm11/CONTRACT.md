# `fos-frm11` Contract (`FRM.11` G0: `fos-g2vf3`, `fos-m69`, `fos-tdm`, `fos-rv5`)

- **Purpose**: Demonstrate G0 Miri weak-memory controls, Kani pin/bounded-proof harnesses with weakened-assertion counterexample detection, and the §6.10 `fos-frame-simd` scalar-reference self-test and fallback evidence contract.
- **Layer**: Lab/Frame verification harness (`crates/lab/fos-frm11`); never ships in kernel or service images.
- **Principal**: Unprivileged local verification driver.
- **Provided and consumed interfaces**: Standalone `#![forbid(unsafe_code)]`, zero-dependency Rust 2024 library + CLI (`miri-surface`, `bounded-check`, `kani-pin-check`, `simd-selftest`) exercised by `scripts/test_frm11_e2e.py`.
- **Capability / Effects / Budgets**: Pure deterministic in-memory checks; zero network, host RNG, or repo mutations. Live Miri UB and unsupported-instruction fixtures are synthesized solely in isolated `$BIG_SCRATCH` directories by `scripts/test_frm11_e2e.py`.
- **Invariants**: Enforces explicit Miri vs hardware-only coverage dispositions (§29.7), rejects `cfg(miri)` hardware-certification claims, enforces independent Kani tool-pin & non-vacuity checks, and proves §6.10 SIMD self-test fallback to scalar with separate `supported` vs `executed` route reporting.
- **Cancellation / Restart**: Stateless per invocation; deterministic across fresh processes.
- **Evidence**: Strictly typed per lane (`Miri`, `Simulated`, `Static`, and honest `did-not-run` for live `cargo-kani` when Kani is not installed on the host). Never conflates bounded/Miri evidence with hardware proofs.
- **Unsafe boundary**: `#![forbid(unsafe_code)]`; zero `unsafe` blocks in repository source.

## Contract metadata

- **Package:** `fos-frm11`
- **Purpose:** Verify G0 Miri weak-memory coverage dispositions, Kani tool-pin and non-vacuity bounded checks, and §6.10 SIMD scalar-reference fallback self-tests (`FRM.11`).
- **Layer:** lab
- **Principal:** Caller-owned verification library and CLI driver (invoked by `cargo test` and `scripts/test_frm11_e2e.py`; excluded from shipping images).
- **Provided Interfaces:** `miri-surface`, `bounded-check`, `kani-pin-check`, and `simd-selftest` CLI subcommands and library APIs (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** none (standalone `std`-only crate, zero external crates).
- **Grants:** none (caller-supplied — pure in-memory checks; zero network, host RNG, or repo mutations).
- **Effects:** R0 (deterministic disposition, pin, bounded-model, and SIMD KAT self-test verification).
- **Payer:** Host operator CPU and memory budget.
- **Limits:** Bounded state-space checks and fixed-size KAT vectors; zero unbounded allocation or background threads.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-09` (`src/lib.rs` — release/acquire vs weakened-guard counterexample detection), `FOS-INV-20` (`src/lib.rs` — SIMD mismatch fallback to scalar with separate `supported` vs `executed` reporting).
- **Refusal:** Fails closed on `cfg(miri)` hardware-certification claims, pin drift, weakened guard assertions, or SIMD KAT mismatch.
- **Cancellation:** Stateless synchronous CLI; interrupting a run produces no passing verdict.
- **Recovery:** Purely stateless across invocations.
- **Evidence Class:** Static, Simulated, Miri
- **Determinism:** Fully deterministic across repeated runs; live `cargo-kani` reports honest `did-not-run` when Kani is absent.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Never ships in kernel or service images and never claims hardware proof credit from Miri or bounded models.
