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
