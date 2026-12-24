# `fos-refine` Contract (`LAB.11` G0 differential refinement)

Differential refinement harness comparing the real Nucleus `fos-nucleus-object` and `fos-nucleus-region` implementations step-by-step against the independent `fos-reference` model and `fos-lab` oracles ([nucleus objects spec](../../../docs/spec/nucleus-objects.md), [seam spec](../../../docs/spec/seam.md)).

## Contract metadata

- **Package:** `fos-refine`
- **Purpose:** Execute the G0 hand-worked 12-unit two-granule trace, funded guest/grace/leak scenarios, and deterministic `objects-v1` differential campaigns across `fos-nucleus-object` + `fos-nucleus-region`, `fos-reference`, and `fos-lab` conservation/rights/quiescence oracles (`LAB.11`, `§29.3`).
- **Layer:** lab
- **Principal:** Caller-owned verification harness (invoked by developers, `cargo test`, and `scripts/test_lab11_e2e.py`; no daemon or service principal).
- **Provided Interfaces:** Differential step runner, cross-model state comparator, and CLI driver (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** `fos-frame-sync`, `fos-lab`, `fos-nucleus-object`, `fos-nucleus-region`, `fos-reference`. FRM.16 tests alone use `fos-frame-api` and `fos-frame-unwind`. The lab CPU scheduler exercises stack retirement and hold identities against the Nucleus instance for `FOS-INV-48`. A separate user capture test checks cleanup after a frame changes on either side of capture. These tests cannot establish physical isolation.
- **Grants:** none (caller-supplied — pure in-memory differential checks over caller-supplied seeds and traces; zero network or ambient filesystem writes).
- **Effects:** R0 (deterministic differential comparison and oracle verification; stdout/stderr diagnostic emission only).
- **Payer:** Host operator CPU and memory budget.
- **Limits:** Bounded per-seed step counts, bounded fault-injection campaign budgets, explicit `AllocBudget` ceilings on Nucleus allocations.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02`, `FOS-INV-03`, `FOS-INV-04`, `FOS-INV-05`, `FOS-INV-06`, `FOS-INV-07`, `FOS-INV-09` (`src/lib.rs`, `tests/refine.rs` — cross-checks every transition against `fos-reference` and `fos-lab` oracles, reporting the earliest diverging step). For `FOS-INV-17` and `FOS-INV-37`, `tests/sta01_device.rs` checks the two-group Witness recovery model against surviving lab sectors. It assumes a separate truthful domain with an atomic authority head.
- **Refusal:** Fails closed on any state divergence, rights amplification, stale-generation acceptance, budget conservation mismatch, premature close, or incomplete campaign; stops at the first violation with exact step coordinates.
- **Cancellation:** Stateless per run; interrupting a campaign yields no passing verdict and leaves no durable state behind.
- **Recovery:** Purely in-memory; re-running with the identical seed and tree reproduces the exact trace byte-for-byte.
- **Evidence Class:** Static, Simulated
- **Determinism:** Bit-for-bit deterministic for identical seeds, page-granule configurations, and input schedules.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Supplies Simulated differential evidence only; never ships in kernel or service images and never grants Native hardware credit.
