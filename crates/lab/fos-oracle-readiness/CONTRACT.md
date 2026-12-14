# `fos-oracle-readiness` Contract (`LAB.11` `fos-t6oo6`, `LAB.04` `fos-3iml4`)

- **Purpose**: Independent readiness fixture driver and verifier for `LAB.11` G0 (`fos-t6oo6`) and `LAB.04` G0 (`fos-3iml4` / `fos-vfw` / `fos-1iq` / `fos-lt0` / `fos-ofj` / `fos-wse`), executing the real `fos-reference::Model` and real `fos-lab::oracle::check` across 4 KiB and 16 KiB page sizes with positive controls and seeded single-step defect mutations.
- **Layer**: Lab verification fixture (`crates/lab/fos-oracle-readiness`); never ships in kernel or service images.
- **Principal**: Unprivileged local test driver.
- **Provided and consumed interfaces**: Consumes `fos-reference` and `fos-lab::oracle`; provides deterministic JSON CLI (`lab11-trace`, `lab04-row`, `lab04-all`) verified by `scripts/test_lab11_e2e.py` and `scripts/test_lab04_e2e.py`.
- **Capability / Effects / Budgets**: Pure `Simulated` in-memory execution; zero host network, clock, or entropy calls; zero mutations to repository state.
- **Invariants**: Exercises `FOS-INV-02` through `FOS-INV-07`, `FOS-INV-09`, and `FOS-INV-20` independently without consulting Nucleus.
- **Cancellation / Restart**: Stateless per invocation; deterministic byte-for-byte replay across fresh processes.
- **Evidence**: Strictly `Simulated` readiness evidence; does not claim Nucleus integration or native hardware verification.
- **Unsafe boundary**: `#![forbid(unsafe_code)]`; zero `unsafe` blocks, zero external crates.
