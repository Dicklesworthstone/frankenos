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
