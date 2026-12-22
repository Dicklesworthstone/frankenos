# Contract: `atlasd` (`STA.02`, `STA.03` G1)

The specification is [`docs/spec/atlas.md`](../../../docs/spec/atlas.md).

## Contract metadata

- **Package:** `atlasd`
- **Purpose:** Atlas, the SQL view of Witness, on FrankenSQLite: it answers one `SELECT` over the log of a hosted profile (`STA.03`) and runs the qualification of the engine (`STA.02`).
- **Layer:** services
- **Principal:** Service principal: `atlasd`. At G1 it is a command that runs with the rights of its caller, one process for each question.
- **Provided Interfaces:** CLI `atlasd query` (reply `fos.atlas.query.v1` in the envelope of plan Appendix D.1) and `atlasd sta02 RUN` (JSON in, JSON out, for `scripts/check_sta02.py`).
- **Consumed Interfaces:** `hosted-plane` (reads and verifies `witness.log`, writes envelopes), `fos-kernel-crypto` (SHA-256), and FrankenSQLite (`fsqlite`, `fsqlite-ast`, `fsqlite-parser`, `fsqlite-types`) at the revision that `constellation.lock` admits. `blake3` comes with FrankenSQLite and is named only to select its pure Rust code.
- **Grants:** `dir(profile_root, ro)` (reason: read the Witness log of the profile that the caller names).
- **Manifest Grants:** `dir(profile_root, ro)`
- **Effects:** R0 (`atlasd query`: a question changes nothing in the profile and creates none), R1 (`Store::apply`: a batch writes to a private copy in memory, which ends with the process).
- **Payer:** The caller. Each question projects the log again, so its cost grows with the log.
- **Limits:** 1,000 rows, 1 MiB of values and 10 seconds for each question unless the caller says otherwise. What a statement uses in memory inside the engine has no limit of its own.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-14` (`src/project.rs`, `src/hosted.rs` — the same records give the same digest, however they are batched), `FOS-INV-15` (`src/query.rs` — each copy is built from the log and dropped after the answer), `FOS-INV-38` (`src/query.rs` — rows are returned as `untrusted_rows`).
- **Refusal:** Anything but one `SELECT`, a log that does not verify, a record that contradicts the log, a prefix the log does not have, an unknown setting of the engine. A copy that cannot prove which prefix it holds answers nothing.
- **Cancellation:** A batch that is cancelled or fails is rolled back, and the copy must then still hold the prefix it had before. A question that takes too long is cancelled inside the engine and gets `BUDGET_EXCEEDED`.
- **Recovery:** There is no durable file. A copy is thrown away and rebuilt from Witness.
- **Evidence Class:** Simulated, Hosted
- **Determinism:** A copy is a function of the Witness prefix it holds. The crash campaign runs on a simulated disk with fixed seeds. Runs with several readers use real threads and only sample schedules.
- **Unsafe Boundary:** `forbid(unsafe_code)` in this crate (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** No visibility rules, so it does not count for `FOS-INV-32` and must not serve a caller with fewer rights than the profile directory gives. No durable database file, no write path, no daemon.
