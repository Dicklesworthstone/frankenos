# nervec

- **Purpose:** Nerve interface compiler, DEC-87 compatibility checker, independent FOS-INV-57 binding validator, and hosted `fos.lease@1` sample transport runner (`AGT.01` G0, plan §§23.2, 10.7, Appendix D.10).
- **Layer:** Tools (`crates/tools/nervec`, standalone `std`-only workspace; zero external crates, zero Tokio, zero C/C++).
- **Principal:** Invoked by developers, build gates, and E2E verification harnesses (`scripts/test_agt01_e2e.py`). No ambient authority or daemon privilege; hosted sample binds caller-supplied Unix-domain socket paths only.
- **Provided and consumed interfaces:**
  - Provides CLI subcommands: `parse`, `generate`, `check`, `validate-binding`, `judge-replies`, `hosted-sample`.
  - Consumes `.nerve` interface sources (e.g. `nerve/lease.nerve`), JSON/KV trace fixtures, and Unix-domain sockets for hosted sample verification.
- **Capabilities and reason:** Read `.nerve` and fixture files; write generated artifacts to caller-selected output directory; create and connect to a caller-selected local Unix-domain socket path during hosted transport exercises.
- **Effects, payers and budgets:** `parse`, `check`, `validate-binding`, and `judge-replies` are read-only (`R0`); `generate` writes caller-directed output files (`R1`); `hosted-sample` executes the D.10 sample lease service (`acquire` R1, `list`/`show` R0, `revoke` R2) in memory over a local socket with explicit caller principal, grant set, idempotency key, and dry-run flag.
- **Invariants:** Enforces FOS-INV-21 (identical canonical data and typed refusal semantics across IPC, MCP, and CLI surfaces, lossless wide-integer string encoding, D.1–D.4 envelope/error/epistemic rules) and FOS-INV-57 (independent validation of binding traces rejecting freeze-as-durable, cancelled-authority reuse, and `SyncPending` collapsed to `Ready`).
- **Error and cancellation behavior:** Fails closed with typed diagnostics naming spans, methods, fields, and invariant codes. No silent fallback or partial mutation on refusal. Cancellation after a revoke fence leaves the pending sync funded and prevents re-advancing the fence on idempotent retry.
- **Persistent state and restart behavior:** Stateless compiler and validator; generated manifests carry deterministic SHA-256 digests of inputs and outputs. Hosted sample state is ephemeral per invocation.
- **Evidence and determinism class:** Compiler, evolution checker, and independent validator are deterministic (`Static`/`Simulated`); `hosted-sample` records `Hosted` evidence over real Unix-domain sockets and never claims native kernel enforcement.
- **Unsafe boundary and exclusions:** `#![forbid(unsafe_code)]` at crate root; zero `unsafe` blocks; excluded from kernel and boot image builds.

## Contract metadata

- **Package:** `nervec`
- **Purpose:** Nerve interface compiler, DEC-87 schema evolution checker, independent `FOS-INV-57` binding validator, and hosted `fos.lease@1` three-surface transport verifier (`AGT.01`, `AGT.14`).
- **Layer:** tools
- **Principal:** Caller-owned compiler and verification CLI tool (invoked by developers, build gates, and `scripts/test_agt01_e2e.py`; no persistent daemon principal).
- **Provided Interfaces:** `nervec` CLI (`parse`, `generate`, `check`, `validate-binding`, `judge-replies`, `hosted-sample`) and library modules (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** none (standalone `std`-only crate; dev-only `fos-lab`, `fos-seam` in integration tests).
- **Grants:** Caller-directed read access to `.nerve` schema/trace inputs, write access to caller-chosen codegen output directory, and local caller-supplied Unix-domain socket path for `hosted-sample` (reason: compile interfaces, verify evolution/bindings, and test three-surface IPC/MCP/CLI equivalence).
- **Effects:** R0 (`parse`, `check`, `validate-binding`, `judge-replies`), R1 (`generate` outputs to caller directory; `hosted-sample` ephemeral lease acquire), R2 (`hosted-sample` lease revoke with sync fence).
- **Payer:** Host operator CPU, memory, and caller-selected scratch storage.
- **Limits:** Bounded `.nerve` AST/type depth, bounded JSON/KV trace payloads, lossless wide-integer string encoding, explicit caller principal/grant/budget checks in `hosted-sample`.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-21` (`src/lib.rs` — identical canonical data and Appendix D error/epistemic envelopes across IPC, MCP, and CLI), `FOS-INV-57` (`src/lib.rs` — independent validation of binding traces rejecting freeze-as-durable, cancelled-authority reuse, and `SyncPending` collapsed to `Ready`).
- **Refusal:** Fails closed with typed span/method/field/invariant diagnostics on invalid schemas, breaking wire changes, missing effect classes, or invalid bindings without partial output writes.
- **Cancellation:** Cancellation after a revoke fence leaves pending sync funded and refuses re-advancing the fence on idempotent retry; compiler runs leave no partial generated artifacts on error.
- **Recovery:** Stateless compiler and validator; generated manifests bind deterministic SHA-256 digests; `hosted-sample` state is ephemeral per invocation.
- **Evidence Class:** Static, Simulated, Hosted, Contract
- **Determinism:** Byte-for-byte deterministic codegen, evolution checks, and binding validation; `hosted-sample` records typed `Hosted` Unix-socket evidence.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Excluded from kernel and boot image builds; `hosted-sample` never claims native kernel IPC mediation.
