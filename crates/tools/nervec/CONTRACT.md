# nervec

- **Purpose:** Nerve interface compiler, DEC-87 compatibility checker, independent FOS-INV-57 binding validator, and hosted `fos.lease@1` sample transport runner (`AGT.01` G0, plan §§23.2, 10.7, Appendix D.10).
- **Layer:** Tools (`crates/tools/nervec`, standalone `std`-only workspace; zero external crates, zero Tokio, zero C/C++).
- **Principal:** Invoked by developers, build gates, and E2E verification harnesses (`scripts/test_agt01_e2e.py`). No ambient authority or daemon privilege; hosted sample binds caller-supplied Unix-domain socket paths only.
- **Provided and consumed interfaces:**
  - Provides CLI subcommands: `parse`, `generate`, `check`, `validate-binding`, `hosted-sample`.
  - Consumes `.nerve` interface sources (e.g. `nerve/lease.nerve`), JSON/KV trace fixtures, and Unix-domain sockets for hosted sample verification.
- **Capabilities and reason:** Read `.nerve` and fixture files; write generated artifacts to caller-selected output directory; create and connect to a caller-selected local Unix-domain socket path during hosted transport exercises.
- **Effects, payers and budgets:** `parse`, `check`, and `validate-binding` are read-only (`R0`); `generate` writes caller-directed output files (`R1`); `hosted-sample` executes the D.10 sample lease service (`acquire` R1, `list`/`show` R0, `revoke` R2) in memory over a local socket with explicit caller principal, grant set, idempotency key, and dry-run flag.
- **Invariants:** Enforces FOS-INV-21 (identical canonical data and typed refusal semantics across IPC, MCP, and CLI surfaces, lossless wide-integer string encoding, D.1–D.4 envelope/error/epistemic rules) and FOS-INV-57 (independent validation of binding traces rejecting freeze-as-durable, cancelled-authority reuse, and `SyncPending` collapsed to `Ready`).
- **Error and cancellation behavior:** Fails closed with typed diagnostics naming spans, methods, fields, and invariant codes. No silent fallback or partial mutation on refusal. Cancellation after a revoke fence leaves the pending sync funded and prevents re-advancing the fence on idempotent retry.
- **Persistent state and restart behavior:** Stateless compiler and validator; generated manifests carry deterministic SHA-256 digests of inputs and outputs. Hosted sample state is ephemeral per invocation.
- **Evidence and determinism class:** Compiler, evolution checker, and independent validator are deterministic (`Static`/`Simulated`); `hosted-sample` records `Hosted` evidence over real Unix-domain sockets and never claims native kernel enforcement.
- **Unsafe boundary and exclusions:** `#![forbid(unsafe_code)]` at crate root; zero `unsafe` blocks; excluded from kernel and boot image builds.
