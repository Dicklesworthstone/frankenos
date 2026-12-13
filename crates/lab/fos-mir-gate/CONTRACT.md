# fos-mir-gate

## Purpose and layer

The GOV.09 compiler-side MIR verifier (`fos-mir-gate`, plan §32.2, §29.2, §29.7)
is an isolated, zero-dependency, safe (`#![forbid(unsafe_code)]`) development
library and CLI binary in the `lab` layer. It runs outside `registry-check` and
outside all shipping images. It invokes the pinned nightly `rustc` toolchain to
inspect post-expansion unsafe diagnostics and typed built MIR bodies.

## Principal, interfaces, and capabilities

- **Principal:** None (offline build-time development verifier; caller supplies
  CPU, memory, read access to candidate sources/registries, and temporary
  scratch space for `rustc` MIR dumps).
- **Provided interfaces:** Rust library (`fos_mir_gate`) and CLI binary
  (`fos-mir-gate`).
- **Consumed interfaces:** Pinned `rustc` subprocess (`--force-warn unsafe-code
  --error-format=json -Z mir-opt-level=0 -Z mir-include-spans=on -Z dump-mir=built`),
  `registries/unsafe-crates.toml`, `registries/unsafe_ledger.toml`, and optional
  explicit conservative opaque summaries TSV.
- **Capabilities:** Read-only access to candidate source files and registries;
  read/write access to an isolated temporary directory for MIR dump output;
  execution of the pinned `rustc` binary. No network, ambient host policy
  decisions, or mutation of repository sources.

## Effects, budgets, and invariants

- **Method effects:** R0 read-only static verification against candidate sources
  (temporary compiler output stays in an isolated scratch directory and is
  cleaned up before exit).
- **Payers and budgets:** Build/CI host operator; bounded execution per
  invocation with finite call-graph and CFG exploration limits.
- **Invariants:** Cross-checks post-expansion `unsafe` against exact
  `(package, target_kind, target_name)` allowlist and per-site ledger
  (FOS-INV-01); rejects direct and monomorphized transitive host API escapes
  outside `fos-seam-hosted` (FOS-INV-10 / §32.2); rejects direct and
  monomorphized transitive allocations beneath declared IRQ entries; fails
  closed on unresolved opaque edges (FFI, indirect calls, inline assembly)
  unless explicitly summarized; detects nested and callback lock-order
  inversions and leaked lock guards across normal and error paths; exports
  deterministic conservative conflict ranges (`--export-conflicts`, widening
  unresolved branch/call aliases to `*` and runtime-dependent orderings to
  `Opaque`). An operation with different success and failure orders also
  requires `Opaque` in the single-order trace format. Export typed memory
  and synchronization trace events with `--export-trace`
  for `LAB.02` DPOR and `LAB.10` weak-memory checks (G1: `fos-zw9`, `fos-1w3`),
  failing closed at the earliest divergence when exported traces disagree with
  independent annotations (`--expected-annotations`);
  hashes source, normalized MIR, configuration, compiler version, dependency
  digest, proof-input digest, conflict ranges, and trace events into a
  deterministic SHA-256 receipt invalidated on any change. G2 bounded GenMC
  harness emission remains deferred to G2.

## Error, cancellation, and restart behavior

- Exit `0`: all checks passed and expected receipt (if provided) matched.
- Exit `1`: policy defect or stale receipt detected; prints structured findings
  naming rule, target, owner/call path, span, and redacted details without
  echoing raw untrusted source lines.
- Exit `2`: missing/unreadable inputs, missing compiler, or compilation failure
  preventing MIR extraction (`did not run` / unavailable).
- Exports and receipts require fresh output paths. Never truncate an input,
  a prior result or another requested export. A write error prevents a pass
  and preserves the failure verdict if analysis already found a defect.
- Stateless per invocation; interrupted runs leave no persistent repository
  state and can be replayed cleanly from the same inputs.

## Evidence, determinism, unsafe boundary, and exclusions

- **Evidence class:** `Static` (V0).
- **Determinism:** Normalized MIR hashing strips scratch directory paths so
  repeated runs on identical inputs and compiler produce identical receipts.
- **Unsafe boundary:** `#![forbid(unsafe_code)]`; zero `unsafe` sites.
- **Exclusions:** Does not establish runtime soundness, weak-memory proofs
  (LAB.10), hardware timing bounds, or blanket completeness for unmodeled
  external crates. Opaque edges require explicit conservative summaries.
