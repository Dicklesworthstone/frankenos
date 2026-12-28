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
  --error-format=json -Z mir-opt-level=0 -Z mir-include-spans=on -Z dump-mir=built
  -Z trim-diagnostic-paths=false`, so every callee keeps its full path),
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
  deterministic SHA-256 receipt invalidated on any change.
- **G2 bounded GenMC harnesses (`fos-xhm`, `--genmc-spec`):** wrap a reduced
  protocol subject in a deterministic driver (`thread` calls in GenMC threads,
  `observe` and `check` on the main thread through GenMC's error hook), verify
  the subject with the G0/G1 checks first, then have GenMC explore it under
  RC11 or IMM with the spec's unroll bound. The JSON record binds the verdict to
  the subject receipt, the pinned compiler, the exact checked IR (digest, its
  `llvm.ident` producers and this harness's label), the GenMC and proof
  toolchain versions, declared intrinsics, warnings and failure diagnostics.
  Exit `0` is `bounded-clean` (never exhaustive), `1` a violation (with the
  error event and the first divergent read) or a rejected subject, `2`
  `uncovered`: unsupported constructs, a proof toolchain whose LLVM major
  differs from GenMC's, pin drift, zero executions, inconsistent or foreign
  output and missing or foreign IR never pass.
- **G2 independent traces (`fos-rkwpa.2`):** GenMC prints every explored graph,
  and each memory label it performed (`R`/`W`, `UR`/`UW` read-modify-write,
  `CR`/`CW` compare-exchange, `F` fence; `rlx`/`acq`/`rel`/`ar`/`sc`) must be
  explained by a G1 trace event of the subject with the same access kind and
  ordering (`Opaque` explains any ordering of its kind). An unexplained label
  turns a clean run into `trace-divergence` (exit `1`, `rule=TRACE_DIVERGENCE`).
  This catches a GenMC result about other code than the MIR receipt binds:
  GOV.09 compiles with rustc's default debug assertions, the harness without
  them, so `cfg(debug_assertions)` code can differ. It also catches an
  incomplete trace export. Declared accesses no explored execution performed
  are recorded as `trace_unexercised`; non-atomic and unknown labels as
  `trace_uncompared`. The comparison is per subject, not per thread.
- **G2 stale records (`fos-k1w`, `--genmc-expected-record`):** rerun the harness
  and compare a stored record field by field (`genmc::BOUND_FIELDS`, in order:
  schema, compiler, subject receipt, then proof inputs, tools and the result).
  Any change exits `1` with `rule=STALE_GENMC_RECORD` and the first stale field
  with its stored and fresh values. A changed compiler or subject MIR is caught
  through the compiler and the subject's GOV.09 receipt even when the harness,
  IR and verdict are unchanged. A stored record whose fields match but whose
  digest does not is stale as `digest`. A missing, oversized, malformed or
  incomplete stored record, the flag without `--genmc-spec`, or an uncovered
  fresh run exits `2`.

## G2 GenMC kit

GenMC and the proof toolchain are development tools outside the workspace's
closed dependency universe; they never ship. The workspace nightly uses LLVM 23,
which GenMC v0.20.0 (LLVM 19 to 22) cannot read, so the lane pins a separate
proof toolchain whose LLVM major matches GenMC's (plan §29.11). The verified kit
is GenMC v0.20.0 (`fab5bba`) built with Homebrew LLVM 21.1.8 and Rust 1.93.0
(`254b59607`, LLVM 21.1.8):

1. Clone `https://github.com/MPI-SWS/genmc` at `v0.20.0`. Its `RUST_DIR` expects
   `lli/runtime-include/rust/genmc-std`; the crate sits one level lower, so link
   `lli/runtime-include/rust/genmc-std -> rust/genmc-std`.
2. `cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_RUST=ON
   -DCMAKE_PREFIX_PATH="<llvm-21>/lib/cmake;<libffi>;<rust-1.93.0>/bin" -B build -S genmc`
   then `cmake --build build`.
3. Build `genmc-std` once with the proof `rustc`, without Cargo (the lane runs
   GenMC with `--skip-genmc-std-build`):
   `rustc --edition 2021 --crate-type lib --crate-name genmc_std -C opt-level=0
   -C debuginfo=2 --emit=llvm-bc=<std>/target/debug/deps/genmc_std.bc,link=<std>/target/debug/libgenmc_std.rlib
   <std>/src/lib.rs`, where `<std>` is `lli/runtime-include/rust/rust/genmc-std`.
4. Copy the program to `~/.local/share/frankenos/genmc/<sha256>/genmc` and
   install the toolchains `1.93.0` and `nightly-2026-08-22` with rustup. The
   landing gate then finds the kit without any variable (fos-x2wmj). The digests
   of the program and of the two files of step 3 stand in
   `scripts/genmc_publication.py`. The folder of the library is compiled into
   the program, so the clone stays where it was built.

The lane checks the kit before its first case. A kit that does not fit is did
not run, and each row names the reason after `missing=kit:`: `absent`,
`other-digest`, `no-answer`, `other-version`, `library`, `no-proof-rustc`,
`other-llvm` or `other-proof-rustc`.

The live lane is `tests/gov09_g2_genmc.rs` (ignored by default; its header
lists the variables and the replay command). Runs that share a kit must not
overlap.

`fos-mir-gate --source-digest`, given alone, prints
`fos-mir-gate source_sha256=<hex> files=<paths>`. The digest covers the
`Cargo.lock`, `Cargo.toml` and `src/*.rs` bytes compiled into the binary; each
file is hashed as its path, a NUL, the 8-byte big-endian length, the bytes and
`0xff`, in path order. `scripts/test_gov09_g2_e2e.py` recomputes the digest
from the tree it judges. If the binary was built from other bytes, every case
is reported as did not run (`missing=current-binary`) (fos-goupx). The landing
gate obtains the binary by cross-building it from its own export through RCH
(`fos-mir-gate-darwin-build`, with a verified source receipt). The G2 lane
cannot pass unless that build cell passed (fos-486xw).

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

## Contract metadata

- **Package:** `fos-mir-gate`
- **Purpose:** Isolated GOV.09 compiler-side MIR verifier inspecting post-expansion hidden `unsafe`, hosted-seam escapes, IRQ-context allocations, lock-order inversions, atomic conflict-range exports, and GenMC publication records (`GOV.09` G0–G2).
- **Layer:** lab
- **Principal:** Caller-owned offline compiler verifier library and CLI (`fos-mir-gate`, invoked by developers and `scripts/test_gov09*_e2e.py`; never ships in OS images).
- **Provided Interfaces:** `fos_mir_gate` library and `fos-mir-gate` CLI verifying expanded `unsafe`, MIR call graphs, lock graphs, conflict-range traces, and GenMC proof records (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** none (isolated `std`-only workspace; invokes caller's pinned `rustc` subprocess and reads candidate registries/sources).
- **Grants:** Read-only access to candidate source files and registries (`registries/unsafe-crates.toml`, `registries/unsafe_ledger.toml`), temporary scratch directory for `rustc` MIR dumps, and execution of the pinned `rustc` binary (reason: inspect post-macro-expansion MIR without modifying repo sources).
- **Effects:** R0 (read-only compiler/MIR analysis and receipt digest verification), R1 (ephemeral scratch MIR dump files inside isolated temp directory).
- **Payer:** Host operator CPU, memory, and scratch disk budget.
- **Limits:** Bounded call-graph traversal, explicit conservative opaque-edge handling, exact compiler/dependency digest binding invalidating stale receipts.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `src/main.rs` — detects macro-hidden `unsafe` and checks against `registries/unsafe-crates.toml`/`unsafe_ledger.toml`; currently `#![forbid(unsafe_code)]` with 0 sites), `FOS-INV-08` (`src/lib.rs` — lock-order inversion and callback leak detection), `FOS-INV-09` (`src/lib.rs` — atomic conflict-range trace export and GenMC publication verification).
- **Refusal:** Fails closed with exit `1` on hidden unsafe, unledgered expanded sites, hosted-seam escapes, IRQ allocations, lock inversions, stale compiler/input receipts, or GenMC mismatch, and exit `2` when pinned compiler or kit inputs are missing.
- **Cancellation:** Stateless per analysis run; interrupted runs produce no valid receipt digest.
- **Recovery:** Purely stateless; re-running on identical sources and pinned compiler reproduces identical SHA-256 receipts.
- **Evidence Class:** Static, Formal
- **Determinism:** Deterministic MIR parsing, rule evaluation, and receipt digests for a pinned `rustc` build.
- **Unsafe Boundary:** `admitted(bin:fos-mir-gate, dev-compiler)` in `registries/unsafe-crates.toml` (0 active `unsafe` sites today; both `src/lib.rs` and `src/main.rs` currently enforce `#![forbid(unsafe_code)]`).
- **Exclusions:** Isolated development verifier excluded from all shipping OS images; live GenMC proof lanes require the external pinned kit and report `did-not-run` when absent.
