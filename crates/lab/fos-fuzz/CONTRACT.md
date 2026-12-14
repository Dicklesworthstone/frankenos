# fos-fuzz

- **Purpose:** Deterministic `LAB.09` G0 readiness fuzzer, versioned `BootInfo` v1 and capability `HandleOp` v1 grammar encoders/parsers, delta-debugging defect minimizer, and corpus replay harness (`fos-4xmfd`, `fos-4rf`, `fos-2ii`, `fos-6f8`; plan §§29.8, 29.10).
- **Layer:** Lab (`crates/lab/fos-fuzz`, standalone `std`-only workspace; zero external crates, zero wall clock, zero host entropy, zero C/C++).
- **Principal:** Development and gate verification tool; never linked into shipped kernel or service images.
- **Provided and consumed interfaces:**
  - CLI subcommands: `corpus-replay`, `route-seed`, `minimize`, `fuzz-campaign`, `check-coverage`.
  - Consumes versioned binary seed fixtures (`FOSBOOT1` and `FOSHOPS1`) and deterministic `u64` seeds.
- **Capabilities and reason:** Reads caller-specified seed/corpus files and writes optional crashpacks to caller-specified paths only.
- **Effects, payers and budgets:** Read-only parsing and in-memory simulation (`R0`); optional crashpack export writes caller-selected scratch files (`R1`). All fuzz campaigns run under explicit iteration and byte-length bounds.
- **Invariants:** Enforces §29.8 determinism (`f(build, config, seed)`) and coverage denominator honesty (a target with zero executed inputs or missing denominator is reported `UnfuzzedTarget`, never clean). Independent failure signatures (`target`, `error_code`, semantic replay digest) remain invariant under delta minimization.
- **Error and cancellation behavior:** Fails closed on truncated headers, unknown versions, overflowing extents (`ExtentOverflow`), stale handle generations (`StaleHandleGeneration`), rights escalation, trailing garbage, or missing coverage denominators.
- **Persistent state and restart behavior:** Stateless; crashpacks carry deterministic SHA-256 digests and replay commands.
- **Evidence and determinism class:** `Simulated` / `Static` readiness fixtures only; never substitutes for Nucleus or bootloader integration evidence.
- **Unsafe boundary and exclusions:** `#![forbid(unsafe_code)]` at crate root; excluded from all shipped images.
