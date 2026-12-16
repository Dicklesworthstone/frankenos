# fos-seam

Concrete producer types have private constructors in their respective backends. Issuance requires a borrow of that exact producer. A client can name its own origin, which no admitted consumer accepts as Hosted, Simulated or Native. The backend remains responsible for telling the truth about the observation.

`Submit` schedules work on the primitive service interfaces. `Pending::try_complete` returns either the typed result or the still-owned ticket. Lab code drives a scheduled turn explicitly. The hosted executor borrows a thread scope, so dropping interest cannot orphan a thread. These primitives exercise submission and retirement without claiming native ring performance.

LAB.01 readiness runs this crate in isolation. Each script polls twice before dispatch and
then checks the typed result and effect count. Cancellation while pending takes precedence
over the byte limit. Cancellation after an effect preserves its result, including an unknown
reply. The landing checker independently compares all 18 steps. These contract fixtures
cannot establish that either live backend implements the protocol.

This safe no_std library defines the origin of a service observation (C5, FOS-INV-09). It has no principal, new authority or external dependency. The caller supplies the backend, context, grants and budget. Clock and status observations are reads. Writes, sends and calls require effect checks by the enclosing method before dispatch.

The [seam specification](../../../docs/spec/seam.md) defines the six interfaces. Errors retain their origin. Cancellation never converts an uncertain send to a safe retry. There is no persistent state or restart work. The clock contract checks monotonicity within one domain. Origin typing keeps typed results separate but cannot authenticate a producer or certify its timing, security or implementation.

## Contract metadata

- **Package:** `fos-seam`
- **Purpose:** Define the safe `#![no_std]` origin-typed system seam traits (`Submit`, `Pending`, clock, entropy, storage, network, process, IPC) separating `Simulated`, `Hosted`, and `Native` observations at compile time (`LAB.01`, `C5`).
- **Layer:** lab
- **Principal:** Caller-owned contract library (backends and callers supply concrete origin producers, contexts, grants, and budgets; no independent principal).
- **Provided Interfaces:** Origin marker types, `Evidence<T, O>`, `Submit`, `Pending`, six service family traits, and typed error/refusal taxonomy (`src/lib.rs`).
- **Consumed Interfaces:** none (pure `#![no_std]` root workspace library, zero external crates).
- **Grants:** none (caller-supplied — pure trait and origin-type definitions with zero I/O or ambient authority).
- **Effects:** R0 (clock/status read trait contracts), R1/R2 (storage, network, process, IPC effect boundaries checked by enclosing backend methods prior to dispatch).
- **Payer:** Caller backend / region budget supplied through seam method parameters.
- **Limits:** Compile-time sealed origin constructors (`compile_fail` doctests prevent forging `Hosted`/`Simulated`/`Native`), bounded byte limits checked alongside cancellation precedence.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-09` (`src/lib.rs` — monotonic clock contract within one domain and origin-preserving observations), `FOS-INV-21` (`src/lib.rs` — compile-time separation of `Simulated`, `Hosted`, and `Native` evidence).
- **Refusal:** Compile-time refusal of forged origin promotions; runtime typed refusals (`Denied`, `Exhausted`, `Cancelled`, `Unknown`) preserving origin and exact effect counts.
- **Cancellation:** Cancellation before dispatch takes precedence over byte limits (`Err(Cancelled)/0`); cancellation after dispatch preserves the real outcome, including `Err(Unknown)/1` on lost replies.
- **Recovery:** Stateless trait and type definitions; zero persistent state.
- **Evidence Class:** Static, Contract
- **Determinism:** Fully deterministic trait contracts and compile-fail type checks.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Defines typed interfaces only; does not authenticate a host producer or certify backend timing, security, or native ring performance.
