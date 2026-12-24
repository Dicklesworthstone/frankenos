# `fos-frame-unwind` contract (FRM.16)

## Contract metadata

- **Package:** `fos-frame-unwind`
- **Purpose:** Validate a compact user unwind table and walk a captured chain up to its protected boundary.
- **Layer:** sys (native user runtime, isolated from the kernel under §§6.5 and 32.1).
- **Principal:** Caller-owned user thread whose runtime captured the frames.
- **Provided Interfaces:** `UserUnwindTable` parses the fixed records. `UserUnwinder::unwind` checks the entire user prefix before calling a destructor.
- **Consumed Interfaces:** `core` only. The caller supplies the table, immutable frames and a callback for its own destructor IDs.
- **Grants:** none (the caller supplies an immutable capture, with no raw stack, register or privileged memory access).
- **Effects:** R0 validation followed by R1 cleanup in the calling thread. The caller owns each callback's effects.
- **Payer:** Caller CPU and stack budget.
- **Limits:** At most 32 table entries and 32 frames. No allocation. A protected boundary terminates the walk before dispatch.
- **Invariants:** `FOS-INV-01` and `FOS-INV-08` (`src/lib.rs` forbids unsafe code and stops at the protected boundary before accessing another frame).
- **Refusal:** Privileged requests, corrupt tables, unknown user PCs and inconsistent stack addresses fail before cleanup.
- **Cancellation:** A second panic stops dispatch at the panicking destructor. The caller must abort that unwind.
- **Recovery:** No retry after cleanup begins. A rejected capture has invoked no destructors.
- **Evidence Class:** Static, Simulated
- **Determinism:** The same validated inputs and callback outcomes produce the same ordered calls and terminal result.
- **Unsafe Boundary:** `admitted(lib:fos_frame_unwind, native-user)` in `registries/unsafe-crates.toml`. The compact walker uses `#![forbid(unsafe_code)]` and has zero unsafe sites.
- **Exclusions:** No kernel dependency on this package. `tests/user_unwind.rs` and `fos-refine` exercise the [compact format](../../../docs/spec/unwind.md) with malformed frames. Native panic runtime and signal delivery require separate execution evidence.
