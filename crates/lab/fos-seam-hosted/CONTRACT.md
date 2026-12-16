# Hosted system seam

The embedding supplies open files, connected streams, child processes and dedicated one-use IPC sockets. It pays for those resources, supplies a clock domain and owns cancellation. The [six vectors](../../../docs/spec/seam.md) cover the operations on already granted resources. Caller code cannot supply a name to open or a command to execute through these interfaces. Only the embedding opens the OS entropy source.

Use seekable regular files without append mode. Preserve partial counts. Time out host socket waits. Discard an IPC endpoint after dispatch, including on uncertain outcomes. Reconcile any unknown effect with the server before considering another request. The host owns recovery of its files and child processes. Hosted results establish no native isolation, durability or interrupt latency.

Reject an already cancelled submission before starting a scoped worker. Report worker creation failure as `Unavailable`. Recheck cancellation on the worker before entering the callback, which may have effects before its first primitive call. After dispatch preserve the callback's result, including an uncertain outcome.

Only supply exclusive sockets and a peer that replies once, after receiving the
request. A datagram already in the receive queue at the dispatch check consumes
the endpoint and returns `Denied` without sending. A failed queue check returns
`Unavailable`. The check cannot authenticate a reply racing a live request.

## Contract metadata

- **Package:** `fos-seam-hosted`
- **Purpose:** Implement the `Hosted` embedding of the six `fos-seam` service families (clock, entropy, storage, network, process, IPC) over Linux and macOS host OS primitives using scoped worker threads (`HST.01`).
- **Layer:** lab
- **Principal:** Caller-owned hosted backend library (invoking process supplies already-opened files, sockets, and explicit commands; permanently excluded from `unsafe`).
- **Provided Interfaces:** `Hosted` producer token and `fos-seam` implementations for clock, OS entropy, seekable files, local sockets, child processes, and IPC endpoints (`src/lib.rs`).
- **Consumed Interfaces:** `fos-seam` (plus dev-only `fos-lab` in integration tests).
- **Grants:** Caller-supplied open file/socket handles, explicitly passed child command descriptors, and OS entropy source opened solely by the embedding (reason: execute hosted service-seam parity tests without ambient path/command lookup).
- **Effects:** R0 (host monotonic clock and entropy reads), R1/R2 (scoped-thread I/O on caller-supplied files, exclusive sockets, and disposable child processes).
- **Payer:** Host operator CPU, scoped worker threads, and caller-supplied OS descriptors.
- **Limits:** Socket wait timeouts, exclusive single-reply IPC endpoints consumed on dispatch or queued-datagram anomaly, scoped thread lifetime preventing orphaned workers.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`, permanently excluded from `registries/unsafe-crates.toml`), `FOS-INV-09` (`src/lib.rs` — monotonic host clock samples and origin-tagged `Hosted` results), `FOS-INV-21` (`src/lib.rs` — `compile_fail` doctests prevent promoting `Hosted` observations to `Simulated` or `Native`).
- **Refusal:** Fails closed with `Unavailable` on worker creation/queue-check failure and `Denied` on pre-queued unexpected datagrams (consuming the endpoint before sending).
- **Cancellation:** Rejects already-cancelled submissions before spawning a scoped worker, rechecks cancellation before callback entry, and preserves actual/unknown outcomes after dispatch.
- **Recovery:** Host OS owns file and child process cleanup; IPC endpoints are discarded after dispatch so uncertain outcomes must reconcile before retry.
- **Evidence Class:** Static, Hosted, Contract
- **Determinism:** Hosted OS-dependent execution verified on both Linux and macOS; `compile_fail` checks are deterministic.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; permanently excluded from `registries/unsafe-crates.toml`).
- **Exclusions:** Supplies Hosted parity evidence only; establishes no native kernel isolation, durability, or interrupt latency guarantees.
