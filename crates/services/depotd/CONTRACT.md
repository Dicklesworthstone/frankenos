# Contract: `depotd` (`STA.05` G1)

- **Purpose:** Content-addressed immutable artifact store, per-page BLAKE3 sealing, sharing-domain isolation, authenticated provisional pin WAL, `ReopenDepotPins` live kernel-pin recovery fence, and barrier-serialized mark/sweep collection (`plan §21.1`, `docs/spec/depot.md`).
- **Layer / Principal:** Service (`depotd` principal, zero network capability; external fetches route through egress broker at G2+).
- **Provided Interfaces:** `fos.depot@1` (`put`, `seal`, `publish_root`, `cancel_publish`, `reopen_pins`, `sweep`, `read_sealed`, `remove_root`) and CLI `depotd <subcommand>`.
- **Consumed Interfaces:** `Simulated` deterministic in-memory storage/WAL backend (with fault cuts) and `Hosted` Unix filesystem fan-out + durable temp/sync/rename/dir-sync backend.
- **Capabilities:** Local storage directory handle (`Hosted`) or simulated volume handle (`Simulated`), per-domain sharing scope, and custodian authority for `ReopenDepotPins`.
- **Effects, Payers, Budgets:** `put` / `publish_root` / `cancel_publish` / `sweep` are R1 within caller/collector budget; `seal` and `read_sealed` are R0/R1 with zero mutations on failure (`DigestMismatch`).
- **Invariants:** `FOS-INV-22` (content-addressed byte-verified sealing), sharing-domain isolation (§21.1, §22.11), no reachable loss across publish/collect/dedup/crash races (`fos-s6s`, `fos-uuz`), restart sweep fencing until WAL + `ReopenDepotPins` complete (`fos-o51`), eventual reclamation of unpinned orphans while preserving independently rooted neighbors (`fos-ls4`).
- **Error & Cancellation Behavior:** Fail closed on any tampered byte (`DigestMismatch`), stale sweep generation (`StaleCollectorGeneration`), fenced restart (`SweepFenced`), or cross-domain access (`DomainDenied`). Cancellation resolves by publication ID and prevents subsequent root commit.
- **Persistent State & Restart:** Fan-out object files + authenticated append-only pin WAL + durable root ledger. Restart fences sweep until WAL replay and `ReopenDepotPins` complete under a fresh collector generation.
- **Evidence & Determinism:** Strictly typed by embedding (`Simulated` vs `Hosted`). Zero external crates.
- **Unsafe Boundary:** `#![forbid(unsafe_code)]` everywhere (zero `unsafe`).
- **Exclusions:** Signed quarantine, OCI import, `SEC.09` executable mapping, and native boot-order bring-up (`STA.12`/`STA.13`) remain due at G2.

## Contract metadata

- **Package:** `depotd`
- **Purpose:** Content-addressed immutable artifact store with per-page BLAKE3 sealing, sharing-domain isolation, authenticated provisional pin WAL, `ReopenDepotPins` recovery fence, and barrier-serialized mark/sweep collection (`STA.05`).
- **Layer:** services
- **Principal:** Service principal: `depotd` (zero network capability; isolated storage custodian).
- **Provided Interfaces:** `fos.depot@1` (`put`, `seal`, `publish_root`, `cancel_publish`, `reopen_pins`, `sweep`, `read_sealed`, `remove_root`) and CLI `depotd`.
- **Consumed Interfaces:** `fos-kernel-crypto`.
- **Grants:** `storage_volume(depot_root, rw)` (reason: persist fan-out sealed blobs, authenticated pin WAL, and root ledger), `sharing_domain(caller_scope, ro_rw)` (reason: isolate cross-domain artifact visibility), `pin_custodian(reopen_pins, fenced)` (reason: hold sweep barrier until live kernel pins reopen after restart).
- **Manifest Grants:** `storage_volume(depot_root, rw)`, `sharing_domain(caller_scope, ro_rw)`, `pin_custodian(reopen_pins, fenced)`
- **Effects:** R0 (`read_sealed`, digest checks), R1 (`put`, `seal`, `publish_root`, `cancel_publish`, `sweep` within caller/collector budget), R2 (`reopen_pins` restart recovery fence).
- **Payer:** Caller publication region budget for `put`/`publish_root`; collector maintenance budget for `sweep`.
- **Limits:** Bounded archive/layer sizes, bounded provisional pin WAL batches, monotonic collector generation fencing.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-22` (`src/lib.rs` — BLAKE3-verified sealed roots and tamper refusal before publication).
- **Refusal:** Fails closed on `DigestMismatch`, `StaleCollectorGeneration`, `SweepFenced`, `DomainDenied`, or bad archives without mutating reachable roots.
- **Cancellation:** Cancelled publications reclaim orphans while preserving independently rooted neighbors and fence late commits by publication ID.
- **Recovery:** Fan-out sealed object store + authenticated append-only pin WAL + durable root ledger; restart fences sweep until WAL replay and `ReopenDepotPins` complete under a fresh collector generation.
- **Evidence Class:** Static, Simulated, Hosted
- **Determinism:** Deterministic in `Simulated` mode; durable temp/sync/rename/dir-sync semantics in `Hosted` mode.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** External network fetching (routes via egress broker at G2+), OCI import, and native boot-order bring-up (`STA.12`/`STA.13`) remain outside G1.
