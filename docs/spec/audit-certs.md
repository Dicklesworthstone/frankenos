# Audit, Certificates, and Explanations Specification (`SEC.11`)

## Scope

- Work item: `SEC.11` (`fos-hvqp0`: `fos-apl0`, `fos-udx2`, `fos-9rk0`)
- Decision: `DEC-15` (Witness-backed verifiable audit proofs)
- First gate: `G3` (`plan §21`, `§33`)

This specification defines Witness-backed use certificates, non-use certificates, Merkle
inclusion and scoped-completeness verification, delegated-handle closure tracking, and
anti-vacuity verifier controls (`crates/services/hosted-plane/src/audit.rs`).

## Objects and transitions

- `AuditWitness` / `AuditRecord`: append-only effect log recording direct and delegated
  capability effects (`ReadSubtree`, `WriteSubtree`, `SendNetwork`, `DelegateHandle`,
  `RetireHandle`), persisting to disk and rebuilding cleanly from scratch.
- `AuditCheckpoint`: commits `[start_seq..=end_seq]`, the BLAKE3 `merkle_root`, the
  authenticated `scope_counts` per principal closure (direct + transitive delegated handles),
  and `known_retired_handles`.
- `UseCertificate` / `NonUseCertificate`: scoped receipt bundles carrying Merkle inclusion
  proofs verified into a 3-way `CertificateVerdict` (`Verified`, `Refuted`, `Withheld`).

## Invariants

- Inclusion AND completeness (`fos-apl0`): omitting even one delegated effect from an
  otherwise valid `UseCertificate` fails completeness against `checkpoint.scope_counts` even
  when every remaining receipt's Merkle inclusion proof verifies.
- Non-use across checkpoint and rebuild (`fos-udx2`): an allowed-but-unused protected subtree
  verifies cleanly before and after Witness persistence and full rebuild; any seeded hidden
  effect (including through a delegated handle) returns `Refuted`.
- Gap withholding (`fos-udx2`): omitting a retired handle or truncating history returns
  `Withheld` rather than issuing a false certificate.
- Non-vacuity (`plan §33`): an always-refusing verifier (`AlwaysRefuseVerifier`) fails against
  clean control certificates.
- Structural safety (`C1`): `#![forbid(unsafe_code)]`.

## Failures

- `CertificateVerdict::Refuted`: Merkle proof mismatch, scope/root mismatch, incomplete scoped
  receipt set, unauthorized network sink, or observed direct/delegated access to the protected
  subtree.
- `CertificateVerdict::Withheld`: truncated Witness history (`observed_history_start >
  checkpoint.start_seq`), unknown principal scope, or missing retired handle in reconstructed
  handle closure.

## Nerve interface

`fos audit use-cert`, `fos audit non-use-cert`, and `fos audit verify` map onto the
`WitnessAuditVerifier` checks and return typed Appendix D envelopes. Hosted execution is driven
by `hosted-plane sec11 --profile <dir>`.

## Lab scenarios

- `fos-apl0`: verify a clean `UseCertificate` over direct + delegated sends inside named sinks,
  then omit one delegated send receipt and verify every remaining Merkle proof passes while
  completeness fails closed.
- `fos-udx2`: verify clean non-use across checkpoint + rebuild, withhold on omitted retired
  handle or truncated history, refute on seeded hidden delegated access, and reject
  `AlwaysRefuseVerifier`.

## Open questions

- Full native kernel-emitted Witness traces for live zones stay gated on `GFT.01` / `SEC.01`
  native integration (default: verify the exact Merkle/completeness/non-use certificate format
  and verifier under `Hosted` and `Simulated` first).
