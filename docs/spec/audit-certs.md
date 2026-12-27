# Audit, Certificates, and Explanations Specification (`SEC.11`)

## Scope

- Work item: `SEC.11` (`fos-hvqp0`: `fos-apl0`, `fos-udx2`, `fos-9rk0`)
- Decision: `DEC-15` (Witness-backed verifiable audit proofs)
- First gate: `G3` (`plan §21`, `§33`)

This specification defines Witness-backed use certificates, non-use certificates, Merkle
inclusion and scoped-completeness verification, delegated-handle closure tracking, and
anti-vacuity verifier controls (`crates/services/hosted-plane/src/audit.rs`).

## Objects and transitions

- `AuditWitness` / `AuditRecord`: direct and delegated effects (`ReadSubtree`, `WriteSubtree`,
  `SendNetwork`, `DelegateHandle`, `RetireHandle`). The hosted plane keeps no second log of them. It
  derives them from the Witness log, on opening and after each record, so a restart finds the same.
- `AuditCheckpoint`: commits `[start_seq..=end_seq]`, the BLAKE3 `merkle_root`, the
  authenticated `scope_counts` per principal closure (direct + transitive delegated handles),
  `known_retired_handles`, the coverage and the gaps.
- Coverage: the places whose changes the server always records before or together with the change.
  These are `/workspace`, `/forks`, `/config` and `/mail`. Network sends are not covered, because the
  hosted plane sees only those that a caller reports with `audit.record`.
- Gap: a time or place that the records do not explain, with the reason. There are two kinds:
  `no_recorded_outcome` (a change began and the log does not say how it ended) and
  `record_without_a_rule` (this version of the server does not know what a record changed).
- `UseCertificate` / `NonUseCertificate`: scoped receipt bundles carrying Merkle inclusion
  proofs verified into a 3-way `CertificateVerdict` (`Verified`, `Refuted`, `Withheld`).

## Rules of the hosted plane (`fos-hvqp0.1`)

- `said` in `src/audit.rs` has one rule for each kind of Witness record. It names the principal and the
  places that the record changed. A test takes every record name out of the sources and fails if one has no
  rule. A record without a rule makes every later non-use certificate `Withheld`.
- Verdicts on non-use are decided in this order. A record that touches the subtree refutes. A subtree
  outside the coverage is withheld (`place_not_recorded`). A gap that overlaps it is withheld with the
  reason of the gap. Only then is the certificate `Verified`.
- A promotion counts for the caller and for everyone who worked on that branch. A swarm agent counts as a
  delegate of the caller who started it.
- `/depot` and `/services` are never `Verified`. Publications and ended services are recorded after they
  happen, so a crash can hide one. A record of one still refutes.
- Paths are compared without their case, because the disk of a Mac takes `A` and `a` for one file. An
  absolute path below the workspace of the server means the same file as its `/workspace` name.
- A service is named by the digest of its token. No record or reply holds the token itself.
- Mail is scoped to the `(principal, session_id)` that admitted it. Socket callers see only mail
  admitted under their own session in `audit.checkpoint`, `audit.cert.use`, `audit.cert.non-use`,
  and `audit.record`, and carry an explicit `/mail` scope gap (`mail_not_visible_across_sessions`)
  so `/mail` non-use is withheld rather than inferred from redaction (`plan §22.12`). The local
  profile owner retains the full log.
- Every reply says what it covers under `covers`: no reads, and no changes made past this server.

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
  checkpoint.start_seq`), unknown principal scope, missing retired handle in reconstructed
  handle closure, a place outside the coverage, or a gap.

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

- `fos-hvqp0.1`: a certificate after each kind of change, before and after a restart
  (`fos_hvqp0_1_*` in `src/bus.rs` and `src/audit.rs`). `certificates_across_kills` in
  `scripts/test_hst02_e2e.py` kills the server as soon as an edit is in the log and compares each
  certificate with the file on the disk.

## Open questions

- Reads are not recorded, so no certificate can say that a file was not read. That needs mediated reads.
- Full native kernel-emitted Witness traces for live zones stay gated on `GFT.01` / `SEC.01`
  native integration (default: verify the exact Merkle/completeness/non-use certificate format
  and verifier under `Hosted` and `Simulated` first).
