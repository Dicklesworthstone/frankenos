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
- Gap: a time or place that the records do not explain, with the reason. Gaps come from an
  unfinished change (`no_recorded_outcome`), a record without a rule (`record_without_a_rule` or
  `hidden_record_without_a_rule`), any unsettled or non-writable store (`log_end_unsettled`,
  `secrets_log_unsettled`, `secrets_custody_unsettled`, `identity_log_unsettled`,
  `depot_unsettled`, `atlas_view_unsaved`, `zones_unsettled`, `crashes_unsettled`,
  `secrets_refusals_unrecorded`, `identity_refusals_unrecorded`), or visibility withholding
  (`mail_not_visible_across_sessions`, `swarm_run_not_visible_to_this_caller`).
- `UseCertificate` / `NonUseCertificate`: scoped receipt bundles carrying Merkle inclusion
  proofs and the `checkpoint_digest` of the checkpoint they were built against, verified into a
  3-way `CertificateVerdict` (`Verified`, `Refuted`, `Withheld`). A verdict speaks about the moment
  of its checkpoint and not about now.

## Rules of the hosted plane (`fos-hvqp0.1`)

- `said` in `src/audit.rs` has one rule for each kind of Witness record. It names the principal and the
  places that the record changed. A test takes every record name out of the sources and fails if one has no
  rule. A record without a rule makes every later non-use certificate `Withheld`.
- Verdicts on non-use are decided in this order. A record that touches the subtree refutes. A subtree
  outside the coverage is withheld (`place_not_recorded`). A gap that overlaps it is withheld with the
  reason of the gap. Only then is the certificate `Verified`.
- Verdicts on use (`verify_use`) follow the same priority: proof, root, window, completeness, and
  visible unauthorized-sink refutations run before withholding checks, except that on truncated
  history (`checkpoint.start_seq > 1`) only checks that no earlier record can explain refute
  (tampered checkpoint digest, invalid window, receipt outside the window or failing its proof,
  or a proven unauthorized send/touch by a principal in the certificate's closure), while a
  different window, a principal outside the reconstructed closure, or a missing receipt withholds
  as `truncated_history`. Both `verify_use` and `verify_non_use` apply that same rule. After all
  refutations, a mismatched `checkpoint_digest` withholds as `other_checkpoint`. In `verify_use`,
  uncovered network sends and any gap that has no principal or whose principal is in the
  certificate's closure withhold regardless of subtree, while a gap of a named other principal
  does not.
- A promotion counts for the caller and for everyone who worked on that branch. A swarm agent counts as a
  delegate of the caller who started it.
- `/depot` and `/services` are never `Verified`. Publications and ended services are recorded after they
  happen, so a crash can hide one. A record of one still refutes.
- Paths are compared without their case, because the disk of a Mac takes `A` and `a` for one file. An
  absolute path below the workspace of the server means the same file as its `/workspace` name.
- A service is named by the digest of its token. No record or reply holds the token itself.
- Mail is scoped to the `(principal, session_id)` that admitted it. Non-operator socket callers see
  only mail admitted under their own session in `audit.checkpoint`, `audit.cert.use`,
  `audit.cert.non-use`, and `audit.record`, and carry an explicit `/mail` scope gap
  (`mail_not_visible_across_sessions`) so `/mail` non-use is withheld rather than inferred from
  redaction (`plan §22.12`). Operators on `oper.sock` (`audit.checkpoint`, `audit.cert.use`,
  `audit.cert.non-use`, invoked from `fos` with `--full` at a terminal) and the local profile owner
  retain the full log.
- For a non-operator caller, `audit.checkpoint` shows only unattributed gaps and gaps for the
  caller and its delegates, and limits `scope_counts` to those same principals. Omitting other
  principals from both `gaps` and `scope_counts` stops a checkpoint from revealing another
  principal's hidden swarm run and ensures it can never certify a principal whose gaps were
  omitted. An operator keeps every principal and gap in the checkpoint and its `ckpt-v3` digest.
- In `audit.cert.use` and `audit.cert.non-use`, when a non-operator asks about a principal outside
  its own delegation closure, `Refuted` stands (because it rests on records the caller may read),
  while every other outcome — including `Verified` and an unknown principal — becomes `Withheld`
  with the constant reason `work_of_others_can_be_hidden`. That prevents inferring non-use from
  redaction or probing whether another principal exists or started a hidden run (`plan §22.12`,
  Appendix D.4). Operators, the caller itself, and principals in the caller's delegation closure
  keep full certificate verdicts; if the caller delegated to another principal whose swarm run is
  hidden, that gap stays in the caller's checkpoint and withholds the caller's own non-use
  certificate.
- Gap reasons carrying a Witness position (`no_recorded_outcome:witness_seq=N`,
  `record_without_a_rule:witness_seq=N`) use the caller's dense visible position for non-operators,
  or omit `:witness_seq=N` when the record itself is hidden, before the checkpoint digest is
  computed. That prevents hidden records earlier in the log from shifting gap text, verdict reasons,
  or checkpoint digests seen by a non-operator. Operators keep raw log positions and the raw
  checkpoint digest.
- A certificate speaks of **acknowledged** records. A trailing unfinished line cut off after a
  crash (`log.cut`) was never acknowledged ([witness.md](witness.md)) and is not a gap. While any
  store in the plane's `not_writable` list refuses writes (or `secrets-witness.log` /
  `identity-witness.log` has unrecorded refusals), `audit.checkpoint` carries an unattributed gap
  over the subtree that store speaks about (`/workspace/zones` for `zones`, `/crashes` for
  `crashes`, `/` for `witness.log`, `secrets-witness.log`, `secrets-custody.sealed`,
  `identity-witness.log`, `depot`, and `atlas.view`), and no certificate touching that subtree is
  `Verified`: any non-refuted certificate over a covered place is `Withheld` with that gap's
  constant reason (or `work_of_others_can_be_hidden` for a non-operator asking about a foreign
  principal). While `witness.log` itself is unsettled, responses also carry `Unknown` in
  `meta.anchor` instead of a concrete `w1_` or `m1_` anchor ([anchors-restore.md](anchors-restore.md)).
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
- `CertificateVerdict::Withheld`: truncated Witness history (`checkpoint.start_seq > 1` or
  `observed_history_start != checkpoint.start_seq`, for both use and non-use certificates, checked
  after refutations that no earlier record can explain), checkpoint mismatch (`other_checkpoint`),
  unknown principal scope, missing retired handle in reconstructed handle closure, a place outside
  the coverage, an unsettled store touching the question (`log_end_unsettled`, `zones_unsettled`,
  `crashes_unsettled`, etc.), or any other relevant gap in the principal closure.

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
