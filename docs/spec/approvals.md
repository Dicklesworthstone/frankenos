# Warden Approvals Specification (`SEC.06`)

## Scope

- Work item: `SEC.06` (`fos-w7zqs`: `fos-2hpa`, `fos-x5o8`, `fos-qxau`)
- Decision: `DEC-18` (cryptographically bound R2/R3 approval challenges with independent reviewers)
- First gate: `G2` (`plan §22`)

This specification defines the Warden R2/R3 approval broker
(`crates/services/hosted-plane/src/approvals.rs`), canonical challenge and compensation-summary
authentication, single-use presence-nonce replay refusal, and proposer/reviewer independence
checks.

## Objects and transitions

- `ApprovalChallenge`: binds `(operation_id, proposer_id, effect_identity, target_summary,
  compensation_summary, presence_nonce, expires_at_ms)` into a BLAKE3 `canonical_digest`.
- `ReviewerIdentity` / `ApprovalVote`: carries reviewer `principal_id`, `controller_chain`,
  `spawner_id`, presented compensation summary, and signed challenge digest.
- `ApprovalBroker`: tracks active challenges, spent presence nonces, admitted votes, and
  registered neutral spawners.

## Invariants

- Canonical summary authentication (`fos-2hpa`): altering `compensation_summary` after challenge
  issuance rejects the vote even when `operation_id` is unchanged.
- Presence replay protection (`fos-x5o8`): stale or previously spent presence nonces fail closed
  without increasing admitted vote count.
- Reviewer independence (`fos-x5o8`): proposer self-review and reviewers controlled or directly
  spawned by the proposer are refused; an independent reviewer sharing only a registered neutral
  spawner is admitted.
- Structural safety (`C1`): `#![forbid(unsafe_code)]` and zero canary leakage in receipts or
  diagnostics.

## Failures

- `ApprovalError::ChallengeSummaryMismatch`: compensation summary or signed digest diverged from
  the issued challenge.
- `ApprovalError::StalePresenceReplay`: presence nonce unknown, mismatched, or already spent.
- `ApprovalError::DependentReviewerRefused`: reviewer is the proposer or controlled/spawned by
  the proposer.
- `ApprovalError::ChallengeExpired` / `UnknownChallenge`.

## Nerve interface

`fos approve challenge` and `fos approve vote` map onto `ApprovalBroker`. Hosted verification is
driven by `hosted-plane sec06 --profile <dir>` and `scripts/test_sec06_e2e.py`.

## Lab scenarios

- `fos-2hpa`: issue an R3 challenge, mutate the compensation summary while keeping
  `operation_id` identical, and verify rejection with zero admitted votes.
- `fos-x5o8`: reject a proposer-controlled reviewer and a stale presence nonce, admit an
  independent reviewer sharing only a neutral spawner (`init.supervisor`), and reject replaying
  the spent vote.

## Open questions

- Hardware FIDO2/WebAuthn presence assertions and push notification adapters stay staged behind
  `REL.09` operator readiness (default: prove canonical challenge binding, replay refusal, and
  reviewer-independence enforcement in `hosted-plane` first).
