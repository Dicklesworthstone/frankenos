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
- `ApprovalBroker`: tracks active challenges, spent presence nonces, admitted votes, used
  approvals, and registered neutral spawners. In the hosted plane it is a view of the Witness log.
- `Spend`: the request that used an approval up, with its method, its target and the number of its
  record.

An approval goes from pending to ready to used. In the log these are the records
`approval.challenge`, `approval.vote` and `approval.spend`. `approval.return` makes a used approval
ready again. It is written only if the effect was refused and the log shows that it never began.

## Invariants

- Canonical summary authentication (`fos-2hpa`): altering `compensation_summary` after challenge
  issuance rejects the vote even when `operation_id` is unchanged.
- Presence replay protection (`fos-x5o8`): stale or previously spent presence nonces fail closed
  without increasing admitted vote count.
- Reviewer independence (`fos-x5o8`): proposer self-review and reviewers controlled or directly
  spawned by the proposer are refused; an independent reviewer sharing only a registered neutral
  spawner is admitted.
- Restarts (`fos-zckc7.3`): a challenge, a vote and a use count once the log holds them, and never
  before. A new server reads the same approvals from the log. It judges every vote again, so a
  record that this broker would not have written stops the start and never becomes an approval.
  Expiry is a stored time. No approval counts on a clock that was set back to before its challenge.
- One effect (`fos-zckc7.3`): the use is recorded before the effect begins. If the server dies in
  between, the approval stays used and its outcome is `UNKNOWN`. The effect is not repeated. A
  service that does not stop when asked leaves the approval used as well.
- The log holds the whole challenge, with its nonce. `session.replay` answers with digests only, but
  anyone who can read the profile's files can read a pending challenge.
- An approval names its effect only in text that the reviewer reads. The broker does not yet compare
  it with the request that uses the approval.
- Structural safety (`C1`): `#![forbid(unsafe_code)]` and zero canary leakage in receipts or
  diagnostics.

## Failures

- `ApprovalError::ChallengeSummaryMismatch`: compensation summary or signed digest diverged from
  the issued challenge.
- `ApprovalError::StalePresenceReplay`: presence nonce unknown, mismatched, or already spent.
- `ApprovalError::DependentReviewerRefused`: reviewer is the proposer or controlled/spawned by
  the proposer.
- `ApprovalError::ChallengeExpired` / `UnknownChallenge`.
- `APPROVAL_ALREADY_CONSUMED`: the reply and `approval.status` say which request used the approval
  and whether the log shows its effect (`COMMITTED`) or not (`UNKNOWN`).

## Nerve interface

`fos approve challenge` and `fos approve vote` map onto `ApprovalBroker`. Hosted verification is
driven by `hosted-plane sec06 --profile <dir>` and `scripts/test_sec06_e2e.py`. The served calls
`approval.challenge`, `approval.vote` and `approval.status` are tested across kills of the server by
`scripts/test_hst02_e2e.py`.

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
