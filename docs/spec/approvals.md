# Warden Approvals Specification (`SEC.06`)

## Scope

- Work item: `SEC.06` (`fos-w7zqs`: `fos-2hpa`, `fos-x5o8`, `fos-qxau`)
- Decisions: `DEC-62`, `DEC-63` (cryptographically bound R2/R3 approval challenges with independent reviewers)
- First gate: `G2` (`plan §22`)

This specification defines the Warden R2/R3 approval broker
(`crates/services/hosted-plane/src/approvals.rs`), canonical challenge and compensation-summary
authentication, single-use presence-nonce replay refusal, and proposer/reviewer independence
checks.

## Objects and transitions

- `Effect`: what a request would do now. It has the method, the target and the details that decide
  the outcome. Its identity is the BLAKE3 digest of its canonical JSON.
- `ApprovalChallenge`: binds `(operation_id, proposer_id, effect_identity, target_summary,
  compensation_summary, presence_nonce, expires_at_ms)` into a BLAKE3 `canonical_digest`. The
  record in the log holds the effect as well.
- `ReviewerIdentity` / `ApprovalVote`: the reviewer's `principal_id`, the presented compensation
  summary and the signed challenge digest, and also `controller_chain` and `spawner_id`. The server
  reads the last two from the reviewer's session. A request that states them is refused.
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
- Where a vote comes from (`fos-9is0m.1`): people vote on a socket of their own, `oper.sock`, and
  `nerve.sock` refuses votes under every name. A vote is refused if the reviewer has the proposer's
  name, or if a session of the proposer started the reviewer's. It is also refused if both come from
  one process or one terminal: the log keeps with each session the process that introduced it, all
  processes above it that run on a terminal, and those terminals. The system gives the terminal of a
  closed window to a later one, so a terminal counts while one of these processes still runs. If the
  system cannot say this for one of the two, the vote is refused as well. Whoever started an agent
  may approve what it asks for.
- Who counts as a person (`fos-9is0m.1`): a command on a terminal, if no process above it is on
  another terminal and no agent works on this one. An agent works on a terminal if it introduced a
  session from there and starts its commands elsewhere. Everybody else is refused, whoever asked for
  the approval. The same rule holds for ending the session of somebody else on `oper.sock`, because
  its name is free afterwards, and for every report there, because it shows the work of everybody
  (`PERMISSION_DENIED`). These rules count a session until 24 hours after its end time, when no
  approval that it asked for can still be open. Introducing a session on `oper.sock` and ending it
  are open to every process. Such a session can hold its name for ten minutes. Its vote is refused, and so is the repetition of an
  earlier vote under its operation id, because the receipt tells where the log ends. The
  refusal says whether there is such a request and until when, as `approval.status` does for every
  agent, and whether the nonce, the digest and the text of the vote belong to it. None of these answers
  tells where the log ends (`meta.anchor` is `Unknown`, and the position of a session that begins or
  ends counts only what an agent of that name sees) or where it is damaged. A person who votes gets one number of the whole log, the position of their vote (`witness_seq`). A person is refused too under a program that opens a terminal of its own, such as `sudo`
  with `use_pty`, and where the system hides the processes of other users (`hidepid`).
- What that does not prove: every process of one user can open both sockets and read that user's
  files. An agent that wants to deceive can detach a process from its own terminal, open another one
  and vote from there. The check stops mistakes and ordinary agents. The posture therefore stays
  `COOPERATIVE_GATE`, and only the native system can give more.
- Restarts (`fos-zckc7.3`): a challenge, a vote and a use count once the log holds them, and never
  before. A new server reads the same approvals from the log. It judges every vote again, so a
  record that no version could have written stops the start and never becomes an approval. An older
  server could record a vote on a clock that was set back past the end of a challenge. Such a log
  opens, and the vote gives no right.
  Expiry is a stored time. No approval counts on a clock that was set back to before its challenge,
  and once any later record in the log proves a time after a challenge's end, that challenge
  has ended for good even if the clock steps back. Brand-new challenges issued after the clock
  returns still work at once, and re-issuing a challenge with an earlier time than before clears
  any prior votes.
- One effect (`fos-zckc7.3`): the use is recorded before the effect begins. If the server dies in
  between, the approval stays used and its outcome is `UNKNOWN`. The effect is not repeated. A
  service that does not stop when asked leaves the approval used as well.
- The log holds the whole challenge, with its nonce. `session.replay` answers with digests only, but
  `workspace.atlas` shows the receipt with the nonce, and so do the files of the profile. A nonce
  ties a vote to one request. It proves nothing about who votes.
- The record of a vote names who asked for it in `asked_by`. The summary in it is a text of that
  agent, so no view gives the reviewer as its author. Older records do not have the field, and there
  the author is `unknown`.
- One request, one state (`fos-9is0m.2`): the proposer names a method and its arguments, and the
  server works out the effect by a dry run. The server works it out again when the approval is used.
  Another effect is refused before anything is recorded, and the approval stays unused. The details
  are:
  - `workspace.promote`: `force`, the agent of the branch, and each file with its digest before and
    after. The effect names at most 50 files and says how many it left out. Its digest covers all of
    them. The effect also names each lease of another agent that `force` overrides. All of this is
    compared once more when the promotion has read the files.
  - `workspace.undo`: `force`, the edits to be undone (at most 50 named with `path`, `agent`, and
    `edit`, the count of omitted edits, and a digest of all), and each live lease of another agent
    that `force` overrides. Without `force`, a live lease of another agent on any target path
    refuses the effect with `LEASE_CONFLICT`. `force` also undoes a file that was changed outside
    of the plane after its edit, which is refused with `EXTERNAL_MODIFICATION_CONFLICT` otherwise.
    The effect does not name such a file.
  - `workspace.discard`: `branch`, `agent`, `base_tree_digest`, and `fork_id` (a BLAKE3 digest of the
    branch, agent, base tree digest, and fork operation ID — no raw Witness sequence number, so the
    proposer, operator, and execution share one exact effect text).
  - `config.commit`: the head of the settings, and each changed key with its value before and after.
  - `config.rollback`: the revision, the head of the settings, and each key that would change.
  - `service.stop`, `service.fault`, `service.restart` and `service.token`: the region and the
    generation of the running instance.
  - `lease.revoke`: `path`, `lease_id`, `fence_token` and `holder` of the live lease in `details`,
    omitting the lease's `reason` (`fos-rf41`), with the server-generated `lease_id` as `target` so
    free-text paths chosen by the holder never stand bare outside `details.path`. If the lease has
    ended or another lease stands on `path` by the time of the call, the call is refused and the
    approval ends nothing. A renewal of that same lease between the vote and the call does not save
    it, because `lease_id` and `fence_token` stay the same.
  - `workspace.budget.carve`: `agent`, `amount`, `cleanup_reserve`, and `final_turn_reserve`. An
    agent carves for itself without approval; carving for any other principal requires a person's
    approval bound to all four fields. The name `operator` on an agent socket grants no exception.
  - `secret.issue-ref`: its arguments, who sends them, and the session that the client has now
    (`fos-zckc7.19`). Another agent that gets the client's name later gets no reference.
  - `crash.seal-core`: the crash, the digest of its record and its component, who sends the call, and which sealed records it
    costs ([crash-reporting.md](crash-reporting.md)).
  - Other methods: their arguments and who sends them. A secret is replaced by `not shown`, so the
    approval does not bind its value.
- A caller cannot state the identity or the summary of an effect. A challenge in a log from before
  `fos-9is0m.2` has only such words. The log opens, and that approval cannot be used.
- Only the one who asked for an approval can use it (plan §22.5). Whoever approved it was told that
  name. For anybody else it stays unused: an operator gets `APPROVAL_EFFECT_MISMATCH`, and an agent
  the same `APPROVAL_REQUIRED` as for a name that nobody has used.
- Who needs one (`fos-zckc7.6`, plan §22.5): each method that is R2 or R3 says so in its definition
  in `nerve/`, and `nervec` refuses a definition that does not. The server checks this in one place,
  before the method runs. A request without the approval it needs gets `APPROVAL_REQUIRED`. Nothing
  has happened then, and the reply has the method and the arguments to ask with.
  - `approval(always)`: every call needs one. These are the changes to identities, settings and
    secrets, `crash.seal-core`, `crash.unlock-vault`, `workspace.epoch.advance` and
    `workspace.idem.compact`. Locking the crash vault needs none, because it only protects.
  - `approval(others)`: a call on what the caller owns needs none. An agent may promote, discard and
    undo its own work, revoke its own live lease, stop a service or judge a trial that it started,
    and read the live token of such a service. Revoking another agent's lease requires a person's
    vote for that exact lease and fence token. With `force` it needs an approval, because `force`
    overrides others. Reports with a `clearance` above `public` need one as well: a caller cannot
    clear itself.
  - `approval(vote)`: the vote itself. `approval(never)`: the method refuses everybody.
  - `session(…)`: the session is enough. `mail.send` is R2 and has this clause.
- `hosted-plane workspace-init` and `workspace-serve` need no approval: they start a profile and its
  server. No other command of `hosted-plane` changes a workspace. `vault-reseal` changes the
  passphrase of the vault ([secrets-broker.md](secrets-broker.md)). It needs no approval, because it
  runs without a server and asks for the old passphrase. Whoever can write the files of a profile can
  still change them without the server; that is the posture, not a permission.
- An approval comes back after a refusal only if no log grew. It stays used up when the logs cannot
  tell: for the three service calls, `secret.unlock`, `crash.unlock-vault` and `crash.open-harvest`.
- Structural safety (`C1`): `#![forbid(unsafe_code)]` and zero canary leakage in receipts or
  diagnostics.

## Failures

- `ApprovalError::ChallengeSummaryMismatch`: compensation summary or signed digest diverged from
  the issued challenge.
- `ApprovalError::StalePresenceReplay`: presence nonce unknown, mismatched, or already spent.
- `ApprovalError::DependentReviewerRefused`: reviewer is the proposer or controlled/spawned by
  the proposer, or comes from the same process or terminal, or no person was asked. The reply says
  what to do: approve in another terminal.
- `APPROVAL_REQUIRED`: the request needs an approval and names none, or names one that nobody has
  voted for yet. `fos` prints the three commands that lead to one. An agent that names an approval
  which somebody else asked for gets this refusal too, and it does not say that there is one.
- `OP_ID_CONFLICT`: a challenge under an operation id that is taken. It shows that somebody has used
  the id, so choose ids that nobody can guess.
- `WRONG_CHANNEL`: `approval.vote` on the agent sockets (`nerve.sock`/`mcp.sock`), or a method
  outside the operator socket's eleven methods (`approval.list`, `approval.status`,
  `approval.vote`, `atlas.query`, `atlas.rebuild`, `audit.cert.non-use`, `audit.cert.use`,
  `audit.checkpoint`, `plane.doctor`, `session.end`, `session.register`) on `oper.sock`.
- `TERMINAL_REQUIRED` and `NOT_DECIDED`, from the shell: nobody could be asked, or the answer was
  neither `approve` nor `deny`. The request stays open.
- `ApprovalError::ChallengeExpired` / `UnknownChallenge`.
- `APPROVAL_ALREADY_CONSUMED`: the reply and `approval.status` tell the one who asked, and an
  operator, which request used the approval and whether the log shows its effect (`COMMITTED`) or
  not (`UNKNOWN`).
- `APPROVAL_EFFECT_MISMATCH`: the approval is for another request, or its target changed since the
  vote. The reply has the method, the target and the identity of both effects, and no value that
  either would write. If somebody else asked for the approval, only an operator gets this
  refusal, and it names them in `asked_by`.

## Nerve interface

`fos approval challenge` and `fos approval vote` map onto `ApprovalBroker`. `fos approval vote
<operation> --reviewer <name>` shows the request on the terminal of whoever runs it and asks. It
writes control and direction characters of foreign texts as escapes. If the reply to a vote is lost,
it names `fos approval status <operation>`, whose `admitted_count` counts the approvals. A denial
shows nowhere; a second answer to the same request is refused (`STALE_PRESENCE_REPLAY`), so the
reviewer can safely answer again (`fos-ykkdu`). A challenge takes
`effect_method` and `effect_args`, the arguments of that method as the text of a JSON object.
`approval.status` states the effect, so a reviewer need not trust the words of the proposer. It
gives the nonce on `oper.sock` only. Of a request of somebody else an agent sees `operation_id`,
`admitted_count`, `ready_for_execution`, `consumed` and `expires_at_ms`, and the warning
`REQUEST_OF_ANOTHER` says that the rest is missing. `fos approval status <operation> --full` and
`fos approval list --full` ask on `oper.sock` and need a person at a terminal (`TERMINAL_REQUIRED`).
They show who asked, the whole effect and how to undo it, and the requests of everybody. `approval.list` returns active (unspent, unexpired, and not
predating `issued_at_ms`) requests in short form (`operation_id`, `proposer_id`, `effect_method`,
`effect_identity`, `expires_at_ms`, `admitted_count`, `ready_for_execution`, ordered by
`(expires_at_ms, operation_id)` and capped at 50 entries with `total` and `truncated`), separating
`waiting_for_decision` from `ready_to_use`; on `nerve.sock` a caller sees its own requests and only
`others_count` for other principals, while `oper.sock` returns all active requests. Every `fos` command takes `--require-approval <operation>`, and
every method that can ask takes `approval_op_id`. A dry run says in `needs_approval` whether the call
would be refused without one. Hosted verification is driven by `hosted-plane sec06 --profile <dir>` and `scripts/test_sec06_e2e.py`. The served calls
`approval.challenge`, `approval.vote`, `approval.list` and `approval.status` are tested across kills of the server by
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
