# Agent mail and enforced path leases

## Scope

This specification covers work item `AGT.06`, no design decision of its own (`DEC-69`), and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§23.7, §18.10).

* **Principal:** `maild` mailbox and thread store backed by Witness plus enforced object-handle path leases and resource build slots.
* **Supported increment:** Kernel-`Cx`-authenticated sender identity (forged sender claims refused), recipient-scoped durable inbox event cursors surviving drop, duplication, and pre-acknowledgement restart without loss or duplicate delivery, label propagation on tainted mail read, object-ID-backed path leases enforcing authority across path aliases/bind mounts, clearance-safe lease conflict errors omitting holder reason and redacting protected holder metadata, boot-generation lease invalidation across reboot, compensable R2 forced revoke returning a fence receipt without transferring ownership, and explicit hosted mediation-level reporting (`KernelEnforced`, `CooperativeGate`, `ObserveOnly`).
* **Exclusions:** External `mcp_agent_mail_rust` storage library linking (`UCR-32`) and cross-host mail federation (`AGT.16`).

## Objects and transitions

* **`Mailbox`, `D2AdmissionKey` & `MailEvent`:**
  * Owned by a principal with durable `acked_cursor: u64`, `taint_label: u8`, and contact policy (`Open`, `ContactsOnly`, `BlockAll`).
  * **Appendix D.2 admission boundary above the recipient cursor (`D2AdmissionKey`):** serializes admission by `(principal, session_id, idempotency_epoch, interface_major, method_id, mode, client_msg_key)` independently of `recipient_principal`. Within one scoped admission key, changing `recipient_principal`, `label`, or `body_hash` fails closed with `AdmissionConflict` (D.2 exit code `4`) and zero second enqueue. Distinguishes lost reply after possible dispatch (`UnknownOutcome`, exit code `11`, `wrote=unknown`, `retryable=false`, query by key without resend), accepted DB commit with deferred archive publication (`Pending`, exit code `12`), and terminal replay (`TerminalReplay`, exit code `0`, rechecking current caller disclosure rights and returning `TerminalReplayDisclosureWithheld`, exit code `5`, if authority narrowed). `Simulated` submissions never populate live mailbox state. Unresolved dispositions survive compaction; a bounded store refuses fresh admissions (`AdmissionStoreFull`, exit code `6`) before evicting required duplicate protection.
  * `send_mail(cx_principal, claimed_sender, recipient, client_msg_key, label, body_hash)`: routes through the D.2 admission boundary above the recipient cursor, rejects `claimed_sender != cx_principal` (`ForgedSenderDenied`, exit code `5`), and rejects key reuse across different recipients, labels, or payloads (`AdmissionConflict`, exit code `4`).
  * Each principal and session generation has its own retry window (§20.1). The simulator takes a requested, authenticated retirement cut. A pending publication or unknown outcome pins its entire epoch and every later epoch in that session. Other sessions can advance independently. Advance the inclusive watermark monotonically before discarding terminal or preview records. Refuse every submission in the retired prefix (4), including a key never seen before. A lookup there reports expiry, not absence. Reboot retains the fence. The simulation models the synchronized cut and gives no evidence of persistence on disk.
  * Store the full admission identity privately with each delivery so that distinct sessions and epochs can reuse a local key after compaction. The recipient sees its own sequence and the sender, without the sender's session credentials. A pending receipt requires the same disclosure check as a completed receipt. A revoked principal cannot look up a key, poll the inbox or acknowledge an event. Repair belongs to the service and never enqueues a second event.
  * `poll_inbox(recipient)` returns events strictly above `acked_cursor`; restarting after delivery before `ack_cursor(seq)` replays unacknowledged events from the durable cursor without re-delivering acknowledged events or losing unacknowledged ones.
* **`PathAliasTable` & `ObjectLease`:**
  * Resolves distinct path hashes (aliases, hardlinks, bind mounts) to canonical `object_id: u64`.
  * `acquire_lease(holder_principal, holder_clearance, path_hash, reason_hash, expiry)` checks actual `object_id` conflict regardless of alias path, minting `(boot_gen, lease_id, fence_token)`.
  * Contention returns `LeaseConflict` with `reason_omitted = true`, redacting `holder_principal` whenever `caller_clearance < holder_clearance`.
  * `validate_mutation(path_hash, presented_boot_gen, presented_token)` resolves `path_hash -> object_id` and enforces active lease token and `boot_gen` (`FOS-INV-18`).
  * `force_revoke_lease(object_id)` returns a fence receipt advancing `fence_token` without granting a live lease to the revoker.
  * `reboot()` increments `boot_gen`, invalidating every pre-reboot lease token and requiring fresh acquisition.
* **Hosted `lease.revoke(path, lease_id, approval_op_id)` (`fos-lvb12`):**
  * Declared beside `lease.release` in `nerve/plane.nerve` as an `R2` keyed method with `dry_run` and `approval(others)` (also served via the `force_release_file_reservation` compatibility alias).
  * A holder may revoke its own live lease without approval (leaving no revocation mark, like a release); revoking any other agent's lease requires a person's vote bound to that exact `(path, lease_id, fence_token, holder)` without disclosing any lease's `reason` (`fos-rf41`). If the lease has already ended or another lease stands on `path`, the call is refused and ends nothing. A renewal of that same lease between the vote and the call does not invalidate the approval because `lease_id` and `fence_token` are unchanged.
  * Writes `OpIntent("lease.revoke")` before `SessionEvent("lease.revoke")` (recording `holder`, `revoked_by`, and `approval_op_id`, never disguised as `lease.release`, and never carrying `leased_path`) and `OpCommit("lease.revoke")` carrying an `undo` statement explaining that the former holder may acquire a new lease if the path is free. After a crash between `SessionEvent("lease.revoke")` and `OpCommit`, `op.reconcile` reports `Committed` with the event sequence and receipt.
  * Afterwards the former holder is refused with `LEASE_REVOKED` (naming who revoked the lease and what to do next, omitting every `reason`) on `lease.renew`, `workspace.lease.renew`, `lease.release`, `workspace.lease.release`, `workspace.edit` (including with the old `fence_token`, even after taking a newer lease; any other wrong `fence_token` returns `STALE_FENCE`; a live covering lease of the caller beats an older revocation on `workspace.edit` and `workspace.promote` when no old token is presented), and `workspace.promote`. The revocation mark follows the holder's principal name. It outlives the session, while a lease ends at the latest with the session that took it or last renewed it. Others see in the log who ended which lease, and are told neither the approval (`approval_op_id`) nor any lease's `reason`; the writer's own records and operator views stay whole.
  * The next lease on the same path, below it, or above it mints a strictly higher `fence_token`, preserved across restart and Atlas rebuild. Both `hosted-plane` (`HostedAtlas`, `ApprovalBroker`, `WorkspaceProjection`) and `atlasd` (`atlasd::hosted::project`) refuse forged `lease.revoke` Witness events (unknown lease, `leased_path` present, wrong `lease_id`/`fence_token`/`holder`/`revoked_by`, or missing/expired/mismatched/reused approval).

## Invariants

* **`FOS-INV-18` (G1):** Every mutating operation on a leased object validates the active object lease's `(boot_gen, fence_token)` across all path aliases; reboot invalidates all prior tokens. Enforced by `MailLeaseRuntime` and checked by `verify_invariants`.
* **`FOS-INV-02` / `FOS-INV-38` (G1):** Message senders are strictly authenticated from `Cx` (never self-asserted); duplicate delivery never creates duplicate inbox events; conflict errors never expose holder reasons or out-of-clearance metadata.

## Failures

* **Forged sender (`ForgedSenderDenied`):** Any send where `claimed_sender != cx_principal` fails closed with zero event emission.
* **Lease held / alias conflict (`LeaseHeld(LeaseConflict)`):** Conflicting mutation or lease contention through an aliased path fails closed with reason omitted and out-of-clearance metadata redacted.
* **Stale token or post-reboot token (`StaleLeaseToken` / `StaleBootGeneration` / hosted `LEASE_REVOKED` / `STALE_FENCE`):** Old fence tokens, revoked leases, and pre-reboot leases fail closed until re-acquired under the current `boot_gen` (and hosted `LEASE_REVOKED` tells only the former holder who revoked it and what to do next, omitting `reason`).
* **Contact policy denial (`ContactBlocked`):** Messages violating recipient contact policy fail closed.

## Nerve interface

* **Caller:** Agent sessions via `fos mail.*` / `fos lease.*` and MCP compatibility aliases under delegated `Cx`.
* **Rights:** Authenticated `Cx` principal for mail; directory/object write capability for lease acquisition; R2 authority for forced revocation.
* **Effects:** R0 (`mail.inbox`, `lease.check`), R1 (`mail.send`, `mail.ack`, `lease.acquire`, `lease.release`), R2 (`lease.revoke`).
* **Evidence:** Structured per-case records logging `boot_gen`, `mediation_level`, `acked_cursor`, `delivered_events`, `forged_sender_refused`, `alias_mutation_refused`, and `conflict_reason_omitted` with sensitive reasons and payloads redacted.

## Lab scenarios

Executed via `fos-nucleus-region agt06` and orchestrated by `scripts/test_agt06_e2e.py` (`Simulated` embedding):

* **`fos-fz7l`:** Resolve a second path alias to the same leased object and verify conflicting mutations check actual object authority while the holder's valid token succeeds.
* **`fos-iucp`:** Restart after message delivery before acknowledgement, resume from the recipient cursor without duplicates, advance `boot_gen` on reboot, and require fresh lease authority.
* **`fos-rf41`:** Contend for a lease across clearances; verify the conflict omits the holder's reason and redacts protected holder metadata, and verify forced revoke returns a fence receipt without granting a live lease.
* **`fos-s37n`:** Supply a forged sender ID and duplicate a valid delivery; verify authenticated attribution, exact single recipient event, and taint-label propagation on read.
* **`fos-3a9uy`:** Deliver the same local key in two epochs, compact and reboot. Try the old epoch with the original and a new key, and the same key in a fresh epoch. Keep one publication pending while another session retires. Narrow disclosure rights before repair and revoke access before polling. Inject allocation failure before publication and a duplicate event with a valid local key in a different epoch. Require no partial admission and detection of the duplicate.
* **`fos-808v`:** Integrated E2E reconciliation joining all four unit rows, hosted mediation-level reporting, and clean-fixture replay.

### Isolated storage producer

For `fos-qqotc`, run `python3 -IB scripts/test_agt06_e2e.py --producer CHECKOUT`
against the observed `mcp_agent_mail_rust` revision in `constellation.lock`.
Use its default storage features, the locked dependencies and the embedded
mailbox test's disposable store on a Linux RCH worker. Match the source
receipt to the exported Git tree. Require a successful parent, ten child
phases and the visibility and wrong-owner controls.

Match each observation to the process that produced it. At expiry and
one microsecond later, replay of the old grant must return its historical
receipt without republishing or restoring the old owner. After restart
and private salvage the changed message must conflict. At the retention
deadline the original and salvaged stores still recognize the message.
One microsecond later both issue a fresh ID. Recovery from the public
archive alone has no private retry record and already accepts a fresh
message. A fresh ID must differ from both messages in the history.

This Hosted probe records producer behavior only. The C dependency census,
admission of the actual maild workload and the later AGT.10 transcript
consumer each require separate evidence.

UCR-32 has a second, independent producer. Run
`python3 -IB scripts/test_agt06_e2e.py --transcript-producer ../coding_agent_session_search`
to check its public transcript decoder at the observed revision with
default features disabled. Require the three in-memory acceptance tests
for caller ownership and duplicate records, provider changes and gaps
across chunk boundaries, and version and byte-coordinate validation.
The fixture contains synthetic records and never opens a live index.
This observation is due separately at G3. It cannot satisfy a mail
assertion, admit any dependency to the OS or qualify memoryd.

## Open questions

* **Owner (`UCR-32`):** Library-form reuse of `mcp_agent_mail_rust`'s storage backend is tracked under `UCR-32`; G1 enforces the exact cursor, authentication, object-handle lease, and clearance-safe conflict semantics in `fos-nucleus-region`.
