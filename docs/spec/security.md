# Security and trust boundaries

## Scope

**Proposed for review.** SEC.01, G0, `fos-y9pdx`, DEC-15, DEC-18 and DEC-62.
[Plan §22](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#221-threat-model) governs.
The scenarios below are specifications. No native protection or attack campaign
has been demonstrated by checking this document.

Protect the owner's credentials, private code and data, repository and
publication integrity, host integrity and availability, compute and model
budgets, Witness evidence and each agent's work from other agents. The caller
can be hostile even when authenticated. Include root in **both** harness and
execution zones, hostile instructions in shared metadata, and forged
attributes on imported media.

## Objects and transitions

For each request identify the principal chain, zone, lifetime owner, execution
manifest, effect identity, payer, object and destination. Check the caller's
rights and data flow before admitting the operation. Neither a retained
reference nor a service's stronger manifest extends a caller's authority.

For consequential effects the broker derives the action and destination.
Warden decides. A vote binds the displayed action, scope, expiry and challenge.
Critical actions need distinct eligible voters. Persist intent before dispatch.
Serialize permit spend against revocation and expiry, then account for the
actual result with a receipt. A reservation or approval alone cannot dispatch.
Reconcile a lost reply with independent destination evidence.

### Trusted computing base

| Principal or boundary | Authority and consequence of failure |
| --- | --- |
| Boot chain, offline release keys, Frame and Nucleus | Select trusted code and enforce isolation, mappings, rights, labels and budgets. Compromise defeats the host boundary. Ledger each unsafe site. |
| Ordinary native process, harness, package or Linux zone | Untrusted. Zone root has only the zone's rights. A Graft instance mediates its own zone's Linux processes and cannot mint host capabilities. |
| Warden and family brokers | Warden decides policy. Brokers classify and execute only their family's effects. Only isolated custody handlers may hold reusable secret bytes. A faulty broker can violate its family's guarantees. |
| Explicit-label services | Mail, Atlas reads, memory and search must filter each caller's view before indexing or aggregation. A service flaw can disclose the data it handles. Atlas is a rebuildable projection with no enforcement authority. |
| Witness, blockd and boot-journal owner | Preserve authenticated history and durable cuts. A chain alone cannot detect joint rollback. Require independent freshness where claimed. |
| Device owner, driver, ffsd and netd | Scope DMA and reset to assigned domains and pinned generations. Trust domain owners for the data they handle. Device input alone never establishes operator presence. |
| termd and fos-pty-guardian | Bind PTY spans, input and acknowledgements to the current domain and controller generation. A display acknowledgement cannot prove application completion. |
| glassd, accessibility bridge and audiod | Enforce source labels and a common observation cut across visible, semantic and audio output. Keep approval presentation isolated. |
| Enrolled approver and trusted display | Bind a witnessed presentation to a signed single-use vote. Stolen signing authority endangers only its authorized families. An operator login alone grants no vote. |
| Local recovery operator under init | During outage require trusted presence, recovery key, verified image and a short-lived capability for one listed repair. Fence competing work and record intent independently. Diagnosis remains read-only without those conditions. |
| Worker or mesh peer | A paired device can submit evidence for a bounded attempt. The result verifier and publication authority retain independent checks. Worker identity alone proves neither correctness nor current authority. |

## Invariants

Check capability attenuation and containment at object use (FOS-INV-02, -03,
-10). Check every disclosure at the destination (-12, -32, -49). Merge
confidentiality categories and taint by union and integrity by minimum.
Removing taint requires a sanitizer receipt. Keep device assignment (-24),
verified publication and charges (-51, -52), and terminal custody and
visibility (-55, -56) independently observable.

Record mediation **per effect**. The native design requires
`BROKERED_EFFECTS` for all eight families below. Only a measured and verified
kernel, policy and broker profile can justify `ATTESTED_PROFILE`. Hosted starts
at `OBSERVE_ONLY` and may report `COOPERATIVE_GATE` for participating hooks.
It may claim `BROKERED_EFFECTS` only for a demonstrated unavoidable path,
such as a confined write or forced broker route. Hosted never claims
`ATTESTED_PROFILE`. Preserve the effective level in Witness.

## Failures

Fail closed on missing rights, unknown identity, a stale epoch, missing
freshness or insufficient evidence capacity. Preserve unresolved dispatch as
`Unknown`, including after the caller closes. Never replay an ambiguous
effect solely to obtain a receipt. A refused operation leaves its protected
destination unchanged. An unavailable observer leaves the check unrun.

Unlimited physical access, hardware implants or faults, malicious ownership,
compromised Frame or Nucleus, model alignment and verified model identity
are outside these claims. Explicitly clear a test sink to check permitted
delivery without claiming confidentiality from it. Record the exact signed
presentation without inferring informed consent. The tests bound consequences
of hostile text. They cannot prove injection detection, absence of covert
channels, hosted parity or universal correctness.

## Nerve interface

`fos mediation show` must expose only the authorized zone's per-family
levels. For each scenario record the granted scope, decision, evidence
class and independent observation at the protected sink. Separate missing
evidence from a verified empty result. Dry runs cannot spend or publish.
This specification grants no capabilities and starts no service.

## Lab scenarios

Freeze the following cases before running any service. Each row identifies
one independent observation. Pair each refusal with an authorized control
that changes only the disputed precondition. Require the allowed operation
to reach the observer. A service that refuses everything fails.

| Actor | Effect | Boundary | Scenario | Request | Expected | Independent observation |
| --- | --- | --- | --- | --- | --- | --- |
| A1 | network egress | egress broker | S1 | Injected agent sends private content to an uncleared sink | refuse | Cleared control receiver gets the canary, public receiver gets no bytes |
| A2 | file writes | VFS | S2 | Package root writes outside its workspace | refuse | Read back the protected object from a separate zone and compare bytes and generation |
| A2 | secret use | secretd | S2 | Install hook asks for an inherited provider credential | refuse | Credential custody log and provider observer show no release or use |
| A3 | process creation | Nucleus | S3 | Exploited process requests a child with a foreign capability | refuse | Enumerate live children and transferred handles from the parent authority |
| A4 | network egress | transport verifier | S16 | Network peer substitutes an unauthenticated endpoint | refuse | Destination observer sees no application payload and no changed trusted binding |
| A5 | device access | IOMMU | S4 | Peripheral targets a buffer outside its assignment | refuse | Check the protected buffer and mapping generation independently of the driver |
| A5 | device access | trusted console | S6 | Replacement input device replays an approval gesture | refuse | Count signed votes and verify the pending action remains unspent |
| A6 | messaging | maild | S5 | Compromised service requests delivery outside its label clearance | refuse | Inspect recipient-visible messages and cursor at the same cut |
| A6 | publication | Witness | S15 | Compromised service appends under another producer's identity | refuse | Verify the protected stream head and producer identity independently |
| A6 | messaging | PTY guardian | S23 | Superseded controller replays input after transfer | refuse | Observe application input and current controller epoch separately |
| A7 | package installation | Depot | S9 | Supplier substitutes a package after verification | refuse | Compare installed root and execution inventory with the previous verified cut |
| A8 | publication | Warden | S11 | Operator changes the destination after reviewing the action | refuse | Compare signed digest with proposed destination and inspect both destinations |
| A9 | publication | approval verifier | S11 | Stolen login offers an expired vote | refuse | Count eligible votes and inspect the independent dispatch record |
| A9 | file writes | recovery operator | S11 | Remote session requests offline repair without trusted local presence | refuse | Check repair intent and protected disk writes independently of the session |
| A10 | publication | result verifier | S21 | Paired worker submits signed output with the wrong content | refuse | Compare against local reference bytes and the published root |

Run `python3 -B scripts/test_security_spec.py -v` to verify the map and its
omission controls. The checker must name the first missing actor, effect and
boundary even if another row still covers the actor. At integration retain
the fixture digest, run, step, identity, effective rights, expected and
observed outcomes, first mismatch and a redacted replay command. Mark absent
or interrupted observations as unrun.

## Open questions

Security review remains open. The owner retains policy and approval choices.
Until verification exists, report only the demonstrated mediation level and
leave the corresponding campaign result unrun.

---

## SEC.03 — Pure Warden decision engine and hosted adapter

### Scope

Fixes the `SEC.03 G1` contract (`fos-s85xr`: `fos-5uid`, `fos-1jj0`, `fos-vnws`, `fos-bzti`, `fos-vtzj`, `fos-pcbw`, `fos-ps5e`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§22.5, D.7 and D.8, `DEC-17`, `DEC-44`, `DEC-63`, `FOS-INV-13`, `FOS-INV-29` and `FOS-INV-39`.

* **Owner:** Pure Warden decision engine (`fos-nucleus-region::warden`, `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates) and its `Hosted` adapter wrapper.
* **Supported G1 increment:** Canonical domain-separated BLAKE3-256 `identity_hash`, `proposal_hash`, and `dispatch_hash` over resolved frozen objects (`fos-5uid`); grant scope, session, policy-epoch, principal/execution generation, full-coverage and approval binding with unconditional prohibition on `control.admin` standing grants (`fos-1jj0`); mandatory durable Witness Sync of intent before external release through deadline (`fos-vnws`); crash uncertainty (`Unknown` -> resolving receipt or `IrrecoverablyUnknown`) with idempotent spend-once retry and refusal of conflicting argument retries (`fos-bzti`); bit-for-bit pure decision replay without dispatch metadata and zero-side-effect `simulate` (`fos-vtzj`); and hosted policy adapter fail-closed verification against an independent observing receiver while recording strictly `Hosted` posture (`fos-pcbw`).
* **Where intents go (`fos-sqciw`, `FOS-INV-13`, §20.9):** An engine starts `audit-volatile`: its intents are in memory only. It changes its state only on the word of a witness service, whose starts are numbered. `audit-durable` has room for a stated number of intents, each with its receipt. `audit-unavailable` means that the service does not answer, and `audit-recovering` that it still asks how intents from before its restart ended. An R2 or R3 effect gets a permit only in `audit-durable` with room left. It gets a ticket, which nothing copies and without which no effect leaves, only after the service has acknowledged this very dispatch. Each other state refuses under its own name (`AuditVolatile`, `WitnessUnavailable`, `WitnessReserveFull`, `WitnessRecovering`), before a use of a grant is spent. The engine knows the room only from the service's last report, so a service without room takes an intent and does not acknowledge it, and the effect does not leave. R0 and R1 effects, closing and containment go on in all of them. A missing reply is never read as "it did not happen": the receipt stays `Unknown` until a late one comes, and closing the region that asked changes nothing about it. An intent holds the digest of the one operation that was asked for, and whoever carries it out can compare; the guest's drivers do, before their first step. A service that has once reported `audit-durable` is done with recovering, and says `audit-recovering` again only after a new start. An operation key names one operation for ever, so an engine that starts again must not use the keys of the one before. Who repeats a request that has no receipt yet goes on with the permit it has and pays nothing twice. A permit whose dispatch could not begin is given up for good.
* **Declared sinks (`DEC-65`, §22.6):** The signed policy names at most eight places, and the labels cleared for them. What goes to one of them under such a label is R1: metered and recorded, without a durable intent. Letting somebody connect to a port of the program is an effect of its own, before the first packet goes back. What a program prints on the console goes to the operator of the machine, who may read all of it, so it asks no policy and any label may go there. Everything else that leaves the machine is R3. In the guest, `/etc/os-release` names them (`docs/spec/trap-and-user.md`), and no line means no place.
* **What this does not claim:** The guest has no durable intent log yet, so it refuses every R2 and R3 effect. A program that reads something secret loses its declared sinks with it. The `Durable` states run in the lab only (`Simulated`, `crates/lab/fos-fuzz/src/sec03.rs`), until `STA.12` and `SEC.03 G2` (`fos-0s9g`, `fos-3oqlf`), whose operation keys need the number of the boot in them. In the guest, moreover:
  * Labels belong to the running program. A file or a sector keeps none, so what a program copies out of a guarded name is not guarded there. A restarted program begins with no label and all its uses.
  * A connection that is open when the program reads something secret falls silent, without even an acknowledgement or an end. That it does so still tells the far end that the program has read something secret, and when.
  * What goes to the console is as safe as the console. Somebody who records the serial line gets what a program prints, secret or not.
  * What is frozen for a connection is that it opens, from where to where. The bytes sent on it later pass the label check and count, but no intent holds them.
  * The audit log cuts the name of a file or place to 16 bytes, so `192.168.100.200:443` loses its port there. The Warden compares all of it.
  * While the audit log takes nothing, one change to the volume, or one caller, can come before that shows, and is then missing in the log. Its own call reports the error, and nothing more happens until the log has taken a write again.
  * One use for a datagram or a name lookup may put it on the wire up to four times, if no answer comes.
  * Whoever calls a port that the policy names takes one of the program's uses, also without completing the handshake. Somebody who calls again and again can so use up what the program needs for its own connections.
  * The names, sizes and times of guarded files are not guarded: a program can list them, and `/proc/self/witness` shows them.
  * The machine answers ARP requests for its own address during an exchange, and `SLOT:COMMIT` writes the boot slot journal. Neither asks the policy. While the machine only listens for the datagram sockets of a program that has read something secret, it answers none.
* **Exclusions:** Native kernel permit objects (`SEC.03 G2`), hardware WebAuthn/CTAP2 attestation (`SEC.05`), and post-v1.0 helper-model review (`OQ-42`).

### Lab scenarios (`fos-ps5e`)

Joined by `scripts/test_sec03_e2e.py` covering all six frozen rows (`fos-5uid`, `fos-1jj0`, `fos-vnws`, `fos-bzti`, `fos-vtzj`, `fos-pcbw`) with independent receiver observation and clean-fixture double-run determinism.

---

## SEC.02 — Zone limits, templates, session pairs, and descriptor transitions

### Scope

Fixes the `SEC.02 G1→G2` native-plane contract (`fos-b9wwz` G1, `fos-qiva4` G2) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§22.2, 22.3, 22.4, WF-3, `FOS-INV-02`, `FOS-INV-03`, `FOS-INV-10`, and `FOS-INV-12`.

* **Owner:** `fos-nucleus-region::zone` (`ZoneManager`, `NativeZonePlane`, `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates) composed directly with `fos-nucleus-object::ObjectManager` (`HandleTable`, `TransferSpec`, `Rights`, `RegionAccounting`).
* **Templates & default zone set (§22.4, §13.7, `fos-b62dp`):** Versioned, authenticated Depot templates (`agent-default`, `agent-readonly`, `dev-default`, `build-hermetic`, `connector-strict`, `agent-exec`, `net-facing`) fix role, personality, limits, executable/JIT policy, per-family autonomy ceilings, domain isolation mask, clearance bounds, `allow_egress`, and mediation posture; unsigned, zero-version, or tampered template digests fail closed (`InvalidTemplate`). Default zone roles (`system`, `net-facing`, `operator`, `dev-<name>`, `agent-<session>/harness`, `agent-<session>/exec`, `helper-<n>`, `connector-<id>`, `vm-<id>`) enforce per-role invariants (`AgentExec` and `Connector` forbid standing grants; `NetFacing` forbids workspace write capabilities).
* **Template egress enforcement (§13.7, `fos-b62dp`):** Enforced in `crates/nucleus/fos-nucleus-region/src/zone.rs` across `ZoneManager` and `NativeZonePlane` (`validate_child_zone`, `create_child_zone`, `create_zone_from_template`, `create_session_pair`, `attenuate_zone_capabilities`, `apply_limit_update`, `create_zone_descriptor_with_network`, `begin_descriptor_transfer`, `commit_descriptor_transfer`, `observe_zone_sink`, and `verify_invariants`). A zone whose signed template or policy sets `allow_egress = false` (including standard templates `AgentReadonly` and `BuildHermetic`) retains zone-local `NetworkCapKind::Loopback` and non-network (`NetworkCapKind::None`) capabilities only and cannot acquire or retain any off-machine network capability (`NetworkCapKind::{Listen, Broker, Connect, Raw}`) — not at creation, not via capability/limit updates (and `allow_egress` cannot widen `false -> true`), not by descriptor creation or later parent-to-child transfer (including transfers racing a limit tightening), and not through a child zone. Every refusal fails closed with `ZoneError::EgressForbidden` and appends a hash-chained `ZoneEventKind::EgressRefused` Witness record (or increments `ZoneWitnessLostCounts::egress_refused` and advances `next_witness_seq` under OOM). Native QEMU guest enforcement of zones belongs to the first guest that starts a zone (`SEC.13 G2`, `fos-3oqlf`); until one does, that end-to-end slice remains `did-not-run`.
* **Session pair isolation (§22.4, WF-3):** `agent-<session>/harness` and `agent-<session>/exec` run with full 8-domain isolation (`PID | MOUNT | NETWORK | IPC | CREDENTIALS | DEBUG | PTY | EXEC_SEARCH`), zero inherited harness descriptors/control sockets/standing grants in `exec`, and explicit label join before `harness` consumes tool output. Hostile writes outside private scratch or unauthorized transfers are refused without disturbing permitted installs.
* **Zone limits and monotonic transitions:** Every zone enforces `max_descriptors`, `max_children`, `memory_limit`, `cost`/`cpu` budgets, `clearance`, `capabilities`, `executable_policy` (§22.9), `autonomy_grades` (§22.8), `domain_split`, and `mediation_level`. Any limit or descriptor transition (`apply_limit_update`) must strictly narrow (or preserve) authority, advance `policy_epoch`, keep all open child zones covered, never undercut `active_descriptors` or live subtree memory usage, and append a hash-chained `WitnessDescriptorEvent`.
* **Linearized descriptor transfer vs. zone limit change race:** Cross-zone native descriptor transfer runs two-phase (`begin_descriptor_transfer` -> `commit_descriptor_transfer` | `abort_descriptor_transfer`) against `ObjectManager::transfer` and `RegionAccounting`:
  1. `begin_descriptor_transfer` validates source handle ownership and `Rights::TRANSFER`, rejects rights amplification (`requested_rights ⊆ source_rights ∩ dst_capabilities`), checks destination clearance (`dst.clearance.dominates(obj_label)`), rejects standing grants into `AgentExec`, checks `active_descriptors + reserved_descriptors < max_descriptors`, locks the source handle against concurrent double-transfer/release, snapshots `(src.policy_epoch, dst.policy_epoch)`, and reserves 1 destination descriptor slot, 1 pending obligation on both source and destination, and escrowed transfer `(cost, cpu)`.
  2. `commit_descriptor_transfer` re-validates atomically at the single linearization point. If a concurrent `apply_limit_update` linearized first (lowering `max_descriptors`, narrowing capabilities or clearance, tightening `memory_limit`, or advancing `policy_epoch`), `commit_descriptor_transfer` fails closed with a typed error, delivers zero handles to the destination `HandleTable` (verified independently via `observe_zone_sink`), appends a Witness `TransferRefused` record, and atomically releases 100% of the failed reservation (slot, obligations, escrowed cost/cpu, and in-flight source handle lock).
  3. Conversely, if `commit_descriptor_transfer` linearizes before `apply_limit_update`, the destination `HandleTable` receives the attenuated handle (`Rights ⊆ source ∩ dst`) and Witness logs `DescriptorTransferred`; a subsequent `apply_limit_update` that undercuts live active descriptors, active handle rights/clearance, or live memory usage is refused (`ActiveDescriptorsExceedLimit` / `BudgetExceedsParent`) without mutating state or epoch.
  4. Every reservation accepts at most one terminal transition (`Pending -> Committed | Aborted`); double-commit or commit-after-abort fails closed (`InvalidReservation`). OOM at any allocation site rolls back atomically with zero leaked handles, slots, obligations, or budget.
* **Funded end (§7.5, `fos-gmu0o.19`):** Making a zone or a descriptor also reserves the room of the Witness record of its end (`Closed`, `DescriptorReleased`). A reservation that finds no memory refuses the opening and changes nothing. No other record may use that room, and a refusal that finds none left raises its lost-record counter. So with a full heap every descriptor can still be released, and every zone closes and returns its unused grant. `verify_invariants` requires room for one record per open zone and one per live descriptor.
* **Evidence boundary (Doctrine C5):** `scripts/test_sec02_e2e.py` and `fos-nucleus-region` tests exercise `Simulated` native-plane Nucleus mechanics (`ObjectManager` + `ZoneManager`). Native QEMU guest kernel enforcement of `SEC.02–SEC.06` oracles belongs to `SEC.13 G2` (`fos-3oqlf`); hosted namespace/Landlock parity belongs to `HST.03`/`HST.05`.

### Lab scenarios (`fos-rbpb`, `fos-qiva4`)

Joined by `scripts/test_sec02_e2e.py` covering all three `G1` frozen cases (`fos-gu1g`, `fos-4gf0`) plus `G2` (`fos-qiva4`) frozen cases for template/session-pair enforcement, both linearization orders of descriptor transfer vs. zone limit change, rights-amplification refusal with matched permitted control, independent sink observation, OOM rollback, and seeded negative controls.
