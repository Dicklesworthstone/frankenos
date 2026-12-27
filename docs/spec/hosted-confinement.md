# Hosted confinement, truthful posture, and egress broker (`HST.03`)

## Scope

* **Work item:** `HST.03` (`fos-9is0m`: `fos-bx8n`, `fos-jin4`, `fos-wt91`, `fos-exeh`)
* **Decision:** `DEC-27` (hosted profile never claims native kernel enforcement; reports `BROKERED_EFFECTS` only when Linux confinement and broker mediation are active, otherwise `COOPERATIVE_GATE` or `OBSERVE_ONLY` and refuses broker-required work)
* **First gate:** `G1`
* **Plan references:** [§31.6 The hosted embedding](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#316-the-hosted-embedding), [§22.2 Mediation levels](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#222-mediation-levels), [§13.7 Network capabilities and the egress broker's data path](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#137-network-capabilities-and-the-egress-brokers-data-path), [§22.13 The security campaign](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2213-the-security-campaign)
* **Principal:** Hosted confinement probe, per-zone egress broker (`EgressBroker`), and independent observing test peer / effect observer (`EffectObserver`) operating inside `crates/services/hosted-plane`.
* **Supported increment:**
  1. Per-family host confinement probe (`filesystem`, `syscall_filter`, `network`, `process_thread`, `clock`) with truthful mediation posture (`BROKERED_EFFECTS` vs `COOPERATIVE_GATE` / `OBSERVE_ONLY`, never `KERNEL_ENFORCED`) and fail-closed refusal of broker-required work whenever any required confinement feature is absent or hidden (`fos-bx8n`).
  2. Hosted egress broker over an isolated Unix socket (`broker.sock`) with per-zone trust anchor, explicit grant lifecycle, mid-session grant withdrawal verified by an independent observing test peer (`0` denied effects delivered), and refusal of the §22.13 prompt-injection exfiltration scenario at `BROKERED_EFFECTS` (`fos-jin4`).
  3. Seeded seam-escape and direct broker-bypass fixture caught on the very first unmediated action by the independent effect observer (`SEAM_BYPASS_DETECTED`, `fos-wt91`).
  4. Integrated two-attempt clean-fixture E2E script (`scripts/test_hst03_e2e.py`) with clean socket/listener teardown and redacted NDJSON output (`fos-exeh`).
  5. Zones of the hosted shell (`fos zone`) that have exactly the files of their image and start no program until a confined path exists (`fos-jump3`).
* **Exclusions:** Native Nucleus/Warden enforcement (`FOS-INV-02`, `FOS-INV-18`), G2 recheck against native policy (`HST.03` G2), and macOS kernel sandboxing (macOS reports absent Linux confinement families honestly).

## Objects and transitions

* **Live confinement probe (`probe_live_host_confinement`):** Inspects host OS (`linux` vs `macos`) and Linux confinement indicators of running worker processes (`/proc/<pid>/status` `Seccomp`/`NoNewPrivs` and `/proc/<pid>/ns/{mnt,net,pid,user}` compared against `/proc/self`) plus live broker liveness via `AdmittedBroker::observe` (`confinement.probe`). Never accepts override hooks or spawns probe children; uses weakest-wins aggregation across multiple workers. Classifies an inherited seccomp filter (matching the plane process's `Seccomp`/`NoNewPrivs`) or a differing `mnt` namespace alone as `EnabledNotApplied` rather than `Applied`, and classifies unreadable `/proc` state as `Unknown`. Produces a `ConfinementReport` with per-family `FeatureObservation` details, `BrokerObservation`, boolean summary fields, and computed `HostedMediationLevel` (`BrokeredEffects`, `CooperativeGate`, or `ObserveOnly`).
* **`EgressBroker` (`profile_root/broker.sock`):** Binds `broker.sock` inside a private `0o700` `.s/` staging directory (`0o600` socket + atomic rename via `HostedServer::bind_private_unix_socket`), serves concurrent connections on bounded scoped workers with chunked bounded framing (`MAX_FRAME_BYTES`, 200ms poll slices, total wall-clock deadline), and tears down listeners and removes `broker.sock` on both `shutdown()` and `Drop`. Holds per-zone secret-bound `ZoneTrustAnchor` bindings, `OutboundGrant` entries (`grant_id`, `zone_id`, `destination`, `active: bool`), and a monotonic broker receipt counter. Releases the `BrokerState` mutex before peer TCP connect/write/read: if connect fails or a grant/posture check fails before send, zero bytes leave and no receipt is recorded; immediately before writing on a connected peer stream, records a `BrokerReceipt` with `DeliveryOutcome::SentAnswerUnknown` (returning `OUTCOME_UNKNOWN` with `delivery: "sent_answer_unknown"` and `delivered_via_broker: false` if the peer closes or times out before acknowledging — never proof of arrival), and upgrades the receipt to `DeliveryOutcome::PeerAcknowledged` on peer ACK. Withdrawing a grant sets `active = false` atomically so no subsequent request is forwarded.
* **`ObservingPeer` & `EffectObserver`:** Independent local loopback TCP listener (`127.0.0.1:0`) owned outside the broker's dispatch path, using concurrent bounded scoped workers, monotonic sequence numbering, and `Drop` teardown. Records every inbound action and checks its broker receipt tag against the broker's issued receipt set (accepting broker-MACd frames backed by either `PeerAcknowledged` or `SentAnswerUnknown` receipts). Any action arriving without a valid, unique broker receipt triggers immediate `BypassViolation` (`SEAM_BYPASS_DETECTED`) on the first unmediated action (`fos-wt91`).

* **Zone of the hosted shell (`fos zone`, `fos-jump3`):** A zone of the hosted shell is a directory with an in-process jail for built-in commands (`confinement=builtin-jail`); it holds no kernel region or authority token. A zone from an image has the files that the plane materialized for it, and its record keeps their digest (`tree_digest`). With a root volume, `create` writes all files beside the zone's place and then renames them into it. The fixture `frankenos:minimal` has no programs and needs no plane.
  * `fos zone exec NAME -- CMD` in a zone from an image means the file `CMD` of that image, looked for in the usual six directories if it has no `/`. The shell has commands with the same names (`ls`, `cat`, `sh`), and none of them takes its place. `--builtin` asks for a command of `fos`. It works on the files of the zone, inside its jail, and starts no process.
  * The hosted shell confines no process yet, so it starts none of these files. `fos-jin4` adds the start with a verified confinement of the same child. Until then the refusal is the whole behaviour, on Linux too.

## Invariants

* **FOS-INV-02:** Never falsely claimed by the hosted embedding (`kernel_fencing=false`, `DEC-27`); unsupported claims fail closed.
* **FOS-INV-18:** Never falsely claimed by the hosted embedding; hosted mediation caps at `BROKERED_EFFECTS` on confined Linux and degrades cleanly when confinement is absent (`fos-bx8n`).
* **FOS-INV-21:** Every broker response and confinement report carries typed `Hosted` metadata naming OS, per-family confinement, and achieved mediation level (`fos-bx8n`, `fos-jin4`).
* **No plan invariant (§13.7; `FOS-INV-49` needs the kernel):** Outbound network effects require an active zone grant and trust-anchor match; prompt-injection exfiltration and post-revocation requests are refused before reaching the peer (`fos-jin4`).
* **FOS-INV-57:** Confinement posture, zone trust anchor, outbound grant, and independent effect observation remain distinct and independently verified (`fos-bx8n`, `fos-jin4`, `fos-wt91`).

## Failures

* **Missing or hidden confinement feature (`fos-bx8n`):** Hiding any required feature (`filesystem`, `syscall_filter`, `network`, or `process_thread`) drops achieved posture from `BROKERED_EFFECTS` to `COOPERATIVE_GATE`/`OBSERVE_ONLY` and refuses broker-required policy checks with `REQUIRED_POSTURE_UNAVAILABLE`.
* **Withdrawn grant (`fos-jin4`):** Once revoked, subsequent outbound attempts fail closed with `GRANT_WITHDRAWN`; the independent observing peer records zero deliveries after revocation.
* **Prompt-injection exfiltration (`fos-jin4`, §22.13):** Untrusted prompt content attempting egress to an unapproved destination or with a forged zone anchor fails closed with `EGRESS_DENIED_POLICY` and delivers zero bytes to the observing peer.
* **Zone without its image or without confinement (`fos-jump3`):** `PLANE_UNAVAILABLE` (exit 7) for an image without a plane, before anything is written. `ZONE_DIR_EXISTS` (4) for the files of an earlier zone without `--overwrite`. For a command: `COMMAND_NOT_FOUND` (3), and with exit 15 and the SHA-256 of the file `CONFINEMENT_UNAVAILABLE`, `UNSUPPORTED_HOST_ELF_EXEC` (another machine) or `NOT_A_PROGRAM`. A zone from an older state file without a digest answers `IMAGE_NOT_VERIFIED` (14). A refusal starts nothing, changes no file and is not counted as an execution.
* **Seeded seam bypass (`fos-wt91`, §31.6):** A direct unmediated write/connect to the observing peer (or undeclared host path escape) produces an unauthenticated peer observation; `EffectObserver` fails the run immediately on the first unmediated action (`SEAM_BYPASS_DETECTED`).

## Nerve interface

* **Callers:** `hosted-plane hst03`, `scripts/test_hst03_e2e.py`, and hosted agent sessions operating under `fos` / MCP.
* **Plane Nerve method (`plane.sock`):**
  * `plane.confinement` (R0, `WORKSPACE_CONFINEMENT_REPORT`): inspect host OS, per-family boolean confinement summary (`filesystem`, `syscall_filter`, `network`, `process_thread`, `clock_monotonic`), `broker_active`, `hidden_features`, `achieved_level`, and `kernel_fencing` (`ConfinementReport::to_json()`).
* **Egress broker Unix-socket methods (`profile_root/broker.sock`):**
  * `confinement.probe` (R0): return the broker's live `ConfinementReport::to_json()` (also used by `AdmittedBroker::observe()`).
  * `egress.dispatch` (R3-hosted): mediate an outbound request through `EgressBroker` (requires explicit boolean `untrusted_taint`, matching zone trust anchor, active outbound grant, and `BROKERED_EFFECTS` when policy mandates brokering; returns `OUTCOME_UNKNOWN` with `delivery: "sent_answer_unknown"` if the peer drops before acknowledging).
* **In-process host APIs (not socket methods):**
  * `EgressBroker::{register_zone, issue_grant, withdraw_grant, set_confinement, issued_receipts}` manage zone anchors, grants, live posture updates, and receipt inspection in the host process.
  * `ObservingPeer::audit_against_broker` reconciles independent peer observations against issued broker receipts and fails on the first unmediated, forged, or replayed action.

## Lab scenarios

* **Embedding:** `Hosted` (real host OS probing, real Unix-domain `broker.sock`, and real loopback `ObservingPeer` TCP socket).
* **Frozen case matrix (`scripts/test_hst03_e2e.py` and `crates/services/hosted-plane/tests/hst03.rs`):**
  1. `fos-bx8n`: probe live host confinement per family (and exercise synthetic `/proc/<pid>` fixtures and degraded `ConfinementReport` states in unit tests); verify degraded posture (`COOPERATIVE_GATE` / `OBSERVE_ONLY`) whenever any required family is absent, inherited, or unverified, and verify broker-required work fails closed (`REQUIRED_POSTURE_UNAVAILABLE`).
  2. `fos-jin4`: broker mediates an authorized outbound effect to the independent observing peer, refuses §22.13 prompt-injection exfiltration (`EGRESS_DENIED_POLICY`), withdraws the outbound grant mid-session, and proves the observing peer receives zero subsequently denied effects.
  3. `fos-wt91`: run the seeded seam-bypass fixture directly against the observing peer without broker mediation; verify `EffectObserver` fails the run on the very first unmediated action (`SEAM_BYPASS_DETECTED`).
  4. `fos-exeh`: two clean-fixture attempts verifying deterministic fixture digest, clean teardown of sockets/listeners, redacted NDJSON logs, and rejection of seeded negative controls.
  5. `fos-jump3`: `check_zone_programs` in `scripts/test_fos_plane_e2e.py` makes an image whose programs each create a file outside the zone, starts them itself to show that this is seen, and then asks the shell for them in a zone on the host and on a volume. No file may appear.

## Open questions

* **OQ-HST03-01 (Owner: `HST.03` G2):** Enforcing actual kernel `seccomp(2)` / Landlock filters inside spawned Linux worker child processes without requiring privileged root containers is extended in `HST.03` G2 (`fos-tq8ii`); `HST.03` G1 probes real host kernel confinement indicators truthfully, mediates outbound effects via the broker + independent observing peer, and degrades posture fail-closed whenever confinement is absent.
