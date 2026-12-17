# Hosted service plane MVP (`HST.02`)

## Scope

* **Work item:** `HST.02` (`fos-zckc7`: `fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`, `fos-7gco`)
* **Decision:** `DEC-27` (hosted profile is a scaffold and parity lane, never a kernel-enforced product; every envelope carries its honest mediation posture)
* **First gate:** `G1`
* **Plan references:** [§31.6 The hosted embedding](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#316-the-hosted-embedding), [§20.9 Native bring-up and availability](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#209-native-bring-up-and-availability-sta12), [§22.2 Mediation levels](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#222-mediation-levels), [§23.6 Principals and sessions](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#236-principals-and-sessions)
* **Principal:** Isolated hosted service plane (`hosted-plane`) serving `witnessd`, `atlasd`, `depotd`, `sessiond`, `mail-leases`, `mcp-gateway`, and the `fos` CLI surface over local Unix-domain sockets (`nerve.sock` and `mcp.sock`) confined to a private profile root.
* **Supported increment:**
  1. Isolated profile containment: all files, sockets, Witness logs, Atlas views, and `depotd` content stores reside strictly inside the caller's isolated profile root; any path referencing live host locations or escaping the profile root is refused fail-closed (`fos-b327`).
  2. Real Unix-domain-socket Nerve bus serving both `fos` CLI envelopes and MCP JSON-RPC 2.0 (`tools/list`, `tools/call`) with strict per-call `request_id` correlation; mismatched request IDs are rejected without satisfying any other pending call (`fos-m58s`).
  3. Bound hosted agent workflow: register two sessions, publish a verified artifact in real `depotd`, acquire and contend for an advisory path lease, survive a lost mail acknowledgement on retry with identical identity and idempotency key (single delivered message + explicit lease conflict), report `COOPERATIVE_GATE` for participating tools and `OBSERVE_ONLY` otherwise with `kernel_fencing=false`, query Atlas, and replay the agent's own session (`fos-p7br`).
  4. Interruption recovery: interrupt after durable Witness intent is fsynced to disk and before reply delivery; reconcile strictly by `operation_id` and surface any unresolved effect without repeating it (`fos-go0s`).
  5. Atlas rebuild drill: start with an empty Atlas view and a populated isolated Witness log, rebuild the exact visible cut and canonical digest without opening live service paths (`fos-b327`).
* **Exclusions:** Host kernel enforcement, Linux namespace/seccomp confinement and egress-broker mediation (`HST.03`), live swarm dogfooding import (`HST.04`), native boot mediation (`STA.12`), and FrankenSQLite native Atlas backend (`STA.02`).

## Objects and transitions

* **`ProfileJail`:** Owned by `HostedPlane`. Canonicalizes `profile_root`, validates every subpath stays strictly inside `profile_root` (no `..` escape, no symlink escape, no live host prefix such as `/var/run`, `/run`, `/etc`, `$HOME/.local`), and creates `0o700` directories.
* **`HostedWitness` (`profile_root/witness.log`):** Append-only BLAKE3 hash-chained file (`seq`, `prev_hash`, `op_id`, `principal`, `kind`, `payload_json`, `record_hash`) synced with `sync_all()` on every durable write. Terminal failure state: any tampered byte, sequence gap, or chain mismatch fails closed with `ChainTampered`.
* **`HostedDepot` (`profile_root/depot/`):** Delegates directly to `depotd::Depot::open_hosted` (`STA.05` G1), providing BLAKE3 per-page sealing, provisional pin WAL, and durable roots inside the isolated profile root.
* **`HostedAtlas` (`profile_root/atlas.view`):** Derived read projection rebuilt solely by replaying the verified Witness prefix. Never a dependency of write enforcement (`FOS-INV-15`). Rebuilding from an empty `atlas.view` against a populated `witness.log` yields an identical `applied_seq` and BLAKE3 `cut_digest`.
* **`HostedBus` (`profile_root/nerve.sock`, `profile_root/mcp.sock`):** Multi-connection `UnixListener` server dispatching `fos` and MCP requests against shared `HostedState`, attaching `meta.{embedding,os,adapter,posture,kernel_fencing,request_id}` to every response, and supporting controlled fault hooks for `fos-m58s`, `fos-p7br`, and `fos-go0s`. Clean shutdown stops the listener, joins server threads, and unlinks both socket files.
* **`PendingCallTable` (client-side):** Owned by `FosUnixClient` and `McpUnixClient`. Binds each outbound `request_id` to its in-flight call and refuses any reply whose `request_id` does not match the caller's expected ID (`MismatchedRequestId`), never completing another pending call.

## Invariants

* **FOS-INV-15:** Witness is the sole source of truth; Atlas is strictly derived and rebuildable from a verified Witness prefix without weakening write enforcement (`HostedAtlas::rebuild_from_witness`, verified in `fos-b327`).
* **FOS-INV-16:** Every consequential effect writes and `sync_all()`s a durable Witness intent before mutation or reply; post-intent crash recovery reconciles by `operation_id` without repeating the effect (`fos-go0s`).
* **FOS-INV-21:** Every Nerve surface (`fos` and `mcp`) emits the standard typed envelope with honest `Hosted` embedding and mediation posture (`COOPERATIVE_GATE` / `OBSERVE_ONLY`, `kernel_fencing=false`), rejecting unsupported kernel-mediation claims (`fos-m58s`, `fos-p7br`).
* **FOS-INV-22:** Depot objects and roots inside the isolated profile are content-addressed and byte-verified via `depotd::Depot::open_hosted` (`fos-b327`, `fos-p7br`).
* **FOS-INV-32:** Rebuilt Atlas exposes a deterministic monotonic visible cut (`applied_seq`, `cut_digest`) matching the verified Witness prefix (`fos-b327`, `fos-p7br`).
* **FOS-INV-57:** Session principal identity, transport correlation (`request_id`), mediation posture, and durable operation intent remain distinct and independently checked across `fos` and `mcp` clients (`fos-m58s`, `fos-p7br`, `fos-go0s`).

## Failures

* **Live-path or jail escape:** Any path outside `profile_root` or referencing live system/user service directories fails closed with `LivePathForbidden` before any `open` or `bind`.
* **Witness tamper or truncation:** Any modified byte or broken hash link in `witness.log` fails closed with `ChainTampered`; Atlas refuses to serve an unverified cut.
* **Mismatched `request_id`:** Both `FosUnixClient` and `McpUnixClient` reject replies with mismatched `request_id` (`MismatchedRequestId`) and preserve all other pending calls undisturbed.
* **Lost mail acknowledgement:** Dropping the reply after durable `mail.send` leaves the intent and delivery durable in Witness; retrying with the same principal and `idempotency_key` returns the original `message_id` with `replayed=true` and `delivered_count=1`, while concurrent lease contention still reports explicit `LEASE_CONFLICT`.
* **Lost workspace edit reply** (`fos-zckc7.1`, Appendix D.2). The cooperative workspace profile has one bound root, one session per principal and a single live epoch. Within this profile a key names one `workspace.edit` operation for that principal. The normalized target, exact byte digest and effective cost are arguments. An exact retry under a current lease returns the original operation and sequence with zero additional charge, even after undo. Changing any argument conflicts (4). Recheck disclosure authority before revealing a receipt. Never infer success from matching file bytes.
* **Interruption and recovery.** Serialize workspace admission through durable completion within a profile. Persist the scoped key commitment in the edit intent before file replacement. If a terminal receipt is missing, retain the outstanding budget exposure and report unknown (11) without redispatch. `hosted-plane workspace-edit-status` accepts the profile, workspace, agent and saved key only. It cannot issue an edit. Refuse ambiguous legacy keys and preserve the underlying history. Missing evidence cannot authorize a retry. These rules cover participating hosted workspace clients only.
* **Hosted adapters.** Use `fos edit-status <agent> --idem <key> [--json]` after losing an edit reply. It calls the same read-only `workspace.edit.status` method exposed over both sockets. The shell reports the original operation ID, sequence and incremental charge. An invalid or missing response after possible edit dispatch yields 11. Losing a pure status response yields 7. The live shell check in `scripts/test_fos_plane_e2e.py` drops an acknowledged reply, checks the journal and budget, recovers from a fresh server and submits a second key from two clients.
* **Lost live swarm reply** (`fos-cn2z0`). Start with `fos swarm start --run-id ID [--actor NAME] [--agents N] [--per-agent N] [--undo] [--json]`. Save the explicit run ID and actor before submission. In this cooperative profile the run ID also names the child budgets and output directory. Reject ambiguous options and preflight the output directories and files before accepting a run. Bind it to one principal, agent count, per-agent budget and undo flag in a synced `workspace.swarm.run` intent before the first carve. Hold the workspace writer lock through the last release, optional undo and synced receipt. Each individual step retains its own Witness records. An exact repeat returns the original receipt marked replayed, even after later edits. Changed arguments or another principal cannot reuse the namespace (4).
* **Receipt checks.** The operation ID is `op-swarm-<run ID>-<intent sequence>`. The intent immediately follows the saved starting sequence and precedes the terminal decision. Check the handoff, edits and undo against that interval on restart, including for `op.reconcile`. Live Atlas queries retain public operation metadata but withhold other actors’ swarm intent and receipt records regardless of the agent filter. The local profile owner retains the full log.
* **Swarm recovery.** Use `fos swarm status --run-id ID [--actor NAME] --json` on the original profile. Both sockets expose `workspace.swarm.status` as a pure lookup by principal and run ID. Report a visible incomplete intent with its original sequence and the verified log head. Later records may belong to other operations. Never infer completion from files, child budgets or a missing record. Withhold other principals' receipts. Missing, incomplete or ambiguous legacy evidence cannot authorize redispatch. Report unknown (11) on possible dispatch without a trustworthy result, and unavailable (7) on connection failure or a lost query reply. This does not resume interrupted runs or refund previous charges.
* **Interruption after durable intent before reply:** `op.reconcile(operation_id)` inspects Witness strictly by `operation_id`, surfaces `UnresolvedAfterDurableIntent` (if interrupted before commit) or returns the committed receipt (`replayed=true`) without executing the side effect a second time.
* **Posture escalation claim:** Any request attempting to assert `KERNEL_ENFORCED` posture on the hosted plane fails closed with `UNSUPPORTED_POSTURE_CLAIM`.
* **Redaction:** Protected payload strings (prompt secrets, private tokens) are never echoed into diagnostics, replay commands, or unprivileged replay views.
* **Workspace writes (§22.6–7).** Before spending or publishing an edit, a fork edit or any changed file in a promotion, ask the profile's broker whether the bytes contain a credential. Match nonempty raw values and hexadecimal encodings, including rotated and revoked versions. Refuse with `EXFIL_REFUSED` without disclosing the match. Keep the PEM and AWS format checks for unregistered material. An otherwise ordinary value has no secret classification merely because it resembles a test string.
* **Custody boundary.** A standalone writer or reopened server that lacks the material recorded in the profile's secrets journal must return `CUSTODY_UNAVAILABLE` for new writes through these paths. Read-only status and exact replay do not republish bytes. The Hosted vault is process-local. These unlabeled byte inputs do not implement general label propagation, transformed-data tracking or cross-session credential restoration.

## Nerve interface

* **Callers:** `fos` CLI (`FosUnixClient` over `nerve.sock`) and the profile owner (`McpUnixClient` bound to `&HostedServer`, using `mcp.sock`). External MCP clients use `hosted-plane mcp-stdio --profile <dir>` or the profile socket directly. After `initialize` and `notifications/initialized` or versioned `server/discover`, their only tool is `fos_workspace_situation` on a bound workspace. The [gateway specification](mcp-gateway.md) defines the observer scope and dialects.
* **Methods / Tools:**
  * `session.register` (R1): register hosted agent session principal and return opaque `session_id` + honest posture.
  * `depot.publish` (R1): store and publish a BLAKE3-verified artifact root in isolated `depotd`.
  * `lease.acquire` (R1, advisory): acquire an advisory path lease or return explicit `LEASE_CONFLICT` with active holder and fence token.
  * `mail.send` (R1, idempotent): durably record intent + deliver mail keyed by `(principal, idempotency_key)` so retries never double-deliver.
  * `atlas.query` (R0): read current derived Atlas projection (`applied_seq`, `cut_digest`, sessions, leases, mail, depot roots).
  * `atlas.rebuild` (R1): wipe/reset Atlas view and rebuild strictly from isolated `witness.log`.
  * `session.replay` (R0): replay a session's causal Witness events with protected fields redacted unless explicitly cleared.
  * `op.reconcile` (R0): reconcile an interrupted `operation_id` against Witness without repeating the effect.
* **Envelope metadata (mandatory on every reply):** `embedding: "Hosted"`, `os`, `adapter: "unix-domain-socket"`, `posture: "COOPERATIVE_GATE" | "OBSERVE_ONLY"`, `kernel_fencing: false`, `request_id`.

## Lab scenarios

* **Embedding:** `Hosted` (real host Unix-domain sockets and isolated on-disk files; evidence is strictly tagged `Hosted`, never `Simulated` or `Native`).
* **Frozen case matrix (`scripts/test_hst02_e2e.py` and `crates/services/hosted-plane/tests/hst02.rs`):**
  1. `fos-b327`: isolated Witness + Depot + empty-Atlas rebuild drill produces identical `applied_seq` and `cut_digest` without opening live paths; seeded Witness tamper and live-path escape fail closed.
  2. `fos-m58s`: mismatched `request_id` injected through both `FosUnixClient` and `McpUnixClient` is rejected without satisfying any other pending call.
  3. `fos-p7br`: full scripted workflow over `fos` and MCP (register, publish Depot root, advisory lease contention, lost mail ack retry -> 1 delivery + explicit `LEASE_CONFLICT`, `COOPERATIVE_GATE` vs `OBSERVE_ONLY` posture with `kernel_fencing=false`, Atlas query, session replay with redaction); seeded posture escalation (`KERNEL_ENFORCED`) fails closed.
  4. `fos-go0s`: interruption after durable Witness intent before commit (and after commit before reply); `op.reconcile(op_id)` surfaces unresolved effect / committed receipt without repeating execution.
  5. `fos-7gco`: two clean-fixture E2E attempts verify determinism, clean socket/thread teardown, redacted NDJSON logs, and rejection of every seeded negative control.
* **Stopping rule:** Any unexpected pass of a negative control, missing/duplicate case row, socket leak on teardown, or leaked secret string fails the run.

## Open questions

* **OQ-HST02-01 (Owner: `HST.03`):** Linux namespace + seccomp confinement upgrade from `COOPERATIVE_GATE` to `BROKERED_EFFECTS` is deferred to `HST.03`; safe default for `HST.02` is strictly `COOPERATIVE_GATE` (participating tools) or `OBSERVE_ONLY` (non-participating tools) with `kernel_fencing=false`.
* **OQ-HST02-02 (Owner: `STA.02`):** Switching the hosted Atlas backing view from canonical file snapshot to qualified FrankenSQLite SQL tables awaits `STA.02`; safe default for `HST.02` is atomic `atlas.view` snapshots rebuilt exclusively from verified `witness.log`.
