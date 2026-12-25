# Init and Service Supervision Tree (`RTM.07 G1`)

## Scope

This specification covers work item `RTM.07` (`fos-i83f3`, first gate `G1`, no decision of its own; plan §17.3 governs under `DEC-69`), specifying sealed `init`, service manifest validation, dependency cycle refusal, root authority attenuation, crash-only non-overlapping supervision, the non-borrowable `init` audit reserve, and the bounded G1 volatile serial audit sink (`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§17.3, 20.9, 7.10, 31.5).

* Implementation module: `crates/nucleus/fos-nucleus-region/src/init_supervisor.rs`
* Integrated E2E harness: `scripts/test_rtm07_e2e.py`
* Frozen unit beads: `fos-k82z`, `fos-psn9`, `fos-5jsv`

## Objects and transitions

* **`ServiceManifest`:** Signed per-service declaration binding `(service_id, artifact_digest, capability_rights_mask, requires, after, restart_policy, strategy, max_restarts, window_ticks, backoff_base_ticks, backoff_max_ticks, readiness_deadline_ticks, shutdown_budget_ticks, critical, pinned_boot_chain)`.
* **`ServiceSlot` lifecycle:** `Stopped` → `Starting` → `Ready` → `Draining` (after fault/crash, waiting for predecessor region closure) → `Closed` → `Starting` (replacement with fresh `region_id` and re-derived attenuated handles). Clean shutdown transitions `Starting`/`Ready` → `Stopped` in reverse topological order.
* **`ServiceRoute` (`fos-nfxov`, `src/service_route.rs`):** The way from a client to one supervised service. The kernel asks it before an instance takes a request, reaches a device for it, or answers it. It is mechanism only: `init` decides starts, readiness and closure, and the service speaks its own protocol in its own process.
  * An *instance* is a generation, `init`'s token for the run, and the region it runs in. No two runs share a token or a region.
  * `start`, `ready` and `closed` each take `init`'s own `ServiceSlot` and refuse one in another state, for another service, or for another run. A client's request is accepted only between `ready` and the stop of that instance. Before and after, it is refused and nothing is kept.
  * The route follows one supervisor from the first start. Its generation matches the service's start count, including clean starts. Both the supervisor token and the funded child ID advance on every start under the current monotone allocators. Unrelated children may take intervening IDs. At clean stop or completed fault drain, `init` clears the active token and retains the retired token as evidence only. Closing the route requires zero live instances and the matching generation and retired token. The next start must name that same retired token as its predecessor. The initial idle slot and delayed snapshots cannot release a later drain. A refusal consumes no generation and emits no route event.
  * A request goes from submitted to received to dispatched to answered, each once, and only by the instance that is ready and not suspended. An answer may skip the dispatch, for a request that needs no device. A suspended instance keeps its requests, and new ones wait.
  * The kernel records the dispatch before it touches the device. A stop in between is therefore told as uncertain, never as nothing done.
  * Both guests run it under `BOOT.CFG` `service=`, and for a slot that [seals both programs](boot.md#sealed-init-under-the-local-dev-root) (`src/nucleus/pair.rs` in `fos-boot`): a client process and a console service process that `init` supervises, each with its own region, grant and handle table. The client's endpoint reaches the route and nothing else. A crash value stops the first run holding the first request, before the console (`crash-received`) or at its next call after the console took it (`crash-dispatched`). The client is told `ERR:NOT_PERFORMED` or `ERR:UNCERTAIN`. The replacement starts only once the route has closed, in a new region, and nothing is sent again on the client's behalf. `suspend-received` suspends the run where `crash-received` stops it. Its thread is blocked in the call that would reach the console, and the client keeps running and hears nothing. After the client has given way three times the run is resumed, and that same call goes to the console.
* **`SupervisorMode`:** `Normal`, `AuditDegradedRecovery` (bounded fallback on reserve exhaustion without waiting on stopped consumers), `RecoveryMode` (critical service exceeded restart intensity), `ShuttingDown`.
* **`SerialAuditLine` & `AuditSituationSlice`:** Bounded protected memory ring (`SERIAL_AUDIT_RING_CAP = 64`) storing scrubbed metadata-only records (zero secret payloads) drained in strict sequence order with G1 posture `audit-volatile` (`durable_anchor_available = false`). Planning the boot order reserves the whole ring, and a plan without room for it starts nothing. So with a full heap (`fos-gmu0o.19`) a service still starts, faults, closes, restarts and stops on record.

## Invariants

* `FOS-INV-04`: No two instances of any supervised service ever overlap (`active_instances <= 1`, `max_concurrent_instances <= 1`); replacement spawn is refused while the predecessor region remains `Draining`.
* `FOS-INV-09`: Restart exponential back-off with jitter is derived deterministically from `(lab_seed, service_id, attempt)` via BLAKE3-256.
* `FOS-INV-14`: Every start, ready, fault, region closure, grant re-derivation, restart exec, and shutdown emits a strictly ordered scrubbed audit record; `init`'s non-borrowable reserve is unreachable by ordinary producers.
* `FOS-INV-03`: `init` partitions root handles by manifest attenuation (`granted_rights_mask = capability_rights_mask & root_rights_mask`), refusing any ambient authority escalation outside `root_rights_mask`.

* `FOS-INV-28` on the route: a stop ends every open request once. It is `NotPerformed` if the request never reached a device and `Uncertain` if it may have. The kernel never makes a request again: a client that was told `NotPerformed` may ask anew, with a new number.

## Failures

* `RouteError::NotReady` / `StaleInstance` / `Paused`: no instance is ready, the caller is not the one that is, or it is suspended. Nothing changes.
* `RouteError::Overlap`: a run would start before the last one closed, in the kernel's region, or where the last one ran; or a service would be its own client.
* `RouteError::Full` / `WrongOrder`: four requests are open already, or a step is repeated or skipped.
* Lost route events: 64 events wait to be written out. Later ones are counted and leave a gap in the sequence, and then the events cannot show who sent what.
* `DependencyCycleDetected`: Any self-loop or reverse-edge cycle in `requires`/`after` fails graph validation before starting any service (`started_service_count == 0`).
* `UnknownDependency`: Manifest referencing an unregistered dependency fails validation before startup.
* `AmbientAuthorityEscalation`: Manifest requesting rights outside `init`'s root handle set is refused on registration.
* `PredecessorRegionNotClosed`: Attempting to spawn a replacement while the faulted predecessor is still `Draining` fails closed.
* `BackoffNotElapsed`: Attempting to spawn a replacement before the seeded back-off deadline fails closed.
* `OrdinaryAuditFull`: Ordinary audit emitters fail closed when ordinary capacity is saturated without touching `init`'s reserve.
* `AuditReserveExhausted`: Exhausting `init`'s reserve turns `Normal` into `SupervisorMode::AuditDegradedRecovery` without blocking on stopped `witnessd`. `RecoveryMode` and `ShuttingDown` stay as they are.
* `RestartIntensityExceeded`: Exceeding `max_restarts` within `window_ticks` rejects restart and escalates `critical` services into `SupervisorMode::RecoveryMode`.
* A launch refused halfway, for example because memory ran out (`fos-gmu0o.19`): the new region closes and its grant goes back to the root region, the process ends, and the loaded program is released. This also holds if no memory comes back for the undo. Only the service's root mailbox stays, for the next launch. An object is charged to its home until the home closes, so a new mailbox for each failed launch would use the root region up.

## Nerve interface

`RTM.07` G1 readiness exposes the bootstrap supervision controls through `fos-nucleus-region rtm07 <case>` (`scripts/test_rtm07_e2e.py`) and exports the `AuditSituationSlice` health view consumed by G1 `fos situation` (`AGT.03`).

## Lab scenarios

### First Breath dispatch evidence (`fos-yhb71`, `fos-nfxov`)

In the two-challenge Simulated control, the role selected for restart
(`blockd`, `ffsd` or `netd`) must own both replies. Only that role changes
generation. Identify a request by the SHA-256 of the existing public challenge
body, which includes the boot, round and fresh nonce. For each request join
the client's `send_witness` to exactly one `service_receive` and one
`service_send` in the restricted audit slice. Require agreement on boot,
service, generation, owning `region_id`, `request_id` and each sequence point.
Join that region to the selected service's ready record and to the old or new
region in the restart receipt. Require an audited closure of the stopped
predecessor before its successor is ready. A closed generation cannot be
reactivated. Each supervised readiness record identifies a distinct live
region, including the client and the unaffected siblings. Init allocates
positive 64-bit region IDs and reserves zero for an inactive slot. An absent
binding withholds credit. A reused slot identity contradicts isolation.
Both dispatch events must occur while the owner is ready, in order from challenge through receive
and send to client echo. Recording an already dispatched reply may happen
after the owner stops. A write, a successful echo or a serial line cannot
locate the service send.

In the Simulated channel exercise, bind each supervisor slot to its own
funded Nucleus child before readiness. Use the child region for IPC and
storage and keep the supervisor's slot identity for its lifecycle calls.
Queue the fetched bytes on the client's channel. The server must receive
the request, adopt its call and suspend before doing work. At this cut
there is no reply, no active guest and no authority for the caller to
answer itself. Resume only that activation. Account its work to the
caller and check the actual region debit. Use the received bytes for
the delayed block writes, wait for the matching flush completion, then
read the durable media and reopen through the volume independently.
Only the one-shot channel reply carrying the reopened bytes may feed the
client's echo. Observe the transmitted bytes at the simulated socket.
Keep the first call's decision through restart and reject a second
reply, a new call on the retired endpoint and reuse of either old handle.

Stop a server with a suspended request as a separate control. Require
one terminal peer failure, zero replies, no remaining donation and
refusal of a late resume or reply. No echo or retry follows that failure.
Drop a send observation separately while preserving the actual reply.
The former interrupts the operation and the latter withholds coverage.
The simulated file is a framed block record. Evidence for the ext4
service, external peer and unprivileged Native process remains separate.

The optional broker can settle one outstanding receipt for the old
generation. Its independently funded region must differ from both service
regions. Match the pending intent and original send sequence to the first
dispatch, including the audit observation if the client witness was lost.
The broker must explicitly deny originating new work or using old authority.
An absent send still withholds credit.

Require the bounded collector's capacity, first and last sequence, gap and
truncation indicators. Sequence points are shared with other observations,
so adjacent audit rows need not be consecutive. Erase each witness and audit
event separately and together, lose the slice metadata, and substitute a
sibling, a different challenge or a duplicate send. Missing observations
withhold ownership (`did_not_run`). A contradiction still fails, even when
another observation is unavailable. Synthetic fixtures exercise the judge.
Native credit requires independent guest and endpoint observations, which
the Simulated campaign cannot provide.

Only an explicit acceptance of the old generation's handle at the controlled
post-stop probe detects the seeded leak. Malformed refusal codes or an
unmatched refusal record fail separately. Require one generation-two
`teardown_clean` record from `init` after the second echo. Check the raw
producer streams and the decoded observation for the test canary before
replacing any fields with runner metadata. On a hit, return a typed failure
without copying producer fields. A serial rejection identifies the position
of the offending record without republishing it.

`fos-nucleus-region first-breath --self-test` requests one Simulated matrix
from the correlator. Report x86-64/4 KiB and Arm/4 and 16 KiB separately.
A failed cell takes precedence (exit 1). With no failures, any unrun cell
withholds the matrix (exit 2). Only three completed passes return 0.

### Request route (`fos-nfxov`)

Replay the initial idle slot, a previous close and a clean stop while a later run drains (`fos-futi9`). Try an old start and a previously closed child after two replacements. Check the unchanged event stream on refusal and require the matching close and a fresh start to succeed. In the First Breath simulation, gate the channel receive, disk dispatch and reply through the same route across both challenges. A pause must prevent delivery and dispatch. A crash after dispatch leaves exactly one uncertain device outcome alongside the failed IPC call. A replacement must reject the old instance even for the new request.

`tests/rtm07_route.rs` runs a client and a service instance as separate principals over the real `InitSupervisor` and `RegionRuntime`, in a seeded order, with crashes at every stage, suspension, lost readiness and restarts. Stopped instances go on trying. The test keeps its own record of what reached the disk and through whom. It requires each answer to agree with that record, each route event to match it, and every kind of outcome to occur. Six seeded defects must each be noticed: a stale or suspended instance reaching the disk, a dispatch hidden from the client, a silent repeat after a restart, a request accepted early, and an outcome never told. A readiness that belongs to a run the route never saw opens nothing. The result is Simulated.

The FRM.02 and FRM.03 suites boot `service=console`, `crash-received`, `crash-dispatched` and `suspend-received` on both ISAs (Native). Each boot must print every route event and supervisor record in order, numbered from 1, with the same region for a run in both streams and a new region for the replacement. The client gives way 4, 6, 5 or 7 times and exits 0, and the console file holds each of its three requests exactly once. For the suspended run, the dispatch must follow the resume. `nucleus::pair` host tests drive the same four boots through an emulated Frame and check what the client heard.

### Bootstrap supervision

* `fos-k82z`: Register a bootstrap service graph with an added reverse edge; verify `DependencyCycleDetected` with zero started services. Verify ambient authority escalation is refused. Validate a clean early-boot graph (`devd` → `blockd` → `early_journal` → `witnessd` → `secretd` → `ffsd`), start services in strict topological order, and verify every service holds only attenuated handles.
* `fos-psn9`: Bring up the pinned early boot chain, stop `witnessd`, fill ordinary audit slots to 100%, confirm ordinary audit writes refuse without consuming `init`'s reserve, fault `blockd`, confirm overlapping replacement before region closure fails (`PredecessorRegionNotClosed`), complete predecessor closure, spawn non-overlapping replacement using `init`'s audit reserve with `recursive_witness_waits == 0`, drain scrubbed metadata lines to the serial sink in order, and verify `audit-volatile` posture and `max_concurrent_instances == 1`.

## Open questions

None at G1. Full durable `witnessd` anchoring replaces `audit-volatile` at G2 (`STA.12`, plan §20.9).
