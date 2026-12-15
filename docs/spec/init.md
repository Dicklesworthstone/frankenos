# Init and Service Supervision Tree (`RTM.07 G1`)

## Scope

This specification covers work item `RTM.07` (`fos-i83f3`, first gate `G1`, decision `DEC-41`), specifying sealed `init`, service manifest validation, dependency cycle refusal, root authority attenuation, crash-only non-overlapping supervision, the non-borrowable `init` audit reserve, and the bounded G1 volatile serial audit sink (`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§17.3, 20.9, 7.10, 31.5).

* Implementation module: `crates/nucleus/fos-nucleus-region/src/init_supervisor.rs`
* Integrated E2E harness: `scripts/test_rtm07_e2e.py`
* Frozen unit beads: `fos-k82z`, `fos-psn9`, `fos-5jsv`

## Objects and transitions

* **`ServiceManifest`:** Signed per-service declaration binding `(service_id, artifact_digest, capability_rights_mask, requires, after, restart_policy, strategy, max_restarts, window_ticks, backoff_base_ticks, backoff_max_ticks, readiness_deadline_ticks, shutdown_budget_ticks, critical, pinned_boot_chain)`.
* **`ServiceSlot` lifecycle:** `Stopped` → `Starting` → `Ready` → `Draining` (after fault/crash, waiting for predecessor region closure) → `Closed` → `Starting` (replacement with fresh `region_id` and re-derived attenuated handles). Clean shutdown transitions `Starting`/`Ready` → `Stopped` in reverse topological order.
* **`SupervisorMode`:** `Normal`, `AuditDegradedRecovery` (bounded fallback on reserve exhaustion without waiting on stopped consumers), `RecoveryMode` (critical service exceeded restart intensity), `ShuttingDown`.
* **`SerialAuditLine` & `AuditSituationSlice`:** Bounded protected memory ring (`SERIAL_AUDIT_RING_CAP = 64`) storing scrubbed metadata-only records (zero secret payloads) drained in strict sequence order with G1 posture `audit-volatile` (`durable_anchor_available = false`).

## Invariants

* `FOS-INV-04`: No two instances of any supervised service ever overlap (`active_instances <= 1`, `max_concurrent_instances <= 1`); replacement spawn is refused while the predecessor region remains `Draining`.
* `FOS-INV-09`: Restart exponential back-off with jitter is derived deterministically from `(lab_seed, service_id, attempt)` via BLAKE3-256.
* `FOS-INV-14`: Every start, ready, fault, region closure, grant re-derivation, restart exec, and shutdown emits a strictly ordered scrubbed audit record; `init`'s non-borrowable reserve is unreachable by ordinary producers.
* `FOS-INV-39`: `init` partitions root handles by manifest attenuation (`granted_rights_mask = capability_rights_mask & root_rights_mask`), refusing any ambient authority escalation outside `root_rights_mask`.

## Failures

* `DependencyCycleDetected`: Any self-loop or reverse-edge cycle in `requires`/`after` fails graph validation before starting any service (`started_service_count == 0`).
* `UnknownDependency`: Manifest referencing an unregistered dependency fails validation before startup.
* `AmbientAuthorityEscalation`: Manifest requesting rights outside `init`'s root handle set is refused on registration.
* `PredecessorRegionNotClosed`: Attempting to spawn a replacement while the faulted predecessor is still `Draining` fails closed.
* `BackoffNotElapsed`: Attempting to spawn a replacement before the seeded back-off deadline fails closed.
* `OrdinaryAuditFull`: Ordinary audit emitters fail closed when ordinary capacity is saturated without touching `init`'s reserve.
* `AuditReserveExhausted`: Exhausting `init`'s reserve enters `SupervisorMode::AuditDegradedRecovery` without blocking on stopped `witnessd`.
* `RestartIntensityExceeded`: Exceeding `max_restarts` within `window_ticks` rejects restart and escalates `critical` services into `SupervisorMode::RecoveryMode`.

## Nerve interface

`RTM.07` G1 readiness exposes the bootstrap supervision controls through `fos-nucleus-region rtm07 <case>` (`scripts/test_rtm07_e2e.py`) and exports the `AuditSituationSlice` health view consumed by G1 `fos situation` (`AGT.03`).

## Lab scenarios

* `fos-k82z`: Register a bootstrap service graph with an added reverse edge; verify `DependencyCycleDetected` with zero started services. Verify ambient authority escalation is refused. Validate a clean early-boot graph (`devd` → `blockd` → `early_journal` → `witnessd` → `secretd` → `ffsd`), start services in strict topological order, and verify every service holds only attenuated handles.
* `fos-psn9`: Bring up the pinned early boot chain, stop `witnessd`, fill ordinary audit slots to 100%, confirm ordinary audit writes refuse without consuming `init`'s reserve, fault `blockd`, confirm overlapping replacement before region closure fails (`PredecessorRegionNotClosed`), complete predecessor closure, spawn non-overlapping replacement using `init`'s audit reserve with `recursive_witness_waits == 0`, drain scrubbed metadata lines to the serial sink in order, and verify `audit-volatile` posture and `max_concurrent_instances == 1`.

## Open questions

None at G1. Full durable `witnessd` anchoring replaces `audit-volatile` at G2 (`STA.12`, plan §20.9).
