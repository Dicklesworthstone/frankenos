# Agent sessions, journal, replay, and explain

## Scope

This specification covers work item `AGT.05`, no design decision of its own (`DEC-69`), and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§23.6, §22.10).

* **Principal:** Session service (`sessiond`) creating agent principals, independent execution zones, causal Witness session journals, and scoped `list`, `show`, `replay`, `explain`, and local `handoff` operations.
* **Supported increment:** Unique per-session principals and isolated execution zones even when a human alias is reused across sessions, separate recording of `declared_model` vs `broker_requested_model`, per-session causal predecessor chains preserved across interleaved same-timestamp events, labelled Depot prompt storage with clearance-enforced redaction during `replay` and `explain`, and §23.6 local handoff fencing with unresolved-reservation budget caps.
* **Exclusions:** Full G2 multi-broker R2 `session undo` compensation and M21 preflight/safety-snapshot crash campaigns (`AGT.05 G2`, `fos-rickn`) and cross-host mission moves (`WF-15`).

## Objects and transitions

* **`SessionObject` (owned by `sessiond`):**
  * Identity: unique `session_id`, unique kernel `principal_id` (NEVER reused across alias collisions), `delegating_principal`, human `alias_hash`, `declared_model_hash`, `broker_requested_model_hash`.
  * Containment: isolated `exec_zone_id`, private handle table (no cross-session handle inheritance or ambient sharing).
  * State machine: `Starting -> Active -> Suspended -> Closing -> Closed | Quarantined`.
  * Budget: `total_units`, `unresolved_reserved_units`; local handoff fences the predecessor, grants the successor at most `total_units - unresolved_reserved_units`, and transfers zero live handles or approvals.
* **`SessionJournalEntry`:**
  * Appended per session with `(session_id, session_seq, prev_session_seq, prev_causal_hash, entry_hash, timestamp_tick, kind, reason_code, prompt_ref_id, self_reported)`.
  * Interleaving events from multiple sessions at identical timestamps links each entry strictly to its own session's `prev_session_seq` and `prev_causal_hash`.
* **`LabelledPromptBlob`:**
  * Stores prompt digest, confidentiality `label_level`, and bytes in Depot-style storage separate from journal metadata.
  * `replay` and `explain` evaluate `caller_clearance >= prompt.label_level`: when below clearance, replay/explain reproduce exact event ordering and denial reasons while setting `prompt_withheld = true` and emitting zero prompt bytes.

## Invariants

* **`FOS-INV-02` / `FOS-INV-12` (G1):** Reusing an alias never shares principals or execution-zone handles; replay and explain never expose prompt bytes above caller clearance; `declared_model` is never reported as broker-verified fact. Enforced by `SessionRuntime` and checked by `verify_invariants`.
* **`FOS-INV-14` (G1):** Every session journal forms a strict per-session causal hash chain (`prev_session_seq == seq - 1`, matching `prev_causal_hash`) invariant under cross-session timestamp interleaving.

## Failures

* **Cross-zone handle access (`HandleIsolationDenied`):** Attempting to read or inherit a handle minted in another session's execution zone — even under the same alias — fails closed.
* **Closed or fenced session (`SessionClosed`):** Appending events or executing after handoff/close fails closed.
* **Duplicate handoff or budget over-grant (`AlreadyHandedOff` / `BudgetOvercommitted`):** Predecessor can hand off to at most one successor within `total - unresolved_reserved`.
* **Handoff or tool call without memory in the boot kernel (`fos-gmu0o.19`):** If a step of a handoff finds no memory after the predecessor is closed, the predecessor stays closed. The successor is active without what it did not get, the answer is `ERR handoff_failed`, and the audit log has a refusal. The successor never has a right that the predecessor had given up. A tool call that the journal does not take gets `ENOMEM` and no answer.
* **Withheld prompt (`prompt_withheld = true`):** Low-clearance callers observe exact denial reason and causal event order with zero prompt bytes disclosed.

## Nerve interface

* **Caller:** `fos session list|show|replay|explain|handoff`, MCP gateway, and `HST.02` hosted agent workflows under `Cx`.
* **Rights:** Session creation right for `sessiond`; caller clearance and `INSPECT` scope for `replay`/`explain`.
* **Effects:** R0 (`list`, `show`, `replay`, `explain`), R1 (`register`, `append_event`, `handoff`).
* **Evidence:** Structured per-case records logging `session_id`, `principal_id`, `exec_zone_id`, `causal_chain_valid`, `denial_reason`, `prompt_withheld`, and `handoff_budget_granted` with prompt bytes strictly omitted.

## Lab scenarios

Executed via `fos-nucleus-region agt05` and orchestrated by `scripts/test_agt05_e2e.py` (`Simulated` embedding):

* **`fos-bcuw`:** Reuse the exact same human alias across two sessions; verify separate principals, separate execution zones, and refusal of cross-zone handle inheritance or access.
* **`fos-3mhu`:** Interleave journal events from two sessions at the exact same timestamp; verify each session's causal predecessor chain links strictly within its own session with zero cross-contamination.
* **`fos-rnc7`:** Replay and explain a hosted denial referencing a high-label prompt; verify identical denial reason and ordered event sequence with zero prompt bytes exposed.
* **`fos-r3oy`:** Integrated E2E reconciliation joining all three unit rows, local handoff unresolved-4-of-10 budget cap, and clean-fixture replay.

## Open questions

* **Owner (`AGT.05 G2`):** Full multi-broker R2 `session undo` compensation and M21 preflight/safety-snapshot crash campaigns belong to G2 (`fos-rickn`); G1 enforces scoped registration, causal journaling, clearance-safe replay/explain, and local handoff fencing.
