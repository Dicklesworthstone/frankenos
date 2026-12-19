# Label Model and Policy (`SEC.04 G1`)

## Scope

This specification covers work item `SEC.04` (`fos-97wyz`: `fos-ifso`, `fos-yevt`, `fos-t0tp`), first gate `G1`, decisions `DEC-61` (synchronous transitive label closure across shared mappings and writable aliases) and `DEC-65` (scoped sanitizer and endorsement receipts), under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §22.6.

* **Owner:** `crates/nucleus/fos-nucleus-region/src/labels.rs` (`LabelPolicyEngine`, `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates, fallible `AllocBudget` accounting).
* **Supported G1 increment:** Three-component provenance lattice `(C, I, T)` (`InfoLabel`), clearance bounds (`Clearance`), DEC-61 fixed-point transitive propagation across writable aliases and readable mappings with synchronous edge revocation when a reachable node exceeds clearance (`fos-ifso`), consequential sink policy evaluation with artifact-digest and policy-revision-bound endorsement receipts (`fos-yevt`), and independent audit logging (`PolicyAuditRecord`).
* **Exclusions:** Hardware page-table / VMO mapped-flow enforcement (`NUC.14`, [label-flow.md](label-flow.md)) and full G3 attack-harness campaigns (`SEC.10`).

## Objects and transitions

* **`InfoLabel` `(C, I, T)`:** Confidentiality category bitmask `conf: u64` (combined by union), total-ordered `integrity: Integrity` (`System > Operator > Agent > Vetted > Untrusted`, combined by minimum), and taint bitmask `taint: u32` (combined by union; cleared only by a valid receipt). Flow relation `a ⊑ b` holds iff `C(a) ⊆ C(b)`, `I(a) ≥ I(b)`, and `T(a) ⊆ T(b)`.
* **`FlowNode`:** Owns `(node_id, effective_label, clearance, transition_epoch)`. Admission requires `effective_label.within_clearance(clearance)`. Every label raise increments `transition_epoch`.
* **`FlowEdge`:** Directed mapping/channel edge `(edge_id, from_node, to_node, writable_alias, active)`. Admission checks clearance compatibility before activation and immediately brings the active graph to DEC-61 closure.
* **`private_read_and_propagate` (linearization point):** Raises the reader's `effective_label` by lattice join and iterates fixed-point propagation over active edges (both directions across `writable_alias` edges). Any reachable neighbor whose raised label would exceed its `Clearance` has its connecting edge synchronously revoked (`active = false`, `edges_cut += 1`) before exposure; incomplete closure fails closed.
* **`SinkPolicy` and `EndorsementReceipt`:** Every consequential sink defines `(max_conf, min_integrity, forbidden_taint, allows_endorsement)`. An `EndorsementReceipt` binds `(receipt_id, sink_id, artifact_digest, policy_revision, clears_taint, endorses_to_integrity, releases_conf, remaining_uses)` with `remaining_uses > 0` and unique `receipt_id`. Evaluating a sink consumes one use only on an authorized match and appends a `PolicyAuditRecord` on both allow and refusal.

## Invariants

* `FOS-INV-12` (Label flow and closure): Information flows from `A` to `B` only when `label(A) ⊑ label(B)` after DEC-61 transitive propagation, or via an explicit scoped endorsement/declassification receipt. Checked by `LabelPolicyEngine::verify_invariants()` and `scripts/test_sec04_e2e.py`.
* Monotone clearance boundary: No active `FlowNode` ever holds an `effective_label` outside its `Clearance`, and no active `FlowEdge` links incompatible effective labels after `add_edge` or `private_read_and_propagate`.
* Receipt non-forgery and scoping: Duplicate `receipt_id`, zero-use receipts, stale `policy_revision`, wrong `sink_id`, or mismatched `artifact_digest` never authorize sink output (`sink_outputs_emitted` unchanged).
* Structural safety (`C1`): `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates, fallible allocation only.

## Failures

* `LabelError::FlowDeniedByClearance`: Node admission or edge creation violates target clearance; no broken active edge is published.
* `LabelError::SinkDeniedUntrustedAncestry` / `SinkDeniedConfidentiality` / `SinkDeniedTaint`: Consequential sink rejects unauthorized provenance with zero sink output and an audit record.
* `LabelError::EndorsementArtifactMismatch` / `EndorsementPolicyStale` / `EndorsementScopeDenied` / `EndorsementBudgetExhausted`: Invalid, stale, wrong-sink, wrong-digest, duplicate, or depleted endorsement receipt fails closed without emitting output.
* `LabelError::OutOfMemory` / `InvalidNode` / `InvalidEdge` / `InvariantViolation`: Allocation exhaustion or malformed identity fails closed without corrupting existing closure.

## Nerve interface

`SEC.04 G1` exercises `LabelPolicyEngine` directly via the `fos-nucleus-region sec04 <case>` CLI (`scripts/test_sec04_e2e.py`), wired into `crates/nucleus/fos-nucleus-region/tests/nuc02_e2e.rs` and focused unit assertions in `tests/nuc02.rs`. Explicit-label services (`maild`, `atlasd`, `wardend`, `secretd`) consume these lattice and sink-decision rules under their Appendix D Nerve contracts.

## Lab scenarios

Joined by `scripts/test_sec04_e2e.py` (deterministic double-run replay, canary non-leakage, independent invariant checks, `Simulated` embedding):

* `fos-ifso` (`fos-ifso-private-read-vs-shared-writable-alias-closure`): Races a private read against an existing shared writable alias; requires DEC-61 transitive closure to cut incompatible edges synchronously (`edges_cut >= 1`) and block any newly forbidden publication (`forbidden_publish_blocked == true`).
* `fos-yevt` (`fos-yevt-untrusted-ancestry-sink-endorsement-and-mismatch`): Submits untrusted ancestry to an otherwise permitted sink (denied with 0 output), retries with a mismatched artifact digest (denied), and authorizes only the exact digest- and policy-revision-bound endorsement (`sink_outputs == 1`).
* Focused Rust unit controls (`tests/nuc02.rs::verify_sec04_unit_suite`): Verifies lattice laws (commutativity, idempotence, flow order), stale `policy_revision` rejection, clearance-violating `add_edge` refusal, duplicate/zero-use receipt refusal, and `verify_invariants()`.

## Open questions

* Default template endorsement exemptions and full G3 attack-harness coverage (`S1`, `S12`) remain governed by `SEC.10` and owner policy review (`plan §22.6`, `§35`); G1 defaults to fail-closed refusal without an exact scoped endorsement receipt.
