# Budget grants, delegation and situation capsules (`AGT.08`, `AGT.09`)

## Scope

* **Work item:** `AGT.08` (`fos-isw9w`: `fos-ocvk`, `fos-dbon`, `fos-ilfr`) and `AGT.09` (`fos-86dfk`: `fos-iqra`, `fos-gy2p`, `fos-6ybf`)
* **Decision:** `DEC-03`, `DEC-51` (hierarchical conserved budget carving protecting cleanup and final turn, conservative unknown-usage reconciliation on cancellation, and single-cut clearance-scoped situation capsules with four distinct epistemic states)
* **First gate:** `G2`
* **Plan references:** [§23.9 Budgets](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#239-budgets), [§23.10 The situation capsule](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2310-the-situation-capsule), [§23.11.3 How to build a useful, verifiable context](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#23113-how-to-build-a-useful-verifiable-context)
* **Principal:** `hosted-plane` agent control plane (`crates/services/hosted-plane/src/agent_plane.rs`) coordinating hierarchical budget ledgers and clearance-checked situation capsule assembly against `HostedWitness` and `HostedAtlas`.
* **Supported increment:**
  1. Hierarchical budget carving with cleanup and final-turn protection (`fos-ocvk`): races two child grant carvings against one remaining slice so at most one succeeds, preserving `parent_available + sum(child_carves) + cleanup_reserve + final_turn_reserve + reserved_exposure + spent == total_grant` (`FOS-INV-07`) at every step while never breaching cleanup or final-turn reserves.
  2. Cancellation with unknown provider exposure reconciliation (`fos-dbon`): reserves maximum provider exposure, cancels while remote outcome is unknown, holds the unresolved charge conservatively until settled, settles exact observed usage (or retains conservative charge if unknown), and refuses double-release (`AlreadySettled`).
  3. Four strictly distinct epistemic states (`fos-gy2p`): compares an absent object (`Absent`), a clearance-denied field (`Withheld`—omitting secret values and foreign text per `FOS-INV-38`), a lagging projection (`Stale`, with the last value and its place in the log), and a lost/unrecorded live capture (`Unknown`), verifying all four emit distinct typed tags and semantics.
  4. Live budget-spend capture vs historical receipt reproduction (`fos-iqra`): spends budget without advancing Witness, verifying that a fresh situation capsule requires a fresh live capture (`live_capture_seq` / `live_budget_spent`) while an earlier stored capsule receipt still reproduces its exact original bytes (`receipt_digest`).
* **Exclusions:** Native kernel `Cx` budget-enforcement syscalls (`AGT.16`, `NUC.13` kernel wiring) and remote LLM provider HTTP token metering (`NET.13`).

## Objects and transitions

* **`BudgetLedger`:** Owns `total_grant`, `cleanup_reserve`, `final_turn_reserve`, `spent`, `child_carves: BTreeMap<String, u64>`, and `reservations: BTreeMap<String, ExposureReservation>`. Enforces `verify_conservation()` after every transition (`FOS-INV-07`).
* **`ExposureReservation`:** Transitions `Reserved { max_exposure } -> CancelledPendingReconcile { max_exposure } -> Settled { actual_spent, refunded }`. Once `Settled`, any second release or refund fails closed with `ReservationAlreadySettled` (`fos-dbon`).
* **`EpistemicState`:** The six states of plan Appendix D.4 under the key `state`: `Known {value}`, `Pending {how}`, `Unknown {reason}`, `Withheld {how}`, `Stale {value, as_of}`, `Absent` (`fos-gy2p`, `fos-zckc7.5`).
* **`SituationCapsule`:** Assembled from one verified Witness/Atlas cut `(witness_seq, witness_hash)` plus a versioned `LiveCapture` `(capture_seq, budget_spent_snapshot)` bound to caller `Clearance`. Sealed into canonical bytes with an immutable `capsule_digest` so historical receipts reproduce byte-for-byte (`fos-iqra`).

## Invariants

* **FOS-INV-07:** At every linearization point—across concurrent child grant races, cancellations, and conservative reconciliations—the budget conservation equation holds with zero drift and cleanup/final-turn reserves stay untouched (`fos-ocvk`, `fos-dbon`).
* **FOS-INV-38:** `Withheld` epistemic fields never disclose secret text or foreign principal strings in `message`, `fix`, or capsule payloads (`fos-gy2p`).
* **FOS-INV-15:** Historical situation capsule receipts reproduce their exact original bytes even after live budget spends advance live state without a new Witness record (`fos-iqra`).

## Failures

* **Concurrent child over-carve or reserve breach (`fos-ocvk`):** Second child grant racing on a single remaining slice fails closed with `InsufficientAvailableBudget`, preserving `cleanup_reserve` and `final_turn_reserve`.
* **Double release of cancelled exposure reservation (`fos-dbon`):** Second reconcile/release attempt fails closed with `ReservationAlreadySettled`, preventing phantom budget inflation.
* **Clearance-denied field access (`fos-gy2p`):** Emits `EpistemicState::Withheld` with zero secret text; absent object emits `Missing`, lagging view emits `Stale`, lost live capture emits `Unknown`.
* **Stale live capture after off-Witness budget spend (`fos-iqra`):** Requesting a live capsule with a stale capture stamp fails closed with `FreshLiveCaptureRequired` until refreshed, while old receipts still verify bit-for-bit.

## Nerve interface

* **Nerve / hosted-plane authority for `workspace.budget.carve`:** Carving records the calling principal in Witness (older logs naming `operator` or containing pre-rule cross-agent carves remain readable on replay). An agent may carve for itself without approval; carving for any other principal requires a person's approval (`approval(others)`) bound to `(agent, amount, cleanup_reserve, final_turn_reserve)`. The principal name `operator` on an agent socket carries no special authority. `workspace.swarm.run` continues carving for its workers in-process under its own rule while naming its caller. **Known open gap:** an agent can still carve a large part of the shared root budget for itself; capping or approving self-carves remains open.
* **Callers:** `hosted-plane` CLI (`hosted-plane agt08`, `hosted-plane agt09`), `fos budget`, `fos capsule`, and `scripts/test_agt08_agt09_e2e.py`.
* **Operations:** `budget.carve_child`, `budget.reserve_exposure`, `budget.cancel_reservation`, `budget.reconcile_exposure`, `capsule.assemble`, `capsule.verify_receipt`.

## Lab scenarios

1. `fos_ocvk_fos_dbon_budget_carve_race_cleanup_protection_and_cancel_reconcile`: Races two child grants against one remaining slice (protecting cleanup & final turn), verifies conservation equation, reserves max exposure, cancels, reconciles conservatively, and refuses double release.
2. `fos_gy2p_fos_iqra_four_epistemic_states_and_live_capture_vs_old_receipt`: Verifies four distinct epistemic states (`Absent`, `Withheld` with zero secret leak, `Stale`, `Unknown`), spends budget without advancing Witness, requires fresh live capture for new capsules, and proves old receipt reproduces exact original bytes.
3. `fos_ilfr_fos_6ybf_python_e2e_harness_passes`: Executes `scripts/test_agt08_agt09_e2e.py` across two clean attempts over isolated temp profile directories (`Embedding: Hosted`).

## Open questions

* None beyond plan §23.9 and §23.10; provider-side token metering hooks into `NET.13` at G2 integration.
