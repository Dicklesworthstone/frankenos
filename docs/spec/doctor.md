# Read-only diagnosis (`REL.05`)

## Scope

* **Work item:** `REL.05` (`fos-v8ia7`: `fos-bmkt`, `fos-3yqs`, `fos-znsu`)
* **Decision:** `DEC-15` (`fos doctor` is strictly read-only by default, emits three-state registered checks mapped to Appendix C invariants, reports missing repair prerequisites alongside diagnosed faults, and never patches derived state or mutates source of truth during diagnosis)
* **First gate:** `G2`
* **Plan references:** [§31.4 `fos doctor`](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#314-fos-doctor)
* **Principal:** `hosted-plane` diagnostic engine (`crates/services/hosted-plane/src/doctor.rs`).
* **Supported increment:**
  1. Demonstrably read-only execution (`fos-3yqs`): wraps every filesystem inspection behind an instrumented `ReadOnlyObserver` counting attempted writes (`observed_writes == 0`, failing immediately on any write attempt even if final file digests would match) and independently verifies pre- and post-diagnosis directory trees (every path, byte length, and BLAKE3 digest) remain bit-identical across both healthy and damaged fixtures.
  2. Registered three-state checks and repair-prerequisite diagnosis (`fos-bmkt`): evaluates `witness_chain_integrity` (`FOS-INV-14`), `atlas_witness_agreement` (`FOS-INV-15`), `depot_object_integrity` (`FOS-INV-22`), `config_head_consistency` (`FOS-INV-14`), and `repair_prerequisite_availability` (`REL.05`). On a damaged fixture missing one repair prerequisite (e.g., corrupted Depot object or Witness tail paired with absent verified replica/anchor), diagnoses both the primary fault and the missing repair prerequisite explicitly, emits a typed non-destructive `RepairPlan` marked blocked, and leaves the image completely unchanged.
  3. Integrated two-attempt verification (`fos-znsu`): exercises healthy, damaged-with-prerequisites, damaged-missing-prerequisite, and seeded-write-trap negative control (proving the write observer catches any unauthorized write!).
* **Exclusions:** Automated reversible/irreversible `--fix` execution (`G3`) and offline local-console control-plane outage recovery (`G3`).

## Objects and transitions

* **`ReadOnlyObserver`:** Wraps read-only file inspection over a profile root; increments `attempted_writes` and fails closed on any mutation call (`WriteForbiddenDuringDiagnosis`).
* **`TreeDigestSnapshot`:** Deterministic sorted map of `(relative_path -> (len, blake3_hex))` captured before and after every diagnostic run.
* **`CheckFinding`:** `{ check_id, invariant, status: Passed | Failed | DidNotRun, severity, detail, repair_action, missing_prerequisites }`.
* **`DoctorReport`:** `{ overall_status: Passed | Failed | DidNotRun, observed_writes, pre_tree_digest, post_tree_digest, tree_unchanged, findings, repair_plan_blocked_by }`.

## Invariants

* **FOS-INV-14:** Witness chain and configuration head checks verify hash continuity end to end without modifying any log file (`fos-bmkt`, `fos-3yqs`).
* **FOS-INV-15:** Atlas projection agreement is checked by rebuilding derived state in memory from Witness without touching on-disk state (`fos-bmkt`, `fos-3yqs`).
* **FOS-INV-22:** Depot content-addressed object integrity is verified by recomputing BLAKE3 digests read-only (`fos-bmkt`, `fos-3yqs`).

## Failures

* **Any write attempted during diagnosis (`fos-3yqs`):** Fails closed immediately (`WriteAttemptedDuringDiagnosis`), even if written bytes equal prior bytes.
* **Damaged fixture with missing repair prerequisite (`fos-bmkt`):** Reports both the primary corruption finding and the missing repair prerequisite (`MissingRepairPrerequisite`) with `overall_status = Failed`, `observed_writes = 0`, and `tree_unchanged = true`.
* **Missing profile root:** Reports `DidNotRun` (`status = did-not-run`), never falsely green.

## Nerve interface

* **Callers:** `hosted-plane rel05`, `fos doctor`, and `scripts/test_rel05_e2e.py`.
* **Operations:** `doctor.diagnose`, `doctor.plan_repair`.

## Lab scenarios

1. `fos_3yqs_zero_writes_on_healthy_and_damaged_and_write_trap`: Runs diagnosis on healthy and damaged fixtures confirming `observed_writes == 0` and bit-identical pre/post tree snapshots; verifies a seeded write (even writing identical bytes!) is caught and failed immediately by the write observer.
2. `fos_bmkt_detects_seeded_faults_and_missing_repair_prerequisite`: Seeds corrupt Depot object, stale Atlas projection, and missing verified replica prerequisite; verifies `fos doctor` diagnoses every fault AND the missing repair prerequisite while leaving the image completely unchanged.

## Open questions

* **G3 automatic `--fix` approval policy (owner: operations lead):** Safe default: G2 qualifies strictly read-only diagnosis (`observed_writes == 0`); mutating repairs remain deferred to G3 behind Warden approval and copy-on-write rehearsal.
