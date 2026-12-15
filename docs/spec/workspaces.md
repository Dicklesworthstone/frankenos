# Agent workspaces, checkpoints, merge queue and funded seal handoff (`AGT.07`)

## Scope

* **Work item:** `AGT.07` (`fos-2a224`: `fos-nyqv`, `fos-pth3`, `fos-q3mj`, `fos-fytb`, `fos-qse0`)
* **Decision:** `DEC-14` and `DEC-19` (Agent workspaces are isolated overlay branches over frozen snapshot bases with automatic pre-mutation checkpoints, fenced shared-target leases, owner-owned required-check manifests, and funded custody seals)
* **First gate:** `G2`
* **Plan references:** [§23.8 Workspaces](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#238-workspaces), [§19.2 Stage 1: the format-independent overlay (STO.08)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#192-stage-1-the-format-independent-overlay-sto08), [§18.10 Path leases with fencing (STO.14)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#1810-path-leases-with-fencing-sto14)
* **Principal:** `ffsd` workspace manager (`crates/services/ffsd/src/workspace.rs`) composing `BranchStack` (`STO.08`) and `PathLeaseFencer` (`STO.14`).
* **Supported increment:**
  1. Versioned workspace roots and isolated sibling forks (`fos-nyqv`): forks multiple independent workspaces from one frozen snapshot root; mutating one workspace's files and `.git/index` leaves every sibling workspace and the shared base byte-for-byte unchanged, with separate upper quota accounting.
  2. Automatic checkpoints and overlapping lease revocation (`fos-pth3`): automatically records an undo checkpoint strictly before every publishing/promoting intent and every bulk delete—and records ZERO checkpoints for an unchanged branch. Revoking a shared-target lease before promotion blocks the stale writer from altering the target OR discarding its undo checkpoint.
  3. Pinned-root merges, merge drivers, and owner-controlled required-check manifests (`fos-q3mj`): merges scratch proposals against pinned `(target_head_digest, check_manifest_digest)` without mutating the target during merge; supports `AppendOnly` and `RangeOverlay` merge drivers (falling back to structured conflict reports when predicates fail); rejects proposer attempts to drop a required check (`CheckManifestOwnerRequired`); forces revalidation if the owner replaces the check manifest OR target head moves after a scratch merge; refuses mutated check working copies; and cuts power on both sides of the atomic root switch with zero unchecked trees, ref mismatches, or duplicate promotions.
  4. Funded seal handoff across stalled sealing (`fos-fytb`): closing the workspace region while sealing stalls releases writer live work (`writer_region_live_work == 0`), preserves funded custody under `SealPhase::FrozenPendingDurability`, and grants NO premature durability claim until the funded custodian completes durability commit.
* **Exclusions:** Multi-node remote git hosting (`RUN.03`) and FrankenGit native merge crates (covered under `RUN.03` qualification).

## Objects and transitions

* **`WorkspaceRegistry` / `Workspace`:** Owns a pinned target `BranchStack`, a `PathLeaseFencer`, a target-owner-controlled `CheckManifest` (`manifest_gen`, `owner_principal`, `required_checks`, `manifest_digest`), active forked `Workspace` instances, automatic `UndoCheckpoint` history, and queued `MergeProposal` records.
* **`MergeDriver`:** `AppendOnly` (both sides strictly append suffixes to identical base prefix; deterministically concatenates left then right suffix) and `RangeOverlay` (disjoint byte ranges modified on equal-length files); predicate failure yields a structured `WorkspaceConflict { path, kind, base_digest, ours_digest, theirs_digest }`.
* **`MergeProposal`:** Pinned to `(base_head_digest, check_manifest_digest, merged_digest, check_working_copy_digest, verified_checks)`. Transitions `Proposed -> Checked -> Promoted` (or `StaleManifest` / `TargetHeadMoved` / `CheckWorkingCopyMutated` / `RolledBackOnPowerCut`).
* **`CustodySeal`:** Transitions `FrozenPendingDurability` (stalled after workspace close; `durable_claimed = false`, `funded_custody_alive = true`, `writer_region_live_work = 0`) -> `DurableSnapshot` (only after funded custodian commits!).

## Invariants

* **FOS-INV-04:** Closing a workspace region while sealing stalls leaves zero surviving writer work (`writer_region_live_work == 0`) while preserving separately funded seal custody without premature durability claims (`fos-fytb`).
* **FOS-INV-18:** A revoked shared-target path lease token fences both target promotion and undo-checkpoint discard (`fos-pth3`).
* **FOS-INV-19:** No unchecked tree, stale check manifest, mutated check working copy, ref mismatch, or duplicate promotion becomes visible across power cuts on either side of the atomic root switch (`fos-q3mj`).

## Failures

* **Stale lease promotion or undo-checkpoint discard (`fos-pth3`):** Fails closed with `LeaseFenceRefused`, leaving both target root and undo checkpoint intact.
* **Proposer removing required check (`fos-q3mj`):** Fails closed with `CheckManifestOwnerRequired`; only the target owner's configuration transaction may alter `CheckManifest`.
* **Check manifest or target head moved after scratch merge (`fos-q3mj`):** Promotion fails closed with `RevalidationRequired { reason }` and zero ref movement until re-checked against the current manifest and head.
* **Check working copy mutated or power cut before root switch (`fos-q3mj`):** Promotion fails closed (`CheckWorkingCopyMutated` or atomic pre-switch rollback), leaving the target at the previous verified state; power cut after switch preserves exact promoted state and rejects duplicate promotion (`DuplicatePromotionRefused`).
* **Premature durability claim during stalled seal (`fos-fytb`):** Querying durability before custodian commit reports `FrozenPendingDurability` (`durable_claimed == false`).

## Nerve interface

* **Callers:** `ffsd agt07`, `fos workspace create | checkpoint | undo | propose | promote | seal`, and `scripts/test_agt07_e2e.py`.
* **Operations:** `workspace.fork`, `workspace.bulk_delete`, `workspace.update_check_manifest`, `workspace.propose_merge`, `workspace.run_checks`, `workspace.promote`, `workspace.close_with_stalled_seal`, `workspace.complete_funded_seal`.

## Lab scenarios

1. `fos_nyqv_sibling_fork_index_isolation_and_auto_checkpoint_policy`: Forks two workspaces from one snapshot, mutates one workspace's `.git/index` and files, proves sibling and base are untouched, verifies zero checkpoints on unchanged branches, and verifies automatic checkpoints precede bulk deletes and promotions.
2. `fos_pth3_revoked_shared_target_lease_blocks_promotion_and_undo_discard`: Revokes a shared-target lease before promotion and proves the stale writer cannot alter the target or discard its undo checkpoint.
3. `fos_q3mj_check_manifest_owner_revalidation_merge_drivers_and_switch_power_cuts`: Exercises `AppendOnly` & `RangeOverlay` merge drivers + conflict fallback, blocks proposer from dropping a required check, replaces the check manifest after scratch merge (forcing revalidation), rejects mutated check working copy, and cuts power on both sides of the root switch (zero unchecked trees or duplicate promotions).
4. `fos_fytb_stalled_seal_custody_survival_and_e2e_harness`: Closes a workspace while sealing stalls (verifies `writer_region_live_work == 0`, funded custody alive, zero premature durability claim, then durable completion) and runs `scripts/test_agt07_e2e.py` twice cleanly.

## Open questions

* None for G2; native FrankenGit merge crates remain tracked under `RUN.03`.
