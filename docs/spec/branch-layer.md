# Format-independent branch layer (`STO.08`)

## Scope

* **Work item:** `STO.08` (`fos-0uhq2`: `fos-o63d`, `fos-l0zx`, `fos-8mri`, `fos-0ro0`, `fos-6lnc`, `fos-hfox`, `fos-awys`, `fos-ispp`, `fos-meb7`)
* **Decision:** `DEC-16` (format-independent overlay branch layer over frozen bases, stable virtual inodes, quota-enforced copy-up, journaled whiteouts, incremental diff/merge, funded seal handoff, and crash-recoverable compaction)
* **First gate:** `G2`
* **Plan references:** [§19.1 Semantics](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#191-semantics), [§19.2 Stage 1: the format-independent overlay (STO.08)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#192-stage-1-the-format-independent-overlay-sto08), [§19.3 Merge](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#193-merge), [§23.8 Workspaces](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#238-workspaces)
* **Principal:** `ffsd` branch layer (`crates/services/ffsd/src/branch.rs`) operating over frozen base roots and journaled upper layers, coordinating with `PathLeaseFencer` (`STO.14`) to lock bases against external mutation.
* **Supported increment:**
  1. Persistent stable virtual inodes and origin indices (`fos-o63d`): preserves both hard-linked aliases' virtual inode numbers (`v_ino`) across copy-up, compaction, remount, and subsequent inode allocation without inode number reuse.
  2. Preallocated copy-up with mapping invalidation and quota enforcement (`fos-l0zx`): rejects writing one byte to a mapped lower file larger than remaining quota at write time (`QuotaExceeded`) without staging any upper bytes or rebinding mappings; successful copy-up invalidates lower mappings atomically.
  3. Journaled whiteouts and multi-name renames (`fos-8mri`): crashing during a lower-file rename with whiteout recovers either the exact original pair or the complete new binding plus hidden source—never a duplicate live pair or lost file.
  4. Hidden lower hard links and metadata-only copy-ups (`fos-0ro0`): hiding one lower hard link and changing only metadata (`chmod`) through another excludes hidden index links from visible `nlink` counts while retaining original lower data without duplicating payload bytes.
  5. Open unlinked files across snapshots (`fos-6lnc`): unlinking an open file, taking a snapshot, and reusing its old name preserves the anonymous open handle's exact bytes and read offset until final close without leaking it into the snapshot or new path.
  6. Incremental directory-root diff and 3-way merge (`fos-hfox`): edits to disjoint subtrees on opposite branches both apply cleanly while a conflicting path produces the exact conflict set matching an independent full-tree walk.
  7. Freeze active branch and funded seal handoff (`fos-awys`): closing the writer region and losing the seal reply recovers the exact same sealed root by `seal_id` with zero duplicate publication and zero work surviving in the closed region (`FOS-INV-04`).
  8. Interrupted snapshot and compaction recovery (`fos-ispp`): interrupting compaction after preparing new layers recovers the Witness-selected stack and verifies every retained snapshot's BLAKE3 digest.
* **Exclusions:** Native block-level copy-on-write FFS-N (`STO.11`/`STO.12`, G3–G4) and `PL-fsmeta` bare-metal hardware benchmark cells (`STO.16`).

## Objects and transitions

* **`BranchStack`:** Holds an immutable `BaseLayer` (locked via internal base lease in `STO.14`), monotonic `next_v_ino` persisted across remount/compaction, an `OriginIndex` mapping lower `(lower_ino -> v_ino)`, writable `UpperLayer` (data entries, metadata-only overlays, whiteouts, open anonymous handles), a journaled `BranchOpLog`, and a `WitnessRootLog` of committed stack/snapshot digests.
* **`VirtualNode`:** Carries stable `v_ino: u64`, `origin_lower_ino: Option<u64>`, `mode: u32`, `data: Option<Vec<u8>>` (`None` on metadata-only copy-up, reading through to lower data!), and visible hard-link reference tracking excluding internal origin-index links (`fos-0ro0`).
* **`OpenHandle`:** Holds `(handle_id, v_ino, offset, anonymous_data: Option<Vec<u8>>)`. When the last visible link is unlinked while open, its bytes detach into `anonymous_data` and survive snapshots and name reuse until `close_handle` (`fos-6lnc`).
* **`SealJob`:** Funded seal handoff keyed by `seal_id` (`FrozenPendingDurability → Sealing → DurableSnapshot | SealFailed`). Retrying with the same `seal_id` after a lost reply returns the identical committed root digest without duplicate publication (`fos-awys`).
* **`CompactionTx`:** Stages new compacted layers privately without mutating the Witness-selected active stack until a single atomic root switch; crashes before the Witness commit recover the prior stack and all retained snapshot digests (`fos-ispp`).

## Invariants

* **FOS-INV-04:** Closing the writer region after freezing a branch leaves zero live work in the writer region while funded seal completion proceeds under the surviving seal owner (`fos-awys`).
* **FOS-INV-16:** Copy-up atomically invalidates lower mappings; quota failure stages zero upper bytes and keeps lower mappings intact (`fos-l0zx`).
* **FOS-INV-17:** Crash recovery across lower-file rename with whiteout (`fos-8mri`) or interrupted compaction (`fos-ispp`) yields an exact atomic pre- or post-commit namespace matching the Witness-selected stack and every retained snapshot digest.

## Failures

* **Quota exhaustion on mapped lower file (`fos-l0zx`):** Rejected at write with `QuotaExceeded`; zero bytes staged, mapping generation unchanged.
* **Crash mid-rename with whiteout (`fos-8mri`):** Uncommitted rename journal record rolls back cleanly to original pair; committed record recovers complete destination binding + source whiteout.
* **Writer region close + lost seal reply (`fos-awys`):** Writer region rejects further writes with `BranchFrozen`; retry by `seal_id` returns the exact committed `DurableSnapshot` root without duplicate publication.
* **Conflicting 3-way merge (`fos-hfox`):** Disjoint edits are computed cleanly and conflicting paths are returned in a deterministic sorted conflict set without silently overwriting either side.
* **Crash during compaction before Witness switch (`fos-ispp`):** Unreferenced staged compaction layers are discarded and the Witness-selected stack + every snapshot digest verify intact.

## Nerve interface

* **Callers:** `ffsd` CLI (`ffsd sto08`), `AGT.07` Workspaces, `GFT.10` Linux zones, and `scripts/test_sto08_e2e.py`.
* **Operations:** `branch.create`, `branch.write`, `branch.chmod`, `branch.rename`, `branch.unlink`, `branch.open`, `branch.read`, `branch.close`, `branch.snapshot`, `branch.diff`, `branch.merge`, `branch.freeze_seal`, `branch.compact`.

## Lab scenarios

1. `fos_o63d_fos_0ro0_stable_virtual_inodes_origin_index_and_metadata_only_copyup`: Compacts a copied-up hard-linked file, remounts, allocates a new inode (verifying alias identity stability and zero number reuse), hides one lower hard link and changes metadata through another (verifying hidden index links excluded from `nlink` and original data retained).
2. `fos_l0zx_fos_6lnc_quota_copyup_refusal_and_open_unlinked_snapshot_handle`: Rejects 1-byte write to a mapped lower file exceeding quota with zero staged bytes or mapping rebind; unlinks an open file, snapshots, reuses the old name, and verifies anonymous handle bytes & offset persist until final close.
3. `fos_8mri_fos_hfox_whiteout_rename_crash_and_incremental_diff_merge`: Cuts across every step of lower-file rename with whiteout (verifying atomic pre/post recovery); runs disjoint + conflicting edits on two branches and verifies incremental diff/merge against an independent full-tree walk.
4. `fos_awys_fos_ispp_funded_seal_handoff_compaction_crash_and_e2e_harness`: Closes writer region and drops seal reply (verifying idempotent recovery by `seal_id` and zero surviving writer work), interrupts compaction after layer prep (verifying Witness-selected stack and all snapshot digests), and executes `scripts/test_sto08_e2e.py` across two clean attempts.

## Open questions

* None beyond plan §19.2; directory redirect optimization falls back to explicit copy-up on rename (`EXDEV`) where unsupported.
