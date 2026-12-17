# System image, slots and updates (`STA.08`)

## Scope

* **Work item:** `STA.08` (`fos-3uook`: `fos-uwmif`, `fos-g6uik`, `fos-hgl71`, `fos-sj7rg`, `fos-0c1ty`, `fos-sulbf`, `fos-jtrdg`)
* **Decision:** `DEC-14` / `OQ-38` (A/B immutable slots with fixed Stage-0 stubs, separated two-segment cold update journal and warm operational ledger, bounded 3-attempt trial boots with configurable healthy-boot threshold `k in 1..=3`, separate R3 monotonic rollback-floor advancement, and generation-fenced post-commit format migrations)
* **First gate:** `G3`
* **Plan references:** [§21.3 System image, slots and updates (STA.08)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#213-system-image-slots-and-updates-sta08), [§22.9 Boot integrity and executable admission](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#229-boot-integrity-and-executable-admission)
* **Principal:** `fos-image` update protocol engine (`crates/tools/fos-image/src/update.rs`) composing `ColdUpdateJournal` (`FOSJRNL1`), `ed25519_sign`, and `fos-kernel-crypto`.
* **Supported increment:**
  1. Inactive-slot staging with zero routine FAT/ESP writes (`fos-uwmif`): signed channel index expiry check, Ed25519 manifest signature check, format-table compatibility check, chunked inactive-slot staging with interruption recovery proving both ESP FAT partitions remain byte-identical across routine updates and mid-staging power cuts.
  2. Cold vs warm journal separation (`fos-g6uik`): `ColdUpdateJournal` (`FOSJRNL1`) owns slot selection, attempts, credits, and floor; `WarmUpdateLedger` (domain-separated `FOS-WARM-UPDATE-V1\0` HMAC) owns health evidence and Witness `StateChange` records. Replaying an old warm declaration against a new cold trial is rejected without mutating selector state; 10,000 Witness segment seals produce zero cold writes.
  3. Independent healthy-boot counting and crash-cut enumeration (`fos-hgl71`): thresholds `k = 1, 2, 3`, 3 total attempts, unique non-reused `boot_id` per debited boot, idempotent duplicate ignoring, stale/late/foreign refusal, watchdog deadline rollback without credit, commit on final attempt `3/3`, zero 4th trial boot, and exhaustive power cuts around debit, warm health write, cold credit, and Witness write.
  4. Interrupted rollback-floor advancement (`fos-sj7rg`, `UCR-36`): separate R3 `FloorPending` fence forbidding normal launches/old-slot fallback/further staging/ordinary secret release until reconciled; pre-separator loader-only NV increment (post-separator service calls denied); recovery after lost increment reply without double advancement or booting below fence; strictly monotone floor with no lowering API.
  5. Spent authority surviving rollback (`fos-0c1ty`): single-use grants spent during a trial persist in an independent monotonic spent-authority store outside the rolled-back slot and remain refused after rollback to the prior slot.
  6. Post-commit migration fencing & dual-corrupt-journal authenticated recovery (`fos-sulbf`): blocks irreversible format migration during trial or when the last compatible recovery reader is withdrawn, fences stale writers from older write generations, verifies trial log decoding under committed decoders, and performs authenticated recovery over signed slot manifests when both cold-journal segments are corrupted.
* **Exclusions:** Physical TPM 2.0 NV hardware counter execution and bare-metal reference-machine power-cut drills (qualified at G3 HIL `LAB.12`).

## Objects and transitions

Stage a nonempty payload in nonempty chunks. Split it evenly over the
requested count, giving any extra bytes to the first chunks. Use at
least one chunk and at most one per byte. A cut at zero preserves the
old inactive slot. A cut after any write, including the last one before
readback, leaves an unverified slot that cannot arm. Reject a cut past
the final chunk before modifying either slot. Only a complete readback
against the signed length and digest can publish a staged slot.

A trial debit spends one attempt and reserves a unique boot ID. A power
cut before handoff consumes both. Report the interruption separately from
a launch, clear the active boot and refuse health for the spent ID. Refuse
ID exhaustion before publishing any change. A watchdog restart reconciles
timely authenticated health for the previous launch before spending the
next attempt. Recheck its identity, deadline and selected image on recovery.
Keep intermediate declarations warm until the next debit or rollback.
Cut after the final warm write and require the same commit as an uninterrupted
run, including on the third attempt. Count the arm, each debit and the
terminal decision separately. No intermediate credit gets its own publication.
After rollback retain the failed ID and digest together. Reusing either
requires fresh explicit admission. The simulator has no such override.
It retains earlier failures across subsequent rollbacks and authenticated
journal reconstruction, and identifies the original failed trial on refusal.

Bind a simulated floor decision to the host, old and target counters,
release payload and manifest, trial ID for a conditional decision, and
permitted fallback. Without explicit consent to lose the fallback, require
a previously committed alternate that still verifies, reads the selected
formats and meets the new floor. Staging bytes alone proves no boot health.
Recheck the decision before publishing a security commit, including after
an interrupted warm write. Use simulated wall time for expiry, separately
from health deadline ticks. After publication finish the original transition
even if its admission window has ended. A lost reply at the target requires
finalization without another counter write.

In the simulated owner, prepare a format change only after a separate
floor transition has finalized for this committed manifest. Check that
the committed image, every remaining fallback and a pinned recovery reader
can read the retained history and the new Witness and filesystem versions.
Keep the journal version fixed. A recovery reader cannot replace a bootable
slot. During a trial, check the recorded Witness versions before credit.

Retain the floor decision ID and requested version together across a cut.
While that intent is pending keep the old writer active and block competing
updates. Recheck readers and slots on publication. Retrying the same intent
after a lost reply returns its generation without advancing it again.
Reject stale writers and wrong formats before appending. Protect the last
compatible recovery reader against removal and replacement after publication.
Check retained versions again during staging, arming, launch and recovery.
This models publication in retained simulator state. It does not exercise
real filesystem root replacement, durable media or a hardware rollback floor.

When a cold commit precedes its Witness append, retain the committed trial
ID, boot ID, slot and payload digest in the simulated selector owner. Match
them to the selected commit and finish the missing record exactly once
before a new launch or update. Recovery must not grant a second credit,
spend a new attempt, or allow a launch through a pending floor fence.

The simulated owner retains a cold selector outside the mutable partition
as defined in [boot](boot.md#cold-selector-recovery-ucr-20-fos-8anmv).
Publish only after reading back the authenticated spare. Advance by one
generation per publication, including a combined health credit and next
debit. Before publication the old sector must remain intact. After publication
loss of the selected sector must stop normal boot. Rebuilding after loss of
both sectors must advance the selector and respect any pending floor fence.
The simulation keeps this state in memory and makes no TPM durability claim.

* **`SignedChannelIndex` & `SignedSlotManifest`:** RFC 8032 Ed25519-signed channel metadata (with `expires_at_secs`) and slot payload manifest (with `rollback_counter`, `security_release`, and `FormatTable`).
* **`UpdateEngine`:** Coordinates `ColdUpdateJournal` (16 KiB dual-segment `FOSJRNL1` partition), `WarmUpdateLedger`, dual ESP buffers (`esp_a`, `esp_b`), dual slots (`slot_a`, `slot_b`), `MonotonicNvCounter`, `SpentAuthorityStore`, and `MigrationFence`.
* **`FloorPendingFence`:** Published atomically with commit for R3 floor increases; permits only pre-separator loader reconciliation (`old <= actual < target`) and finalizes by exact `auth_id` at `actual == target`.
* **`MigrationFence`:** Tracks active `write_generation`, pinned dual-generation recovery readers, and blocks irreversible publication or stale-generation writes whenever safety preconditions fail.

## Invariants

* **FOS-INV-17:** Every modeled crash cut across staging, arming, debiting, health crediting, rollback, floor advancement, and post-commit migration leaves a bootable committed slot or a deterministic `FloorPending` fence that rolls forward without corruption (`fos-uwmif`, `fos-hgl71`, `fos-sj7rg`).
* **FOS-INV-26:** Healthy-boot threshold `k` is bounded to `1..=3` (default `1`), total trial attempts never exceed 3, duplicate health declarations never double-credit, and warm records never mutate cold slot selection directly (`fos-g6uik`, `fos-hgl71`).
* **FOS-INV-29:** Spent single-use authority and monotonic rollback floors are never rewound by trial rollback or dual-journal recovery (`fos-0c1ty`, `fos-sj7rg`).

## Failures

* **Expired channel index or invalid signature:** Refused before any inactive-slot write (`ChannelIndexExpired`, `InvalidChannelSignature`, `InvalidManifestSignature`).
* **Interrupted inactive-slot staging (`fos-uwmif`):** Committed slot remains untouched and bootable; both FAT ESPs remain byte-identical with zero ESP writes.
* **Replayed warm declaration (`fos-g6uik`):** Rejected (`StaleOrForeignHealthDeclaration`) with zero selector mutation.
* **Exhausted attempts or missed watchdog deadline (`fos-hgl71`):** Automatically falls back to committed slot, disqualifies failed `(trial_id, candidate_digest)`, discards trial settings, and never launches a 4th trial boot.
* **Lost NV counter reply or post-separator increment (`fos-sj7rg`):** Post-separator increment fails closed (`PostSeparatorFloorIncrementForbidden`); lost reply reconciles observed NV value under `FloorPending` without double advancement or lowering the floor.
* **Reused single-use grant after rollback (`fos-0c1ty`):** Fails closed (`GrantAlreadySpent`).
* **Missing recovery reader or stale migration writer (`fos-sulbf`):** Fails closed (`MissingCompatibleRecoveryReader`, `StaleWriterGenerationFenced`).
* **Both cold-journal segments corrupted (`fos-sulbf`):** Operational entry refuses (`RecoveryEnvironmentRequired`); authenticated recovery rejects unsigned, below-floor, retired, and failed-trial candidates and restores only the valid committed slot.

## Nerve interface

* **Callers:** `fos-image sta08 <case-id|--self-test>`, `fos update stage | arm | status | rollback | floor-raise`, and `scripts/test_sta08_e2e.py`.
* **Operations:** `update.stage`, `update.arm`, `update.debit`, `update.credit_health`, `update.raise_floor`, `update.reconcile_floor`, `update.migrate`, `update.authenticated_recover`.

## Lab scenarios

1. `fos_uwmif_interrupted_staging_zero_fat_writes`: Interrupts routine staging midway through the inactive slot, verifies committed image survives intact and both FAT ESPs remain byte-identical with 0 FAT writes; also rejects expired channel index and invalid manifest signature.
2. `fos_g6uik_cold_warm_separation_and_witness_endurance`: Replays an old warm health declaration against a new cold trial (rejected with zero selector change) and runs 10,000 Witness segment seals with zero cold-journal writes.
3. `fos_hgl71_thresholds_1_to_3_duplicates_watchdog_and_crash_cuts`: Enumerates thresholds `k = 1, 2, 3`, duplicate/stale/lost declarations, watchdog deadline rollback, commit on final 3rd attempt, zero 4th trial boot, endurance bound (`<= 5` cold writes), and power cuts at every debit/credit/Witness boundary.
4. `fos_sj7rg_interrupted_floor_pending_and_monotonicity`: Cuts power and loses NV counter reply after partial floor step (`1 -> 2` toward `3`), reconciles cleanly under `FloorPending` without double advancement, rejects post-separator increments and floor decreases, and blocks booting below the fence.
5. `fos_0c1ty_spent_grant_survives_trial_rollback`: Spends a single-use grant during a Slot B trial, fails and rolls back to Slot A, and refuses reuse of the same grant under Slot A.
6. `fos_sulbf_migration_reader_fence_trial_decoder_and_dual_journal_recovery`: Withdraws the last compatible recovery reader before format migration (blocked), fences a stale writer from an older generation, verifies trial log decodes under committed decoders, and runs authenticated recovery after corrupting both cold-journal segments.

## Open questions

* **OQ-69 (owner: project owner):** Whether ordinary (non-security) releases should advance the rollback floor automatically after a configured number of healthy days. Safe default: rollback floor advancement requires explicit R3 authorization (`control.admin`) for both ordinary and security releases.
