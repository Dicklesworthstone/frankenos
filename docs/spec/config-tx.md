# Configuration as transactions (`STA.07`)

## Scope

* **Work item:** `STA.07` (`fos-qbvtt`: `fos-vezt`, `fos-ckj7`, `fos-a2p2`)
* **Decision:** `DEC-15` (Authoritative system, zone, service, and principal configuration is stored strictly as an append-only hash-chained transaction log over Witness; generated Linux-zone files never flow back into truth)
* **First gate:** `G2`
* **Plan references:** [§21.4 Configuration as transactions (STA.07)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#214-configuration-as-transactions-sta07), [§21.3 System image, slots and updates (STA.08)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#213-system-image-slots-and-updates-sta08)
* **Principal:** `hosted-plane` configuration transactor (`crates/services/hosted-plane/src/config.rs`) backed by `HostedWitness`.
* **Supported increment:**
  1. Schema-typed keys and authority-head conditional commits (`fos-vezt`): every key declares its value type, default, scope (`System`, `Zone`, `Service`, `Principal`), owner principal, validator bounds, `requires_restart`, and `guarded` flag. Commits require exact predecessor `expected_authority_head`; racing two valid edits with the same predecessor commits strictly one, returns `AuthorityHeadMismatch` with the current head and intervening changes to the loser, and never mutates generated views for rejected batches.
  2. One-way generated zone views: `/etc/resolv.conf`, `/etc/hosts`, and `/etc/passwd` projections are derived deterministically from committed configuration state; external writes to generated files are detected and ignored (never promoted back into authoritative configuration).
  3. History preservation and authority-retaining rollback: rollback appends a brand-new `StateChange` batch restoring prior effective values, strictly advancing `authority_head` and `revision` without ever rewinding spent authority or rewriting history.
  4. Config-only guarded trials and early-boot freeze (`fos-ckj7`): bounded per-slot early-boot configuration overlay, shared-early-config freeze during an image trial, and guarded configuration-only trials that automatically append a revert batch restoring last-known-good settings while advancing history and retaining spent authority whenever health credit is withheld (lab cuts both before and after health credit).
* **Exclusions:** Live UEFI boot-slot selection and kernel boot-time image trial execution (handled by `STA.08` at G3 and `fos-boot`/`fos-image` `REL.01`).

## Objects and transitions

* **`ConfigSchema` / `ConfigKeySpec`:** Declares `key`, `kind` (`Text`, `Uint`, `Bool`), `default`, `scope`, `owner_principal`, `requires_restart`, `guarded`, `early_boot_shared`, and validator bounds. Unknown keys, wrong value types, or unauthorized callers fail closed before any state transition.
* **`ConfigBatch` / `ConfigRevision`:** Immutable transaction `(revision: u64, prev_head: String, new_head: String, principal: String, changes: BTreeMap<String, ConfigValue>, kind: BatchKind)` recorded as a Witness `OpCommit` with `method = "config.commit"` (`"config.rollback"` for a rollback, which older logs also call `config.commit`), `batch_kind` (`commit`, `rollback`, `guarded_trial` or `guarded_trial_revert`), the revision, both heads and the values. A trial also records its `trial_id`, server `started_ms`, and `deadline_ms` (`started_ms + window_ms`, where `window_ms` is in `1_000..=86_400_000`; older logs from before this change carry only `deadline_tick`).
* **The log is the only source** (`fos-zckc7.15`). `ConfigTransactor::apply` takes in one record. A running server uses it after each record it wrote, and a new server uses it for the whole log, so both have the same revision, settings, trial and spent authority. A wall-clock trial that was running stays active across a restart until its server `deadline_ms`. Once the server clock passes `deadline_ms` (`now > deadline_ms`) or steps backward before `started_ms` (`now < started_ms`), confirmation is refused and the server itself appends a `guarded_trial_revert` batch as principal `hosted-plane` when opening the profile, before serving a request (except read-only `plane.doctor` and `dry_run` previews), and from the server's idle loop without waiting for requests. A backward clock step before `started_ms` ends the trial immediately so a clock step cannot extend a trial indefinitely; a forward clock jump past `deadline_ms` (for example after host sleep or an NTP step forward) likewise ends the trial early and reverts it to last-known-good (fail-closed, never leaving a trial active past its wall-clock deadline). Legacy trials opened from older logs that hold only `deadline_tick` never expire on the clock and end only by an explicit `config.trial.eval` using `health_credited` alone.
* **`GuardedTrialState`:** Tracks `PendingHealth { trial_head, lkg_head, lkg_values, window, spent_authority_at_start }` -> `Confirmed` (on health credit while the server clock is within `started_ms..=deadline_ms`, or on health credit for a legacy `deadline_tick` trial) OR `Reverted` (when health is withheld explicitly or the server clock ends the window: appends a new `guarded_trial_revert` batch with `prev_head = trial_head`, restoring `lkg_values` while advancing `revision` and preserving every spent authority unit; automatic reverts carry principal `hosted-plane`).
* **`GeneratedZoneViews`:** Read-only derived files (`resolv.conf`, `hosts`, `passwd`) rendered strictly from `effective_values`. Calling `import_generated_edit` is explicitly refused (`GeneratedViewReadOnly`) and re-rendering restores exact authoritative bytes.

## Invariants

* **FOS-INV-14:** Configuration history is a strictly append-only hash-chained sequence anchored in `HostedWitness`; rollback and trial revert always append a new revision rather than mutating or truncating prior batches (`fos-vezt`, `fos-ckj7`).
* **FOS-INV-15:** Generated Linux-zone files and Atlas projections are deterministic functions of the committed authority head; rejected stale edits never alter generated views (`fos-vezt`).
* **FOS-INV-29:** Spent authority (one-shot grants / budget units consumed during or before a trial) is never refunded or rewound when a guarded configuration trial reverts or an operator runs `rollback` (`fos-ckj7`).

## Failures

* **Authority-head race (`fos-vezt`):** Submitting a second batch with a stale `expected_head` fails closed with `AuthorityHeadMismatch { expected, current, intervening }` and leaves effective settings and generated views unchanged.
* **Schema or owner violation:** Unknown key, out-of-range value, wrong type, or non-owner principal fails closed with `SchemaViolation` or `OwnerPermissionDenied`.
* **Shared early-config write during image trial (`fos-ckj7`):** Modifying an `early_boot_shared` key while an image trial is active fails closed with `SharedEarlyConfigFrozenDuringImageTrial`.
* **Withheld health or expired window during guarded trial (`fos-ckj7`):** Failing to credit health before the server clock passes `deadline_ms` (or if the server clock steps backward before `started_ms` or jumps forward past `deadline_ms`) refuses confirmation and automatically appends a `guarded_trial_revert` batch as principal `hosted-plane` restoring last-known-good settings while advancing `revision` and retaining spent authority. If the disk fails while writing that revert, nothing is half-committed and the next request retries. A due revert of an `early_boot_shared` key waits while an image trial is active: nothing is written, all other requests go on, `config.get` shows the trial as `pending` with a `deadline_ms` in the past, and the first request after the image trial reverts it.
* **Attempted reverse flow from generated files:** Mutating a generated file in-place never changes authoritative config; authoritative re-render overwrites the drift cleanly.
* **A record that does not fit (`fos-zckc7.15`):** The new head covers the previous head, the revision, the principal, the kind and every value. If they do not give the recorded head, if a record does not follow the last one, or if a value breaks the schema, the log is refused as damaged. So a later schema has to accept the values that are already in logs, or come with a migration.
* **Logs from before the values were recorded:** They open and their revisions count. `config.get` answers `null` for a setting whose value is unknown and lists it in `values_not_recorded`. `config.views`, a trial, and a rollback to such a revision return `CONFIG_VALUES_NOT_RECORDED`. Setting the keys again or a rollback to revision 0 ends that state.

## Nerve interface

* **Callers:** `hosted-plane sta07`, `fos config get | set | validate | log | diff | rollback | trial`, and `scripts/test_sta07_e2e.py`.
* **Operations:** `config.commit`, `config.rollback`, `config.start_trial`, `config.credit_health`, `config.expire_trial`, `config.render_views`.

## Lab scenarios

1. `fos_vezt_race_authority_head_schema_owner_and_one_way_generated_views`: Races two valid batches against the same predecessor hash (commits strictly one, returns rebase info to the loser, keeps generated views clean), enforces schema/owner checks, and proves generated file edits never flow back.
2. `fos_ckj7_config_trial_withheld_health_reverts_advancing_history_and_retaining_authority`: Cuts a guarded configuration trial both before and after health credit, verifies shared-early-config freeze during an image trial, and proves withheld health restores LKG settings while advancing history and keeping spent authority non-rewound.
3. `fos_a2p2_python_e2e_harness_passes`: Runs `scripts/test_sta07_e2e.py` twice from clean isolated profiles and verifies deterministic digests, zero canary leaks, and full event reconciliation.
4. `bus::recorded_tests::fos_zckc7_15_the_log_gives_what_was_confirmed`: Random commits, rollbacks, trials, budget changes and anchors, with restarts and failing disks, against notes that share no code with the plane.
5. `settings_across_kills` in `scripts/test_hst02_e2e.py`: Kills a real server at random moments during such changes.

## Open questions

* None for G2; live UEFI boot-slot config selection remains scoped to `STA.08` G3.
