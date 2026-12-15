# Hosted dogfooding and migration tooling (`HST.04`)

## Scope

* **Work item:** `HST.04` (`fos-lfrzt`: `fos-u8ad`, `fos-koil`, `fos-074o`)
* **Decision:** `DEC-27` (hosted plane runs beside existing swarm tools without stopping, restarting, or modifying live services or data stores; cut-over of each function is an explicit owner decision)
* **First gate:** `G1`
* **Plan references:** [§31.6 The hosted embedding](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#316-the-hosted-embedding), [§23.7 Mail and leases](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#237-mail-and-leases)
* **Principal:** Isolated read-only migration importer, compatibility alias router, and two-week parallel-run shadow comparator operating inside `crates/services/hosted-plane`.
* **Supported increment:**
  1. Read-only import of existing mail archive and session transcript fixtures strictly via `File::open`, preserving exact source bytes (verified by pre/post BLAKE3 digest) and deriving deterministic stable IDs so replaying the same fixture twice yields zero duplicate imports (`fos-u8ad`).
  2. §23.7 compatibility alias resolution mapping legacy swarm tool names (`macro_start_session`, `register_agent`, `ensure_project`, `send_message`, `reply_message`, `fetch_inbox`, `acknowledge_message`, `file_reservation_paths`, `renew_file_reservations`, `release_file_reservations`, `force_release_file_reservation`, `check_file_reservation_conflicts`, `acquire_build_slot`, `search_messages`, `whois`) onto canonical Nerve methods while reporting honest `COOPERATIVE_GATE` / `OBSERVE_ONLY` posture (`fos-u8ad`, `fos-koil`).
  3. Two-week (14-interval) shadow-run agreement evaluator comparing legacy tool outcomes with hosted plane outcomes beside untouched legacy services; omitting even one interval explicitly reports the missing interval and withholds agreement credit (`fos-koil`).
  4. Integrated two-attempt clean-fixture E2E script (`scripts/test_hst04_e2e.py`, `fos-074o`).
* **Exclusions:** Automatic live cut-over, modifying or stopping live host daemons, or claiming native kernel fencing on the hosted profile.

## Objects and transitions

* **`ReadOnlyArchiveImporter`:** Opens source JSONL mail archive and session transcript fixtures strictly read-only, computes pre-import BLAKE3 digests, derives deterministic content-scoped IDs (`imp_mail_<hex>` and `imp_sess_<hex>`), imports unseen records into isolated `HostedWitness` + `HostedAtlas` inside `ProfileJail`, deduplicates already-imported stable IDs without appending duplicate Witness entries, and verifies post-import source BLAKE3 digests match pre-import digests bit-for-bit.
* **`CompatAliasTable`:** Pure lookup table mapping §23.7 legacy tool names to canonical Nerve methods with explicit hosted advisory posture notes (`COOPERATIVE_GATE` / `OBSERVE_ONLY`).
* **`ShadowComparisonReport`:** Evaluates a frozen 14-day (`1..=14`) window of `ShadowInterval` observations (`day`, `checked_ops`, `agreed_ops`, `divergent_ops`, `legacy_service_mutated`). Grants `agreement_credit = true` ONLY when all 14 intervals are present (`missing_intervals.is_empty()`), every interval has non-zero checked ops with `divergent_ops == 0`, and `legacy_service_mutated == false`.

## Invariants

* **FOS-INV-15:** Imported records enter Witness deterministically and rebuild identically into Atlas without modifying external sources (`fos-u8ad`).
* **FOS-INV-21:** Compatibility aliases emit typed `Hosted` envelopes carrying honest mediation posture (`COOPERATIVE_GATE` or `OBSERVE_ONLY`, `kernel_fencing=false`) (`fos-u8ad`, `fos-koil`).
* **FOS-INV-32:** Replaying a read-only archive twice leaves the Atlas visible cut digest and record counts invariant (`imported_new == 0` on second pass, `fos-u8ad`).
* **FOS-INV-57:** Source fixture provenance, deterministic stable import IDs, and shadow-window completeness remain independently verified so missing intervals cannot masquerade as agreement (`fos-koil`).

## Failures

* **Source mutation attempt or live-path overwrite:** Importer never opens source fixtures for writing; any mismatch between pre-import and post-import BLAKE3 digest fails closed with `SourceMutated`.
* **Duplicate replay (`fos-u8ad`):** Replaying an archive twice deduplicates by stable ID and appends zero duplicate records.
* **Omitted shadow interval (`fos-koil`):** Any missing day in `1..=14` reports `missing_intervals`, sets `verdict = "INCOMPLETE_WINDOW"`, and withholds agreement credit (`agreement_credit = false`).
* **Shadow divergence or legacy mutation:** Any interval with `divergent_ops > 0` or `legacy_service_mutated == true` fails agreement (`agreement_credit = false`).

## Nerve interface

* **Callers:** `hosted-plane hst04`, `scripts/test_hst04_e2e.py`, and swarm migration operators.
* **Compatibility aliases (§23.7):** `macro_start_session`/`register_agent`/`ensure_project` -> `session.start`; `send_message`/`reply_message` -> `mail.send`/`mail.reply`; `fetch_inbox`/`fetch_inbox_events` -> `mail.inbox`/`mail.events`; `acknowledge_message`/`mark_message_read` -> `mail.ack`/`mail.mark_read`; `file_reservation_paths`/`renew_file_reservations`/`release_file_reservations`/`force_release_file_reservation`/`check_file_reservation_conflicts` -> `lease.acquire`/`lease.renew`/`lease.release`/`lease.revoke`/`lease.check`; `acquire_build_slot`/`renew_build_slot`/`release_build_slot` -> `slot.acquire`/`slot.renew`/`slot.release`; `search_messages`/`whois` -> `mail.search`/`agent.show`.

## Lab scenarios

* **Embedding:** `Hosted` (real read-only file fixtures on host disk, isolated Witness/Atlas profile root, and deterministic shadow interval evaluator).
* **Frozen case matrix (`scripts/test_hst04_e2e.py` and `crates/services/hosted-plane/tests/hst04.rs`):**
  1. `fos-u8ad`: replay one read-only mail archive + session transcript fixture twice; verify source bytes/BLAKE3 digests are preserved, stable identities are identical, and second pass imports `0` duplicates while leaving Atlas `cut_digest` unchanged.
  2. `fos-koil`: verify full 14-day shadow run earns agreement credit; omit day 7 from the 14-day window and verify `missing_intervals == [7]` with `agreement_credit == false`; verify any legacy mutation or divergence also withholds credit.
  3. `fos-074o`: two clean-fixture E2E attempts verify determinism, redacted diagnostics, clean teardown, and rejection of seeded negative controls.

## Open questions

* **OQ-HST04-01 (Owner: Operator):** Live swarm-host cut-over of individual functions after 14 real calendar days of shadow execution remains an explicit operator decision (`DEC-27`); `HST.04` tooling never modifies or stops live services automatically.
