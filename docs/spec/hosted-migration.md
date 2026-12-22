# Hosted dogfooding and migration tooling (`HST.04`)

## Scope

* **Work item:** `HST.04` (`fos-lfrzt`: `fos-u8ad`, `fos-koil`, `fos-074o`, `fos-lfrzt.1`)
* **Decision:** `DEC-27` (hosted plane runs beside existing swarm tools without stopping, restarting, or modifying live services or data stores; cut-over of each function is an explicit owner decision)
* **First gate:** `G1`
* **Plan references:** [§31.6 The hosted embedding](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#316-the-hosted-embedding), [§23.7 Mail and leases](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#237-mail-and-leases)
* **Principal:** Isolated read-only migration importer, compatibility alias router, and two-week parallel-run shadow comparator operating inside `crates/services/hosted-plane`.
* **Supported increment:**
  1. Read-only import of existing mail archive and session transcript fixtures strictly via `File::open`, preserving exact source bytes (verified by pre/post BLAKE3 digest) and deriving deterministic stable IDs so replaying the same fixture twice yields zero duplicate imports (`fos-u8ad`).
  2. §23.7 compatibility alias resolution mapping legacy swarm tool names (`macro_start_session`, `register_agent`, `ensure_project`, `send_message`, `reply_message`, `fetch_inbox`, `acknowledge_message`, `file_reservation_paths`, `renew_file_reservations`, `release_file_reservations`, `force_release_file_reservation`, `check_file_reservation_conflicts`, `acquire_build_slot`, `search_messages`, `whois`) onto canonical Nerve methods while reporting honest `COOPERATIVE_GATE` / `OBSERVE_ONLY` posture (`fos-u8ad`, `fos-koil`).
  3. Comparison of the plane's leases with the file reservations of the existing mail service, on recorded data (`src/shadow.rs`, `fos-lfrzt.1`). `shadow-record` reads the service's archive and the session transcripts, `shadow-compare` replays the recording into planes of its own. Two weeks of agreement need 14 days without a gap and enough operations (`fos-koil`).
  4. Integrated two-attempt clean-fixture E2E script (`scripts/test_hst04_e2e.py`, `fos-074o`).
* **Exclusions:** The live two-week run (`fos-lfrzt.2`), comparison of mail and sessions, automatic live cut-over, modifying or stopping live host daemons, or claiming native kernel fencing on the hosted profile.

## Objects and transitions

* **`ReadOnlyArchiveImporter`:** Opens source JSONL mail archive and session transcript fixtures strictly read-only, computes pre-import BLAKE3 digests, derives deterministic content-scoped IDs (`imp_mail_<hex>` and `imp_sess_<hex>`), imports unseen records into isolated `HostedWitness` + `HostedAtlas` inside `ProfileJail`, deduplicates already-imported stable IDs without appending duplicate Witness entries, and verifies post-import source BLAKE3 digests match pre-import digests bit-for-bit.
* **`CompatAliasTable`:** Pure lookup table mapping §23.7 legacy tool names to canonical Nerve methods with explicit hosted advisory posture notes (`COOPERATIVE_GATE` / `OBSERVE_ONLY`).
* **`Recording` (`fos-shadow-leases-1`):** What the service did between two times: grants, refusals, renewals and releases in the order of the service's own times. The first line has the window, the number of rows and the coverage. A file with fewer rows is refused. Names and paths are keyed hashes; the key stays in the profile. A recording is never written over.
* **`Tally` and `Judgement`:** Operations and disagreements for each day, the time without a recording, what was left out and why, and the verdict of the stopping rule below.

## Comparing leases

**Sources.** The archive has a file for each reservation with its start, end and release. It has no refusals, and only the last end. Refusals and renewals come from the transcripts of Claude Code and Codex, which hold each call with its answer. Coverage counts what is missing: grants without a transcript (somebody asked whose transcripts were not read, so refusals may be missing too), ends that no transcript explains, refusals without a holder in the archive, and rows, answers and files that could not be read.

**Events.** Each event is one call to a real plane that has its own profile, with the clock at the time of the event. A grant must be granted with the same end. A refusal must be refused because of a holder that the service named. A renewal must give the same end. After a release the path must be free. A lease must be there one millisecond before its end, and be gone at its end; this is reported, and counts as an operation only if it disagrees.

**Declared differences.** They count neither for nor against agreement. The report has the number of each.

| Name | Difference |
|---|---|
| `shared` | The service has shared reservations. All leases of the plane are exclusive. |
| `glob` | The service takes any pattern. The plane leases a path with all below it, so only `dir/*`, `dir/**` and `dir/**/*` have an equal. |
| `subtree` | A lease on `src` covers `src/a` in the plane. The service compares the two with `fnmatch` and finds no conflict. |
| `one_lease_per_path` | The service keeps a reservation for each request, the plane one lease for each holder and path. The release of one of several does not free the path. |
| `forced_release` | The service lets another agent end a reservation. The plane has no such call. The holder's own release stands in for it. |
| `path_outside` | The plane refuses absolute paths and paths that leave the workspace. |
| `length` | Leases are 1 second to 24 hours long. |
| `not_held` | The recording has a release or refusal, but not the reservation that it is about. |
| `service_broke_its_rule` | By its own records the service granted a path that somebody held, or did not name a holder. This is the service's defect and is in the details. |
| `after_a_disagreement` | The two sides already differ about this reservation. One defect counts once. |

Anything else is a disagreement of the class `not_explained`. It counts against the plane until a person finds the cause. The details have the line in the recording, what was expected and what was observed.

`check_file_reservation_conflicts` is not compared. The plane has no such call.

**Stopping rule.** It was fixed on 2026-12-21, before the first run. A run has to rule out that 1 in 1,000 operations or more disagree. Start with a stake of 1 on each of the bets 1, 0.75, 0.5, 0.25 and 0.1. Multiply it by `1 + bet × 0.001` for each agreement and by `1 + bet × (0.001 − 1)` for each disagreement. Stop when the average of the five stakes reaches 20. If the true rate is 0.001 or higher, that happens in at most 1 of 20 runs, however often somebody looks. It needs this many operations:

| Disagreements | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| Operations | 4,173 | 7,513 | 9,286 | 11,010 |

Agreement also needs 14 days. A day with a gap or without an operation does not count, and its operations do not either. Its disagreements do. After a gap the comparison starts with new planes that get the reservations still held. The rule assumes that the rate does not change, so the report has each day.

`shadow-compare` ends with 0 for agreement, 1 if something disagreed, and 2 if it is not enough yet or did not run.

## Invariants

* **FOS-INV-15:** Imported records enter Witness deterministically and rebuild identically into Atlas without modifying external sources (`fos-u8ad`).
* **FOS-INV-21:** Compatibility aliases emit typed `Hosted` envelopes carrying honest mediation posture (`COOPERATIVE_GATE` or `OBSERVE_ONLY`, `kernel_fencing=false`) (`fos-u8ad`, `fos-koil`).
* **FOS-INV-14:** Replaying a read-only archive twice leaves the Atlas visible cut digest and record counts invariant (`imported_new == 0` on second pass, `fos-u8ad`).
* **FOS-INV-57:** Source fixture provenance, deterministic stable import IDs, and shadow-window completeness remain independently verified so missing intervals cannot masquerade as agreement (`fos-koil`).

## Failures

* **Source mutation attempt or live-path overwrite:** Importer never opens source fixtures for writing; any mismatch between pre-import and post-import BLAKE3 digest fails closed with `SourceMutated`.
* **Duplicate replay (`fos-u8ad`):** Replaying an archive twice deduplicates by stable ID and appends zero duplicate records.
* **Gap in the two weeks (`fos-koil`):** The day is in `days_left_out` with the length of its gap, and one more day is needed. Without any operation the verdict is `did_not_run`.
* **Disagreement:** More operations are needed to rule the limit out. The rule never forgets one.
* **Damaged or overlapping recording:** The comparison refuses it.
* **Profile inside a source:** `shadow-record` refuses it before it creates anything. It opens sources for reading only. The end-to-end script gives it sources that nobody may write, and compares bytes, times and modes afterwards.

## Nerve interface

* **Callers:** `hosted-plane hst04`, `hosted-plane shadow-record`, `hosted-plane shadow-compare`, `scripts/test_hst04_e2e.py`, and swarm migration operators.
* **Compatibility aliases (§23.7):** `macro_start_session`/`register_agent`/`ensure_project` -> `session.start`; `send_message`/`reply_message` -> `mail.send`/`mail.reply`; `fetch_inbox`/`fetch_inbox_events` -> `mail.inbox`/`mail.events`; `acknowledge_message`/`mark_message_read` -> `mail.ack`/`mail.mark_read`; `file_reservation_paths`/`renew_file_reservations`/`release_file_reservations`/`force_release_file_reservation`/`check_file_reservation_conflicts` -> `lease.acquire`/`lease.renew`/`lease.release`/`lease.revoke`/`lease.check`; `acquire_build_slot`/`renew_build_slot`/`release_build_slot` -> `slot.acquire`/`slot.renew`/`slot.release`; `search_messages`/`whois` -> `mail.search`/`agent.show`.

## Lab scenarios

* **Embedding:** `Hosted` (real read-only file fixtures on host disk, isolated Witness/Atlas profile root, and lease comparison with recorded reservations).
* **Frozen case matrix (`scripts/test_hst04_e2e.py` and `crates/services/hosted-plane/tests/hst04.rs`):**
  1. `fos-u8ad`: replay one read-only mail archive + session transcript fixture twice; verify source bytes/BLAKE3 digests are preserved, stable identities are identical, and second pass imports `0` duplicates while leaving Atlas `cut_digest` unchanged.
  2. `fos-koil`: 14 full days agree. A gap on day 7, too few operations, or a disagreement withhold it.
  3. `fos-lfrzt.1`: a model of the old service, which shares no code with the comparator, leaves an archive and transcripts in the forms of both programs. The plane agrees with them. A missed conflict, an early end and a lost release that are put into a plane are found, and so is a changed recording. A simulation at exactly the limit, looked at daily, ends in agreement in at most 5% of runs; the usual 95% bound does not pass the same test.
  4. `fos-074o`: two clean-fixture E2E attempts verify determinism, redacted diagnostics, clean teardown, and rejection of seeded negative controls.

## Open questions

* **OQ-HST04-01 (Owner: Operator):** Live swarm-host cut-over of individual functions after 14 real calendar days of shadow execution remains an explicit operator decision (`DEC-27`); `HST.04` tooling never modifies or stops live services automatically.
