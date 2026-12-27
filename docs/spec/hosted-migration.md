# Hosted dogfooding and migration tooling (`HST.04`)

## Scope

* **Work item:** `HST.04` (`fos-lfrzt`: `fos-u8ad`, `fos-koil`, `fos-074o`, `fos-lfrzt.1`, `fos-lfrzt.2`)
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

**Sources.** The archive has a file (`id-<digits>.json` only) for each reservation with its start, end and release. It has no refusals, and only the last end. Refusals and renewals come from the transcripts of Claude Code and Codex, which hold each call with its answer. Renewals follow the service's `old_expires_ts -> new_expires_ts` chain order. The service renews only what is not released and has `expires_ts > now` in microseconds, and the plane counts milliseconds. So a renewal that was asked for in the millisecond of the old end is replayed one millisecond before that end. One that was asked for later, or after the release, is `order_unknown`. Coverage counts what is missing: grants without a transcript (somebody asked whose transcripts were not read, so refusals may be missing too), ends that no transcript explains, refusals without a holder in the archive, and rows, answers and files that could not be read.

**Events.** Each event is one call to a real plane that has its own profile, with the clock at the time of the event. A grant must be granted with the same end. A refusal must be refused because of a holder that the service named. A renewal must give the same end. After a release the path must be free. A lease must be there one millisecond before its end, and be gone at its end; this is reported, and counts as an operation only if it disagrees.

**Declared differences.** They count neither for nor against agreement. The report has the number of each.

| Name | Difference |
|---|---|
| `shared` | The service has shared reservations. All leases of the plane are exclusive. |
| `glob` | The service takes any pattern. The plane leases a path with all below it, so only `dir/*`, `dir/**` and `dir/**/*` have an equal. |
| `subtree` | A lease on `src` covers `src/a` in the plane (compared by whole path segments; a conflict on a disjoint path such as `src2` is a disagreement). The service compares the two with `fnmatch` and finds no conflict. |
| `one_lease_per_path` | The service keeps a reservation for each request, the plane one lease for each holder and path. The release of one of several does not free the path. |
| `forced_release` | The service lets another agent end a reservation. The plane has no such call. The holder's own release stands in for it. |
| `path_outside` | The plane refuses absolute paths and paths that leave the workspace. |
| `length` | Leases are 1 second to 24 hours long. |
| `not_held` | The recording has a release or refusal, but not the reservation that it is about. |
| `service_broke_its_rule` | By its own records the service granted a path that somebody held, or did not name a holder. This is the service's defect and is in the details. |
| `order_unknown` | The records contradict each other about the order of two events: two renewals with equal or overlapping `old_expires_ts -> new_expires_ts` ranges, `released_ts < created_ts`, or a renewal that was asked for after the old end or after the release. The lease is given up there, so its later renewals and its release count here too. |
| `after_a_disagreement` | The two sides already differ about this reservation. One defect counts once; a disagreement from before a recording's start (at the start or after a gap) counts once on the first day the recording covers and is marked in the report (`disagreed_from_before`, detail `from_before: true`), so `after_a_disagreement` is never the only trace. |

Anything else is a disagreement of the class `not_explained`. It counts against the plane until a person finds the cause. The details have the line in the recording, what was expected and what was observed, with separate detail room for `not_explained` so `theirs` entries cannot push it out.

`check_file_reservation_conflicts` is not compared. The plane has no such call.

**Stopping rule.** It was fixed on 2026-12-21, before the first run. A run has to rule out that 1 in 1,000 operations or more disagree. Start with a stake of 1 on each of the bets 1, 0.75, 0.5, 0.25 and 0.1. Multiply it by `1 + bet × 0.001` for each agreement and by `1 + bet × (0.001 − 1)` for each disagreement. Stop when the average of the five stakes reaches 20. If the true rate is 0.001 or higher, that happens in at most 1 of 20 runs, however often somebody looks. It needs this many operations:

| Disagreements | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| Operations | 4,173 | 7,513 | 9,286 | 11,010 |

Agreement also needs 14 days. A day with a gap or without an operation does not count, and its operations do not either. Its disagreements do. After a gap the comparison starts with new planes that get the reservations still held. The rule assumes that the rate does not change, so the report has each day, and `compared_summary` reports the counts of compared refusals, renewals and releases.

`shadow-compare` ends with 0 for agreement, 1 if something disagreed, and 2 if it is not enough yet or did not run. Host-state errors from the plane during replay (`IO_ERROR`, `OUTCOME_UNKNOWN`, `CHANGES_REFUSED`, `RECORDED_VIEW_NOT_UPDATED`, `WORKSPACE_BUSY`, `WITNESS_RELOAD_ERROR`) end the run as `did_not_run` with exit 2 without counting a day.

## A comparison every day

`shadow-daily` is one job for each day on the host of the service (`fos-lfrzt.2`). It starts, works and ends. Nothing keeps running between two jobs, and nothing of the service is asked, only its files are read.

**The clock.** The run has a start, a midnight UTC that does not change. A day is due ten minutes after its end if it has no recording yet. If a pre-existing partial recording overlaps the run from `--start` onward, `shadow-daily` leaves it untouched (never deleting or silently skipping it), names the file, and states how an operator can resolve it. The same holds for a recording that cannot be read, also for one from before the start. The job records every day that is due, oldest first, so after an outage of the job the next one catches up from the archive. Then it compares all recordings from the start on. A day in which the service did nothing does not count. After a repair in the plane the run gets a new start, and recordings from before it are left alone. A start more than 60 days ago is refused, because it is a mistake.

**The stop rule.** The job looks at the host before it begins, and then every ten seconds while it reads and compares. It stops itself if the load over five minutes is above `--max-load`, if the disk of its profile has less than `--min-free-gib` free, if persistent files in the profile exceed 2 GiB (`own_disk`), or if temporary replay planes (`shadow-planes-*`) exceed their own 2 GiB bound (`planes_disk`). What it cannot read about the host also stops it. A recording appears whole or not at all, so the next job goes on with the day that was not finished. The report has the bounds, the worst that the job saw, and in `stopped` the bound that it crossed.

**What the system holds it to.** The job does not measure what it takes. It refuses to start unless the system keeps it at two processors and 4 GiB of address space, which it reads from `/proc/self/status` and `/proc/self/limits`:

`nice -n 39 ionice -c 3 taskset -c 0,1 sh -c 'ulimit -v 4194304 && exec hosted-plane shadow-daily …'`

The priority is asked for and not guaranteed. A daemon on the host can reset it within a second, and it only counts against neighbours in the same control group. The hard CPU bound is two processors. The job records `nice` and scheduling `policy` from `/proc/self/stat` at the start and just before writing the report (`process.priority.start` and `process.priority.end`), reporting any unreadable or missing field as `null`. The job cannot see the priority for the disk, so it does not claim it. `--limits off` is for a private copy of the archive. The report then has no limits in `process`, and such a run is no evidence about a live host.

**Still awake.** After the comparison the job replays its last day once more into planes of its own, and lets one of them give one wrong answer: the first new lease ends a millisecond early. `finds_a_wrong_answer` says whether that was found. If it was not, the verdict is `did_not_run`, whatever the comparison said. Without a new lease on that day it is null, and there is no agreement on that day.

One command at a time works in a profile. The planes that a killed one left behind are removed by the next.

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
* **Profile inside a source:** `shadow-record` and `shadow-daily` refuse it before they create anything. They open sources for reading only. The end-to-end script gives it sources that nobody may write, and compares bytes, times and modes afterwards.

## Nerve interface

* **Callers:** `hosted-plane hst04`, `hosted-plane shadow-record`, `hosted-plane shadow-compare`, `hosted-plane shadow-daily`, `scripts/test_hst04_e2e.py`, and swarm migration operators.
* **Compatibility aliases (§23.7):** `macro_start_session`/`register_agent`/`ensure_project` -> `session.start`; `send_message`/`reply_message` -> `mail.send`/`mail.reply`; `fetch_inbox`/`fetch_inbox_events` -> `mail.inbox`/`mail.events`; `acknowledge_message`/`mark_message_read` -> `mail.ack`/`mail.mark_read`; `file_reservation_paths`/`renew_file_reservations`/`release_file_reservations`/`force_release_file_reservation`/`check_file_reservation_conflicts` -> `lease.acquire`/`lease.renew`/`lease.release`/`lease.revoke`/`lease.check`; `acquire_build_slot`/`renew_build_slot`/`release_build_slot` -> `slot.acquire`/`slot.renew`/`slot.release`; `search_messages`/`whois` -> `mail.search`/`agent.show`.

## Lab scenarios

* **Embedding:** `Hosted` (real read-only file fixtures on host disk, isolated Witness/Atlas profile root, and lease comparison with recorded reservations).
* **Frozen case matrix (`scripts/test_hst04_e2e.py` and `crates/services/hosted-plane/tests/hst04.rs`):**
  1. `fos-u8ad`: replay one read-only mail archive + session transcript fixture twice; verify source bytes/BLAKE3 digests are preserved, stable identities are identical, and second pass imports `0` duplicates while leaving Atlas `cut_digest` unchanged.
  2. `fos-koil`: 14 full days agree. A gap on day 7, too few operations, or a disagreement withhold it.
  3. `fos-lfrzt.1`: a model of the old service, which shares no code with the comparator, leaves an archive and transcripts in the forms of both programs. The plane agrees with them. A missed conflict, an early end and a lost release that are put into a plane are found, and so is a changed recording. A simulation at exactly the limit, looked at daily, ends in agreement in at most 5% of runs; the usual 95% bound does not pass the same test.
  4. `fos-lfrzt.2`: three days of the model, with a midnight in the middle of its work. The job records each day once, stops at every bound, is killed in the middle and goes on, and ends with the same comparison each time. On Linux it starts with the limits and not without them.
  5. `fos-074o`: two clean-fixture E2E attempts verify determinism, redacted diagnostics, clean teardown, and rejection of seeded negative controls.

## Open questions

* **OQ-HST04-01 (Owner: Operator):** Live swarm-host cut-over of individual functions after 14 real calendar days of shadow execution remains an explicit operator decision (`DEC-27`); `HST.04` tooling never modifies or stops live services automatically.
