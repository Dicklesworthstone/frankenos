# Atlas service, projector, transactor, and compiled visibility

## Scope

This specification covers work item `STA.03`, design decision `DEC-42`, and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§20.3, §20.5).

* **Principal:** `atlasd` service comprising one authoritative transactor for transactor-owned state, one logical projector per Witness core stream, and isolated read replicas serving scoped `SELECT` queries over Nerve.
* **Supported increment:** Pure deterministic Witness batch projection with atomic rollback on mid-batch crash or cancellation, lagging-replica watermark and lag reporting, transactor validation against authoritative in-memory state with appender takeover and lost-Sync-reply reconciliation, schema-version enforcement halting on unknown never-skippable authority records, isolated replica and genesis-rebuild canonical digest equality, and compiled scope-first query execution preventing join, aggregate, error, and budget side-channels (`FOS-INV-32`).
* **Exclusions:** Durable FrankenSQLite file-backed multi-process VFS (`UCR-06`), standing incremental queries (`STA.06`, G2), live kernel virtual tables (`STA.04`, G2), and offline Merkle proof export (`STA.10`).

## Objects and transitions

* **`AtlasReplica` (projector + read replica):**
  * Pure function from `(schema_ver, WitnessBatch)` to physically scope-partitioned rows (`ZonePartition`) plus `(applied_seq, chain_hash, halted, meta_skips)`.
  * Batch apply stages mutations privately. A cut before any record or just before publication, a sequence gap, or an allocation refusal leaves all prior versions, partitions, watermarks and query answers intact. A record at the maximum sequence can commit once. A successor cannot wrap to zero.
  * The simulator compares the retained interval, chain, completeness and all row versions, including principals, predicate behavior and open versus closed lifetimes. This diagnostic digest cannot authenticate a Witness prefix.
  * The simulated projector binds one Witness stream and one row decoder. It reads a verified prefix ending at the published commitment, even when more records have flushed. On resume the previous sequence and record hash must still belong to that stream. A fork, gap, unavailable history or invalid commitment stops the advance. The decoder must preserve sequence, principal, zone and confidentiality. Only the current committed replica is exposed to readers.
  * Encountering an unknown `schema_ver` on any never-skippable authority record (`Intent`, `Permit`, `Receipt`, `PolicyChange`, `PrincipalChange`, `ApprovalChange`, `ContainmentChange`, `LeaseChange`, `SchemaMigration`) halts the projector (`halted = true`) before advancing `applied_seq`, even if a forged `optional_hint` flag is present.
* **`AtlasTransactor` (single appender for transactor-owned state, `DEC-42`):**
  * Maintains authoritative `(active_appender_id, owner_gen, kv_state)` reconciled from the durable Witness log — never validates preconditions against lagging SQL projections (`FOS-INV-15`).
  * The simulated appender ID is a fencing generation. Zero admits no writer. Each takeover must advance the generation, even when the previous process restarts. Reject reused or wrapped IDs without changing the active writer or the authority head. A takeover alone never advances the owner generation of the data.
  * `submit_conditional_batch`: verifies active appender and `expected_owner_gen`, checks `(op_id, request_digest)` idempotency vs payload conflict, and appends durably. On lost Sync reply or `takeover_appender`, fences the previous appender and reconciles the durable log before admitting any subsequent write so at most one conflicting conditional batch commits.
  * A refusal for lack of memory must precede the append. A retry must name the original owner generation as well as the same payload, including after takeover.
* **`CallerScope` & `ScopedQuery` (`FOS-INV-32`):**
  * Non-`SELECT` statements (`INSERT`, `UPDATE`, `DELETE`, `PRAGMA`, `ATTACH`) are rejected before planning.
  * Physical scope partitioning selects only rows in authorized `(allowed_zones, max_label, cut_seq)` before evaluating user predicates, joins, aggregates, or charging the caller's row budget.
  * Every result names its interval: `first_seq` is the oldest record that the replica has, `cut_seq` the last one that counts, and `incomplete` says that records before `first_seq` are missing. A replica of a whole log answers a cut at 0 with no rows.

## Invariants

* **`FOS-INV-14` (G1):** Witness is append-only and hash-chained; Atlas state is a deterministic function of a verified checkpoint and the Witness records after it. Checked by comparing canonical digests across isolated replicas, crash-restarted projectors, and fresh genesis rebuilds.
* **`FOS-INV-15` (G1):** No derived structure is authoritative; Atlas projections can be discarded and rebuilt without loss, and transactor validation never reads the projection.
* **`FOS-INV-32` (G1):** Row visibility is compiled into the query from caller capabilities before execution; scope precedes every user expression, index probe, budget counter, join, and aggregate, never post-filtered. Checked by differential comparison with varying hidden rows and poisoned hidden payloads.

## Failures

* **Mid-batch crash or cancellation (`BatchAborted`):** Leaves `applied_seq` at the prior complete cut with zero partial rows and accurate lag visibility.
* **Unknown never-skippable authority version (`NeverSkippableUnknownVersion` / `ProjectorHalted`):** Halts projector before advancing past the record and refuses subsequent batch application until a compatible image runs.
* **Conflicting transactor commit / fenced appender (`StaleOwnerGeneration` / `FencedAppender` / `ConflictingPayload` / `SyncReplyLost`):** Prevents split-brain writes across stalled projection, lost replies, and appender takeover.
* **Cut outside the replica's interval (`HistoryLost` / `SequenceGap`):** A cut before `first_seq` of an incomplete replica, `first_seq - 1` included, is refused for every scope: what was true then is unknown, not empty (`fos-z2sjt`). A cut above `applied_seq` is refused as a gap.
* **Disallowed statement or exhausted budget (`NonSelectStatementRefused` / `QueryBudgetExceeded`):** Fails closed without exposing hidden rows or charging hidden-row work.

## Nerve interface

* **Caller:** Agents, `fos atlas query`, `fos situation`, and control-plane services under delegated `Cx`.
* **Rights:** Capability-derived `CallerScope` (`allowed_zones`, `max_label`, `principal_id`, statement `budget_rows`); transactor writes require explicit owner write rights.
* **Effects:** R0 (`atlas.query` read-only `SELECT`), R1/R2 (`transactor.commit` via Witness Sync append).
* **Evidence:** Structured per-case records carrying `applied_seq`, `lag`, `canonical_digest`, `owner_gen`, `scanned_cost`, `visible_count`, and `halted` without leaking hidden row contents.

## Lab scenarios

Executed via `fos-nucleus-region sta03` and orchestrated by `scripts/test_sta03_e2e.py` (`Simulated` embedding):

* **`fos-0n0w`:** Publish two records, flush two more and check the cut stays at two. Publish the suffix, interrupt after one staged row and retry from two. Recover Witness after power loss and rebuild with an empty projector. Interrupt that rebuild at each boundary from zero through four and refuse its first allocation. None of these interruptions may expose a partial cut. Require the recovered head, the scoped answers at two and four and the full projection to agree with the uninterrupted run. Change the principal at three and detect the first mismatch there. Reject a changed prefix or a damaged record without changing the view.
* **`fos-75i1`:** Stall projection and submit conflicting transactor batches at the same authority head across a lost Sync reply and appender takeover; verify exactly one conditional commit survives.
* **`fos-8m3d`:** Cancel a lagging replica's apply midway; verify prior `applied_seq` is preserved, zero partial rows appear, and real lag is exposed.
* **`fos-ac8w`:** Inject an unknown version of a never-skippable authority record (including with a forged optional flag); verify projector halts before advancing `applied_seq`.
* **`fos-gcl9`:** Replay the same committed cut into two isolated replicas with distinct batching and compare canonical digests and authorized query answers with a genesis rebuild.
* **`fos-ho0r`:** Join a visible row with a hidden duplicate and run `COUNT(*)`; verify the hidden duplicate never enters the join or aggregate (with an unsafe post-filter negative control).
* **`fos-nwc7`:** Vary hidden rows (including poisoned trap rows) under a fixed caller budget; verify identical visible rows, counts, and budget cost, plus refusal of non-`SELECT` statements.
* **`fos-fmnk`:** Integrated E2E reconciliation joining all seven unit rows and clean-fixture replay.

## Engine and qualification (`STA.02`)

`crates/services/atlasd` links FrankenSQLite at the revision that `constellation.lock` admits. It is a workspace of its own, so the kernel crates never see that closure. `scripts/check_constellation.py --check` reads its `Cargo.lock` and refuses a second asupersync line, a second RaptorQ source or another FrankenSQLite revision.

* **Copy:** `Store` keeps one copy in memory. `Store::apply` runs a batch as one transaction that also writes `witness_meta` (`applied_seq`, `chain_hash`, `schema_version`). A batch that fails or is cancelled is rolled back, and the copy must then still hold the prefix it had before. If it does not, it answers nothing any more.
* **Settings:** Strict `PRAGMA`s, foreign keys and temporary tables in memory are on, and FrankenSQLite's concurrent writers are off. Each is read back when a copy opens.
* **Readers:** `Replicas` runs every copy on a thread of its own. A reader names the prefix it wants and gets the answer at exactly that prefix, or the error `NotHeld`.

`scripts/test_sta02_e2e.py --unit --e2e --atlasd PATH` runs the qualification against a built `atlasd`. The binary reports what the engine did, and Python judges the report against stock SQLite, a model without SQL and hashes of its own. Without a binary the result is `did_not_run`.

| Case | What runs on FrankenSQLite | What must be noticed |
|---|---|---|
| `fos-q8ii` | Settings read back, an unknown `PRAGMA` | A different revision in the manifest or the lock file, a `PRAGMA` that is ignored |
| `fos-hjhv` | The frozen records, 600 generated records, 400 generated queries | A changed row, a lost statement |
| `fos-jg5o` | Three writers that start from the same prefix | A second writer that takes effect |
| `fos-71rx` | A power cut after every operation of a simulated disk, and operations that fail | A disk that ignores syncs, a copy with other rows |
| `fos-mx60` | Cancellation at every statement, readers beside the projector, rebuilds with other batches | Half a batch, a cancelled batch that stays |

These runs qualify the memory profile. The six verdicts of plan §20.2 are about a durable file on its intended storage, so passing here does not grant any of them. The crash runs use one connection on a simulated disk (`Simulated`). They say nothing about a real disk or about locks between processes. The reader run uses real threads, so it samples schedules and does not cover all of them.

**Check 3 fails at `0f117e37`, so Atlas has no durable file.** `select_storage_profile` then selects the memory profile. Only this check may fail without refusing both profiles, because no crash can leave a copy in memory behind. `fos-71rx` stays red until the engine is repaired.

* **Disk model:** A sync makes everything written before it durable. After a cut, each later write is there, is missing or has any of its 512-byte sectors, independently of the others. FrankenSQLite's README assumes the same (reordered writes, torn at sectors).
* **What holds:** If the cut loses every unsynced write, keeps every one or comes after a failed operation, each copy opens and equals the prefix that it names. The projector then gets to the end.
* **What does not:** If the cut tears the unsynced writes, 14 of 178 copies fail. Of these, 13 do not open, because recovery refuses a certificate file (`-wal-cert`) with a missing sector before its end. The other one opens, and then a read finds a later prefix than the one the projector had got to.
* **Checkpoints:** The engine starts one by itself only under wall-clock write pressure. The campaign asks for one after every fourth batch, so that crashes also hit checkpoints.

## Queries over a hosted log (`STA.03`, `Hosted`)

`atlasd query --profile DIR [--at SEQ] [--rows N] [--seconds N] "SELECT ..."` answers one statement over the `witness.log` of a hosted profile.

* **Copy:** Each question verifies the log, projects it into an empty copy and drops the copy after the answer. `--at SEQ` projects only the records up to `SEQ`. The question changes nothing in the profile and makes none.
* **Tables:** `events` holds every record. `sessions`, `leases`, `mail`, `depot_roots` and `operations` hold one row for each state that a record made, with `valid_from_seq` and `valid_to_seq` (plan §20.5). The current row has no `valid_to_seq`, and a unique index allows only one for each key. `sqlite_schema` lists the columns.
* **Operations:** A request has a row from the first record that names it, even if its records have names of their own or are no operations. The `request.done` event ends it. `receipt` is what its caller was told. For a request for an approval and for a vote it is made from the record itself.
* **Contradictions:** A record that ends a lease nobody holds, or commits or answers another principal's operation, stops the projector. Then there is no answer, because `hosted_plane` refuses the same log.
* **Statement:** It must parse as exactly one `SELECT`. `EXPLAIN`, `PRAGMA` and `ATTACH` are refused like any write. The copy is also read-only while the statement runs.
* **Limits:** At most 1,000 rows, 1 MiB of values and 10 seconds. `truncated_by` names the limit that shortened an answer. A statement that takes too long gets `BUDGET_EXCEEDED` and no rows. Memory that a statement uses inside the engine has no limit of its own.
* **Reply:** The envelope of plan Appendix D.1. `meta.anchor` holds the sequence number and the chain hash of the prefix that was read. The rows are named `untrusted_rows`, because other agents wrote most of the texts in them (`FOS-INV-38`).
* **Rights:** Whoever may read the profile directory may read all of it. This path compiles no visibility, so it does not count for `FOS-INV-32` and must not serve a caller with fewer rights.

The tests compare every prefix of generated logs, and of a log that the plane's own server wrote, with `hosted_plane::atlas`, which reads the same records without SQL.

## Open questions

* **Owner (`STA.02` / `UCR-06`):** Until FrankenSQLite's durable multi-process VFS qualification completes, `STA.03` uses the plan-sanctioned in-memory replica pool (§20.2) with deterministic Witness replay and canonical digest verification.
