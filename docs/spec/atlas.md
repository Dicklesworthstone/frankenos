# Atlas service, projector, transactor, and compiled visibility

## Scope

This specification covers work item `STA.03`, design decision `DEC-42`, and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§20.3, §20.5).

* **Principal:** `atlasd` service comprising one authoritative transactor for transactor-owned state, one logical projector per Witness core stream, and isolated read replicas serving scoped `SELECT` queries over Nerve.
* **Supported increment:** Pure deterministic Witness batch projection with atomic rollback on mid-batch crash or cancellation, lagging-replica watermark and lag reporting, transactor validation against authoritative in-memory state with appender takeover and lost-Sync-reply reconciliation, schema-version enforcement halting on unknown never-skippable authority records, isolated replica and genesis-rebuild canonical digest equality, and compiled scope-first query execution preventing join, aggregate, error, and budget side-channels (`FOS-INV-32`).
* **Exclusions:** Durable FrankenSQLite file-backed multi-process VFS (`UCR-06`), standing incremental queries (`STA.06`, G2), live kernel virtual tables (`STA.04`, G2), and offline Merkle proof export (`STA.10`).

## Objects and transitions

* **`AtlasReplica` (projector + read replica):**
  * Pure function from `(schema_ver, WitnessBatch)` to physically scope-partitioned rows (`ZonePartition`) plus `(applied_seq, chain_hash, halted, meta_skips)`.
  * Batch apply stages all mutations privately and commits atomically at batch end; mid-batch crash or cancellation rolls back the staged batch leaving `applied_seq` unchanged and zero partial rows visible.
  * Encountering an unknown `schema_ver` on any never-skippable authority record (`Intent`, `Permit`, `Receipt`, `PolicyChange`, `PrincipalChange`, `ApprovalChange`, `ContainmentChange`, `LeaseChange`, `SchemaMigration`) halts the projector (`halted = true`) before advancing `applied_seq`, even if a forged `optional_hint` flag is present.
* **`AtlasTransactor` (single appender for transactor-owned state, `DEC-42`):**
  * Maintains authoritative `(active_appender_id, owner_gen, kv_state)` reconciled from the durable Witness log — never validates preconditions against lagging SQL projections (`FOS-INV-15`).
  * `submit_conditional_batch`: verifies active appender and `expected_owner_gen`, checks `(op_id, request_digest)` idempotency vs payload conflict, and appends durably. On lost Sync reply or `takeover_appender`, fences the previous appender and reconciles the durable log before admitting any subsequent write so at most one conflicting conditional batch commits.
* **`CallerScope` & `ScopedQuery` (`FOS-INV-32`):**
  * Non-`SELECT` statements (`INSERT`, `UPDATE`, `DELETE`, `PRAGMA`, `ATTACH`) are rejected before planning.
  * Physical scope partitioning selects only rows in authorized `(allowed_zones, max_label, cut_seq)` before evaluating user predicates, joins, aggregates, or charging the caller's row budget.

## Invariants

* **`FOS-INV-14` (G1):** Witness is append-only and hash-chained; Atlas state is a deterministic function of a verified checkpoint and the Witness records after it. Checked by comparing canonical digests across isolated replicas, crash-restarted projectors, and fresh genesis rebuilds.
* **`FOS-INV-15` (G1):** No derived structure is authoritative; Atlas projections can be discarded and rebuilt without loss, and transactor validation never reads the projection.
* **`FOS-INV-32` (G1):** Row visibility is compiled into the query from caller capabilities before execution; scope precedes every user expression, index probe, budget counter, join, and aggregate, never post-filtered. Checked by differential comparison with varying hidden rows and poisoned hidden payloads.

## Failures

* **Mid-batch crash or cancellation (`BatchAborted`):** Leaves `applied_seq` at the prior complete cut with zero partial rows and accurate lag visibility.
* **Unknown never-skippable authority version (`NeverSkippableUnknownVersion` / `ProjectorHalted`):** Halts projector before advancing past the record and refuses subsequent batch application until a compatible image runs.
* **Conflicting transactor commit / fenced appender (`StaleOwnerGeneration` / `FencedAppender` / `ConflictingPayload` / `SyncReplyLost`):** Prevents split-brain writes across stalled projection, lost replies, and appender takeover.
* **Disallowed statement or exhausted budget (`NonSelectStatementRefused` / `QueryBudgetExceeded`):** Fails closed without exposing hidden rows or charging hidden-row work.

## Nerve interface

* **Caller:** Agents, `fos atlas query`, `fos situation`, and control-plane services under delegated `Cx`.
* **Rights:** Capability-derived `CallerScope` (`allowed_zones`, `max_label`, `principal_id`, statement `budget_rows`); transactor writes require explicit owner write rights.
* **Effects:** R0 (`atlas.query` read-only `SELECT`), R1/R2 (`transactor.commit` via Witness Sync append).
* **Evidence:** Structured per-case records carrying `applied_seq`, `lag`, `canonical_digest`, `owner_gen`, `scanned_cost`, `visible_count`, and `halted` without leaking hidden row contents.

## Lab scenarios

Executed via `fos-nucleus-region sta03` and orchestrated by `scripts/test_sta03_e2e.py` (`Simulated` embedding):

* **`fos-0n0w`:** Stop the projector mid-batch, restart from the last complete cut, and verify exact canonical digest equality with clean genesis replay.
* **`fos-75i1`:** Stall projection and submit conflicting transactor batches at the same authority head across a lost Sync reply and appender takeover; verify exactly one conditional commit survives.
* **`fos-8m3d`:** Cancel a lagging replica's apply midway; verify prior `applied_seq` is preserved, zero partial rows appear, and real lag is exposed.
* **`fos-ac8w`:** Inject an unknown version of a never-skippable authority record (including with a forged optional flag); verify projector halts before advancing `applied_seq`.
* **`fos-gcl9`:** Replay the same committed cut into two isolated replicas with distinct batching and compare canonical digests and authorized query answers with a genesis rebuild.
* **`fos-ho0r`:** Join a visible row with a hidden duplicate and run `COUNT(*)`; verify the hidden duplicate never enters the join or aggregate (with an unsafe post-filter negative control).
* **`fos-nwc7`:** Vary hidden rows (including poisoned trap rows) under a fixed caller budget; verify identical visible rows, counts, and budget cost, plus refusal of non-`SELECT` statements.
* **`fos-fmnk`:** Integrated E2E reconciliation joining all seven unit rows and clean-fixture replay.

## Open questions

* **Owner (`STA.02` / `UCR-06`):** Until FrankenSQLite's durable multi-process VFS qualification completes, `STA.03` uses the plan-sanctioned in-memory replica pool (§20.2) with deterministic Witness replay and canonical digest verification.
