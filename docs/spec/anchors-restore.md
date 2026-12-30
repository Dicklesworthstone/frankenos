# As-of queries, evidence anchors, export and restore (`STA.10`, `STA.11`)

## Scope

* **Work item:** `STA.10` (`fos-63ctu`: `fos-kv9h`, `fos-ppr6`, `fos-2s7k`) and `STA.11` (`fos-c2qsh`: `fos-2abt`, `fos-c42v`, `fos-ntyj`)
* **Decision:** `DEC-15` (Witness is the append-only source of truth; Atlas projections are deterministic functions of `(schema, Witness prefix)` with cryptographic as-of cuts and offline-verifiable export/restore closures)
* **First gate:** `G2`
* **Plan references:** [§20.5 Queries, visibility, as-of, anchors (STA.03, STA.10)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#205-queries-visibility-as-of-anchors-sta03-sta10), [§20.8 Rebuild drill, export and backup (STA.11)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#208-rebuild-drill-export-and-backup-sta11), [§20.1 Witness: records, segments, durability (STA.01)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#201-witness-records-segments-durability-sta01)
* **Principal:** `hosted-plane` state plane (`crates/services/hosted-plane/src/anchors.rs`) executing directly over durable on-disk `HostedWitness` and `HostedAtlas` profiles.
* **Supported increment:**
  1. Authenticated as-of replay and evidence anchor verification (`fos-kv9h`): captures a cryptographic `EvidenceAnchor` `(cut_seq, cut_hash, result_hash)` at any committed Witness sequence, re-evaluates the exact query at `cut_seq` after subsequent writes to prove identical `result_hash`, and fails closed with `DivergentChainAtSequence` if a divergent Witness chain carries the same sequence number with a different hash.
  2. Explicit `Unknown` taxonomy for unavailable history (`fos-ppr6`): requesting a cut below the `truncation_horizon_seq` returns `Unknown(HistoryTruncated)` and requesting an uncaptured live kernel table returns `Unknown(UncapturedLiveTable)`—distinct typed reasons, never silently falling back to live state.
  3. Deterministic checkpoint export closure and tamper detection (`fos-2abt`): exporting a fixed Witness prefix twice produces byte-for-byte identical canonical export bundles (`export_digest`); omitting any referenced checkpoint component fails verification (`MissingCheckpointComponent`).
  4. Offline restore drill with lost-reply allowance conservation (`fos-c42v`): after spending the last allowance unit and dropping the caller reply, restoring from exports alone into a fresh isolated profile matches genesis replay identically and refuses any second spend (`AllowanceExhausted`). The restore writes the whole log in one durable step and then opens it, which checks every line as the disk has it. How often it syncs does not depend on the number of records (`fos-zckc7.23`). A profile that has records is refused and keeps them.
* **Exclusions:** Multi-terabyte segmented cold-archive streaming (`STA.11` G3/G4), FrankenSQLite native file durability (still governed by `STA.02` / `UCR-06`–`UCR-07`), and bare-metal NVMe power cuts (`LAB.12`).

## Objects and transitions

* **`EvidenceAnchor`:** Immutable receipt `(cut_seq: u64, cut_hash: String, query_key: String, result_hash: String, anchor_digest: String)` binding the exact Witness chain head at `cut_seq` to the canonical BLAKE3 digest of the replayed Atlas view at `cut_seq`.
* **`AsOfOutcome`:** Either `Verified { cut_seq, cut_hash, result_hash, view_json }` or `Unknown { reason: UnknownReason }` where `UnknownReason ∈ { HistoryTruncated { requested_seq, retention_floor_seq }, UncapturedLiveTable { table }, FutureCut { requested_seq, head_seq }, LogEndUnsettled }`. While `witness.log` has an unsettled end (`witness.unsettled()`), no concrete anchor is issued: `meta.anchor` is `EpistemicValue::Unknown` (`"the end of the log is not certain"`), `anchor.as-of` and `anchor.verify` return `Unknown(LogEndUnsettled)`, `anchor.capture` fails with `ANCHOR_REFUSED`, and `anchor.export-verify` / `export_checkpoint_closure` refuse to certify an unsettled prefix.
* **`ExportClosureBundle`:** Deterministic JSON/byte archive containing `prefix_seq`, `head_hash`, `checkpoint_digest`, ordered `witness_records`, `components` (`manifest`, `witness_segment`, `atlas_checkpoint`, `allowance_ledger`), and an authenticated `closure_digest` covering every component digest. For an agent, `anchor.export-verify` exports the copy of the log that the agent may read, and that bundle has `scoped: true`, which the digest covers. Such a copy has every `lease.revoke`, which is public, but not every approval behind one. Its replay checks which lease a revocation ends, and not who approved it. Any other bundle is refused when the approval is missing.
* **`AllowanceLedger`:** Replayed deterministically from Witness `OpIntent`/`OpCommit` records (`granted_units`, `spent_units`, `pending_units`, `settled_ops`); restoring from exports reconstructs exact spent units even when the last spend lost its reply (`fos-c42v`). Unresolved intents stay counted as used (exhaustion refusals name only the caller's own pending operation IDs and the count of other principals' pending operations, while zero-unit requests fail as invalid units) until settled via `AllowanceLedger::settle` with an `AllowanceSettler` and `AllowanceOutcome`: the spending principal may only settle for the full reserved units, whereas settling for fewer units (including `0` to release an unspent reservation) requires an independent `Operator` or `Broker` principal recorded on the commit and verified identically on replay; `AllowanceOutcome::Unknown` keeps the reservation counted as used.

## Invariants

* **FOS-INV-14:** Every Witness record hash link and exported closure component digest verifies continuously from genesis; a same-sequence divergent chain is rejected (`fos-kv9h`).
* **FOS-INV-15:** Live Atlas, as-of replayed Atlas, and freshly restored Atlas from verified exports produce identical authorized state and digest equality (`fos-kv9h`, `fos-c42v`).
* **FOS-INV-29:** A spent allowance / one-shot permit recorded durably before a lost reply is never spent a second time after restore from exports alone (`fos-c42v`).

## Failures

* **Same-sequence divergent Witness chain (`fos-kv9h`):** Re-evaluating an anchor against a log whose record at `cut_seq` has a different `record_hash` fails closed with `DivergentChainAtSequence`.
* **Cut past truncation horizon, uncaptured live table, or unsettled Witness end (`fos-ppr6`):** Returns typed `Unknown(HistoryTruncated)`, `Unknown(UncapturedLiveTable)`, or `Unknown(LogEndUnsettled)`—never fabricates data, returns live state, or emits a concrete anchor (`w1_...`, `m1_...`, or `EvidenceAnchor`) over an unsettled log tail.
* **Missing referenced checkpoint component (`fos-2abt`):** Omitting `atlas_checkpoint`, `allowance_ledger`, or `witness_segment` fails verification with `MissingCheckpointComponent`.
* **Duplicate allowance spend after restore from exports (`fos-c42v`):** Restored instance enforces exact spent state from the durable prefix and fails closed with `AllowanceExhausted`.

## Nerve interface

* **Callers:** `hosted-plane` CLI (`hosted-plane sta10`, `hosted-plane sta11`), `fos verify`, `fos audit`, and `scripts/test_sta10_sta11_e2e.py`.
* **Operations:** `atlas.query_as_of`, `atlas.verify_anchor`, `backup.export_closure`, `backup.verify_closure`, `backup.restore_fresh`.

## Lab scenarios

1. `fos_kv9h_fos_ppr6_as_of_anchor_replay_divergent_chain_and_unknown_reasons`: Captures an authenticated receipt at `cut_seq`, appends later writes, proves as-of re-evaluation matches `result_hash`, injects a same-sequence divergent chain (refused), and verifies distinct `Unknown(HistoryTruncated)` vs `Unknown(UncapturedLiveTable)` outcomes.
2. `fos_2abt_fos_c42v_deterministic_export_omitted_component_and_lost_reply_restore`: Exports a fixed prefix twice (byte-identical), omits one checkpoint component (rejected), spends the last allowance with a dropped reply, restores from exports into a fresh isolated profile, proves genesis-replay equality, and verifies a second spend is refused.
3. `fos_2s7k_fos_ntyj_python_e2e_harness_passes`: Executes `scripts/test_sta10_sta11_e2e.py` across two clean attempts over isolated temp profile directories (`Embedding: Hosted`).

## Open questions

* None beyond plan §20.5 and §20.8; `STA.02` memory-fallback posture remains explicitly reported until `UCR-06`/`UCR-07` close.
