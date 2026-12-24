# Witness Authenticated Append-Only Log (`STA.01 G1`)

## Scope

This specification covers work item `STA.01` (`fos-k1tm3` and `fos-gmu0o.5`, first gate `G1`, decision `DEC-41`), specifying the Witness BLAKE3-256 hash-chained append-only log, versioned BLAKE3 Merkle mountain range (MMR) compact proofs and frontiers, dual atomic commitment slots, dual-area recoverable checkpoints, mixed-label filtered reads, boot-journal head anchoring, power-loss recovery, and hosted `PL-effect` Sync append measurement (`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§20.1, 20.9).

* Implementation modules: `crates/nucleus/fos-nucleus-region/src/witness.rs`, `crates/services/hosted-plane/src/witness.rs`
* Integrated E2E harness: `scripts/test_sta01_e2e.py`
* Performance ledger: `registries/perf_ledger.toml` (validated by `registry-check`)
* Frozen unit beads: `fos-dy9e`, `fos-coi0`, `fos-5iim`, `fos-uh8b`, `fos-cvnm`, `fos-1zpm`, `fos-dfr3`, `fos-gmu0o.5`

## Objects and transitions

* **`WitnessRecord`:** Canonical framed record carrying `(seq, segment_id, prev_hash, record_hash, producer_principal, zone_id, region_id, label_conf, durability, kind, payload_len, payload)` with domain-separated BLAKE3-256 digest (`fos.witness.record.v1\0`). Transitions from buffered to `flushed`, then `sync_acknowledged` once covered by an intact commitment slot, and finally `reclaimed` only after checkpoint coverage.
* **`MmrEngine` & `MmrFrontier` (§20.1 compact proofs):** Versioned (`schema_version = 1`) BLAKE3-256 Merkle mountain range over ordered `record_hash` values with explicit domain separation for leaves (`fos.witness.mmr.leaf.v1\0`), internal nodes (`fos.witness.mmr.node.v1\0`), peak bagging (`fos.witness.mmr.peakbag.v1\0`), frontier digests (`fos.witness.mmr.frontier.v1\0`), and roots (`fos.witness.mmr.root.v1\0`), each binding `stream_id`, node height, and descending peak order over at most 64 ordered 32-byte peaks. The frontier and framed proof nodes are written and flushed with the group **before** the covering commitment slot.
* **`MmrInclusionProof` & `MmrConsistencyProof`:** Compact O(log N) inclusion and append-only consistency proofs that match an independent full-tree oracle across power-of-two sizes, skewed sizes, crash cuts, and post-truncation prefixes (retaining compact prefix peaks so retained records still verify against old signed heads after truncation).
* **`CommitSlot` (dual alternating slots, <= 512 bytes):** Atomic commitment slots `(slot_gen, stream_id, committed_seq, head_hash, leaf_count, mmr_root, frontier_hash, has_mmr_root, digest)` published over the largest contiguous flushed prefix after its MMR frontier is durable. Pre-MMR legacy logs without commitment/frontier sidecars open cleanly and report `has_mmr_root = false` (`mmr_root = None`).
* **`CheckpointArea` (dual alternating areas):** Recoverable checkpoint snapshots `(generation, covered_seq, head_hash, unresolved_intents, complete)` preserving unresolved `EffectIntent` obligations across interrupted publication.
* **`BootJournalAnchor`:** Tracks `warm_seq`/`warm_head_hash` independently from `cold_seq`/`cold_head_hash` so warm boot verification confirms the exact sealed head.
* **`WitnessStore` / `HostedWitness`:** Enforces authenticated producer admission, per-region ordinary budgets, a non-borrowable reserve dedicated to containment and gap records (`S14`), and hosted Sync append durability ordering (`group + frontier sync_all -> commitment slot sync_all`).

## Invariants

* `FOS-INV-14`: Every framed append authenticates `authenticated_caller == claimed_producer == authorized_producer` and chains `prev_hash` with a verified BLAKE3-256 `record_hash` across all surviving sequences starting from genesis `[0u8; 32]`.
* `FOS-INV-17`: Dual-slot recovery obeys Plan §20.1's recovery table: a torn peer commitment slot is repaired (rebuilding the commitment, recording the media fault, and writing generation `S + 2`) **only** when exactly one complete, publication-eligible flushed group with a matching flushed frontier follows the intact slot `S`; with zero groups, multiple ambiguous groups, or a missing/corrupt frontier it refuses (`IntegrityRepairRequired`) and never falls back silently to an older slot. Recovery recomputes leaf count, frontier, and MMR root before trusting any recovered frontier, verifies `slot.head_hash`, `slot.leaf_count`, `slot.frontier_hash`, and `slot.mmr_root`, detects missing whole slots or records/groups removed below the committed slot, and on hosted logs discards and durably records a single torn half-written trailing line strictly after the last commitment while preserving every acknowledged record intact.
* `FOS-INV-37`: `Sync` acknowledgement is withheld until every lower sequence `1..=seq` AND its MMR frontier/proof nodes are flushed AND the highest intact commitment slot covers `>= seq` with a verified MMR root.
* Verify the records through the proposed cut before publishing either slot or updating the warm journal. A legacy stream may gain a verified MMR commitment. Once it does, a legacy publication must fail without changing its slots, proof frontier or journal.
* Before the first MMR publication, persist a generation-zero peer covering the empty stream. Recovery may rely on this peer only if its stored digest, stream and empty frontier verify. Never synthesize a missing peer on reopen. With intact slots, roll forward only a single eligible group at `S + 1`.
* The hosted `.mmr.frontier` schema 2 stores the exact schema 1 frontier under `frontier` and a `publication` digest in the same canonical JSON line. Hash `fos.witness.hosted.publication.v2\0`, the 32-byte predecessor slot digest and the 32-byte proposed slot digest in that order with BLAKE3. The proposed slot always has generation `S + 1`, even if recovery later records `S + 2`. Both slots bind the stream, interval endpoints, chain and proof hashes. This detects interrupted or spliced batches under the hosted torn-write model. It supplies no independent freshness or media-loss protection. A bare schema 1 frontier can verify an intact committed head but cannot authorize a suffix.
* Check both retained slot prefixes and the complete group before changing the log. The only equal slots permitted are the two initial generation-zero copies. Preserve an unfinished final line separately before cutting it. Reject malformed complete lines. After a suspected partial publication, refuse writes on that handle until the stream is reopened and verified. A generic line-log retry must never truncate an unsettled MMR group.
* A read-only rebuild of a hosted MMR stream checks the same commitments as the writer. A verified prefix excludes records beyond the submitted frontier, even complete lines. If publication or repair is pending, return an unknown outcome until a writer settles it. Verification must leave the log and its sidecars untouched. A failed rebuild must also preserve the previous Atlas view.
* After replacing a torn peer with generation `S + 2`, the repaired physical slot is the current commitment. Preserve it across reopening and write the next publication to the opposite slot. The repair breaks the correspondence between generation parity and physical location. A second torn publication with an intact eligible group must still recover every acknowledged record. With the newest acknowledged group missing and its slot damaged, refuse recovery and require independent repair evidence. A refusal detects loss and earns no preservation credit.
* MMR soundness: Swapped leaves, wrong sibling or peak heights, truncated frontiers, and roots or proofs from another `stream_id` are unconditionally refused.
* Unresolved `EffectIntent` records pin their segment against reclamation until captured in a complete checkpoint area; after segment truncation, retained records continue to verify against previously signed MMR heads.
* Checkpoint creation, recovery of unresolved operations and segment reclamation share the verified committed prefix. Begin with the latest complete checkpoint and apply the covered suffix in sequence order. Only a subsequent committed `EffectReceipt` for the same ID settles an intent. Flushing a receipt alone cannot settle one. An interrupted checkpoint cannot replace the last complete one. Every reclaimed record must be covered by a complete checkpoint.
* Bounded filtered reads omit every record whose confidentiality exceeds `reader_clearance_conf` without leaking payload bytes.

## Failures

* `ForgedProducerPrincipal`: Caller impersonating another principal or unauthorized producer is refused before mutating log state.
* `IntegrityBrokenChain`: Any sequence gap, genesis `prev_hash` corruption, or record hash mismatch fails chain verification and recovery.
* `PrefixNotStable` / `FrontierNotFlushed`: `acknowledge_sync`, `publish_commit_slot`, `rotate_checkpoint`, or `reclaim_segment` attempted over an unflushed record prefix, unflushed MMR frontier, or uncommitted range fails closed.
* `IntegrityRepairRequired`: Damaged peer commitment slot, truncated flushed prefix below committed slot, tampered/truncated recovered frontier, or commitment slot `head_hash`/`mmr_root` mismatch refuses silent truncation.
* `StreamMismatch` / `InvalidMmrHeight` / `TruncatedFrontier` / `MmrRootMismatch` / `InvalidMmrProof`: Refusal codes for cross-stream roots, height tampering, missing frontier peaks, swapped leaves, or malformed consistency/inclusion proofs.
* `UnresolvedIntentPinned`: Segment reclamation attempted while an unresolved intent lacks complete checkpoint coverage is refused.
* `CheckpointCapacityExceeded` means the bounded recovery list cannot represent every unresolved operation. Refuse both publication of that checkpoint and an incomplete recovery result. A checkpoint behind the most recent complete cut returns `InvalidSequence`. Reverting an authenticated commitment to the legacy format returns `InvalidConfig`.
* `RegionBudgetExhausted` / `ReserveExhausted`: Ordinary callers cannot draw from the containment reserve; reserve exhaustion fails closed.
* `BootJournalMismatch`: Warm boot-journal head mismatch or collision with cold head fails anchor verification.

### The hosted plane's plain logs (`fos-zckc7.8`)

`witness.log`, `secrets-witness.log` and `identity-witness.log` are plain hash-chained logs, one record on each line. A record is acknowledged after its line is written and synced. Opening a log to add records settles its end first, under the profile lock:

* A last line without its newline was never acknowledged. The plane copies it to `<log>.cut` (offset, BLAKE3, hex), cuts it off, and records `log.cut` in `witness.log`. On a full disk the copy can fail. The cut happens anyway, and the plane shows it in the `logs` part of `plane.doctor` until it can be recorded. If the plane also stops before that, nothing is left of the line.
* A complete last line stays, also when its writer died before it answered. It is written again in its place and synced, because after a failed sync the next one can succeed without the lost data.
* If the end cannot be settled, reads work and changes return `CHANGES_REFUSED`. The next request tries again.
* Everything else that does not fit the chain is damage and is refused with `ChainTampered`, before anything is written. **This includes a last line that has its newline but is damaged inside**, which a power cut can cause. It cannot be told apart from tampering.
* An append that fails is cut off again, so an error means "not recorded". If that fails too, the reply is `OUTCOME_UNKNOWN`, and the next request settles which it was. `RECORDED_VIEW_NOT_UPDATED` means that the record is in the log and only the view of it is behind. It comes from commands that run without a server, because each of them saves `atlas.view`. A request to a server does not save it (`fos-zckc7.13`).
* `secrets-witness.log` and `identity-witness.log` also record refusals, such as a forbidden login (`fos-zckc7.7`). A refusal stands when its record cannot be written. The server counts it by method, and until the log has a `log.gap` record with these numbers (`lost_refusals`), it takes no other record. The numbers are kept in memory only. If the server stops before the log takes them, nothing shows the gap.
* Commands that only read take the profile lock, ignore an unfinished last line and leave the log as it is. `doctor` takes no lock and reports the unfinished line.

**These logs do not use the MMR form of `fos-gmu0o.5`.** That form also notices whole records missing from the end, but only while its three side files exist. Whoever can delete records can delete those files as well, and what remains is a valid plain log. So it would cover accidental loss of synced records only, for a second sync on each append. A crash between two of its steps can also leave a log that does not open. A log cannot prove its own length: that needs a head stored elsewhere, which `witnessd` gets from the boot journal (`STA.12`). Decide again then.

## Nerve interface

`STA.01` G1 readiness exercises the core no-std engine directly through the `fos-nucleus-region sta01 <case>` harness (`scripts/test_sta01_e2e.py`) and hosted on-disk Sync durability through `hosted-plane witness-bench` prior to `witnessd` service packaging at G2 (`STA.12`). Every operation maps deterministically to the Nerve append, query, checkpoint, and recovery contracts in Appendix D.

## Lab scenarios

* `fos-im684` runs the Witness store through a legacy upgrade, a damaged lower record and a receipt flushed between two commitments. Reopen after a refused downgrade, compare both the journal and proof head, and check every unresolved ID before and after checkpoint replacement. A full list plus one pending intent must prevent a partial recovery answer.

* `fos-dy9e`: Reject forged producer impersonation; corrupt a preceding record hash and require `IntegrityBrokenChain`.
* `fos-coi0`: Leave lower sequence unflushed while issuing a later `Sync` write; verify `acknowledge_sync` stays refused until both prefix flush and commitment slot publication complete.
* `fos-5iim`: Damage the alternate peer commitment slot while dropping its possible successor group; verify `recover_after_power_loss` refuses silent fallback (`IntegrityRepairRequired`).
* `fos-uh8b`: Record an unresolved intent in segment 1, interrupt alternate checkpoint publication mid-flight, verify reclamation is refused (`UnresolvedIntentPinned`), verify intent recovery survives, and verify reclamation succeeds only after complete checkpoint capture.
* `fos-cvnm`: Append mixed-label records, read through a low-clearance capability confirming zero hidden payloads leak, and verify only the warm boot-journal matches the sealed head.
* `fos-1zpm`: Publish slot covering 40, flush group 41 above it without publishing slot 41, simulate power loss, verify recovery rolls forward unique group 41 exactly once (`rolled_forward_count == 1`), and verify a second recovery is a zero-delta idempotent no-op.
* `fos-gmu0o.5`: Verify incremental MMR roots, inclusion proofs, and consistency proofs against an independent full-tree oracle at power-of-two sizes, skewed sizes, and every crash cut of a multi-group Sync append; verify Plan §20.1 torn peer slot repair to `S + 2` (with media fault recorded) only on a single complete publication-eligible flushed group while refusing zero-group or ambiguous multi-group torn slots; verify forced staging-ring overflow leaves a framed `WitnessKind::GapRecord(dropped)` from the non-borrowable containment reserve; verify hosted detection of removed last record, removed last group, or removed whole commit slot, and recovery/recording of a torn half-written trailing line after the last commitment; reject swapped leaf, wrong height, truncated frontier, unflushed frontier, tampered recovered frontier, and cross-stream root; verify retained records still prove inclusion against old signed heads after truncation; verify legacy pre-MMR logs open reporting no root; and record a real Hosted `PL-effect` Sync append measurement (both durability barriers included, no Linux ratio claimed) accepted by `registry-check`.

## Open questions

None at G1. Native raw-volume `witnessd` bring-up and Recovery Log reconciliation follow at G2 under `STA.12` (plan §20.9).
