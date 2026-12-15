# Witness Authenticated Append-Only Log (`STA.01 G1`)

## Scope

This specification covers work item `STA.01` (`fos-k1tm3`, first gate `G1`, decision `DEC-41`), specifying the Witness BLAKE3-256 hash-chained append-only log, dual atomic commitment slots, dual-area recoverable checkpoints, mixed-label filtered reads, boot-journal head anchoring, and power-loss recovery (`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§20.1, 20.9).

* Implementation module: `crates/nucleus/fos-nucleus-region/src/witness.rs`
* Integrated E2E harness: `scripts/test_sta01_e2e.py`
* Frozen unit beads: `fos-dy9e`, `fos-coi0`, `fos-5iim`, `fos-uh8b`, `fos-cvnm`, `fos-1zpm`, `fos-dfr3`

## Objects and transitions

* **`WitnessRecord`:** Canonical framed record carrying `(seq, segment_id, prev_hash, record_hash, producer_principal, zone_id, region_id, label_conf, durability, kind, payload_len, payload)` with domain-separated BLAKE3-256 digest (`fos.witness.record.v1\0`). Transitions from buffered to `flushed`, then `sync_acknowledged` once covered by an intact commitment slot, and finally `reclaimed` only after checkpoint coverage.
* **`CommitSlot` (dual alternating slots):** Atomic commitment slots `(slot_gen, committed_seq, head_hash, digest)` published over the largest contiguous flushed prefix.
* **`CheckpointArea` (dual alternating areas):** Recoverable checkpoint snapshots `(generation, covered_seq, head_hash, unresolved_intents, complete)` preserving unresolved `EffectIntent` obligations across interrupted publication.
* **`BootJournalAnchor`:** Tracks `warm_seq`/`warm_head_hash` independently from `cold_seq`/`cold_head_hash` so warm boot verification confirms the exact sealed head.
* **`WitnessStore`:** Enforces authenticated producer admission, per-region ordinary budgets, and a non-borrowable reserve dedicated to containment and gap records (`S14`).

## Invariants

* `FOS-INV-14`: Every framed append authenticates `authenticated_caller == claimed_producer == authorized_producer` and chains `prev_hash` with a verified BLAKE3-256 `record_hash` across all surviving sequences starting from genesis `[0u8; 32]`.
* `FOS-INV-17`: Dual-slot recovery never silently falls back to a shorter log when a peer commitment slot is damaged; it demands independent repair (`IntegrityRepairRequired`) and verifies `slot.head_hash` against the surviving record at `slot.committed_seq`.
* `FOS-INV-37`: `Sync` acknowledgement is withheld until every lower sequence `1..=seq` is flushed AND the highest intact commitment slot covers `>= seq`.
* Unresolved `EffectIntent` records pin their segment against reclamation until captured in a complete checkpoint area.
* Bounded filtered reads omit every record whose confidentiality exceeds `reader_clearance_conf` without leaking payload bytes.

## Failures

* `ForgedProducerPrincipal`: Caller impersonating another principal or unauthorized producer is refused before mutating log state.
* `IntegrityBrokenChain`: Any sequence gap, genesis `prev_hash` corruption, or record hash mismatch fails chain verification and recovery.
* `PrefixNotStable`: `acknowledge_sync`, `publish_commit_slot`, `rotate_checkpoint`, or `reclaim_segment` attempted over an unflushed or uncommitted frontier fails closed.
* `IntegrityRepairRequired`: Damaged peer commitment slot, truncated flushed prefix below committed slot, or commitment slot `head_hash` mismatch refuses silent truncation.
* `UnresolvedIntentPinned`: Segment reclamation attempted while an unresolved intent lacks complete checkpoint coverage is refused.
* `RegionBudgetExhausted` / `ReserveExhausted`: Ordinary callers cannot draw from the containment reserve; reserve exhaustion fails closed.
* `BootJournalMismatch`: Warm boot-journal head mismatch or collision with cold head fails anchor verification.

## Nerve interface

`STA.01` G1 readiness exercises the core no-std engine directly through the `fos-nucleus-region sta01 <case>` harness (`scripts/test_sta01_e2e.py`) prior to `witnessd` service packaging at G2 (`STA.12`). Every operation maps deterministically to the Nerve append, query, checkpoint, and recovery contracts in Appendix D.

## Lab scenarios

* `fos-dy9e`: Reject forged producer impersonation; corrupt a preceding record hash and require `IntegrityBrokenChain`.
* `fos-coi0`: Leave lower sequence unflushed while issuing a later `Sync` write; verify `acknowledge_sync` stays refused until both prefix flush and commitment slot publication complete.
* `fos-5iim`: Damage the alternate peer commitment slot while dropping its possible successor group; verify `recover_after_power_loss` refuses silent fallback (`IntegrityRepairRequired`).
* `fos-uh8b`: Record an unresolved intent in segment 1, interrupt alternate checkpoint publication mid-flight, verify reclamation is refused (`UnresolvedIntentPinned`), verify intent recovery survives, and verify reclamation succeeds only after complete checkpoint capture.
* `fos-cvnm`: Append mixed-label records, read through a low-clearance capability confirming zero hidden payloads leak, and verify only the warm boot-journal matches the sealed head.
* `fos-1zpm`: Publish slot covering 40, flush group 41 above it without publishing slot 41, simulate power loss, verify recovery rolls forward unique group 41 exactly once (`rolled_forward_count == 1`), and verify a second recovery is a zero-delta idempotent no-op.

## Open questions

None at G1. Native raw-volume `witnessd` bring-up and Recovery Log reconciliation follow at G2 under `STA.12` (plan §20.9).
