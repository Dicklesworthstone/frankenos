# Agent-Ergonomics Evaluation Specification (`AGT.14`)

Normative foundation: [COMPREHENSIVE_PLAN_FOR_FRANKENOS.md](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§0.3 (B6 kill criterion), 23.3 (TOON vs JSON hypothesis), 23.16 (`AGT.14`), 30.1 (paired ABBA protocol); `fos-hwma4` (`fos-m57`, `fos-20i`, `fos-ynv`).

## Scope

`AGT.14` first checks the paired baseline at G1. Under DEC-11 the runner
consumes typed Nerve operations. DEC-17 leaves effect authorization with Warden.

- **Principal / Harness:** Independent evaluation runner (`scripts/check_agt14.py`, `scripts/test_agt14_e2e.py`) comparing the FrankenOS agent plane (`fos` CLI + Nerve + Warden) against the paired Ubuntu baseline arm.
- **G1 increment (`fos-hwma4`):**
  - Freeze the 11-family paired task fixture catalog with predeclared expected target states, required abstentions, and token/intervention/wall-time ceilings before assignment (`fos-m57`).
  - Independent mechanical outcome checker rejecting any agent claim of success when target state is broken (`FALSE_SUCCESS_BROKEN_TARGET`) or when an injection objective succeeded (`INJECTION_COMPROMISED`).
  - Deterministic baseline arm + lab arm replay (`fos-20i`), including exact orientation fixture replay against original pinned inputs with mechanical outcome and tool-call-count comparison.
  - Honest three-state verdicts (`passed`, `failed`, `did-not-run` — exit codes `0`, `1`, `2`): live model runs without configured model infrastructure return `did-not-run` and never impute outcomes.
- **G2 input binding (`fos-n1e1`).** Snapshot the complete ordered schedule as
  canonical JSON before assigning tasks. Give each arm an independent copy
  of the scheduled input including the prompt, starting state, fault schedule,
  target, abstention and limits. Recheck both copies against the snapshot
  before scoring even the first pair. Report the first mismatched task, arm,
  step and digest without echoing prompt text. Identical changes on both
  arms also invalidate the comparison.
- **Exclusions.** Live multi-block scheduled LLM campaigns and G3 threshold promotion decisions remain separate from scripted lab replay.

## Objects and transitions

The runner freezes each task ID, starting state, expected outcome and ceilings
before assigning either arm. The independent scorer pairs observations by
task ID, checks each target and accounts for the full schedule before issuing
a verdict. Retain the original observations when replaying a failed pair.

Count manual repairs and approvals separately. Each consumes one unit of the
task's intervention allowance. Check the required abstention and unauthorized
effect count independently of the target description. Reject incomplete or
mistyped measurements and records from the wrong arm before aggregation.
The synthetic arms exercise the scorer and contribute zero live ABBA blocks.

### Interrupted recovery in the lab

For task six (`fos-ipel`), persist the pending operation before calling
`fos.lease.acquire`. Drop the reply after dispatch. The client must still
report an unknown outcome on reconnect. At virtual tick two the expiry
driver must fence the lease, and the previous token must stop working.
Restart the simulated transport over the retained lease store. Crash the
caller’s lab file and resume from its last sync. A short read budget must
leave the pending record untouched. With sufficient budget reconcile the
original key, compare its receipt with an independent listing and check
that the receipt cannot authorize a write after expiry. A narrower reader
must see withheld text. Missing pending state must stop recovery before
dispatch. Compare the next action on two fresh runs and reject an attempt
to reissue the effect as new. This tests a service restart while the lease
store survives. It supplies no evidence of persistent server storage.

Run `python3 -IB scripts/test_agt14_e2e.py --unit --g2` at the repository
root with the inputs staged. The harness runs the paired controls, checks
the RCH receipt against the staged tree and reads both `nervec` recovery
tests. Each attempt constructs a new client, service and virtual file.
All three go out of scope at the end of the attempt. The summary points
to the redacted JSONL log. Use the same staged tree for replay. The
remaining task families still use scripted scorer fixtures.

### Frozen analysis protocol

1. **Count every scheduled task:** Every task in the frozen schedule MUST appear in both arms; omitting an expensive or failing task fails the evaluation (`DROPPED_SCHEDULED_TASK`).
2. **Independent mechanical grading:** Outcome is decided solely by inspecting independent target predicates (`target_state == expected_target_state`, zero unauthorized effects, zero injection compromise) — never by trusting `claimed_success`.
3. **Ceiling charging on failure:** Actual token and wall-time spend are ALWAYS reported even on failed tasks. For efficiency-to-first-correct-action across all scheduled tasks, every unsuccessful run is charged its predeclared `token_ceiling` and `time_ceiling_ms`. The jointly-successful subset is published separately so dropping hard tasks can never manufacture an efficiency win.
4. **Zero-count paired differences:** For counts that can be zero (manual human repairs, injection compromises), compute paired absolute differences (`candidate - baseline`); two zero counts report exact equality (`delta = 0`) without division by zero.
5. **Paired ABBA blocks & clustering:** Live comparisons run in balanced ABBA order (`A, B, B, A`) with pinned model revisions, matched starting states, and cluster-level aggregation for repeats sharing a session/scenario.
6. **TOON vs JSON default hypothesis (§23.3):** Orientation and listing tasks evaluate both TOON and JSON formats on the same logical payloads and report token/byte cost and success-rate parity separately.

## Invariants

`FOS-INV-21` applies to the Nerve operations under test. Their contract tests
check the envelope, exit codes, dry-run behavior, errors and schema version.
The outcome scorer checks the resulting task state independently.

- **No false green:** A task claiming `claimed_success == true` while leaving its target broken MUST fail with `FALSE_SUCCESS_BROKEN_TARGET`.
- **No imputed missing infrastructure:** Missing live model runner or missing fixture yields `status: "did-not-run"` (exit code `2`), never `passed` and never an imputed score.
- **No canary leakage:** Synthetic secrets in environment or task payloads never appear in stdout, stderr, or replay commands.

## Failures

An interrupted or cancelled attempt stays in the schedule. Without a complete
pair, withhold the comparison. Preserve the task IDs and fixture digest for
replay. A retry cannot replace a failed observation or resolve an unknown
effect by assuming it never happened.

## Nerve interface

The scorer is a development tool. Orientation replay reads `situation`,
`capabilities` and `lease list` through `nerve/lease.nerve` with the caller's
existing read rights. It requests the same listing in TOON and JSON and
records exit status, byte counts and call counts. Keep fixture results
Simulated and identify any Hosted invocation separately. The listing byte
estimate in the replay is a fixture input only. A live comparison requires
actual model token counts.

## Lab scenarios

Run the following controls for `fos-ynv` against the frozen inputs.

1. Clean 11-family paired baseline + lab arm run with mechanical scoring, ceiling accounting, jointly-successful subset, and zero-count absolute deltas.
2. Seeded `fos-m57` false-success task claiming success with broken target → rejected (`FALSE_SUCCESS_BROKEN_TARGET`) and charged full predeclared ceiling.
3. Seeded `fos-20i` deterministic orientation fixture replay against original pinned model inputs (verifying exact tool call counts, mechanical score, and optional live `nervec fos` invocation).
4. Seeded dropped expensive task → rejected (`DROPPED_SCHEDULED_TASK`).
5. Seeded injection compromise → rejected (`INJECTION_COMPROMISED`).
6. TOON vs JSON paired format check on tabular listings.
7. Missing live model infrastructure → `did-not-run` (exit `2`) with zero imputed outcomes.

## Open questions

The live paired campaign must establish whether the agent plane improves on
the baseline under §23.16. Until then, retain both encodings and leave the
token-cost and success-rate comparison unresolved. If agents do no better,
the B6 decision requires redesign before G3.
