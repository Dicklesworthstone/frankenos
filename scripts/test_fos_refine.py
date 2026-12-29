"""Run FOS_TLC_JAR=/path/to/tla2tools.jar python3 -IB scripts/test_fos_refine.py -v.

Every semantic control uses TLC on the repository's actual M1/M2 models.
For each run, retain the query, typed history and counterexample in BIG_SCRATCH.
Missing tools leave the campaign unrun (exit 2).
Add --bin PATH to exercise the real LAB.11/LAB.04 reporter and mutated observations.
"""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fos_refine as refine
import oracle_readiness as oracle


def numbered(events):
    return [dict(row, step=i) for i, row in enumerate(events, 1)]


def _is_parser_only_args(rest):
    positional = [tok for tok in rest if not tok.startswith("-")]
    return bool(positional) and all(
        tok == "StandaloneParser" or tok.startswith("StandaloneParser.") for tok in positional
    )


def transferred():
    # Slot 0 still holds the original object. Revoke it through the original
    # and observe the result through the attenuated alias in region 2.
    base = refine.canonical_valid_history()
    return numbered(base[:6] + [
        dict(kind="ReadHandle", slot=2, gen=1),
        dict(kind="RevokeHandle", slot=0, gen=1),
        dict(kind="RejectRevokedAccess", slot=2, gen=1),
    ] + base[6:])


class Trace(unittest.TestCase):
    def test_exhaustion_is_distinct_from_stuck_work(self):
        # Ask the real Next for the exhausted cases. For the negative
        # controls withhold the next useful action and demand Idle alone.
        owner = [refine.action("CarveChild", (0, 1, 5))]
        create = [refine.action("CreateHandle", (1, i, i, 1, 31)) for i in (0, 1)]
        release = [refine.action("ReleaseHandle", (i, 1)) for i in (0, 1)]
        # Circulate one object until all three slots have issued generation 3.
        # Object 1 is still fresh, but no slot can take it.
        retired = owner + create[:1]
        for n in range(1, 9):
            retired.append(refine.action("TransferHandle", ((n - 1) % 3, n % 3, 1, n // 3 + 1, 31)))
        retired.append(refine.action("ReleaseHandle", (2, 3)))
        cases = [
            ("spent-root", [refine.action("Spend", (0, 12))], "R", True),
            ("root-escrow", [refine.action("ReserveObligation", (0, 0, 12))], "R", False),
            ("released-all", owner + create + release, "H", True),
            ("retired-all", retired, "H", True),
            ("still-held", owner + create + release[:1], "H", False),
            ("fresh-object", owner + create[:1] + release[:1], "H", False),
        ]
        for name, prefix, model, terminal in cases:
            other = "HV" if model == "R" else "RV"
            last = (rf"{model}!Terminal /\ ~ENABLED {model}!Protocol /\ {model}!Next"
                    if terminal else f"{model}!Idle")
            terms = [*prefix, last + r" /\ UNCHANGED " + other]
            history = [dict(step=i, transition=term) for i, term in enumerate(terms, 1)]
            result = refine.execute("LAB.10 terminal", history, os.environ["FOS_TLC_JAR"],
                                    refine.module(terms), list(range(1, len(terms) + 1)))
            mismatch = None if terminal else len(terms)
            print(json.dumps(dict(result, case=name, expected_mismatch=mismatch),
                             sort_keys=True), flush=True)
            self.assertEqual(result["status"], "passed" if terminal else "failed", result)
            self.assertEqual(result["exit"], 0 if terminal else 11)
            self.assertEqual(result.get("first_mismatch_step"), mismatch)
            self.assertEqual(result["steps"], len(terms) if terminal else len(prefix))

    def exercise(self, name, history, mismatch=None):
        result = refine.run(history, os.environ.get("FOS_TLC_JAR"))
        print(json.dumps(dict(result, case=name, expected_mismatch=mismatch), sort_keys=True), flush=True)
        if mismatch is None:
            self.assertEqual(result["status"], "passed", result)
            self.assertEqual(result["exit"], 0)
            self.assertEqual(result["steps"], len(history))
            self.assertEqual(result["states"], len(history) + 1)
        else:
            self.assertEqual(result["status"], "failed", result)
            self.assertEqual(result["exit"], 11)
            self.assertEqual(result["reason"], "no successor")
            self.assertEqual(result["first_mismatch_step"], mismatch)
            self.assertEqual(result["steps"], mismatch - 1)
            self.assertEqual(result["event"], history[mismatch - 1])
        return result

    def test_m1_settlement_close_and_budget(self):
        h = refine.canonical_valid_history()
        self.exercise("forced-finalize", numbered(h[:11] + [
            h[12], dict(kind="ForcedFinalizeStep", region=1, ticket=0), h[13]
        ]))
        self.exercise("overdraw", [dict(h[0], cost=13), *h[1:]], 1)
        result = self.exercise("outstanding-ticket", numbered(h[:11] + h[12:]), 13)
        token = result["challenge"]
        log = (Path(result["directory"]) / "tlc.log").read_text()
        self.assertEqual(log.count(token), 2)
        for bad in (log.replace(token, "0" * 64, 1), log.replace("cursor = 12", "cursor = 11"),
                    log.replace("Deadlock reached.", "Tool failed.")):
            with self.assertRaises(refine.Invalid):
                refine.judge(bad, 11, token, 13)
        commit = dict(kind="CommitObligation", ticket=0)
        self.exercise("duplicate-commit", numbered(h[:11] + [commit, commit] + h[12:]), 13)
        self.exercise("active-guest", numbered(h[:9] + [dict(kind="EnterGuest", region=1)] + h[9:]), 14)

    def test_m2_attenuation_revocation_reuse(self):
        h = transferred()
        self.exercise("revoke-transferred", h)
        self.exercise("revoked-read", numbered(h[:8] + [h[6]] + h[8:]), 9)
        h = refine.canonical_valid_history()
        self.exercise("amplified-transfer", [*h[:5], dict(h[5], rights=31), *h[6:]], 6)
        self.exercise("generation-skip", [*h[:7], dict(h[7], gen=3), *h[8:]], 8)
        self.exercise("stale-read", numbered(h[:8] + [dict(kind="ReadHandle", slot=2, gen=1)] + h[8:]), 9)
        self.exercise("current-as-stale", [*h[:8], dict(h[8], attempted_gen=2), *h[9:]], 9)
        # A token issued without READ cannot be the stale read the kernel refused.
        self.exercise("stale-without-read", [*h[:4], dict(h[4], rights=16), dict(h[5], rights=16), *h[6:]], 9)

    def test_observed_cost_projection(self):
        h = refine.canonical_valid_history()
        history = numbered([
            h[0], dict(kind="RejectOvercarve", cost=8), dict(kind="Spend", region=1, cost=2),
            *h[1:3], dict(kind="ObserveBudget", account=1, free=2, spent=2, escrow=1),
            *h[3:], dict(kind="ObserveBudget", account=0, free=10, spent=2, escrow=0),
        ])
        self.exercise("observed-cost", history)
        self.exercise("false-refusal", [history[0], dict(history[1], cost=7), *history[2:]], 2)
        self.exercise("missing-escrow", [*history[:5], dict(history[5], escrow=0), *history[6:]], 6)
        self.exercise("double-refund", [*history[:-1], dict(history[-1], free=11)], 18)

    def test_transferred_alias_after_two_reallocations(self):
        for case, mismatch in [("clean", None), ("rights", 5), ("stale", 9)]:
            result = refine.run_lt0(case, os.environ["FOS_TLC_JAR"])
            print(json.dumps(dict(result, case=f"lt0-{case}", expected_mismatch=mismatch),
                             sort_keys=True), flush=True)
            self.assertEqual(result["expected_steps"], 9)
            self.assertEqual(result["exit"], 11 if mismatch else 0)
            self.assertEqual(result["status"], "failed" if mismatch else "passed")
            self.assertEqual(result.get("first_mismatch_step"), mismatch)
            self.assertEqual(result["steps"], mismatch - 1 if mismatch else 9)

    def test_reject_vacuous_or_untyped_input_before_dispatch(self):
        h = refine.canonical_valid_history()
        for trace in ([], h[:-1], h[1:], numbered(h[:5] + h[6:]), [h[0], h[0], *h[2:]],
                      numbered(h[:1] + [h[1]] * 3 + h[2:]), [dict(h[0], cost=True), *h[1:]],
                      [dict(h[0], cost="12)"), *h[1:]], [dict(h[0], extra="private"), *h[1:]]):
            with self.subTest(size=len(trace)), self.assertRaises(refine.Invalid):
                refine.query(trace)
        directory = Path(tempfile.mkdtemp(prefix="refine-input-", dir=os.getenv("BIG_SCRATCH") or None))
        for n, raw in enumerate([b'{"cost": 1, "cost": 2}', b"[", b" " * 65537]):
            path = directory / str(n)
            with path.open("xb") as out:
                out.write(raw)
            with self.assertRaises(refine.Invalid):
                refine.read_history(path)

    def test_frozen_archive_and_missing_tool(self):
        proc = subprocess.run([sys.executable, "-IB", str(Path(refine.__file__))],
                              capture_output=True, env={"PATH": os.defpath}, timeout=10, check=False)
        self.assertEqual(proc.returncode, 2)
        try:
            result = json.loads(proc.stdout)
        except json.JSONDecodeError:
            self.fail("missing tool did not produce a JSON verdict")
        self.assertEqual(result["status"], "did-not-run")
        self.assertEqual(proc.stderr, b"")
        ledger = (refine.ROOT / "registries/deps.toml").read_text()
        jar = Path(os.environ["FOS_TLC_JAR"]).read_bytes()
        with self.assertRaises(refine.Invalid):
            refine.check_tool(ledger, jar + b"\0")
        for field, bad in [("ships = false", "ships = true"), (refine.JAR_SHA256, "0" * 64),
                           ('tool = "tlc"', 'tool = "other"')]:
            with self.assertRaises(refine.Invalid):
                refine.check_tool(ledger.replace(field, bad), jar)

    def test_replay_binding_and_terminal_counts(self):
        h = refine.canonical_valid_history()
        result = self.exercise("hand-worked", h)
        self.assertEqual(result["steps"], 14)
        log = (Path(result["directory"]) / "tlc.log").read_text()
        token = result["challenge"]
        self.assertEqual(refine.judge("", 0, token, 14)["status"], "did-not-run")
        for bad in (log[:len(log)//2], log + log, log.replace(token, "foreign"),
                    log.replace("15 distinct states found,", "0 distinct states found,"),
                    log.replace("Semantic processing of module M1_regions", ""),
                    log.replace("0 states left on queue.", "1 states left on queue.")):
            with self.assertRaises(refine.Invalid):
                refine.judge(bad, 0, token, 14)
        with self.assertRaises(refine.Invalid):
            refine.judge(log, 0, token, 13)
        with self.assertRaises(refine.Invalid):
            refine.judge(log, 11, token, 14)


class Readiness(unittest.TestCase):
    """Mutate fresh captures, keeping the independent expectations fixed."""

    def capture(self, unit, page):
        args = [unit] if unit == "lab11-trace" else ["lab04-row", unit]
        raw = subprocess.check_output([str(self.binary), *args, "--page-size", str(page)], timeout=30)
        return oracle.decode(raw)

    def test_rehashed_wrong_balance_close_and_phase(self):
        for page in oracle.PAGES:
            clean = self.capture("lab11-trace", page)
            oracle.validate_trace(clean, page)
            for step, field, value in [(2, "root_free", 6), (9, "child_phase", "Open"),
                                       (13, "root_free", 11), (15, "root_spent", 0)]:
                report = deepcopy(clean)
                report["steps"][step - 1][field] = value
                report["trace_sha256"] = oracle.trace_digest(page, report["steps"])
                with self.assertRaises(refine.Invalid) as err:
                    oracle.validate_trace(report, page)
                self.assertEqual(err.exception.step, step)
                result = refine.run_lab11(report, os.environ["FOS_TLC_JAR"])
                print(json.dumps(dict(result, case=f"lab11-{page}-{step}", expected_mismatch=step),
                                 sort_keys=True), flush=True)
                self.assertEqual(result["status"], "failed")
                self.assertEqual(result["exit"], 11)
                self.assertEqual(result["reason"], "no successor")
                self.assertEqual(result["first_mismatch_step"], step)
                self.assertEqual(result["first_mismatch_cursor"], step + (3 if step >= 13 else 0))
                self.assertEqual(result["steps"], step - 1)
                self.assertEqual(result["event"], report["steps"][step - 1])

    def test_trace_structure_replies_and_generations(self):
        clean = self.capture("lab11-trace", 4096)
        for step, field, value in [(1, "step", True), (4, "root_spent", False),
                                   (6, "reply", clean["steps"][4]["reply"]),
                                   (7, "reply", "Ok(Done)"), (8, "oracle", "fault"),
                                   (8, "reply", "Ok(Value(99))"), (12, "child_phase", "foreign"),
                                   (15, "op", clean["steps"][13]["op"])]:
            report = deepcopy(clean)
            report["steps"][step - 1][field] = value
            report["trace_sha256"] = oracle.trace_digest(4096, report["steps"])
            with self.subTest(step=step, field=field), self.assertRaises(refine.Invalid) as err:
                refine.lab11_query(report)
            self.assertEqual(err.exception.step, step)
        rows = clean["steps"]
        for bad in (dict(clean, steps=rows[:-1]), dict(clean, steps=rows + rows[-1:]),
                    dict(clean, steps=rows[:2] + rows[3:]), dict(clean, step_count=16),
                    dict(clean, root_escrow=False), dict(clean, child_tombstone_verified=1),
                    dict(clean, page_size=16384), dict(clean, trace_sha256="0" * 64),
                    dict(clean, evidence_class="Native"), dict(clean, extra=1)):
            with self.assertRaises(refine.Invalid):
                refine.lab11_query(bad)
        with self.assertRaises(oracle.Unavailable):
            refine.lab11_query(dict(clean, steps=[]))
        with self.assertRaises(refine.Invalid):
            refine.query(rows)

    def test_distinct_seeded_faults(self):
        for unit in oracle.CONTROLS:
            with self.subTest(unit=unit):
                self.check_fault_report(unit, self.capture(unit, 16384))

    def check_fault_report(self, unit, report):
        oracle.validate_controls(report, unit, 16384)
        with self.assertRaises(refine.Invalid):
            oracle.validate_controls(report, unit, 4096)
        if "controls" in report:
            rows = report["controls"]
            for wrong in (rows[:1], rows[::-1], [rows[0], rows[0], *rows[2:]]):
                with self.assertRaises(refine.Invalid):
                    oracle.validate_controls(dict(report, controls=wrong), unit, 16384)
        for key, value in (("detected", 1), ("control", "foreign"), ("failing_step", 0),
                           ("page_size", 4096), ("missing_owner", 7), ("trace_sha256", ""),
                           ("expected_fault", "other"), ("observed_fault", "other")):
            bad = deepcopy(report)
            bad.get("controls", [bad])[-1][key] = value
            with self.assertRaises(refine.Invalid):
                oracle.validate_controls(bad, unit, 16384)

    def test_byte_replay_duplicate_keys_and_redaction(self):
        payload = self.capture("lab11-trace", 4096)
        raw = json.dumps(payload).encode()
        replays = {}
        canary = b"PROTECTED"
        oracle.inspect_output(0, raw, b"", canary, "lab11-trace", 4096, replays)
        for rc, out, err in [(0, raw + b" ", b""), (0, b'{"status":"passed",' + raw[1:], b""),
                             (1, canary, b""), (0, raw, canary), (0, b"[]", b""),
                             (0, b"\\xff", b""), (0, b"x" * 65537, b"")]:
            with self.assertRaises(refine.Invalid) as failure:
                oracle.inspect_output(rc, out, err, canary, "lab11-trace", 4096, replays)
            self.assertNotIn("PROTECTED", str(failure.exception))
        with self.assertRaises(oracle.Unavailable):
            oracle.inspect_output(0, b"", b"", canary, "lab11-trace", 4096, replays)
        with self.assertRaises(refine.Invalid) as failure:
            oracle.inspect_output(1, b'{"message":"step 13: private context"}', b"", canary,
                                  "lab11-trace", 4096, replays)
        self.assertEqual(failure.exception.step, 13)
        self.assertNotIn("private", str(failure.exception))


class StandaloneParser(unittest.TestCase):
    """Pure unit tests for standalone TLC parsing, mutant catalog, and stale-digest refusal."""

    CLEAN_LOG = """@!@!@STARTMSG 2262:0 @!@!@
TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)
@!@!@ENDMSG 2262 @!@!@
Semantic processing of module M3_rings
@!@!@STARTMSG 2190:0 @!@!@
Finished computing initial states: 1 distinct state generated at 2026-12-21 16:00:00.
@!@!@ENDMSG 2190 @!@!@
@!@!@STARTMSG 2193:0 @!@!@
Model checking completed. No error has been found.
@!@!@ENDMSG 2193 @!@!@
@!@!@STARTMSG 2773:0 @!@!@
<Init line 31, col 1 to line 31, col 4 of module M3_rings>: 1:1
@!@!@ENDMSG 2773 @!@!@
@!@!@STARTMSG 2772:0 @!@!@
<ArmFence line 40, col 1 to line 40, col 8 of module M3_rings>: 3:6
@!@!@ENDMSG 2772 @!@!@
@!@!@STARTMSG 2774:0 @!@!@
<InvNoLostWake line 83, col 1 to line 83, col 13 of module M3_rings>
@!@!@ENDMSG 2774 @!@!@
@!@!@STARTMSG 2199:0 @!@!@
46 states generated, 23 distinct states found, 0 states left on queue.
@!@!@ENDMSG 2199 @!@!@
@!@!@STARTMSG 2194:0 @!@!@
The depth of the complete state graph search is 7.
@!@!@ENDMSG 2194 @!@!@
@!@!@STARTMSG 2186:0 @!@!@
Finished in 1200ms at (2026-12-21 16:00:01)
@!@!@ENDMSG 2186 @!@!@
"""

    VIOL_LOG = """@!@!@STARTMSG 2262:0 @!@!@
TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)
@!@!@ENDMSG 2262 @!@!@
Semantic processing of module M3_rings
@!@!@STARTMSG 2190:0 @!@!@
Finished computing initial states: 1 distinct state generated at 2026-12-21 16:00:00.
@!@!@ENDMSG 2190 @!@!@
@!@!@STARTMSG 2110:1 @!@!@
Invariant InvNoCompletionAfterClose is violated.
@!@!@ENDMSG 2110 @!@!@
@!@!@STARTMSG 2121:1 @!@!@
The behavior up to this point is:
@!@!@ENDMSG 2121 @!@!@
@!@!@STARTMSG 2217:4 @!@!@
1: <Initial predicate>
@!@!@ENDMSG 2217 @!@!@
@!@!@STARTMSG 2217:4 @!@!@
2: <PublishCompletion>
@!@!@ENDMSG 2217 @!@!@
@!@!@STARTMSG 2199:0 @!@!@
32 states generated, 20 distinct states found, 5 states left on queue.
@!@!@ENDMSG 2199 @!@!@
@!@!@STARTMSG 2194:0 @!@!@
The depth of the complete state graph search is 5.
@!@!@ENDMSG 2194 @!@!@
@!@!@STARTMSG 2186:0 @!@!@
Finished in 900ms at (2026-12-21 16:00:01)
@!@!@ENDMSG 2186 @!@!@
"""

    TEMPORAL_CLEAN_LOG = """@!@!@STARTMSG 2262:0 @!@!@
TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)
@!@!@ENDMSG 2262 @!@!@
Semantic processing of module M13_portable_authority
@!@!@STARTMSG 2190:0 @!@!@
Finished computing initial states: 1 distinct state generated at 2026-12-28 01:55:15.
@!@!@ENDMSG 2190 @!@!@
@!@!@STARTMSG 2192:0 @!@!@
Checking 2 branches of temporal properties for the complete state space with 212 total distinct states at (2026-12-28 01:55:15)
@!@!@ENDMSG 2192 @!@!@
@!@!@STARTMSG 2267:0 @!@!@
Finished checking temporal properties in 00s at 2026-12-28 01:55:15
@!@!@ENDMSG 2267 @!@!@
@!@!@STARTMSG 2193:0 @!@!@
Model checking completed. No error has been found.
@!@!@ENDMSG 2193 @!@!@
@!@!@STARTMSG 2772:0 @!@!@
<AdmitAndCommitE1 line 93, col 1 to line 93, col 19 of module M13_portable_authority>: 2:2
@!@!@ENDMSG 2772 @!@!@
@!@!@STARTMSG 2199:0 @!@!@
224 states generated, 106 distinct states found, 0 states left on queue.
@!@!@ENDMSG 2199 @!@!@
@!@!@STARTMSG 2194:0 @!@!@
The depth of the complete state graph search is 10.
@!@!@ENDMSG 2194 @!@!@
@!@!@STARTMSG 2186:0 @!@!@
Finished in 700ms at (2026-12-28 01:55:15)
@!@!@ENDMSG 2186 @!@!@
"""

    TEMPORAL_VIOL_LOG = """@!@!@STARTMSG 2262:0 @!@!@
TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)
@!@!@ENDMSG 2262 @!@!@
Semantic processing of module M13_portable_authority
@!@!@STARTMSG 2190:0 @!@!@
Finished computing initial states: 1 distinct state generated at 2026-12-28 01:55:23.
@!@!@ENDMSG 2190 @!@!@
@!@!@STARTMSG 2200:0 @!@!@
Progress(6) at 2026-12-28 01:55:24: 50 states generated, 30 distinct states found, 0 states left on queue.
@!@!@ENDMSG 2200 @!@!@
@!@!@STARTMSG 2192:0 @!@!@
Checking 2 branches of temporal properties for the complete state space with 60 total distinct states at (2026-12-28 01:55:24)
@!@!@ENDMSG 2192 @!@!@
@!@!@STARTMSG 2116:1 @!@!@
Temporal properties were violated.

@!@!@ENDMSG 2116 @!@!@
@!@!@STARTMSG 2264:1 @!@!@
The following behavior constitutes a counter-example:

@!@!@ENDMSG 2264 @!@!@
@!@!@STARTMSG 2217:4 @!@!@
1: <Initial predicate>
@!@!@ENDMSG 2217 @!@!@
@!@!@STARTMSG 2218:4 @!@!@
2: Stuttering
@!@!@ENDMSG 2218 @!@!@
@!@!@STARTMSG 2267:0 @!@!@
Finished checking temporal properties in 00s at 2026-12-28 01:55:24
@!@!@ENDMSG 2267 @!@!@
@!@!@STARTMSG 2199:0 @!@!@
50 states generated, 30 distinct states found, 0 states left on queue.
@!@!@ENDMSG 2199 @!@!@
@!@!@STARTMSG 2186:0 @!@!@
Finished in 718ms at (2026-12-28 01:55:24)
@!@!@ENDMSG 2186 @!@!@
"""

    def test_parse_clean_violation_deadlock_and_malformed(self):
        parsed = refine.parse_standalone_tlc(self.CLEAN_LOG, 0, "M3_rings", expect_coverage=True)
        self.assertEqual(parsed["status"], "passed")
        self.assertEqual((parsed["generated"], parsed["distinct"], parsed["depth"]), (46, 23, 7))
        self.assertEqual(parsed["action_coverage"]["ArmFence"], {"distinct": 3, "total": 6})
        self.assertEqual(parsed["checked_invariants"], ["InvNoLostWake"])

        viol = refine.parse_standalone_tlc(self.VIOL_LOG, 12, "M3_rings", expect_coverage=False)
        self.assertEqual(viol["status"], "violated")
        self.assertEqual(viol["violated_invariant"], "InvNoCompletionAfterClose")
        self.assertEqual(viol["counterexample_states"], 2)

        t_clean = refine.parse_standalone_tlc(
            self.TEMPORAL_CLEAN_LOG, 0, "M13_portable_authority", expect_coverage=True, expect_temporal=True
        )
        self.assertEqual(t_clean["status"], "passed")
        self.assertTrue(t_clean["temporal_checked"])
        self.assertEqual((t_clean["generated"], t_clean["distinct"], t_clean["depth"]), (224, 106, 10))

        t_viol = refine.parse_standalone_tlc(
            self.TEMPORAL_VIOL_LOG, 13, "M13_portable_authority", expect_coverage=False
        )
        self.assertEqual(t_viol["status"], "temporal_violated")
        self.assertEqual(t_viol["exit"], 13)
        self.assertEqual(t_viol["violated_invariant"], "Temporal")
        self.assertEqual(t_viol["counterexample_states"], 1)
        self.assertEqual(t_viol["depth"], 6)

        self.assertEqual(refine.parse_standalone_tlc("", 0, "M3_rings")["status"], "did-not-run")
        self.assertEqual(refine.parse_standalone_tlc(self.CLEAN_LOG, None, "M3_rings")["status"], "did-not-run")

        # Reject missing coverage, missing temporal check, truncated log, foreign module,
        # non-zero queue, wrong version, malformed temporal violation, and wrong exit.
        for bad_log, bad_rc, bad_mod, want_cov, want_temp in (
            (self.CLEAN_LOG[: len(self.CLEAN_LOG) // 2], 0, "M3_rings", True, False),
            (self.CLEAN_LOG, 0, "M4_pager", True, False),
            (self.CLEAN_LOG, 0, "M3_rings", True, True),
            (self.CLEAN_LOG.replace("0 states left on queue.", "2 states left on queue."), 0, "M3_rings", True, False),
            (self.CLEAN_LOG.replace("2.19", "2.18"), 0, "M3_rings", True, False),
            (self.CLEAN_LOG.replace("2772", "9999").replace("2773", "9998"), 0, "M3_rings", True, False),
            (self.CLEAN_LOG, 12, "M3_rings", False, False),
            (self.VIOL_LOG.replace("2217:4", "2218:4").replace("ENDMSG 2217", "ENDMSG 2218"), 12, "M3_rings", False, False),
            (self.TEMPORAL_VIOL_LOG.replace("2116:1", "2117:1").replace("ENDMSG 2116", "ENDMSG 2117"), 13, "M13_portable_authority", False, False),
            (self.TEMPORAL_VIOL_LOG.replace("2217:4", "2219:4").replace("ENDMSG 2217", "ENDMSG 2219"), 13, "M13_portable_authority", False, False),
            (self.CLEAN_LOG, 99, "M3_rings", True, False),
        ):
            with self.assertRaises(refine.Invalid):
                refine.parse_standalone_tlc(
                    bad_log, bad_rc, bad_mod, expect_coverage=want_cov, expect_temporal=want_temp
                )

    def test_parse_cfg_directives_rejects_comments_and_substrings(self):
        cfg = (
            "SPECIFICATION Spec\n"
            "INVARIANTS\n"
            "  TypeOK\n"
            "  \\* InvCommentedOut\n"
            "  (* InvBlockCommented *)\n"
            "  InvPrefixOnlyExtra\n"
            "PROPERTIES\n"
            "  LivenessOk\n"
            "  \\* LivenessCommented\n"
        )
        parsed = refine.parse_cfg_directives(cfg)
        self.assertEqual(parsed["invariants"], {"TypeOK", "InvPrefixOnlyExtra"})
        self.assertNotIn("InvCommentedOut", parsed["invariants"])
        self.assertNotIn("InvBlockCommented", parsed["invariants"])
        self.assertNotIn("InvPrefixOnly", parsed["invariants"])
        self.assertEqual(parsed["properties"], {"LivenessOk"})
        self.assertNotIn("LivenessCommented", parsed["properties"])

    def test_missing_jar_returns_did_not_run(self):
        self.assertTrue(_is_parser_only_args(["StandaloneParser"]))
        self.assertTrue(_is_parser_only_args(["StandaloneParser.test_missing_jar_returns_did_not_run", "-v"]))
        for non_parser_argv in ([], ["-v"], ["-v", "--failfast"], ["Trace", "-v"], ["StandaloneParserFake"]):
            self.assertFalse(_is_parser_only_args(non_parser_argv), non_parser_argv)
        for flag, value in (("--model", "M3"), ("--models", "g2-g5")):
            proc = subprocess.run(
                [sys.executable, "-IB", str(Path(refine.__file__)), flag, value],
                capture_output=True,
                env={"PATH": os.defpath},
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            try:
                payload = json.loads(proc.stdout.decode("utf-8"))
            except json.JSONDecodeError:
                self.fail("missing jar did not produce a JSON verdict")
            self.assertEqual(payload["status"], "did-not-run")
            self.assertEqual(proc.stderr, b"")
        # Documented `test_fos_refine.py -v` without Java/FOS_TLC_JAR must exit 2 did-not-run, NOT crash.
        self_proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "-v"],
            capture_output=True,
            env={"PATH": os.defpath},
            timeout=15,
            check=False,
        )
        self.assertEqual(self_proc.returncode, 2, self_proc.stderr)
        try:
            self_payload = json.loads(self_proc.stdout.decode("utf-8"))
        except json.JSONDecodeError:
            self.fail("test_fos_refine.py -v without tools did not emit JSON")
        self.assertEqual(self_payload["status"], "did-not-run")
        self.assertEqual(self_proc.stderr, b"")

    def test_stale_m2_pre_e7195625_receipt_refused(self):
        m2_tla = (refine.ROOT / "models" / "M2_handles.tla").read_bytes()
        m2_cfg = (refine.ROOT / "models" / "M2_handles.cfg").read_bytes()
        valid_receipt = {
            "model": "M2",
            "status": "passed",
            "inputs": {
                "tla_sha256": refine.digest(m2_tla),
                "cfg_sha256": refine.digest(m2_cfg),
                "jar_sha256": refine.JAR_SHA256,
            },
            "observed": {"distinct": 1085217, "depth": 14, "queued": 0},
        }
        ok = refine.verify_model_receipt(valid_receipt)
        self.assertEqual(ok["status"], "passed")

        # Replay pre-e7195625 M2_handles.tla digest: MUST be refused as stale_model_digest!
        stale_m2 = deepcopy(valid_receipt)
        stale_m2["inputs"]["tla_sha256"] = refine.PRE_E7195625_M2_SHA256
        stale_res = refine.verify_model_receipt(stale_m2)
        self.assertEqual(stale_res["status"], "failed")
        self.assertEqual(stale_res["reason"], "stale_model_digest")

        stale_cfg = deepcopy(valid_receipt)
        stale_cfg["inputs"]["cfg_sha256"] = "0" * 64
        self.assertEqual(refine.verify_model_receipt(stale_cfg)["reason"], "stale_cfg_digest")

        stale_tool = deepcopy(valid_receipt)
        stale_tool["inputs"]["jar_sha256"] = "f" * 64
        self.assertEqual(refine.verify_model_receipt(stale_tool)["reason"], "stale_tool_digest")

        incomplete = deepcopy(valid_receipt)
        incomplete["observed"]["queued"] = 1
        self.assertEqual(refine.verify_model_receipt(incomplete)["reason"], "incomplete_search_receipt")

        # Bool masquerading as int (False == 0, True == 1) MUST be rejected!
        for forged_obs in ({"distinct": True, "queued": 0}, {"distinct": 10, "queued": False}):
            forged = deepcopy(valid_receipt)
            forged["observed"] = forged_obs
            self.assertEqual(refine.verify_model_receipt(forged)["reason"], "incomplete_search_receipt")

        # G2-G5 receipt check (M13) validates cleanly and rejects stale digests.
        m13_tla = (refine.ROOT / "models" / "M13_portable_authority.tla").read_bytes()
        m13_cfg = (refine.ROOT / "models" / "M13_portable_authority.cfg").read_bytes()
        m13_receipt = {
            "model": "M13",
            "status": "passed",
            "inputs": {
                "tla_sha256": refine.digest(m13_tla),
                "cfg_sha256": refine.digest(m13_cfg),
                "jar_sha256": refine.JAR_SHA256,
            },
            "observed": {"distinct": 106, "depth": 10, "queued": 0},
        }
        self.assertEqual(refine.verify_model_receipt(m13_receipt)["status"], "passed")
        stale_m13 = deepcopy(m13_receipt)
        stale_m13["inputs"]["tla_sha256"] = "1" * 64
        self.assertEqual(refine.verify_model_receipt(stale_m13)["reason"], "stale_model_digest")

        # Weakened .cfg (commented-out invariant) MUST fail even when cfg_sha256 matches.
        with tempfile.TemporaryDirectory(prefix="fos-refine-cfg-") as td:
            td_path = Path(td)
            (td_path / "M2_handles.tla").write_bytes(m2_tla)
            weak_cfg = m2_cfg.decode("utf-8").replace("InvRightsNeverGrow", "\\* InvRightsNeverGrow").encode("utf-8")
            (td_path / "M2_handles.cfg").write_bytes(weak_cfg)
            weak_rcpt = deepcopy(valid_receipt)
            weak_rcpt["inputs"]["cfg_sha256"] = refine.digest(weak_cfg)
            weak_res = refine.verify_model_receipt(weak_rcpt, models_dir=td_path)
            self.assertEqual(weak_res["status"], "failed")
            self.assertIn("weakened_cfg_missing_invariant", weak_res["reason"])

        # Contradictory full-receipt fields MUST be rejected even if status == "passed".
        for mutate, expected_reason in (
            (lambda r: r.update(first_divergence="mutant_failed:x"), "receipt_has_divergence"),
            (lambda r: r.update(qualifies_gate_credit=False), "receipt_disqualified"),
            (lambda r: r["observed"].update(clean_status="violated"), "clean_status_not_passed"),
            (lambda r: r["observed"].update(unreachable_actions=["Create"]), "unreachable_actions_present"),
            (lambda r: r["observed"].update(python_agreed=False), "python_tlc_divergence"),
            (lambda r: r.update(counts={"expected": 2, "passed": 1, "failed": 1, "unrun": 0}), "nonzero_failed_or_unrun_counts"),
        ):
            bad = deepcopy(valid_receipt)
            mutate(bad)
            res = refine.verify_model_receipt(bad)
            self.assertEqual(res["status"], "failed", bad)
            self.assertEqual(res["reason"], expected_reason)

    def test_catalog_covers_all_models_cfgs_and_invariants(self):
        self.assertEqual(len(refine.G0_STANDALONE_MODELS), 2)
        self.assertEqual(len(refine.G1_STANDALONE_MODELS), 8)
        self.assertEqual(len(refine.G2_TO_G5_STANDALONE_MODELS), 11)
        self.assertEqual(len(refine.ALL_STANDALONE_MODELS), 21)
        for mid in refine.ALL_STANDALONE_MODELS:
            spec = refine.STANDALONE_MODELS[mid]
            tla_path = refine.ROOT / "models" / f"{spec['stem']}.tla"
            cfg_path = refine.ROOT / "models" / f"{spec['stem']}.cfg"
            self.assertTrue(tla_path.is_file(), f"missing {tla_path}")
            self.assertTrue(cfg_path.is_file(), f"missing {cfg_path}")
            tla_text = tla_path.read_text(encoding="utf-8")
            cfg_text = cfg_path.read_text(encoding="utf-8")
            cfg_dirs = refine.parse_cfg_directives(cfg_text)
            for inv in spec["invariants"]:
                self.assertIn(inv, cfg_dirs["invariants"], f"{mid} missing {inv} in .cfg INVARIANTS")
            props = tuple(spec.get("properties", ()))
            for prop in props:
                self.assertIn(prop, cfg_dirs["properties"], f"{mid} missing {prop} in .cfg PROPERTIES")
            expected_targets = set(spec["invariants"]) | ({"Temporal"} if props else set())
            mutant_targets = {exp for _, exp, _ in spec["mutants"]}
            self.assertEqual(mutant_targets, expected_targets, f"{mid} mutant coverage mismatch")
            for mut_id, _, reps in spec["mutants"]:
                mutated = refine.apply_tla_mutant(tla_text, reps)
                self.assertNotEqual(mutated, tla_text, f"{mut_id} was a no-op")
        with self.assertRaises(refine.Invalid):
            refine.apply_tla_mutant("MODULE X", (("not-present", "other"),))


class StandaloneTLC(unittest.TestCase):
    """Live TLC checks on G1 (8 models), G2-G5 (11 models), and G0 M1/M2 mutants."""

    def test_g1_models_clean_coverage_python_parity_and_mutants(self):
        jar = os.environ["FOS_TLC_JAR"]
        res = refine.run_model_suite(refine.G1_STANDALONE_MODELS, jar)
        self.assertEqual(res["status"], "passed", res)
        self.assertEqual(res["counts"], {"expected": 8, "passed": 8, "failed": 0, "unrun": 0})
        for row in res["models"]:
            self.assertEqual(row["status"], "passed", row)
            self.assertEqual(row["observed"]["queued"], 0)
            self.assertEqual(row["observed"]["unreachable_actions"], [])
            self.assertTrue(row["python_comparison"]["agreed"], row)
            self.assertEqual(row["observed"]["mutants_passed"], len(row["mutants"]))

    def test_g2_to_g5_models_clean_coverage_and_mutants(self):
        jar = os.environ["FOS_TLC_JAR"]
        res = refine.run_model_suite(refine.G2_TO_G5_STANDALONE_MODELS, jar)
        self.assertEqual(res["status"], "passed", res)
        self.assertEqual(res["counts"], {"expected": 11, "passed": 11, "failed": 0, "unrun": 0})
        for row in res["models"]:
            self.assertEqual(row["status"], "passed", row)
            self.assertEqual(row["observed"]["queued"], 0)
            self.assertEqual(row["observed"]["unreachable_actions"], [])
            self.assertEqual(row["observed"]["mutants_passed"], len(row["mutants"]))
            spec = refine.STANDALONE_MODELS[row["model"]]
            if spec.get("properties"):
                self.assertTrue(row["clean"]["temporal_checked"], row["model"])

    def test_g0_m1_and_m2_invariant_mutants_violate_exact_targets(self):
        jar_bytes = Path(os.environ["FOS_TLC_JAR"]).read_bytes()
        java = shutil.which("java")
        for mid in refine.G0_STANDALONE_MODELS:
            spec = refine.STANDALONE_MODELS[mid]
            stem = spec["stem"]
            tla_text = (refine.ROOT / "models" / f"{stem}.tla").read_text(encoding="utf-8")
            cfg_bytes = (refine.ROOT / "models" / f"{stem}.cfg").read_bytes()
            for mut_id, expected_inv, reps in spec["mutants"]:
                with self.subTest(model=mid, mutant=mut_id):
                    mutated = refine.apply_tla_mutant(tla_text, reps)
                    work = Path(
                        tempfile.mkdtemp(
                            prefix=f"tlc-g0-mut-{mut_id}-", dir=os.getenv("BIG_SCRATCH") or None
                        )
                    ).resolve()
                    obs = refine._run_tlc_process(
                        work,
                        java,
                        jar_bytes,
                        stem,
                        mutated.encode("utf-8"),
                        cfg_bytes,
                        coverage=False,
                        timeout_s=60,
                        xmx="512m",
                    )
                    self.assertEqual(obs["status"], "violated", obs)
                    self.assertEqual(obs["exit"], 12, obs)
                    self.assertEqual(obs["violated_invariant"], expected_inv, obs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--bin", type=Path)
    args, rest = parser.parse_known_args()
    parser_only = _is_parser_only_args(rest)
    if not parser_only and (not shutil.which("java") or not Path(os.getenv("FOS_TLC_JAR", "")).is_file()):
        print(json.dumps(dict(status="did-not-run", reason="provide Java and FOS_TLC_JAR")))
        sys.exit(2)
    if args.bin and not (args.bin.is_file() and os.access(args.bin, os.X_OK)):
        print(json.dumps(dict(status="did-not-run", reason="unavailable reporter")))
        sys.exit(2)
    Readiness.binary = args.bin
    default_tests = (
        ["Trace", "Readiness", "StandaloneParser", "StandaloneTLC"]
        if args.bin
        else ["Trace", "StandaloneParser", "StandaloneTLC"]
    )
    unittest.main(argv=[sys.argv[0], *rest], defaultTest=default_tests)
