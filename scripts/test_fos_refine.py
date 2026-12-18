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
        directory = Path(tempfile.mkdtemp(prefix="refine-input-", dir=os.getenv("BIG_SCRATCH")))
        for n, raw in enumerate([b'{"cost": 1, "cost": 2}', b"[", b" " * 65537]):
            path = directory / str(n)
            with path.open("xb") as out:
                out.write(raw)
            with self.assertRaises(refine.Invalid):
                refine.read_history(path)

    def test_frozen_archive_and_missing_tool(self):
        proc = subprocess.run([sys.executable, "-IB", str(Path(refine.__file__))],
                              capture_output=True, env={"PATH": os.defpath}, timeout=10)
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


if __name__ == "__main__":
    if not shutil.which("java") or not Path(os.getenv("FOS_TLC_JAR", "")).is_file():
        print(json.dumps(dict(status="did-not-run", reason="provide Java and FOS_TLC_JAR")))
        sys.exit(2)
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--bin", type=Path)
    args, rest = parser.parse_known_args()
    if args.bin and not (args.bin.is_file() and os.access(args.bin, os.X_OK)):
        print(json.dumps(dict(status="did-not-run", reason="unavailable reporter")))
        sys.exit(2)
    Readiness.binary = args.bin
    unittest.main(argv=[sys.argv[0], *rest], defaultTest=["Trace", "Readiness"] if args.bin else ["Trace"])
