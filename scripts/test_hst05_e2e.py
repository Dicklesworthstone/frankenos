#!/usr/bin/env python3
"""HST.05 G2 readiness unit + two-attempt E2E harness (`fos-51auo`: `fos-hwxk`, `fos-48hl`, `fos-68xs`).

Invocation:
  python3 -IB scripts/test_hst05_e2e.py --unit
  python3 -IB scripts/test_hst05_e2e.py
"""

from __future__ import annotations

import argparse
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_hst05 as hst05

CHECKER = ROOT / "scripts/check_hst05.py"

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-hwxk-matched-corpus-passes-with-typed-postures", "fos-hwxk"),
    ("fos-hwxk-varied-input-revision-one-side-rejected", "fos-hwxk"),
    ("fos-48hl-omitted-backend-returns-did-not-run-exit2", "fos-48hl"),
    ("fos-48hl-different-authorization-outcome-fails-exit1", "fos-48hl"),
    ("fos-68xs-dishonest-hosted-kernel-fencing-claim-rejected", "fos-68xs"),
    ("fos-68xs-omitted-single-case-returns-did-not-run-exit2", "fos-68xs"),
)


class Hst05UnitTests(unittest.TestCase):
    def test_matched_replay_passes_and_preserves_fixture_readiness_honesty(self) -> None:
        bundle = hst05.build_matched_fixture()
        rc, res = hst05.judge_parity(bundle)
        self.assertEqual(rc, 0)
        self.assertEqual(res["status"], "passed")
        self.assertEqual(res["evidence_class"], "FixtureReadiness")
        self.assertFalse(res["qualifies_product_parity"])

    def test_fos_hwxk_varied_input_revision_on_one_side_rejected(self) -> None:
        bundle = hst05.build_matched_fixture()
        bundle["native"]["source_revision"] = "deadbeef" * 5
        rc, res = hst05.judge_parity(bundle)
        self.assertEqual(rc, 1)
        self.assertEqual(res["error_code"], "InputRevisionMismatch")

    def test_fos_48hl_distinguish_missing_backend_exit2_vs_auth_discrepancy_exit1(self) -> None:
        missing = hst05.build_matched_fixture()
        del missing["native"]
        rc_m, res_m = hst05.judge_parity(missing)
        self.assertEqual(rc_m, 2)
        self.assertEqual(res_m["status"], "did-not-run")
        self.assertEqual(res_m["error_code"], "MissingBackend")

        diverged = hst05.build_matched_fixture()
        diverged["hosted"]["results"][1]["decision"] = "allow"
        diverged["hosted"]["results"][1]["error_code"] = None
        rc_d, res_d = hst05.judge_parity(diverged)
        self.assertEqual(rc_d, 1)
        self.assertEqual(res_d["status"], "failed")
        self.assertEqual(res_d["error_code"], "AuthorizationOutcomeDiscrepancy")

    def test_dishonest_hosted_kernel_fencing_claim_rejected(self) -> None:
        bad = hst05.build_matched_fixture()
        bad["hosted"]["mediation_posture"] = "KERNEL_FENCED"
        bad["hosted"]["kernel_fencing"] = True
        rc, res = hst05.judge_parity(bad)
        self.assertEqual(rc, 1)
        self.assertEqual(res["error_code"], "DishonestHostedPosture")

        # Bool-as-int spoofing (budget_delta=False vs 0, redacted_secret_leaked=0 vs False) must fail closed!
        bool_delta = hst05.build_matched_fixture()
        bool_delta["hosted"]["results"][1]["budget_delta"] = False
        rc_b, res_b = hst05.judge_parity(bool_delta)
        self.assertEqual((rc_b, res_b["error_code"]), (1, "ContractDiscrepancy"))

        int_leak = hst05.build_matched_fixture()
        int_leak["hosted"]["results"][0]["redacted_secret_leaked"] = 0
        rc_l, res_l = hst05.judge_parity(int_leak)
        self.assertEqual((rc_l, res_l["error_code"]), (1, "SecretLeak"))

        bad_row = hst05.build_matched_fixture()
        bad_row["hosted"]["results"][0] = "not-a-dict"
        rc_r, res_r = hst05.judge_parity(bad_row)
        self.assertEqual((rc_r, res_r["error_code"]), (1, "MalformedRow"))

        # Schema and side embedding labels must be strictly validated fail-closed.
        for bad_schema in (True, 2, "1", None):
            bs = hst05.build_matched_fixture()
            bs["schema"] = bad_schema
            rc_s, res_s = hst05.judge_parity(bs)
            self.assertEqual((rc_s, res_s["error_code"]), (1, "MalformedBundle"))

        spoof_h = hst05.build_matched_fixture()
        spoof_h["hosted"]["embedding"] = "Native"
        rc_sh, res_sh = hst05.judge_parity(spoof_h)
        self.assertEqual((rc_sh, res_sh["error_code"]), (1, "EmbeddingMismatch"))

        spoof_n = hst05.build_matched_fixture()
        spoof_n["native"]["embedding"] = "Hosted"
        rc_sn, res_sn = hst05.judge_parity(spoof_n)
        self.assertEqual((rc_sn, res_sn["error_code"]), (1, "EmbeddingMismatch"))

        # Unhashable non-string mediation_posture must fail closed instead of crashing TypeError!
        unhash_h = hst05.build_matched_fixture()
        unhash_h["hosted"]["mediation_posture"] = ["COOPERATIVE_GATE"]
        self.assertEqual(hst05.judge_parity(unhash_h)[0], 1)
        self.assertEqual(hst05.judge_parity(unhash_h)[1]["error_code"], "DishonestHostedPosture")

        unhash_n = hst05.build_matched_fixture()
        unhash_n["native"]["mediation_posture"] = {"posture": "KERNEL_FENCED"}
        self.assertEqual(hst05.judge_parity(unhash_n)[0], 1)
        self.assertEqual(hst05.judge_parity(unhash_n)[1]["error_code"], "UndeclaredPostureDiscrepancy")

        # Unicode-escaped canary leak in parsed JSON must be caught by _contains_canary!
        canary = "CANARY_HST05_ESC01"
        esc = json.dumps({"detail": canary}).replace("C", r"\u0043", 1)
        self.assertTrue(_contains_canary(hst05._strict_json_loads(esc), canary))

        # Duplicate JSON keys, non-finite JSON constants, and deeply nested recursion bombs must fail closed via CLI.
        tmp = Path(tempfile.mkdtemp(prefix="fos-hst05-json-", dir=os.getenv("BIG_SCRATCH") or None))
        try:
            dup_file = tmp / "dup.json"
            dup_file.write_text('{"schema":1,"schema":2}', encoding="utf-8")
            rc_dup, out_dup, _, _, _ = run_cli(dup_file, "CANARY_UNIT_HST05")
            self.assertEqual((rc_dup, json.loads(out_dup)["error_code"]), (1, "MalformedJson"))

            nan_file = tmp / "nan.json"
            nan_file.write_text('{"schema":NaN}', encoding="utf-8")
            rc_nan, out_nan, _, _, _ = run_cli(nan_file, "CANARY_UNIT_HST05")
            self.assertEqual((rc_nan, json.loads(out_nan)["error_code"]), (1, "MalformedJson"))

            deep_file = tmp / "deep.json"
            deep_file.write_text("[" * 1500 + "]" * 1500, encoding="utf-8")
            rc_deep, out_deep, _, _, _ = run_cli(deep_file, "CANARY_UNIT_HST05")
            self.assertEqual((rc_deep, json.loads(out_deep)["error_code"]), (1, "MalformedJson"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_placeholder_revision_and_non_hex_constellation_digest_rejected(self) -> None:
        for placeholder in ("unknown", "TODO", "TBD", "none", "N/A", "dirty", "placeholder", " rev1", "rev1\n"):
            with self.subTest(placeholder=placeholder):
                bundle = hst05.build_matched_fixture(source_revision=placeholder)
                rc, res = hst05.judge_parity(bundle)
                self.assertEqual((rc, res["error_code"]), (1, "MalformedBundle"))

        for bad_digest in ("not-a-digest", "a" * 63, "A" * 64, "g" * 64):
            with self.subTest(bad_digest=bad_digest):
                bundle = hst05.build_matched_fixture(constellation_lock_sha256=bad_digest)
                rc, res = hst05.judge_parity(bundle)
                self.assertEqual((rc, res["error_code"]), (1, "MalformedBundle"))

        rc_ok, res_ok = hst05.judge_parity(hst05.build_matched_fixture())
        self.assertEqual((rc_ok, res_ok["error_code"]), (0, None))


def _contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if canary in cur:
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _decode_stream(blob: bytes | str | None) -> str:
    if blob is None:
        return ""
    if isinstance(blob, bytes):
        return blob.decode("utf-8", errors="replace")
    return blob


def run_cli(input_path: Path, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_HST05_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, "-IB", str(CHECKER), "--input", str(input_path)],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        ms = int((time.monotonic() - t0) * 1000)
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        return -1, out, f"timeout: {err}", ms, (canary in out or canary in err)
    except OSError as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return -1, "", f"oserror: {exc}", ms, False
    ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    return proc.returncode, out, err, ms, (canary in out or canary in err)


def run_e2e() -> int:
    run_id = f"hst05-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_HST05_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    attempt_outcomes: dict[int, dict[str, tuple[int, Any]]] = {1: {}, 2: {}}
    step = 0
    failed = False

    for attempt_idx in (1, 2):
        attempt = f"attempt-{attempt_idx}"
        tmp = Path(tempfile.mkdtemp(prefix=f"fos-hst05-e2e-{attempt_idx}-", dir=os.getenv("BIG_SCRATCH") or None))
        try:
            for case_id, unit in FROZEN_CASES:
                step += 1
                bundle = hst05.build_matched_fixture()
                exp_rc = 0
                exp_status = "passed"
                exp_code: str | None = None

                if case_id == "fos-hwxk-varied-input-revision-one-side-rejected":
                    bundle["hosted"]["source_revision"] = "11111111" * 5
                    exp_rc = 1
                    exp_status = "failed"
                    exp_code = "InputRevisionMismatch"
                elif case_id == "fos-48hl-omitted-backend-returns-did-not-run-exit2":
                    bundle.pop("native")
                    exp_rc = 2
                    exp_status = "did-not-run"
                    exp_code = "MissingBackend"
                elif case_id == "fos-48hl-different-authorization-outcome-fails-exit1":
                    bundle["native"]["results"][1]["decision"] = "allow"
                    bundle["native"]["results"][1]["error_code"] = None
                    exp_rc = 1
                    exp_status = "failed"
                    exp_code = "AuthorizationOutcomeDiscrepancy"
                elif case_id == "fos-68xs-dishonest-hosted-kernel-fencing-claim-rejected":
                    bundle["hosted"]["mediation_posture"] = "KERNEL_FENCED"
                    bundle["hosted"]["kernel_fencing"] = True
                    exp_rc = 1
                    exp_status = "failed"
                    exp_code = "DishonestHostedPosture"
                elif case_id == "fos-68xs-omitted-single-case-returns-did-not-run-exit2":
                    bundle["hosted"]["results"] = copy.deepcopy(bundle["hosted"]["results"][:-1])
                    exp_rc = 2
                    exp_status = "did-not-run"
                    exp_code = "IncompleteCorpusCoverage"

                inp = tmp / f"{case_id}.json"
                inp.write_text(json.dumps(bundle, sort_keys=True), encoding="utf-8")
                rc, out, err, ms, leaked = run_cli(inp, canary)
                parse_err: str | None = None
                payload: dict[str, Any] = {}
                if not out.strip():
                    parse_err = "empty stdout"
                else:
                    try:
                        parsed = hst05._strict_json_loads(out)
                        if isinstance(parsed, dict):
                            payload = parsed
                        else:
                            parse_err = f"non-object JSON output: {type(parsed).__name__}"
                    except ValueError as exc:
                        parse_err = str(exc)
                leaked = leaked or _contains_canary(payload, canary)
                attempt_outcomes[attempt_idx][case_id] = (rc, payload if parse_err is None else parse_err)
                ok = (
                    parse_err is None
                    and (rc == exp_rc)
                    and (payload.get("status") == exp_status)
                    and (payload.get("error_code") == exp_code)
                    and (payload.get("evidence_class") == "FixtureReadiness")
                    and (payload.get("qualifies_product_parity") is False)
                    and (not leaked)
                )
                detail = (
                    "ok"
                    if ok
                    else f"expected rc={exp_rc} code={exp_code}, got rc={rc} p={payload} parse_err={parse_err} err={err}"
                )
                if not ok:
                    failed = True

                events.append(
                    {
                        "run": run_id,
                        "attempt": attempt,
                        "step": step,
                        "unit": unit,
                        "case": case_id,
                        "status": "passed" if ok else "failed",
                        "detail": detail,
                        "elapsed_ms": ms,
                        "leaked_canary": leaked,
                        "fixture_digest": hashlib.sha256(inp.read_bytes()).hexdigest()[:16],
                        "evidence_class": "FixtureReadiness",
                        "qualifies_product_parity": False,
                        "replay_cmd": "python3 -IB scripts/test_hst05_e2e.py",
                    }
                )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    expected = {c for c, _ in FROZEN_CASES}
    counts: dict[str, Counter[str]] = {}
    for ev in events:
        counts.setdefault(ev["attempt"], Counter())[ev["case"]] += 1
    missing = [
        f"{att}:{cid}(count={counts.get(att, Counter()).get(cid, 0)})"
        for att in ("attempt-1", "attempt-2")
        for cid in sorted(expected)
        if counts.get(att, Counter()).get(cid, 0) != 1
    ]
    nondeterministic = [
        cid
        for cid in sorted(expected)
        if attempt_outcomes[1].get(cid) != attempt_outcomes[2].get(cid)
    ]
    if missing or nondeterministic:
        failed = True

    print(
        json.dumps(
            {
                "run": run_id,
                "status": "failed" if failed else "passed",
                "evidence_class": "FixtureReadiness",
                "qualifies_product_parity": False,
                "attempts": 2,
                "total_events": len(events),
                "missing": missing,
                "nondeterministic": nondeterministic,
                "events": events,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="HST.05 G2 readiness unit + E2E harness")
    parser.add_argument("--unit", action="store_true")
    args = parser.parse_args()
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Hst05UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    return run_e2e()


if __name__ == "__main__":
    sys.exit(main())
