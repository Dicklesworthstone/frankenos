#!/usr/bin/env python3
"""LAB.07 G1 readiness (`fos-lceot` / `fos-rg1o`) unit + integrated E2E harness.

Exercises `fos-9ydw` and `fos-fbo0` across 9 frozen cases via fresh-process
invocations of `scripts/check_lab07.py`, verifying deterministic two-attempt
replay equality, canary non-leakage, honest exit-2 `did-not-run` on missing/bad
cases, and distinct non-green outcomes for regression vs missing target vs
denominator shrinkage vs omitted mandatory case vs zero-test run.

Prerequisites:
  - Python 3.11+
  - `scripts/check_lab07.py`

Invocation:
  python3 -IB scripts/test_lab07_e2e.py --unit --e2e
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "check_lab07.py"

sys.path.insert(0, str(ROOT / "scripts"))
import check_lab07 as lab07  # noqa: E402

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-9ydw-clean-tier0-roster-meets-90pct-floor", "fos-9ydw"),
    ("fos-9ydw-move-required-tier0-app-to-exclusions-rejected", "fos-9ydw"),
    ("fos-9ydw-downgrade-pass-row-without-decision-rejected", "fos-9ydw"),
    ("fos-9ydw-unargued-not-applicable-rejected", "fos-9ydw"),
    ("fos-fbo0-seeded-regression-fails-distinct-from-unrun", "fos-fbo0"),
    ("fos-fbo0-missing-target-yields-did-not-run", "fos-fbo0"),
    ("fos-fbo0-omitted-mandatory-case-reports-missing-coverage", "fos-fbo0"),
    ("fos-fbo0-zero-test-run-never-passes", "fos-fbo0"),
    ("fos-fbo0-duplicate-and-foreign-results-rejected", "fos-fbo0"),
)


class Lab07UnitTests(unittest.TestCase):
    def test_clean_tier0_roster_passes_90pct_floor(self) -> None:
        res = lab07.run_frozen_case("fos-9ydw-clean-tier0-roster-meets-90pct-floor")
        self.assertTrue(res["matched"])
        self.assertEqual(res["report"]["embedding"], "FixtureReadiness")
        self.assertFalse(res["report"]["qualifies_product_conformance"])

    def test_moving_required_tier0_app_to_exclusions_rejects_before_scoring(self) -> None:
        res = lab07.run_frozen_case("fos-9ydw-move-required-tier0-app-to-exclusions-rejected")
        self.assertTrue(res["matched"])
        self.assertEqual(res["report"]["reason_code"], "DENOMINATOR_SHRINKAGE_DETECTED")

    def test_regression_missing_target_omitted_case_and_zero_run_are_distinct(self) -> None:
        r_reg = lab07.run_frozen_case("fos-fbo0-seeded-regression-fails-distinct-from-unrun")["report"]
        r_tgt = lab07.run_frozen_case("fos-fbo0-missing-target-yields-did-not-run")["report"]
        r_omi = lab07.run_frozen_case("fos-fbo0-omitted-mandatory-case-reports-missing-coverage")["report"]
        r_zer = lab07.run_frozen_case("fos-fbo0-zero-test-run-never-passes")["report"]
        self.assertEqual(r_reg["verdict"], "failed")
        self.assertEqual(r_tgt["verdict"], "did_not_run")
        self.assertEqual(r_omi["verdict"], "did_not_run")
        self.assertEqual(r_zer["verdict"], "did_not_run")
        codes = {r_reg["reason_code"], r_tgt["reason_code"], r_omi["reason_code"], r_zer["reason_code"]}
        self.assertEqual(len(codes), 4)

    def test_section_29_10_compat_miss_vs_missing_vs_regression_distinction(self) -> None:
        frozen = lab07.canonical_tier0_g1_roster()
        obs = lab07.all_passing_observations(frozen)
        # Ordinary compat-miss on non-mandatory expected-fail row keeps 10/11 (90.91% >= 90%) green
        # while explicitly preserving measured_compat_miss_count == 1.
        for item in obs:
            if item["case_id"] == "t0-gvisor-statx-compat":
                item["outcome"] = "compat-miss"
        rep_ok = lab07.evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=obs)
        self.assertEqual(rep_ok["verdict"], "passed")
        self.assertEqual(rep_ok["measured_compat_miss_count"], 1)
        # Omitting that same row makes it unrun (did_not_run), never excused by 10/11 floor!
        obs_missing = [x for x in obs if x["case_id"] != "t0-gvisor-statx-compat"]
        rep_unrun = lab07.evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=obs_missing)
        self.assertEqual(rep_unrun["verdict"], "did_not_run")
        self.assertEqual(rep_unrun["unrun_count"], 1)


def run_case_subprocess(case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_LAB07_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-IB", str(CHECKER), "--case", case_id],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=30,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def run_e2e() -> int:
    if not CHECKER.is_file():
        print(json.dumps({"verdict": "did_not_run", "reason": f"missing checker {CHECKER}"}))
        return 2

    run_id = f"lab07-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_LAB07_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    first_divergence: str | None = None

    for step, (case_id, unit) in enumerate(FROZEN_CASES, 1):
        rc1, out1, err1, ms1, lk1 = run_case_subprocess(case_id, canary)
        rc2, out2, _, ms2, lk2 = run_case_subprocess(case_id, canary)
        leaked = lk1 or lk2
        deterministic = out1 == out2 and rc1 == rc2
        matched = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            matched = rc1 == 0 and deterministic and not leaked and p1.get("matched") is True
            if not matched:
                detail = f"rc1={rc1} det={deterministic} leaked={leaked} err={err1[:160]!r}"
        except json.JSONDecodeError as exc:
            detail = f"invalid_json:{exc}"
        if not matched and first_divergence is None:
            first_divergence = f"{case_id}:{detail}"
        events.append({
            "run": run_id,
            "step": step,
            "case": case_id,
            "unit": unit,
            "embedding": "FixtureReadiness",
            "passed": matched,
            "deterministic_two_attempts": deterministic,
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "detail": detail,
            "replay_cmd": f"python3 -IB scripts/check_lab07.py --case {case_id}",
        })

    # Honest exit-2 negative control on unknown case.
    rc_bad, _, _, _, _ = run_case_subprocess("unknown-foreign-lab07-case", canary)
    unknown_exit2 = rc_bad == 2
    if not unknown_exit2 and first_divergence is None:
        first_divergence = f"unknown_case_rc={rc_bad}"

    seen_counts = Counter(e["case"] for e in events)
    duplicates = [k for k, v in seen_counts.items() if v != 1]
    expected_ids = {c for c, _ in FROZEN_CASES}
    missing = sorted(expected_ids - set(seen_counts))
    passed_count = sum(1 for e in events if e["passed"])
    failed_count = len(events) - passed_count
    fixture_digest = "sha256:" + hashlib.sha256(
        json.dumps(
            [(e["case"], e["passed"], e["deterministic_two_attempts"]) for e in events],
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    all_ok = (
        passed_count == len(FROZEN_CASES)
        and failed_count == 0
        and not duplicates
        and not missing
        and unknown_exit2
    )
    summary = {
        "run": run_id,
        "target": "LAB.07 G1 readiness",
        "embedding": "FixtureReadiness",
        "qualifies_product_conformance": False,
        "oracle_version": lab07.ORACLE_VERSION,
        "roster_digest": lab07.roster_digest(lab07.canonical_tier0_g1_roster()),
        "fixture_digest": fixture_digest,
        "expected": len(FROZEN_CASES),
        "passed": passed_count,
        "failed": failed_count,
        "unrun": len(missing),
        "unknown_case_exit2": unknown_exit2,
        "first_divergence": first_divergence,
        "verdict": "passed" if all_ok else "failed",
        "replay_cmd": "python3 -IB scripts/test_lab07_e2e.py --unit --e2e",
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.07 G1 readiness unit + E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run unit tests")
    parser.add_argument("--e2e", action="store_true", help="Run integrated fresh-process E2E")
    args = parser.parse_args()
    run_u = args.unit or not args.e2e
    run_e = args.e2e or not args.unit

    if run_u:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab07UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if run_e:
        return run_e2e()
    return 0


if __name__ == "__main__":
    sys.exit(main())
