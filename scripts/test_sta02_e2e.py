#!/usr/bin/env python3
"""STA.02 G1 (`fos-j1wvk` / `fos-11ap`) unit + integrated E2E harness.

Exercises all 5 STA.02 G1 work units (`fos-q8ii`, `fos-hjhv`, `fos-jg5o`,
`fos-71rx`, `fos-mx60`) via fresh-process invocations of `scripts/check_sta02.py`,
verifying deterministic two-attempt replay, canary non-leakage, honest exit-2
on unknown cases, all six explicit §20.2 verdicts against `constellation.lock`,
and strict refusal to admit durable FrankenSQLite while `UCR-06`/`UCR-07` remain
open (selecting the tested memory-profile fallback instead).

Prerequisites:
  - Python 3.11+ (with stdlib `sqlite3` CI oracle)
  - `constellation.lock`
  - `scripts/check_sta02.py`

Invocation:
  python3 -IB scripts/test_sta02_e2e.py --unit --e2e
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
CHECKER = ROOT / "scripts" / "check_sta02.py"

sys.path.insert(0, str(ROOT / "scripts"))
import check_sta02 as sta02  # noqa: E402

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-q8ii-pin-closure-and-pragma-readback", "fos-q8ii"),
    ("fos-hjhv-sql-differential-and-corruption-detection", "fos-hjhv"),
    ("fos-jg5o-lost-update-reproduced-vs-single-writer-fenced", "fos-jg5o"),
    ("fos-71rx-pager-vfs-fault-and-ahead-of-witness-rebuild", "fos-71rx"),
    ("fos-mx60-memory-profile-interrupted-restore-and-profile-selection", "fos-mx60"),
)


class Sta02UnitTests(unittest.TestCase):
    def test_constellation_pin_and_pragma_readback(self) -> None:
        res = sta02.run_frozen_case("fos-q8ii-pin-closure-and-pragma-readback")
        self.assertTrue(res["matched"])
        self.assertEqual(
            res["pin"]["observed_commit"],
            "dea1854622cce9d295db4259ca993b527e009a93",
        )
        self.assertEqual(res["pin"]["ucr_states"]["UCR-07"], "verified")
        self.assertEqual(res["pin"]["ucr_states"]["UCR-31"], "verified")
        self.assertEqual(res["pin"]["ucr_states"]["UCR-06"], "open")
        self.assertEqual(res["pin"]["ucr_states"]["UCR-42"], "open")

    def test_verified_producer_never_grants_consumer_durable_pass(self) -> None:
        self.assertEqual(sta02.durable_ucr_check_verdict("open", False), "blocked_upstream_ucr")
        self.assertEqual(sta02.durable_ucr_check_verdict("verified", False), "did_not_run")
        self.assertEqual(sta02.durable_ucr_check_verdict("verified", True), "passed")
        res_jg5o = sta02.run_frozen_case("fos-jg5o-lost-update-reproduced-vs-single-writer-fenced")
        self.assertTrue(res_jg5o["matched"])
        self.assertEqual(res_jg5o["durable_check1_verdict"], "did_not_run")

    def test_sql_differential_matches_stock_sqlite_and_catches_corruption(self) -> None:
        res = sta02.run_frozen_case("fos-hjhv-sql-differential-and-corruption-detection")
        self.assertTrue(res["matched"])
        self.assertTrue(res["corruption_caught"])
        self.assertTrue(res["seeded_mismatch_caught"])

    def test_durable_file_refused_while_ucrs_open_and_memory_fallback_qualified(self) -> None:
        res = sta02.run_frozen_case("fos-mx60-memory-profile-interrupted-restore-and-profile-selection")
        self.assertTrue(res["matched"])
        self.assertEqual(res["profile_selection"]["selected_profile"], "memory_fallback_checkpoint_replay")
        self.assertFalse(res["profile_selection"]["durable_file_admitted"])
        self.assertEqual(len(res["six_durable_verdicts"]), 6)

    def test_profile_selection_refuses_durable_if_any_check_not_passed(self) -> None:
        v = {
            "check_1_ucr07_lost_update": "passed",
            "check_2_sql_differential": "passed",
            "check_3_crash_campaign_ucr06": "passed",
            "check_4_single_writer_concurrent_readers": "passed",
            "check_5_rebuild_digest_equality": "passed",
            "check_6_pl_atlas_thresholds": "did_not_run",
        }
        sel = sta02.select_storage_profile(v, memory_profile_passed=True)
        self.assertFalse(sel["durable_file_admitted"])
        self.assertEqual(sel["selected_profile"], "memory_fallback_checkpoint_replay")

        # Hard check failures, invalid verdicts, or failed memory profile must refuse fail-closed.
        failed_v = dict(v, check_2_sql_differential="failed")
        self.assertEqual(
            sta02.select_storage_profile(failed_v, memory_profile_passed=True)["selected_profile"],
            "unqualified_refused",
        )
        bogus_v = dict(v, check_6_pl_atlas_thresholds="bogus")
        self.assertEqual(
            sta02.select_storage_profile(bogus_v, memory_profile_passed=True)["selected_profile"],
            "unqualified_refused",
        )
        all_passed = {k: "passed" for k in v}
        self.assertEqual(
            sta02.select_storage_profile(all_passed, memory_profile_passed=False)["selected_profile"],
            "unqualified_refused",
        )


def run_case_subprocess(case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_STA02_CANARY"] = canary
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
    if not CHECKER.is_file() or not sta02.CONSTELLATION_LOCK.is_file():
        print(json.dumps({"verdict": "did_not_run", "reason": "missing checker or constellation.lock"}))
        return 2

    run_id = f"sta02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA02_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    first_divergence: str | None = None
    final_selection: dict[str, Any] = {}
    final_verdicts: dict[str, str] = {}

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
            if case_id == "fos-mx60-memory-profile-interrupted-restore-and-profile-selection":
                final_selection = p1.get("profile_selection", {})
                final_verdicts = p1.get("six_durable_verdicts", {})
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
            "passed": matched,
            "deterministic_two_attempts": deterministic,
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "detail": detail,
            "replay_cmd": f"python3 -IB scripts/check_sta02.py --case {case_id}",
        })

    rc_bad, _, _, _, _ = run_case_subprocess("unknown-foreign-sta02-case", canary)
    unknown_exit2 = rc_bad == 2
    if not unknown_exit2 and first_divergence is None:
        first_divergence = f"unknown_case_rc={rc_bad}"

    seen_counts = Counter(e["case"] for e in events)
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
        and not missing
        and unknown_exit2
        and final_selection.get("selected_profile") == "memory_fallback_checkpoint_replay"
    )
    summary = {
        "run": run_id,
        "target": "STA.02 G1 FrankenSQLite qualification",
        "embedding": "Hosted",
        "oracle_version": sta02.ORACLE_VERSION,
        "frankensqlite_pin": sta02.load_frankensqlite_pin()["observed_commit"],
        "six_durable_verdicts": final_verdicts,
        "profile_selection": final_selection,
        "fixture_digest": fixture_digest,
        "expected": len(FROZEN_CASES),
        "passed": passed_count,
        "failed": failed_count,
        "unrun": len(missing),
        "unknown_case_exit2": unknown_exit2,
        "first_divergence": first_divergence,
        "verdict": "passed" if all_ok else "failed",
        "replay_cmd": "python3 -IB scripts/test_sta02_e2e.py --unit --e2e",
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="STA.02 G1 FrankenSQLite qualification unit + E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run unit tests")
    parser.add_argument("--e2e", action="store_true", help="Run integrated fresh-process E2E")
    args = parser.parse_args()
    run_u = args.unit or not args.e2e
    run_e = args.e2e or not args.unit

    if run_u:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sta02UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if run_e:
        return run_e2e()
    return 0


if __name__ == "__main__":
    sys.exit(main())
