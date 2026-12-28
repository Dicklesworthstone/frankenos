#!/usr/bin/env python3
"""RTM.01 G1 (`fos-y1h26` / `fos-g9o8`) integrated E2E harness for Hybrid process support:
- `fos-pq3p`: cancel a Hybrid worker parked on native work -> verify wake through its current
  control page without granting pure Linux access (and refusing stale generation)
- `fos-zl1b`: probe first child TLS read after fork requiring a new control generation, verify
  clone thread distinct identity, and fence native gateway access for vfork before exec

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_rtm01_e2e.py --bin <path-to-fos-nucleus-region>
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
import tempfile
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-pq3p-hybrid-cancel-wake-via-current-control-page", "fos-pq3p"),
    ("fos-zl1b-fork-new-control-gen-tls-probe-and-vfork-fence", "fos-zl1b"),
)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def parse_json_object(raw: str) -> dict[str, Any]:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _decode_partial(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_RTM01_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "rtm01", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = _decode_partial(exc.stdout)
        err = _decode_partial(exc.stderr)
        leaked = canary in out or canary in err
        return -1, out, f"timeout after {exc.timeout}s: {err}", elapsed_ms, leaked
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return -1, "", f"oserror: {exc}", elapsed_ms, False
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-pq3p":
        if not (
            p.get("pure_linux_denied") is True
            and p.get("stale_gen_refused") is True
            and p.get("hybrid_woken_once") is True
            and p.get("cancel_pending_set") is True
        ):
            return f"missing fos-pq3p invariants: {p}"
        return None
    if unit == "fos-zl1b":
        if not (
            p.get("clone_distinct_control_page") is True
            and p.get("fork_new_control_gen_on_first_tls_read") is True
            and p.get("vfork_gateway_fenced_before_exec") is True
            and p.get("vfork_post_exec_hybrid_allowed") is True
            and p.get("vfork_parent_resumed") is True
        ):
            return f"missing fos-zl1b invariants: {p}"
        return None
    return f"unknown unit: {unit}"


def evaluate_replay(
    case_id: str,
    unit: str,
    run1: tuple[int, str, str, int, bool],
    run2: tuple[int, str, str, int, bool],
) -> tuple[bool, str, bool]:
    rc1, out1, err1, _, lk1 = run1
    rc2, out2, err2, _, lk2 = run2
    leaked = lk1 or lk2
    if leaked:
        return False, "canary leaked", True
    if rc1 != 0 or rc2 != 0:
        return False, f"exit codes rc1={rc1} rc2={rc2} err1={err1[:200]!r} err2={err2[:200]!r}", False
    try:
        p1 = parse_json_object(out1)
        p2 = parse_json_object(out2)
    except ValueError as exc:
        return False, f"parse error: {exc}; stdout={out1[:200]!r}; stderr={err1[:200]!r}", False
    if canonical(p1) != canonical(p2):
        return False, "non-deterministic replay", False
    if p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
        return False, f"unexpected payload: {p1}", False
    inv_err = check_unit_invariants(unit, p1)
    if inv_err is not None:
        return False, inv_err, False
    return True, "ok", False


class Rtm01UnitTests(unittest.TestCase):
    def _valid_pq3p(self) -> dict[str, Any]:
        return {
            "status": "passed",
            "unit": "fos-pq3p",
            "case": FROZEN_CASES[0][0],
            "pure_linux_denied": True,
            "stale_gen_refused": True,
            "hybrid_woken_once": True,
            "cancel_pending_set": True,
        }

    def _valid_zl1b(self) -> dict[str, Any]:
        return {
            "status": "passed",
            "unit": "fos-zl1b",
            "case": FROZEN_CASES[1][0],
            "clone_distinct_control_page": True,
            "fork_new_control_gen_on_first_tls_read": True,
            "vfork_gateway_fenced_before_exec": True,
            "vfork_post_exec_hybrid_allowed": True,
            "vfork_parent_resumed": True,
        }

    def test_valid_payloads_pass(self) -> None:
        self.assertIsNone(check_unit_invariants("fos-pq3p", self._valid_pq3p()))
        self.assertIsNone(check_unit_invariants("fos-zl1b", self._valid_zl1b()))

    def test_planted_truthiness_and_unknown_unit_fail_closed(self) -> None:
        for field in ("pure_linux_denied", "stale_gen_refused", "hybrid_woken_once", "cancel_pending_set"):
            bad = self._valid_pq3p()
            bad[field] = "false"
            self.assertIsNotNone(check_unit_invariants("fos-pq3p", bad))
            bad[field] = 1
            self.assertIsNotNone(check_unit_invariants("fos-pq3p", bad))
        for field in (
            "clone_distinct_control_page",
            "fork_new_control_gen_on_first_tls_read",
            "vfork_gateway_fenced_before_exec",
            "vfork_post_exec_hybrid_allowed",
            "vfork_parent_resumed",
        ):
            bad = self._valid_zl1b()
            bad[field] = "true"
            self.assertIsNotNone(check_unit_invariants("fos-zl1b", bad))
        self.assertIsNotNone(check_unit_invariants("fos-unknown", {"status": "passed"}))

    def test_duplicate_keys_nan_and_replay_controls(self) -> None:
        with self.assertRaises(ValueError):
            parse_json_object('{"status":"passed","status":"failed"}')
        for bad_raw in ('{"x": NaN}', '{"x": Infinity}', '["list"]'):
            with self.assertRaises(ValueError):
                parse_json_object(bad_raw)

        good = canonical(self._valid_pq3p())
        ok, detail, leaked = evaluate_replay(
            FROZEN_CASES[0][0],
            "fos-pq3p",
            (0, good, "", 1, False),
            (0, good, "", 1, True),
        )
        self.assertFalse(ok)
        self.assertTrue(leaked)
        self.assertEqual(detail, "canary leaked")

        drift = self._valid_pq3p()
        drift["extra"] = 1
        drift2 = self._valid_pq3p()
        drift2["extra"] = True
        ok2, detail2, _ = evaluate_replay(
            FROZEN_CASES[0][0],
            "fos-pq3p",
            (0, canonical(drift), "", 1, False),
            (0, canonical(drift2), "", 1, False),
        )
        self.assertFalse(ok2)
        self.assertIn("non-deterministic", detail2)

        rc, _, err, _, lk = invoke(Path("/nonexistent/fos-nucleus-region"), FROZEN_CASES[0][0], "CANARY")
        self.assertEqual(rc, -1)
        self.assertIn("oserror:", err)
        self.assertFalse(lk)

    def test_missing_bin_returns_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rtm01-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            self.assertEqual(main(["--bin", str(Path(td) / "missing")]), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RTM.01 G1 Hybrid process support E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rtm01UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if not args.bin:
        parser.error("the following arguments are required: --bin")
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"rtm01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_RTM01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        run1 = invoke(bin_path, case_id, canary)
        run2 = invoke(bin_path, case_id, canary)
        replay = f"fos-nucleus-region rtm01 {case_id}"
        ok, detail, leaked = evaluate_replay(case_id, unit, run1, run2)

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:rtm01".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else (None if ok else detail),
            "leaked_canary": leaked,
            "elapsed_ms": run1[3] + run2[3],
            "replay_cmd": replay,
        })

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"])
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(FROZEN_CASES)
    )

    summary = {
        "run": run_id,
        "evidence_class": "Simulated",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
