#!/usr/bin/env python3
"""RTM.07 G1 (`fos-i83f3` / `fos-5jsv`) integrated E2E harness for `init` supervision:
- `fos-k82z`: reverse edge in bootstrap service graph rejects cycle before starting any affected
  service; clean graph starts in exact dependency order with attenuated handles
- `fos-psn9`: stop `witnessd`, fill ordinary audit slots, fault `blockd` -> refuse overlapping
  restart before predecessor region closure, preserve non-borrowable `init` audit reserve with
  zero recursive wait on Witness, restart cleanly after closure, and drain scrubbed G1 serial
  audit with `audit-volatile` posture

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_rtm07_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-k82z-reject-cycle-and-start-bootstrap-graph-in-order", "fos-k82z"),
    ("fos-psn9-non-overlapping-restart-under-tight-audit-reserve", "fos-psn9"),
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


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _eq_int(value: Any, expected: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value == expected


def _decode_partial(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_RTM07_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "rtm07", case_id],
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
    if unit == "fos-k82z":
        if not (
            p.get("cycle_rejected") is True
            and _eq_int(p.get("started_on_cycle"), 0)
            and p.get("ambient_escalation_refused") is True
            and p.get("early_order_valid") is True
            and p.get("handles_attenuated") is True
        ):
            return f"missing fos-k82z invariants: {p}"
        return None
    if unit == "fos-psn9":
        drained = p.get("drained_serial_lines")
        if not (
            p.get("ordinary_full_refused") is True
            and p.get("overlap_refused") is True
            and p.get("restarted_after_closure") is True
            and _eq_int(p.get("recursive_witness_waits"), 0)
            and p.get("posture_audit_volatile") is True
            and _is_exact_int(drained)
            and drained > 0
            and _eq_int(p.get("max_concurrent_instances"), 1)
        ):
            return f"missing fos-psn9 invariants: {p}"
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


class Rtm07UnitTests(unittest.TestCase):
    def _valid_k82z(self) -> dict[str, Any]:
        return {
            "status": "passed",
            "unit": "fos-k82z",
            "case": FROZEN_CASES[0][0],
            "cycle_rejected": True,
            "started_on_cycle": 0,
            "ambient_escalation_refused": True,
            "early_order_valid": True,
            "handles_attenuated": True,
        }

    def _valid_psn9(self) -> dict[str, Any]:
        return {
            "status": "passed",
            "unit": "fos-psn9",
            "case": FROZEN_CASES[1][0],
            "ordinary_full_refused": True,
            "overlap_refused": True,
            "restarted_after_closure": True,
            "recursive_witness_waits": 0,
            "posture_audit_volatile": True,
            "drained_serial_lines": 4,
            "max_concurrent_instances": 1,
        }

    def test_valid_payloads_pass(self) -> None:
        self.assertIsNone(check_unit_invariants("fos-k82z", self._valid_k82z()))
        self.assertIsNone(check_unit_invariants("fos-psn9", self._valid_psn9()))

    def test_planted_truthiness_bool_float_and_unknown_unit_fail_closed(self) -> None:
        for field in ("cycle_rejected", "ambient_escalation_refused", "early_order_valid", "handles_attenuated"):
            bad = self._valid_k82z()
            bad[field] = "false"
            self.assertIsNotNone(check_unit_invariants("fos-k82z", bad))
        for val in (False, 0.0, 1):
            bad = self._valid_k82z()
            bad["started_on_cycle"] = val
            self.assertIsNotNone(check_unit_invariants("fos-k82z", bad))

        for field in (
            "ordinary_full_refused",
            "overlap_refused",
            "restarted_after_closure",
            "posture_audit_volatile",
        ):
            bad = self._valid_psn9()
            bad[field] = 1
            self.assertIsNotNone(check_unit_invariants("fos-psn9", bad))
        for field, val in (
            ("recursive_witness_waits", False),
            ("recursive_witness_waits", 0.0),
            ("drained_serial_lines", True),
            ("drained_serial_lines", 0.5),
            ("drained_serial_lines", 0),
            ("max_concurrent_instances", True),
            ("max_concurrent_instances", 1.0),
        ):
            bad = self._valid_psn9()
            bad[field] = val
            self.assertIsNotNone(check_unit_invariants("fos-psn9", bad))
        self.assertIsNotNone(check_unit_invariants("fos-unknown", {"status": "passed"}))

    def test_duplicate_keys_nan_canary_and_oserror(self) -> None:
        with self.assertRaises(ValueError):
            parse_json_object('{"status":"passed","status":"failed"}')
        for bad_raw in ('{"drained_serial_lines": NaN}', '{"drained_serial_lines": Infinity}', '[]'):
            with self.assertRaises(ValueError):
                parse_json_object(bad_raw)

        good = canonical(self._valid_k82z())
        ok, detail, leaked = evaluate_replay(
            FROZEN_CASES[0][0],
            "fos-k82z",
            (0, good, "", 1, True),
            (0, good, "", 1, False),
        )
        self.assertFalse(ok)
        self.assertTrue(leaked)
        self.assertEqual(detail, "canary leaked")

        rc, _, err, _, lk = invoke(Path("/nonexistent/fos-nucleus-region"), FROZEN_CASES[0][0], "CANARY")
        self.assertEqual(rc, -1)
        self.assertIn("oserror:", err)
        self.assertFalse(lk)

    def test_missing_bin_returns_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rtm07-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            self.assertEqual(main(["--bin", str(Path(td) / "missing")]), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RTM.07 G1 init supervision E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rtm07UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if not args.bin:
        parser.error("the following arguments are required: --bin")
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"rtm07-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_RTM07_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        run1 = invoke(bin_path, case_id, canary)
        run2 = invoke(bin_path, case_id, canary)
        replay = f"fos-nucleus-region rtm07 {case_id}"
        ok, detail, leaked = evaluate_replay(case_id, unit, run1, run2)

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:rtm07".encode()).hexdigest()[:16],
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
