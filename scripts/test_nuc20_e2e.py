#!/usr/bin/env python3
"""NUC.20 G1 (`fos-l1jou` / `fos-n37n`) integrated E2E harness for forced
finalization of non-cooperative threads & guests with zero user grace (`fos-24zq`),
preemption-point bounds (`FOS-INV-08`), per-mapping foreign teardown reserves,
per-CPU escrow recall conservation (`FOS-INV-04`), and budget pacers (`fos-qp8s`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc20_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-24zq-zero-grace-noncooperative-guest-bounded-detach", "fos-24zq"),
    ("fos-qp8s-foreign-mapping-reserve-escrow-recall-and-pacer", "fos-qp8s"),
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
    env["FOS_NUC20_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "nuc20", case_id],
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


def check_unit_invariants(unit: str, case_id: str, p: dict[str, Any]) -> str | None:
    if p.get("status") != "passed" or p.get("unit") != unit or p.get("case") != case_id:
        return f"unexpected payload: {p}"
    if unit == "fos-24zq":
        steps = p.get("steps_taken")
        bound = p.get("bound")
        if not (
            _is_exact_int(steps)
            and _is_exact_int(bound)
            and 0 <= steps <= bound
            and bound > 0
            and _eq_int(p.get("guests_detached"), 2)
            and _eq_int(p.get("unrelated_clients_completed"), 1)
            and p.get("unisolated_fenced") is True
            and p.get("over_bound_caught") is True
        ):
            return f"missing fos-24zq invariants: {p}"
        return None
    if unit == "fos-qp8s":
        if not (
            _eq_int(p.get("foreign_mappings_retired"), 6)
            and p.get("unfunded_refused") is True
            and p.get("fault_control_caught") is True
            and _eq_int(p.get("escrow_cpus"), 8)
            and _eq_int(p.get("pacer_trials"), 200)
        ):
            return f"missing fos-qp8s invariants: {p}"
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
    inv_err = check_unit_invariants(unit, case_id, p1)
    if inv_err is not None:
        return False, inv_err, False
    return True, "ok", False


class Nuc20UnitTests(unittest.TestCase):
    def _valid_24zq(self) -> dict[str, Any]:
        return {
            "status": "passed",
            "unit": "fos-24zq",
            "case": FROZEN_CASES[0][0],
            "steps_taken": 12,
            "bound": 64,
            "guests_detached": 2,
            "unrelated_clients_completed": 1,
            "unisolated_fenced": True,
            "over_bound_caught": True,
        }

    def _valid_qp8s(self) -> dict[str, Any]:
        return {
            "status": "passed",
            "unit": "fos-qp8s",
            "case": FROZEN_CASES[1][0],
            "foreign_mappings_retired": 6,
            "unfunded_refused": True,
            "fault_control_caught": True,
            "escrow_cpus": 8,
            "pacer_trials": 200,
        }

    def test_valid_payloads_pass(self) -> None:
        self.assertIsNone(check_unit_invariants("fos-24zq", FROZEN_CASES[0][0], self._valid_24zq()))
        self.assertIsNone(check_unit_invariants("fos-qp8s", FROZEN_CASES[1][0], self._valid_qp8s()))

    def test_planted_truthiness_and_type_bypasses_fail_closed(self) -> None:
        for field in ("unisolated_fenced", "over_bound_caught"):
            bad = self._valid_24zq()
            bad[field] = "false"
            self.assertIsNotNone(check_unit_invariants("fos-24zq", FROZEN_CASES[0][0], bad))
        for field, val in (
            ("steps_taken", False),
            ("steps_taken", -1),
            ("steps_taken", 65),
            ("steps_taken", 12.0),
            ("bound", True),
            ("bound", 0),
            ("guests_detached", 2.0),
            ("unrelated_clients_completed", True),
            ("unrelated_clients_completed", 1.0),
        ):
            bad = self._valid_24zq()
            bad[field] = val
            self.assertIsNotNone(check_unit_invariants("fos-24zq", FROZEN_CASES[0][0], bad))

        for field in ("unfunded_refused", "fault_control_caught"):
            bad = self._valid_qp8s()
            bad[field] = 1
            self.assertIsNotNone(check_unit_invariants("fos-qp8s", FROZEN_CASES[1][0], bad))
        for field, val in (
            ("foreign_mappings_retired", 6.0),
            ("escrow_cpus", 8.0),
            ("pacer_trials", 200.0),
        ):
            bad = self._valid_qp8s()
            bad[field] = val
            self.assertIsNotNone(check_unit_invariants("fos-qp8s", FROZEN_CASES[1][0], bad))

        self.assertIsNotNone(
            check_unit_invariants("fos-unknown", "unknown-case", {"status": "passed", "unit": "fos-unknown", "case": "unknown-case"})
        )

    def test_json_duplicate_keys_nan_and_determinism_type_drift(self) -> None:
        with self.assertRaises(ValueError):
            parse_json_object('{"status":"passed","status":"failed"}')
        for bad_raw in ('{"steps_taken": NaN}', '{"steps_taken": Infinity}', '["not-a-dict"]'):
            with self.assertRaises(ValueError):
                parse_json_object(bad_raw)

        good_raw = canonical(self._valid_24zq())
        drift_payload = self._valid_24zq()
        drift_payload["unrelated_clients_completed"] = True
        ok, detail, leaked = evaluate_replay(
            FROZEN_CASES[0][0],
            "fos-24zq",
            (0, good_raw, "", 1, False),
            (0, canonical(drift_payload), "", 1, False),
        )
        self.assertFalse(ok)
        self.assertFalse(leaked)
        self.assertIn("non-deterministic", detail)

    def test_canary_leak_and_invoke_oserror(self) -> None:
        ok, detail, leaked = evaluate_replay(
            FROZEN_CASES[0][0],
            "fos-24zq",
            (0, canonical(self._valid_24zq()), "", 1, True),
            (0, canonical(self._valid_24zq()), "", 1, False),
        )
        self.assertFalse(ok)
        self.assertTrue(leaked)
        self.assertEqual(detail, "canary leaked")

        rc, _, err, _, lk = invoke(Path("/nonexistent/fos-nucleus-region"), FROZEN_CASES[0][0], "CANARY")
        self.assertEqual(rc, -1)
        self.assertIn("oserror:", err)
        self.assertFalse(lk)

    def test_missing_bin_returns_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nuc20-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            missing = Path(td) / "no-such-bin"
            self.assertEqual(main(["--bin", str(missing)]), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NUC.20 G1 Forced finalization & escrow E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Nuc20UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if not args.bin:
        parser.error("the following arguments are required: --bin")
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"nuc20-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC20_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        run1 = invoke(bin_path, case_id, canary)
        run2 = invoke(bin_path, case_id, canary)
        replay = f"fos-nucleus-region nuc20 {case_id}"
        ok, detail, leaked = evaluate_replay(case_id, unit, run1, run2)

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:nuc20".encode()).hexdigest()[:16],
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
