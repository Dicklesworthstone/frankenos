#!/usr/bin/env python3
"""STO.01 G1 (`fos-4prdv` / `fos-cg3i`) integrated E2E harness for `blockd`:
- `fos-lnzf`: parse CRC32-verified GPT, reuse partition slot for smaller volume, refuse retired
  generation even inside new range, and refuse overlapping second writer (whole-device alias)
- `fos-bvm7`: submit two-block read starting at last permitted block -> OutOfRange with exact
  original user_data and untouched destination buffer; budget throttle & Cleanup>Deadline>Normal
- `fos-gla2`: delay shard 0 persistence after write completion -> hold volume Flush reply on
  shard 1 until shard 0 confirms stability, matching both completions to exact user_data
- `fos-r8vi`: lose driver with write in flight -> fence submissions, refuse successor writer
  until old transfer is proven retired (and verify uncertain retirement quarantines volume)

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sto01_e2e.py --bin <path-to-fos-nucleus-region>
  python3 -IB scripts/test_sto01_e2e.py --unit [-v]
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
    ("fos-lnzf-gpt-parse-retired-volume-gen-and-exclusive-writer", "fos-lnzf"),
    ("fos-bvm7-two-block-read-at-last-lba-out-of-range-untouched", "fos-bvm7"),
    ("fos-gla2-delayed-shard-persistence-holds-volume-flush", "fos-gla2"),
    ("fos-r8vi-driver-loss-fences-writer-until-transfer-retired", "fos-r8vi"),
)


def _strict_json_loads(raw: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {token!r}")

    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def _decode_stream(blob: bytes | str | None) -> str:
    if blob is None:
        return ""
    if isinstance(blob, bytes):
        return blob.decode("utf-8", errors="replace")
    return blob


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int | None, str, str, int, bool, str | None]:
    env = os.environ.copy()
    env["FOS_STO01_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "sto01", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = bool(canary and (canary in out or canary in err))
        return 124, out, err, elapsed_ms, leaked, "subject timed out"
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return None, "", "", elapsed_ms, False, f"unavailable:{type(exc).__name__}"
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = bool(canary and (canary in out or canary in err))
    return proc.returncode, out, err, elapsed_ms, leaked, None


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-lnzf":
        req = ("gpt_parsed", "retired_gen_refused", "second_writer_refused", "new_gen_allowed")
        if not all(p.get(k) is True for k in req):
            return "missing fos-lnzf invariants"
    elif unit == "fos-bvm7":
        req = (
            "out_of_range_returned",
            "user_data_preserved",
            "dest_untouched",
            "throttled_on_exhaustion",
            "priority_order_valid",
        )
        if not all(p.get(k) is True for k in req):
            return "missing fos-bvm7 invariants"
    elif unit == "fos-gla2":
        req = (
            "flush_held_before_persist",
            "flush_released_after_persist",
            "write_user_data_matched",
            "flush_user_data_matched",
        )
        if not all(p.get(k) is True for k in req):
            return "missing fos-gla2 invariants"
    elif unit == "fos-r8vi":
        req = (
            "submissions_fenced",
            "successor_refused_while_unretired",
            "successor_admitted_after_retire",
            "uncertain_retirement_quarantined",
        )
        if not all(p.get(k) is True for k in req):
            return "missing fos-r8vi invariants"
    else:
        return f"unknown sto01 unit: {unit}"
    return None


def validate_case_pair(
    case_id: str,
    unit: str,
    rc1: int | None,
    out1: str,
    rc2: int | None,
    out2: str,
    *,
    canary: str,
    raw_leaked: bool = False,
    err1: str | None = None,
    err2: str | None = None,
) -> tuple[str, str | None, bool]:
    if raw_leaked:
        return "failed", "canary leaked", True
    for err in (err1, err2):
        if err is not None:
            if err.startswith("unavailable:"):
                return "did-not-run", err, False
            return "failed", err, False
    try:
        p1 = _strict_json_loads(out1)
        p2 = _strict_json_loads(out2)
    except (ValueError, RecursionError) as exc:
        return "failed", f"parse error: {type(exc).__name__}", False
    if _contains_canary(p1, canary) or _contains_canary(p2, canary):
        return "failed", "canary leaked", True
    if rc1 != 0 or rc2 != 0:
        return "failed", f"exit codes rc1={rc1} rc2={rc2}", False
    if not isinstance(p1, dict) or not isinstance(p2, dict):
        return "failed", "expected JSON object payload", False
    if json.dumps(p1, sort_keys=True, allow_nan=False) != json.dumps(p2, sort_keys=True, allow_nan=False):
        return "failed", "non-deterministic replay", False
    if p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
        return "failed", "unexpected payload header", False
    inv_err = check_unit_invariants(unit, p1)
    if inv_err is not None:
        return "failed", inv_err, False
    return "passed", None, False


def run_harness(bin_path: Path) -> int:
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(json.dumps({"status": "did-not-run", "reason": f"missing or non-executable binary {bin_path}"}))
        return 2

    run_id = f"sto01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, _, ms1, lk1, err1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2, err2 = invoke(bin_path, case_id, canary)
        replay = f"fos-nucleus-region sto01 {case_id}"
        status, first_div, leaked = validate_case_pair(
            case_id, unit, rc1, out1, rc2, out2, canary=canary, raw_leaked=(lk1 or lk2), err1=err1, err2=err2
        )

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "status": status,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:sto01".encode()).hexdigest()[:16],
            "first_divergence": first_div,
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "replay_cmd": replay,
        })

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["status"] == "passed" and e["first_divergence"] is None and not e["leaked_canary"])
    failed = sum(1 for e in events if e["status"] == "failed" or e["leaked_canary"])
    unrun = sum(1 for e in events if e["status"] == "did-not-run" and not e["leaked_canary"])
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    has_failure = failed > 0 or bool(unexpected) or bool(duplicates)
    has_unrun = unrun > 0 or bool(missing) or (not has_failure and passed != len(FROZEN_CASES))
    final_status = "failed" if has_failure else ("did-not-run" if has_unrun else "passed")

    summary = {
        "run": run_id,
        "evidence_class": "Simulated",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": final_status,
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if has_failure else (2 if has_unrun else 0)


class Sto01UnitTests(unittest.TestCase):
    def test_strict_booleans_json_and_canary_controls(self) -> None:
        case_id, unit = FROZEN_CASES[0]
        canary = "CANARY_STO01_UNIT01"
        good = {
            "status": "passed",
            "unit": unit,
            "case": case_id,
            "gpt_parsed": True,
            "retired_gen_refused": True,
            "second_writer_refused": True,
            "new_gen_allowed": True,
        }
        good_raw = json.dumps(good)
        self.assertEqual(
            validate_case_pair(case_id, unit, 0, good_raw, 0, good_raw, canary=canary),
            ("passed", None, False),
        )
        # Truthy string/int spoofing, duplicate keys, NaN, and JSON-escaped canary must all fail closed.
        for bad_val in ("false", 1, [True]):
            raw = json.dumps(dict(good, gpt_parsed=bad_val))
            self.assertEqual(validate_case_pair(case_id, unit, 0, raw, 0, raw, canary=canary)[0], "failed")
        dup = good_raw[:-1] + ', "status": "passed"}'
        self.assertEqual(validate_case_pair(case_id, unit, 0, dup, 0, dup, canary=canary)[0], "failed")
        nan = good_raw.replace("true", "NaN", 1)
        self.assertEqual(validate_case_pair(case_id, unit, 0, nan, 0, nan, canary=canary)[0], "failed")
        esc = json.dumps(dict(good, note=canary)).replace(canary, r"\u0043" + canary[1:])
        self.assertNotIn(canary, esc)
        self.assertEqual(
            validate_case_pair(case_id, unit, 0, esc, 0, esc, canary=canary),
            ("failed", "canary leaked", True),
        )
        self.assertEqual(
            validate_case_pair(case_id, unit, 124, "", 124, "", canary=canary, err1="subject timed out"),
            ("failed", "subject timed out", False),
        )
        self.assertEqual(
            validate_case_pair(case_id, unit, None, "", None, "", canary=canary, err1="unavailable:PermissionError"),
            ("did-not-run", "unavailable:PermissionError", False),
        )
        with tempfile.TemporaryDirectory(prefix="fos-sto01-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            non_exec = Path(tmp) / "noexec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            rc, _, _, _, leaked, err = invoke(non_exec, case_id, canary)
            self.assertIsNone(rc)
            self.assertFalse(leaked)
            self.assertTrue((err or "").startswith("unavailable:"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STO.01 G1 blockd E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit controls")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sto01UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    return run_harness(Path(args.bin).resolve())


if __name__ == "__main__":
    sys.exit(main())
