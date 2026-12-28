#!/usr/bin/env python3
"""STO.04 G1 (`fos-2rsi5` / `fos-23an`) integrated E2E harness for the filesystem-server protocol:
- `fos-9zk6`: recycle a staging slot and deliver predecessor Prepared -> rejected without settling active request
- `fos-l2xr`: attempt to alter a frozen delta's invalidation set -> refused, unchanged namespace, zero notifications
- `fos-az9f`: pause Rename on each side of commit CAS through forced close -> one outcome, no late/duplicate mutation
- `fos-vac5`: deliver verdict n+1 before n on separate shards -> hold apply/sync across gap, apply each once
- `fos-j88i`: delay apply of committed create and force lookup miss at LSN -> never return stale negative entry

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sto04_e2e.py --bin <path-to-fos-nucleus-region>
  python3 -IB scripts/test_sto04_e2e.py --unit [-v]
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
    ("fos-9zk6-recycled-staging-slot-rejects-predecessor-prepared", "fos-9zk6"),
    ("fos-l2xr-frozen-delta-invalidation-mutation-refused", "fos-l2xr"),
    ("fos-az9f-rename-paused-around-commit-cas-forced-close", "fos-az9f"),
    ("fos-vac5-out-of-order-shard-verdicts-hold-apply-and-sync", "fos-vac5"),
    ("fos-j88i-delayed-create-lookup-miss-blocks-stale-negative", "fos-j88i"),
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
    env["FOS_STO04_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "sto04", case_id],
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
    if unit == "fos-9zk6":
        if not (
            p.get("stale_prepared_rejected") is True
            and p.get("active_unsettled") is True
            and p.get("current_committed") is True
        ):
            return "missing fos-9zk6 invariants"
    elif unit == "fos-l2xr":
        if not (
            p.get("alter_refused") is True
            and p.get("tampered_commit_refused") is True
            and type(p.get("notifications_after")) is int
            and p["notifications_after"] == 0
        ):
            return "missing fos-l2xr invariants"
    elif unit == "fos-az9f":
        if not (
            p.get("before_cas_aborted_zero_lsn") is True
            and p.get("after_cas_committed_once") is True
            and p.get("late_mutation_refused") is True
        ):
            return "missing fos-az9f invariants"
    elif unit == "fos-vac5":
        if not (
            p.get("gap_held_apply") is True
            and p.get("gap_blocked_sync") is True
            and p.get("contiguous_applied_once") is True
            and p.get("duplicate_verdict_refused") is True
        ):
            return "missing fos-vac5 invariants"
    elif unit == "fos-j88i":
        if not (
            p.get("miss_parked_at_lsn") is True
            and type(p.get("negative_cache_entries")) is int
            and p["negative_cache_entries"] == 0
            and p.get("positive_after_apply") is True
        ):
            return "missing fos-j88i invariants"
    else:
        return f"unknown sto04 unit: {unit}"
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

    run_id = f"sto04-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO04_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, _, ms1, lk1, err1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2, err2 = invoke(bin_path, case_id, canary)
        replay = f"fos-nucleus-region sto04 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:sto04".encode()).hexdigest()[:16],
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


class Sto04UnitTests(unittest.TestCase):
    def test_strict_types_json_and_canary_controls(self) -> None:
        l2xr_case, l2xr_unit = FROZEN_CASES[1]
        j88i_case, j88i_unit = FROZEN_CASES[4]
        canary = "CANARY_STO04_UNIT01"
        good_l2xr = {
            "status": "passed",
            "unit": l2xr_unit,
            "case": l2xr_case,
            "alter_refused": True,
            "tampered_commit_refused": True,
            "notifications_after": 0,
        }
        good_j88i = {
            "status": "passed",
            "unit": j88i_unit,
            "case": j88i_case,
            "miss_parked_at_lsn": True,
            "negative_cache_entries": 0,
            "positive_after_apply": True,
        }
        self.assertEqual(
            validate_case_pair(l2xr_case, l2xr_unit, 0, json.dumps(good_l2xr), 0, json.dumps(good_l2xr), canary=canary),
            ("passed", None, False),
        )
        self.assertEqual(
            validate_case_pair(j88i_case, j88i_unit, 0, json.dumps(good_j88i), 0, json.dumps(good_j88i), canary=canary),
            ("passed", None, False),
        )
        for bad in (dict(good_l2xr, notifications_after=False), dict(good_l2xr, alter_refused="false")):
            raw = json.dumps(bad)
            self.assertEqual(validate_case_pair(l2xr_case, l2xr_unit, 0, raw, 0, raw, canary=canary)[0], "failed")
        for bad in (dict(good_j88i, negative_cache_entries=0.0), dict(good_j88i, positive_after_apply=1)):
            raw = json.dumps(bad)
            self.assertEqual(validate_case_pair(j88i_case, j88i_unit, 0, raw, 0, raw, canary=canary)[0], "failed")
        esc = json.dumps(dict(good_l2xr, note=canary)).replace(canary, r"\u0043" + canary[1:])
        self.assertEqual(
            validate_case_pair(l2xr_case, l2xr_unit, 0, esc, 0, esc, canary=canary),
            ("failed", "canary leaked", True),
        )
        with tempfile.TemporaryDirectory(prefix="fos-sto04-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            non_exec = Path(tmp) / "noexec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            rc, _, _, _, leaked, err = invoke(non_exec, l2xr_case, canary)
            self.assertIsNone(rc)
            self.assertFalse(leaked)
            self.assertTrue((err or "").startswith("unavailable:"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STO.04 G1 filesystem-server protocol E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit controls")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sto04UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    return run_harness(Path(args.bin).resolve())


if __name__ == "__main__":
    sys.exit(main())
