#!/usr/bin/env python3
"""STO.03 G1 (`fos-sukll` / `fos-v7py`) integrated E2E harness for the VFS Core:
- `fos-9koh`: equal inode numbers across two zones + recycled generation never cross/rebind
- `fos-qlbo`: nested symlink climbing above directory capability refused before outside lookup
- `fos-izui`: cache miss -> create -> rename over cached hit matches published namespace
- `fos-qz49`: paused lookup under concurrent rename/unlink retries on sequence change coherently
- `fos-7q3l`: unrelated fd close drops POSIX process lock while OFD lock persists to last dup
- `fos-94bn`: truncate invalidates mapped peer tail (no stale tail reads)
- `fos-fr1d`: server kill invalidates leases & rejects stale-generation replies after remount

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sto03_e2e.py --bin <path-to-fos-nucleus-region>
  python3 -IB scripts/test_sto03_e2e.py --unit [-v]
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
    ("fos-9koh-equal-inodes-across-zones-and-recycled-generation", "fos-9koh"),
    ("fos-qlbo-nested-symlink-escape-refused-before-outside-node", "fos-qlbo"),
    ("fos-izui-negative-cache-create-and-rename-over-hit-coherent", "fos-izui"),
    ("fos-qz49-paused-lookup-retries-on-rename-sequence-change", "fos-qz49"),
    ("fos-7q3l-unrelated-close-posix-vs-ofd-lock-matrix", "fos-7q3l"),
    ("fos-94bn-truncate-invalidates-mapped-peer-tail", "fos-94bn"),
    ("fos-fr1d-server-kill-invalidates-leases-rejects-stale-remount", "fos-fr1d"),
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
    env["FOS_STO03_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "sto03", case_id],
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
    if unit == "fos-9koh":
        if not (p.get("mounts_isolated") is True and p.get("recycled_handle_rejected") is True):
            return "missing fos-9koh invariants"
    elif unit == "fos-qlbo":
        if not (
            p.get("escape_refused") is True
            and type(p.get("outside_nodes_consulted")) is int
            and p["outside_nodes_consulted"] == 0
        ):
            return "missing fos-qlbo invariants"
    elif unit == "fos-izui":
        if not (
            p.get("miss_cached") is True
            and p.get("create_visible") is True
            and p.get("rename_over_hit_coherent") is True
        ):
            return "missing fos-izui invariants"
    elif unit == "fos-qz49":
        if not (
            type(p.get("seqlock_retries")) is int
            and p["seqlock_retries"] >= 1
            and p.get("coherent_after_retry") is True
        ):
            return "missing fos-qz49 invariants"
    elif unit == "fos-7q3l":
        if not (
            p.get("posix_released_on_unrelated_close") is True
            and p.get("ofd_retained_across_dup") is True
            and p.get("ofd_released_on_last_close") is True
        ):
            return "missing fos-7q3l invariants"
    elif unit == "fos-94bn":
        if not (p.get("tail_invalidated") is True and p.get("stale_tail_blocked") is True):
            return "missing fos-94bn invariants"
    elif unit == "fos-fr1d":
        if not (
            p.get("lease_invalidated") is True
            and p.get("stale_reply_rejected") is True
            and type(p.get("remount_gen")) is int
            and p["remount_gen"] >= 2
        ):
            return "missing fos-fr1d invariants"
    else:
        return f"unknown sto03 unit: {unit}"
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

    run_id = f"sto03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO03_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, _, ms1, lk1, err1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2, err2 = invoke(bin_path, case_id, canary)
        replay = f"fos-nucleus-region sto03 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:sto03".encode()).hexdigest()[:16],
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


class Sto03UnitTests(unittest.TestCase):
    def test_strict_types_json_and_canary_controls(self) -> None:
        qlbo_case, qlbo_unit = FROZEN_CASES[1]
        qz49_case, qz49_unit = FROZEN_CASES[3]
        fr1d_case, fr1d_unit = FROZEN_CASES[6]
        canary = "CANARY_STO03_UNIT01"
        good_qlbo = {"status": "passed", "unit": qlbo_unit, "case": qlbo_case, "escape_refused": True, "outside_nodes_consulted": 0}
        good_qz49 = {"status": "passed", "unit": qz49_unit, "case": qz49_case, "seqlock_retries": 1, "coherent_after_retry": True}
        good_fr1d = {"status": "passed", "unit": fr1d_unit, "case": fr1d_case, "lease_invalidated": True, "stale_reply_rejected": True, "remount_gen": 2}
        for c, u, g in ((qlbo_case, qlbo_unit, good_qlbo), (qz49_case, qz49_unit, good_qz49), (fr1d_case, fr1d_unit, good_fr1d)):
            raw = json.dumps(g)
            self.assertEqual(validate_case_pair(c, u, 0, raw, 0, raw, canary=canary), ("passed", None, False))
        # Bool/float/string spoofing must fail closed!
        for bad in (dict(good_qlbo, outside_nodes_consulted=False), dict(good_qlbo, escape_refused="false")):
            raw = json.dumps(bad)
            self.assertEqual(validate_case_pair(qlbo_case, qlbo_unit, 0, raw, 0, raw, canary=canary)[0], "failed")
        for bad in (dict(good_qz49, seqlock_retries=True), dict(good_qz49, seqlock_retries=1.5)):
            raw = json.dumps(bad)
            self.assertEqual(validate_case_pair(qz49_case, qz49_unit, 0, raw, 0, raw, canary=canary)[0], "failed")
        raw_f = json.dumps(dict(good_fr1d, remount_gen=2.0))
        self.assertEqual(validate_case_pair(fr1d_case, fr1d_unit, 0, raw_f, 0, raw_f, canary=canary)[0], "failed")
        esc = json.dumps(dict(good_qlbo, note=canary)).replace(canary, r"\u0043" + canary[1:])
        self.assertEqual(
            validate_case_pair(qlbo_case, qlbo_unit, 0, esc, 0, esc, canary=canary),
            ("failed", "canary leaked", True),
        )
        with tempfile.TemporaryDirectory(prefix="fos-sto03-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            non_exec = Path(tmp) / "noexec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            rc, _, _, _, leaked, err = invoke(non_exec, qlbo_case, canary)
            self.assertIsNone(rc)
            self.assertFalse(leaked)
            self.assertTrue((err or "").startswith("unavailable:"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STO.03 G1 VFS Core E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit controls")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sto03UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    return run_harness(Path(args.bin).resolve())


if __name__ == "__main__":
    sys.exit(main())
