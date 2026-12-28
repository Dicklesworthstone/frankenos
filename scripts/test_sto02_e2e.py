#!/usr/bin/env python3
"""STO.02 G1 (`fos-23osp` / `fos-7imd`) integrated E2E harness for the boot
filesystem (`bootfs`): deterministic shuffled-input builds, 4 KiB alignment,
W^X sealed objects (`fos-ayma`), malformed table offset refusal, metadata
1-byte tamper refusal, and evicted-page block reread BLAKE3 tamper detection
with preserved failure evidence (`fos-omq9`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sto02_e2e.py --bin <path-to-fos-nucleus-region>
  python3 -IB scripts/test_sto02_e2e.py --unit [-v]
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
    ("fos-ayma-shuffled-inputs-yield-identical-bootfs-and-root-digest", "fos-ayma"),
    ("fos-omq9-reject-malformed-offset-and-evicted-page-reread-tamper", "fos-omq9"),
    ("fos-gmu0o-19-sto02-oom-evidence-gap-and-hash-refusal", "fos-gmu0o.19"),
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


def current_source_tree() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unbound"
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unbound"


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int | None, str, str, int, bool, str | None]:
    env = os.environ.copy()
    env["FOS_STO02_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "sto02", case_id],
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
    if unit == "fos-ayma":
        if not (
            p.get("deterministic_identical") is True
            and p.get("wx_clean") is True
            and type(p.get("entries")) is int
            and p["entries"] == 3
        ):
            return "missing fos-ayma invariants"
    elif unit == "fos-omq9":
        if not (
            p.get("malformed_offset_refused") is True
            and p.get("meta_tamper_refused") is True
            and p.get("evicted_reread_tamper_refused") is True
            and type(p.get("evidence_records")) is int
            and p["evidence_records"] >= 1
        ):
            return "missing fos-omq9 invariants"
    elif unit == "fos-gmu0o.19":
        if not (
            p.get("oom_refused") is True
            and type(p.get("lost_page_hash")) is int
            and p["lost_page_hash"] == 1
            and type(p.get("recovered_seq")) is int
            and p["recovered_seq"] == 2
            and type(p.get("next_seq")) is int
            and p["next_seq"] == 3
        ):
            return "missing fos-gmu0o.19 OOM bootfs evidence invariants"
    else:
        return f"unknown sto02 unit: {unit}"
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

    run_id = f"sto02-{uuid.uuid4().hex[:10]}"
    source_tree = current_source_tree()
    canary = f"CANARY_STO02_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    if not FROZEN_CASES:
        print(json.dumps({"status": "did-not-run", "reason": "zero cases", "source_tree": source_tree}))
        return 2

    for case_id, unit in FROZEN_CASES:
        rc1, out1, _, ms1, lk1, err1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2, err2 = invoke(bin_path, case_id, canary)
        replay = f"fos-nucleus-region sto02 {case_id}"
        status, first_div, leaked = validate_case_pair(
            case_id, unit, rc1, out1, rc2, out2, canary=canary, raw_leaked=(lk1 or lk2), err1=err1, err2=err2
        )

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "source_tree": source_tree,
            "target": "fos-nucleus-region",
            "embedding": "Simulated",
            "case": case_id,
            "unit": unit,
            "status": status,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:sto02".encode()).hexdigest()[:16],
            "expected": "status=passed deterministic",
            "observed": "passed" if status == "passed" and not leaked else first_div,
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
        "source_tree": source_tree,
        "target": "fos-nucleus-region",
        "embedding": "Simulated",
        "evidence_class": "Simulated",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "first_divergence": next((e["first_divergence"] for e in events if e["first_divergence"]), None),
        "replay_cmd": "python3 -IB scripts/test_sto02_e2e.py --bin <fos-nucleus-region>",
        "status": final_status,
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if has_failure else (2 if has_unrun else 0)


class Sto02UnitTests(unittest.TestCase):
    def test_strict_types_json_and_canary_controls(self) -> None:
        ayma_case, ayma_unit = FROZEN_CASES[0]
        omq9_case, omq9_unit = FROZEN_CASES[1]
        canary = "CANARY_STO02_UNIT01"
        good_ayma = {
            "status": "passed",
            "unit": ayma_unit,
            "case": ayma_case,
            "deterministic_identical": True,
            "wx_clean": True,
            "entries": 3,
        }
        good_omq9 = {
            "status": "passed",
            "unit": omq9_unit,
            "case": omq9_case,
            "malformed_offset_refused": True,
            "meta_tamper_refused": True,
            "evicted_reread_tamper_refused": True,
            "evidence_records": 1,
        }
        self.assertEqual(
            validate_case_pair(ayma_case, ayma_unit, 0, json.dumps(good_ayma), 0, json.dumps(good_ayma), canary=canary),
            ("passed", None, False),
        )
        self.assertEqual(
            validate_case_pair(omq9_case, omq9_unit, 0, json.dumps(good_omq9), 0, json.dumps(good_omq9), canary=canary),
            ("passed", None, False),
        )
        # Bool/float/string spoofing must fail closed!
        for bad in (dict(good_ayma, entries=3.0), dict(good_ayma, wx_clean="false")):
            raw = json.dumps(bad)
            self.assertEqual(validate_case_pair(ayma_case, ayma_unit, 0, raw, 0, raw, canary=canary)[0], "failed")
        for bad in (dict(good_omq9, evidence_records=True), dict(good_omq9, evidence_records=1.5)):
            raw = json.dumps(bad)
            self.assertEqual(validate_case_pair(omq9_case, omq9_unit, 0, raw, 0, raw, canary=canary)[0], "failed")
        esc = json.dumps(dict(good_ayma, note=canary)).replace(canary, r"\u0043" + canary[1:])
        self.assertEqual(
            validate_case_pair(ayma_case, ayma_unit, 0, esc, 0, esc, canary=canary),
            ("failed", "canary leaked", True),
        )
        with tempfile.TemporaryDirectory(prefix="fos-sto02-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            non_exec = Path(tmp) / "noexec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            rc, _, _, _, leaked, err = invoke(non_exec, ayma_case, canary)
            self.assertIsNone(rc)
            self.assertFalse(leaked)
            self.assertTrue((err or "").startswith("unavailable:"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STO.02 G1 Boot filesystem E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit controls")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sto02UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    return run_harness(Path(args.bin).resolve())


if __name__ == "__main__":
    sys.exit(main())
