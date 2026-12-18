#!/usr/bin/env python3
"""NUC.10 G1 (`fos-2d5ua`) integrated E2E harness for the per-CPU hierarchical
timer wheel, near-deadline heap, overflow heap, O(1) generation-stamped
cancellation, slack coalescing, tickless idle, periodic multi-edge delivery,
region-bound timer ports, OOM/exhaustion atomicity sweeps, and seeded negative
controls against independent `fos-reference::timer`.

Prerequisites:
  - Python 3.11+
  - Compiled `fos-fuzz` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc10_e2e.py --bin <path-to-fos-fuzz>

Teardown:
  - Stateless; writes no persistent workspace artifacts.

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every planned case passed deterministically with zero leaks)
  1 = failed (any case diverged, leaked canary, or failed a negative control)
  2 = did-not-run (missing or unspecified binary)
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
from typing import Any
import uuid

ROOT = Path(__file__).resolve().parent.parent

NUC10_CASES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("nuc10-sorted-list-diff", "fos-2d5ua", ("nuc10", "sorted-list-diff", "512")),
    ("nuc10-timer-ports-diff", "fos-2d5ua", ("nuc10", "timer-ports-diff", "128")),
    ("nuc10-oom-and-exhaustion", "fos-2d5ua", ("nuc10", "oom-and-exhaustion")),
    ("nuc10-negative-controls", "fos-2d5ua", ("nuc10", "negative-controls")),
)

FAIL_CLOSED_ARGS: tuple[tuple[str, ...], ...] = (
    ("nuc10",),
    ("nuc10", "sorted-list-diff", "0"),
    ("nuc10", "sorted-list-diff", "not-a-number"),
    ("nuc10", "timer-ports-diff", "0"),
    ("nuc10", "oom-and-exhaustion", "extra"),
    ("nuc10", "negative-controls", "extra"),
    ("nuc10", "unknown-case"),
)


def invoke(
    bin_path: Path, argv: tuple[str, ...], canary: str
) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC10_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), *argv],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=90,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def run_deterministic_case(
    bin_path: Path,
    argv: tuple[str, ...],
    case_id: str,
    unit: str,
    run_id: str,
    step: int,
    canary: str,
) -> dict[str, Any]:
    rc1, out1, err1, ms1, lk1 = invoke(bin_path, argv, canary)
    rc2, out2, err2, ms2, lk2 = invoke(bin_path, argv, canary)
    leaked = lk1 or lk2
    replay = "fos-fuzz " + " ".join(argv)
    ok = False
    detail = "ok"
    observed: dict[str, Any] | None = None
    try:
        p1 = json.loads(out1)
        p2 = json.loads(out2)
        observed = p1
        if rc1 != 0 or rc2 != 0:
            detail = f"exit codes rc1={rc1} rc2={rc2} stderr={err1[:200]!r}"
        elif p1 != p2:
            detail = "non-deterministic replay"
        elif (
            p1.get("status") != "passed"
            or p1.get("unit") != unit
            or p1.get("case") != case_id
            or p1.get("evidence_class") != "Simulated"
        ):
            detail = f"unexpected payload: {p1}"
        elif p1.get("divergences", 0) != 0 or p1.get("undetected_faults", 0) != 0:
            detail = f"oracle reported divergence/undetected fault: {p1}"
        else:
            ok = True
    except Exception as exc:
        detail = f"parse error: {exc}; stdout={out1[:200]!r} stderr={err1[:200]!r}"

    return {
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": case_id,
        "unit": unit,
        "evidence_class": "Simulated",
        "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
        "expected": {"status": "passed", "divergences": 0, "undetected_faults": 0},
        "observed": observed,
        "first_divergence": "canary leaked" if leaked else (None if ok else detail),
        "leaked_canary": leaked,
        "elapsed_ms": ms1 + ms2,
        "replay_cmd": replay,
    }


def run_fail_closed_controls(
    bin_path: Path, run_id: str, step: int, canary: str
) -> dict[str, Any]:
    case_id = "nuc10-fail-closed-controls"
    replay = "fos-fuzz nuc10 <invalid/zero-seed args>"
    total_ms = 0
    leaked = False
    detail: str | None = None
    checked = 0
    for argv in FAIL_CLOSED_ARGS:
        rc, out, err, ms, lk = invoke(bin_path, argv, canary)
        total_ms += ms
        leaked = leaked or lk
        checked += 1
        if rc != 1 or out.strip() != "" or '"status":"failed"' not in err:
            detail = (
                f"invalid args {argv!r} did not fail closed: rc={rc} "
                f"stdout={out[:120]!r} stderr={err[:120]!r}"
            )
            break
    return {
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": case_id,
        "unit": "fos-2d5ua",
        "evidence_class": "Simulated",
        "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
        "expected": {"all_invalid_args_exit": 1, "count": len(FAIL_CLOSED_ARGS)},
        "observed": {"checked": checked, "failed_detail": detail},
        "first_divergence": "canary leaked" if leaked else detail,
        "leaked_canary": leaked,
        "elapsed_ms": total_ms,
        "replay_cmd": replay,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.10 G1 timer wheel & ports E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-fuzz binary")
    args = parser.parse_args()

    if not args.bin:
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "evidence_class": "Simulated",
                    "reason": "--bin not provided",
                }
            )
        )
        return 2

    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "evidence_class": "Simulated",
                    "reason": f"missing binary: {bin_path}",
                }
            )
        )
        return 2

    run_id = f"nuc10-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC10_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    expected_names: list[str] = []

    for case_id, unit, argv in NUC10_CASES:
        expected_names.append(case_id)
        events.append(
            run_deterministic_case(
                bin_path, argv, case_id, unit, run_id, len(events) + 1, canary
            )
        )

    expected_names.append("nuc10-fail-closed-controls")
    events.append(run_fail_closed_controls(bin_path, run_id, len(events) + 1, canary))

    seen = Counter(e["case"] for e in events)
    attempts = {e["attempt"] for e in events}
    passed = sum(
        1 for e in events if e["first_divergence"] is None and not e["leaked_canary"]
    )
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and attempts == {"attempt-1"}
        and passed == len(expected_names)
        and len(expected_names) > 0
    )

    summary = {
        "run": run_id,
        "attempt": "attempt-1",
        "evidence_class": "Simulated",
        "cases_total": len(expected_names),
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
