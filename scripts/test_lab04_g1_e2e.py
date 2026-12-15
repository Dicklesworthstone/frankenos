#!/usr/bin/env python3
"""LAB.04 G1 readiness (`fos-qpdoa` / `fos-8mqw`) integrated fixture harness.

Executes all 15 frozen G1 oracle readiness cases (`fos-xrf8` driver IRQ/DMA
handoff + `fos-1t1z` dirty-page census, pager epoch order, and cancel-bound /
cancel-lane starvation) against the compiled `fos-oracle-readiness` binary,
verifies deterministic replay digests, canary non-leakage, and exact first
invalid transition reporting, keeping readiness evidence strictly typed as
`FixtureReadiness` (separate from later G1 integration evidence).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-oracle-readiness` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_lab04_g1_e2e.py --bin <path-to-fos-oracle-readiness>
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
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

# (case_id, unit, expects_fault, expected_fault, expected_failing_step)
FROZEN_CASES: tuple[tuple[str, str, bool, str | None, int | None], ...] = (
    ("fos-xrf8-valid-immediate-poll", "fos-xrf8", False, None, None),
    ("fos-xrf8-valid-coalesced-irq", "fos-xrf8", False, None, None),
    ("fos-xrf8-fault-missed-irq-wake", "fos-xrf8", True, "MissedProgress", 4),
    ("fos-xrf8-fault-stale-dma-recycle", "fos-xrf8", True, "DmaOwnershipViolation", 2),
    ("fos-1t1z-valid-dirty-census-4k", "fos-1t1z", False, None, None),
    ("fos-1t1z-valid-dirty-census-16k", "fos-1t1z", False, None, None),
    ("fos-1t1z-fault-stale-ticket-clears-new-gen-4k", "fos-1t1z", True, "DirtyPageCensus", 4),
    ("fos-1t1z-fault-stale-ticket-clears-new-gen-16k", "fos-1t1z", True, "DirtyPageCensus", 4),
    ("fos-1t1z-fault-sync-crosses-coverage-gap", "fos-1t1z", True, "DirtyPageCensus", 5),
    ("fos-1t1z-fault-retained-charge-lost", "fos-1t1z", True, "DirtyPageCensus", 2),
    ("fos-1t1z-valid-epoch-order", "fos-1t1z", False, None, None),
    ("fos-1t1z-fault-epoch-order-violation", "fos-1t1z", True, "EpochOrder", 3),
    ("fos-1t1z-valid-cancel-bound", "fos-1t1z", False, None, None),
    ("fos-1t1z-fault-cancel-budget-overrun", "fos-1t1z", True, "CancelBound", 3),
    ("fos-1t1z-fault-cancel-lane-starved", "fos-1t1z", True, "CancelBound", 4),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_LAB04_G1_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "lab04-g1", case_id],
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


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.04 G1 readiness integrated fixture harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-oracle-readiness binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"lab04-g1-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_LAB04_G1_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit, expects_fault, exp_fault, exp_step in FROZEN_CASES:
        rc1, out1, _, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-oracle-readiness lab04-g1 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2}"
            elif p1 != p2:
                detail = "non-deterministic replay output"
            elif p1.get("evidence_class") != "FixtureReadiness":
                detail = f"unexpected evidence_class {p1.get('evidence_class')!r}"
            elif p1.get("status") != "passed" or p1.get("passed") is not True:
                detail = f"case did not pass: {p1}"
            elif p1.get("unit") != unit or p1.get("case_id") != case_id:
                detail = f"unit/case mismatch: {p1}"
            elif p1.get("expects_fault") is not expects_fault:
                detail = f"expects_fault mismatch: {p1}"
            elif p1.get("observed_fault") != exp_fault or p1.get("failing_step") != exp_step:
                detail = (
                    f"expected (fault={exp_fault}, step={exp_step}), "
                    f"observed (fault={p1.get('observed_fault')}, step={p1.get('failing_step')})"
                )
            else:
                ok = True
        except Exception as exc:
            detail = f"parse error: {exc}; stdout={out1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "FixtureReadiness",
            "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else (None if ok else detail),
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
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
        "evidence_class": "FixtureReadiness",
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
