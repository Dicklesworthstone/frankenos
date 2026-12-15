#!/usr/bin/env python3
"""NUC.13 G1 (`fos-u7st2` / `fos-2sxk`) integrated E2E harness for Principals,
`Cx`, `CxWire`, delegation adoption, guest accounting, stale-generation fencing,
and `FOS-INV-19` attribution completeness.

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc13_e2e.py --bin <path-to-fos-nucleus-region>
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

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-7lj5-strict-widening-refused", "fos-7lj5"),
    ("fos-7lj5-property-1000-derived-never-exceeds-parent", "fos-7lj5"),
    ("fos-7lj5-delegation-adoption-guest-and-caller-budget", "fos-7lj5"),
    ("fos-mowf-stale-principal-slot-reuse-fenced", "fos-mowf"),
    ("fos-mowf-policy-epoch-and-unattributed-charge-oracle", "fos-mowf"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC13_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "nuc13", case_id],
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
    parser = argparse.ArgumentParser(description="NUC.13 G1 Principals & Cx E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"nuc13-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC13_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, _, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc13 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2}"
            elif p1 != p2:
                detail = "non-deterministic replay"
            elif p1.get("status") != "passed" or p1.get("unit") != unit:
                detail = f"unexpected payload: {p1}"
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
            "evidence_class": "Simulated",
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
