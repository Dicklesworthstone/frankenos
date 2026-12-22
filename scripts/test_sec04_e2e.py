#!/usr/bin/env python3
"""SEC.04 G1 (`fos-97wyz` / `fos-t0tp`) integrated E2E harness for the §22.6
Label Model & Policy (`FOS-INV-12`, `DEC-61`):
- `fos-ifso`: private read racing with an existing shared writable alias;
  verifies transitive label closure raises reachable readers OR synchronously
  cuts incompatible edges BEFORE any newly forbidden publication!
- `fos-yevt`: untrusted ancestry submitted to an otherwise permitted sink;
  requires a scoped endorsement receipt bound to exact artifact digest &
  policy revision, refuses mismatched artifacts without sink output, and
  records full audit trail!

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sec04_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-ifso-private-read-vs-shared-writable-alias-closure", "fos-ifso"),
    ("fos-yevt-untrusted-ancestry-sink-endorsement-and-mismatch", "fos-yevt"),
    ("fos-gmu0o-19-sec04-oom-audit-gap-and-refusal-preservation", "fos-gmu0o.19"),
)


def current_source_tree() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD^{tree}"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unbound"


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_SEC04_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "sec04", case_id],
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
    parser = argparse.ArgumentParser(description="SEC.04 G1 Label model & policy E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sec04-{uuid.uuid4().hex[:10]}"
    source_tree = current_source_tree()
    canary = f"CANARY_SEC04_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    if not FROZEN_CASES:
        print(json.dumps({"status": "did-not-run", "reason": "zero cases", "source_tree": source_tree}))
        return 2

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region sec04 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={err1[:200]!r}"
            elif not isinstance(p1, dict) or not isinstance(p2, dict):
                detail = f"expected JSON object payload: {p1!r}"
            elif p1 != p2:
                detail = "non-deterministic replay"
            elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                detail = f"unexpected payload: {p1}"
            elif unit == "fos-ifso" and not (
                type(p1.get("edges_cut")) is int
                and p1["edges_cut"] >= 1
                and p1.get("forbidden_publish_blocked") is True
            ):
                detail = f"missing fos-ifso invariants: {p1}"
            elif unit == "fos-yevt" and not (
                p1.get("untrusted_denied") is True
                and p1.get("mismatch_denied") is True
                and p1.get("scoped_endorsement_allowed") is True
                and type(p1.get("sink_outputs")) is int
                and p1["sink_outputs"] == 1
            ):
                detail = f"missing fos-yevt invariants: {p1}"
            elif unit == "fos-gmu0o.19" and not (
                p1.get("refusals_preserved") is True
                and p1.get("oom_allowed_sink_failed_closed") is True
                and type(p1.get("lost_total")) is int
                and p1["lost_total"] == 4
                and type(p1.get("recovered_seq")) is int
                and p1["recovered_seq"] == 5
                and type(p1.get("next_seq")) is int
                and p1["next_seq"] == 6
            ):
                detail = f"missing fos-gmu0o.19 OOM label audit invariants: {p1}"
            else:
                ok = True
        except Exception as exc:
            detail = f"parse error: {exc}; stdout={out1[:200]!r}; stderr={err1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "source_tree": source_tree,
            "target": "fos-nucleus-region",
            "embedding": "Simulated",
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:sec04".encode()).hexdigest()[:16],
            "expected": "status=passed deterministic",
            "observed": "passed" if ok and not leaked else detail,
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
        "source_tree": source_tree,
        "target": "fos-nucleus-region",
        "embedding": "Simulated",
        "evidence_class": "Simulated",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "first_divergence": next((e["first_divergence"] for e in events if e["first_divergence"]), None),
        "replay_cmd": "python3 -IB scripts/test_sec04_e2e.py --bin <fos-nucleus-region>",
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
