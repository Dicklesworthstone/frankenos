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
    ("fos-lnzf-gpt-parse-retired-volume-gen-and-exclusive-writer", "fos-lnzf"),
    ("fos-bvm7-two-block-read-at-last-lba-out-of-range-untouched", "fos-bvm7"),
    ("fos-gla2-delayed-shard-persistence-holds-volume-flush", "fos-gla2"),
    ("fos-r8vi-driver-loss-fences-writer-until-transfer-retired", "fos-r8vi"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_STO01_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "sto01", case_id],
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


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-lnzf":
        if not (
            p.get("gpt_parsed")
            and p.get("retired_gen_refused")
            and p.get("second_writer_refused")
            and p.get("new_gen_allowed")
        ):
            return f"missing fos-lnzf invariants: {p}"
    elif unit == "fos-bvm7":
        if not (
            p.get("out_of_range_returned")
            and p.get("user_data_preserved")
            and p.get("dest_untouched")
            and p.get("throttled_on_exhaustion")
            and p.get("priority_order_valid")
        ):
            return f"missing fos-bvm7 invariants: {p}"
    elif unit == "fos-gla2":
        if not (
            p.get("flush_held_before_persist")
            and p.get("flush_released_after_persist")
            and p.get("write_user_data_matched")
            and p.get("flush_user_data_matched")
        ):
            return f"missing fos-gla2 invariants: {p}"
    elif unit == "fos-r8vi":
        if not (
            p.get("submissions_fenced")
            and p.get("successor_refused_while_unretired")
            and p.get("successor_admitted_after_retire")
            and p.get("uncertain_retirement_quarantined")
        ):
            return f"missing fos-r8vi invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="STO.01 G1 blockd E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sto01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region sto01 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={err1[:200]!r}"
            elif p1 != p2:
                detail = "non-deterministic replay"
            elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                detail = f"unexpected payload: {p1}"
            else:
                inv_err = check_unit_invariants(unit, p1)
                if inv_err is not None:
                    detail = inv_err
                else:
                    ok = True
        except Exception as exc:
            detail = f"parse error: {exc}; stdout={out1[:200]!r}; stderr={err1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:sto01".encode()).hexdigest()[:16],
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
