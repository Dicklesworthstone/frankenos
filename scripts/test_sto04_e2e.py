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
    ("fos-9zk6-recycled-staging-slot-rejects-predecessor-prepared", "fos-9zk6"),
    ("fos-l2xr-frozen-delta-invalidation-mutation-refused", "fos-l2xr"),
    ("fos-az9f-rename-paused-around-commit-cas-forced-close", "fos-az9f"),
    ("fos-vac5-out-of-order-shard-verdicts-hold-apply-and-sync", "fos-vac5"),
    ("fos-j88i-delayed-create-lookup-miss-blocks-stale-negative", "fos-j88i"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_STO04_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "sto04", case_id],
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
    if unit == "fos-9zk6":
        if not (p.get("stale_prepared_rejected") and p.get("active_unsettled") and p.get("current_committed")):
            return f"missing fos-9zk6 invariants: {p}"
    elif unit == "fos-l2xr":
        if not (p.get("alter_refused") and p.get("tampered_commit_refused") and p.get("notifications_after") == 0):
            return f"missing fos-l2xr invariants: {p}"
    elif unit == "fos-az9f":
        if not (p.get("before_cas_aborted_zero_lsn") and p.get("after_cas_committed_once") and p.get("late_mutation_refused")):
            return f"missing fos-az9f invariants: {p}"
    elif unit == "fos-vac5":
        if not (p.get("gap_held_apply") and p.get("gap_blocked_sync") and p.get("contiguous_applied_once") and p.get("duplicate_verdict_refused")):
            return f"missing fos-vac5 invariants: {p}"
    elif unit == "fos-j88i":
        if not (p.get("miss_parked_at_lsn") and p.get("negative_cache_entries") == 0 and p.get("positive_after_apply")):
            return f"missing fos-j88i invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="STO.04 G1 filesystem-server protocol E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sto04-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO04_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region sto04 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:sto04".encode()).hexdigest()[:16],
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
