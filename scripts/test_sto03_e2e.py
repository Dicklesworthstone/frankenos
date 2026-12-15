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
    ("fos-9koh-equal-inodes-across-zones-and-recycled-generation", "fos-9koh"),
    ("fos-qlbo-nested-symlink-escape-refused-before-outside-node", "fos-qlbo"),
    ("fos-izui-negative-cache-create-and-rename-over-hit-coherent", "fos-izui"),
    ("fos-qz49-paused-lookup-retries-on-rename-sequence-change", "fos-qz49"),
    ("fos-7q3l-unrelated-close-posix-vs-ofd-lock-matrix", "fos-7q3l"),
    ("fos-94bn-truncate-invalidates-mapped-peer-tail", "fos-94bn"),
    ("fos-fr1d-server-kill-invalidates-leases-rejects-stale-remount", "fos-fr1d"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_STO03_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "sto03", case_id],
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
    if unit == "fos-9koh":
        if not (p.get("mounts_isolated") and p.get("recycled_handle_rejected")):
            return f"missing fos-9koh invariants: {p}"
    elif unit == "fos-qlbo":
        if not (p.get("escape_refused") and p.get("outside_nodes_consulted") == 0):
            return f"missing fos-qlbo invariants: {p}"
    elif unit == "fos-izui":
        if not (p.get("miss_cached") and p.get("create_visible") and p.get("rename_over_hit_coherent")):
            return f"missing fos-izui invariants: {p}"
    elif unit == "fos-qz49":
        if not (p.get("seqlock_retries", 0) >= 1 and p.get("coherent_after_retry")):
            return f"missing fos-qz49 invariants: {p}"
    elif unit == "fos-7q3l":
        if not (
            p.get("posix_released_on_unrelated_close")
            and p.get("ofd_retained_across_dup")
            and p.get("ofd_released_on_last_close")
        ):
            return f"missing fos-7q3l invariants: {p}"
    elif unit == "fos-94bn":
        if not (p.get("tail_invalidated") and p.get("stale_tail_blocked")):
            return f"missing fos-94bn invariants: {p}"
    elif unit == "fos-fr1d":
        if not (p.get("lease_invalidated") and p.get("stale_reply_rejected") and p.get("remount_gen", 0) >= 2):
            return f"missing fos-fr1d invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="STO.03 G1 VFS Core E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sto03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO03_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region sto03 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:sto03".encode()).hexdigest()[:16],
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
