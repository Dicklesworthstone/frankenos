#!/usr/bin/env python3
"""NET.03 G1 (`fos-owhsz` / `fos-1pj3`) integrated E2E harness for native socket objects:
- `fos-8g0g`: unconnected datagram to unlisted destination refused before any packet reaches peer
- `fos-j6mu`: close sending region with outstanding DMA -> retains pin & charge until trusted retirement
- `fos-kvub`: queued binary exchange via loopback & native peer -> exact bytes, partial counts & charges
- `fos-ztb4`: race cancellation against data arrival -> single terminal completion, preserved bytes, zero waiters

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_net03_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-8g0g-unlisted-datagram-refused-zero-peer-packets", "fos-8g0g"),
    ("fos-j6mu-region-close-retains-dma-pin-until-retirement", "fos-j6mu"),
    ("fos-kvub-loopback-and-native-peer-partial-and-settled-charges", "fos-kvub"),
    ("fos-ztb4-cancel-vs-arrival-single-terminal-no-dangling-waiter", "fos-ztb4"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NET03_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "net03", case_id],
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
    if unit == "fos-8g0g":
        if not (p.get("unlisted_refused") and p.get("peer_packets_before_allow") == 0 and p.get("listed_delivered")):
            return f"missing fos-8g0g invariants: {p}"
    elif unit == "fos-j6mu":
        if not (p.get("draining_while_pinned") and p.get("pin_retained_after_close") and p.get("closed_after_retire")):
            return f"missing fos-j6mu invariants: {p}"
    elif unit == "fos-kvub":
        if not (p.get("loopback_exact") and p.get("partial_count_observed") and p.get("native_peer_exact") and p.get("charges_settled")):
            return f"missing fos-kvub invariants: {p}"
    elif unit == "fos-ztb4":
        if not (p.get("data_first_preserved_bytes") and p.get("cancel_first_cancelled") and p.get("active_waiters_after") == 0):
            return f"missing fos-ztb4 invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="NET.03 G1 native socket objects E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"net03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NET03_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region net03 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:net03".encode()).hexdigest()[:16],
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
