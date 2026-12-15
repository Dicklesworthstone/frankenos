#!/usr/bin/env python3
"""NET.01 G1 (`fos-5cdmi` / `fos-s9u8`) integrated E2E harness for the Sans-IO
Protocol Cores (Ethernet II through RFC 9293 TCP, `DEC-14`, `FOS-INV-09`):
- `fos-2s1j`: truncated/oversized wire length bounded to owned slice, slot returned once
- `fos-ham0`: truncated ARP reply rejected without installing neighbor or releasing payload
- `fos-pk5s`: overlapping fragments rejected in BOTH IPv4 & IPv6; charges zero on expiry
- `fos-glut`: ICMP error quoting another flow delivered ONLY to matching route & port owner
- `fos-khii`: corrupted UDP checksum dropped; next valid message boundary preserved intact
- `fos-rfua`: virtual-clock RTO retransmission matches range & identical timer history on replay
- `fos-5ep4`: drop seg 1, reorder segs 2 & 3, duplicate reply -> exact stream without duplicates
- `fos-p53q`: bidirectional binary wire-frame stream exchange with independent peer over lossy link

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_net01_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-2s1j-truncated-oversized-packet-bounded-slot-returned-once", "fos-2s1j"),
    ("fos-ham0-truncated-arp-rejected-no-neighbor-no-release", "fos-ham0"),
    ("fos-pk5s-overlapping-v4-v6-fragments-rejected-charges-reconciled", "fos-pk5s"),
    ("fos-glut-icmp-quoted-flow-delivered-only-to-owner", "fos-glut"),
    ("fos-khii-corrupted-udp-dropped-next-boundary-intact", "fos-khii"),
    ("fos-rfua-virtual-clock-rto-retransmit-and-identical-replay", "fos-rfua"),
    ("fos-5ep4-drop-reorder-duplicate-tcp-recovers-exact-stream", "fos-5ep4"),
    ("fos-p53q-bidirectional-wire-stream-lossy-peer-exchange", "fos-p53q"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NET01_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "net01", case_id],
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
    if unit == "fos-2s1j":
        if not (p.get("truncated_refused") and p.get("oversized_refused") and p.get("slots_owned_after") == 0):
            return f"missing fos-2s1j invariants: {p}"
    elif unit == "fos-ham0":
        if not (p.get("truncated_arp_refused") and p.get("neighbors_after_bad") == 0 and p.get("valid_arp_released") == 1):
            return f"missing fos-ham0 invariants: {p}"
    elif unit == "fos-pk5s":
        if not (p.get("v4_overlap_rejected") and p.get("v6_overlap_rejected") and p.get("budget_after_expiry") == 0):
            return f"missing fos-pk5s invariants: {p}"
    elif unit == "fos-glut":
        if not (p.get("owner_errors") == 1 and p.get("other_flow_errors") == 0 and p.get("wrong_route_rejected")):
            return f"missing fos-glut invariants: {p}"
    elif unit == "fos-khii":
        if not (p.get("corrupt_dropped") and p.get("next_valid_delivered")):
            return f"missing fos-khii invariants: {p}"
    elif unit == "fos-rfua":
        if not (p.get("retransmit_matched_range") and p.get("identical_timer_history")):
            return f"missing fos-rfua invariants: {p}"
    elif unit == "fos-5ep4":
        if not (p.get("exact_stream_recovered") and p.get("no_duplicate_delivery")):
            return f"missing fos-5ep4 invariants: {p}"
    elif unit == "fos-p53q":
        if not (p.get("c2s_exact") and p.get("s2c_exact") and p.get("both_closed")):
            return f"missing fos-p53q invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="NET.01 G1 Sans-IO Protocol Cores E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"net01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NET01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region net01 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:net01".encode()).hexdigest()[:16],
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
