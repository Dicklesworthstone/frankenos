#!/usr/bin/env python3
"""NET.02 G1 (`fos-s63p2` / `fos-qq65`) integrated E2E harness for `netd` shards:
- `fos-cx6p`: identical flow ownership with steering disabled & enabled; retired control_gen refused
- `fos-737q`: completion injected between empty poll and interrupt arming -> RecheckRequired & single delivery
- `fos-f25y`: SNAT port spillover routes both reply and quoted ICMP error through new owner exactly once
- `fos-4zuy`: shard restart resets only its streams, recreates listeners/UDP, preserves healthy shard byte-exact
- `fos-q4e0`: TIME-WAIT tuple exclusion survives shard restart through deadline, reusable afterward

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_net02_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-cx6p-keyed-flow-ownership-and-retired-gen-refusal", "fos-cx6p"),
    ("fos-737q-poll-to-interrupt-race-progress-and-single-delivery", "fos-737q"),
    ("fos-f25y-snat-spillover-reply-and-icmp-routed-once", "fos-f25y"),
    ("fos-4zuy-isolated-shard-restart-preserves-healthy-shard", "fos-4zuy"),
    ("fos-q4e0-time-wait-persists-across-restart-until-deadline", "fos-q4e0"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NET02_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "net02", case_id],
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
    if unit == "fos-cx6p":
        if not (p.get("steering_parity_exact") and p.get("retired_gen_refused")):
            return f"missing fos-cx6p invariants: {p}"
    elif unit == "fos-737q":
        if not (p.get("recheck_triggered") and p.get("delivered_once") and p.get("armed_after_drain")):
            return f"missing fos-737q invariants: {p}"
    elif unit == "fos-f25y":
        if not (p.get("spilled_to_peer_shard") and p.get("reply_routed_once") and p.get("icmp_routed_once")):
            return f"missing fos-f25y invariants: {p}"
    elif unit == "fos-4zuy":
        if not (p.get("restarted_stream_reset") and p.get("listeners_recreated") and p.get("healthy_shard_byte_exact")):
            return f"missing fos-4zuy invariants: {p}"
    elif unit == "fos-q4e0":
        if not (p.get("refused_before_deadline") and p.get("allowed_after_deadline")):
            return f"missing fos-q4e0 invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="NET.02 G1 netd shards E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"net02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NET02_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region net02 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:net02".encode()).hexdigest()[:16],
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
