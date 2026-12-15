#!/usr/bin/env python3
"""DRV.01 G1 (`fos-miugb` / `fos-p8wd`) integrated E2E harness for the driver framework:
- `fos-1xv3`: refuse granting one function of a group sharing reset or peer routing; admit full group or isolated func
- `fos-xkel`: trap doorbell beside protected MSI-X register on 16 KiB granule; enforce mediated typed access
- `fos-98e5`: check both non-coherent cache directions (ToDevice / FromDevice) with data sentinels + ownership
- `fos-rpkd`: deliver IRQ between unmask/poll and recheck -> reject stale arm without stranding edges
- `fos-zws7`: delay retirement -> refuse reuse/restore until trusted reset proof; verify restart exhaustion

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_drv01_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-1xv3-refuse-partial-isolation-or-reset-group-grant", "fos-1xv3"),
    ("fos-xkel-trap-doorbell-beside-protected-register-large-granule", "fos-xkel"),
    ("fos-98e5-noncoherent-bidirectional-dma-sentinels-and-ownership", "fos-98e5"),
    ("fos-rpkd-irq-between-recheck-and-arm-rejects-stale-arm", "fos-rpkd"),
    ("fos-zws7-delayed-retirement-restores-routing-only-after-trusted-reset", "fos-zws7"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_DRV01_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "drv01", case_id],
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
    if unit == "fos-1xv3":
        if not (p.get("partial_reset_refused") and p.get("partial_peer_refused") and p.get("whole_group_admitted") and p.get("unclaimed_bus_master_off")):
            return f"missing fos-1xv3 invariants: {p}"
    elif unit == "fos-xkel":
        if not (p.get("direct_mmio_refused_16k") and p.get("mediated_doorbell_ok") and p.get("protected_offset_trapped")):
            return f"missing fos-xkel invariants: {p}"
    elif unit == "fos-98e5":
        if not (p.get("to_device_sentinel_synced") and p.get("from_device_sentinel_synced") and p.get("unsynced_stale_observed") and p.get("shared_cacheline_refused")):
            return f"missing fos-98e5 invariants: {p}"
    elif unit == "fos-rpkd":
        if not (p.get("stale_arm_busy_rejected") and p.get("redrain_then_arm_ok") and p.get("mutant_stranded_edge")):
            return f"missing fos-rpkd invariants: {p}"
    elif unit == "fos-zws7":
        if not (p.get("premature_reuse_refused") and p.get("untrusted_ack_refused") and p.get("trusted_reset_restored_epoch") and p.get("restart_limit_faulted")):
            return f"missing fos-zws7 invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="DRV.01 G1 driver framework E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"drv01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_DRV01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region drv01 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:drv01".encode()).hexdigest()[:16],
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
