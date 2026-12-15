#!/usr/bin/env python3
"""GFT.02 G1 (`fos-d5mun` / `fos-anw5`) integrated E2E harness for Static ELF64 Loading,
Initial Stack & Auxiliary Vector, Per-Thread TLS, and vDSO:
- `fos-0zvg`: segment overrunning file rejected BEFORE mapping; zero partial image remains
- `fos-9wgp`: fixed & PIE images with empty args -> exact 16-byte SP alignment, terminators,
  auxv & parseable vDSO on BOTH x86_64 and aarch64
- `fos-7wck`: distinct TLS sentinels in two threads preserved across alternating switches on both ISAs
- `fos-w0ti`: foreign-machine ELF & truncated native ELF refused before entry; staged resources freed

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_gft02_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-0zvg-file-overrun-wx-and-exec-stack-rejected-no-partial", "fos-0zvg"),
    ("fos-9wgp-fixed-and-pie-empty-args-auxv-and-vdso-both-isas", "fos-9wgp"),
    ("fos-7wck-distinct-tls-sentinels-alternating-threads-both-isas", "fos-7wck"),
    ("fos-w0ti-foreign-machine-and-truncated-elf-refused-clean-release", "fos-w0ti"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_GFT02_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "gft02", case_id],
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
    if unit == "fos-0zvg":
        if not (p.get("overrun_rejected") and p.get("wx_rejected") and p.get("live_staged_pages") == 0):
            return f"missing fos-0zvg invariants: {p}"
    elif unit == "fos-9wgp":
        if not (p.get("x86_64_ok") and p.get("aarch64_ok") and p.get("vdso_parsed")):
            return f"missing fos-9wgp invariants: {p}"
    elif unit == "fos-7wck":
        if not (p.get("x86_64_tls_isolated") and p.get("aarch64_tls_isolated")):
            return f"missing fos-7wck invariants: {p}"
    elif unit == "fos-w0ti":
        if not (p.get("foreign_refused") and p.get("truncated_refused") and p.get("live_staged_pages") == 0):
            return f"missing fos-w0ti invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="GFT.02 G1 Static ELF64 Loader E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"gft02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_GFT02_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region gft02 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:gft02".encode()).hexdigest()[:16],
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
