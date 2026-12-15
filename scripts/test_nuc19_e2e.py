#!/usr/bin/env python3
"""NUC.19 G1 (`fos-udb3k` / `fos-05yk`) integrated E2E harness for the Nucleus
Virtqueue Guard (`FOS-INV-24`): negotiation lockdown & 16 KiB MSI-X alias
exclusion (`fos-7r5m`), validated ring extent bounds (`fos-tjzk`), duplicate
interior publication & reversed DMA direction (`fos-3kd9`), polled submission
without BAR access (`fos-sv7a`), persistent GPU backing across queues,
8,192 discontiguous pages, forged reset replies & delayed ATC (`fos-59b1`), and
invalid virtio-net multiqueue commands (`fos-05yk`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc19_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-7r5m-reject-packed-queues-and-16k-msix-alias", "fos-7r5m"),
    ("fos-tjzk-refuse-oob-extent-before-advancing-queue-index", "fos-tjzk"),
    ("fos-3kd9-duplicate-interior-and-reversed-dma-direction-rejected", "fos-3kd9"),
    ("fos-sv7a-polled-submission-refuses-direct-queue-addr-write", "fos-sv7a"),
    ("fos-59b1-gpu-cross-queue-reuse-and-stale-reset-reply-rejected", "fos-59b1"),
    ("fos-05yk-invalid-mq-commands-refused", "fos-05yk"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC19_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "nuc19", case_id],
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
    parser = argparse.ArgumentParser(description="NUC.19 G1 Virtqueue Guard E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"nuc19-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC19_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc19 {case_id}"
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
            elif unit == "fos-59b1" and p1.get("sg_pages") != 8192:
                detail = f"expected 8192 SG pages: {p1}"
            elif unit == "fos-05yk" and (
                p1.get("hostile_commands_refused") != 7
                or p1.get("bad_shapes_refused") != 4
                or p1.get("pairs_after_ack") != 2
                or p1.get("pairs_after_reset") != 1
            ):
                detail = f"expected 7 hostile commands and 4 shapes refused, 2 then 1 pairs: {p1}"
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
            "fixture": hashlib.sha256(f"{case_id}:nuc19".encode()).hexdigest()[:16],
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
