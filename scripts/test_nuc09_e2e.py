#!/usr/bin/env python3
"""NUC.09 G1 (`fos-hs0yo` / `fos-hpjh`) integrated E2E harness for Memory Objects,
Pager Protocol, and Single Coherent Page Cache (`FOS-INV-16`, `FOS-INV-31`):
- `fos-4izm`: sealed aliases refuse write & truncate while preserving bytes & home attribution
- `fos-unu8`: remount with reused object number rejects stale pager reply before mapping
- `fos-5njt`: fault coalescing + waiter cancellation without holding locks over pager IPC
- `fos-zr6d`: shared mapping & descriptor read observe current bytes from ONE cache frame
- `fos-a5k7`: redirty during stalled writeback preserves successor dirty generation
- `fos-ivw8`: out-of-order writeback withholds sync until whole requested prefix is durable
- `fos-ejlt`: truncate/revoke while pinned fences access & prevents reuse until unpinned
- `fos-fu4x`: dirty-RAM saturation drains via preallocated reserve with 0 allocs & keeps SealedAnonymous

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc09_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-4izm-sealed-aliases-refuse-write-truncate-preserve-home", "fos-4izm"),
    ("fos-unu8-remount-reused-object-reject-stale-pager-reply", "fos-unu8"),
    ("fos-5njt-coalesce-faults-cancel-waiter-no-lock-over-ipc", "fos-5njt"),
    ("fos-zr6d-shared-mapping-and-descriptor-single-cache-frame", "fos-zr6d"),
    ("fos-a5k7-redirty-during-stalled-writeback-preserves-successor", "fos-a5k7"),
    ("fos-ivw8-out-of-order-writeback-withholds-sync-until-prefix", "fos-ivw8"),
    ("fos-ejlt-truncate-revoke-pinned-frame-fenced-no-reuse", "fos-ejlt"),
    ("fos-fu4x-dirty-ram-saturation-zero-alloc-reclaim-preserves-sealed", "fos-fu4x"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC09_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "nuc09", case_id],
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
    if unit == "fos-4izm":
        if not (p.get("write_refused") and p.get("truncate_refused") and p.get("home_frames_preserved") == 1):
            return f"missing fos-4izm invariants: {p}"
    elif unit == "fos-unu8":
        if not (p.get("stale_rejected") and p.get("fresh_ok") and p.get("mount_gen", 0) >= 2):
            return f"missing fos-unu8 invariants: {p}"
    elif unit == "fos-5njt":
        if not (
            p.get("pager_ipcs") == 1
            and p.get("max_lock_depth_across_ipc") == 0
            and p.get("surviving_waiter_ok")
        ):
            return f"missing fos-5njt invariants: {p}"
    elif unit == "fos-zr6d":
        if not (p.get("coherent") and p.get("cow_isolated")):
            return f"missing fos-zr6d invariants: {p}"
    elif unit == "fos-a5k7":
        if not (p.get("frozen_stable") and p.get("redirty_preserved") and p.get("second_wb_cleaned")):
            return f"missing fos-a5k7 invariants: {p}"
    elif unit == "fos-ivw8":
        if not (p.get("out_of_order_withheld") and p.get("durable_epoch") == 2):
            return f"missing fos-ivw8 invariants: {p}"
    elif unit == "fos-ejlt":
        if not (p.get("quarantined") and p.get("scrubbed") and p.get("free_restored") == 8):
            return f"missing fos-ejlt invariants: {p}"
    elif unit == "fos-fu4x":
        # Pages 0 to 4 hold 0xA0 to 0xA4. The first write of page 0 fails, so it has to be written again.
        if not (
            p.get("frames_reclaimed") == [0, 3, 2]
            and p.get("slots_used") == [4, 2, 0]
            and p.get("heap_alloc_bytes") == 0
            and p.get("sealed_anon_preserved") == 1
            and p.get("when_full") == "Err(ReserveExhausted)"
            and p.get("written") == "[(0, 160), (1, 161), (2, 162), (3, 163)]"
            and p.get("kept") == 0xA0
            and p.get("sync")
            == "[Err(PrefixNotYetDurable), Err(StickyWritebackError), Ok(5)]"
        ):
            return f"missing fos-fu4x invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.09 G1 Page Cache & Pager Protocol E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"nuc09-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC09_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc09 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:nuc09".encode()).hexdigest()[:16],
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
