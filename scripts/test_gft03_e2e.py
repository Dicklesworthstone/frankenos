#!/usr/bin/env python3
"""GFT.03 G1 (`fos-lu7j1` / `fos-5tj1`) integrated E2E harness for Tier 0 Linux syscalls:
- `fos-kbxa`: unfiltered call outside every tier -> -ENOSYS + gap record naming ISA & syscall nr
- `fos-6nzp`: exit launch leader while child holds pipe -> report surviving child & keep OFD usable
- `fos-8sgz`: reuse fd number after closing watched endpoint -> zero old readiness on replacement
- `fos-onbj`: dirty then MADV_DONTNEED private anon page -> refaulted zeroes & neighbor untouched
- `fos-tak1`: shell pipeline through fork/exec/wait4 -> each child's exit status reaped exactly once
- `fos-m9w0`: interrupt timed wait with signal -> -EINTR, exact remaining time, saved & restored frame
- `fos-pi9y`: TCGETS & TIOCGWINSZ on console; identical gateway address admits Hybrid only (refuses PureLinux)
- `fos-0wt7`: producer exit after passing locked descriptor -> POSIX vs OFD lock matrix & nested epoll HUP

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_gft03_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-kbxa-raw-trap-enosys-and-gap-record", "fos-kbxa"),
    ("fos-6nzp-leader-exit-surviving-child-and-pipe-lifetime", "fos-6nzp"),
    ("fos-8sgz-fd-reuse-prevents-stale-watch-readiness", "fos-8sgz"),
    ("fos-onbj-private-anon-madv-dontneed-zero-refault", "fos-onbj"),
    ("fos-tak1-fork-exec-wait4-pipeline-reaped-once", "fos-tak1"),
    ("fos-m9w0-signal-interrupts-timed-wait-eintr-and-sigreturn", "fos-m9w0"),
    ("fos-pi9y-console-ioctls-and-hybrid-only-gateway", "fos-pi9y"),
    ("fos-0wt7-producer-exit-lock-matrix-and-nested-readiness", "fos-0wt7"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_GFT03_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "gft03", case_id],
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
    if unit == "fos-kbxa":
        if not (p.get("enosys_returned") and p.get("gap_recorded_x86") and p.get("gap_recorded_arm")):
            return f"missing fos-kbxa invariants: {p}"
    elif unit == "fos-6nzp":
        if not (p.get("surviving_children") == 1 and p.get("pipe_usable_after_leader_exit") and p.get("eof_after_final_close")):
            return f"missing fos-6nzp invariants: {p}"
    elif unit == "fos-8sgz":
        if not (p.get("fd_reused_exact") and p.get("stale_readiness_blocked")):
            return f"missing fos-8sgz invariants: {p}"
    elif unit == "fos-onbj":
        if not (p.get("discarded_refaulted_zero") and p.get("neighbor_untouched")):
            return f"missing fos-onbj invariants: {p}"
    elif unit == "fos-tak1":
        if not (p.get("stage1_reaped_once") and p.get("stage2_reaped_once") and p.get("second_wait_echild")):
            return f"missing fos-tak1 invariants: {p}"
    elif unit == "fos-m9w0":
        if not (p.get("eintr_returned") and p.get("remaining_ms") == 380 and p.get("frame_restored")):
            return f"missing fos-m9w0 invariants: {p}"
    elif unit == "fos-pi9y":
        if not (p.get("tcgets_ok") and p.get("winsize_ok") and p.get("non_tty_enotty") and p.get("pure_linux_refused") and p.get("hybrid_admitted")):
            return f"missing fos-pi9y invariants: {p}"
    elif unit == "fos-0wt7":
        if not (p.get("posix_dropped_on_dup_close") and p.get("ofd_survived_dup_close") and p.get("ofd_dropped_on_final_close") and p.get("nested_hup_propagated")):
            return f"missing fos-0wt7 invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="GFT.03 G1 Tier 0 syscall E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"gft03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_GFT03_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region gft03 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:gft03".encode()).hexdigest()[:16],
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
