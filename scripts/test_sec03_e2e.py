#!/usr/bin/env python3
"""SEC.03 G1 (`fos-s85xr` / `fos-ps5e`) integrated E2E harness for the Pure Warden
Decision Engine and Hosted Policy Adapter (`FOS-INV-13`, `FOS-INV-29`, `FOS-INV-39`):
- `fos-5uid`: changing resolved inode behind unchanged path yields distinct identity_hash
  and invalidates prior review
- `fos-1jj0`: reusing approved grant under sibling session rejected BEFORE permit creation;
  staging-only grant refuses main-branch request; control.admin standing grant refused
- `fos-vnws`: withholding covering Witness Sync yields ZERO external releases through deadline
- `fos-bzti`: lost reply preserves Unknown & rejects conflicting retry; competing identical
  retries spend AT MOST ONCE
- `fos-vtzj`: bit-identical pure decision replay of denied proposal without dispatch metadata
  and unchanged sampling state under simulate
- `fos-pcbw`: stopping hosted policy adapter before authorization fails closed with ZERO
  dispatches at independent receiver and posture strictly Hosted

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sec03_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-5uid-changed-inode-behind-unchanged-path-invalidates-review", "fos-5uid"),
    ("fos-1jj0-sibling-session-staging-scope-and-admin-standing-refused", "fos-1jj0"),
    ("fos-vnws-withheld-witness-sync-zero-external-releases-to-deadline", "fos-vnws"),
    ("fos-bzti-lost-reply-unknown-and-conflicting-retry-rejected", "fos-bzti"),
    ("fos-vtzj-denied-proposal-replay-bit-identical-no-sampling-leak", "fos-vtzj"),
    ("fos-pcbw-stopped-hosted-adapter-zero-dispatches-hosted-posture", "fos-pcbw"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_SEC03_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "sec03", case_id],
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


def _eq_int(v: object, expected: int) -> bool:
    return type(v) is int and v == expected


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-5uid":
        if not (
            p.get("distinct_identity_hash") is True
            and p.get("prior_review_invalidated") is True
            and _eq_int(p.get("receiver_dispatches"), 0)
        ):
            return f"missing fos-5uid invariants: {p}"
    elif unit == "fos-1jj0":
        if not (
            p.get("sibling_session_rejected") is True
            and p.get("staging_refused_main") is True
            and p.get("control_admin_standing_banned") is True
            and _eq_int(p.get("permits_created_on_denied"), 0)
        ):
            return f"missing fos-1jj0 invariants: {p}"
    elif unit == "fos-vnws":
        if not (
            p.get("intent_withheld_refused") is True
            and p.get("expired_unspent") is True
            and _eq_int(p.get("receiver_dispatches"), 0)
        ):
            return f"missing fos-vnws invariants: {p}"
    elif unit == "fos-bzti":
        if not (
            p.get("unknown_preserved") is True
            and p.get("conflicting_retry_rejected") is True
            and p.get("identical_retry_spent_once") is True
            and _eq_int(p.get("receiver_dispatches"), 1)
        ):
            return f"missing fos-bzti invariants: {p}"
    elif unit == "fos-vtzj":
        if not (
            p.get("bit_identical_replay") is True
            and p.get("sampling_unchanged") is True
            and p.get("no_dispatch_id_needed") is True
        ):
            return f"missing fos-vtzj invariants: {p}"
    elif unit == "fos-pcbw":
        if not (
            p.get("stopped_failed_closed") is True
            and _eq_int(p.get("stopped_receiver_dispatches"), 0)
            and _eq_int(p.get("allowed_control_dispatches"), 1)
            and p.get("posture_is_hosted") is True
        ):
            return f"missing fos-pcbw invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC.03 G1 Pure Warden & Hosted Adapter E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sec03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_SEC03_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region sec03 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={err1[:200]!r}"
            elif not isinstance(p1, dict) or not isinstance(p2, dict):
                detail = f"expected JSON object payload: {p1!r}"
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
            "fixture": hashlib.sha256(f"{case_id}:sec03".encode()).hexdigest()[:16],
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
