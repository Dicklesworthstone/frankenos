#!/usr/bin/env python3
"""STO.08 G2 (`fos-0uhq2`: all 8 work units + `fos-meb7`) two-attempt E2E harness.

Invocation:
  python3 -IB scripts/test_sto08_e2e.py --bin <path-to-ffsd>
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_FLAGS = (
    "fos_0ro0",
    "fos_o63d",
    "fos_l0zx",
    "fos_6lnc",
    "fos_8mri",
    "fos_hfox",
    "fos_awys",
    "fos_ispp",
    "all_passed",
)


def main() -> int:
    parser = argparse.ArgumentParser(description="STO.08 G2 Branch Layer E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled ffsd binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sto08-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO08_{uuid.uuid4().hex[:10]}"
    events = []
    digests = []
    failed = False

    for attempt_idx in (1, 2):
        env = os.environ.copy()
        env["FOS_STO08_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path), "sto08"],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
        ms = int((time.monotonic() - t0) * 1000)
        out = proc.stdout.decode("utf-8", errors="replace")
        err = proc.stderr.decode("utf-8", errors="replace")
        leaked = canary in out or canary in err
        ok = False
        detail = "ok"
        payload = {}
        if proc.returncode != 0:
            detail = f"rc={proc.returncode} err={err[:200]!r}"
        else:
            try:
                parsed = json.loads(out)
            except json.JSONDecodeError as exc:
                parsed = None
                detail = f"malformed JSON: {exc}"
            if isinstance(parsed, dict):
                payload = parsed
                missing = [k for k in REQUIRED_FLAGS if payload.get(k) is not True]
                digest = payload.get("fixture_digest")
                if not missing and isinstance(digest, str) and digest:
                    ok = not leaked
                    digests.append(digest)
                elif missing:
                    detail = f"failed unit checks: {missing}"
                else:
                    detail = "missing/non-string fixture_digest"
            elif parsed is not None:
                detail = f"non-object JSON payload: {type(parsed).__name__}"
        if leaked:
            detail = "canary leaked"
        if not ok:
            failed = True
        events.append(
            {
                "run": run_id,
                "attempt": f"attempt-{attempt_idx}",
                "step": attempt_idx,
                "case": "fos-meb7-sto08-integrated-branch-layer",
                "status": "passed" if ok else "failed",
                "detail": detail,
                "elapsed_ms": ms,
                "leaked_canary": leaked,
                "fixture_digest": payload.get("fixture_digest"),
                "evidence_class": "Simulated",
                "replay_cmd": f"{bin_path} sto08",
            }
        )

    det_ok = (
        len(digests) == 2
        and isinstance(digests[0], str)
        and bool(digests[0])
        and digests[0] == digests[1]
    )
    if not det_ok:
        failed = True

    print(
        json.dumps(
            {
                "run": run_id,
                "status": "failed" if failed else "passed",
                "evidence_class": "Simulated",
                "attempts": 2,
                "deterministic_digests_match": det_ok,
                "events": events,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
