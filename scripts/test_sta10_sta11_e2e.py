#!/usr/bin/env python3
"""STA.10 + STA.11 G2 (`fos-63ctu`, `fos-c2qsh`) two-attempt E2E harness.

Invocation:
  python3 -IB scripts/test_sta10_sta11_e2e.py --bin <path-to-hosted-plane>
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    parser = argparse.ArgumentParser(description="STA.10/STA.11 G2 As-of Anchors & Restore E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled hosted-plane binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sta1011-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA1011_{uuid.uuid4().hex[:10]}"
    events = []
    digests = []
    failed = False

    for attempt_idx in (1, 2):
        tmp = Path(tempfile.mkdtemp(prefix=f"fos-sta1011-a{attempt_idx}-"))
        try:
            env = os.environ.copy()
            env["FOS_STA1011_CANARY"] = canary
            t0 = time.monotonic()
            proc = subprocess.run(
                [
                    str(bin_path),
                    "sta10-sta11",
                    "--profile",
                    str(tmp),
                    "--run",
                    run_id,
                    "--attempt",
                    str(attempt_idx),
                ],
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
                except ValueError:
                    parsed = None
                if not isinstance(parsed, dict):
                    detail = f"invalid JSON payload: {out[:200]!r}"
                else:
                    payload = parsed
                    exp_dig = payload.get("export_closure_digest")
                    if (
                        payload.get("all_passed") is True
                        and payload.get("fos_kv9h") is True
                        and payload.get("fos_ppr6") is True
                        and payload.get("fos_2abt") is True
                        and payload.get("fos_c42v") is True
                        and isinstance(exp_dig, str)
                        and exp_dig
                    ):
                        ok = not leaked
                        digests.append(exp_dig)
                    else:
                        detail = f"unit failure: {payload}"
            if leaked:
                detail = "canary leaked"
            if not ok:
                failed = True
            events.append(
                {
                    "run": run_id,
                    "attempt": f"attempt-{attempt_idx}",
                    "step": attempt_idx,
                    "case": "fos-2s7k-fos-ntyj-as-of-anchors-export-restore",
                    "status": "passed" if ok else "failed",
                    "detail": detail,
                    "elapsed_ms": ms,
                    "leaked_canary": leaked,
                    "export_closure_digest": payload.get("export_closure_digest"),
                    "restored_atlas_digest": payload.get("restored_atlas_digest"),
                    "evidence_class": "Hosted",
                }
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    if len(digests) != 2 or digests[0] != digests[1]:
        failed = True

    print(
        json.dumps(
            {
                "run": run_id,
                "status": "failed" if failed else "passed",
                "evidence_class": "Hosted",
                "attempts": 2,
                "deterministic_export_match": len(digests) == 2 and digests[0] == digests[1],
                "events": events,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
