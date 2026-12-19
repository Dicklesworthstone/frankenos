#!/usr/bin/env python3
"""AGT.08 + AGT.09 G2 (`fos-isw9w`, `fos-86dfk`) two-attempt E2E harness.

Invocation:
  python3 -IB scripts/test_agt08_agt09_e2e.py --bin <path-to-hosted-plane>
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
    parser = argparse.ArgumentParser(description="AGT.08/AGT.09 G2 Budgets & Situation Capsules E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled hosted-plane binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"agt0809-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_AGT0809_{uuid.uuid4().hex[:10]}"
    events = []
    digests = []
    failed = False

    for attempt_idx in (1, 2):
        tmp = Path(tempfile.mkdtemp(prefix=f"fos-agt0809-a{attempt_idx}-"))
        try:
            env = os.environ.copy()
            env["FOS_AGT0809_CANARY"] = canary
            t0 = time.monotonic()
            proc = subprocess.run(
                [
                    str(bin_path),
                    "agt08-agt09",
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
                except json.JSONDecodeError as exc:
                    parsed = None
                    detail = f"malformed JSON: {exc}"
                if isinstance(parsed, dict):
                    payload = parsed
                    d1 = payload.get("cap1_digest")
                    d2 = payload.get("cap2_digest")
                    if (
                        payload.get("all_passed") is True
                        and payload.get("fos_ocvk") is True
                        and payload.get("fos_dbon") is True
                        and payload.get("fos_gy2p") is True
                        and payload.get("fos_iqra") is True
                        and isinstance(d1, str)
                        and d1
                        and isinstance(d2, str)
                        and d2
                    ):
                        ok = not leaked
                        digests.append((d1, d2))
                    else:
                        detail = f"unit failure: {payload}"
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
                    "case": "fos-ilfr-fos-6ybf-budgets-and-situation-capsules",
                    "status": "passed" if ok else "failed",
                    "detail": detail,
                    "elapsed_ms": ms,
                    "leaked_canary": leaked,
                    "cap1_digest": payload.get("cap1_digest"),
                    "cap2_digest": payload.get("cap2_digest"),
                    "evidence_class": "Hosted",
                }
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    det_ok = len(digests) == 2 and digests[0] == digests[1]
    if not det_ok:
        failed = True

    print(
        json.dumps(
            {
                "run": run_id,
                "status": "failed" if failed else "passed",
                "evidence_class": "Hosted",
                "attempts": 2,
                "deterministic_capsule_match": det_ok,
                "events": events,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
