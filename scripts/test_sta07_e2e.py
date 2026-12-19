#!/usr/bin/env python3
"""STA.07 G2 (fos-qbvtt: fos-vezt, fos-ckj7, fos-a2p2) integrated E2E harness.

Runs `hosted-plane sta07` across two independent clean isolated profiles, verifying:
- exact-predecessor authority-head CAS race refusal & one-way generated views (fos-vezt),
- early-boot shared config freeze & guarded trial revert retaining spent authority (fos-ckj7),
- deterministic authority-head & generated-view digests across independent attempts,
- zero canary leakage into stdout/stderr.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid


def run_e2e(bin_path: Path) -> int:
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN", "bin": str(bin_path)}))
        return 2

    run_id = f"sta07-{uuid.uuid4().hex[:10]}"
    canary = f"STA07_CANARY_{uuid.uuid4().hex[:10]}"
    events = []
    heads = []
    view_digests = []

    with tempfile.TemporaryDirectory(prefix="fos-sta07-e2e-") as tmpdir:
        for attempt in (1, 2):
            profile = Path(tmpdir) / f"attempt-{attempt}"
            profile.mkdir(parents=True, exist_ok=True)
            env = os.environ.copy()
            env["FOS_STA07_CANARY"] = canary
            t0 = time.monotonic()
            proc = subprocess.run(
                [str(bin_path.resolve()), "sta07", "--profile", str(profile), "--run", "sta07-det", "--attempt", str(attempt)],
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
            ok = proc.returncode == 0 and not leaked
            detail = "ok"
            payload = None
            if ok:
                try:
                    parsed = json.loads(proc.stdout.decode("utf-8"))
                    if not isinstance(parsed, dict):
                        ok = False
                        detail = "expected JSON object"
                    else:
                        payload = parsed
                        head = payload.get("final_authority_head")
                        vdig = payload.get("views_digest")
                        if not (
                            payload.get("all_passed") is True
                            and payload.get("fos_vezt") is True
                            and payload.get("fos_ckj7") is True
                            and isinstance(head, str)
                            and head
                            and isinstance(vdig, str)
                            and vdig
                        ):
                            ok = False
                            detail = "one or more STA.07 controls failed"
                        else:
                            heads.append(head)
                            view_digests.append(vdig)
                except (ValueError, UnicodeDecodeError) as exc:
                    ok = False
                    detail = f"invalid JSON: {exc}"
            else:
                detail = "canary leaked" if leaked else f"exit={proc.returncode} stderr={proc.stderr.decode('utf-8', 'replace').strip()}"
            events.append({
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": attempt,
                "case": "fos-a2p2-sta07-config-transactions",
                "evidence_class": "Hosted",
                "status": "passed" if ok else "failed",
                "detail": detail,
                "final_authority_head": payload.get("final_authority_head") if payload else None,
                "views_digest": payload.get("views_digest") if payload else None,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
            })

    det_ok = len(heads) == 2 and heads[0] == heads[1] and len(view_digests) == 2 and view_digests[0] == view_digests[1]
    all_ok = det_ok and all(e["status"] == "passed" for e in events)
    summary = {
        "run": run_id,
        "evidence_class": "Hosted",
        "status": "passed" if all_ok else "failed",
        "attempts": len(events),
        "deterministic_digests_match": det_ok,
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="STA.07 G2 E2E harness")
    parser.add_argument("--bin", required=True)
    args = parser.parse_args()
    return run_e2e(Path(args.bin))


if __name__ == "__main__":
    sys.exit(main())
