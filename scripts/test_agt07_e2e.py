#!/usr/bin/env python3
"""AGT.07 G2 (fos-2a224: fos-nyqv, fos-pth3, fos-q3mj, fos-fytb, fos-qse0) integrated E2E harness.

Runs `ffsd agt07` across two clean independent attempts, verifying:
- isolated sibling forks & zero auto-checkpoints on unchanged branches (fos-nyqv),
- revoked shared-target lease blocking promotion and undo-checkpoint discard (fos-pth3),
- owner-controlled check manifests, revalidation, merge drivers, and switch power cuts (fos-q3mj),
- stalled seal funded custody without premature durability claims (fos-fytb),
- deterministic digests across attempts with zero canary leakage.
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


def run_e2e(bin_path: Path) -> int:
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_FFSD_BIN", "bin": str(bin_path)}))
        return 2

    run_id = f"agt07-{uuid.uuid4().hex[:10]}"
    canary = f"AGT07_CANARY_{uuid.uuid4().hex[:10]}"
    events = []
    digests = []

    for attempt in (1, 2):
        env = os.environ.copy()
        env["FOS_AGT07_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path.resolve()), "agt07"],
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
                    detail = f"non-object JSON payload: {type(parsed).__name__}"
                else:
                    payload = parsed
                    digest = payload.get("fixture_digest")
                    if not (
                        payload.get("all_passed") is True
                        and payload.get("fos_nyqv") is True
                        and payload.get("fos_pth3") is True
                        and payload.get("fos_q3mj") is True
                        and payload.get("fos_fytb") is True
                        and isinstance(digest, str)
                        and digest
                    ):
                        ok = False
                        detail = "one or more AGT.07 controls failed"
                    else:
                        digests.append(digest)
            except (ValueError, UnicodeDecodeError) as exc:
                ok = False
                detail = f"invalid JSON: {exc}"
        else:
            detail = "canary leaked" if leaked else f"exit={proc.returncode} stderr={proc.stderr.decode('utf-8', 'replace').strip()}"
        events.append({
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "fos-qse0-agt07-workspaces-integrated",
            "evidence_class": "Simulated",
            "status": "passed" if ok else "failed",
            "detail": detail,
            "fixture_digest": payload.get("fixture_digest") if payload else None,
            "target_head_digest": payload.get("target_head_digest") if payload else None,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
        })

    det_ok = len(digests) == 2 and digests[0] == digests[1]
    all_ok = det_ok and all(e["status"] == "passed" for e in events)
    summary = {
        "run": run_id,
        "evidence_class": "Simulated",
        "status": "passed" if all_ok else "failed",
        "attempts": len(events),
        "deterministic_digests_match": det_ok,
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.07 G2 E2E harness")
    parser.add_argument("--bin", required=True)
    args = parser.parse_args()
    return run_e2e(Path(args.bin))


if __name__ == "__main__":
    sys.exit(main())
