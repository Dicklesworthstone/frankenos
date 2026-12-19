#!/usr/bin/env python3
"""REL.05 G2 (fos-v8ia7: fos-3yqs, fos-bmkt, fos-znsu)
`fos doctor` Read-Only Diagnosis E2E verification harness.

Drives the compiled `hosted-plane rel05` binary across two clean isolated
profiles, checking zero writes on healthy and damaged fixtures, detection of
seeded faults + missing repair prerequisites, canary redaction, and deterministic
JSON equivalence across attempts.

Invocation:
  python3 -IB scripts/test_rel05_e2e.py --bin <path-to-hosted-plane>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def run_attempt(bin_path: Path, run_id: str, attempt: int, canary: str) -> tuple[dict[str, Any], str]:
    with tempfile.TemporaryDirectory(prefix=f"rel05-a{attempt}-") as td:
        env = os.environ.copy()
        env["FOS_REL05_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path), "rel05", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        raw_out = proc.stdout.decode("utf-8", "replace")
        raw_err = proc.stderr.decode("utf-8", "replace")
        leaked = canary in raw_out or canary in raw_err
        payload: dict[str, Any] | None = None
        try:
            parsed = json.loads(raw_out)
            if isinstance(parsed, dict):
                payload = parsed
        except ValueError:
            payload = None

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked in output"
        elif proc.returncode != 0:
            divergence = f"exit expected 0, observed {proc.returncode}: {raw_err.strip()}"
        elif (
            payload is None
            or payload.get("all_passed") is not True
            or payload.get("fos_3yqs") is not True
            or payload.get("fos_bmkt") is not True
            or isinstance(payload.get("healthy_writes"), bool)
            or payload.get("healthy_writes") != 0
            or isinstance(payload.get("damaged_writes"), bool)
            or payload.get("damaged_writes") != 0
        ):
            divergence = "rel05 zero-write or fault diagnosis assertion failed"

        norm = {k: v for k, v in (payload or {}).items() if k not in ("attempt", "run")}
        dig = hashlib.sha256(canonical(norm).encode("utf-8")).hexdigest()[:16]
        event = {
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "rel05-integrated",
            "evidence_class": "Hosted",
            "qualifies_g3_fix": False,
            "expected": {"exit": 0, "all_passed": True, "writes": 0},
            "observed": {"exit": proc.returncode, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "hosted-plane rel05 --profile <dir>",
        }
        return event, dig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REL.05 G2 Read-Only Doctor E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled hosted-plane binary")
    args = parser.parse_args(argv)
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({
            "status": "did-not-run",
            "code": "MISSING_HOSTED_PLANE_BIN",
            "path": str(bin_path),
            "evidence_class": "Hosted",
        }, indent=2, sort_keys=True))
        return 2

    run_id = f"rel05-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL05_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, 1, canary)
    ev2, dig2 = run_attempt(bin_path, run_id, 2, canary)
    events = [ev1, ev2]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    deterministic = dig1 == dig2
    if not deterministic:
        failed += 1

    with tempfile.NamedTemporaryFile(prefix="rel05-", suffix=".jsonl", mode="w", delete=False) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    summary = {
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Hosted",
        "qualifies_g3_fix": False,
        "cases_total": len(events),
        "cases_passed": len(events) - sum(1 for e in events if e["first_divergence"]),
        "cases_failed": failed,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
