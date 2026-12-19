#!/usr/bin/env python3
"""REL.06 G2 (fos-se6vq: fos-644h7, fos-qzqix, fos-9ocx0) Local Crash Reporting E2E harness.

Invocation:
  python3 -IB scripts/test_rel06_e2e.py --bin <path-to-hosted-plane>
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
    with tempfile.TemporaryDirectory(prefix=f"rel06-a{attempt}-") as td:
        env = os.environ.copy()
        env["FOS_REL06_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path), "rel06", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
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
            divergence = "canary leaked"
        elif proc.returncode != 0:
            divergence = f"exit expected 0, observed {proc.returncode}: {raw_err.strip()}"
        elif (
            payload is None
            or payload.get("all_passed") is not True
            or payload.get("fos_644h7") is not True
            or payload.get("fos_qzqix") is not True
            or type(payload.get("egress_bytes")) is not int
            or payload.get("egress_bytes") != 0
        ):
            divergence = "rel06 crash clearance, harvest, or zero-egress assertion failed"

        norm = {k: v for k, v in (payload or {}).items() if k not in ("attempt", "run")}
        dig = hashlib.sha256(canonical(norm).encode("utf-8")).hexdigest()[:16]
        return {
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "rel06-integrated",
            "evidence_class": "Hosted",
            "expected": {"exit": 0, "all_passed": True, "egress_bytes": 0},
            "observed": {"exit": proc.returncode, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "hosted-plane rel06 --profile <dir>",
        }, dig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REL.06 G2 Local Crash Reporting E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled hosted-plane binary")
    args = parser.parse_args(argv)
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN"}, indent=2))
        return 2

    run_id = f"rel06-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL06_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, 1, canary)
    ev2, dig2 = run_attempt(bin_path, run_id, 2, canary)
    events = [ev1, ev2]
    deterministic = dig1 == dig2
    failed = sum(1 for e in events if e["first_divergence"] is not None) + (0 if deterministic else 1)

    with tempfile.NamedTemporaryFile(prefix="rel06-", suffix=".jsonl", mode="w", delete=False) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    print(json.dumps({
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Hosted",
        "cases_total": len(events),
        "cases_passed": sum(1 for e in events if e["first_divergence"] is None),
        "cases_failed": failed,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
    }, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
