#!/usr/bin/env python3
"""SEC.11 G3 (fos-hvqp0: fos-apl0, fos-udx2, fos-9rk0) Audit & Certificates E2E harness.

Invocation:
  python3 -IB scripts/test_sec11_e2e.py --bin <path-to-hosted-plane>
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def run_attempt(bin_path: Path, run_id: str, attempt: int) -> tuple[dict[str, Any], str]:
    with tempfile.TemporaryDirectory(prefix=f"sec11-a{attempt}-") as td:
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path), "sec11", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
            capture_output=True,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        raw_out = proc.stdout.decode("utf-8", "replace")
        raw_err = proc.stderr.decode("utf-8", "replace")
        payload: dict[str, Any] | None = None
        try:
            parsed = json.loads(raw_out)
            if isinstance(parsed, dict):
                payload = parsed
        except ValueError:
            payload = None

        divergence: str | None = None
        if proc.returncode != 0:
            divergence = f"exit expected 0, observed {proc.returncode}: {raw_err.strip()}"
        elif (
            payload is None
            or payload.get("all_passed") is not True
            or payload.get("fos_apl0") is not True
            or payload.get("fos_udx2") is not True
        ):
            divergence = "sec11 use/non-use certificate or completeness assertion failed"

        norm = {k: v for k, v in (payload or {}).items() if k not in ("attempt", "run")}
        dig = hashlib.sha256(canonical(norm).encode("utf-8")).hexdigest()[:16]
        return {
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "sec11-integrated",
            "evidence_class": "Hosted",
            "expected": {"exit": 0, "all_passed": True},
            "observed": {"exit": proc.returncode, "digest": dig},
            "first_divergence": divergence,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "hosted-plane sec11 --profile <dir>",
        }, dig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SEC.11 G3 Audit & Certificates E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled hosted-plane binary")
    args = parser.parse_args(argv)
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN"}, indent=2))
        return 2

    run_id = f"sec11-{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, 1)
    ev2, dig2 = run_attempt(bin_path, run_id, 2)
    events = [ev1, ev2]
    deterministic = dig1 == dig2
    failed = sum(1 for e in events if e["first_divergence"] is not None) + (0 if deterministic else 1)

    with tempfile.NamedTemporaryFile(prefix="sec11-", suffix=".jsonl", mode="w", delete=False) as fh:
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
