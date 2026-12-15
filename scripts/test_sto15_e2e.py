#!/usr/bin/env python3
"""STO.15 G3 (fos-0ch0f: fos-peeo, fos-k44g, fos-50o0) Additional Formats E2E harness.

Invocation:
  python3 -IB scripts/test_sto15_e2e.py --bin <path-to-ffsd>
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


def run_attempt(bin_path: Path, run_id: str, attempt: str, canary: str) -> tuple[dict[str, Any], str]:
    env = os.environ.copy()
    env["FOS_STO15_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run([str(bin_path), "sto15"], capture_output=True, env=env, check=False, timeout=30)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
    payload: dict[str, Any] | None = None
    try:
        parsed = json.loads(proc.stdout.decode("utf-8"))
        if isinstance(parsed, dict):
            payload = parsed
    except (ValueError, UnicodeDecodeError):
        payload = None

    divergence: str | None = None
    if leaked:
        divergence = "canary leaked"
    elif proc.returncode != 0:
        divergence = f"exit expected 0, observed {proc.returncode}"
    elif (
        payload is None
        or payload.get("all_passed") is not True
        or payload.get("fos_peeo") is not True
        or payload.get("fos_k44g") is not True
    ):
        divergence = "sto15 FAT policy or read-only secondary format check failed"

    dig = hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()[:16]
    return {
        "run": run_id,
        "attempt": attempt,
        "step": 1,
        "case": "sto15-integrated",
        "evidence_class": "Simulated",
        "expected": {"exit": 0, "all_passed": True},
        "observed": {"exit": proc.returncode, "digest": dig},
        "first_divergence": divergence,
        "leaked_canary": leaked,
        "elapsed_ms": elapsed_ms,
        "replay_cmd": "ffsd sto15",
    }, dig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STO.15 G3 Additional Formats E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled ffsd binary")
    args = parser.parse_args(argv)
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_FFSD_BIN"}, indent=2))
        return 2

    run_id = f"sto15-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO15_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, "attempt-1", canary)
    ev2, dig2 = run_attempt(bin_path, run_id, "attempt-2", canary)
    events = [ev1, ev2]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    deterministic = dig1 == dig2
    if not deterministic:
        failed += 1

    with tempfile.NamedTemporaryFile(prefix="sto15-", suffix=".jsonl", mode="w", delete=False) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    print(json.dumps({
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Simulated",
        "cases_total": len(events),
        "cases_passed": len(events) - sum(1 for e in events if e["first_divergence"]),
        "cases_failed": failed,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
    }, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
