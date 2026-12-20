#!/usr/bin/env python3
"""STO.07 G2 (fos-h6yqt: fos-926s, fos-du26, fos-jzeq) Change Notification E2E harness.

Drives the compiled `ffsd sto07` binary across two clean deterministic attempts
and checks exact JSON parity, zero overflow on `PL-build`, canary redaction, and
an invalid-subcommand negative control.

Invocation:
  python3 -IB scripts/test_sto07_e2e.py --bin <path-to-ffsd>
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


def run_attempt(bin_path: Path, run_id: str, attempt: str, canary: str) -> tuple[list[dict[str, Any]], str]:
    cases = (("sto07-integrated", ["sto07"], 0), ("unknown-cmd-control", ["sto07-bad"], 2))
    events: list[dict[str, Any]] = []
    digests: list[str] = []
    for step, (case_id, args, exp_rc) in enumerate(cases, start=1):
        env = os.environ.copy()
        env["FOS_STO07_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run([str(bin_path), *args], capture_output=True, env=env, check=False, timeout=30)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
        payload: dict[str, Any] | None = None
        if exp_rc == 0:
            try:
                parsed = json.loads(proc.stdout.decode("utf-8"))
                if isinstance(parsed, dict):
                    payload = parsed
            except (ValueError, UnicodeDecodeError):
                payload = None

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif proc.returncode != exp_rc:
            divergence = f"exit expected {exp_rc}, observed {proc.returncode}"
        elif exp_rc == 0:
            if (
                payload is None
                or payload.get("all_passed") is not True
                or payload.get("fos_926s") is not True
                or payload.get("fos_du26") is not True
                or payload.get("fos_jzeq") is not True
                or type(payload.get("pl_build_overflows")) is not int
                or payload.get("pl_build_overflows") != 0
            ):
                divergence = "sto07 invariant assertion failed"

        dig = hashlib.sha256(
            canonical(payload).encode("utf-8") if payload is not None else proc.stderr
        ).hexdigest()[:16]
        digests.append(f"{case_id}:{dig}")
        events.append({
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "evidence_class": "Simulated",
            "expected": {"exit": exp_rc},
            "observed": {"exit": proc.returncode, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "ffsd " + " ".join(args),
        })
    return events, hashlib.sha256("|".join(digests).encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STO.07 G2 Change Notification E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled ffsd binary")
    args = parser.parse_args(argv)
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({
            "status": "did-not-run",
            "code": "MISSING_FFSD_BIN",
            "path": str(bin_path),
            "evidence_class": "Simulated",
        }, indent=2, sort_keys=True))
        return 2

    run_id = f"sto07-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO07_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, "attempt-1", canary)
    ev2, dig2 = run_attempt(bin_path, run_id, "attempt-2", canary)
    all_events = [*ev1, *ev2]
    failed = sum(1 for e in all_events if e["first_divergence"] is not None)
    deterministic = dig1 == dig2
    if not deterministic:
        failed += 1

    with tempfile.NamedTemporaryFile(prefix="sto07-", suffix=".jsonl", mode="w", delete=False) as fh:
        for ev in all_events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    summary = {
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Simulated",
        "cases_total": len(all_events),
        "cases_passed": len(all_events) - sum(1 for e in all_events if e["first_divergence"]),
        "cases_failed": failed,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
