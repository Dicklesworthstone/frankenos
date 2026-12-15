#!/usr/bin/env python3
"""REL.01 G3 (fos-34vy6: fos-dv1w, fos-1ga3, fos-c3vp) Disposable Installer & Double-Build E2E harness.

Invocation:
  python3 -IB scripts/test_rel01_g3_e2e.py --bin <path-to-fos-image>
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

FROZEN_CASES: tuple[tuple[str, int], ...] = (
    ("fos-dv1w", 0),
    ("fos-1ga3", 0),
    ("all", 0),
    ("unknown-rel01-g3-control", 1),
)


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def run_attempt(bin_path: Path, run_id: str, attempt: str, canary: str) -> tuple[list[dict[str, Any]], str]:
    events: list[dict[str, Any]] = []
    digests: list[str] = []
    for step, (case_id, exp_rc) in enumerate(FROZEN_CASES, start=1):
        env = os.environ.copy()
        env["FOS_REL01_G3_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path), "rel01-g3", case_id],
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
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
        elif exp_rc == 0 and (payload is None or payload.get("status") != "passed"):
            divergence = "rel01-g3 payload failed"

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
            "qualifies_g3_cross_host_dsr": False,
            "expected": {"exit": exp_rc},
            "observed": {"exit": proc.returncode, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": f"fos-image rel01-g3 {case_id}",
        })
    return events, hashlib.sha256("|".join(digests).encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REL.01 G3 Installer & Double-Build E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-image binary")
    args = parser.parse_args(argv)
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_FOS_IMAGE_BIN"}, indent=2))
        return 2

    run_id = f"rel01g3-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL01G3_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, "attempt-1", canary)
    ev2, dig2 = run_attempt(bin_path, run_id, "attempt-2", canary)
    events = [*ev1, *ev2]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    deterministic = dig1 == dig2
    if not deterministic:
        failed += 1

    with tempfile.NamedTemporaryFile(prefix="rel01g3-", suffix=".jsonl", mode="w", delete=False) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    print(json.dumps({
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Simulated",
        "qualifies_g3_cross_host_dsr": False,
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
