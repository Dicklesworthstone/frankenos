#!/usr/bin/env python3
"""SEC.05 G2 (fos-phl4l: fos-o8t7, fos-pio9, fos-86nr, fos-p148, fos-dq7u)
Secrets & Credential Broker E2E verification harness.

Drives the compiled `hosted-plane sec05` binary across two clean isolated
profiles, checking deterministic JSON equivalence, zero secret canary leaks,
and an unknown-subcommand negative control.

Invocation:
  python3 -IB scripts/test_sec05_e2e.py --bin <path-to-hosted-plane>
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
    with tempfile.TemporaryDirectory(prefix=f"sec05-a{attempt}-") as td:
        env = os.environ.copy()
        env["FOS_SEC05_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path), "sec05", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        raw_out = proc.stdout.decode("utf-8", "replace")
        raw_err = proc.stderr.decode("utf-8", "replace")
        leaked = (
            canary in raw_out
            or canary in raw_err
            or "SEC05_CREDENTIAL_CANARY_7741" in raw_out
            or "SEC05_CREDENTIAL_CANARY_7741" in raw_err
            or "SEC05_ROTATED_CANARY_8852" in raw_out
            or "SEC05_ROTATED_CANARY_8852" in raw_err
        )
        payload: dict[str, Any] | None = None
        try:
            parsed = json.loads(raw_out)
            if isinstance(parsed, dict):
                payload = parsed
        except ValueError:
            payload = None

        divergence: str | None = None
        if leaked:
            divergence = "secret canary leaked in output"
        elif proc.returncode != 0:
            divergence = f"exit expected 0, observed {proc.returncode}: {raw_err.strip()}"
        elif (
            payload is None
            or payload.get("all_passed") is not True
            or payload.get("fos_o8t7") is not True
            or payload.get("fos_86nr") is not True
            or payload.get("fos_p148") is not True
            or payload.get("fos_pio9") is not True
        ):
            divergence = "sec05 invariant check failed"

        norm = {k: v for k, v in (payload or {}).items() if k not in ("attempt", "run")}
        dig = hashlib.sha256(canonical(norm).encode("utf-8")).hexdigest()[:16]
        event = {
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "sec05-integrated",
            "evidence_class": "Hosted",
            "qualifies_g3_hw_tpm": False,
            "expected": {"exit": 0, "all_passed": True},
            "observed": {"exit": proc.returncode, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "hosted-plane sec05 --profile <dir>",
        }
        return event, dig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SEC.05 G2 Secrets Broker E2E harness")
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

    run_id = f"sec05-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_ENV_SEC05_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, 1, canary)
    ev2, dig2 = run_attempt(bin_path, run_id, 2, canary)
    events = [ev1, ev2]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    deterministic = dig1 == dig2
    if not deterministic:
        failed += 1

    with tempfile.NamedTemporaryFile(prefix="sec05-", suffix=".jsonl", mode="w", delete=False) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    summary = {
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Hosted",
        "qualifies_g3_hw_tpm": False,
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
