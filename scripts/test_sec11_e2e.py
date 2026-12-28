#!/usr/bin/env python3
"""SEC.11 G3 (fos-hvqp0: fos-apl0, fos-udx2, fos-9rk0) Audit & Certificates E2E harness.

Invocation:
  python3 -IB scripts/test_sec11_e2e.py --bin <path-to-hosted-plane>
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


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def _coerce_bytes_or_str(value: bytes | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def run_attempt(bin_path: Path, run_id: str, attempt: int, canary: str = "") -> tuple[dict[str, Any], str]:
    scratch = os.getenv("BIG_SCRATCH") or None
    with tempfile.TemporaryDirectory(prefix=f"sec11-a{attempt}-", dir=scratch) as td:
        env = os.environ.copy()
        if canary:
            env["FOS_SEC11_CANARY"] = canary
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [str(bin_path), "sec11", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            rc = proc.returncode
            raw_out = proc.stdout.decode("utf-8", "replace")
            raw_err = proc.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired as exc:
            rc = -1
            raw_out = _coerce_bytes_or_str(exc.stdout)
            raw_err = _coerce_bytes_or_str(exc.stderr)
            raw_err = f"{raw_err}\ncommand timed out after 30s".strip() if raw_err else "command timed out after 30s"
        except OSError as exc:
            rc = -1
            raw_out = ""
            raw_err = f"failed to execute binary: {exc}"
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = bool(canary) and (canary in raw_out or canary in raw_err)
        payload: dict[str, Any] | None = None
        try:
            parsed = json.loads(raw_out, object_pairs_hook=_unique_json_object)
            if isinstance(parsed, dict):
                payload = parsed
        except ValueError:
            payload = None

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif rc != 0:
            divergence = f"exit expected 0, observed {rc}: {raw_err.strip()}"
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
            "observed": {"exit": rc, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "hosted-plane sec11 --profile <dir>",
        }, dig


def run_unit_self_tests() -> int:
    from unittest import mock

    checks: list[tuple[str, bool]] = []
    with tempfile.TemporaryDirectory(prefix="sec11-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
        with mock.patch.dict(os.environ, {"BIG_SCRATCH": td}, clear=False):
            good = subprocess.CompletedProcess(
                ["bin"], 0, b'{"all_passed": true, "fos_apl0": true, "fos_udx2": true}', b""
            )
            with mock.patch.object(subprocess, "run", return_value=good):
                ev_ok, _ = run_attempt(Path("/fake"), "r1", 1, "CANARY_11")
            checks.append(("accept_valid_payload", ev_ok["first_divergence"] is None and ev_ok["leaked_canary"] is False))

            dup = subprocess.CompletedProcess(
                ["bin"], 0, b'{"all_passed": false, "all_passed": true, "fos_apl0": true, "fos_udx2": true}', b""
            )
            with mock.patch.object(subprocess, "run", return_value=dup):
                ev_dup, _ = run_attempt(Path("/fake"), "r1", 1, "CANARY_11")
            checks.append(("refuse_duplicate_json_key", ev_dup["first_divergence"] is not None))

            with mock.patch.object(
                subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["bin"], timeout=30, output=b"CANARY_11", stderr=b""),
            ):
                ev_to, _ = run_attempt(Path("/fake"), "r1", 1, "CANARY_11")
            checks.append((
                "handle_timeout_and_redact_canary",
                ev_to["observed"]["exit"] == -1
                and ev_to["leaked_canary"] is True
                and ev_to["first_divergence"] == "canary leaked",
            ))

            with mock.patch.object(subprocess, "run", side_effect=OSError("missing bin")):
                ev_os, _ = run_attempt(Path("/fake"), "r1", 1, "CANARY_11")
            checks.append(("handle_oserror", ev_os["observed"]["exit"] == -1 and ev_os["first_divergence"] is not None))

    ok_all = all(ok for _, ok in checks)
    print(json.dumps({
        "mode": "unit",
        "evidence_class": "Static",
        "checks_passed": sum(1 for _, ok in checks if ok),
        "checks_total": len(checks),
        "status": "passed" if ok_all else "failed",
        "checks": [{"name": n, "passed": ok} for n, ok in checks],
    }, indent=2, sort_keys=True))
    return 0 if ok_all else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SEC.11 G3 Audit & Certificates E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled hosted-plane binary")
    parser.add_argument("--unit", action="store_true", help="Run harness fail-closed unit controls")
    args = parser.parse_args(argv)
    if args.unit:
        return run_unit_self_tests()
    if not args.bin:
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN"}, indent=2))
        return 2
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN"}, indent=2))
        return 2

    run_id = f"sec11-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_SEC11_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, 1, canary)
    ev2, dig2 = run_attempt(bin_path, run_id, 2, canary)
    events = [ev1, ev2]
    deterministic = dig1 == dig2
    failed = sum(1 for e in events if e["first_divergence"] is not None) + (0 if deterministic else 1)

    scratch = os.getenv("BIG_SCRATCH") or None
    with tempfile.NamedTemporaryFile(
        prefix="sec11-", suffix=".jsonl", mode="w", encoding="utf-8", dir=scratch, delete=False
    ) as fh:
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
