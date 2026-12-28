#!/usr/bin/env python3
"""STO.15 G3 (fos-0ch0f: fos-peeo, fos-k44g, fos-50o0) Additional Formats E2E harness.

Invocation:
  python3 -IB scripts/test_sto15_e2e.py --bin <path-to-ffsd>
  python3 -IB scripts/test_sto15_e2e.py --unit [-v]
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
import unittest
import uuid
from typing import Any


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _strict_json_loads(raw: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {token!r}")

    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def _decode_stream(blob: bytes | str | None) -> str:
    if blob is None:
        return ""
    if isinstance(blob, bytes):
        return blob.decode("utf-8", errors="replace")
    return blob


def validate_sto15_payload(payload: Any) -> bool:
    return (
        isinstance(payload, dict)
        and payload.get("suite") == "sto15"
        and payload.get("all_passed") is True
        and payload.get("fos_peeo") is True
        and payload.get("fos_k44g") is True
        and type(payload.get("esp_crash_cuts")) is int
        and payload["esp_crash_cuts"] == 4
        and type(payload.get("secondary_formats_verified")) is int
        and payload["secondary_formats_verified"] == 3
    )


def run_attempt(bin_path: Path, run_id: str, attempt: str, canary: str) -> tuple[dict[str, Any], str | None]:
    env = os.environ.copy()
    env["FOS_STO15_CANARY"] = canary
    t0 = time.monotonic()
    status = "passed"
    divergence: str | None = None
    leaked = False
    obs_rc: int | None = None
    payload: dict[str, Any] | None = None
    try:
        proc = subprocess.run([str(bin_path), "sto15"], capture_output=True, env=env, check=False, timeout=30)
        obs_rc = proc.returncode
        leaked = bool(canary and (canary.encode() in proc.stdout or canary.encode() in proc.stderr))
        if not leaked:
            try:
                parsed = _strict_json_loads(proc.stdout.decode("utf-8"))
                if _contains_canary(parsed, canary):
                    leaked = True
                elif isinstance(parsed, dict):
                    payload = parsed
            except (ValueError, UnicodeDecodeError, RecursionError):
                payload = None
    except subprocess.TimeoutExpired as exc:
        out_s = _decode_stream(exc.stdout)
        err_s = _decode_stream(exc.stderr)
        leaked = bool(canary and (canary in out_s or canary in err_s))
        obs_rc = 124
        status = "failed"
        divergence = "canary leaked" if leaked else "subject timed out"
    except OSError as exc:
        status = "did-not-run"
        divergence = f"unavailable:{type(exc).__name__}"

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if divergence is None:
        if leaked:
            status = "failed"
            divergence = "canary leaked"
        elif obs_rc != 0:
            status = "failed"
            divergence = f"exit expected 0, observed {obs_rc}"
        elif not validate_sto15_payload(payload):
            status = "failed"
            divergence = "sto15 FAT policy or read-only secondary format check failed"

    dig = (
        hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()[:16]
        if status == "passed" and payload is not None
        else None
    )
    return {
        "run": run_id,
        "attempt": attempt,
        "step": 1,
        "case": "sto15-integrated",
        "status": status,
        "evidence_class": "Simulated",
        "expected": {"exit": 0, "all_passed": True},
        "observed": {"exit": obs_rc, "digest": dig},
        "first_divergence": divergence,
        "leaked_canary": leaked,
        "elapsed_ms": elapsed_ms,
        "replay_cmd": "ffsd sto15",
    }, dig


def run_harness(bin_path: Path) -> int:
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(json.dumps({"status": "did-not-run", "code": "MISSING_FFSD_BIN"}, indent=2))
        return 2

    run_id = f"sto15-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO15_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, "attempt-1", canary)
    ev2, dig2 = run_attempt(bin_path, run_id, "attempt-2", canary)
    events = [ev1, ev2]
    failed_events = sum(1 for e in events if e["status"] == "failed" or e["leaked_canary"])
    unrun_events = sum(1 for e in events if e["status"] == "did-not-run" and not e["leaked_canary"])
    deterministic = dig1 is not None and dig2 is not None and dig1 == dig2
    failed = failed_events + (0 if (deterministic or unrun_events > 0) else 1)

    events_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix="sto15-",
            suffix=".jsonl",
            mode="w",
            delete=False,
            dir=os.getenv("BIG_SCRATCH") or None,
        ) as fh:
            for ev in events:
                fh.write(canonical(ev) + "\n")
            events_path = fh.name
    except OSError:
        if failed == 0:
            unrun_events += 1

    final_status = "failed" if failed > 0 else ("did-not-run" if unrun_events > 0 else "passed")
    print(json.dumps({
        "run": run_id,
        "status": final_status,
        "evidence_class": "Simulated",
        "cases_total": len(events),
        "cases_passed": sum(1 for e in events if e["status"] == "passed" and not e["leaked_canary"]),
        "cases_failed": failed,
        "cases_unrun": unrun_events,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
    }, indent=2, sort_keys=True))
    return 1 if failed > 0 else (2 if unrun_events > 0 else 0)


class Sto15UnitTests(unittest.TestCase):
    def test_strict_payload_json_canary_and_unavailable_binary(self) -> None:
        good = {
            "suite": "sto15",
            "fos_peeo": True,
            "fos_k44g": True,
            "esp_crash_cuts": 4,
            "secondary_formats_verified": 3,
            "all_passed": True,
        }
        self.assertTrue(validate_sto15_payload(good))
        for bad in (
            dict(good, esp_crash_cuts=3),
            dict(good, esp_crash_cuts=4.0),
            dict(good, secondary_formats_verified=2),
            dict(good, suite="other"),
            dict(good, fos_peeo="true"),
        ):
            self.assertFalse(validate_sto15_payload(bad), bad)
        with self.assertRaises(ValueError):
            _strict_json_loads('{"suite": "sto15", "suite": "sto15"}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"esp_crash_cuts": NaN}')
        canary = "CANARY_STO15_UNIT01"
        esc = json.dumps({"note": canary}).replace(canary, r"\u0043" + canary[1:])
        self.assertTrue(_contains_canary(_strict_json_loads(esc), canary))
        with tempfile.TemporaryDirectory(prefix="fos-sto15-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            non_exec = Path(tmp) / "noexec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            ev, dig = run_attempt(non_exec, "run-u", "attempt-1", canary)
            self.assertIsNone(dig)
            self.assertEqual(ev["status"], "did-not-run")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STO.15 G3 Additional Formats E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled ffsd binary")
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit controls")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sto15UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    return run_harness(Path(args.bin))


if __name__ == "__main__":
    sys.exit(main())
