#!/usr/bin/env python3
"""STO.07 G2 (fos-h6yqt: fos-926s, fos-du26, fos-jzeq) Change Notification E2E harness.

Drives the compiled `ffsd sto07` binary across two clean deterministic attempts
and checks exact JSON parity, zero overflow on `PL-build`, canary redaction, and
an invalid-subcommand negative control.

Invocation:
  python3 -IB scripts/test_sto07_e2e.py --bin <path-to-ffsd>
  python3 -IB scripts/test_sto07_e2e.py --unit [-v]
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


def validate_sto07_payload(payload: Any) -> bool:
    return (
        isinstance(payload, dict)
        and payload.get("suite") == "sto07"
        and payload.get("all_passed") is True
        and payload.get("fos_926s") is True
        and payload.get("fos_du26") is True
        and payload.get("fos_jzeq") is True
        and type(payload.get("pl_build_overflows")) is int
        and payload["pl_build_overflows"] == 0
        and type(payload.get("pl_build_events")) is int
        and payload["pl_build_events"] >= 1100
        and type(payload.get("live_files")) is int
        and payload["live_files"] > 0
    )


def run_attempt(bin_path: Path, run_id: str, attempt: str, canary: str) -> tuple[list[dict[str, Any]], str | None]:
    cases = (("sto07-integrated", ["sto07"], 0), ("unknown-cmd-control", ["sto07-bad"], 2))
    events: list[dict[str, Any]] = []
    digests: list[str] = []
    attempt_ok = True
    for step, (case_id, args, exp_rc) in enumerate(cases, start=1):
        env = os.environ.copy()
        env["FOS_STO07_CANARY"] = canary
        t0 = time.monotonic()
        status = "passed"
        divergence: str | None = None
        leaked = False
        obs_rc: int | None = None
        payload: dict[str, Any] | None = None
        raw_err = b""
        try:
            proc = subprocess.run([str(bin_path), *args], capture_output=True, env=env, check=False, timeout=30)
            obs_rc = proc.returncode
            raw_err = proc.stderr
            leaked = bool(canary and (canary.encode() in proc.stdout or canary.encode() in proc.stderr))
            if not leaked and exp_rc == 0:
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
            elif obs_rc != exp_rc:
                status = "failed"
                divergence = f"exit expected {exp_rc}, observed {obs_rc}"
            elif exp_rc == 0 and not validate_sto07_payload(payload):
                status = "failed"
                divergence = "sto07 invariant assertion failed"

        if status != "passed":
            attempt_ok = False
        dig = hashlib.sha256(
            canonical(payload).encode("utf-8") if payload is not None else (b"" if leaked else raw_err)
        ).hexdigest()[:16]
        digests.append(f"{case_id}:{dig}")
        events.append({
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "status": status,
            "evidence_class": "Simulated",
            "expected": {"exit": exp_rc},
            "observed": {"exit": obs_rc, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "ffsd " + " ".join(args),
        })
    return events, (hashlib.sha256("|".join(digests).encode("utf-8")).hexdigest() if attempt_ok else None)


def run_harness(bin_path: Path) -> int:
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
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
    failed_events = sum(1 for e in all_events if e["status"] == "failed" or e["leaked_canary"])
    unrun_events = sum(1 for e in all_events if e["status"] == "did-not-run" and not e["leaked_canary"])
    deterministic = dig1 is not None and dig2 is not None and dig1 == dig2
    failed = failed_events + (0 if (deterministic or unrun_events > 0) else 1)

    events_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix="sto07-",
            suffix=".jsonl",
            mode="w",
            delete=False,
            dir=os.getenv("BIG_SCRATCH") or None,
        ) as fh:
            for ev in all_events:
                fh.write(canonical(ev) + "\n")
            events_path = fh.name
    except OSError:
        if failed == 0:
            unrun_events += 1

    final_status = "failed" if failed > 0 else ("did-not-run" if unrun_events > 0 else "passed")
    summary = {
        "run": run_id,
        "status": final_status,
        "evidence_class": "Simulated",
        "cases_total": len(all_events),
        "cases_passed": sum(1 for e in all_events if e["status"] == "passed" and not e["leaked_canary"]),
        "cases_failed": failed,
        "cases_unrun": unrun_events,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if failed > 0 else (2 if unrun_events > 0 else 0)


class Sto07UnitTests(unittest.TestCase):
    def test_strict_payload_json_canary_and_unavailable_binary(self) -> None:
        good = {
            "suite": "sto07",
            "fos_926s": True,
            "fos_du26": True,
            "fos_jzeq": True,
            "pl_build_events": 1150,
            "pl_build_overflows": 0,
            "live_files": 240,
            "all_passed": True,
        }
        self.assertTrue(validate_sto07_payload(good))
        for bad in (
            dict(good, pl_build_overflows=False),
            dict(good, pl_build_events=1099),
            dict(good, pl_build_events=True),
            dict(good, live_files=0),
            dict(good, suite="other"),
            dict(good, fos_jzeq="true"),
        ):
            self.assertFalse(validate_sto07_payload(bad), bad)
        with self.assertRaises(ValueError):
            _strict_json_loads('{"suite": "sto07", "suite": "sto07"}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"pl_build_events": NaN}')
        canary = "CANARY_STO07_UNIT01"
        esc = json.dumps({"note": canary}).replace(canary, r"\u0043" + canary[1:])
        self.assertTrue(_contains_canary(_strict_json_loads(esc), canary))
        with tempfile.TemporaryDirectory(prefix="fos-sto07-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            non_exec = Path(tmp) / "noexec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            evs, dig = run_attempt(non_exec, "run-u", "attempt-1", canary)
            self.assertIsNone(dig)
            self.assertTrue(all(e["status"] == "did-not-run" for e in evs))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STO.07 G2 Change Notification E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled ffsd binary")
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit controls")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sto07UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    return run_harness(Path(args.bin))


if __name__ == "__main__":
    sys.exit(main())
