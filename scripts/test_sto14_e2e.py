#!/usr/bin/env python3
"""STO.14 G2 (`fos-50rjk`: `fos-isds`, `fos-ynad`, `fos-ae5k`) two-attempt E2E harness.

Invocation:
  python3 -IB scripts/test_sto14_e2e.py --bin <path-to-ffsd>
  python3 -IB scripts/test_sto14_e2e.py --unit [-v]
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

BLAKE3_DIGEST_RE = re.compile(r"^blake3:[0-9a-f]{64}$")
ZERO_BLAKE3_DIGEST = "blake3:" + "0" * 64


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


def _is_blake3_digest(val: Any) -> bool:
    return isinstance(val, str) and bool(BLAKE3_DIGEST_RE.fullmatch(val)) and val != ZERO_BLAKE3_DIGEST


def validate_sto14_output(
    rc: int | None,
    out: str,
    *,
    canary: str,
    raw_leaked: bool = False,
    launch_err: str | None = None,
) -> tuple[str, str, bool, str | None, str | None]:
    if raw_leaked:
        return "failed", "canary leaked", True, None, None
    if launch_err is not None:
        if launch_err.startswith("unavailable:"):
            return "did-not-run", launch_err, False, None, None
        return "failed", launch_err, False, None, None
    if rc != 0:
        return "failed", f"rc={rc}", False, None, None
    try:
        parsed = _strict_json_loads(out)
    except (ValueError, RecursionError) as exc:
        return "failed", f"malformed JSON: {type(exc).__name__}", False, None, None
    if _contains_canary(parsed, canary):
        return "failed", "canary leaked", True, None, None
    if not isinstance(parsed, dict):
        return "failed", f"non-object JSON payload: {type(parsed).__name__}", False, None, None
    if parsed.get("target") != "ffsd/sto14":
        return "failed", "unexpected target", False, None, None
    if not (
        parsed.get("all_passed") is True
        and parsed.get("fos_isds") is True
        and parsed.get("fos_ynad") is True
        and parsed.get("fos_ae5k") is True
    ):
        return "failed", "unit failure", False, None, None
    digest = parsed.get("fixture_digest")
    if not _is_blake3_digest(digest):
        return "failed", "invalid fixture_digest", False, None, None
    return "passed", "ok", False, digest, json.dumps(parsed, sort_keys=True, allow_nan=False)


def run_harness(bin_path: Path) -> int:
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(json.dumps({"status": "did-not-run", "reason": f"missing or non-executable binary {bin_path}"}))
        return 2

    run_id = f"sto14-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STO14_{uuid.uuid4().hex[:10]}"
    events = []
    digests: list[str] = []
    canon_payloads: list[str] = []
    failed = False
    unrun = False

    for attempt_idx in (1, 2):
        env = os.environ.copy()
        env["FOS_STO14_CANARY"] = canary
        t0 = time.monotonic()
        rc: int | None = None
        out = ""
        raw_leaked = False
        launch_err: str | None = None
        try:
            proc = subprocess.run(
                [str(bin_path), "sto14"],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            rc = proc.returncode
            out = proc.stdout.decode("utf-8", errors="replace")
            err = proc.stderr.decode("utf-8", errors="replace")
            raw_leaked = bool(canary and (canary in out or canary in err))
        except subprocess.TimeoutExpired as exc:
            out_s = _decode_stream(exc.stdout)
            err_s = _decode_stream(exc.stderr)
            raw_leaked = bool(canary and (canary in out_s or canary in err_s))
            rc = 124
            launch_err = "subject timed out"
        except OSError as exc:
            launch_err = f"unavailable:{type(exc).__name__}"
        ms = int((time.monotonic() - t0) * 1000)
        status, detail, leaked, digest, canon = validate_sto14_output(
            rc, out, canary=canary, raw_leaked=raw_leaked, launch_err=launch_err
        )
        if status == "passed" and digest is not None and canon is not None:
            digests.append(digest)
            canon_payloads.append(canon)
        elif status == "did-not-run":
            unrun = True
        else:
            failed = True
        events.append(
            {
                "run": run_id,
                "attempt": f"attempt-{attempt_idx}",
                "step": attempt_idx,
                "case": "fos-ae5k-sto14-integrated-fenced-leases",
                "status": status,
                "detail": detail,
                "elapsed_ms": ms,
                "leaked_canary": leaked,
                "fixture_digest": None if leaked else digest,
                "evidence_class": "Simulated",
                "replay_cmd": f"{bin_path} sto14",
            }
        )

    det_ok = (
        len(digests) == 2
        and digests[0] == digests[1]
        and len(canon_payloads) == 2
        and canon_payloads[0] == canon_payloads[1]
    )
    if not det_ok and not unrun:
        failed = True

    final_status = "failed" if failed else ("did-not-run" if unrun else "passed")
    print(
        json.dumps(
            {
                "run": run_id,
                "status": final_status,
                "evidence_class": "Simulated",
                "attempts": 2,
                "deterministic_digests_match": det_ok,
                "events": events,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if failed else (2 if unrun else 0)


class Sto14UnitTests(unittest.TestCase):
    def test_strict_json_blake3_canary_and_unavailable_controls(self) -> None:
        canary = "CANARY_STO14_UNIT01"
        good = {
            "target": "ffsd/sto14",
            "embedding": "Simulated",
            "fos_isds": True,
            "fos_ynad": True,
            "fos_ae5k": True,
            "fixture_digest": "blake3:" + "d" * 64,
            "all_passed": True,
        }
        self.assertEqual(
            validate_sto14_output(0, json.dumps(good), canary=canary)[:4],
            ("passed", "ok", False, "blake3:" + "d" * 64),
        )
        for bad in (
            dict(good, fixture_digest=ZERO_BLAKE3_DIGEST),
            dict(good, fixture_digest="plain"),
            dict(good, target="wrong"),
            dict(good, fos_isds="true"),
        ):
            self.assertEqual(validate_sto14_output(0, json.dumps(bad), canary=canary)[0], "failed")
        dup = json.dumps(good)[:-1] + ', "all_passed": true}'
        self.assertEqual(validate_sto14_output(0, dup, canary=canary)[0], "failed")
        esc = json.dumps(dict(good, note=canary)).replace(canary, r"\u0043" + canary[1:])
        self.assertEqual(validate_sto14_output(0, esc, canary=canary)[:4], ("failed", "canary leaked", True, None))
        with tempfile.TemporaryDirectory(prefix="fos-sto14-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            non_exec = Path(tmp) / "noexec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            import contextlib
            import io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(run_harness(non_exec), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STO.14 G2 Path Leases with Fencing E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled ffsd binary")
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit controls")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sto14UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    return run_harness(Path(args.bin).resolve())


if __name__ == "__main__":
    sys.exit(main())
