#!/usr/bin/env python3
"""STA.09 G3 (fos-nw1th: fos-f2qz, fos-pe87, fos-07es) System Graph Views E2E harness.

Invocation:
  python3 -IB scripts/test_sta09_e2e.py --bin <path-to-hosted-plane>
  python3 -IB scripts/test_sta09_e2e.py --unit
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


def _is_nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _is_pos_int(val: Any) -> bool:
    return type(val) is int and val > 0


def validate_sta09_payload(payload: Any, run_id: str, attempt: int) -> tuple[bool, str | None]:
    if not isinstance(payload, dict):
        return False, "invalid JSON object payload"
    if payload.get("run") != run_id:
        return False, "sta09 run mismatch"
    if type(payload.get("attempt")) is not int or payload.get("attempt") != attempt:
        return False, "sta09 attempt mismatch"
    if payload.get("embedding") != "Hosted":
        return False, "sta09 embedding mismatch"
    if (
        payload.get("all_passed") is not True
        or payload.get("fos_f2qz") is not True
        or payload.get("fos_pe87") is not True
    ):
        return False, "sta09 scoped graph traversal or non-interference assertion failed"
    if not _is_nonempty_str(payload.get("visible_digest")):
        return False, "sta09 missing or empty visible_digest"
    if not _is_pos_int(payload.get("fuel_units")):
        return False, "sta09 invalid fuel_units"
    return True, None


def run_attempt(
    bin_path: Path, run_id: str, attempt: int, canary: str
) -> tuple[dict[str, Any], str | None, bool]:
    scratch_dir = os.getenv("BIG_SCRATCH") or None
    with tempfile.TemporaryDirectory(prefix=f"sta09-a{attempt}-", dir=scratch_dir) as td:
        env = os.environ.copy()
        env["FOS_STA09_CANARY"] = canary
        t0 = time.monotonic()
        rc: int | None = None
        unavailable = False
        try:
            proc = subprocess.run(
                [str(bin_path), "sta09", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            rc = proc.returncode
            raw_out = _decode_stream(proc.stdout)
            raw_err = _decode_stream(proc.stderr)
        except subprocess.TimeoutExpired as exc:
            raw_out = _decode_stream(exc.stdout)
            raw_err = _decode_stream(exc.stderr)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = bool(canary and (canary in raw_out or canary in raw_err))
            return {
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": attempt,
                "case": "sta09-integrated",
                "evidence_class": "Hosted",
                "expected": {"exit": 0, "all_passed": True},
                "observed": {"exit": None, "digest": None},
                "leaked_canary": leaked,
                "first_divergence": "canary leaked before timeout" if leaked else "subprocess timeout",
                "elapsed_ms": elapsed_ms,
                "replay_cmd": "hosted-plane sta09 --profile <dir>",
            }, None, False
        except OSError as exc:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            unavailable = True
            return {
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": attempt,
                "case": "sta09-integrated",
                "evidence_class": "Hosted",
                "expected": {"exit": 0, "all_passed": True},
                "observed": {"exit": None, "digest": None},
                "leaked_canary": False,
                "first_divergence": f"binary unavailable: {type(exc).__name__}",
                "elapsed_ms": elapsed_ms,
                "replay_cmd": "hosted-plane sta09 --profile <dir>",
            }, None, unavailable

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = bool(canary and (canary in raw_out or canary in raw_err))
        payload: dict[str, Any] | None = None
        parse_err: str | None = None
        try:
            parsed = _strict_json_loads(raw_out)
            if isinstance(parsed, dict):
                payload = parsed
            else:
                parse_err = "JSON payload is not an object"
        except ValueError as exc:
            parse_err = str(exc)

        if payload is not None and _contains_canary(payload, canary):
            leaked = True

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked in subprocess output"
        elif rc != 0:
            err_msg = "REDACTED" if (canary and canary in raw_err) else raw_err.strip()[:200]
            divergence = f"exit expected 0, observed {rc}: {err_msg}"
        elif raw_err.strip():
            divergence = f"unexpected stderr: {raw_err.strip()[:200]}"
        elif payload is None:
            divergence = f"invalid JSON payload: {parse_err}"
        else:
            ok, reason = validate_sta09_payload(payload, run_id, attempt)
            if not ok:
                divergence = reason

        dig: str | None = None
        if divergence is None and payload is not None:
            norm = {k: v for k, v in payload.items() if k not in ("attempt", "run")}
            dig = hashlib.sha256(canonical(norm).encode("utf-8")).hexdigest()[:16]

        return {
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "sta09-integrated",
            "evidence_class": "Hosted",
            "expected": {"exit": 0, "all_passed": True},
            "observed": {"exit": rc, "digest": dig},
            "leaked_canary": leaked,
            "first_divergence": divergence,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "hosted-plane sta09 --profile <dir>",
        }, dig, False


class Sta09UnitTests(unittest.TestCase):
    def _valid_payload(self, run_id: str = "sta09-test", attempt: int = 1) -> dict[str, Any]:
        return {
            "run": run_id,
            "attempt": attempt,
            "embedding": "Hosted",
            "fos_f2qz": True,
            "fos_pe87": True,
            "visible_digest": "a" * 64,
            "fuel_units": 42,
            "all_passed": True,
        }

    def test_valid_and_planted_negative_payloads(self) -> None:
        ok, err = validate_sta09_payload(self._valid_payload(), "sta09-test", 1)
        self.assertTrue(ok, err)

        for field, bad_val in (
            ("all_passed", "true"),
            ("fos_f2qz", 1),
            ("fos_pe87", False),
            ("embedding", "Simulated"),
            ("visible_digest", ""),
            ("fuel_units", True),
            ("fuel_units", 0),
            ("attempt", True),
            ("run", "other"),
        ):
            bad = self._valid_payload()
            bad[field] = bad_val
            ok_b, _ = validate_sta09_payload(bad, "sta09-test", 1)
            self.assertFalse(ok_b, f"expected rejection for {field}={bad_val!r}")

    def test_strict_json_and_canary_and_missing_binary_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            _strict_json_loads('{"all_passed": true, "all_passed": false}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"fuel_units": NaN}')
        self.assertTrue(_contains_canary({"nested": ["CANARY_X"]}, "CANARY_X"))

        # Planted negative: two failing attempts must NOT report deterministic=True!
        scratch_dir = os.getenv("BIG_SCRATCH") or None
        with tempfile.TemporaryDirectory(prefix="sta09-unit-", dir=scratch_dir) as td:
            fake = Path(td) / "fail_bin.py"
            fake.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n", encoding="utf-8")
            fake.chmod(0o755)
            ev1, dig1, _ = run_attempt(fake, "sta09-r", 1, "CANARY_1")
            ev2, dig2, _ = run_attempt(fake, "sta09-r", 2, "CANARY_1")
            self.assertIsNone(dig1)
            self.assertIsNone(dig2)
            self.assertFalse(dig1 is not None and dig1 == dig2)
            self.assertIsNotNone(ev1["first_divergence"])
            self.assertIsNotNone(ev2["first_divergence"])

            # Planted negative: JSON-escaped canary leak must fail closed!
            leaky = Path(td) / "leak_bin.py"
            leaky.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "c = os.environ['FOS_STA09_CANARY']\n"
                "esc = '\\\\u%04x' % ord(c[0]) + c[1:]\n"
                "run_id = sys.argv[sys.argv.index('--run') + 1]\n"
                "att = int(sys.argv[sys.argv.index('--attempt') + 1])\n"
                "raw = json.dumps({'run': run_id, 'attempt': att, 'embedding': 'Hosted', "
                "'fos_f2qz': True, 'fos_pe87': True, 'visible_digest': 'PLACE', 'fuel_units': 5, 'all_passed': True})\n"
                "print(raw.replace('PLACE', esc))\n",
                encoding="utf-8",
            )
            leaky.chmod(0o755)
            ev_l, dig_l, _ = run_attempt(leaky, "sta09-r", 1, "CANARY_ESC")
            self.assertTrue(ev_l["leaked_canary"])
            self.assertIsNone(dig_l)
            self.assertIn("canary", ev_l["first_divergence"])

            # Non-executable binary -> exit 2 did-not-run
            nonexec = Path(td) / "noexec"
            nonexec.write_text("x", encoding="utf-8")
            nonexec.chmod(0o644)
            self.assertEqual(main(["--bin", str(nonexec)]), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STA.09 G3 System Graph Views E2E harness")
    parser.add_argument("--bin", help="Path to compiled hosted-plane binary")
    parser.add_argument("--unit", action="store_true", help="Run offline positive and negative unit controls")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sta09UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1

    if not args.bin:
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN"}, indent=2))
        return 2

    bin_path = Path(args.bin)
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN"}, indent=2))
        return 2

    run_id = f"sta09-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA09_{uuid.uuid4().hex[:10]}"
    ev1, dig1, unavail1 = run_attempt(bin_path, run_id, 1, canary)
    ev2, dig2, unavail2 = run_attempt(bin_path, run_id, 2, canary)
    events = [ev1, ev2]
    if unavail1 or unavail2:
        print(json.dumps({"run": run_id, "status": "did-not-run", "code": "HOSTED_PLANE_UNAVAILABLE"}, indent=2))
        return 2

    deterministic = dig1 is not None and dig2 is not None and dig1 == dig2
    failed = sum(1 for e in events if e["first_divergence"] is not None) + (0 if deterministic else 1)

    scratch_dir = os.getenv("BIG_SCRATCH") or None
    with tempfile.NamedTemporaryFile(
        prefix="sta09-", suffix=".jsonl", mode="w", encoding="utf-8", dir=scratch_dir, delete=False
    ) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    print(
        json.dumps(
            {
                "run": run_id,
                "status": "passed" if failed == 0 else "failed",
                "evidence_class": "Hosted",
                "cases_total": len(events),
                "cases_passed": sum(1 for e in events if e["first_divergence"] is None),
                "cases_failed": failed,
                "deterministic": deterministic,
                "attempt_digest": dig1,
                "events_path": events_path,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
