#!/usr/bin/env python3
"""REL.06 G2 (fos-se6vq: fos-644h7, fos-qzqix, fos-9ocx0) Local Crash Reporting E2E harness.

Invocation:
  python3 -IB scripts/test_rel06_e2e.py --bin <path-to-hosted-plane>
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


def _scratch_dir() -> str | None:
    return os.getenv("BIG_SCRATCH") or None


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def parse_json_object(raw: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _eq_int(value: Any, expected: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value == expected


def _decode_partial(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def validate_rel06_payload(payload: dict[str, Any] | None) -> str | None:
    nested = payload.get("nested_harvest") if isinstance(payload, dict) else None
    if (
        payload is None
        or payload.get("embedding") != "Hosted"
        or payload.get("all_passed") is not True
        or payload.get("fos_644h7") is not True
        or payload.get("fos_qzqix") is not True
        or not _eq_int(payload.get("egress_bytes"), 0)
        or not _eq_int(payload.get("harvested_count"), 1)
        or not isinstance(nested, dict)
        or nested.get("nested_fault_metadata_only") is not True
        or nested.get("symbolized_frames") != []
        or nested.get("private_payload") != ""
    ):
        return "rel06 crash clearance, harvest, or zero-egress assertion failed"
    return None


def run_attempt(bin_path: Path, run_id: str, attempt: int, canary: str) -> tuple[dict[str, Any], str]:
    with tempfile.TemporaryDirectory(prefix=f"rel06-a{attempt}-", dir=_scratch_dir()) as td:
        env = os.environ.copy()
        env["FOS_REL06_CANARY"] = canary
        t0 = time.monotonic()
        returncode = -1
        raw_out = ""
        raw_err = ""
        exec_error: str | None = None
        try:
            proc = subprocess.run(
                [str(bin_path), "rel06", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            returncode = proc.returncode
            raw_out = proc.stdout.decode("utf-8", "replace")
            raw_err = proc.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired as exc:
            raw_out = _decode_partial(exc.stdout)
            raw_err = _decode_partial(exc.stderr)
            exec_error = f"timeout after {exc.timeout}s"
        except OSError as exc:
            exec_error = f"oserror: {exc}"
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = canary in raw_out or canary in raw_err
        payload = None if (leaked or exec_error is not None) else parse_json_object(raw_out)

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif exec_error is not None:
            divergence = exec_error
        elif returncode != 0:
            divergence = f"exit expected 0, observed {returncode}: {raw_err.strip()}"
        else:
            divergence = validate_rel06_payload(payload)

        if leaked or payload is None:
            dig = "invalid"
        else:
            norm = {k: v for k, v in payload.items() if k not in ("attempt", "run")}
            dig = hashlib.sha256(canonical(norm).encode("utf-8")).hexdigest()[:16]
        return {
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "rel06-integrated",
            "evidence_class": "Hosted",
            "expected": {"exit": 0, "all_passed": True, "egress_bytes": 0},
            "observed": {"exit": returncode, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "hosted-plane rel06 --profile <dir>",
        }, dig


class Rel06UnitTests(unittest.TestCase):
    def _valid_payload(self) -> dict[str, Any]:
        return {
            "run": "rel06-test",
            "attempt": 1,
            "embedding": "Hosted",
            "fos_644h7": True,
            "fos_qzqix": True,
            "nested_harvest": {
                "crash_id": "crash-core-nested",
                "nested_fault_metadata_only": True,
                "symbolized_frames": [],
                "private_payload": "",
            },
            "egress_bytes": 0,
            "harvested_count": 1,
            "all_passed": True,
        }

    def test_valid_payload_passes(self) -> None:
        self.assertIsNone(validate_rel06_payload(self._valid_payload()))

    def test_planted_type_and_schema_bypasses_fail(self) -> None:
        for field, value in (
            ("egress_bytes", False),
            ("egress_bytes", 0.0),
            ("harvested_count", True),
            ("harvested_count", 1.0),
            ("harvested_count", 0),
            ("embedding", "Simulated"),
            ("fos_644h7", "true"),
            ("fos_qzqix", 1),
        ):
            bad = self._valid_payload()
            bad[field] = value
            self.assertIsNotNone(validate_rel06_payload(bad))

        for nested_field, value in (
            ("nested_fault_metadata_only", "true"),
            ("symbolized_frames", ["leaked::frame"]),
            ("private_payload", "leaked"),
        ):
            bad = self._valid_payload()
            bad["nested_harvest"][nested_field] = value
            self.assertIsNotNone(validate_rel06_payload(bad))

    def test_duplicate_keys_and_nan_rejected(self) -> None:
        self.assertIsNone(parse_json_object('{"egress_bytes":0,"egress_bytes":5}'))
        self.assertIsNone(parse_json_object('{"egress_bytes": NaN}'))
        self.assertIsNone(parse_json_object('{"egress_bytes": Infinity}'))
        self.assertIsNone(parse_json_object('["not-a-dict"]'))

    def test_missing_bin_and_oserror_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rel06-unit-", dir=_scratch_dir()) as td:
            missing = Path(td) / "missing-hosted-plane"
            self.assertEqual(main(["--bin", str(missing)]), 2)
            ev, _ = run_attempt(missing, "rel06-unit", 1, "CANARY_TEST")
            self.assertIsNotNone(ev["first_divergence"])
            self.assertIn("oserror:", ev["first_divergence"])
            self.assertFalse(ev["leaked_canary"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REL.06 G2 Local Crash Reporting E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled hosted-plane binary")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel06UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if not args.bin:
        parser.error("the following arguments are required: --bin")
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN"}, indent=2))
        return 2

    run_id = f"rel06-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL06_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, 1, canary)
    ev2, dig2 = run_attempt(bin_path, run_id, 2, canary)
    events = [ev1, ev2]
    failed_events = sum(1 for e in events if e["first_divergence"] is not None)
    deterministic = dig1 == dig2 and failed_events == 0
    failed = failed_events + (0 if dig1 == dig2 else 1)

    with tempfile.NamedTemporaryFile(
        prefix="rel06-",
        suffix=".jsonl",
        mode="w",
        encoding="utf-8",
        dir=_scratch_dir(),
        delete=False,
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
