#!/usr/bin/env python3
"""REL.05 G2 (fos-v8ia7: fos-3yqs, fos-bmkt, fos-znsu)
`fos doctor` Read-Only Diagnosis E2E verification harness.

Drives the compiled `hosted-plane rel05` binary across two clean isolated
profiles, checking zero writes on healthy and damaged fixtures, detection of
seeded faults + missing repair prerequisites, canary redaction, and deterministic
JSON equivalence across attempts.

Invocation:
  python3 -IB scripts/test_rel05_e2e.py --bin <path-to-hosted-plane>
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


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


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


def validate_rel05_payload(payload: dict[str, Any] | None) -> str | None:
    if (
        payload is None
        or payload.get("suite") != "rel05"
        or payload.get("evidence_class") != "Hosted"
        or payload.get("qualifies_g3_fix") is not False
        or payload.get("all_passed") is not True
        or payload.get("fos_3yqs") is not True
        or payload.get("fos_bmkt") is not True
        or payload.get("missing_profile_did_not_run") is not True
        or not (_is_exact_int(payload.get("healthy_reads")) and payload["healthy_reads"] > 0)
        or not _eq_int(payload.get("healthy_writes"), 0)
        or not _eq_int(payload.get("damaged_writes"), 0)
        or not isinstance(payload.get("damaged_tree_digest"), str)
        or not payload["damaged_tree_digest"]
    ):
        return "rel05 zero-write or fault diagnosis assertion failed"
    return None


def run_attempt(bin_path: Path, run_id: str, attempt: int, canary: str) -> tuple[dict[str, Any], str]:
    with tempfile.TemporaryDirectory(prefix=f"rel05-a{attempt}-", dir=_scratch_dir()) as td:
        env = os.environ.copy()
        env["FOS_REL05_CANARY"] = canary
        t0 = time.monotonic()
        returncode = -1
        raw_out = ""
        raw_err = ""
        exec_error: str | None = None
        try:
            proc = subprocess.run(
                [str(bin_path), "rel05", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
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
            divergence = "canary leaked in output"
        elif exec_error is not None:
            divergence = exec_error
        elif returncode != 0:
            divergence = f"exit expected 0, observed {returncode}: {raw_err.strip()}"
        else:
            divergence = validate_rel05_payload(payload)

        if leaked or payload is None:
            dig = "invalid"
        else:
            norm = {k: v for k, v in payload.items() if k not in ("attempt", "run")}
            dig = hashlib.sha256(canonical(norm).encode("utf-8")).hexdigest()[:16]
        event = {
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "rel05-integrated",
            "evidence_class": "Hosted",
            "qualifies_g3_fix": False,
            "expected": {"exit": 0, "all_passed": True, "writes": 0},
            "observed": {"exit": returncode, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "hosted-plane rel05 --profile <dir>",
        }
        return event, dig


class Rel05UnitTests(unittest.TestCase):
    def _valid_payload(self) -> dict[str, Any]:
        return {
            "suite": "rel05",
            "run": "rel05-test",
            "attempt": 1,
            "evidence_class": "Hosted",
            "qualifies_g3_fix": False,
            "fos_3yqs": True,
            "fos_bmkt": True,
            "missing_profile_did_not_run": True,
            "healthy_reads": 12,
            "healthy_writes": 0,
            "damaged_writes": 0,
            "damaged_tree_digest": "a" * 64,
            "all_passed": True,
        }

    def test_valid_payload_passes(self) -> None:
        self.assertIsNone(validate_rel05_payload(self._valid_payload()))

    def test_planted_float_bool_and_schema_bypasses_fail(self) -> None:
        for field, value in (
            ("healthy_writes", 0.0),
            ("healthy_writes", False),
            ("damaged_writes", 0.0),
            ("damaged_writes", False),
            ("healthy_reads", True),
            ("healthy_reads", 0),
            ("healthy_reads", 12.0),
            ("qualifies_g3_fix", True),
            ("missing_profile_did_not_run", "true"),
            ("damaged_tree_digest", ""),
            ("suite", "rel06"),
        ):
            bad = self._valid_payload()
            bad[field] = value
            self.assertIsNotNone(validate_rel05_payload(bad))

    def test_duplicate_json_keys_and_nan_rejected(self) -> None:
        self.assertIsNone(parse_json_object('{"all_passed":true,"all_passed":false}'))
        self.assertIsNone(parse_json_object('{"healthy_writes": NaN}'))
        self.assertIsNone(parse_json_object('{"healthy_writes": Infinity}'))
        self.assertIsNone(parse_json_object('["not-a-dict"]'))

    def test_missing_bin_and_oserror_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rel05-unit-", dir=_scratch_dir()) as td:
            missing = Path(td) / "missing-hosted-plane"
            self.assertEqual(main(["--bin", str(missing)]), 2)
            ev, _ = run_attempt(missing, "rel05-unit", 1, "CANARY_TEST")
            self.assertIsNotNone(ev["first_divergence"])
            self.assertIn("oserror:", ev["first_divergence"])
            self.assertFalse(ev["leaked_canary"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REL.05 G2 Read-Only Doctor E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled hosted-plane binary")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel05UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if not args.bin:
        parser.error("the following arguments are required: --bin")
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({
            "status": "did-not-run",
            "code": "MISSING_HOSTED_PLANE_BIN",
            "path": str(bin_path),
            "evidence_class": "Hosted",
        }, indent=2, sort_keys=True))
        return 2

    run_id = f"rel05-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL05_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, 1, canary)
    ev2, dig2 = run_attempt(bin_path, run_id, 2, canary)
    events = [ev1, ev2]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    deterministic = dig1 == dig2 and failed == 0
    if dig1 != dig2:
        failed += 1

    with tempfile.NamedTemporaryFile(
        prefix="rel05-",
        suffix=".jsonl",
        mode="w",
        encoding="utf-8",
        dir=_scratch_dir(),
        delete=False,
    ) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    summary = {
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Hosted",
        "qualifies_g3_fix": False,
        "cases_total": len(events),
        "cases_passed": sum(1 for e in events if e["first_divergence"] is None),
        "cases_failed": failed,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
