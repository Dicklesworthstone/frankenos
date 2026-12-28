#!/usr/bin/env python3
"""STA.07 G2 (fos-qbvtt: fos-vezt, fos-ckj7, fos-a2p2) integrated E2E harness.

Runs `hosted-plane sta07` across two independent clean isolated profiles, verifying:
- exact-predecessor authority-head CAS race refusal & one-way generated views (fos-vezt),
- early-boot shared config freeze & guarded trial revert retaining spent authority (fos-ckj7),
- deterministic authority-head & generated-view digests across independent attempts,
- zero canary leakage into stdout/stderr.
"""

from __future__ import annotations

import argparse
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


def _loads_strict(text: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def validate_attempt_payload(
    raw_stdout: bytes,
    *,
    expected_run: str,
    expected_attempt: int,
) -> tuple[bool, dict[str, Any] | None, str]:
    try:
        parsed = _loads_strict(raw_stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        return False, None, f"invalid JSON: {exc}"
    if not isinstance(parsed, dict):
        return False, None, "expected JSON object"
    head = parsed.get("final_authority_head")
    vdig = parsed.get("views_digest")
    final_rev = parsed.get("final_revision")
    spent = parsed.get("spent_authority_units")
    if (
        parsed.get("target") != "hosted-plane/sta07"
        or parsed.get("embedding") != "Hosted"
        or parsed.get("run_id") != expected_run
        or type(parsed.get("attempt")) is not int
        or parsed.get("attempt") != expected_attempt
    ):
        return False, parsed, "producer identity or attempt mismatch"
    if not (
        parsed.get("all_passed") is True
        and parsed.get("fos_vezt") is True
        and parsed.get("fos_ckj7") is True
        and type(final_rev) is int
        and final_rev > 0
        and type(spent) is int
        and spent >= 5
        and isinstance(head, str)
        and head.strip()
        and isinstance(vdig, str)
        and vdig.strip()
    ):
        return False, parsed, "one or more STA.07 controls failed"
    return True, parsed, "ok"


def run_e2e(bin_path: Path) -> int:
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN", "bin": str(bin_path)}))
        return 2

    run_id = f"sta07-{uuid.uuid4().hex[:10]}"
    canary = f"STA07_CANARY_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    heads: list[str] = []
    view_digests: list[str] = []
    had_infra_error = False
    had_hard_failure = False

    with tempfile.TemporaryDirectory(prefix="fos-sta07-e2e-", dir=os.getenv("BIG_SCRATCH") or None) as tmpdir:
        for attempt in (1, 2):
            profile = Path(tmpdir) / f"attempt-{attempt}"
            profile.mkdir(parents=True, exist_ok=True)
            env = os.environ.copy()
            env["FOS_STA07_CANARY"] = canary
            t0 = time.monotonic()
            payload: dict[str, Any] | None = None
            leaked = False
            ok = False
            status = "failed"
            detail = "ok"
            try:
                proc = subprocess.run(
                    [str(bin_path.resolve()), "sta07", "--profile", str(profile), "--run", "sta07-det", "--attempt", str(attempt)],
                    capture_output=True,
                    env=env,
                    check=False,
                    timeout=30,
                )
            except subprocess.TimeoutExpired as exc:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                raw_out = exc.stdout or b""
                raw_err = exc.stderr or b""
                out_b = raw_out.encode("utf-8", errors="replace") if isinstance(raw_out, str) else raw_out
                err_b = raw_err.encode("utf-8", errors="replace") if isinstance(raw_err, str) else raw_err
                leaked = canary.encode() in out_b or canary.encode() in err_b
                if leaked:
                    had_hard_failure = True
                    status = "failed"
                    detail = "canary leaked"
                else:
                    had_infra_error = True
                    status = "did-not-run"
                    detail = "timeout"
            except OSError as exc:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                had_infra_error = True
                status = "did-not-run"
                detail = f"os error: {type(exc).__name__}"
            else:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
                if leaked:
                    had_hard_failure = True
                    detail = "canary leaked"
                elif proc.returncode != 0:
                    had_hard_failure = True
                    detail = f"exit={proc.returncode} stderr={proc.stderr.decode('utf-8', 'replace').strip()}"
                else:
                    ok, payload, detail = validate_attempt_payload(
                        proc.stdout, expected_run="sta07-det", expected_attempt=attempt
                    )
                    if ok and payload is not None:
                        status = "passed"
                        heads.append(payload["final_authority_head"])
                        view_digests.append(payload["views_digest"])
                    else:
                        had_hard_failure = True
            events.append({
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": attempt,
                "case": "fos-a2p2-sta07-config-transactions",
                "evidence_class": "Hosted",
                "status": status,
                "detail": detail,
                "final_authority_head": payload.get("final_authority_head") if payload else None,
                "views_digest": payload.get("views_digest") if payload else None,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
            })

    det_ok = len(heads) == 2 and heads[0] == heads[1] and len(view_digests) == 2 and view_digests[0] == view_digests[1]
    if len(heads) == 2 and not det_ok:
        had_hard_failure = True
    all_ok = det_ok and not had_hard_failure and not had_infra_error and all(e["status"] == "passed" for e in events)
    overall = "passed" if all_ok else ("failed" if had_hard_failure else "did-not-run")
    summary = {
        "run": run_id,
        "evidence_class": "Hosted",
        "status": overall,
        "attempts": len(events),
        "deterministic_digests_match": det_ok,
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
    return 0 if overall == "passed" else (2 if overall == "did-not-run" else 1)


class Sta07UnitTests(unittest.TestCase):
    def _clean(self, attempt: int = 1) -> dict[str, Any]:
        return {
            "target": "hosted-plane/sta07",
            "embedding": "Hosted",
            "run_id": "sta07-det",
            "attempt": attempt,
            "fos_vezt": True,
            "fos_ckj7": True,
            "final_revision": 4,
            "spent_authority_units": 5,
            "final_authority_head": "blake3:" + ("a" * 64),
            "views_digest": "blake3:" + ("b" * 64),
            "all_passed": True,
        }

    def test_validate_attempt_payload_positive_and_planted_negatives(self) -> None:
        ok, payload, detail = validate_attempt_payload(
            json.dumps(self._clean(1)).encode("utf-8"), expected_run="sta07-det", expected_attempt=1
        )
        self.assertTrue(ok, detail)
        self.assertIsNotNone(payload)

        # Duplicate key and NaN rejected fail-closed.
        for bad_raw in (
            b'{"all_passed":false,"all_passed":true}',
            b'{"final_revision":NaN}',
            b'["not-an-object"]',
        ):
            ok_b, _, _ = validate_attempt_payload(bad_raw, expected_run="sta07-det", expected_attempt=1)
            self.assertFalse(ok_b, bad_raw)

        # Bool-as-int attempt/revision/spent, wrong target/embedding/run_id, spent < 5 all rejected.
        for mut in (
            {"attempt": True},
            {"final_revision": True},
            {"spent_authority_units": True},
            {"spent_authority_units": 4},
            {"target": "wrong/target"},
            {"embedding": "Simulated"},
            {"run_id": "other-run"},
            {"views_digest": "   "},
        ):
            bad = {**self._clean(1), **mut}
            ok_m, _, _ = validate_attempt_payload(
                json.dumps(bad).encode("utf-8"), expected_run="sta07-det", expected_attempt=1
            )
            self.assertFalse(ok_m, mut)


def main() -> int:
    parser = argparse.ArgumentParser(description="STA.07 G2 E2E harness")
    parser.add_argument("--bin", default=None)
    parser.add_argument("--unit", action="store_true")
    args = parser.parse_args()
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sta07UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is specified")
    return run_e2e(Path(args.bin))


if __name__ == "__main__":
    sys.exit(main())
