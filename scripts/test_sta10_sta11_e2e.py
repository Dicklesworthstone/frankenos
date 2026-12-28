#!/usr/bin/env python3
"""STA.10 + STA.11 G2 (`fos-63ctu`, `fos-c2qsh`) two-attempt E2E harness.

Invocation:
  python3 -IB scripts/test_sta10_sta11_e2e.py --bin <path-to-hosted-plane>
  python3 -IB scripts/test_sta10_sta11_e2e.py --unit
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

ROOT = Path(__file__).resolve().parent.parent


def _canonical(obj: Any) -> str:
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


def validate_sta10_sta11_payload(
    payload: Any, run_id: str, attempt_idx: int
) -> tuple[bool, str]:
    if not isinstance(payload, dict):
        return False, "invalid JSON object payload"
    if payload.get("target") != "hosted-plane/sta10-sta11":
        return False, "unexpected target"
    if payload.get("embedding") != "Hosted":
        return False, "unexpected embedding"
    if payload.get("run_id") != run_id:
        return False, "run_id mismatch"
    if type(payload.get("attempt")) is not int or payload.get("attempt") != attempt_idx:
        return False, "attempt mismatch"
    for flag in ("all_passed", "fos_kv9h", "fos_ppr6", "fos_2abt", "fos_c42v"):
        if payload.get(flag) is not True:
            return False, f"unit assertion failed: {flag}"
    exp_dig = payload.get("export_closure_digest")
    res_dig = payload.get("restored_atlas_digest")
    if not isinstance(exp_dig, str) or not exp_dig.strip():
        return False, "missing or empty export_closure_digest"
    if not isinstance(res_dig, str) or not res_dig.strip():
        return False, "missing or empty restored_atlas_digest"
    return True, "ok"


def run_attempt(
    bin_path: Path, run_id: str, attempt_idx: int, canary: str
) -> tuple[dict[str, Any], str | None, str | None, bool]:
    scratch_dir = os.getenv("BIG_SCRATCH") or None
    with tempfile.TemporaryDirectory(prefix=f"fos-sta1011-a{attempt_idx}-", dir=scratch_dir) as tmp:
        env = os.environ.copy()
        env["FOS_STA1011_CANARY"] = canary
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [
                    str(bin_path),
                    "sta10-sta11",
                    "--profile",
                    tmp,
                    "--run",
                    run_id,
                    "--attempt",
                    str(attempt_idx),
                ],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            rc = proc.returncode
            out = _decode_stream(proc.stdout)
            err = _decode_stream(proc.stderr)
        except subprocess.TimeoutExpired as exc:
            ms = int((time.monotonic() - t0) * 1000)
            out = _decode_stream(exc.stdout)
            err = _decode_stream(exc.stderr)
            leaked = bool(canary and (canary in out or canary in err))
            return (
                {
                    "run": run_id,
                    "attempt": f"attempt-{attempt_idx}",
                    "step": attempt_idx,
                    "case": "fos-2s7k-fos-ntyj-as-of-anchors-export-restore",
                    "status": "failed",
                    "detail": "canary leaked" if leaked else "subprocess timeout",
                    "elapsed_ms": ms,
                    "leaked_canary": leaked,
                    "export_closure_digest": None,
                    "restored_atlas_digest": None,
                    "evidence_class": "Hosted",
                },
                None,
                None,
                False,
            )
        except OSError as exc:
            ms = int((time.monotonic() - t0) * 1000)
            return (
                {
                    "run": run_id,
                    "attempt": f"attempt-{attempt_idx}",
                    "step": attempt_idx,
                    "case": "fos-2s7k-fos-ntyj-as-of-anchors-export-restore",
                    "status": "did-not-run",
                    "detail": f"binary unavailable: {type(exc).__name__}",
                    "elapsed_ms": ms,
                    "leaked_canary": False,
                    "export_closure_digest": None,
                    "restored_atlas_digest": None,
                    "evidence_class": "Hosted",
                },
                None,
                None,
                True,
            )

        ms = int((time.monotonic() - t0) * 1000)
        leaked = bool(canary and (canary in out or canary in err))
        payload: dict[str, Any] | None = None
        parse_err: str | None = None
        try:
            parsed = _strict_json_loads(out)
            if isinstance(parsed, dict):
                payload = parsed
            else:
                parse_err = "JSON payload is not an object"
        except ValueError as exc:
            parse_err = str(exc)

        if payload is not None and _contains_canary(payload, canary):
            leaked = True

        ok = False
        detail = "ok"
        export_dig: str | None = None
        restored_dig: str | None = None
        norm_digest: str | None = None

        if leaked:
            detail = "canary leaked"
        elif rc != 0:
            detail = f"rc={rc} err={err.strip()[:200]!r}"
        elif err.strip():
            detail = f"unexpected stderr: {err.strip()[:200]!r}"
        elif payload is None:
            detail = f"invalid JSON payload: {parse_err}"
        else:
            valid, reason = validate_sta10_sta11_payload(payload, run_id, attempt_idx)
            if valid:
                ok = True
                export_dig = payload["export_closure_digest"]
                restored_dig = payload["restored_atlas_digest"]
                norm = {k: v for k, v in payload.items() if k not in ("attempt", "run_id")}
                norm_digest = hashlib.sha256(_canonical(norm).encode("utf-8")).hexdigest()[:16]
            else:
                detail = reason

        return (
            {
                "run": run_id,
                "attempt": f"attempt-{attempt_idx}",
                "step": attempt_idx,
                "case": "fos-2s7k-fos-ntyj-as-of-anchors-export-restore",
                "status": "passed" if ok else "failed",
                "detail": detail,
                "elapsed_ms": ms,
                "leaked_canary": leaked,
                "export_closure_digest": None if leaked else export_dig,
                "restored_atlas_digest": None if leaked else restored_dig,
                "evidence_class": "Hosted",
            },
            export_dig,
            norm_digest,
            False,
        )


class Sta10Sta11UnitTests(unittest.TestCase):
    def _valid(self, run_id: str = "sta1011-test", attempt: int = 1) -> dict[str, Any]:
        return {
            "target": "hosted-plane/sta10-sta11",
            "embedding": "Hosted",
            "run_id": run_id,
            "attempt": attempt,
            "fos_kv9h": True,
            "fos_ppr6": True,
            "fos_2abt": True,
            "fos_c42v": True,
            "export_closure_digest": "exp-" + "a" * 60,
            "restored_atlas_digest": "res-" + "b" * 60,
            "all_passed": True,
        }

    def test_valid_and_planted_negative_payloads(self) -> None:
        ok, reason = validate_sta10_sta11_payload(self._valid(), "sta1011-test", 1)
        self.assertTrue(ok, reason)

        for field, bad_val in (
            ("target", "hosted-plane/other"),
            ("embedding", "Simulated"),
            ("run_id", "wrong"),
            ("attempt", True),
            ("fos_kv9h", 1),
            ("fos_ppr6", "true"),
            ("fos_2abt", False),
            ("fos_c42v", None),
            ("all_passed", 1),
            ("export_closure_digest", ""),
            ("restored_atlas_digest", ""),
        ):
            bad = self._valid()
            bad[field] = bad_val
            ok_b, _ = validate_sta10_sta11_payload(bad, "sta1011-test", 1)
            self.assertFalse(ok_b, f"expected rejection for {field}={bad_val!r}")

    def test_json_escaped_canary_is_redacted_and_duplicate_keys_rejected(self) -> None:
        with self.assertRaises(ValueError):
            _strict_json_loads('{"all_passed": true, "all_passed": false}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"attempt": NaN}')

        scratch_dir = os.getenv("BIG_SCRATCH") or None
        with tempfile.TemporaryDirectory(prefix="sta1011-unit-", dir=scratch_dir) as td:
            leaky = Path(td) / "leak.py"
            leaky.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "c = os.environ['FOS_STA1011_CANARY']\n"
                "esc = '\\\\u%04x' % ord(c[0]) + c[1:]\n"
                "run_id = sys.argv[sys.argv.index('--run') + 1]\n"
                "att = int(sys.argv[sys.argv.index('--attempt') + 1])\n"
                "raw = json.dumps({'target': 'hosted-plane/sta10-sta11', 'embedding': 'Hosted', "
                "'run_id': run_id, 'attempt': att, 'fos_kv9h': True, 'fos_ppr6': True, "
                "'fos_2abt': True, 'fos_c42v': True, 'export_closure_digest': 'PLACE', "
                "'restored_atlas_digest': 'res123', 'all_passed': True})\n"
                "print(raw.replace('PLACE', esc))\n",
                encoding="utf-8",
            )
            leaky.chmod(0o755)
            ev, exp_d, norm_d, unavail = run_attempt(leaky, "sta1011-r", 1, "CANARY_SECRET")
            self.assertFalse(unavail)
            self.assertTrue(ev["leaked_canary"])
            self.assertEqual(ev["status"], "failed")
            self.assertIsNone(ev["export_closure_digest"])
            self.assertIsNone(ev["restored_atlas_digest"])
            self.assertNotIn("CANARY_SECRET", json.dumps(ev))
            self.assertIsNone(exp_d)
            self.assertIsNone(norm_d)

            nonexec = Path(td) / "noexec"
            nonexec.write_text("x", encoding="utf-8")
            nonexec.chmod(0o644)
            self.assertEqual(main(["--bin", str(nonexec)]), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STA.10/STA.11 G2 As-of Anchors & Restore E2E harness")
    parser.add_argument("--bin", help="Path to compiled hosted-plane binary")
    parser.add_argument("--unit", action="store_true", help="Run offline positive and negative unit controls")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sta10Sta11UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1

    if not args.bin:
        print(json.dumps({"status": "did-not-run", "reason": "missing --bin"}))
        return 2

    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(json.dumps({"status": "did-not-run", "reason": f"missing or non-executable binary {bin_path}"}))
        return 2

    run_id = f"sta1011-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA1011_{uuid.uuid4().hex[:10]}"
    events = []
    export_digests: list[str] = []
    norm_digests: list[str] = []
    failed = False

    for attempt_idx in (1, 2):
        ev, exp_d, norm_d, unavail = run_attempt(bin_path, run_id, attempt_idx, canary)
        if unavail:
            print(json.dumps({"run": run_id, "status": "did-not-run", "reason": ev["detail"]}))
            return 2
        events.append(ev)
        if ev["status"] != "passed" or exp_d is None or norm_d is None:
            failed = True
        else:
            export_digests.append(exp_d)
            norm_digests.append(norm_d)

    deterministic = (
        len(export_digests) == 2
        and export_digests[0] == export_digests[1]
        and len(norm_digests) == 2
        and norm_digests[0] == norm_digests[1]
    )
    if not deterministic:
        failed = True

    print(
        json.dumps(
            {
                "run": run_id,
                "status": "failed" if failed else "passed",
                "evidence_class": "Hosted",
                "attempts": 2,
                "deterministic_export_match": deterministic,
                "events": events,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
