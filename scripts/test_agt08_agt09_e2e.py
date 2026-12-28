#!/usr/bin/env python3
"""AGT.08 + AGT.09 G2 (`fos-isw9w`, `fos-86dfk`) two-attempt E2E harness.

Invocation:
  python3 -IB scripts/test_agt08_agt09_e2e.py --bin <path-to-hosted-plane>
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any
import uuid

ROOT = Path(__file__).resolve().parent.parent


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _decode_unique(raw: str) -> dict[str, Any]:
    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r}")
            out[key] = value
        return out

    def reject_const(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant {token!r}")

    try:
        parsed = json.loads(raw, object_pairs_hook=no_dups, parse_constant=reject_const)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"non-object JSON payload: {type(parsed).__name__}")
    return parsed


def evaluate(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "reason": f"missing binary {bin_path}"}

    run_id = f"agt0809-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_AGT0809_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    digests: list[tuple[str, str]] = []
    failed = False
    scratch_base = os.getenv("BIG_SCRATCH") or None

    for attempt_idx in (1, 2):
        with tempfile.TemporaryDirectory(prefix=f"fos-agt0809-a{attempt_idx}-", dir=scratch_base) as tmp:
            env = os.environ.copy()
            env["FOS_AGT0809_CANARY"] = canary
            t0 = time.monotonic()
            leaked = False
            ok = False
            detail = "ok"
            payload: dict[str, Any] = {}
            try:
                proc = subprocess.run(
                    [
                        str(bin_path),
                        "agt08-agt09",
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
                ms = int((time.monotonic() - t0) * 1000)
                out = proc.stdout.decode("utf-8", errors="replace")
                err = proc.stderr.decode("utf-8", errors="replace")
                leaked = canary in out or canary in err
                if leaked:
                    detail = "canary leaked"
                elif proc.returncode != 0:
                    detail = f"rc={proc.returncode} err={err[:200]!r}"
                elif err.strip():
                    detail = f"unexpected stderr: {err[:200]!r}"
                else:
                    try:
                        parsed = _decode_unique(out)
                        d1 = parsed.get("cap1_digest")
                        d2 = parsed.get("cap2_digest")
                        if (
                            parsed.get("target") == "hosted-plane/agt08-agt09"
                            and parsed.get("embedding") == "Hosted"
                            and parsed.get("run_id") == run_id
                            and _is_int(parsed.get("attempt"))
                            and parsed.get("attempt") == attempt_idx
                            and parsed.get("all_passed") is True
                            and parsed.get("fos_ocvk") is True
                            and parsed.get("fos_dbon") is True
                            and parsed.get("fos_gy2p") is True
                            and parsed.get("fos_iqra") is True
                            and isinstance(d1, str)
                            and bool(d1)
                            and isinstance(d2, str)
                            and bool(d2)
                            and d1 != d2
                        ):
                            payload = parsed
                            ok = True
                            digests.append((d1, d2))
                        else:
                            detail = f"unit failure: {parsed}"
                    except ValueError as exc:
                        detail = str(exc)
            except subprocess.TimeoutExpired as exc:
                ms = int((time.monotonic() - t0) * 1000)
                out = _decode_stream(exc.stdout)
                err = _decode_stream(exc.stderr)
                leaked = canary in out or canary in err
                detail = "canary leaked" if leaked else "timed out after 30s"
            except OSError as exc:
                ms = int((time.monotonic() - t0) * 1000)
                detail = f"os error: {exc}"

            if not ok:
                failed = True
            events.append(
                {
                    "run": run_id,
                    "attempt": f"attempt-{attempt_idx}",
                    "step": attempt_idx,
                    "case": "fos-ilfr-fos-6ybf-budgets-and-situation-capsules",
                    "status": "passed" if ok else "failed",
                    "detail": "canary leaked" if leaked else detail,
                    "elapsed_ms": ms,
                    "leaked_canary": leaked,
                    "cap1_digest": None if leaked else payload.get("cap1_digest"),
                    "cap2_digest": None if leaked else payload.get("cap2_digest"),
                    "evidence_class": "Hosted",
                }
            )

    det_ok = len(digests) == 2 and digests[0] == digests[1]
    if not det_ok:
        failed = True

    summary = {
        "run": run_id,
        "status": "failed" if failed else "passed",
        "evidence_class": "Hosted",
        "attempts": 2,
        "deterministic_capsule_match": det_ok,
        "events": events,
    }
    return (1 if failed else 0), summary


def _write_fake_bin(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _mock_body(extra: str = "") -> str:
    return (
        "import json, os, sys\n"
        "args = sys.argv[1:]\n"
        "run_id = args[args.index('--run') + 1]\n"
        "attempt = int(args[args.index('--attempt') + 1])\n"
        "payload = {\n"
        "    'target': 'hosted-plane/agt08-agt09',\n"
        "    'embedding': 'Hosted',\n"
        "    'run_id': run_id,\n"
        "    'attempt': attempt,\n"
        "    'fos_ocvk': True,\n"
        "    'fos_dbon': True,\n"
        "    'fos_gy2p': True,\n"
        "    'fos_iqra': True,\n"
        "    'cap1_digest': 'cap1_aaa',\n"
        "    'cap2_digest': 'cap2_bbb',\n"
        "    'all_passed': True,\n"
        "}\n"
        f"{extra}\n"
        "print(json.dumps(payload))\n"
    )


def run_unit_tests() -> int:
    for bad in ('{"a":1,"a":2}', "[]", '{"x":NaN}'):
        try:
            _decode_unique(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected _decode_unique to reject {bad!r}")

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        # 1. Missing binary exits 2.
        rc, summary = evaluate(tmp / "missing")
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)

        # 2. Clean mock passes deterministically across 2 attempts.
        clean_bin = _write_fake_bin(tmp / "clean.py", _mock_body())
        rc, summary = evaluate(clean_bin)
        assert rc == 0 and summary["deterministic_capsule_match"] is True, (rc, summary)

        # 3. Run/attempt spoofing (wrong run_id or bool attempt) fails closed.
        spoof_bin = _write_fake_bin(tmp / "spoof.py", _mock_body("payload['run_id'] = 'stale-run'"))
        rc, summary = evaluate(spoof_bin)
        assert rc == 1 and summary["status"] == "failed", (rc, summary)

        bool_att_bin = _write_fake_bin(tmp / "bool_att.py", _mock_body("payload['attempt'] = True"))
        rc, summary = evaluate(bool_att_bin)
        assert rc == 1 and summary["status"] == "failed", (rc, summary)

        # 4. Equal cap1_digest == cap2_digest fails closed.
        same_cap_bin = _write_fake_bin(tmp / "same_cap.py", _mock_body("payload['cap2_digest'] = payload['cap1_digest']"))
        rc, summary = evaluate(same_cap_bin)
        assert rc == 1 and summary["status"] == "failed", (rc, summary)

        # 5. Canary leaked inside cap1_digest is caught AND redacted from events.
        leak_bin = _write_fake_bin(tmp / "leak.py", _mock_body("payload['cap1_digest'] = os.environ['FOS_AGT0809_CANARY']"))
        rc, summary = evaluate(leak_bin)
        assert rc == 1 and summary["events"][0]["leaked_canary"] is True, summary
        assert "CANARY_AGT0809_" not in json.dumps(summary), summary

        # 6. Duplicate key fails closed.
        dup_bin = _write_fake_bin(
            tmp / "dup.py",
            _mock_body("raw = json.dumps(payload)\nprint('{\"all_passed\":false,' + raw[1:])\nsys.exit(0)"),
        )
        rc, summary = evaluate(dup_bin)
        assert rc == 1 and "duplicate JSON key" in summary["events"][0]["detail"], summary

    print(json.dumps({"unit": "test_agt08_agt09_e2e", "status": "passed", "checks": 6}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.08/AGT.09 G2 Budgets & Situation Capsules E2E harness")
    parser.add_argument("--bin", help="Path to compiled hosted-plane binary")
    parser.add_argument("--unit", action="store_true", help="Run harness unit self-tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()
    if not args.bin:
        print(json.dumps({"status": "did-not-run", "reason": "--bin not provided"}))
        return 2
    rc, summary = evaluate(Path(args.bin).resolve())
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
