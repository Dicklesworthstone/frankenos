#!/usr/bin/env python3
"""GFT.02 G1 (`fos-d5mun` / `fos-anw5`) integrated E2E harness for Static ELF64 Loading,
Initial Stack & Auxiliary Vector, Per-Thread TLS, and vDSO:
- `fos-0zvg`: segment overrunning file rejected BEFORE mapping; zero partial image remains
- `fos-9wgp`: fixed & PIE images with empty args -> exact 16-byte SP alignment, terminators,
  auxv & parseable vDSO on BOTH x86_64 and aarch64
- `fos-7wck`: distinct TLS sentinels in two threads preserved across alternating switches on both ISAs
- `fos-w0ti`: foreign-machine ELF & truncated native ELF refused before entry; staged resources freed

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_gft02_e2e.py --bin <path-to-fos-nucleus-region>
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-0zvg-file-overrun-wx-and-exec-stack-rejected-no-partial", "fos-0zvg"),
    ("fos-9wgp-fixed-and-pie-empty-args-auxv-and-vdso-both-isas", "fos-9wgp"),
    ("fos-7wck-distinct-tls-sentinels-alternating-threads-both-isas", "fos-7wck"),
    ("fos-w0ti-foreign-machine-and-truncated-elf-refused-clean-release", "fos-w0ti"),
)


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def parse_json_object(raw: str) -> dict[str, Any]:
    parsed = json.loads(raw, object_pairs_hook=_unique_json_object)
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object payload: {parsed!r}")
    return parsed


def _coerce_bytes_or_str(value: bytes | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _eq_int(v: object, expected: int) -> bool:
    return type(v) is int and v == expected


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_GFT02_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "gft02", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
        rc = proc.returncode
        out = proc.stdout.decode("utf-8", errors="replace")
        err = proc.stderr.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        rc = -1
        out = _coerce_bytes_or_str(exc.stdout)
        err = _coerce_bytes_or_str(exc.stderr)
        err = f"{err}\ncommand timed out after 30s".strip() if err else "command timed out after 30s"
    except OSError as exc:
        rc = -1
        out = ""
        err = f"failed to execute binary: {exc}"
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    leaked = canary in out or canary in err
    return rc, out, err, elapsed_ms, leaked


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-0zvg":
        if not (
            p.get("overrun_rejected") is True
            and p.get("wx_rejected") is True
            and _eq_int(p.get("live_staged_pages"), 0)
        ):
            return f"missing fos-0zvg invariants: {p}"
    elif unit == "fos-9wgp":
        if not (
            p.get("x86_64_ok") is True
            and p.get("aarch64_ok") is True
            and p.get("vdso_parsed") is True
        ):
            return f"missing fos-9wgp invariants: {p}"
    elif unit == "fos-7wck":
        if not (p.get("x86_64_tls_isolated") is True and p.get("aarch64_tls_isolated") is True):
            return f"missing fos-7wck invariants: {p}"
    elif unit == "fos-w0ti":
        if not (
            p.get("foreign_refused") is True
            and p.get("truncated_refused") is True
            and _eq_int(p.get("live_staged_pages"), 0)
        ):
            return f"missing fos-w0ti invariants: {p}"
    else:
        return f"unrecognized unit: {unit}"
    return None


def run_unit_self_tests() -> int:
    from unittest import mock

    checks: list[tuple[str, bool]] = []
    checks.append((
        "accept_valid_invariants",
        check_unit_invariants(
            "fos-0zvg",
            {"overrun_rejected": True, "wx_rejected": True, "live_staged_pages": 0},
        ) is None,
    ))
    checks.append((
        "refuse_truthy_string_bool_as_int_and_unknown_unit",
        check_unit_invariants(
            "fos-0zvg",
            {"overrun_rejected": "false", "wx_rejected": True, "live_staged_pages": 0},
        ) is not None
        and check_unit_invariants(
            "fos-0zvg",
            {"overrun_rejected": True, "wx_rejected": True, "live_staged_pages": False},
        ) is not None
        and check_unit_invariants(
            "fos-w0ti",
            {"foreign_refused": True, "truncated_refused": True, "live_staged_pages": 0.0},
        ) is not None
        and check_unit_invariants("fos-unknown", {}) is not None,
    ))
    dup_rejected = False
    try:
        parse_json_object('{"status": "failed", "status": "passed"}')
    except ValueError:
        dup_rejected = True
    checks.append(("refuse_duplicate_json_key", dup_rejected))
    with mock.patch.object(
        subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired(cmd=["bin"], timeout=30, output=b"CANARY_G2", stderr=b""),
    ):
        rc_t, _, err_t, _, lk_t = invoke(Path("/nonexistent"), "c", "CANARY_G2")
    with mock.patch.object(subprocess, "run", side_effect=OSError("exec failed")):
        rc_o, _, err_o, _, lk_o = invoke(Path("/nonexistent"), "c", "CANARY_G2")
    checks.append((
        "handle_timeout_and_oserror",
        rc_t == -1 and lk_t is True and "timed out" in err_t and rc_o == -1 and lk_o is False and "exec failed" in err_o,
    ))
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


def main() -> int:
    parser = argparse.ArgumentParser(description="GFT.02 G1 Static ELF64 Loader E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", action="store_true", help="Run harness fail-closed unit controls")
    args = parser.parse_args()
    if args.unit:
        return run_unit_self_tests()
    if not args.bin:
        print(json.dumps({"status": "did-not-run", "reason": "missing --bin argument"}))
        return 2
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"gft02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_GFT02_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region gft02 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = parse_json_object(out1)
            p2 = parse_json_object(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={(err1 or err2)[:200]!r}"
            elif json.dumps(p1, sort_keys=True) != json.dumps(p2, sort_keys=True):
                detail = "non-deterministic replay"
            elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                detail = f"unexpected payload: {p1}"
            else:
                inv_err = check_unit_invariants(unit, p1)
                if inv_err is not None:
                    detail = inv_err
                else:
                    ok = True
        except Exception as exc:
            detail = f"parse error: {exc}; stdout={out1[:200]!r}; stderr={(err1 or err2)[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:gft02".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else (None if ok else detail),
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "replay_cmd": replay,
        })

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"])
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(FROZEN_CASES)
    )

    summary = {
        "run": run_id,
        "evidence_class": "Simulated",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
