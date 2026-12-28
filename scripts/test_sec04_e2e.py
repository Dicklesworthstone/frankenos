#!/usr/bin/env python3
"""SEC.04 G1 (`fos-97wyz` / `fos-t0tp`) integrated E2E harness for the §22.6
Label Model & Policy (`FOS-INV-12`, `DEC-61`):
- `fos-ifso`: private read racing with an existing shared writable alias;
  verifies transitive label closure raises reachable readers OR synchronously
  cuts incompatible edges BEFORE any newly forbidden publication!
- `fos-yevt`: untrusted ancestry submitted to an otherwise permitted sink;
  requires a scoped endorsement receipt bound to exact artifact digest &
  policy revision, refuses mismatched artifacts without sink output, and
  records full audit trail!

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sec04_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-ifso-private-read-vs-shared-writable-alias-closure", "fos-ifso"),
    ("fos-yevt-untrusted-ancestry-sink-endorsement-and-mismatch", "fos-yevt"),
    ("fos-gmu0o-19-sec04-oom-audit-gap-and-refusal-preservation", "fos-gmu0o.19"),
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


def current_source_tree() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unbound"
    except (OSError, subprocess.TimeoutExpired):
        return "unbound"


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_SEC04_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "sec04", case_id],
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


def check_unit_invariants(unit: str, p1: dict[str, Any]) -> str | None:
    if unit == "fos-ifso":
        if not (
            type(p1.get("edges_cut")) is int
            and p1["edges_cut"] >= 1
            and p1.get("forbidden_publish_blocked") is True
        ):
            return f"missing fos-ifso invariants: {p1}"
    elif unit == "fos-yevt":
        if not (
            p1.get("untrusted_denied") is True
            and p1.get("mismatch_denied") is True
            and p1.get("scoped_endorsement_allowed") is True
            and type(p1.get("sink_outputs")) is int
            and p1["sink_outputs"] == 1
        ):
            return f"missing fos-yevt invariants: {p1}"
    elif unit == "fos-gmu0o.19":
        if not (
            p1.get("refusals_preserved") is True
            and p1.get("oom_allowed_sink_failed_closed") is True
            and type(p1.get("lost_total")) is int
            and p1["lost_total"] == 4
            and type(p1.get("recovered_seq")) is int
            and p1["recovered_seq"] == 5
            and type(p1.get("next_seq")) is int
            and p1["next_seq"] == 6
        ):
            return f"missing fos-gmu0o.19 OOM label audit invariants: {p1}"
    else:
        return f"unrecognized unit: {unit}"
    return None


def format_observed(ok: bool, leaked: bool, detail: str) -> str:
    if leaked:
        return "canary leaked"
    return "passed" if ok else detail


def run_unit_self_tests() -> int:
    from unittest import mock

    checks: list[tuple[str, bool]] = []
    checks.append((
        "valid_invariants",
        check_unit_invariants("fos-ifso", {"edges_cut": 1, "forbidden_publish_blocked": True}) is None,
    ))
    checks.append((
        "refuse_bool_as_int_and_unknown_unit",
        check_unit_invariants("fos-ifso", {"edges_cut": True, "forbidden_publish_blocked": True}) is not None
        and check_unit_invariants(
            "fos-yevt",
            {"untrusted_denied": True, "mismatch_denied": True, "scoped_endorsement_allowed": True, "sink_outputs": True},
        ) is not None
        and check_unit_invariants("fos-unknown", {}) is not None,
    ))
    checks.append((
        "redact_canary_from_observed",
        format_observed(False, True, "parse error stdout=CANARY_SECRET") == "canary leaked",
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
        side_effect=subprocess.TimeoutExpired(cmd=["bin"], timeout=30, output=b"CANARY_4", stderr=b""),
    ):
        rc_t, _, err_t, _, lk_t = invoke(Path("/nonexistent"), "c", "CANARY_4")
    checks.append(("handle_timeout_with_canary", rc_t == -1 and lk_t is True and "timed out" in err_t))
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
    parser = argparse.ArgumentParser(description="SEC.04 G1 Label model & policy E2E harness")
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

    run_id = f"sec04-{uuid.uuid4().hex[:10]}"
    source_tree = current_source_tree()
    canary = f"CANARY_SEC04_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    if not FROZEN_CASES:
        print(json.dumps({"status": "did-not-run", "reason": "zero cases", "source_tree": source_tree}))
        return 2

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region sec04 {case_id}"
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
            "source_tree": source_tree,
            "target": "fos-nucleus-region",
            "embedding": "Simulated",
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:sec04".encode()).hexdigest()[:16],
            "expected": "status=passed deterministic",
            "observed": format_observed(ok, leaked, detail),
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
        "source_tree": source_tree,
        "target": "fos-nucleus-region",
        "embedding": "Simulated",
        "evidence_class": "Simulated",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "first_divergence": next((e["first_divergence"] for e in events if e["first_divergence"]), None),
        "replay_cmd": "python3 -IB scripts/test_sec04_e2e.py --bin <fos-nucleus-region>",
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
