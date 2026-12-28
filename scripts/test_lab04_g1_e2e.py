#!/usr/bin/env python3
"""LAB.04 G1 readiness (`fos-qpdoa` / `fos-8mqw`) integrated fixture harness.

Executes all 15 frozen G1 oracle readiness cases (`fos-xrf8` driver IRQ/DMA
handoff + `fos-1t1z` dirty-page census, pager epoch order, and cancel-bound /
cancel-lane starvation) against the compiled `fos-oracle-readiness` binary,
verifies deterministic replay digests, canary non-leakage, and exact first
invalid transition reporting, keeping readiness evidence strictly typed as
`FixtureReadiness` (separate from later G1 integration evidence).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-oracle-readiness` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_lab04_g1_e2e.py --bin <path-to-fos-oracle-readiness>
  python3 -IB scripts/test_lab04_g1_e2e.py --unit [-v]
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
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

# (case_id, unit, expects_fault, expected_fault, expected_failing_step)
FROZEN_CASES: tuple[tuple[str, str, bool, str | None, int | None], ...] = (
    ("fos-xrf8-valid-immediate-poll", "fos-xrf8", False, None, None),
    ("fos-xrf8-valid-coalesced-irq", "fos-xrf8", False, None, None),
    ("fos-xrf8-fault-missed-irq-wake", "fos-xrf8", True, "MissedProgress", 4),
    ("fos-xrf8-fault-stale-dma-recycle", "fos-xrf8", True, "DmaOwnershipViolation", 2),
    ("fos-1t1z-valid-dirty-census-4k", "fos-1t1z", False, None, None),
    ("fos-1t1z-valid-dirty-census-16k", "fos-1t1z", False, None, None),
    ("fos-1t1z-fault-stale-ticket-clears-new-gen-4k", "fos-1t1z", True, "DirtyPageCensus", 4),
    ("fos-1t1z-fault-stale-ticket-clears-new-gen-16k", "fos-1t1z", True, "DirtyPageCensus", 4),
    ("fos-1t1z-fault-sync-crosses-coverage-gap", "fos-1t1z", True, "DirtyPageCensus", 5),
    ("fos-1t1z-fault-retained-charge-lost", "fos-1t1z", True, "DirtyPageCensus", 2),
    ("fos-1t1z-valid-epoch-order", "fos-1t1z", False, None, None),
    ("fos-1t1z-fault-epoch-order-violation", "fos-1t1z", True, "EpochOrder", 3),
    ("fos-1t1z-valid-cancel-bound", "fos-1t1z", False, None, None),
    ("fos-1t1z-fault-cancel-budget-overrun", "fos-1t1z", True, "CancelBound", 3),
    ("fos-1t1z-fault-cancel-lane-starved", "fos-1t1z", True, "CancelBound", 4),
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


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


def _expected_page_size(case_id: str) -> int:
    return 16384 if case_id.endswith("-16k") else 4096


def _expected_trace_sha256(
    unit: str,
    case_id: str,
    page_size: int,
    step_count: int,
    failing_step: int | None,
    observed_fault: str | None,
) -> str:
    step_repr = "None" if failing_step is None else f"Some({failing_step})"
    fault_repr = "None" if observed_fault is None else f'Some("{observed_fault}")'
    raw = (
        f"lab04-g1|{unit}|{case_id}|page={page_size}|steps={step_count}"
        f"|fail_step={step_repr}|obs={fault_repr}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _decode_stream(blob: bytes | str | None) -> str:
    if blob is None:
        return ""
    if isinstance(blob, bytes):
        return blob.decode("utf-8", errors="replace")
    return blob


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int | None, str, str, int, bool, str | None]:
    """Run one case against `bin_path`. Returns (rc, stdout, stderr, elapsed_ms, leaked, launch_err)."""
    env = os.environ.copy()
    env["FOS_LAB04_G1_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "lab04-g1", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = bool(canary and (canary in out or canary in err))
        return 124, out, err, elapsed_ms, leaked, "subject timed out"
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return None, "", "", elapsed_ms, False, f"unavailable:{type(exc).__name__}"
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = bool(canary and (canary in out or canary in err))
    return proc.returncode, out, err, elapsed_ms, leaked, None


def validate_case_pair(
    case_spec: tuple[str, str, bool, str | None, int | None],
    rc1: int | None,
    out1: str,
    rc2: int | None,
    out2: str,
    *,
    canary: str,
    raw_leaked: bool = False,
    err1: str | None = None,
    err2: str | None = None,
) -> tuple[str, str | None, bool]:
    """Validate two replay invocations for one frozen case. Returns (status, first_divergence, leaked)."""
    case_id, unit, expects_fault, exp_fault, exp_step = case_spec
    leaked = raw_leaked
    if leaked:
        return "failed", "canary leaked", True
    for err in (err1, err2):
        if err is not None:
            if err.startswith("unavailable:"):
                return "did-not-run", err, False
            return "failed", err, False
    try:
        p1 = _strict_json_loads(out1)
        p2 = _strict_json_loads(out2)
    except (ValueError, RecursionError) as exc:
        return "failed", f"parse error: {type(exc).__name__}", False

    if _contains_canary(p1, canary) or _contains_canary(p2, canary):
        return "failed", "canary leaked", True
    if rc1 != 0 or rc2 != 0:
        return "failed", f"exit codes rc1={rc1} rc2={rc2}", False
    if not isinstance(p1, dict) or not isinstance(p2, dict):
        return "failed", "expected JSON object payload", False
    if json.dumps(p1, sort_keys=True, allow_nan=False) != json.dumps(p2, sort_keys=True, allow_nan=False):
        return "failed", "non-deterministic replay output", False
    if p1.get("evidence_class") != "FixtureReadiness":
        return "failed", f"unexpected evidence_class {p1.get('evidence_class')!r}", False
    if p1.get("status") != "passed" or p1.get("passed") is not True:
        return "failed", "case did not pass", False
    if p1.get("unit") != unit or p1.get("case_id") != case_id:
        return "failed", f"unit/case mismatch: unit={p1.get('unit')!r} case_id={p1.get('case_id')!r}", False
    exp_page = _expected_page_size(case_id)
    page_size = p1.get("page_size")
    if type(page_size) is not int or page_size != exp_page:
        return "failed", f"page_size mismatch: expected {exp_page}, observed {page_size!r}", False
    if p1.get("expects_fault") is not expects_fault:
        return "failed", f"expects_fault mismatch: {p1.get('expects_fault')!r}", False
    if p1.get("expected_fault") != exp_fault:
        return "failed", f"expected_fault mismatch: {p1.get('expected_fault')!r}", False
    obs_fault = p1.get("observed_fault")
    obs_step = p1.get("failing_step")
    step_ok = (obs_step is None) if exp_step is None else (type(obs_step) is int and obs_step == exp_step)
    if obs_fault != exp_fault or not step_ok:
        return (
            "failed",
            f"expected (fault={exp_fault}, step={exp_step}), observed (fault={obs_fault!r}, step={obs_step!r})",
            False,
        )
    step_count = p1.get("step_count")
    if type(step_count) is not int or step_count <= 0:
        return "failed", f"invalid step_count: {step_count!r}", False
    trace_sha = p1.get("trace_sha256")
    want_sha = _expected_trace_sha256(unit, case_id, exp_page, step_count, exp_step, exp_fault)
    if not isinstance(trace_sha, str) or not HEX64_RE.fullmatch(trace_sha) or trace_sha != want_sha:
        return "failed", "trace_sha256 mismatch", False
    return "passed", None, False


def run_harness(bin_path: Path) -> int:
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(json.dumps({"status": "did-not-run", "reason": f"missing or non-executable binary {bin_path}"}))
        return 2

    run_id = f"lab04-g1-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_LAB04_G1_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_spec in FROZEN_CASES:
        case_id, unit, _, _, _ = case_spec
        rc1, out1, _, ms1, lk1, err1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2, err2 = invoke(bin_path, case_id, canary)
        replay = f"fos-oracle-readiness lab04-g1 {case_id}"
        status, first_div, leaked = validate_case_pair(
            case_spec,
            rc1,
            out1,
            rc2,
            out2,
            canary=canary,
            raw_leaked=(lk1 or lk2),
            err1=err1,
            err2=err2,
        )

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "status": status,
            "evidence_class": "FixtureReadiness",
            "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
            "first_divergence": first_div,
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "replay_cmd": replay,
        })

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["status"] == "passed" and e["first_divergence"] is None and not e["leaked_canary"])
    failed = sum(1 for e in events if e["status"] == "failed" or e["leaked_canary"])
    unrun = sum(1 for e in events if e["status"] == "did-not-run" and not e["leaked_canary"])
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    has_failure = failed > 0 or bool(unexpected) or bool(duplicates)
    has_unrun = unrun > 0 or bool(missing) or (not has_failure and passed != len(FROZEN_CASES))
    final_status = "failed" if has_failure else ("did-not-run" if has_unrun else "passed")

    summary = {
        "run": run_id,
        "evidence_class": "FixtureReadiness",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": final_status,
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if has_failure else (2 if has_unrun else 0)


class Lab04G1UnitTests(unittest.TestCase):
    """Positive and planted-negative controls for LAB.04 G1 readiness harness."""

    def _valid_payload(self, case_spec: tuple[str, str, bool, str | None, int | None], step_count: int = 4) -> dict[str, Any]:
        case_id, unit, expects_fault, exp_fault, exp_step = case_spec
        page_size = _expected_page_size(case_id)
        return {
            "status": "passed",
            "evidence_class": "FixtureReadiness",
            "unit": unit,
            "case_id": case_id,
            "page_size": page_size,
            "expects_fault": expects_fault,
            "passed": True,
            "failing_step": exp_step,
            "expected_fault": exp_fault,
            "observed_fault": exp_fault,
            "expected_state": "ok",
            "observed_state": "ok",
            "step_count": step_count,
            "trace_sha256": _expected_trace_sha256(unit, case_id, page_size, step_count, exp_step, exp_fault),
        }

    def test_valid_payload_and_strict_rejections(self) -> None:
        fault_spec = FROZEN_CASES[2]  # fos-xrf8-fault-missed-irq-wake, step=4
        spec_16k = FROZEN_CASES[5]    # fos-1t1z-valid-dirty-census-16k
        canary = "CANARY_LAB04_G1_UNIT01"

        good_raw = json.dumps(self._valid_payload(fault_spec))
        self.assertEqual(
            validate_case_pair(fault_spec, 0, good_raw, 0, good_raw, canary=canary),
            ("passed", None, False),
        )
        good_16k = json.dumps(self._valid_payload(spec_16k, step_count=7))
        self.assertEqual(
            validate_case_pair(spec_16k, 0, good_16k, 0, good_16k, canary=canary),
            ("passed", None, False),
        )

        # Duplicate JSON key, NaN constant, float/bool coercion, wrong page_size, forged trace_sha256 must fail.
        dup_raw = good_raw[:-1] + ', "status": "passed"}'
        self.assertEqual(validate_case_pair(fault_spec, 0, dup_raw, 0, dup_raw, canary=canary)[0], "failed")
        nan_raw = good_raw.replace('"step_count": 4', '"step_count": NaN')
        self.assertEqual(validate_case_pair(fault_spec, 0, nan_raw, 0, nan_raw, canary=canary)[0], "failed")

        for mutated in (
            dict(self._valid_payload(fault_spec), failing_step=4.0),
            dict(self._valid_payload(fault_spec), step_count=True),
            dict(self._valid_payload(fault_spec), step_count=0),
            dict(self._valid_payload(fault_spec), expected_fault=None),
            dict(self._valid_payload(fault_spec), trace_sha256="0" * 64),
            dict(self._valid_payload(spec_16k, step_count=7), page_size=4096),
        ):
            spec = spec_16k if mutated["case_id"] == spec_16k[0] else fault_spec
            raw = json.dumps(mutated)
            self.assertEqual(validate_case_pair(spec, 0, raw, 0, raw, canary=canary)[0], "failed", mutated)

        # JSON-escaped canary in decoded payload is caught AND never echoed into first_divergence!
        escaped_payload = dict(self._valid_payload(fault_spec), observed_state=canary)
        escaped_raw = json.dumps(escaped_payload).replace(canary, r"\u0043" + canary[1:])
        self.assertNotIn(canary, escaped_raw)
        status, div, leaked = validate_case_pair(fault_spec, 0, escaped_raw, 0, escaped_raw, canary=canary)
        self.assertEqual((status, div, leaked), ("failed", "canary leaked", True))

        # Timeout fails closed; unavailable launch maps to did-not-run.
        self.assertEqual(
            validate_case_pair(fault_spec, 124, "", 124, "", canary=canary, err1="subject timed out"),
            ("failed", "subject timed out", False),
        )
        self.assertEqual(
            validate_case_pair(fault_spec, None, "", None, "", canary=canary, err1="unavailable:PermissionError"),
            ("did-not-run", "unavailable:PermissionError", False),
        )

    def test_invoke_handles_non_executable_and_timeout_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fos-lab04-g1-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            non_exec = Path(tmp) / "non_exec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            rc, _, _, _, leaked, err = invoke(non_exec, FROZEN_CASES[0][0], "CANARY_X")
            self.assertIsNone(rc)
            self.assertFalse(leaked)
            self.assertIsNotNone(err)
            self.assertTrue(err.startswith("unavailable:"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.04 G1 readiness integrated fixture harness")
    parser.add_argument("--bin", default=None, help="Path to compiled fos-oracle-readiness binary")
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit controls")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab04G1UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    return run_harness(Path(args.bin).resolve())


if __name__ == "__main__":
    sys.exit(main())
