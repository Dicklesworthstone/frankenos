#!/usr/bin/env python3
"""NUC.13 G1 (`fos-u7st2`: `fos-7lj5`, `fos-mowf`, `fos-2sxk`) integrated E2E
harness for Principals, `Cx`, `CxWire`, monotonic derivation against independent
`fos-reference::cx`, deterministic `fos-lab` multi-seed order/cancellation/
exhaustion/OOM differential checking, stale-generation fencing, `FOS-INV-19`
attribution completeness, and seeded negative controls.

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`) and/or compiled
    `fos-refine` binary (`--refine-bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc13_e2e.py --bin <fos-nucleus-region> --refine-bin <fos-refine>
  python3 -IB scripts/test_nuc13_e2e.py --bin <fos-nucleus-region>
  python3 -IB scripts/test_nuc13_e2e.py --refine-bin <fos-refine>

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every selected case passed deterministically with zero leaks)
  1 = failed (any case diverged, leaked canary, or failed negative control)
  2 = did-not-run (missing binary or no runnable lane requested)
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
from typing import Any
import uuid

ROOT = Path(__file__).resolve().parent.parent

NUC_CASES: tuple[tuple[str, str], ...] = (
    ("fos-7lj5-strict-widening-refused", "fos-7lj5"),
    ("fos-7lj5-property-1000-derived-never-exceeds-parent", "fos-7lj5"),
    ("fos-7lj5-delegation-adoption-guest-and-caller-budget", "fos-7lj5"),
    ("fos-mowf-stale-principal-slot-reuse-fenced", "fos-mowf"),
    ("fos-mowf-policy-epoch-and-unattributed-charge-oracle", "fos-mowf"),
)

REFINE_CASES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("nuc13-derive-diff", "fos-7lj5", ("nuc13", "derive-diff", "2000")),
    ("nuc13-stale-forged-diff", "fos-mowf", ("nuc13", "stale-forged-diff")),
    ("nuc13-lab-campaign", "fos-2sxk", ("nuc13", "lab-campaign", "256")),
    ("nuc13-negative-controls", "fos-2sxk", ("nuc13", "negative-controls")),
)

REFINE_FAIL_CLOSED_ARGS: tuple[tuple[str, ...], ...] = (
    ("nuc13", "derive-diff", "0"),
    ("nuc13", "lab-campaign", "0"),
    ("nuc13", "unknown-case"),
    ("nuc13", "negative-controls", "extra"),
)


def invoke(
    bin_path: Path, argv: tuple[str, ...], canary: str
) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC13_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), *argv],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=60,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def run_deterministic_case(
    bin_path: Path,
    bin_label: str,
    argv: tuple[str, ...],
    case_id: str,
    unit: str,
    run_id: str,
    step: int,
    canary: str,
) -> dict[str, Any]:
    rc1, out1, err1, ms1, lk1 = invoke(bin_path, argv, canary)
    rc2, out2, err2, ms2, lk2 = invoke(bin_path, argv, canary)
    leaked = lk1 or lk2
    replay = f"{bin_label} " + " ".join(argv)
    ok = False
    detail = "ok"
    try:
        p1 = json.loads(out1)
        p2 = json.loads(out2)
        if rc1 != 0 or rc2 != 0:
            detail = f"exit codes rc1={rc1} rc2={rc2} stderr={err1[:200]!r}"
        elif p1 != p2:
            detail = "non-deterministic replay"
        elif p1.get("status") != "passed" or p1.get("unit") != unit:
            detail = f"unexpected payload: {p1}"
        elif p1.get("divergences", 0) != 0 or p1.get("undetected_faults", 0) != 0:
            detail = f"oracle reported divergence/undetected fault: {p1}"
        else:
            ok = True
    except Exception as exc:
        detail = f"parse error: {exc}; stdout={out1[:200]!r} stderr={err1[:200]!r}"

    return {
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": case_id,
        "unit": unit,
        "evidence_class": "Simulated",
        "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
        "first_divergence": "canary leaked" if leaked else (None if ok else detail),
        "leaked_canary": leaked,
        "elapsed_ms": ms1 + ms2,
        "replay_cmd": replay,
    }


def run_refine_fail_closed_control(
    refine_bin: Path, run_id: str, step: int, canary: str
) -> dict[str, Any]:
    case_id = "nuc13-refine-fail-closed-controls"
    replay = "fos-refine nuc13 <invalid/zero-seed args>"
    total_ms = 0
    leaked = False
    detail: str | None = None
    for argv in REFINE_FAIL_CLOSED_ARGS:
        rc, out, err, ms, lk = invoke(refine_bin, argv, canary)
        total_ms += ms
        leaked = leaked or lk
        if rc != 1 or out.strip() != "" or '"status":"failed"' not in err:
            detail = (
                f"invalid args {argv!r} did not fail closed: rc={rc} "
                f"stdout={out[:120]!r} stderr={err[:120]!r}"
            )
            break
    return {
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": case_id,
        "unit": "fos-2sxk",
        "evidence_class": "Simulated",
        "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
        "first_divergence": "canary leaked" if leaked else detail,
        "leaked_canary": leaked,
        "elapsed_ms": total_ms,
        "replay_cmd": replay,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.13 G1 Principals & Cx E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--refine-bin", help="Path to compiled fos-refine binary")
    args = parser.parse_args()

    if not args.bin and not args.refine_bin:
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "evidence_class": "Simulated",
                    "reason": "neither --bin nor --refine-bin provided",
                }
            )
        )
        return 2

    nuc_bin = Path(args.bin).resolve() if args.bin else None
    refine_bin = Path(args.refine_bin).resolve() if args.refine_bin else None
    missing_bins = [
        str(p) for p in (nuc_bin, refine_bin) if p is not None and not p.is_file()
    ]
    if missing_bins:
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "evidence_class": "Simulated",
                    "reason": f"missing binary: {', '.join(missing_bins)}",
                }
            )
        )
        return 2

    run_id = f"nuc13-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC13_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    expected_names: list[str] = []

    if nuc_bin is not None:
        for case_id, unit in NUC_CASES:
            expected_names.append(case_id)
            events.append(
                run_deterministic_case(
                    nuc_bin,
                    "fos-nucleus-region",
                    ("nuc13", case_id),
                    case_id,
                    unit,
                    run_id,
                    len(events) + 1,
                    canary,
                )
            )

    if refine_bin is not None:
        for case_id, unit, argv in REFINE_CASES:
            expected_names.append(case_id)
            events.append(
                run_deterministic_case(
                    refine_bin,
                    "fos-refine",
                    argv,
                    case_id,
                    unit,
                    run_id,
                    len(events) + 1,
                    canary,
                )
            )
        expected_names.append("nuc13-refine-fail-closed-controls")
        events.append(
            run_refine_fail_closed_control(refine_bin, run_id, len(events) + 1, canary)
        )

    seen = Counter(e["case"] for e in events)
    passed = sum(
        1 for e in events if e["first_divergence"] is None and not e["leaked_canary"]
    )
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(expected_names)
        and len(expected_names) > 0
    )

    summary = {
        "run": run_id,
        "evidence_class": "Simulated",
        "lanes": {
            "nucleus_unit": nuc_bin is not None,
            "refine_differential": refine_bin is not None,
        },
        "cases_total": len(expected_names),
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
