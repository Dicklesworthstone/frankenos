#!/usr/bin/env python3
"""STA.01 G1 (`fos-k1tm3` / `fos-dfr3`) integrated E2E harness for Witness:
- `fos-dy9e`: forged producer principal refused; corrupted preceding hash flags broken chain
- `fos-coi0`: lower seq unstable while later Sync writes -> no ack until prefix & slot durable
- `fos-5iim`: damaged peer commitment with lost successor demands repair evidence (no silent truncate)
- `fos-uh8b`: interrupted alternate checkpoint preserves unresolved intent before reclamation
- `fos-cvnm`: bounded filtered read excludes hidden labels; only warm journal matches sealed head
- `fos-1zpm`: cut after flushing group 41 above slot 40 rolls forward unique 41 exactly once

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sta01_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-dy9e-forged-producer-refused-and-corrupted-hash-detected", "fos-dy9e"),
    ("fos-coi0-withhold-sync-ack-until-lower-prefix-and-slot-durable", "fos-coi0"),
    ("fos-5iim-damaged-peer-commitment-demands-repair-no-silent-shorten", "fos-5iim"),
    ("fos-uh8b-interrupted-checkpoint-preserves-unresolved-intent", "fos-uh8b"),
    ("fos-cvnm-filtered-read-excludes-hidden-and-warm-journal-anchored", "fos-cvnm"),
    ("fos-1zpm-power-loss-roll-forward-group-41-above-slot-40-once", "fos-1zpm"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_STA01_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "sta01", case_id],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=30,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def _eq_int(v: object, expected: int) -> bool:
    return type(v) is int and v == expected


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-dy9e":
        if not (p.get("impersonation_refused") is True and p.get("broken_chain_flagged") is True):
            return f"missing fos-dy9e invariants: {p}"
    elif unit == "fos-coi0":
        if not (
            p.get("withheld_before_prefix") is True
            and p.get("withheld_before_slot") is True
            and p.get("acked_after_both") is True
        ):
            return f"missing fos-coi0 invariants: {p}"
    elif unit == "fos-5iim":
        if not (p.get("repair_evidence_demanded") is True and p.get("silent_shorten_refused") is True):
            return f"missing fos-5iim invariants: {p}"
    elif unit == "fos-uh8b":
        if not (
            p.get("reclaim_blocked_unpinned") is True
            and p.get("intent_recovered") is True
            and p.get("reclaim_after_ckpt_ok") is True
        ):
            return f"missing fos-uh8b invariants: {p}"
    elif unit == "fos-cvnm":
        if not (p.get("hidden_excluded") is True and p.get("warm_journal_matched") is True):
            return f"missing fos-cvnm invariants: {p}"
    elif unit == "fos-1zpm":
        if not (
            _eq_int(p.get("recovered_seq"), 41)
            and _eq_int(p.get("rolled_forward_once"), 1)
            and _eq_int(p.get("second_recovery_delta"), 0)
        ):
            return f"missing fos-1zpm invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="STA.01 G1 Witness E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sta01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region sta01 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={err1[:200]!r}"
            elif not isinstance(p1, dict) or not isinstance(p2, dict):
                detail = f"expected JSON object payload: {p1!r}"
            elif p1 != p2:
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
            detail = f"parse error: {exc}; stdout={out1[:200]!r}; stderr={err1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:sta01".encode()).hexdigest()[:16],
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
