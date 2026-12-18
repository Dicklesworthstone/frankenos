#!/usr/bin/env python3
"""SEC.02 G1 (`fos-b9wwz` / `fos-rbpb`) integrated E2E harness for zone descriptors,
parent-to-child capability attenuation & balance preservation (`fos-gu1g`), standing-grant
and mediation monotonicity, OOM rollback, clearance ceiling enforcement, sibling-preserving
quiescent closure, and Witness descriptor audit chains (`fos-4gf0`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sec02_e2e.py --bin <path-to-fos-nucleus-region> [--events-out PATH]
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
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-gu1g-reject-capability-outside-parent-preserve-balance", "fos-gu1g"),
    ("fos-gu1g-reject-standing-grant-escalation-and-oom-rollback", "fos-gu1g"),
    ("fos-4gf0-refuse-clearance-elevation-and-sibling-close-isolation", "fos-4gf0"),
)


def current_tree_hash() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD^{tree}"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unknown-tree"


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_SEC02_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "sec02", case_id],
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


def validate_case_payload(case_id: str, unit: str, p: dict[str, Any]) -> str | None:
    if p.get("status") != "passed" or p.get("unit") != unit or p.get("case") != case_id:
        return f"unexpected payload: {p}"
    if case_id == "fos-gu1g-reject-capability-outside-parent-preserve-balance":
        if not (p.get("outside_cap_refused") and p.get("parent_balance_preserved") and p.get("witness_events", 0) >= 3):
            return f"missing fos-gu1g invariants: {p}"
    elif case_id == "fos-gu1g-reject-standing-grant-escalation-and-oom-rollback":
        if not (
            p.get("standing_grant_refused")
            and p.get("mediation_refused")
            and p.get("attenuation_audited")
            and p.get("oom_rolled_back")
            and p.get("witness_events", 0) >= 6
        ):
            return f"missing fos-gu1g standing/mediation/OOM invariants: {p}"
    elif case_id == "fos-4gf0-refuse-clearance-elevation-and-sibling-close-isolation":
        if not (
            p.get("elevation_refused")
            and p.get("sibling_budget_intact")
            and p.get("sibling_obligations") == 1
            and p.get("seeded_fault_caught")
        ):
            return f"missing fos-4gf0 invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC.02 G1 Zone attenuation & closure E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--events-out", type=Path, default=None, help="Optional JSONL path for redacted step events")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    tree = current_tree_hash()
    run_id = f"sec02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_SEC02_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    step_num = 0
    first_divergence: str | None = None

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        deterministic = out1 == out2 and rc1 == rc2
        replay = f"fos-nucleus-region sec02 {case_id}"

        for attempt, (rc, out, err, ms, lk) in (
            (1, (rc1, out1, err1, ms1, lk1)),
            (2, (rc2, out2, err2, ms2, lk2)),
        ):
            step_num += 1
            detail: str | None = None
            if lk:
                detail = "canary leaked"
            elif rc != 0:
                detail = f"exit code rc={rc} err={err[:200]!r}"
            elif not deterministic:
                detail = "non-deterministic replay"
            else:
                try:
                    payload = json.loads(out)
                    detail = validate_case_payload(case_id, unit, payload)
                except Exception as exc:  # noqa: BLE001
                    detail = f"parse error: {exc}; stdout={out[:200]!r}; stderr={err[:200]!r}"
            if detail is not None and first_divergence is None:
                first_divergence = f"{case_id}@attempt={attempt}:{detail}"
            events.append({
                "tree": tree,
                "run": run_id,
                "attempt": attempt,
                "step": step_num,
                "case": case_id,
                "unit": unit,
                "evidence_class": "Simulated",
                "expected": "passed",
                "observed": "passed" if detail is None else f"failed:{detail}",
                "fixture": hashlib.sha256(f"{case_id}:sec02".encode()).hexdigest()[:16],
                "first_divergence": detail,
                "leaked_canary": lk,
                "elapsed_ms": ms,
                "replay_cmd": replay,
            })

    # Negative control: unknown case MUST fail closed with non-zero exit and no canary leak.
    rc_bad, out_bad, err_bad, _, lk_bad = invoke(bin_path, "unknown-foreign-sec02-case", canary)
    unknown_refused = rc_bad != 0 and not lk_bad and canary not in out_bad and canary not in err_bad
    if not unknown_refused and first_divergence is None:
        first_divergence = f"unknown_case_rc={rc_bad}"

    jsonl_text = "\n".join(json.dumps(ev, sort_keys=True) for ev in events) + "\n"
    log_leaked_canary = canary in jsonl_text
    if log_leaked_canary and first_divergence is None:
        first_divergence = "canary_leaked_in_events_jsonl"

    if args.events_out is not None:
        args.events_out.parent.mkdir(parents=True, exist_ok=True)
        args.events_out.write_text(jsonl_text, encoding="utf-8")
        retained_events_path: str | None = str(args.events_out)
    else:
        with tempfile.NamedTemporaryFile(prefix="fos-sec02-events-", suffix=".jsonl", delete=True) as tf:
            tf.write(jsonl_text.encode("utf-8"))
            tf.flush()
            parsed = [json.loads(ln) for ln in Path(tf.name).read_text(encoding="utf-8").splitlines()]
            assert len(parsed) == len(events)
        retained_events_path = None

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    seen_pairs = Counter((e["case"], e["attempt"]) for e in events)
    passed_cases = [
        c
        for c in expected_names
        if all(
            any(
                e["case"] == c
                and e["attempt"] == a
                and e["first_divergence"] is None
                and not e["leaked_canary"]
                for e in events
            )
            for a in (1, 2)
        )
    ]
    failed_cases = [c for c in expected_names if c not in passed_cases]
    missing = sorted(
        f"{c}@attempt={a}"
        for c in expected_names
        for a in (1, 2)
        if seen_pairs[(c, a)] == 0
    )
    unexpected = sorted({e["case"] for e in events} - set(expected_names))
    duplicates = sorted(f"{c}@attempt={a}" for (c, a), n in seen_pairs.items() if n > 1)
    ok_all = (
        len(failed_cases) == 0
        and not missing
        and not unexpected
        and not duplicates
        and unknown_refused
        and not log_leaked_canary
        and len(passed_cases) == len(FROZEN_CASES)
    )

    summary = {
        "tree": tree,
        "run": run_id,
        "evidence_class": "Simulated",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": len(passed_cases),
        "cases_failed": len(failed_cases),
        "events_logged": len(events),
        "events_out": retained_events_path,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "unknown_case_refused": unknown_refused,
        "leaked_canary": log_leaked_canary,
        "first_divergence": first_divergence,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
