#!/usr/bin/env python3
"""AGT.06 G1 (`fos-lvb12` / `fos-808v`) integrated E2E harness for Mail and enforced path leases:
- `fos-fz7l`: second path alias to same leased object -> conflicting mutation checks actual object authority
- `fos-iucp`: restart after delivery before ack -> resume cursor without duplicates; reboot requires fresh lease
- `fos-rf41`: contend for lease across clearances -> conflict omits reason & protected metadata; forced revoke fence receipt
- `fos-s37n`: forged sender refused & duplicate delivery yields exact one recipient event + taint propagation

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_agt06_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-fz7l-aliased-path-enforces-actual-object-lease-authority", "fos-fz7l"),
    ("fos-iucp-cursor-resumes-across-restart-and-reboot-invalidates-lease", "fos-iucp"),
    ("fos-rf41-cross-clearance-conflict-omits-reason-and-redacts-metadata", "fos-rf41"),
    ("fos-s37n-forged-sender-refused-and-duplicate-delivery-single-event", "fos-s37n"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_AGT06_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "agt06", case_id],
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


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-fz7l":
        if not (p.get("alias_mutation_refused") and p.get("holder_alias_mutation_ok")):
            return f"missing fos-fz7l invariants: {p}"
    elif unit == "fos-iucp":
        if not (p.get("resumed_unacked_without_dup") and p.get("pre_reboot_token_refused") and p.get("fresh_post_reboot_lease_ok")):
            return f"missing fos-iucp invariants: {p}"
    elif unit == "fos-rf41":
        if not (p.get("reason_omitted") and p.get("holder_redacted_low_clearance") and p.get("revoke_no_live_lease")):
            return f"missing fos-rf41 invariants: {p}"
    elif unit == "fos-s37n":
        if not (p.get("forged_sender_refused") and p.get("single_recipient_event") and p.get("taint_label_raised")):
            return f"missing fos-s37n invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.06 G1 mail and leases E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"agt06-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_AGT06_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region agt06 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={err1[:200]!r}"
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
            "fixture": hashlib.sha256(f"{case_id}:agt06".encode()).hexdigest()[:16],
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
