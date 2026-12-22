#!/usr/bin/env python3
"""NUC.08 G1 (`fos-9qmnm` / `fos-ekdc`) integrated E2E harness for completion rings:
split writable/authoritative ring pages, corrupt proposed head refusal, wrapped LINK
chain atomic reservation & synchronous RING_FULL, pre-consumption cancellation fencing,
registered-buffer & retired-credit generation fencing, explicit polling bindings & DEC-53
shared-ring upgrade refusal, and multishot credit exhaustion + saturation cancel (`FOS-INV-28`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc08_e2e.py --bin <path-to-fos-nucleus-region>
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-3f4p-corrupt-proposed-head-and-page-separation", "fos-3f4p"),
    ("fos-ks0q-wrapped-link-chain-ring-full-no-prefix", "fos-ks0q"),
    ("fos-hfgw-pre-consumption-cancel-and-stale-gen-refusal", "fos-hfgw"),
    ("fos-71r7-stale-buf-gen-and-retired-credits-fenced", "fos-71r7"),
    ("fos-r83j-revoked-delegation-and-mismatched-upgrade-nonce", "fos-r83j"),
    ("fos-mw0o-multishot-credit-exhaustion-saturation-cancel", "fos-mw0o"),
    ("fos-9qmnm-1-bad-entry-mid-batch-completes-neighbors", "fos-9qmnm.1"),
    ("fos-9qmnm-1-bad-entry-in-link-chain-and-incomplete-link", "fos-9qmnm.1"),
    ("fos-9qmnm-1-ten-million-ops-constant-memory-oom-complete", "fos-9qmnm.1"),
    ("fos-9qmnm-1-pilot-defects-stale-op-gen-and-buf-gen-advance", "fos-9qmnm.1"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC08_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "nuc08", case_id],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=120,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def git_source_tree() -> str:
    try:
        head = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if head.returncode == 0 and head.stdout.strip():
            return head.stdout.strip()
    except Exception:
        pass
    return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.08 G1 Completion Rings E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({
            "status": "did-not-run",
            "source_tree": git_source_tree(),
            "target": f"{platform.system().lower()}-{platform.machine().lower()}",
            "embedding": "Simulated",
            "reason": f"missing binary {bin_path}",
            "replay_cmd": "python3 -IB scripts/test_nuc08_e2e.py --bin <fos-nucleus-region>",
        }))
        return 2
    if not FROZEN_CASES:
        print(json.dumps({
            "status": "did-not-run",
            "source_tree": git_source_tree(),
            "target": f"{platform.system().lower()}-{platform.machine().lower()}",
            "embedding": "Simulated",
            "reason": "zero frozen cases configured",
            "replay_cmd": "python3 -IB scripts/test_nuc08_e2e.py --bin <fos-nucleus-region>",
        }))
        return 2

    run_id = f"nuc08-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC08_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc08 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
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

    first_div = next(
        (
            f"{e['case']}: {e['first_divergence']}"
            for e in events
            if e["first_divergence"] is not None
        ),
        None,
    )
    summary = {
        "run": run_id,
        "source_tree": git_source_tree(),
        "target": f"{platform.system().lower()}-{platform.machine().lower()}",
        "embedding": "Simulated",
        "evidence_class": "Simulated",
        "inputs_or_seed": f"frozen_cases={len(FROZEN_CASES)}",
        "expected": f"{len(FROZEN_CASES)}/{len(FROZEN_CASES)} deterministic passes, zero canary leaks",
        "observed": f"{passed}/{len(FROZEN_CASES)} passed, {failed} failed",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "first_divergence": first_div,
        "replay_cmd": "python3 -IB scripts/test_nuc08_e2e.py --bin <fos-nucleus-region>",
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
