#!/usr/bin/env python3
"""STA.05 G1 (`fos-n9d38` / `fos-zot`) integrated E2E harness for `depotd`.

Runs all 6 Depot contract scenarios across BOTH `Simulated` and `Hosted`
embeddings against the compiled `depotd` binary, keeping `Simulated` and
`Hosted` evidence strictly separated:
  - `tamper-at-seal` (`fos-fxx`, FOS-INV-22): 1-byte post-digest tamper fails
    seal closed and leaves manifest unreachable.
  - `cancel-reclaim-preserve-neighbor` (`fos-ls4`): cancelled install refuses
    late commit, reclaims orphan, and preserves independently rooted neighbor.
  - `restart-live-kernel-pin` (`fos-o51`): restart fences sweep until
    `ReopenDepotPins`, preserves live kernel-pinned sealed executable, refaults
    exact bytes, then reclaims after pin release.
  - `crash-both-sides-provisional-transfer` (`fos-s6s`): crash before owner
    commit preserves unresolved provisional hold until owner abort; crash after
    root commit before WAL drop reconciles to `Transferred` and preserves root.
  - `race-mark-dedup-sweep-restart` (`fos-uuz`): paused mark raced with dedup
    recreate + restart rejects stale sweep generation and preserves fresh object.
  - `domain-isolation` (`§21.1`, `§22.11`): cross-domain lookup returns
    `NotFound` identically to an absent digest (zero existence oracle) and never
    dedup-hits across sharing domains.

Prerequisites:
  - Python 3.11+
  - Compiled `depotd` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sta05_e2e.py --bin <path-to-depotd>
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

SCENARIOS: tuple[tuple[str, str, dict[str, Any]], ...] = (
    (
        "tamper-at-seal",
        "fos-fxx",
        {"seal_rejected_mismatch": True, "manifest_unreachable": True},
    ),
    (
        "cancel-reclaim-preserve-neighbor",
        "fos-ls4",
        {"late_commit_refused": True, "orphan_reclaimed": True, "neighbor_intact": True},
    ),
    (
        "restart-live-kernel-pin",
        "fos-o51",
        {
            "fenced_before_reopen": True,
            "preserved_under_kernel_pin": True,
            "refault_exact": True,
            "reclaimed_after_release": True,
        },
    ),
    (
        "crash-both-sides-provisional-transfer",
        "fos-s6s",
        {
            "side_a_preserved_unresolved": True,
            "side_a_reclaimed_after_abort": True,
            "side_b_reconciled_transferred": True,
            "side_b_preserved_rooted": True,
        },
    ),
    (
        "race-mark-dedup-sweep-restart",
        "fos-uuz",
        {
            "candidate_marked": True,
            "dedup_bumped_gen": True,
            "preserved_in_place": True,
            "stale_gen_rejected": True,
            "new_gen_preserved_after_restart": True,
        },
    ),
    (
        "domain-isolation",
        "fos-fxx",
        {
            "cross_domain_indistinguishable_not_found": True,
            "no_cross_domain_dedup": True,
        },
    ),
)

FROZEN_CASES: tuple[str, ...] = tuple(
    f"{emb.lower()}-{unit}-{scenario}"
    for emb in ("Simulated", "Hosted")
    for scenario, unit, _ in SCENARIOS
)


def make_scratch_dir() -> Path:
    base = Path(os.environ.get("BIG_SCRATCH") or tempfile.gettempdir())
    cand = base / f"sta05-{uuid.uuid4().hex[:8]}"
    try:
        cand.mkdir(parents=True, exist_ok=True)
        probe = cand / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        return cand
    except OSError:
        fallback = Path(tempfile.gettempdir()) / f"sta05-{uuid.uuid4().hex[:8]}"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def main() -> int:
    parser = argparse.ArgumentParser(description="STA.05 G1 depotd integrated E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled depotd binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sta05-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA05_{uuid.uuid4().hex[:10]}"
    scratch = make_scratch_dir()
    events: list[dict[str, Any]] = []
    by_embedding: dict[str, dict[str, int]] = {
        "Simulated": {"passed": 0, "failed": 0},
        "Hosted": {"passed": 0, "failed": 0},
    }

    for emb in ("Simulated", "Hosted"):
        for scenario, unit, expected_flags in SCENARIOS:
            case_id = f"{emb.lower()}-{unit}-{scenario}"
            cmd = [str(bin_path), "scenario", scenario]
            replay = f"depotd scenario {scenario}"
            if emb == "Hosted":
                hdir = scratch / f"hosted-{scenario}"
                cmd.extend(["--hosted-dir", str(hdir)])
                replay += " --hosted-dir <tmp>"
            env = os.environ.copy()
            env["FOS_STA05_CANARY"] = canary
            t0 = time.monotonic()
            proc = subprocess.run(
                cmd,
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

            ok = False
            detail = "ok"
            try:
                payload = json.loads(out)
                mismatches = [
                    f"{k}={payload.get(k)!r}!={v!r}"
                    for k, v in expected_flags.items()
                    if payload.get(k) != v
                ]
                if proc.returncode != 0:
                    detail = f"exit={proc.returncode} payload={payload}"
                elif payload.get("status") != "passed":
                    detail = f"status={payload.get('status')!r}"
                elif payload.get("embedding") != emb:
                    detail = f"embedding={payload.get('embedding')!r}!={emb!r}"
                elif payload.get("scenario") != scenario or payload.get("unit") != unit:
                    detail = f"scenario/unit mismatch: {payload}"
                elif mismatches:
                    detail = "flag mismatches: " + ", ".join(mismatches)
                else:
                    ok = True
            except Exception as exc:
                detail = f"parse error: {exc}; rc={proc.returncode}; stdout={out[:200]!r}"

            if ok and not leaked:
                by_embedding[emb]["passed"] += 1
            else:
                by_embedding[emb]["failed"] += 1

            events.append({
                "run": run_id,
                "attempt": "attempt-1",
                "step": len(events) + 1,
                "case": case_id,
                "unit": unit,
                "embedding": emb,
                "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
                "first_divergence": "canary leaked" if leaked else (None if ok else detail),
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": replay,
            })

    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"])
    failed = len(events) - passed
    missing = sorted(set(FROZEN_CASES) - set(seen))
    unexpected = sorted(set(seen) - set(FROZEN_CASES))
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
        "embeddings": by_embedding,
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
