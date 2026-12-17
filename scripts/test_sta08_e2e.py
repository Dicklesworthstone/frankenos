#!/usr/bin/env python3
"""STA.08 G3 (fos-3uook: fos-uwmif, fos-g6uik, fos-hgl71, fos-sj7rg, fos-0c1ty, fos-sulbf, fos-jtrdg)
Update system E2E verification harness.

Drives the compiled `fos-image` Rust binary across every STA.08 unit scenario and
an invalid-case negative control over two clean deterministic attempts, checking
digest identity, redaction of a per-run secret canary, and C5 evidence labels.

Prerequisites:
  - Python 3.11+ (stdlib only)
  - Compiled `fos-image` binary (`--bin <path>`)

Invocation:
  python3 -IB scripts/test_sta08_e2e.py --bin <path-to-fos-image>
"""

from __future__ import annotations

import argparse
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

FROZEN_CASES: tuple[tuple[str, int], ...] = (
    ("fos-uwmif", 0),
    ("fos-g6uik", 0),
    ("fos-hgl71", 0),
    ("fos-sj7rg", 0),
    ("fos-0c1ty", 0),
    ("fos-sulbf", 0),
    ("all", 0),
    ("unknown-sta08-control", 1),
)


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def check_result(case: str, result: dict[str, Any], singles: list[dict[str, Any]]) -> str | None:
    if case == "all":
        expected = [name for name, code in FROZEN_CASES if code == 0 and name != "all"]
        if (result.get("suite") != "sta08" or result.get("cases_passed") != len(expected)
                or [row.get("unit") for row in singles] != expected
                or canonical(result.get("rows")) != canonical(singles)):
            return "aggregate results differ from the complete ordered unit results"
        return None
    if result.get("unit") != case:
        return f"missing or incorrect unit for {case}"
    if case == "fos-uwmif":
        expected_fields = {
            "staging_cuts_verified": 12,
            "esp_writes": 0,
            "cold_publications": 0,
            "expired_index_refused": True,
            "bad_sig_refused": True,
            "mid_stage_cut_preserved_committed": True,
            "esp_a_sha256": hashlib.sha256(b"FOS-ESP-A-STAGE0-FROZEN-V1").hexdigest(),
            "esp_b_sha256": hashlib.sha256(b"FOS-ESP-B-STAGE0-FROZEN-V1").hexdigest(),
        }
    elif case == "fos-g6uik":
        expected_fields = {
            "old_boot_id": 1,
            "new_boot_id": 2,
            "stale_warm_rejected": True,
            "cross_domain_mac_rejected": True,
            "selector_unchanged": True,
            "witness_seals": 10_000,
            "cold_writes_during_seals": 0,
        }
    elif case == "fos-hgl71":
        # Two initial cuts (k=1,2), a cut after a folded credit and one
        # after the final warm write and one before the Witness append.
        expected_fields = {
            "thresholds_verified": 3,
            "crash_cuts_verified": 5,
            "interrupted_credits_refused": 2,
            "recovered_commit_records": 1,
            "fourth_trial_boot_prohibited": True,
            "duplicate_credit_prevented": True,
            "watchdog_rollback_verified": True,
            "max_cold_publications": 5,
        }
    elif case == "fos-sj7rg":
        expected_fields = {
            "final_floor": 3,
            "physical_nv_writes": 2,
            "required_fallback_loss_refused": True,
            "final_reply_recovery_writes": 2,
            "post_separator_denied": True,
            "lost_reply_reconciled_without_double_advance": True,
            "floor_decrease_forbidden": True,
            "below_floor_image_rejected": True,
        }
    elif case == "fos-0c1ty":
        expected_fields = {
            "rolled_back_to": "SLOT-A",
            "spent_grant_refused_after_rollback": True,
        }
    elif case == "fos-sulbf":
        expected_fields = {
            "trial_records_decoded_by_committed": 1,
            "missing_reader_blocked": True,
            "stale_writer_fenced": True,
            "active_write_generation": 2,
            "floor_decision_id": 402,
            "incompatible_fallback_refused": True,
            "reader_loss_at_publish_refused": True,
            "last_reader_pinned": True,
            "old_image_refused": True,
            "recovered_write_format": 2,
            # Trial check, commit, floor receipt and the first recovered write.
            "decoded_after_recovery": 4,
            "dual_corrupt_recovered_slot": "SLOT-B",
            "spent_grant_preserved": True,
        }
    else:
        return f"no independent expectations for {case}"
    for name, value in expected_fields.items():
        if type(result.get(name)) is not type(value) or result[name] != value:
            return f"{case} missing or incorrect {name}"
    return None


def run_attempt(bin_path: Path, run_id: str, attempt: str, canary: str) -> tuple[list[dict[str, Any]], str]:
    events: list[dict[str, Any]] = []
    digests: list[str] = []
    singles: list[dict[str, Any]] = []
    for step, (case_id, expected_exit) in enumerate(FROZEN_CASES, start=1):
        env = os.environ.copy()
        env["FOS_STA08_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path), "sta08", case_id],
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
        payload: dict[str, Any] | None = None
        if expected_exit == 0:
            try:
                parsed = json.loads(proc.stdout.decode("utf-8"))
                if isinstance(parsed, dict):
                    payload = parsed
            except (ValueError, UnicodeDecodeError):
                payload = None

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif proc.returncode != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
        elif expected_exit == 0 and (payload is None or payload.get("status") != "passed"):
            divergence = "expected status=passed JSON payload"
        elif payload is not None:
            divergence = check_result(case_id, payload, singles)
            if divergence is None and case_id != "all":
                singles.append(payload)

        out_digest = hashlib.sha256(
            canonical(payload).encode("utf-8") if payload is not None else proc.stderr
        ).hexdigest()[:16]
        digests.append(f"{case_id}:{out_digest}")
        events.append({
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "evidence_class": "Simulated",
            "qualifies_g3_hil": False,
            "expected": {"exit": expected_exit},
            "observed": {"exit": proc.returncode, "digest": out_digest},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": f"fos-image sta08 {case_id}",
        })
    return events, hashlib.sha256("|".join(digests).encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STA.08 G3 Update System E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-image binary")
    args = parser.parse_args(argv)
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({
            "status": "did-not-run",
            "code": "MISSING_FOS_IMAGE_BIN",
            "path": str(bin_path),
            "evidence_class": "Simulated",
            "qualifies_g3_hil": False,
        }, indent=2, sort_keys=True))
        return 2

    run_id = f"sta08-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA08_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, "attempt-1", canary)
    ev2, dig2 = run_attempt(bin_path, run_id, "attempt-2", canary)
    all_events = [*ev1, *ev2]
    failed = sum(1 for e in all_events if e["first_divergence"] is not None)
    deterministic = dig1 == dig2
    if not deterministic:
        failed += 1

    with tempfile.NamedTemporaryFile(prefix="sta08-", suffix=".jsonl", mode="w", delete=False) as fh:
        for ev in all_events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    summary = {
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Simulated",
        "qualifies_g3_hil": False,
        "cases_total": len(all_events),
        "cases_passed": len(all_events) - sum(1 for e in all_events if e["first_divergence"]),
        "cases_failed": failed,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
