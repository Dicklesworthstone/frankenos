#!/usr/bin/env python3
"""HST.02 G1 end-to-end harness (`fos-7gco`) for the isolated Hosted Service Plane MVP.

Drives the compiled `hosted-plane` binary across two clean-fixture attempts over real
Unix-domain sockets (`nerve.sock` and `mcp.sock`), verifies isolated Witness/Depot/Atlas
rebuild, lost-ack deduplication, advisory lease conflict, honest COOPERATIVE_GATE /
OBSERVE_ONLY posture, post-intent recovery by op_id, clean teardown, and all seeded
negative controls. Emits redacted machine-readable NDJSON events.

Embedding: Hosted (never claims Simulated or Native kernel enforcement).
"""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

PROTECTED_SENTINEL = "HST02_SECRET_PROMPT_DO_NOT_LEAK_9481"
FROZEN_CASES = ("fos-b327", "fos-m58s", "fos-p7br", "fos-go0s", "fos-7gco")
NEGATIVE_FAULTS = (
    "live-path",
    "tamper-witness",
    "posture-escalation",
    "mismatched-reqid",
    "foreign-replay",
)


def host_os():
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    return sys_name


def run_cmd(cmd, timeout=60):
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip(), elapsed_ms


def main():
    parser = argparse.ArgumentParser(description="HST.02 G1 Hosted Service Plane E2E")
    parser.add_argument("--bin", required=True, help="Path to compiled hosted-plane binary")
    args = parser.parse_args()

    binary = Path(args.bin).resolve()
    if not binary.is_file():
        print(json.dumps({"result": "did_not_run", "reason": f"missing binary: {binary}"}))
        return 2

    run_id = str(uuid.uuid4())
    os_name = host_os()
    replay_cmd = f"python3 -B scripts/test_hst02_e2e.py --bin {binary}"
    # Keep temp dir short for POSIX sun_path limits (<104 bytes on macOS).
    root = Path(tempfile.mkdtemp(prefix="fos-h2e-", dir="/tmp")).resolve()
    events_path = root / "events.jsonl"

    attempt_digests = []
    all_ok = True
    first_divergence = None
    expected_total = 0
    passed_total = 0
    failed_total = 0
    unrun_total = 0

    try:
        with events_path.open("w", encoding="utf-8") as stream:
            for attempt in (1, 2):
                prof = root / f"a{attempt}"
                rc, out, err, elapsed_ms = run_cmd(
                    [str(binary), "hst02", "--profile", str(prof), "--run", run_id, "--attempt", str(attempt)]
                )
                if PROTECTED_SENTINEL in out or PROTECTED_SENTINEL in err:
                    all_ok = False
                    first_divergence = first_divergence or f"attempt-{attempt}:redaction_breach"
                    failed_total += 1
                    continue
                if rc != 0 or not out:
                    all_ok = False
                    first_divergence = first_divergence or f"attempt-{attempt}:rc={rc}"
                    failed_total += 1
                    continue
                try:
                    report = json.loads(out)
                except ValueError:
                    report = None
                if not isinstance(report, dict):
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"attempt-{attempt}:invalid_json"
                    continue
                if report.get("embedding") != "Hosted":
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"attempt-{attempt}:wrong_embedding"
                if report.get("cleanup_state") != "clean":
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"attempt-{attempt}:socket_leak"
                # Independent teardown check: neither Unix socket may survive!
                if (prof / "nerve.sock").exists() or (prof / "mcp.sock").exists():
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"attempt-{attempt}:lingering_socket"

                seen_cases = set()
                steps = report.get("steps")
                if not isinstance(steps, list):
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"attempt-{attempt}:invalid_steps"
                    steps = []
                for st in steps:
                    if not isinstance(st, dict):
                        all_ok = False
                        failed_total += 1
                        first_divergence = first_divergence or f"attempt-{attempt}:invalid_step_row"
                        continue
                    case_id = st.get("case")
                    if case_id not in FROZEN_CASES:
                        all_ok = False
                        first_divergence = first_divergence or f"foreign_case:{case_id}"
                        failed_total += 1
                        continue
                    seen_cases.add(case_id)
                    expected_total += 1
                    if st.get("passed") is True and st.get("kernel_fencing") is False:
                        passed_total += 1
                    else:
                        failed_total += 1
                        all_ok = False
                        first_divergence = first_divergence or f"a{attempt}:{case_id}/{st.get('step_name')}"
                    ev = dict(st, elapsed_ms=elapsed_ms, fixture_digest=report.get("fixture_digest"), replay_cmd=replay_cmd)
                    stream.write(json.dumps(ev) + "\n")

                missing = [c for c in FROZEN_CASES if c not in seen_cases]
                if missing:
                    all_ok = False
                    unrun_total += len(missing)
                    first_divergence = first_divergence or f"a{attempt}:missing_cases={missing}"

                cut_dig = report.get("cut_digest")
                fix_dig = report.get("fixture_digest")
                if isinstance(cut_dig, str) and cut_dig and isinstance(fix_dig, str) and fix_dig:
                    attempt_digests.append((cut_dig, fix_dig))
                else:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:missing_digest"

            # Clean-fixture repeatability check: attempts 1 and 2 MUST produce identical cut & fixture digests!
            if len(attempt_digests) != 2 or attempt_digests[0] != attempt_digests[1]:
                all_ok = False
                failed_total += 1
                first_divergence = first_divergence or "attempt_digest_mismatch"

            # Seeded negative controls: every fault MUST fail closed (unexpected success fails the run!).
            for fault in NEGATIVE_FAULTS:
                nprof = root / f"n-{fault[:6]}"
                rc, out, err, elapsed_ms = run_cmd(
                    [str(binary), "negative-control", "--profile", str(nprof), "--fault", fault]
                )
                expected_total += 1
                if PROTECTED_SENTINEL in out or PROTECTED_SENTINEL in err:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"neg-{fault}:redaction_breach"
                    continue
                if rc != 0 or not out:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"neg-{fault}:rc={rc}"
                    continue
                try:
                    neg = json.loads(out)
                except ValueError:
                    neg = None
                if not isinstance(neg, dict):
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"neg-{fault}:invalid_json"
                    continue
                if neg.get("detected") is True and neg.get("embedding") == "Hosted":
                    passed_total += 1
                else:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"neg-{fault}:undetected"
                neg_ev = dict(
                    run=run_id,
                    attempt=0,
                    case=neg.get("case"),
                    step_name=f"negative_control_{fault}",
                    os=os_name,
                    embedding="Hosted",
                    adapter="unix-domain-socket",
                    posture="COOPERATIVE_GATE",
                    kernel_fencing=False,
                    detected=neg.get("detected"),
                    reason=neg.get("reason"),
                    elapsed_ms=elapsed_ms,
                    replay_cmd=replay_cmd,
                )
                stream.write(json.dumps(neg_ev) + "\n")

            verdict = "passed" if (all_ok and expected_total > 0 and failed_total == 0 and unrun_total == 0) else (
                "failed" if failed_total > 0 else "did_not_run"
            )
            summary = {
                "run": run_id,
                "target": "hosted-plane/hst02",
                "os": os_name,
                "embedding": "Hosted",
                "adapter": "unix-domain-socket",
                "postures_verified": ["COOPERATIVE_GATE", "OBSERVE_ONLY"],
                "kernel_fencing": False,
                "exclusions": ["native_kernel_enforcement", "linux_namespace_confinement_hst03", "frankensqlite_sta02"],
                "fixture_digest": attempt_digests[0][1] if attempt_digests else None,
                "cut_digest": attempt_digests[0][0] if attempt_digests else None,
                "expected": expected_total,
                "passed": passed_total,
                "failed": failed_total,
                "unrun": unrun_total,
                "first_divergence": first_divergence,
                "result": verdict,
                "replay_cmd": replay_cmd,
            }
            stream.write(json.dumps(summary) + "\n")
            print(json.dumps(summary), flush=True)
            return 0 if verdict == "passed" else 1
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
