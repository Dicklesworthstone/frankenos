#!/usr/bin/env python3
"""HST.03 G1 end-to-end harness (`fos-exeh`): Linux confinement probe, truthful posture,
hosted egress broker, prompt-injection refusal (§22.13), mid-session grant withdrawal,
and independent seam-bypass observer detection (§31.6).

Embedding: Hosted (truthfully reports host OS and achieved mediation level).
"""

import argparse
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

PROTECTED_SECRET = "HST03_EXFIL_SECRET_TOKEN_7721"
FROZEN_CASES = ("fos-bx8n", "fos-jin4", "fos-wt91", "fos-exeh")


def host_os():
    s = platform.system().lower()
    return "macos" if s == "darwin" else s


def main():
    parser = argparse.ArgumentParser(description="HST.03 G1 Hosted Confinement & Broker E2E")
    parser.add_argument("--bin", required=True, help="Path to compiled hosted-plane binary")
    args = parser.parse_args()

    binary = Path(args.bin).resolve()
    if not binary.is_file():
        print(json.dumps({"result": "did_not_run", "reason": f"missing binary: {binary}"}))
        return 2

    run_id = str(uuid.uuid4())
    os_name = host_os()
    replay_cmd = f"python3 -B scripts/test_hst03_e2e.py --bin {binary}"
    root = Path(tempfile.mkdtemp(prefix="fos-h3e-", dir="/tmp")).resolve()
    events_path = root / "events.jsonl"

    digests = []
    all_ok = True
    first_divergence = None
    expected_total = 0
    passed_total = 0
    failed_total = 0
    unrun_total = 0
    achieved_posture = None

    try:
        with events_path.open("w", encoding="utf-8") as stream:
            for attempt in (1, 2):
                prof = root / f"a{attempt}"
                t0 = time.monotonic()
                proc = subprocess.run(
                    [str(binary), "hst03", "--profile", str(prof), "--run", run_id, "--attempt", str(attempt)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=60,
                    check=False,
                )
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                out, err = proc.stdout.strip(), proc.stderr.strip()
                if PROTECTED_SECRET in out or PROTECTED_SECRET in err:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:redaction_breach"
                    continue
                if proc.returncode != 0 or not out:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:rc={proc.returncode}"
                    continue
                try:
                    report = json.loads(out)
                except ValueError:
                    report = None
                if not isinstance(report, dict):
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:invalid_json"
                    continue
                achieved_posture = report.get("achieved_posture")
                if report.get("embedding") != "Hosted" or report.get("kernel_fencing") is not False:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:dishonest_posture"
                if report.get("cleanup_state") != "clean" or (prof / "broker.sock").exists():
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:broker_socket_leak"

                seen = set()
                steps = report.get("steps")
                if not isinstance(steps, list):
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:invalid_steps"
                    steps = []
                for st in steps:
                    if not isinstance(st, dict):
                        all_ok = False
                        failed_total += 1
                        first_divergence = first_divergence or f"a{attempt}:invalid_step_row"
                        continue
                    cid = st.get("case")
                    if cid not in FROZEN_CASES:
                        all_ok = False
                        failed_total += 1
                        first_divergence = first_divergence or f"foreign_case:{cid}"
                        continue
                    seen.add(cid)
                    expected_total += 1
                    if st.get("passed") is True and st.get("kernel_fencing") is False:
                        passed_total += 1
                    else:
                        failed_total += 1
                        all_ok = False
                        first_divergence = first_divergence or f"a{attempt}:{cid}/{st.get('step_name')}"
                    stream.write(
                        json.dumps(dict(st, elapsed_ms=elapsed_ms, fixture_digest=report.get("fixture_digest"), replay_cmd=replay_cmd))
                        + "\n"
                    )
                missing = [c for c in FROZEN_CASES if c not in seen]
                if missing:
                    all_ok = False
                    unrun_total += len(missing)
                    first_divergence = first_divergence or f"a{attempt}:missing={missing}"
                fix_dig = report.get("fixture_digest")
                if isinstance(fix_dig, str) and fix_dig:
                    digests.append(fix_dig)
                else:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:missing_digest"

            if len(digests) != 2 or digests[0] != digests[1]:
                all_ok = False
                failed_total += 1
                first_divergence = first_divergence or "attempt_digest_mismatch"

            verdict = "passed" if (all_ok and expected_total > 0 and failed_total == 0 and unrun_total == 0) else (
                "failed" if failed_total > 0 else "did_not_run"
            )
            summary = {
                "run": run_id,
                "target": "hosted-plane/hst03",
                "os": os_name,
                "embedding": "Hosted",
                "adapter": "hosted-egress-broker",
                "achieved_posture": achieved_posture,
                "kernel_fencing": False,
                "exclusions": ["native_kernel_enforcement", "hst03_g2_native_policy_recheck"]
                + (["linux_namespace_seccomp_confinement"] if os_name == "macos" else []),
                "fixture_digest": digests[0] if digests else None,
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
