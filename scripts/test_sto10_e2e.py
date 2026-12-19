#!/usr/bin/env python3
"""STO.10 G1 end-to-end harness (`fos-vt0q`) for exhaustive write/flush crash-cut campaign."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import uuid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    args = parser.parse_args()
    binary = Path(args.bin).resolve()
    if not binary.is_file():
        print(json.dumps({"result": "did_not_run", "reason": "missing binary"}))
        return 2

    run_id = str(uuid.uuid4())
    digests = []
    cuts = 0
    for attempt in (1, 2):
        proc = subprocess.run(
            [str(binary), "sto10"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "stderr": proc.stderr.strip()}))
            return 1
        try:
            rep = json.loads(proc.stdout.strip())
        except json.JSONDecodeError as exc:
            print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "reason": f"malformed_json: {exc}"}))
            return 1
        if not isinstance(rep, dict):
            print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "reason": "non_object_report"}))
            return 1
        if not (
            rep.get("all_passed") is True
            and rep.get("fos_zhab") is True
            and rep.get("fos_iyxc") is True
            and rep.get("fos_8het") is True
        ):
            print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "report": rep}))
            return 1
        cuts_expected = rep.get("cuts_expected")
        cuts_executed = rep.get("cuts_executed")
        if (
            isinstance(cuts_expected, bool)
            or not isinstance(cuts_expected, int)
            or isinstance(cuts_executed, bool)
            or not isinstance(cuts_executed, int)
            or cuts_expected <= 0
            or cuts_executed != cuts_expected
        ):
            print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "reason": "omitted_cuts"}))
            return 1
        digest = rep.get("campaign_digest")
        if not isinstance(digest, str) or not digest:
            print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "reason": "missing_campaign_digest"}))
            return 1
        cuts = cuts_executed
        digests.append(digest)

    if len(digests) != 2 or digests[0] != digests[1]:
        print(json.dumps({"run": run_id, "result": "failed", "reason": "non_deterministic_campaign_digest"}))
        return 1
    print(json.dumps({"run": run_id, "target": "ffsd/sto10", "embedding": "Simulated", "cuts_executed": cuts, "campaign_digest": digests[0], "attempts": 2, "result": "passed"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
