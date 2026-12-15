#!/usr/bin/env python3
"""STO.05 G1 end-to-end harness (`fos-3gdx`) for `ffsd` ext4 root server."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

REQUIRED_KEYS = ("fos_by1f", "fos_cn1w", "fos_ea7s", "fos_g6br", "fos_gknz", "fos_h3x2", "fos_mhng", "fos_x7yw")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    args = parser.parse_args()
    binary = Path(args.bin).resolve()
    if not binary.is_file():
        print(json.dumps({"result": "did_not_run", "reason": "missing binary"}))
        return 2

    run_id = str(uuid.uuid4())
    root = Path(tempfile.mkdtemp(prefix="fos-s05-", dir="/tmp")).resolve()
    digests = []
    try:
        for attempt in (1, 2):
            img = root / f"ext4-{attempt}.img"
            proc = subprocess.run(
                [str(binary), "sto05", "--image", str(img)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "stderr": proc.stderr.strip()}))
                return 1
            rep = json.loads(proc.stdout.strip())
            if not rep.get("all_passed") or not all(rep.get(k) is True for k in REQUIRED_KEYS):
                print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "report": rep}))
                return 1
            digests.append(rep.get("fixture_digest"))

        if len(digests) != 2 or digests[0] != digests[1]:
            print(json.dumps({"run": run_id, "result": "failed", "reason": "non_deterministic_fixture_digest"}))
            return 1
        print(json.dumps({"run": run_id, "target": "ffsd/sto05", "embedding": "Simulated+Hosted", "fixture_digest": digests[0], "attempts": 2, "result": "passed"}))
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
