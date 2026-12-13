"""Exercise an exact exported candidate without changing its files or issuing builds.

After bash scripts/check.sh [--staged], run
python3 -B scripts/test_landing_e2e.py REPORT with the same HEAD/index.
Requires Python 3.11+, Git, Bash and offline Cargo metadata. Each invocation
retains its private controls and events in the scratch directory. No worker
or service is left running. A success here qualifies only the runner.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

import landing_gate as gate


CASES = {
    "original": (2, "passed  cargo-test"),
    "unavailable": (2, "did not run  check"),
    "timeout": (2, "did not run  cargo-test"),
    "failure-before-timeout": (1, "failed  runner-controls"),
    "empty": (2, "did not run  runner-controls"),
    "missing": (2, "did not run  security-spec"),
    "mixed": (1, "failed  runner-controls"),
    "wrong-worker": (1, "remote worker mismatch"),
    "interrupted": (1, "malformed receipt JSON"),
    "spliced": (1, "stale receipt"),
    "forged": (1, "stale receipt"),
}


def interrupted_failure(manifest, canary):
    # Reproduce the verbose protocol with a deliberately failing control.
    # stdout ends mid-line. The named unittest failure must survive on stderr.
    command = [sys.executable, "-IB", "-c", """
import sys, time, unittest
secret = sys.argv.pop()
class Landing(unittest.TestCase):
    def test_ordered_triples(self):
        print(secret, end="", flush=True)
        self.fail(secret)
unittest.main(verbosity=2, exit=False)
time.sleep(30)
""", canary]
    control = dict(manifest, commands={"runner-controls": command})
    receipt, = gate.execute(control, [], timeout=5)["receipts"]
    gate.require(receipt["exit"] is None and "runner timeout" in receipt["log"]
                 and " ... FAIL\n" in receipt["log"] and canary not in receipt["log"],
                 "interrupted control missing or unredacted")
    return receipt["log"]


def variant(name, original, failure, canary):
    report = copy.deepcopy(original)
    manifest, rows = report["manifest"], report["receipts"]
    by_name = {r["target"]: i for i, r in enumerate(rows)}

    def replace(target, rc, log=""):
        rows[by_name[target]] = gate.record(manifest, target, rc, log)

    if name in ("unavailable", "mixed"):
        replace("check", 103)
    if name == "mixed":
        replace("runner-controls", failure.returncode, failure.stdout)
    elif name == "timeout":
        replace("cargo-test", None, "runner timeout")
    elif name == "failure-before-timeout":
        replace("runner-controls", None, interrupted_failure(manifest, canary))
    elif name == "empty":
        replace("runner-controls", 0, "Ran 0 tests in 0.01s\nOK")
    elif name == "missing":
        rows.pop(by_name["security-spec"])
    elif name == "wrong-worker":
        log = rows[by_name["check"]]["log"]
        replace("check", 0, log.replace("[RCH] remote ", "[RCH] remote foreign-"))
    elif name == "interrupted":
        raw = json.dumps(report)
        return raw[:len(raw) // 2]
    elif name == "spliced":
        other = dict(manifest, run=str(uuid.uuid4()))
        for i in range(len(rows) // 2, len(rows)):
            row = rows[i]
            rows[i] = gate.record(other, row["target"], row["exit"], row["log"])
    elif name == "forged":
        rows[by_name["cargo-test"]]["log"] += "\ntest forged ... ok"
    return json.dumps(report)


def campaign(path):
    report = gate.decode(path.read_text())
    manifest = report["manifest"]
    run = str(uuid.UUID(manifest["run"]))
    gate.require(path.stem == run, "wrong attempt")
    directory = Path(tempfile.mkdtemp(prefix="fos-controls-", dir=os.getenv("BIG_SCRATCH")))
    print(f"events={directory / 'events.jsonl'}", flush=True)
    command = ["bash", "scripts/check.sh"]
    if manifest["mode"] == "staged":
        command.append("--staged")
    canary = uuid.uuid4().hex
    failure = subprocess.run([sys.executable, "-IB", "-c",
                              "import sys; print(sys.stdin.readline()); assert False"],
                             text=True, input=canary, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=30)
    gate.require(failure.returncode == 1 and "AssertionError" in failure.stdout
                 and canary in failure.stdout, "negative control did not execute")
    failed, seen = [], set()
    with (directory / "events.jsonl").open("x") as events:
        for step, (name, (expected, diagnostic)) in enumerate(CASES.items(), 1):
            started = time.monotonic()
            folder = directory / name
            folder.mkdir()
            data = variant(name, report, failure, canary)
            gate.require(canary not in data, "unredacted fixture")
            candidate = folder / path.name
            candidate.write_text(data)
            result = subprocess.run([*command, "--verify", str(candidate)], cwd=gate.ROOT,
                                    capture_output=True, text=True, timeout=180)
            output = result.stdout + result.stderr
            gate.require(canary not in output, "unredacted diagnostic")
            valid = result.returncode == expected and diagnostic in output
            if name == "mixed":
                valid &= "did not run  check" in output and "passed  cargo-test" in output
            if not valid:
                failed.append(name)
            gate.require(name in CASES and name not in seen, "duplicate or foreign event")
            seen.add(name)
            event = dict(run=run, attempt=directory.name, case=name, step=step,
                         tree=manifest["tree"], fixture=hashlib.sha256(data.encode()).hexdigest(),
                         expected=expected, observed=result.returncode, reason=diagnostic,
                         matched=valid, elapsed_ms=round((time.monotonic() - started) * 1000),
                         first_divergence=failed[0] if failed else None)
            print(json.dumps(event), file=events, flush=True)
            print(name, result.returncode, "matched" if valid else "diverged", flush=True)
    missing = sorted(set(CASES) - seen)
    print(json.dumps(dict(expected=len(CASES), passed=len(seen) - len(failed),
                          failed=failed, unrun=missing)))
    return 1 if failed else 2 if missing else 0


if __name__ == "__main__":
    sys.exit(campaign(Path(sys.argv[1])))
