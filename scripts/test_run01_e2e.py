#!/usr/bin/env python3
"""RUN.01 G3 (fos-2bgmd: fos-b9yp, fos-owp7, fos-jqm8, fos-46tm, fos-x1v6) Shell E2E harness.

Compares compiled `fos-sh` byte-for-byte against live `/bin/dash` (or `/bin/sh`) over a pinned
POSIX script corpus including nested substitutions with quoted delimiters, runs a real SIGINT
blocked-reader comparison, and runs `fos-sh --run01-self-test` against `nerve/`.

Invocation:
  python3 -IB scripts/test_run01_e2e.py --bin <path-to-fos-sh> [--nerve-dir nerve]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any


CORPUS: list[tuple[str, str]] = [
    (
        "nested-subst-quoted-delims",
        r'''printf '<%s>\n' "alpha $(printf '%s' 'b | c; d')" "" "outer $(printf '%s' "mid $(printf '%s' 'inner | ) x')")"''',
    ),
    (
        "ifs-splitting-vs-quoted",
        r'''x="one   two"; printf '[%s]\n' $x "$x" '' "a'b"''',
    ),
    (
        "pipeline-and-or-status",
        r'''printf 'alpha\nbeta\ngamma\n' | grep b | tr a-z A-Z && echo OK || echo FAIL''',
    ),
    (
        "if-for-func-local",
        r'''f() { local v=inside; echo "$v:$1"; }; v=outside; f arg1; echo "$v"; for k in a "b c" d; do printf '(%s)' "$k"; done; echo ""''',
    ),
    (
        "negated-pipeline-exit",
        r'''! false && echo NEG_OK; ! true || echo NEG_FAIL''',
    ),
]


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def find_dash() -> str | None:
    for cand in ("/bin/dash", shutil.which("dash"), "/bin/sh"):
        if cand and Path(cand).is_file():
            return cand
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RUN.01 G3 fos-sh differential E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-sh binary")
    parser.add_argument("--nerve-dir", default="nerve", help="Directory containing .nerve schemas")
    args = parser.parse_args(argv)

    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_FOS_SH_BIN"}, indent=2))
        return 2
    dash_path = find_dash()
    if not dash_path:
        print(json.dumps({"status": "did-not-run", "code": "MISSING_DASH_REFERENCE"}, indent=2))
        return 2

    run_id = f"run01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_RUN01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    step = 0

    # 1. Differential script corpus: fos-sh vs live dash (fos-b9yp)
    for name, script in CORPUS:
        step += 1
        t0 = time.monotonic()
        p_fos = subprocess.run(
            [str(bin_path), "-c", script],
            capture_output=True,
            check=False,
            timeout=15,
        )
        p_ref = subprocess.run(
            [dash_path, "-c", script],
            capture_output=True,
            check=False,
            timeout=15,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        fos_out = p_fos.stdout.decode("utf-8", "replace")
        ref_out = p_ref.stdout.decode("utf-8", "replace")
        div = None
        if p_fos.returncode != p_ref.returncode:
            div = f"exit mismatch: fos-sh={p_fos.returncode} dash={p_ref.returncode}"
        elif fos_out != ref_out:
            div = f"stdout mismatch: fos-sh={fos_out!r} dash={ref_out!r}"
        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": step,
            "case": f"fos-b9yp:{name}",
            "evidence_class": "Hosted",
            "reference": dash_path,
            "expected": {"exit": p_ref.returncode, "stdout_sha": hashlib.sha256(ref_out.encode()).hexdigest()[:16]},
            "observed": {"exit": p_fos.returncode, "stdout_sha": hashlib.sha256(fos_out.encode()).hexdigest()[:16]},
            "first_divergence": div,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": f"fos-sh -c '<corpus:{name}>'",
        })

    # 2. Live SIGINT on dash blocked-reader pipeline (`cat | cat`) to confirm 128+SIGINT (130) exit (fos-46tm)
    step += 1
    t0 = time.monotonic()
    proc_dash = subprocess.Popen(
        [dash_path, "-c", "cat | cat"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        time.sleep(0.15)
        os.killpg(proc_dash.pid, signal.SIGINT)
        dash_rc = proc_dash.wait(timeout=5)
    except Exception:
        try:
            os.killpg(proc_dash.pid, signal.SIGKILL)
        except OSError:
            pass
        proc_dash.wait()
        raise
    finally:
        for pipe in (proc_dash.stdin, proc_dash.stdout, proc_dash.stderr):
            if pipe is not None:
                pipe.close()
    ref_sigint = 128 + (-dash_rc) if dash_rc < 0 else dash_rc
    events.append({
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": "fos-46tm:dash-sigint-ref",
        "evidence_class": "Hosted",
        "reference": dash_path,
        "expected": {"sigint_exit": 130},
        "observed": {"sigint_exit": ref_sigint, "raw_rc": dash_rc},
        "first_divergence": None if ref_sigint == 130 else f"unexpected dash sigint exit {dash_rc}",
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "replay_cmd": "dash SIGINT reference check",
    })

    # 3. Two clean self-test attempts verifying fos-b9yp, fos-owp7, fos-jqm8, fos-46tm + canary redaction
    digests: list[str] = []
    for attempt in (1, 2):
        step += 1
        env = os.environ.copy()
        env["FOS_RUN01_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path), "--run01-self-test", "--nerve-dir", args.nerve_dir],
            capture_output=True,
            env=env,
            check=False,
            timeout=15,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        raw_out = proc.stdout.decode("utf-8", "replace")
        raw_err = proc.stderr.decode("utf-8", "replace")
        leaked = canary in raw_out or canary in raw_err
        payload = None
        try:
            payload = json.loads(raw_out)
        except ValueError:
            payload = None
        div = None
        if leaked:
            div = "canary leaked in fos-sh output"
        elif proc.returncode != 0:
            div = f"self-test exit {proc.returncode}: {raw_err.strip()}"
        elif not isinstance(payload, dict) or payload.get("all_passed") is not True:
            div = f"self-test failed: {raw_out.strip()}"
        elif payload.get("sigint_exit_code") != ref_sigint:
            div = f"sigint exit mismatch: {payload.get('sigint_exit_code')} != {ref_sigint}"
        dig = hashlib.sha256(canonical(payload or {}).encode()).hexdigest()[:16]
        digests.append(dig)
        events.append({
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": step,
            "case": "fos-x1v6:self-test",
            "evidence_class": "Hosted",
            "expected": {"all_passed": True, "sigint_exit_code": 130},
            "observed": {"exit": proc.returncode, "digest": dig},
            "first_divergence": div,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "fos-sh --run01-self-test --nerve-dir nerve",
        })

    # 4. Nobody reads the output (fos-gmu0o.19). The shell fails and says why, and it runs no
    # command after that.
    with tempfile.TemporaryDirectory(prefix="run01-") as scratch:
        script = f"echo lost\ntouch {scratch}/later\n"
        for how, argv, stdin, later in (
            ("-c", ["-c", "echo lost"], b"", False),
            ("stdin", [], script.encode(), False),
            ("stdin-read", [], script.encode(), True),
        ):
            step += 1
            t0 = time.monotonic()
            read_end, write_end = os.pipe()
            if not later:
                os.close(read_end)
            proc = subprocess.run([str(bin_path), *argv], input=stdin, stdout=write_end,
                                  stderr=subprocess.PIPE, check=False, timeout=15)
            os.close(write_end)
            if later:
                os.close(read_end)
            raw_err = proc.stderr.decode("utf-8", "replace")
            expected = {"exit": 0 if later else 1, "says_why": not later, "later_command_ran": later}
            observed = {
                "exit": proc.returncode,
                "says_why": raw_err.startswith("fos-sh: input or output failed: "),
                "later_command_ran": os.path.exists(f"{scratch}/later"),
            }
            events.append({
                "run": run_id,
                "attempt": "attempt-1",
                "step": step,
                "case": f"fos-gmu0o.19:unread-output:{how}",
                "evidence_class": "Hosted",
                "expected": expected,
                "observed": observed,
                "first_divergence": None if observed == expected else f"{observed} {raw_err[:200]!r}",
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "replay_cmd": "fos-sh with a closed pipe as its standard output",
            })

    deterministic = len(digests) == 2 and digests[0] == digests[1]
    failed = sum(1 for e in events if e["first_divergence"] is not None) + (0 if deterministic else 1)

    with tempfile.NamedTemporaryFile(prefix="run01-", suffix=".jsonl", mode="w", delete=False) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    print(json.dumps({
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Hosted",
        "reference_shell": dash_path,
        "cases_total": len(events),
        "cases_passed": sum(1 for e in events if e["first_divergence"] is None),
        "cases_failed": failed,
        "deterministic": deterministic,
        "attempt_digest": digests[0] if digests else "",
        "events_path": events_path,
    }, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
