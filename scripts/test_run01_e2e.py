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
import unittest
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


def _scratch_dir() -> str | None:
    return os.getenv("BIG_SCRATCH") or None


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def parse_json_object(raw: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _eq_int(value: Any, expected: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value == expected


def _decode_partial(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def validate_self_test_payload(payload: dict[str, Any] | None, expected_sigint: int) -> str | None:
    if not isinstance(payload, dict):
        return "self-test returned non-object JSON"
    if (
        payload.get("embedding") != "Hosted"
        or payload.get("all_passed") is not True
        or payload.get("fos_b9yp") is not True
        or payload.get("fos_owp7") is not True
        or payload.get("fos_jqm8") is not True
        or payload.get("fos_46tm") is not True
    ):
        return "self-test contract flags failed"
    nerve_methods = payload.get("nerve_methods")
    if not (_is_exact_int(nerve_methods) and nerve_methods > 0):
        return f"invalid nerve_methods: {nerve_methods!r}"
    if not _eq_int(payload.get("sigint_exit_code"), expected_sigint):
        return f"sigint exit mismatch: {payload.get('sigint_exit_code')!r} != {expected_sigint}"
    return None


def _run_subprocess(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int = 15,
    stdin_bytes: bytes | None = None,
    stdout_fd: int | None = None,
) -> tuple[int, str, str, str | None]:
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_bytes,
            stdout=stdout_fd if stdout_fd is not None else subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
            timeout=timeout,
        )
        return (
            proc.returncode,
            "" if stdout_fd is not None else proc.stdout.decode("utf-8", "replace"),
            proc.stderr.decode("utf-8", "replace"),
            None,
        )
    except subprocess.TimeoutExpired as exc:
        return -1, _decode_partial(exc.stdout), _decode_partial(exc.stderr), f"timeout after {exc.timeout}s"
    except OSError as exc:
        return -1, "", "", f"oserror: {exc}"


def find_dash() -> str | None:
    for cand in ("/bin/dash", shutil.which("dash"), "/bin/sh"):
        if cand and Path(cand).is_file():
            return cand
    return None


class Run01UnitTests(unittest.TestCase):
    def _valid_self_test(self) -> dict[str, Any]:
        return {
            "all_passed": True,
            "embedding": "Hosted",
            "fos_46tm": True,
            "fos_b9yp": True,
            "fos_jqm8": True,
            "fos_owp7": True,
            "nerve_methods": 12,
            "sigint_exit_code": 130,
        }

    def test_valid_self_test_payload_passes(self) -> None:
        self.assertIsNone(validate_self_test_payload(self._valid_self_test(), 130))

    def test_planted_type_and_flag_bypasses_fail(self) -> None:
        for field, val in (
            ("all_passed", "true"),
            ("fos_b9yp", 1),
            ("fos_owp7", False),
            ("fos_jqm8", "yes"),
            ("fos_46tm", 1),
            ("embedding", "Simulated"),
            ("nerve_methods", True),
            ("nerve_methods", 0),
            ("nerve_methods", 12.0),
            ("sigint_exit_code", 130.0),
            ("sigint_exit_code", True),
        ):
            bad = self._valid_self_test()
            bad[field] = val
            self.assertIsNotNone(validate_self_test_payload(bad, 130))

    def test_duplicate_json_keys_nan_and_missing_bin(self) -> None:
        self.assertIsNone(parse_json_object('{"all_passed":true,"all_passed":false}'))
        self.assertIsNone(parse_json_object('{"sigint_exit_code": NaN}'))
        self.assertIsNone(parse_json_object('{"sigint_exit_code": Infinity}'))
        self.assertIsNone(parse_json_object('["list"]'))

        rc, _, _, err = _run_subprocess(["/nonexistent/fos-sh", "-c", "true"])
        self.assertEqual(rc, -1)
        self.assertIn("oserror:", err or "")

        with tempfile.TemporaryDirectory(prefix="run01-unit-", dir=_scratch_dir()) as td:
            self.assertEqual(main(["--bin", str(Path(td) / "missing")]), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RUN.01 G3 fos-sh differential E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled fos-sh binary")
    parser.add_argument("--nerve-dir", default="nerve", help="Directory containing .nerve schemas")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Run01UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if not args.bin:
        parser.error("the following arguments are required: --bin")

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
        fos_rc, fos_out, _, fos_err = _run_subprocess([str(bin_path), "-c", script], timeout=15)
        ref_rc, ref_out, _, ref_err = _run_subprocess([dash_path, "-c", script], timeout=15)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        div = None
        if fos_err is not None:
            div = f"fos-sh execution failed: {fos_err}"
        elif ref_err is not None:
            div = f"reference shell execution failed: {ref_err}"
        elif fos_rc != ref_rc:
            div = f"exit mismatch: fos-sh={fos_rc} dash={ref_rc}"
        elif fos_out != ref_out:
            div = f"stdout mismatch: fos-sh={fos_out!r} dash={ref_out!r}"
        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": step,
            "case": f"fos-b9yp:{name}",
            "evidence_class": "Hosted",
            "reference": dash_path,
            "expected": {"exit": ref_rc, "stdout_sha": hashlib.sha256(ref_out.encode()).hexdigest()[:16]},
            "observed": {"exit": fos_rc, "stdout_sha": hashlib.sha256(fos_out.encode()).hexdigest()[:16]},
            "first_divergence": div,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": f"fos-sh -c '<corpus:{name}>'",
        })

    # 2. Live SIGINT on dash blocked-reader pipeline (`cat | cat`) to confirm 128+SIGINT (130) exit (fos-46tm)
    step += 1
    t0 = time.monotonic()
    dash_rc: int | None = None
    sigint_div: str | None = None
    ref_sigint = 130
    proc_dash: subprocess.Popen[bytes] | None = None
    try:
        proc_dash = subprocess.Popen(
            [dash_path, "-c", "cat | cat"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        time.sleep(0.15)
        os.killpg(proc_dash.pid, signal.SIGINT)
        dash_rc = proc_dash.wait(timeout=5)
        ref_sigint = 128 + (-dash_rc) if dash_rc < 0 else dash_rc
        if ref_sigint != 130:
            sigint_div = f"unexpected dash sigint exit {dash_rc}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        if proc_dash is not None:
            try:
                os.killpg(proc_dash.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc_dash.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
        sigint_div = f"dash sigint reference error: {exc}"
    finally:
        if proc_dash is not None:
            for pipe in (proc_dash.stdin, proc_dash.stdout, proc_dash.stderr):
                if pipe is not None:
                    pipe.close()
    events.append({
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": "fos-46tm:dash-sigint-ref",
        "evidence_class": "Hosted",
        "reference": dash_path,
        "expected": {"sigint_exit": 130},
        "observed": {"sigint_exit": ref_sigint if dash_rc is not None else None, "raw_rc": dash_rc},
        "first_divergence": sigint_div,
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
        returncode, raw_out, raw_err, exec_err = _run_subprocess(
            [str(bin_path), "--run01-self-test", "--nerve-dir", args.nerve_dir],
            env=env,
            timeout=15,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = canary in raw_out or canary in raw_err
        payload = None if (leaked or exec_err is not None) else parse_json_object(raw_out)
        div = None
        if leaked:
            div = "canary leaked in fos-sh output"
        elif exec_err is not None:
            div = exec_err
        elif returncode != 0:
            div = f"self-test exit {returncode}: {raw_err.strip()}"
        else:
            div = validate_self_test_payload(payload, ref_sigint)
        if leaked or payload is None:
            dig = "invalid"
        else:
            dig = hashlib.sha256(canonical(payload).encode()).hexdigest()[:16]
        digests.append(dig)
        events.append({
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": step,
            "case": "fos-x1v6:self-test",
            "evidence_class": "Hosted",
            "expected": {"all_passed": True, "sigint_exit_code": 130},
            "observed": {"exit": returncode, "digest": dig},
            "first_divergence": div,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "fos-sh --run01-self-test --nerve-dir nerve",
        })

    # 4. Nobody reads the output (fos-gmu0o.19). The shell fails and says why, and it runs no
    # command after that.
    with tempfile.TemporaryDirectory(prefix="run01-", dir=_scratch_dir()) as scratch:
        for how, argv, stdin_flag, later in (
            ("-c", ["-c", "echo lost"], False, False),
            ("stdin", [], True, False),
            ("stdin-read", [], True, True),
        ):
            case_dir = Path(scratch) / how
            case_dir.mkdir(parents=True, exist_ok=True)
            marker = case_dir / "later"
            stdin = f"echo lost\ntouch {marker}\n".encode() if stdin_flag else b""
            step += 1
            t0 = time.monotonic()
            read_end, write_end = os.pipe()
            read_open = True
            write_open = True
            try:
                if not later:
                    os.close(read_end)
                    read_open = False
                rc, _, raw_err, exec_err = _run_subprocess(
                    [str(bin_path), *argv],
                    stdin_bytes=stdin,
                    stdout_fd=write_end,
                    timeout=15,
                )
            finally:
                if write_open:
                    os.close(write_end)
                if read_open:
                    os.close(read_end)
            expected = {"exit": 0 if later else 1, "says_why": not later, "later_command_ran": later}
            observed = {
                "exit": rc,
                "says_why": raw_err.startswith("fos-sh: input or output failed: "),
                "later_command_ran": marker.exists(),
            }
            if exec_err is not None:
                pipe_div: str | None = exec_err
            elif observed != expected:
                pipe_div = f"{observed} {raw_err[:200]!r}"
            else:
                pipe_div = None
            events.append({
                "run": run_id,
                "attempt": "attempt-1",
                "step": step,
                "case": f"fos-gmu0o.19:unread-output:{how}",
                "evidence_class": "Hosted",
                "expected": expected,
                "observed": observed,
                "first_divergence": pipe_div,
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "replay_cmd": "fos-sh with a closed pipe as its standard output",
            })

    failed_events = sum(1 for e in events if e["first_divergence"] is not None)
    digests_match = len(digests) == 2 and digests[0] == digests[1]
    deterministic = digests_match and failed_events == 0
    failed = failed_events + (0 if digests_match else 1)

    with tempfile.NamedTemporaryFile(
        prefix="run01-",
        suffix=".jsonl",
        mode="w",
        encoding="utf-8",
        dir=_scratch_dir(),
        delete=False,
    ) as fh:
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
