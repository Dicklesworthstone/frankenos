#!/usr/bin/env python3
"""NUC.10 G1 (`fos-2d5ua`) integrated E2E harness for the per-CPU hierarchical
timer wheel, near-deadline heap, overflow heap, O(1) generation-stamped
cancellation, slack coalescing, tickless idle, periodic multi-edge delivery,
region-bound timer ports, OOM/exhaustion atomicity sweeps, and seeded negative
controls against independent `fos-reference::timer`.

Prerequisites:
  - Python 3.11+
  - Compiled `fos-fuzz` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc10_e2e.py --bin <path-to-fos-fuzz>

Teardown:
  - Stateless; writes no persistent workspace artifacts.

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every planned case passed deterministically with zero leaks)
  1 = failed (any case diverged, leaked canary, or failed a negative control)
  2 = did-not-run (missing or unspecified binary)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any
import uuid

ROOT = Path(__file__).resolve().parent.parent

NUC10_CASES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("nuc10-sorted-list-diff", "fos-2d5ua", ("nuc10", "sorted-list-diff", "512")),
    ("nuc10-timer-ports-diff", "fos-2d5ua", ("nuc10", "timer-ports-diff", "128")),
    ("nuc10-oom-and-exhaustion", "fos-2d5ua", ("nuc10", "oom-and-exhaustion")),
    ("nuc10-negative-controls", "fos-2d5ua", ("nuc10", "negative-controls")),
)

FAIL_CLOSED_ARGS: tuple[tuple[str, ...], ...] = (
    ("nuc10",),
    ("nuc10", "sorted-list-diff", "0"),
    ("nuc10", "sorted-list-diff", "not-a-number"),
    ("nuc10", "timer-ports-diff", "0"),
    ("nuc10", "oom-and-exhaustion", "extra"),
    ("nuc10", "negative-controls", "extra"),
    ("nuc10", "unknown-case"),
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _decode_unique(raw: str) -> dict[str, Any]:
    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r}")
            out[key] = value
        return out

    def reject_const(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant {token!r}")

    try:
        parsed = json.loads(raw, object_pairs_hook=no_dups, parse_constant=reject_const)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def invoke(
    bin_path: Path, argv: tuple[str, ...], canary: str
) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC10_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), *argv],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=90,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = canary in out or canary in err
        if leaked:
            return -1, "", "timed out after 90s (canary redacted)", elapsed_ms, True
        return -1, "", "timed out after 90s", elapsed_ms, False
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return -1, "", f"os error: {exc}", elapsed_ms, False

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    if leaked:
        return proc.returncode, "", "", elapsed_ms, True
    return proc.returncode, out, err, elapsed_ms, False


def check_case_invariants(case_id: str, p: dict[str, Any]) -> str | None:
    if case_id == "nuc10-sorted-list-diff":
        if not (
            _is_int(p.get("seeds"))
            and p.get("seeds") == 512
            and _is_int(p.get("divergences"))
            and p.get("divergences") == 0
        ):
            return f"missing nuc10-sorted-list-diff invariants: {p}"
    elif case_id == "nuc10-timer-ports-diff":
        if not (
            _is_int(p.get("seeds"))
            and p.get("seeds") == 128
            and _is_int(p.get("divergences"))
            and p.get("divergences") == 0
        ):
            return f"missing nuc10-timer-ports-diff invariants: {p}"
    elif case_id == "nuc10-oom-and-exhaustion":
        if not (_is_int(p.get("divergences")) and p.get("divergences") == 0):
            return f"missing nuc10-oom-and-exhaustion invariants: {p}"
    elif case_id == "nuc10-negative-controls":
        if not (
            _is_int(p.get("controls_passed"))
            and p.get("controls_passed") > 0
            and _is_int(p.get("undetected_faults"))
            and p.get("undetected_faults") == 0
        ):
            return f"missing nuc10-negative-controls invariants: {p}"
    else:
        return f"unknown nuc10 case: {case_id!r}"
    return None


def run_deterministic_case(
    bin_path: Path,
    argv: tuple[str, ...],
    case_id: str,
    unit: str,
    run_id: str,
    step: int,
    canary: str,
) -> dict[str, Any]:
    rc1, out1, err1, ms1, lk1 = invoke(bin_path, argv, canary)
    rc2, out2, err2, ms2, lk2 = invoke(bin_path, argv, canary)
    leaked = lk1 or lk2
    replay = "fos-fuzz " + " ".join(argv)
    ok = False
    detail = "ok"
    observed: dict[str, Any] | None = None
    if leaked:
        detail = "canary leaked"
    elif rc1 != 0 or rc2 != 0:
        detail = f"exit codes rc1={rc1} rc2={rc2} err1={err1[:200]!r} err2={err2[:200]!r}"
    elif err1.strip() or err2.strip():
        detail = f"unexpected stderr err1={err1[:200]!r} err2={err2[:200]!r}"
    else:
        try:
            p1 = _decode_unique(out1)
            p2 = _decode_unique(out2)
            observed = p1
            if p1 != p2:
                detail = "non-deterministic replay"
            elif (
                p1.get("status") != "passed"
                or p1.get("unit") != unit
                or p1.get("case") != case_id
                or p1.get("evidence_class") != "Simulated"
            ):
                detail = f"unexpected payload: {p1}"
            else:
                inv_err = check_case_invariants(case_id, p1)
                if inv_err is not None:
                    detail = inv_err
                else:
                    ok = True
        except ValueError as exc:
            detail = f"parse error: {exc}; stdout={out1[:200]!r} stderr={err1[:200]!r}"

    return {
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": case_id,
        "unit": unit,
        "evidence_class": "Simulated",
        "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
        "expected": {"status": "passed", "divergences": 0, "undetected_faults": 0},
        "observed": None if leaked else observed,
        "first_divergence": "canary leaked" if leaked else (None if ok else detail),
        "leaked_canary": leaked,
        "elapsed_ms": ms1 + ms2,
        "replay_cmd": replay,
    }


def run_fail_closed_controls(
    bin_path: Path, run_id: str, step: int, canary: str
) -> dict[str, Any]:
    case_id = "nuc10-fail-closed-controls"
    replay = "fos-fuzz nuc10 <invalid/zero-seed args>"
    total_ms = 0
    leaked = False
    detail: str | None = None
    checked = 0
    for argv in FAIL_CLOSED_ARGS:
        rc, out, err, ms, lk = invoke(bin_path, argv, canary)
        total_ms += ms
        checked += 1
        if lk:
            leaked = True
            detail = "canary leaked"
            break
        if rc != 1 or out.strip() != "":
            detail = (
                f"invalid args {argv!r} did not fail closed: rc={rc} "
                f"stdout={out[:120]!r} stderr={err[:120]!r}"
            )
            break
        try:
            err_obj = _decode_unique(err)
        except ValueError as exc:
            detail = (
                f"invalid args {argv!r} emitted non-JSON stderr ({exc}): "
                f"stderr={err[:120]!r}"
            )
            break
        if (
            err_obj.get("status") != "failed"
            or not isinstance(err_obj.get("error"), str)
            or err_obj["error"].strip() == ""
        ):
            detail = (
                f"invalid args {argv!r} emitted unexpected error payload: {err_obj!r}"
            )
            break
    return {
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": case_id,
        "unit": "fos-2d5ua",
        "evidence_class": "Simulated",
        "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
        "expected": {"all_invalid_args_exit": 1, "count": len(FAIL_CLOSED_ARGS)},
        "observed": {
            "checked": checked,
            "failed_detail": "canary leaked" if leaked else detail,
        },
        "first_divergence": "canary leaked" if leaked else detail,
        "leaked_canary": leaked,
        "elapsed_ms": total_ms,
        "replay_cmd": replay,
    }


def evaluate(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return (
            2,
            {
                "status": "did-not-run",
                "evidence_class": "Simulated",
                "reason": f"missing binary: {bin_path}",
            },
        )

    run_id = f"nuc10-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC10_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    expected_names: list[str] = []

    for case_id, unit, argv in NUC10_CASES:
        expected_names.append(case_id)
        events.append(
            run_deterministic_case(
                bin_path, argv, case_id, unit, run_id, len(events) + 1, canary
            )
        )

    expected_names.append("nuc10-fail-closed-controls")
    events.append(run_fail_closed_controls(bin_path, run_id, len(events) + 1, canary))

    seen = Counter(e["case"] for e in events)
    attempts = {e["attempt"] for e in events}
    passed = sum(
        1 for e in events if e["first_divergence"] is None and not e["leaked_canary"]
    )
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and attempts == {"attempt-1"}
        and passed == len(expected_names)
        and len(expected_names) > 0
    )

    summary = {
        "run": run_id,
        "attempt": "attempt-1",
        "evidence_class": "Simulated",
        "cases_total": len(expected_names),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    return (0 if ok_all else 1), summary


def _write_fake_bin(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _mock_bin_body(extra_hook: str = "") -> str:
    return (
        "import json, os, sys\n"
        "args = sys.argv[1:]\n"
        f"{extra_hook}\n"
        "if args == ['nuc10', 'sorted-list-diff', '512']:\n"
        "    print(json.dumps({'status':'passed','unit':'fos-2d5ua','case':'nuc10-sorted-list-diff','evidence_class':'Simulated','seeds':512,'divergences':0}))\n"
        "elif args == ['nuc10', 'timer-ports-diff', '128']:\n"
        "    print(json.dumps({'status':'passed','unit':'fos-2d5ua','case':'nuc10-timer-ports-diff','evidence_class':'Simulated','seeds':128,'divergences':0}))\n"
        "elif args == ['nuc10', 'oom-and-exhaustion']:\n"
        "    print(json.dumps({'status':'passed','unit':'fos-2d5ua','case':'nuc10-oom-and-exhaustion','evidence_class':'Simulated','divergences':0}))\n"
        "elif args == ['nuc10', 'negative-controls']:\n"
        "    print(json.dumps({'status':'passed','unit':'fos-2d5ua','case':'nuc10-negative-controls','evidence_class':'Simulated','controls_passed':4,'undetected_faults':0}))\n"
        "else:\n"
        "    sys.stderr.write(json.dumps({'status':'failed','error':'bad args'}) + '\\n')\n"
        "    sys.exit(1)\n"
    )


def run_unit_tests() -> int:
    # 1. check_case_invariants rejects unknown case, bool-as-int, missing fields, zero controls.
    assert check_case_invariants("nuc10-unknown", {}) is not None
    assert check_case_invariants("nuc10-sorted-list-diff", {"seeds": 512, "divergences": False}) is not None
    assert check_case_invariants("nuc10-sorted-list-diff", {"seeds": 1, "divergences": 0}) is not None
    assert check_case_invariants("nuc10-oom-and-exhaustion", {}) is not None
    assert check_case_invariants("nuc10-negative-controls", {"controls_passed": 0, "undetected_faults": 0}) is not None
    assert check_case_invariants("nuc10-negative-controls", {"controls_passed": 3, "undetected_faults": False}) is not None

    # 2. _decode_unique rejects duplicate keys, non-dict, NaN.
    for bad in ('{"a":1,"a":2}', "[]", '{"x":Infinity}'):
        try:
            _decode_unique(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected _decode_unique to reject {bad!r}")

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        # 3. Missing binary exits 2.
        rc, summary = evaluate(tmp / "missing")
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)

        # 4. Clean mock passes 5/5.
        clean_bin = _write_fake_bin(tmp / "clean.py", _mock_bin_body())
        rc, summary = evaluate(clean_bin)
        assert rc == 0 and summary["cases_passed"] == 5, (rc, summary)

        # 5. Fake substring stderr in fail-closed control is rejected (no substring bypass).
        fake_err_bin = _write_fake_bin(
            tmp / "fake_err.py",
            _mock_bin_body(
                "if args == ['nuc10']:\n"
                "    sys.stderr.write('note: \"status\":\"failed\" not real json\\n')\n"
                "    sys.exit(1)\n"
            ),
        )
        rc, summary = evaluate(fake_err_bin)
        assert rc == 1 and summary["cases_failed"] == 1, (rc, summary)
        assert "non-JSON stderr" in (summary["events"][-1]["first_divergence"] or ""), summary

        # 6. Duplicate key in stdout is rejected.
        dup_bin = _write_fake_bin(
            tmp / "dup.py",
            _mock_bin_body(
                "if args == ['nuc10', 'oom-and-exhaustion']:\n"
                "    print('{\"status\":\"passed\",\"unit\":\"fos-2d5ua\",\"case\":\"nuc10-oom-and-exhaustion\",\"evidence_class\":\"Simulated\",\"divergences\":9,\"divergences\":0}')\n"
                "    sys.exit(0)\n"
            ),
        )
        rc, summary = evaluate(dup_bin)
        assert rc == 1 and summary["cases_failed"] == 1, (rc, summary)
        assert "duplicate JSON key" in (summary["events"][2]["first_divergence"] or ""), summary

        # 7. Canary leaked inside JSON payload is detected AND redacted from `observed`.
        leak_bin = _write_fake_bin(
            tmp / "leak.py",
            _mock_bin_body(
                "if args == ['nuc10', 'oom-and-exhaustion']:\n"
                "    print(json.dumps({'status':'passed','unit':'fos-2d5ua','case':'nuc10-oom-and-exhaustion','evidence_class':'Simulated','divergences':0,'leak':os.environ['FOS_NUC10_CANARY']}))\n"
                "    sys.exit(0)\n"
            ),
        )
        rc, summary = evaluate(leak_bin)
        assert rc == 1 and summary["events"][2]["leaked_canary"] is True, summary
        assert summary["events"][2]["observed"] is None, summary
        assert "CANARY_NUC10_" not in json.dumps(summary), summary

        # 8. Canary leaked in fail-closed stderr is redacted from `observed.failed_detail`.
        leak_fc_bin = _write_fake_bin(
            tmp / "leak_fc.py",
            _mock_bin_body(
                "if args == ['nuc10']:\n"
                "    sys.stderr.write(os.environ['FOS_NUC10_CANARY'])\n"
                "    sys.exit(1)\n"
            ),
        )
        rc, summary = evaluate(leak_fc_bin)
        assert rc == 1 and summary["events"][-1]["leaked_canary"] is True, summary
        assert "CANARY_NUC10_" not in json.dumps(summary), summary

    print(json.dumps({"unit": "test_nuc10_e2e", "status": "passed", "checks": 8}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.10 G1 timer wheel & ports E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-fuzz binary")
    parser.add_argument("--unit", action="store_true", help="Run harness unit self-tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()

    if not args.bin:
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "evidence_class": "Simulated",
                    "reason": "--bin not provided",
                }
            )
        )
        return 2

    rc, summary = evaluate(Path(args.bin).resolve())
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
