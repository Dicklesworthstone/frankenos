#!/usr/bin/env python3
"""AGT.05 G1 (`fos-clac1` / `fos-r3oy`) integrated E2E harness for sessiond:
- `fos-bcuw`: reuse an alias across two sessions -> separate principals & isolated execution-zone handles
- `fos-3mhu`: interleave two sessions at identical timestamps -> each journal preserves its own causal chain
- `fos-rnc7`: replay & explain hosted denial with withheld prompt -> same reason & order, zero prompt bytes exposed

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_agt05_e2e.py --bin <path-to-fos-nucleus-region>
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-bcuw-alias-reuse-gets-separate-principals-and-isolated-handles", "fos-bcuw"),
    ("fos-3mhu-interleaved-same-timestamp-journals-preserve-causal-chains", "fos-3mhu"),
    ("fos-rnc7-replay-and-explain-hosted-denial-withholds-prompt-bytes", "fos-rnc7"),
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


def _obj_contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if canary in cur:
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and canary in k:
                    return True
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _text_contains_canary(text: str | bytes | None, canary: str) -> bool:
    if not canary or not text:
        return False
    s = _decode_stream(text)
    if canary in s:
        return True
    if "\\" in s:
        try:
            if _obj_contains_canary(json.loads(s), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in s.splitlines():
            if "\\" not in line:
                continue
            try:
                if _obj_contains_canary(json.loads(line), canary):
                    return True
            except (ValueError, RecursionError):
                pass
        if "\\u" in s or "\\/" in s:
            unescaped = re.sub(
                r"\\u([0-9a-fA-F]{4})",
                lambda m: chr(int(m.group(1), 16)),
                s.replace("\\/", "/"),
            )
            if canary in unescaped:
                return True
    return False


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_AGT05_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "agt05", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = _text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary)
        if leaked:
            return -1, "", "timed out after 30s (canary redacted)", elapsed_ms, True
        return -1, "", "timed out after 30s", elapsed_ms, False
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return -1, "", f"os error: {exc}", elapsed_ms, False

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = _text_contains_canary(out, canary) or _text_contains_canary(err, canary)
    if leaked:
        return proc.returncode, "", "", elapsed_ms, True
    return proc.returncode, out, err, elapsed_ms, False


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-bcuw":
        if not (
            p.get("separate_principals") is True
            and p.get("separate_exec_zones") is True
            and p.get("cross_zone_handle_denied") is True
        ):
            return f"missing fos-bcuw invariants: {p}"
    elif unit == "fos-3mhu":
        if not (
            p.get("same_timestamp_interleaved") is True
            and p.get("causal_chains_isolated") is True
        ):
            return f"missing fos-3mhu invariants: {p}"
    elif unit == "fos-rnc7":
        if not (
            p.get("denial_reason_matches") is True
            and p.get("event_order_matches") is True
            and _is_int(p.get("prompt_bytes_exposed"))
            and p.get("prompt_bytes_exposed") == 0
            and p.get("prompt_withheld") is True
        ):
            return f"missing fos-rnc7 invariants: {p}"
    else:
        return f"unknown agt05 unit: {unit!r}"
    return None


def evaluate(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "reason": f"missing binary {bin_path}"}

    run_id = f"agt05-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_AGT05_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region agt05 {case_id}"
        ok = False
        detail = "ok"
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
                if _obj_contains_canary(p1, canary) or _obj_contains_canary(p2, canary):
                    leaked = True
                    detail = "canary leaked"
                elif json.dumps(p1, sort_keys=True, allow_nan=False) != json.dumps(p2, sort_keys=True, allow_nan=False):
                    detail = "non-deterministic replay"
                elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                    detail = f"unexpected payload: {p1}"
                else:
                    inv_err = check_unit_invariants(unit, p1) or check_unit_invariants(unit, p2)
                    if inv_err is not None:
                        detail = inv_err
                    else:
                        ok = True
            except ValueError as exc:
                detail = f"parse error: {exc}; stdout={out1[:200]!r}; stderr={err1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:agt05".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else (None if ok else detail),
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "replay_cmd": replay,
        })

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"])
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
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
        "evidence_class": "Simulated",
        "cases_total": len(FROZEN_CASES),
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


def _valid_payloads() -> dict[str, dict[str, Any]]:
    return {
        "fos-bcuw-alias-reuse-gets-separate-principals-and-isolated-handles": {
            "status": "passed",
            "unit": "fos-bcuw",
            "case": "fos-bcuw-alias-reuse-gets-separate-principals-and-isolated-handles",
            "separate_principals": True,
            "separate_exec_zones": True,
            "cross_zone_handle_denied": True,
        },
        "fos-3mhu-interleaved-same-timestamp-journals-preserve-causal-chains": {
            "status": "passed",
            "unit": "fos-3mhu",
            "case": "fos-3mhu-interleaved-same-timestamp-journals-preserve-causal-chains",
            "same_timestamp_interleaved": True,
            "causal_chains_isolated": True,
        },
        "fos-rnc7-replay-and-explain-hosted-denial-withholds-prompt-bytes": {
            "status": "passed",
            "unit": "fos-rnc7",
            "case": "fos-rnc7-replay-and-explain-hosted-denial-withholds-prompt-bytes",
            "denial_reason_matches": True,
            "event_order_matches": True,
            "prompt_bytes_exposed": 0,
            "prompt_withheld": True,
        },
    }


def run_unit_tests() -> int:
    # 1. check_unit_invariants rejects unknown unit, truthy strings, and bool-as-int.
    assert check_unit_invariants("fos-unknown", {}) is not None
    bad_bcuw = dict(_valid_payloads()["fos-bcuw-alias-reuse-gets-separate-principals-and-isolated-handles"])
    bad_bcuw["separate_principals"] = "false"
    assert check_unit_invariants("fos-bcuw", bad_bcuw) is not None
    bad_rnc7 = dict(_valid_payloads()["fos-rnc7-replay-and-explain-hosted-denial-withholds-prompt-bytes"])
    bad_rnc7["prompt_bytes_exposed"] = False
    assert check_unit_invariants("fos-rnc7", bad_rnc7) is not None

    # 2. _decode_unique rejects duplicate keys, non-dict, NaN.
    for bad in ('{"a":1,"a":2}', "[]", '{"x":NaN}'):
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

        # 4. Clean mock passes 3/3.
        data_json = json.dumps(_valid_payloads())
        clean_bin = _write_fake_bin(
            tmp / "clean.py",
            f"import json, sys\nDATA = json.loads({data_json!r})\nprint(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(clean_bin)
        assert rc == 0 and summary["cases_passed"] == 3, (rc, summary)

        # 5. Duplicate key fails closed.
        dup_bin = _write_fake_bin(
            tmp / "dup.py",
            f"import json, sys\nDATA = json.loads({data_json!r})\n"
            "if sys.argv[2].startswith('fos-3mhu'):\n"
            "    raw = json.dumps(DATA[sys.argv[2]])\n"
            "    print('{\"status\":\"failed\",' + raw[1:])\n"
            "else:\n"
            "    print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(dup_bin)
        assert rc == 1 and summary["cases_failed"] == 1, (rc, summary)
        assert "duplicate JSON key" in (summary["events"][1]["first_divergence"] or ""), summary

        # 6. Canary leak (raw or JSON-escaped) is caught and redacted.
        leak_bin = _write_fake_bin(
            tmp / "leak.py",
            f"import json, os, sys\nDATA = json.loads({data_json!r})\n"
            "if sys.argv[2].startswith('fos-rnc7'):\n"
            "    sys.stderr.write(os.environ['FOS_AGT05_CANARY'])\n"
            "print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(leak_bin)
        assert rc == 1 and summary["events"][2]["leaked_canary"] is True, summary
        assert "CANARY_AGT05_" not in json.dumps(summary), summary

        esc_bin = _write_fake_bin(
            tmp / "esc_leak.py",
            f"import json, os, sys\nDATA = json.loads({data_json!r})\n"
            "c = os.environ['FOS_AGT05_CANARY']\n"
            "if sys.argv[2].startswith('fos-rnc7'):\n"
            "    raw = json.dumps(DATA[sys.argv[2]])\n"
            "    print('{\"note\":\"\\\\u0043' + c[1:] + '\",' + raw[1:])\n"
            "else:\n"
            "    print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc_e, sum_e = evaluate(esc_bin)
        assert rc_e == 1 and sum_e["events"][2]["leaked_canary"] is True, sum_e
        assert "CANARY_AGT05_" not in json.dumps(sum_e), sum_e

        # 6b. Bool/int replay drift (True vs 1 on second attempt) must fail determinism check!
        cnt_file = tmp / "cnt"
        drift_bin = _write_fake_bin(
            tmp / "bool_drift.py",
            f"import json, pathlib, sys\nDATA = json.loads({data_json!r})\n"
            f"f = pathlib.Path({str(cnt_file)!r})\n"
            "n = int(f.read_text()) if f.exists() else 0\n"
            "f.write_text(str(n + 1))\n"
            "row = dict(DATA[sys.argv[2]])\n"
            "if sys.argv[2].startswith('fos-bcuw') and n == 1:\n"
            "    row['separate_principals'] = 1\n"
            "print(json.dumps(row))\n",
        )
        rc_d, sum_d = evaluate(drift_bin)
        assert rc_d == 1 and "non-deterministic" in (sum_d["events"][0]["first_divergence"] or ""), sum_d

        # 7. Unexecutable binary (OSError) fails cleanly.
        no_exec = tmp / "no_exec"
        no_exec.write_text("x", encoding="utf-8")
        no_exec.chmod(0o600)
        rc, summary = evaluate(no_exec)
        assert rc == 1 and summary["cases_failed"] == 3, (rc, summary)

    print(json.dumps({"unit": "test_agt05_e2e", "status": "passed", "checks": 7}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.05 G1 sessiond E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", action="store_true", help="Run harness unit self-tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()
    if not args.bin:
        print(json.dumps({"status": "did-not-run", "reason": "--bin not provided"}))
        return 2
    rc, summary = evaluate(Path(args.bin).resolve())
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
