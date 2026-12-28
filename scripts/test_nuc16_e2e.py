#!/usr/bin/env python3
"""NUC.16 G1 (`fos-eq97v` / `fos-l3u0`) integrated E2E harness for in-kernel
component fault containment (`FOS-INV-48`): isolated per-instance arenas & partial
hold reclamation (`fos-gr32`), sleeping-lock owner fault & waiter wakeup (`fos-b94g`),
bidirectional stack/key pivot interruption (`fos-r340`), nested handler timeout
during core mutation (`fos-d7z2`), and panic/overflow/watchdog retirement + static
lint rejections (`fos-elkm`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc16_e2e.py --bin <path-to-fos-nucleus-region>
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
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-gr32-interrupt-partial-hold-reclaim-once-preserve-sibling", "fos-gr32"),
    ("fos-b94g-fault-sleeping-lock-owner-wake-waiters-clear-pi", "fos-b94g"),
    ("fos-r340-interrupt-bidirectional-stack-pivot-cross-arena-denied", "fos-r340"),
    ("fos-d7z2-nested-handler-timeout-during-core-mutation", "fos-d7z2"),
    ("fos-elkm-panic-overflow-watchdog-restore-baseline-and-lints", "fos-elkm"),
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


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC16_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "nuc16", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = canary in out or canary in err
        if leaked:
            return -1, "", "timed out after 30s (canary redacted)", elapsed_ms, True
        return -1, "", "timed out after 30s", elapsed_ms, False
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


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-gr32":
        if not (
            _is_int(p.get("free_frames"))
            and p.get("free_frames") == 232
            and p.get("sibling_intact") is True
        ):
            return f"missing fos-gr32 invariants: {p}"
    elif unit == "fos-b94g":
        if not (
            _is_int(p.get("waiters_woken"))
            and p.get("waiters_woken") == 2
            and p.get("pi_cleared") is True
            and p.get("reacquire_forbidden") is True
        ):
            return f"missing fos-b94g invariants: {p}"
    elif unit == "fos-r340":
        if not (
            _is_int(p.get("pivot_steps_checked"))
            and p.get("pivot_steps_checked") == 6
            and p.get("cross_arena_denied") is True
        ):
            return f"missing fos-r340 invariants: {p}"
    elif unit == "fos-d7z2":
        if not (
            p.get("safe_completion_ok") is True
            and _is_int(p.get("crashpacks"))
            and p.get("crashpacks") == 1
            and p.get("partial_state_exposed") is False
        ):
            return f"missing fos-d7z2 invariants: {p}"
    elif unit == "fos-elkm":
        if not (
            _is_int(p.get("fault_kinds_retired"))
            and p.get("fault_kinds_retired") == 3
            and p.get("baseline_restored") is True
            and p.get("healthy_zone_intact") is True
            and p.get("lints_enforced") is True
        ):
            return f"missing fos-elkm invariants: {p}"
    else:
        return f"unknown nuc16 unit: {unit!r}"
    return None


def evaluate(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "reason": f"missing binary {bin_path}"}

    run_id = f"nuc16-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC16_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc16 {case_id}"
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
                if p1 != p2:
                    detail = "non-deterministic replay"
                elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                    detail = f"unexpected payload: {p1}"
                else:
                    inv_err = check_unit_invariants(unit, p1)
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
            "fixture": hashlib.sha256(f"{case_id}:nuc16".encode()).hexdigest()[:16],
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
        "fos-gr32-interrupt-partial-hold-reclaim-once-preserve-sibling": {
            "status": "passed",
            "unit": "fos-gr32",
            "case": "fos-gr32-interrupt-partial-hold-reclaim-once-preserve-sibling",
            "free_frames": 232,
            "sibling_intact": True,
        },
        "fos-b94g-fault-sleeping-lock-owner-wake-waiters-clear-pi": {
            "status": "passed",
            "unit": "fos-b94g",
            "case": "fos-b94g-fault-sleeping-lock-owner-wake-waiters-clear-pi",
            "waiters_woken": 2,
            "pi_cleared": True,
            "reacquire_forbidden": True,
        },
        "fos-r340-interrupt-bidirectional-stack-pivot-cross-arena-denied": {
            "status": "passed",
            "unit": "fos-r340",
            "case": "fos-r340-interrupt-bidirectional-stack-pivot-cross-arena-denied",
            "pivot_steps_checked": 6,
            "cross_arena_denied": True,
        },
        "fos-d7z2-nested-handler-timeout-during-core-mutation": {
            "status": "passed",
            "unit": "fos-d7z2",
            "case": "fos-d7z2-nested-handler-timeout-during-core-mutation",
            "safe_completion_ok": True,
            "crashpacks": 1,
            "partial_state_exposed": False,
        },
        "fos-elkm-panic-overflow-watchdog-restore-baseline-and-lints": {
            "status": "passed",
            "unit": "fos-elkm",
            "case": "fos-elkm-panic-overflow-watchdog-restore-baseline-and-lints",
            "fault_kinds_retired": 3,
            "baseline_restored": True,
            "healthy_zone_intact": True,
            "lints_enforced": True,
        },
    }


def run_unit_tests() -> int:
    # 1. check_unit_invariants rejects unknown unit, missing invariants, truthy strings, bool-as-int.
    assert check_unit_invariants("fos-unknown", {}) is not None
    bad_d7z2 = dict(_valid_payloads()["fos-d7z2-nested-handler-timeout-during-core-mutation"])
    bad_d7z2["crashpacks"] = True
    assert check_unit_invariants("fos-d7z2", bad_d7z2) is not None
    bad_d7z2_exp = dict(_valid_payloads()["fos-d7z2-nested-handler-timeout-during-core-mutation"])
    bad_d7z2_exp["partial_state_exposed"] = 0
    assert check_unit_invariants("fos-d7z2", bad_d7z2_exp) is not None

    for bad in ('{"a":1,"a":2}', "[]", '{"x":NaN}'):
        try:
            _decode_unique(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected _decode_unique to reject {bad!r}")

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        # 2. Missing binary exits 2.
        rc, summary = evaluate(tmp / "missing")
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)

        # 3. Clean mock passes 5/5.
        data_json = json.dumps(_valid_payloads())
        clean_bin = _write_fake_bin(
            tmp / "clean.py",
            f"import json, sys\nDATA = json.loads({data_json!r})\nprint(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(clean_bin)
        assert rc == 0 and summary["cases_passed"] == 5, (rc, summary)

        # 4. Bare status-only payload without unit invariants fails closed.
        shallow_bin = _write_fake_bin(
            tmp / "shallow.py",
            f"import json, sys\nDATA = json.loads({data_json!r})\n"
            "row = DATA[sys.argv[2]]\n"
            "print(json.dumps({'status': row['status'], 'unit': row['unit'], 'case': row['case']}))\n",
        )
        rc, summary = evaluate(shallow_bin)
        assert rc == 1 and summary["cases_failed"] == 5, (rc, summary)

        # 5. Duplicate JSON key fails closed.
        dup_bin = _write_fake_bin(
            tmp / "dup.py",
            f"import json, sys\nDATA = json.loads({data_json!r})\n"
            "raw = json.dumps(DATA[sys.argv[2]])\n"
            "print('{\"status\":\"failed\",' + raw[1:] if sys.argv[2].startswith('fos-gr32') else raw)\n",
        )
        rc, summary = evaluate(dup_bin)
        assert rc == 1 and summary["cases_failed"] == 1, (rc, summary)
        assert "duplicate JSON key" in (summary["events"][0]["first_divergence"] or ""), summary

        # 6. Canary leak fails closed and never echoes canary.
        leak_bin = _write_fake_bin(
            tmp / "leak.py",
            f"import json, os, sys\nDATA = json.loads({data_json!r})\n"
            "if sys.argv[2].startswith('fos-elkm'):\n"
            "    sys.stderr.write(os.environ['FOS_NUC16_CANARY'])\n"
            "print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(leak_bin)
        assert rc == 1 and summary["events"][4]["leaked_canary"] is True, summary
        assert "CANARY_NUC16_" not in json.dumps(summary), summary

    print(json.dumps({"unit": "test_nuc16_e2e", "status": "passed", "checks": 6}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.16 G1 Component fault containment E2E harness")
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
