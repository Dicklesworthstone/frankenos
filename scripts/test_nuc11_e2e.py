#!/usr/bin/env python3
"""NUC.11 G1 (`fos-fn8tz` / `fos-ybnd`) integrated E2E harness for process
lifecycle, atomic spawn manifest validation (`fos-nwsa`), template quiescence
admission, `WIPE_ON_CLONE` + alias zeroing, and cold-vs-template parity (`fos-s8qu`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc11_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-nwsa-stale-grant-refuses-spawn-no-partial-table", "fos-nwsa"),
    ("fos-s8qu-wipe-on-clone-sentinel-and-cold-template-parity", "fos-s8qu"),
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
    env["FOS_NUC11_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "nuc11", case_id],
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
    if unit == "fos-nwsa":
        if not (
            p.get("stale_grant_refused") is True
            and p.get("no_partial_table") is True
            and _is_int(p.get("exact_handles"))
            and p.get("exact_handles") == 1
            and p.get("label_floor_ok") is True
        ):
            return f"missing fos-nwsa invariants: {p}"
    elif unit == "fos-s8qu":
        if not (
            p.get("wipe_ranges_all_zero") is True
            and p.get("alias_zeroed") is True
            and p.get("cold_template_parity") is True
            and p.get("clone_generations_distinct") is True
        ):
            return f"missing fos-s8qu invariants: {p}"
    else:
        return f"unknown nuc11 unit: {unit!r}"
    return None


def evaluate(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "reason": f"missing binary {bin_path}"}

    run_id = f"nuc11-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC11_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc11 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:nuc11".encode()).hexdigest()[:16],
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
        "fos-nwsa-stale-grant-refuses-spawn-no-partial-table": {
            "status": "passed",
            "unit": "fos-nwsa",
            "case": "fos-nwsa-stale-grant-refuses-spawn-no-partial-table",
            "stale_grant_refused": True,
            "no_partial_table": True,
            "exact_handles": 1,
            "label_floor_ok": True,
        },
        "fos-s8qu-wipe-on-clone-sentinel-and-cold-template-parity": {
            "status": "passed",
            "unit": "fos-s8qu",
            "case": "fos-s8qu-wipe-on-clone-sentinel-and-cold-template-parity",
            "wipe_ranges_all_zero": True,
            "alias_zeroed": True,
            "cold_template_parity": True,
            "clone_generations_distinct": True,
        },
    }


def run_unit_tests() -> int:
    # 1. check_unit_invariants rejects unknown unit, truthy strings, and bool-as-int.
    assert check_unit_invariants("fos-unknown", {}) is not None
    bad_nwsa = dict(_valid_payloads()["fos-nwsa-stale-grant-refuses-spawn-no-partial-table"])
    bad_nwsa["exact_handles"] = True
    assert check_unit_invariants("fos-nwsa", bad_nwsa) is not None
    bad_s8qu = dict(_valid_payloads()["fos-s8qu-wipe-on-clone-sentinel-and-cold-template-parity"])
    bad_s8qu["alias_zeroed"] = "false"
    assert check_unit_invariants("fos-s8qu", bad_s8qu) is not None

    # 2. _decode_unique rejects duplicate keys, non-dict, NaN.
    for bad_raw in ('{"k": 1, "k": 2}', "123", '{"k": NaN}'):
        try:
            _decode_unique(bad_raw)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected _decode_unique to reject {bad_raw!r}")

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        # 3. Missing binary exits 2.
        rc, summary = evaluate(tmp / "missing")
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)

        # 4. Clean mock passes 2/2.
        payloads_json = json.dumps(_valid_payloads())
        clean_bin = _write_fake_bin(
            tmp / "clean.py",
            f"import json, sys\nDATA = json.loads({payloads_json!r})\n"
            "print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(clean_bin)
        assert rc == 0 and summary["cases_passed"] == 2, (rc, summary)

        # 5. Duplicate key fails closed.
        dup_bin = _write_fake_bin(
            tmp / "dup.py",
            f"import json, sys\nDATA = json.loads({payloads_json!r})\n"
            "if sys.argv[2].startswith('fos-nwsa'):\n"
            "    print('{\"status\":\"failed\",\"status\":\"passed\",\"unit\":\"fos-nwsa\","
            "\"case\":\"fos-nwsa-stale-grant-refuses-spawn-no-partial-table\","
            "\"stale_grant_refused\":true,\"no_partial_table\":true,\"exact_handles\":1,\"label_floor_ok\":true}')\n"
            "else:\n"
            "    print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(dup_bin)
        assert rc == 1 and summary["cases_failed"] == 1, (rc, summary)
        assert "duplicate JSON key" in (summary["events"][0]["first_divergence"] or ""), summary

        # 6. Canary leak on stdout/stderr fails and never echoes canary.
        leak_bin = _write_fake_bin(
            tmp / "leak.py",
            f"import json, os, sys\nDATA = json.loads({payloads_json!r})\n"
            "if sys.argv[2].startswith('fos-s8qu'):\n"
            "    sys.stderr.write(os.environ['FOS_NUC11_CANARY'])\n"
            "print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(leak_bin)
        assert rc == 1 and summary["events"][1]["leaked_canary"] is True, summary
        assert "CANARY_NUC11_" not in json.dumps(summary), summary

        # 7. Unexecutable binary (OSError) fails cleanly.
        no_exec = tmp / "no_exec"
        no_exec.write_text("x", encoding="utf-8")
        no_exec.chmod(0o600)
        rc, summary = evaluate(no_exec)
        assert rc == 1 and summary["cases_failed"] == 2, (rc, summary)

    print(json.dumps({"unit": "test_nuc11_e2e", "status": "passed", "checks": 7}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.11 G1 Process lifecycle & spawn E2E harness")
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
