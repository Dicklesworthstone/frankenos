#!/usr/bin/env python3
"""NUC.17 G1 (`fos-0agt4` / `fos-zn9w`) integrated E2E harness for Native ABI v0:
independently validates `abi/native.toml` (call table, ring opcodes, Appendix A.7
typed errors & retry classes, zero Linux errnos) and drives the compiled
`fos-nucleus-region` gateway controls for `fos-fp06` and `fos-0wgt`.

Prerequisites:
  - Python 3.11+ (`tomllib`)
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc17_e2e.py --bin <path-to-fos-nucleus-region>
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
import tomllib
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ABI_TOML = ROOT / "abi" / "native.toml"

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-fp06-linux-copied-stub-and-unknown-version-refused", "fos-fp06"),
    ("fos-0wgt-sync-refusal-vs-consumed-invalid-ring-entry", "fos-0wgt"),
)

FORBIDDEN_LINUX_ERRNOS = frozenset({
    "EPERM", "ENOENT", "ESRCH", "EINTR", "EIO", "EAGAIN", "EWOULDBLOCK",
    "ENOMEM", "EACCES", "EFAULT", "EBUSY", "EEXIST", "EINVAL", "ENOSYS", "ETIMEDOUT",
})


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


def _exact_call_entries_match(got: Any, expected: list[dict[str, Any]]) -> bool:
    if not isinstance(got, list) or len(got) != len(expected):
        return False
    for a, b in zip(got, expected):
        if not isinstance(a, dict) or set(a.keys()) != {"number", "name", "stub_offset"}:
            return False
        if not (
            _is_int(a["number"])
            and a["number"] == b["number"]
            and isinstance(a["name"], str)
            and a["name"] == b["name"]
            and _is_int(a["stub_offset"])
            and a["stub_offset"] == b["stub_offset"]
        ):
            return False
    return True


def validate_native_toml(toml_path: Path = ABI_TOML) -> tuple[bool, str, dict[str, Any]]:
    if not toml_path.is_file():
        return False, f"missing {toml_path}", {}
    try:
        raw = toml_path.read_bytes()
        doc = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return False, f"unreadable/invalid {toml_path}: {exc}", {}
    abi = doc.get("abi")
    if not isinstance(abi, dict):
        return False, f"missing [abi] table: {abi!r}", {}
    if not (
        _is_int(abi.get("version"))
        and abi.get("version") == 0
        and _is_int(abi.get("gateway_stride_bytes"))
        and abi.get("gateway_stride_bytes") == 16
    ):
        return False, f"unexpected [abi] header: {abi}", {}
    calls = doc.get("calls")
    if not isinstance(calls, list) or len(calls) != 27:
        return False, f"expected 27 core v0 calls, got {len(calls) if isinstance(calls, list) else type(calls).__name__}", {}
    seen_nums: set[int] = set()
    seen_names: set[str] = set()
    call_entries: list[dict[str, Any]] = []
    for c in calls:
        if not isinstance(c, dict):
            return False, f"non-table call entry: {c!r}", {}
        num = c.get("number")
        name = c.get("name")
        offset = c.get("stub_offset")
        kind = c.get("kind")
        if not (_is_int(num) and isinstance(name, str) and bool(name) and _is_int(offset)):
            return False, f"invalid call entry fields: {c!r}", {}
        if num in seen_nums or name in seen_names:
            return False, f"duplicate call {num}/{name}", {}
        if offset != num * 16:
            return False, f"misaligned stub_offset for {name}", {}
        if kind not in ("S", "B", "NO_TRAP"):
            return False, f"invalid call kind for {name}: {kind!r}", {}
        seen_nums.add(num)
        seen_names.add(name)
        call_entries.append({"number": num, "name": name, "stub_offset": offset})
    errors = doc.get("errors")
    if not isinstance(errors, list) or not errors:
        return False, "missing or empty [errors] table in native.toml", {}
    seen_codes: set[int] = set()
    seen_err_names: set[str] = set()
    for err in errors:
        if not isinstance(err, dict):
            return False, f"non-table error entry: {err!r}", {}
        code = err.get("code")
        ename = err.get("name")
        if not (_is_int(code) and isinstance(ename, str) and bool(ename)):
            return False, f"invalid error entry fields: {err!r}", {}
        if code in seen_codes or ename in seen_err_names or ename in FORBIDDEN_LINUX_ERRNOS:
            return False, f"invalid/duplicate or Linux errno in native.toml: {ename}/{code}", {}
        if err.get("retry") not in ("never", "after-change", "retry"):
            return False, f"invalid retry class on {ename}", {}
        meaning = err.get("meaning")
        if not isinstance(meaning, str) or not meaning.strip():
            return False, f"missing meaning on {ename}", {}
        seen_codes.add(code)
        seen_err_names.add(ename)
    ring_ops = doc.get("ring_ops", [])
    if not isinstance(ring_ops, list):
        return False, "invalid ring_ops table in native.toml", {}
    return True, "ok", {
        "abi_toml_sha256": hashlib.sha256(raw).hexdigest()[:16],
        "calls": len(calls),
        "call_entries": call_entries,
        "ring_ops": len(ring_ops),
        "errors": len(errors),
    }


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC17_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "nuc17", case_id],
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


def check_unit_invariants(unit: str, p: dict[str, Any], expected_calls: int) -> str | None:
    if unit == "fos-fp06":
        if not (
            p.get("linux_routed_to_graft") is True
            and p.get("unknown_version_refused") is True
            and p.get("hybrid_downgrade_fenced") is True
            and _is_int(p.get("privileged_dispatches"))
            and p.get("privileged_dispatches") == 1
        ):
            return f"missing fos-fp06 invariants: {p}"
    elif unit == "fos-0wgt":
        if not (
            _is_int(p.get("sync_cqes"))
            and p.get("sync_cqes") == 0
            and _is_int(p.get("ring_admitted"))
            and p.get("ring_admitted") == 1
            and _is_int(p.get("cqe_user_data"))
            and p.get("cqe_user_data") == 0x0000_CAFE_1701
            and _is_int(p.get("fuzz_iterations"))
            and p.get("fuzz_iterations") == 512
            and _is_int(p.get("call_count"))
            and p.get("call_count") == expected_calls
        ):
            return f"missing fos-0wgt invariants: {p}"
    else:
        return f"unknown nuc17 unit: {unit!r}"
    return None


def evaluate(bin_path: Path, toml_path: Path = ABI_TOML) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "reason": f"missing binary {bin_path}"}

    toml_ok, toml_detail, toml_meta = validate_native_toml(toml_path)
    if not toml_ok:
        return 1, {"status": "failed", "reason": toml_detail}

    run_id = f"nuc17-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC17_{uuid.uuid4().hex[:10]}"

    # Independently cross-check EVERY (number, name, stub_offset) entry against compiled Rust NATIVE_CALL_TABLE!
    rc_tbl, out_tbl, err_tbl, _, lk_tbl = invoke(bin_path, "abi-table", canary)
    if lk_tbl:
        return 1, {"status": "failed", "reason": "abi-table leaked canary"}
    if rc_tbl != 0:
        return 1, {"status": "failed", "reason": f"abi-table failed: {err_tbl[:200]}"}
    if err_tbl.strip():
        return 1, {"status": "failed", "reason": f"abi-table unexpected stderr: {err_tbl[:200]}"}
    try:
        rust_tbl = _decode_unique(out_tbl)
    except ValueError as exc:
        return 1, {"status": "failed", "reason": f"abi-table invalid JSON: {exc}"}
    if not (
        _is_int(rust_tbl.get("version"))
        and rust_tbl.get("version") == 0
        and _exact_call_entries_match(rust_tbl.get("calls"), toml_meta["call_entries"])
    ):
        return 1, {
            "status": "failed",
            "reason": "abi/native.toml diverged from compiled Rust NATIVE_CALL_TABLE",
        }
    toml_meta.pop("call_entries", None)

    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc17 {case_id}"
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
                    inv_err = check_unit_invariants(unit, p1, toml_meta["calls"])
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
            "fixture": hashlib.sha256(f"{case_id}:{toml_meta['abi_toml_sha256']}".encode()).hexdigest()[:16],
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
        "abi_toml": toml_meta,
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


def run_unit_tests() -> int:
    # 1. Real abi/native.toml passes validation.
    toml_ok, toml_detail, toml_meta = validate_native_toml()
    assert toml_ok, toml_detail
    call_entries = toml_meta["call_entries"]

    # 2. _exact_call_entries_match rejects bool-as-int (e.g. number=False vs 0).
    bad_entries = [dict(call_entries[0], number=False), *call_entries[1:]]
    assert not _exact_call_entries_match(bad_entries, call_entries)
    assert _exact_call_entries_match(call_entries, call_entries)

    # 3. check_unit_invariants rejects unknown unit and bool-as-int.
    assert check_unit_invariants("fos-unknown", {}, 27) is not None
    assert check_unit_invariants(
        "fos-fp06",
        {"linux_routed_to_graft": True, "unknown_version_refused": True, "hybrid_downgrade_fenced": True, "privileged_dispatches": True},
        27,
    ) is not None
    assert check_unit_invariants(
        "fos-0wgt",
        {"sync_cqes": False, "ring_admitted": 1, "cqe_user_data": 0x0000_CAFE_1701, "fuzz_iterations": 512, "call_count": 27},
        27,
    ) is not None

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        # 4. Missing binary exits 2.
        rc, summary = evaluate(tmp / "missing")
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)

        # 5. Clean mock binary passes abi-table + 2/2 frozen cases.
        payloads = {
            "abi-table": {"version": 0, "calls": call_entries},
            "fos-fp06-linux-copied-stub-and-unknown-version-refused": {
                "status": "passed",
                "unit": "fos-fp06",
                "case": "fos-fp06-linux-copied-stub-and-unknown-version-refused",
                "linux_routed_to_graft": True,
                "unknown_version_refused": True,
                "hybrid_downgrade_fenced": True,
                "privileged_dispatches": 1,
            },
            "fos-0wgt-sync-refusal-vs-consumed-invalid-ring-entry": {
                "status": "passed",
                "unit": "fos-0wgt",
                "case": "fos-0wgt-sync-refusal-vs-consumed-invalid-ring-entry",
                "sync_cqes": 0,
                "ring_admitted": 1,
                "cqe_user_data": 0x0000_CAFE_1701,
                "fuzz_iterations": 512,
                "call_count": 27,
            },
        }
        data_json = json.dumps(payloads)
        clean_bin = _write_fake_bin(
            tmp / "clean.py",
            f"import json, sys\nDATA = json.loads({data_json!r})\nprint(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(clean_bin)
        assert rc == 0 and summary["cases_passed"] == 2, (rc, summary)

        # 6. Malformed JSON in abi-table fails cleanly without crashing.
        bad_tbl_bin = _write_fake_bin(tmp / "bad_tbl.py", "print('not json')\n")
        rc, summary = evaluate(bad_tbl_bin)
        assert rc == 1 and "invalid JSON" in summary["reason"], (rc, summary)

        # 7. Bool version=false in abi-table is rejected.
        bool_ver_bin = _write_fake_bin(
            tmp / "bool_ver.py",
            f"import json\nprint(json.dumps({{'version': False, 'calls': json.loads({json.dumps(call_entries)!r})}}))\n",
        )
        rc, summary = evaluate(bool_ver_bin)
        assert rc == 1 and "diverged" in summary["reason"], (rc, summary)

        # 8. Canary leak in abi-table fails closed without echoing canary.
        leak_tbl_bin = _write_fake_bin(
            tmp / "leak_tbl.py",
            "import os, sys\nsys.stderr.write(os.environ['FOS_NUC17_CANARY'])\nprint('{}')\n",
        )
        rc, summary = evaluate(leak_tbl_bin)
        assert rc == 1 and "canary" in summary["reason"], (rc, summary)
        assert "CANARY_NUC17_" not in json.dumps(summary), summary

    print(json.dumps({"unit": "test_nuc17_e2e", "status": "passed", "checks": 8}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.17 G1 Native ABI v0 & Gateway E2E harness")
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
