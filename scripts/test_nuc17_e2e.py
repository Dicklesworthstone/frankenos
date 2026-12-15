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
import subprocess
import sys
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


def validate_native_toml() -> tuple[bool, str, dict[str, Any]]:
    if not ABI_TOML.is_file():
        return False, f"missing {ABI_TOML}", {}
    raw = ABI_TOML.read_bytes()
    doc = tomllib.loads(raw.decode("utf-8"))
    abi = doc.get("abi", {})
    if abi.get("version") != 0 or abi.get("gateway_stride_bytes") != 16:
        return False, f"unexpected [abi] header: {abi}", {}
    calls = doc.get("calls", [])
    if len(calls) != 27:
        return False, f"expected 27 core v0 calls, got {len(calls)}", {}
    seen_nums: set[int] = set()
    seen_names: set[str] = set()
    for c in calls:
        num = c["number"]
        name = c["name"]
        if num in seen_nums or name in seen_names:
            return False, f"duplicate call {num}/{name}", {}
        if c["stub_offset"] != num * 16:
            return False, f"misaligned stub_offset for {name}", {}
        if c["kind"] not in ("S", "B", "NO_TRAP"):
            return False, f"invalid call kind for {name}: {c['kind']}", {}
        seen_nums.add(num)
        seen_names.add(name)
    errors = doc.get("errors", [])
    seen_codes: set[int] = set()
    for err in errors:
        code = err["code"]
        ename = err["name"]
        if code in seen_codes or ename in FORBIDDEN_LINUX_ERRNOS:
            return False, f"invalid/duplicate or Linux errno in native.toml: {ename}/{code}", {}
        if err.get("retry") not in ("never", "after-change", "retry"):
            return False, f"invalid retry class on {ename}", {}
        if not err.get("meaning"):
            return False, f"missing meaning on {ename}", {}
        seen_codes.add(code)
    return True, "ok", {
        "abi_toml_sha256": hashlib.sha256(raw).hexdigest()[:16],
        "calls": len(calls),
        "call_entries": [
            {"number": c["number"], "name": c["name"], "stub_offset": c["stub_offset"]}
            for c in calls
        ],
        "ring_ops": len(doc.get("ring_ops", [])),
        "errors": len(errors),
    }


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC17_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "nuc17", case_id],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=30,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.17 G1 Native ABI v0 & Gateway E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-nucleus-region binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    toml_ok, toml_detail, toml_meta = validate_native_toml()
    if not toml_ok:
        print(json.dumps({"status": "failed", "reason": toml_detail}))
        return 1

    # Independently cross-check EVERY (number, name, stub_offset) entry against compiled Rust NATIVE_CALL_TABLE!
    rc_tbl, out_tbl, err_tbl, _, _ = invoke(bin_path, "abi-table", "UNUSED")
    if rc_tbl != 0:
        print(json.dumps({"status": "failed", "reason": f"abi-table failed: {err_tbl[:200]}"}))
        return 1
    rust_tbl = json.loads(out_tbl)
    if rust_tbl.get("version") != 0 or rust_tbl.get("calls") != toml_meta["call_entries"]:
        print(json.dumps({
            "status": "failed",
            "reason": "abi/native.toml diverged from compiled Rust NATIVE_CALL_TABLE",
        }))
        return 1
    toml_meta.pop("call_entries", None)

    run_id = f"nuc17-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC17_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc17 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={err1[:200]!r}"
            elif p1 != p2:
                detail = "non-deterministic replay"
            elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                detail = f"unexpected payload: {p1}"
            elif unit == "fos-0wgt" and p1.get("call_count") != toml_meta["calls"]:
                detail = f"kernel call_count {p1.get('call_count')} != native.toml {toml_meta['calls']}"
            else:
                ok = True
        except Exception as exc:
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
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
