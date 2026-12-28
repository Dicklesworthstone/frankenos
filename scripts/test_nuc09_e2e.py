#!/usr/bin/env python3
"""NUC.09 G1 (`fos-hs0yo` / `fos-hpjh`) integrated E2E harness for Memory Objects,
Pager Protocol, and Single Coherent Page Cache (`FOS-INV-16`, `FOS-INV-31`):
- `fos-4izm`: sealed aliases refuse write & truncate while preserving bytes & home attribution
- `fos-unu8`: remount with reused object number rejects stale pager reply before mapping
- `fos-5njt`: fault coalescing + waiter cancellation without holding locks over pager IPC
- `fos-zr6d`: shared mapping & descriptor read observe current bytes from ONE cache frame
- `fos-a5k7`: redirty during stalled writeback preserves successor dirty generation
- `fos-ivw8`: out-of-order writeback withholds sync until whole requested prefix is durable
- `fos-ejlt`: truncate/revoke while pinned fences access & prevents reuse until unpinned
- `fos-fu4x`: dirty-RAM saturation drains via preallocated reserve with 0 allocs & keeps SealedAnonymous

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc09_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-4izm-sealed-aliases-refuse-write-truncate-preserve-home", "fos-4izm"),
    ("fos-unu8-remount-reused-object-reject-stale-pager-reply", "fos-unu8"),
    ("fos-5njt-coalesce-faults-cancel-waiter-no-lock-over-ipc", "fos-5njt"),
    ("fos-zr6d-shared-mapping-and-descriptor-single-cache-frame", "fos-zr6d"),
    ("fos-a5k7-redirty-during-stalled-writeback-preserves-successor", "fos-a5k7"),
    ("fos-ivw8-out-of-order-writeback-withholds-sync-until-prefix", "fos-ivw8"),
    ("fos-ejlt-truncate-revoke-pinned-frame-fenced-no-reuse", "fos-ejlt"),
    ("fos-fu4x-dirty-ram-saturation-zero-alloc-reclaim-preserves-sealed", "fos-fu4x"),
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_int_list(value: Any, expected: list[int]) -> bool:
    return (
        isinstance(value, list)
        and len(value) == len(expected)
        and all(_is_int(got) and got == want for got, want in zip(value, expected))
    )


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
    env["FOS_NUC09_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "nuc09", case_id],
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
    if unit == "fos-4izm":
        if not (
            p.get("write_refused") is True
            and p.get("truncate_refused") is True
            and _is_int(p.get("home_frames_preserved"))
            and p.get("home_frames_preserved") == 1
        ):
            return f"missing fos-4izm invariants: {p}"
    elif unit == "fos-unu8":
        if not (
            p.get("stale_rejected") is True
            and p.get("fresh_ok") is True
            and _is_int(p.get("mount_gen"))
            and p.get("mount_gen") >= 2
        ):
            return f"missing fos-unu8 invariants: {p}"
    elif unit == "fos-5njt":
        if not (
            _is_int(p.get("pager_ipcs"))
            and p.get("pager_ipcs") == 1
            and _is_int(p.get("max_lock_depth_across_ipc"))
            and p.get("max_lock_depth_across_ipc") == 0
            and p.get("surviving_waiter_ok") is True
        ):
            return f"missing fos-5njt invariants: {p}"
    elif unit == "fos-zr6d":
        if not (p.get("coherent") is True and p.get("cow_isolated") is True):
            return f"missing fos-zr6d invariants: {p}"
    elif unit == "fos-a5k7":
        if not (
            p.get("frozen_stable") is True
            and p.get("redirty_preserved") is True
            and p.get("second_wb_cleaned") is True
        ):
            return f"missing fos-a5k7 invariants: {p}"
    elif unit == "fos-ivw8":
        if not (
            p.get("out_of_order_withheld") is True
            and _is_int(p.get("durable_epoch"))
            and p.get("durable_epoch") == 2
        ):
            return f"missing fos-ivw8 invariants: {p}"
    elif unit == "fos-ejlt":
        if not (
            p.get("quarantined") is True
            and p.get("scrubbed") is True
            and _is_int(p.get("free_restored"))
            and p.get("free_restored") == 8
        ):
            return f"missing fos-ejlt invariants: {p}"
    elif unit == "fos-fu4x":
        # Pages 0 to 4 hold 0xA0 to 0xA4. The first write of page 0 fails, so it has to be written again.
        if not (
            _is_int_list(p.get("frames_reclaimed"), [0, 3, 2])
            and _is_int_list(p.get("slots_used"), [4, 2, 0])
            and _is_int(p.get("heap_alloc_bytes"))
            and p.get("heap_alloc_bytes") == 0
            and _is_int(p.get("sealed_anon_preserved"))
            and p.get("sealed_anon_preserved") == 1
            and p.get("when_full") == "Err(ReserveExhausted)"
            and p.get("written") == "[(0, 160), (1, 161), (2, 162), (3, 163)]"
            and _is_int(p.get("kept"))
            and p.get("kept") == 0xA0
            and p.get("sync")
            == "[Err(PrefixNotYetDurable), Err(StickyWritebackError), Ok(5)]"
        ):
            return f"missing fos-fu4x invariants: {p}"
    else:
        return f"unknown nuc09 unit: {unit!r}"
    return None


def evaluate(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "reason": f"missing binary {bin_path}"}

    run_id = f"nuc09-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC09_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc09 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:nuc09".encode()).hexdigest()[:16],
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
        "fos-4izm-sealed-aliases-refuse-write-truncate-preserve-home": {
            "status": "passed",
            "unit": "fos-4izm",
            "case": "fos-4izm-sealed-aliases-refuse-write-truncate-preserve-home",
            "write_refused": True,
            "truncate_refused": True,
            "home_frames_preserved": 1,
        },
        "fos-unu8-remount-reused-object-reject-stale-pager-reply": {
            "status": "passed",
            "unit": "fos-unu8",
            "case": "fos-unu8-remount-reused-object-reject-stale-pager-reply",
            "stale_rejected": True,
            "fresh_ok": True,
            "mount_gen": 2,
        },
        "fos-5njt-coalesce-faults-cancel-waiter-no-lock-over-ipc": {
            "status": "passed",
            "unit": "fos-5njt",
            "case": "fos-5njt-coalesce-faults-cancel-waiter-no-lock-over-ipc",
            "pager_ipcs": 1,
            "max_lock_depth_across_ipc": 0,
            "surviving_waiter_ok": True,
        },
        "fos-zr6d-shared-mapping-and-descriptor-single-cache-frame": {
            "status": "passed",
            "unit": "fos-zr6d",
            "case": "fos-zr6d-shared-mapping-and-descriptor-single-cache-frame",
            "coherent": True,
            "cow_isolated": True,
        },
        "fos-a5k7-redirty-during-stalled-writeback-preserves-successor": {
            "status": "passed",
            "unit": "fos-a5k7",
            "case": "fos-a5k7-redirty-during-stalled-writeback-preserves-successor",
            "frozen_stable": True,
            "redirty_preserved": True,
            "second_wb_cleaned": True,
        },
        "fos-ivw8-out-of-order-writeback-withholds-sync-until-prefix": {
            "status": "passed",
            "unit": "fos-ivw8",
            "case": "fos-ivw8-out-of-order-writeback-withholds-sync-until-prefix",
            "out_of_order_withheld": True,
            "durable_epoch": 2,
        },
        "fos-ejlt-truncate-revoke-pinned-frame-fenced-no-reuse": {
            "status": "passed",
            "unit": "fos-ejlt",
            "case": "fos-ejlt-truncate-revoke-pinned-frame-fenced-no-reuse",
            "quarantined": True,
            "scrubbed": True,
            "free_restored": 8,
        },
        "fos-fu4x-dirty-ram-saturation-zero-alloc-reclaim-preserves-sealed": {
            "status": "passed",
            "unit": "fos-fu4x",
            "case": "fos-fu4x-dirty-ram-saturation-zero-alloc-reclaim-preserves-sealed",
            "frames_reclaimed": [0, 3, 2],
            "slots_used": [4, 2, 0],
            "heap_alloc_bytes": 0,
            "sealed_anon_preserved": 1,
            "when_full": "Err(ReserveExhausted)",
            "written": "[(0, 160), (1, 161), (2, 162), (3, 163)]",
            "kept": 0xA0,
            "sync": "[Err(PrefixNotYetDurable), Err(StickyWritebackError), Ok(5)]",
        },
    }


def run_unit_tests() -> int:
    # 1. check_unit_invariants rejects unknown unit, truthy strings, and bool-as-int.
    assert check_unit_invariants("fos-unknown", {}) is not None
    bad_truthy = dict(_valid_payloads()["fos-zr6d-shared-mapping-and-descriptor-single-cache-frame"])
    bad_truthy["coherent"] = "false"
    assert check_unit_invariants("fos-zr6d", bad_truthy) is not None
    bad_bool_int = dict(_valid_payloads()["fos-5njt-coalesce-faults-cancel-waiter-no-lock-over-ipc"])
    bad_bool_int["pager_ipcs"] = True
    bad_bool_int["max_lock_depth_across_ipc"] = False
    assert check_unit_invariants("fos-5njt", bad_bool_int) is not None
    bad_list_bool = dict(_valid_payloads()["fos-fu4x-dirty-ram-saturation-zero-alloc-reclaim-preserves-sealed"])
    bad_list_bool["frames_reclaimed"] = [False, 3, 2]
    assert check_unit_invariants("fos-fu4x", bad_list_bool) is not None

    # 2. _decode_unique rejects duplicate keys, non-dict, and NaN.
    for bad_raw in ('{"a": 1, "a": 2}', "[1, 2]", '{"x": NaN}'):
        try:
            _decode_unique(bad_raw)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected _decode_unique to reject {bad_raw!r}")

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        # 3. Missing binary exits 2 (did-not-run).
        rc, summary = evaluate(tmp / "nonexistent")
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)

        # 4. Clean mock passes all 8 frozen cases.
        payloads_json = json.dumps(_valid_payloads())
        clean_bin = _write_fake_bin(
            tmp / "clean.py",
            f"import json, sys\nDATA = json.loads({payloads_json!r})\n"
            "print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(clean_bin)
        assert rc == 0 and summary["cases_passed"] == len(FROZEN_CASES), (rc, summary)

        # 5. Duplicate JSON key fails closed.
        dup_bin = _write_fake_bin(
            tmp / "dup.py",
            f"import json, sys\nDATA = json.loads({payloads_json!r})\n"
            "if sys.argv[2].startswith('fos-4izm'):\n"
            "    print('{\"status\":\"failed\",\"status\":\"passed\",\"unit\":\"fos-4izm\","
            "\"case\":\"fos-4izm-sealed-aliases-refuse-write-truncate-preserve-home\","
            "\"write_refused\":true,\"truncate_refused\":true,\"home_frames_preserved\":1}')\n"
            "else:\n"
            "    print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(dup_bin)
        assert rc == 1 and summary["cases_failed"] == 1, (rc, summary)
        assert "duplicate JSON key" in (summary["events"][0]["first_divergence"] or ""), summary

        # 6. Unexpected stderr on rc=0 fails closed, and canary leak is never echoed.
        leak_bin = _write_fake_bin(
            tmp / "leak.py",
            f"import json, os, sys\nDATA = json.loads({payloads_json!r})\n"
            "if sys.argv[2].startswith('fos-4izm'):\n"
            "    sys.stderr.write(os.environ['FOS_NUC09_CANARY'])\n"
            "print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(leak_bin)
        assert rc == 1 and summary["events"][0]["leaked_canary"] is True, summary
        assert "CANARY_NUC09_" not in json.dumps(summary), summary

        # 7. Non-executable binary (OSError) fails cleanly without crashing.
        bad_exec = tmp / "not_exec.bin"
        bad_exec.write_text("not executable", encoding="utf-8")
        bad_exec.chmod(0o600)
        rc, summary = evaluate(bad_exec)
        assert rc == 1 and summary["cases_failed"] == len(FROZEN_CASES), (rc, summary)

    print(json.dumps({"unit": "test_nuc09_e2e", "status": "passed", "checks": 7}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.09 G1 Page Cache & Pager Protocol E2E harness")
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
