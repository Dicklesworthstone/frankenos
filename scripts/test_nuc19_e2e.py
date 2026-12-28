#!/usr/bin/env python3
"""NUC.19 G1 (`fos-udb3k` / `fos-05yk`) integrated E2E harness for the Nucleus
Virtqueue Guard (`FOS-INV-24`): negotiation lockdown & 16 KiB MSI-X alias
exclusion (`fos-7r5m`), validated ring extent bounds (`fos-tjzk`), duplicate
interior publication & reversed DMA direction (`fos-3kd9`), polled submission
without BAR access (`fos-sv7a`), persistent GPU backing across queues,
8,192 discontiguous pages, forged reset replies & delayed ATC (`fos-59b1`), and
invalid virtio-net multiqueue commands (`fos-05yk`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc19_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-7r5m-reject-packed-queues-and-16k-msix-alias", "fos-7r5m"),
    ("fos-tjzk-refuse-oob-extent-before-advancing-queue-index", "fos-tjzk"),
    ("fos-3kd9-duplicate-interior-and-reversed-dma-direction-rejected", "fos-3kd9"),
    ("fos-sv7a-polled-submission-refuses-direct-queue-addr-write", "fos-sv7a"),
    ("fos-59b1-gpu-cross-queue-reuse-and-stale-reset-reply-rejected", "fos-59b1"),
    ("fos-05yk-invalid-mq-commands-refused", "fos-05yk"),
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
    env["FOS_NUC19_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "nuc19", case_id],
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
    if unit == "fos-7r5m":
        if not (
            p.get("packed_rejected") is True
            and p.get("msix_16k_alias_rejected") is True
            and _is_int(p.get("refusals"))
            and p.get("refusals") > 0
        ):
            return f"missing fos-7r5m invariants: {p}"
    elif unit == "fos-tjzk":
        if not (p.get("oob_refused") is True and p.get("avail_idx_unchanged") is True):
            return f"missing fos-tjzk invariants: {p}"
    elif unit == "fos-3kd9":
        if not (
            p.get("interior_dup_refused") is True
            and p.get("reversed_dma_refused") is True
            and p.get("live_pin_retained") is True
            and p.get("retired_reuse_refused") is True
        ):
            return f"missing fos-3kd9 invariants: {p}"
    elif unit == "fos-sv7a":
        if not (
            _is_int(p.get("polled_batches"))
            and p.get("polled_batches") == 1
            and p.get("bar_write_refused") is True
            and p.get("queue_cfg_preserved") is True
        ):
            return f"missing fos-sv7a invariants: {p}"
    elif unit == "fos-59b1":
        if not (
            _is_int(p.get("sg_pages"))
            and p.get("sg_pages") == 8192
            and p.get("cross_queue_refused") is True
            and p.get("stale_reset_refused") is True
            and p.get("atc_retained_pins") is True
        ):
            return f"missing fos-59b1 invariants: {p}"
    elif unit == "fos-05yk":
        if not (
            p.get("half_pair_refused") is True
            and _is_int(p.get("hostile_commands_refused"))
            and p.get("hostile_commands_refused") == 7
            and _is_int(p.get("bad_shapes_refused"))
            and p.get("bad_shapes_refused") == 4
            and p.get("forged_epoch_refused") is True
            and _is_int(p.get("pairs_after_ack"))
            and p.get("pairs_after_ack") == 2
            and _is_int(p.get("pairs_after_reset"))
            and p.get("pairs_after_reset") == 1
            and _is_int(p.get("refusals"))
            and p.get("refusals") > 0
        ):
            return f"missing fos-05yk invariants: {p}"
    else:
        return f"unknown nuc19 unit: {unit!r}"
    return None


def evaluate(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "reason": f"missing binary {bin_path}"}

    run_id = f"nuc19-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC19_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc19 {case_id}"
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
            "fixture": hashlib.sha256(f"{case_id}:nuc19".encode()).hexdigest()[:16],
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
        "fos-7r5m-reject-packed-queues-and-16k-msix-alias": {
            "status": "passed",
            "unit": "fos-7r5m",
            "case": "fos-7r5m-reject-packed-queues-and-16k-msix-alias",
            "packed_rejected": True,
            "msix_16k_alias_rejected": True,
            "refusals": 2,
        },
        "fos-tjzk-refuse-oob-extent-before-advancing-queue-index": {
            "status": "passed",
            "unit": "fos-tjzk",
            "case": "fos-tjzk-refuse-oob-extent-before-advancing-queue-index",
            "oob_refused": True,
            "avail_idx_unchanged": True,
        },
        "fos-3kd9-duplicate-interior-and-reversed-dma-direction-rejected": {
            "status": "passed",
            "unit": "fos-3kd9",
            "case": "fos-3kd9-duplicate-interior-and-reversed-dma-direction-rejected",
            "interior_dup_refused": True,
            "reversed_dma_refused": True,
            "live_pin_retained": True,
            "retired_reuse_refused": True,
        },
        "fos-sv7a-polled-submission-refuses-direct-queue-addr-write": {
            "status": "passed",
            "unit": "fos-sv7a",
            "case": "fos-sv7a-polled-submission-refuses-direct-queue-addr-write",
            "polled_batches": 1,
            "bar_write_refused": True,
            "queue_cfg_preserved": True,
        },
        "fos-59b1-gpu-cross-queue-reuse-and-stale-reset-reply-rejected": {
            "status": "passed",
            "unit": "fos-59b1",
            "case": "fos-59b1-gpu-cross-queue-reuse-and-stale-reset-reply-rejected",
            "sg_pages": 8192,
            "cross_queue_refused": True,
            "stale_reset_refused": True,
            "atc_retained_pins": True,
        },
        "fos-05yk-invalid-mq-commands-refused": {
            "status": "passed",
            "unit": "fos-05yk",
            "case": "fos-05yk-invalid-mq-commands-refused",
            "half_pair_refused": True,
            "hostile_commands_refused": 7,
            "bad_shapes_refused": 4,
            "forged_epoch_refused": True,
            "pairs_after_ack": 2,
            "pairs_after_reset": 1,
            "refusals": 15,
        },
    }


def run_unit_tests() -> int:
    # 1. check_unit_invariants rejects unknown unit, bool-as-int, and missing unit invariants.
    assert check_unit_invariants("fos-unknown", {}) is not None
    bad_05yk = dict(_valid_payloads()["fos-05yk-invalid-mq-commands-refused"])
    bad_05yk["pairs_after_reset"] = True
    assert check_unit_invariants("fos-05yk", bad_05yk) is not None
    bad_sv7a = dict(_valid_payloads()["fos-sv7a-polled-submission-refuses-direct-queue-addr-write"])
    bad_sv7a["polled_batches"] = True
    assert check_unit_invariants("fos-sv7a", bad_sv7a) is not None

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

        # 3. Clean mock passes 6/6.
        data_json = json.dumps(_valid_payloads())
        clean_bin = _write_fake_bin(
            tmp / "clean.py",
            f"import json, sys\nDATA = json.loads({data_json!r})\nprint(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(clean_bin)
        assert rc == 0 and summary["cases_passed"] == 6, (rc, summary)

        # 4. Bare status-only payload without per-unit fields fails closed.
        shallow_bin = _write_fake_bin(
            tmp / "shallow.py",
            f"import json, sys\nDATA = json.loads({data_json!r})\n"
            "row = DATA[sys.argv[2]]\n"
            "print(json.dumps({'status': row['status'], 'unit': row['unit'], 'case': row['case']}))\n",
        )
        rc, summary = evaluate(shallow_bin)
        assert rc == 1 and summary["cases_failed"] == 6, (rc, summary)

        # 5. Duplicate JSON key fails closed.
        dup_bin = _write_fake_bin(
            tmp / "dup.py",
            f"import json, sys\nDATA = json.loads({data_json!r})\n"
            "raw = json.dumps(DATA[sys.argv[2]])\n"
            "print('{\"status\":\"failed\",' + raw[1:] if sys.argv[2].startswith('fos-7r5m') else raw)\n",
        )
        rc, summary = evaluate(dup_bin)
        assert rc == 1 and summary["cases_failed"] == 1, (rc, summary)
        assert "duplicate JSON key" in (summary["events"][0]["first_divergence"] or ""), summary

        # 6. Canary leak fails closed and never echoes canary.
        leak_bin = _write_fake_bin(
            tmp / "leak.py",
            f"import json, os, sys\nDATA = json.loads({data_json!r})\n"
            "if sys.argv[2].startswith('fos-05yk'):\n"
            "    sys.stderr.write(os.environ['FOS_NUC19_CANARY'])\n"
            "print(json.dumps(DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(leak_bin)
        assert rc == 1 and summary["events"][5]["leaked_canary"] is True, summary
        assert "CANARY_NUC19_" not in json.dumps(summary), summary

    print(json.dumps({"unit": "test_nuc19_e2e", "status": "passed", "checks": 6}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.19 G1 Virtqueue Guard E2E harness")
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
