#!/usr/bin/env python3
"""STA.01 G1 (`fos-k1tm3` / `fos-dfr3` / `fos-gmu0o.5`) integrated E2E harness for Witness:
- `fos-dy9e`: forged producer principal refused; corrupted preceding hash flags broken chain
- `fos-coi0`: lower seq unstable while later Sync writes -> no ack until prefix & slot durable
- `fos-5iim`: damaged peer commitment with lost successor demands repair evidence (no silent truncate)
- `fos-uh8b`: interrupted alternate checkpoint preserves unresolved intent before reclamation
- `fos-cvnm`: bounded filtered read excludes hidden labels; only warm journal matches sealed head
- `fos-1zpm`: cut after flushing group 41 above slot 40 rolls forward unique 41 exactly once
- `fos-gmu0o.5` (3 cases): BLAKE3 MMR full-tree parity & tamper refusals, post-truncation verification
  against old signed heads & consistency proofs, frontier-before-commit & recovery recomputation
  plus legacy pre-MMR no-root opening; optional Hosted `witness-bench` (`PL-effect`) and
  `registry-check --perf-ledger` verification (never conflated with Simulated counts).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)
  - Optional: `--hosted-bin PATH` (`hosted-plane`) and `--registry-check-bin PATH` (`registry-check`)

Invocation:
  python3 -IB scripts/test_sta01_e2e.py --bin <path-to-fos-nucleus-region> [--hosted-bin <path>] [--registry-check-bin <path>]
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
import tempfile
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-dy9e-forged-producer-refused-and-corrupted-hash-detected", "fos-dy9e"),
    ("fos-coi0-withhold-sync-ack-until-lower-prefix-and-slot-durable", "fos-coi0"),
    ("fos-5iim-damaged-peer-commitment-demands-repair-no-silent-shorten", "fos-5iim"),
    ("fos-uh8b-interrupted-checkpoint-preserves-unresolved-intent", "fos-uh8b"),
    ("fos-cvnm-filtered-read-excludes-hidden-and-warm-journal-anchored", "fos-cvnm"),
    ("fos-1zpm-power-loss-roll-forward-group-41-above-slot-40-once", "fos-1zpm"),
    ("fos-gmu0o-5-mmr-full-tree-parity-and-tamper-refusals", "fos-gmu0o.5"),
    ("fos-gmu0o-5-post-truncation-old-signed-head-and-consistency", "fos-gmu0o.5"),
    ("fos-gmu0o-5-frontier-before-commit-recompute-recovery-and-legacy-no-root", "fos-gmu0o.5"),
    ("fos-gmu0o-5-crash-cuts-torn-slot-repair-and-ring-overflow-gap", "fos-gmu0o.5"),
)


def git_head_sha() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except OSError:
        pass
    return "unknown"


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_STA01_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "sta01", case_id],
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


def _eq_int(v: object, expected: int) -> bool:
    return type(v) is int and v == expected


def _strict_json_loads(raw: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON: {exc}") from exc


def _exact_equal(lhs: Any, rhs: Any) -> bool:
    """Type-preserving JSON equality (distinguishes bool from int and int from float)."""
    try:
        return json.dumps(lhs, sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
            rhs, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
    except (TypeError, ValueError):
        return False


def _validate_hosted_bench_payload(payload: Any) -> bool:
    return (
        isinstance(payload, dict)
        and payload.get("ok") is True
        and payload.get("embedding") == "Hosted"
        and payload.get("linux_ratio_claimed") is False
        and _eq_int(payload.get("durability_barriers"), 2)
        and type(payload.get("slot_bytes")) is int
        and 1 <= payload["slot_bytes"] <= 512
        and type(payload.get("p50_us")) is int
        and type(payload.get("p95_us")) is int
        and type(payload.get("p99_us")) is int
        and 0 <= payload["p50_us"] <= payload["p95_us"] <= payload["p99_us"]
        and type(payload.get("throughput_ops_s")) is int
        and payload["throughput_ops_s"] >= 1
    )


def check_unit_invariants(unit: str, case_id: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-dy9e":
        if not (p.get("impersonation_refused") is True and p.get("broken_chain_flagged") is True):
            return f"missing fos-dy9e invariants: {p}"
    elif unit == "fos-coi0":
        if not (
            p.get("withheld_before_prefix") is True
            and p.get("withheld_before_slot") is True
            and p.get("acked_after_both") is True
        ):
            return f"missing fos-coi0 invariants: {p}"
    elif unit == "fos-5iim":
        if not (p.get("repair_evidence_demanded") is True and p.get("silent_shorten_refused") is True):
            return f"missing fos-5iim invariants: {p}"
    elif unit == "fos-uh8b":
        if not (
            p.get("reclaim_blocked_unpinned") is True
            and p.get("intent_recovered") is True
            and p.get("reclaim_after_ckpt_ok") is True
        ):
            return f"missing fos-uh8b invariants: {p}"
    elif unit == "fos-cvnm":
        if not (p.get("hidden_excluded") is True and p.get("warm_journal_matched") is True):
            return f"missing fos-cvnm invariants: {p}"
    elif unit == "fos-1zpm":
        if not (
            _eq_int(p.get("recovered_seq"), 41)
            and _eq_int(p.get("rolled_forward_once"), 1)
            and _eq_int(p.get("second_recovery_delta"), 0)
        ):
            return f"missing fos-1zpm invariants: {p}"
    elif unit == "fos-gmu0o.5":
        if case_id == "fos-gmu0o-5-mmr-full-tree-parity-and-tamper-refusals":
            keys = (
                "full_tree_matched",
                "swapped_leaf_refused",
                "wrong_height_refused",
                "truncated_frontier_refused",
                "cross_stream_refused",
            )
            if not all(p.get(k) is True for k in keys):
                return f"missing fos-gmu0o.5 parity/tamper invariants: {p}"
        elif case_id == "fos-gmu0o-5-post-truncation-old-signed-head-and-consistency":
            keys = (
                "nodes_dropped_nonzero",
                "retained_verifies_old_head",
                "consistency_after_truncation",
            )
            if not all(p.get(k) is True for k in keys):
                return f"missing fos-gmu0o.5 post-truncation invariants: {p}"
        elif case_id == "fos-gmu0o-5-frontier-before-commit-recompute-recovery-and-legacy-no-root":
            keys = (
                "unflushed_frontier_refused",
                "corrupt_frontier_rejected",
                "truncated_frontier_rejected",
                "legacy_opens_no_root",
            )
            if not all(p.get(k) is True for k in keys):
                return f"missing fos-gmu0o.5 frontier/recovery/legacy invariants: {p}"
        elif case_id == "fos-gmu0o-5-crash-cuts-torn-slot-repair-and-ring-overflow-gap":
            if not (
                _eq_int(p.get("cuts_verified"), 17)
                and _eq_int(p.get("torn_slot_repaired_gen"), 3)
                and p.get("ambiguous_torn_slot_refused") is True
                and p.get("ring_overflow_gap_recorded") is True
            ):
                return f"missing fos-gmu0o.5 crash-cuts/torn-slot/gap invariants: {p}"
        else:
            return f"unknown fos-gmu0o.5 case_id: {case_id!r}"
    else:
        return f"unknown unit: {unit!r}"
    return None


def run_hosted_bench(hosted_bin: Path) -> tuple[bool, dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix="fos-sta01-hosted-bench-", dir=os.getenv("BIG_SCRATCH")) as tmpdir:
        proc = subprocess.run(
            [
                str(hosted_bin),
                "witness-bench",
                "--profile",
                tmpdir,
                "--samples",
                "10",
                "--batch-size",
                "1",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        if proc.returncode != 0:
            return False, {
                "embedding": "Hosted",
                "status": "failed",
                "error": proc.stderr[:240],
            }
        try:
            payload = _strict_json_loads(proc.stdout)
        except ValueError as exc:
            return False, {
                "embedding": "Hosted",
                "status": "failed",
                "error": f"invalid json: {exc}",
            }
        ok = _validate_hosted_bench_payload(payload)
        return ok, {
            "embedding": "Hosted",
            "status": "passed" if ok else "failed",
            "report": payload,
        }


def run_perf_ledger_check(reg_bin: Path) -> tuple[bool, dict[str, Any]]:
    ledger = ROOT / "registries" / "perf_ledger.toml"
    proc = subprocess.run(
        [str(reg_bin), "--root", str(ROOT), "--perf-ledger", str(ledger)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    ok = proc.returncode == 0 and "status=passed group=PerfLedger" in proc.stdout
    return ok, {
        "embedding": "Static",
        "status": "passed" if ok else "failed",
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


class Sta01UnitTests(unittest.TestCase):
    def test_hosted_bench_rejects_bool_as_int_and_non_positive_slot_or_negative_latency(self) -> None:
        good = {
            "ok": True,
            "embedding": "Hosted",
            "linux_ratio_claimed": False,
            "durability_barriers": 2,
            "slot_bytes": 128,
            "p50_us": 10,
            "p95_us": 20,
            "p99_us": 30,
            "throughput_ops_s": 500,
        }
        self.assertTrue(_validate_hosted_bench_payload(good))
        for bad in (
            dict(good, slot_bytes=True),
            dict(good, slot_bytes=0),
            dict(good, slot_bytes=-8),
            dict(good, p50_us=False),
            dict(good, p50_us=-1),
            dict(good, p95_us=True, p50_us=0, p99_us=5),
            dict(good, p99_us=True, p50_us=0, p95_us=0),
            dict(good, throughput_ops_s=True),
            dict(good, throughput_ops_s=0),
        ):
            self.assertFalse(_validate_hosted_bench_payload(bad), bad)

    def test_unit_invariants_fail_closed_on_unknown_and_strict_json_rejects_duplicates_and_bool_int(self) -> None:
        self.assertIsNotNone(check_unit_invariants("unknown-unit", "any", {}))
        self.assertIsNotNone(check_unit_invariants("fos-gmu0o.5", "unknown-case", {}))
        with self.assertRaises(ValueError):
            _strict_json_loads('{"ok": true, "ok": false}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"p50_us": NaN}')
        self.assertFalse(_exact_equal({"v": 1}, {"v": True}))
        self.assertTrue(_exact_equal({"v": 1}, {"v": 1}))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STA.01 G1 Witness E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run offline unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--hosted-bin", help="Optional path to compiled hosted-plane binary")
    parser.add_argument(
        "--registry-check-bin", help="Optional path to compiled registry-check binary"
    )
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sta01UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("the following arguments are required: --bin (or pass --unit)")
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    hosted_bin = Path(args.hosted_bin).resolve() if args.hosted_bin else None
    if hosted_bin is not None and not hosted_bin.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing hosted binary {hosted_bin}"}))
        return 2
    reg_bin = Path(args.registry_check_bin).resolve() if args.registry_check_bin else None
    if reg_bin is not None and not reg_bin.is_file():
        print(
            json.dumps(
                {"status": "did-not-run", "reason": f"missing registry-check binary {reg_bin}"}
            )
        )
        return 2

    run_id = f"sta01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region sta01 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = _strict_json_loads(out1)
            p2 = _strict_json_loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={err1[:200]!r}"
            elif not isinstance(p1, dict) or not isinstance(p2, dict):
                detail = f"expected JSON object payload: {p1!r}"
            elif not _exact_equal(p1, p2):
                detail = "non-deterministic replay"
            elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                detail = f"unexpected payload: {p1}"
            else:
                inv_err = check_unit_invariants(unit, case_id, p1)
                if inv_err is not None:
                    detail = inv_err
                else:
                    ok = True
        except (ValueError, KeyError, TypeError) as exc:
            detail = f"parse error: {exc}; stdout={out1[:200]!r}; stderr={err1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:sta01".encode()).hexdigest()[:16],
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
    first_div = next((e["first_divergence"] for e in events if e["first_divergence"] is not None), None)

    hosted_ok = True
    hosted_section: dict[str, Any] | None = None
    if hosted_bin is not None:
        hosted_ok, hosted_section = run_hosted_bench(hosted_bin)
        if not hosted_ok and first_div is None:
            first_div = f"hosted_bench failed: {hosted_section}"

    ledger_ok = True
    ledger_section: dict[str, Any] | None = None
    if reg_bin is not None:
        ledger_ok, ledger_section = run_perf_ledger_check(reg_bin)
        if not ledger_ok and first_div is None:
            first_div = f"perf_ledger failed: {ledger_section}"

    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(FROZEN_CASES)
        and hosted_ok
        and ledger_ok
    )

    summary: dict[str, Any] = {
        "run": run_id,
        "tree": git_head_sha(),
        "target": "STA.01",
        "embedding": "Simulated",
        "evidence_class": "Simulated",
        "counts": {
            "total": len(FROZEN_CASES),
            "passed": passed,
            "failed": failed,
        },
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "first_divergence": first_div,
        "replay_cmd": f"python3 -IB scripts/test_sta01_e2e.py --bin {bin_path}",
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    if hosted_section is not None:
        summary["hosted_bench"] = hosted_section
    if ledger_section is not None:
        summary["perf_ledger_check"] = ledger_section

    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
