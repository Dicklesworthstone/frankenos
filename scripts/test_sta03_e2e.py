#!/usr/bin/env python3
"""STA.03 G1 (`fos-c0vum` / `fos-fmnk`) integrated E2E harness for Atlas service, projector, and visibility:
- `fos-0n0w`: stop projector mid-batch, restart at last complete cut, match clean replay canonical digest
- `fos-75i1`: stall projection + submit conflicting transactor batches across lost Sync reply & appender takeover -> exactly 1 commits
- `fos-8m3d`: cancel lagging replica apply midway -> preserve prior applied_seq, zero partial rows, real lag exposed
- `fos-ac8w`: unknown version of never-skippable authority record (even with forged optional flag) -> halt before advancing
- `fos-gcl9`: replay same committed cut into two isolated replicas -> canonical digest & query parity with genesis rebuild
- `fos-ho0r`: join visible row with hidden duplicate -> duplicate never enters join/aggregate (mutant proves leak)
- `fos-nwc7`: vary hidden rows (+ poisoned rows) under fixed caller budget -> identical visible rows, cost, and non-SELECT refused

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sta03_e2e.py --bin <path-to-fos-nucleus-region>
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
    ("fos-0n0w-mid-batch-crash-restart-matches-clean-replay-digest", "fos-0n0w"),
    ("fos-75i1-stalled-projection-conflicting-batches-and-appender-takeover", "fos-75i1"),
    ("fos-8m3d-cancel-lagging-replica-preserves-cut-and-real-lag", "fos-8m3d"),
    ("fos-ac8w-unknown-never-skippable-authority-record-halts-projector", "fos-ac8w"),
    ("fos-gcl9-isolated-replicas-match-genesis-rebuild-digest-and-queries", "fos-gcl9"),
    ("fos-ho0r-scope-precedes-join-and-aggregate-excludes-hidden-duplicate", "fos-ho0r"),
    ("fos-nwc7-hidden-rows-do-not-alter-budget-cost-or-trigger-errors", "fos-nwc7"),
)


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int | None, str, str, int, bool, str | None]:
    env = os.environ.copy()
    env["FOS_STA03_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "sta03", case_id],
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
        return None, "", "", elapsed_ms, leaked, "subject timed out"
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return None, "", "", elapsed_ms, False, f"exec_error:{type(exc).__name__}"
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked, None


def _eq_int(v: object, expected: int) -> bool:
    return type(v) is int and v == expected


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def _strict_json_loads(raw: str) -> Any:
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=_reject_non_finite)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-0n0w":
        if not (
            _eq_int(p.get("prior_seq"), 2)
            and _eq_int(p.get("unpublished_seq"), 2)
            and _eq_int(p.get("stopped_seq"), 2)
            and _eq_int(p.get("committed_seq"), 4)
            and p.get("rolled_back_on_cut") is True
            and p.get("digest_matches_clean_replay") is True
            and _eq_int(p.get("first_difference"), 3)
            and p.get("fork_refused") is True
            and _eq_int(p.get("damaged_seq"), 3)
            and p.get("kept_view") is True
            and _eq_int(p.get("restart_seq"), 4)
            and _eq_int(p.get("interrupted_rebuilds"), 5)
            and p.get("allocation_refused") is True
            and p.get("recovered_head_matches") is True
            and _eq_int(p.get("prior_sum"), 110)
            and _eq_int(p.get("restart_sum"), 115)
        ):
            return "fos-0n0w committed cut, replay or damage mismatch"
    elif unit == "fos-75i1":
        if not (
            p.get("lost_reply_reconciled") is True
            and p.get("stale_second_rejected") is True
            and p.get("old_appender_fenced") is True
            and p.get("changed_precondition_rejected") is True
            and p.get("changed_payload_rejected") is True
            and p.get("stale_takeover_rejected") is True
            and p.get("delayed_writer_fenced") is True
            and _eq_int(p.get("active_appender"), 2)
            and _eq_int(p.get("generation"), 2)
            and _eq_int(p.get("durable_commits"), 1)
        ):
            return "fos-75i1 conditional commit mismatch"
    elif unit == "fos-8m3d":
        if not (
            p.get("prior_seq_preserved") is True
            and p.get("zero_partial_rows") is True
            and _eq_int(p.get("real_lag"), 3)
            and _eq_int(p.get("cut"), 1)
            and _eq_int(p.get("visible"), 1)
            and _eq_int(p.get("sum"), 100)
        ):
            return "fos-8m3d exposed a partial batch or a wrong lag"
    elif unit == "fos-ac8w":
        if not (
            p.get("halted_before_unknown") is True
            and _eq_int(p.get("applied_seq_stopped"), 1)
            and p.get("forged_optional_rejected") is True
        ):
            return "fos-ac8w failed to halt at the unknown version"
    elif unit == "fos-gcl9":
        if not (
            p.get("replica_digests_equal") is True
            and p.get("genesis_digest_equal") is True
            and p.get("authorized_queries_equal") is True
            and _eq_int(p.get("cut"), 4)
            and _eq_int(p.get("visible"), 2)
            and _eq_int(p.get("sum"), 45)
            and _eq_int(p.get("join_pairs"), 4)
            and _eq_int(p.get("cost"), 2)
        ):
            return "fos-gcl9 replica or scoped result mismatch"
    elif unit == "fos-ho0r":
        if not (_eq_int(p.get("scoped_join_count"), 1) and _eq_int(p.get("mutant_leaked_count"), 2)
                and _eq_int(p.get("visible"), 1)):
            return "fos-ho0r failed to distinguish a hidden join"
    elif unit == "fos-nwc7":
        if not (
            p.get("costs_identical") is True
            and p.get("results_identical") is True
            and p.get("poison_hidden_ignored") is True
            and p.get("non_select_refused") is True
            and _eq_int(p.get("plain_cost"), 3) and _eq_int(p.get("hidden_cost"), 3)
            and _eq_int(p.get("plain_sum"), 18) and _eq_int(p.get("hidden_sum"), 18)
        ):
            return "fos-nwc7 hidden-row cost or aggregate mismatch"
    else:
        return "unknown STA.03 unit"
    return None


def run_suite(bin_path: Path) -> int:
    bin_path = bin_path.resolve()
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(json.dumps({"status": "did-not-run", "reason": f"missing or non-executable binary {bin_path}"}))
        return 2

    run_id = f"sta03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA03_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1, ex1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2, ex2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region sta03 {case_id}"
        ok = False
        detail = "ok"
        if leaked:
            detail = "canary leaked"
        elif ex1 or ex2:
            detail = ex1 or ex2 or "invocation failed"
        else:
            try:
                p1 = _strict_json_loads(out1)
                p2 = _strict_json_loads(out2)
                if _contains_canary(p1, canary) or _contains_canary(p2, canary):
                    leaked = True
                    detail = "canary leaked"
                elif rc1 != 0 or rc2 != 0:
                    detail = f"exit codes rc1={rc1} rc2={rc2}"
                elif err1 or err2:
                    detail = "unexpected stderr"
                elif not isinstance(p1, dict) or not isinstance(p2, dict):
                    detail = "expected JSON object payload"
                elif out1 != out2 or json.dumps(p1, sort_keys=True, allow_nan=False) != json.dumps(p2, sort_keys=True, allow_nan=False):
                    detail = "non-deterministic replay"
                elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                    detail = "foreign or failed STA.03 case"
                else:
                    inv_err = check_unit_invariants(unit, p1)
                    if inv_err is not None:
                        detail = inv_err
                    else:
                        ok = True
            except (ValueError, RecursionError):
                detail = "invalid or duplicate STA.03 fields"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:sta03".encode()).hexdigest()[:16],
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
    print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
    return 0 if ok_all else 1


class Sta03UnitTests(unittest.TestCase):
    def test_strict_json_bool_as_int_and_unit_invariants(self) -> None:
        with self.assertRaises(ValueError):
            _strict_json_loads('{"status":"failed","status":"passed"}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"cut":NaN}')
        self.assertFalse(_eq_int(True, 1))
        self.assertFalse(_eq_int(False, 0))
        self.assertFalse(_eq_int(1.0, 1))
        good_ho0r = {"scoped_join_count": 1, "mutant_leaked_count": 2, "visible": 1}
        self.assertIsNone(check_unit_invariants("fos-ho0r", good_ho0r))
        self.assertIsNotNone(check_unit_invariants("fos-ho0r", {**good_ho0r, "scoped_join_count": True}))
        self.assertIsNotNone(check_unit_invariants("fos-unknown", {}))

    def test_escaped_canary_and_non_executable_binary_controls(self) -> None:
        self.assertTrue(_contains_canary({"extra": ["prefixCANARY_STA03_123"]}, "CANARY_STA03_123"))
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            base = Path(td)
            nonexec = base / "nonexec"
            nonexec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            nonexec.chmod(0o644)
            proc = subprocess.run(
                [sys.executable, "-IB", str(Path(__file__).resolve()), "--bin", str(nonexec)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)

            leaker = base / "leaker.sh"
            leaker.write_text(
                f'#!/bin/sh\n'
                f'"{sys.executable}" -c \'import os; c=os.environ["FOS_STA03_CANARY"]; '
                'esc="\\\\u{:04x}".format(ord(c[0]))+c[1:]; '
                'print("{\\"status\\":\\"passed\\",\\"unit\\":\\"fos-ho0r\\",\\"case\\":\\"fos-ho0r-scope-precedes-join-and-aggregate-excludes-hidden-duplicate\\",\\"scoped_join_count\\":1,\\"mutant_leaked_count\\":2,\\"visible\\":1,\\"note\\":\\"" + esc + "\\"}")\'\n',
                encoding="utf-8",
            )
            leaker.chmod(0o755)
            proc_lk = subprocess.run(
                [sys.executable, "-IB", str(Path(__file__).resolve()), "--bin", str(leaker)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_lk.returncode, 1)
            rep = _strict_json_loads(proc_lk.stdout)
            self.assertEqual(rep["status"], "failed")
            self.assertTrue(all(ev["leaked_canary"] is True for ev in rep["events"]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STA.03 G1 Atlas projector, transactor, and visibility E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", action="store_true", help="Run offline unit tests for the STA.03 verifier")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sta03UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is specified")
    return run_suite(Path(args.bin))


if __name__ == "__main__":
    sys.exit(main())
