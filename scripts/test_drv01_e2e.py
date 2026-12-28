#!/usr/bin/env python3
"""DRV.01 G1 (`fos-miugb` / `fos-p8wd`) integrated E2E harness for the driver framework:
- `fos-1xv3`: refuse granting one function of a group sharing reset or peer routing; admit full group or isolated func
- `fos-xkel`: trap doorbell beside protected MSI-X register on 16 KiB granule; enforce mediated typed access
- `fos-98e5`: check both non-coherent cache directions (ToDevice / FromDevice) with data sentinels + ownership
- `fos-rpkd`: deliver IRQ between unmask/poll and recheck -> reject stale arm without stranding edges
- `fos-zws7`: delay retirement -> refuse reuse/restore until trusted reset proof; verify restart exhaustion

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_drv01_e2e.py --bin <path-to-fos-nucleus-region>
  python3 -IB scripts/test_drv01_e2e.py --unit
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
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-1xv3-refuse-partial-isolation-or-reset-group-grant", "fos-1xv3"),
    ("fos-xkel-trap-doorbell-beside-protected-register-large-granule", "fos-xkel"),
    ("fos-98e5-noncoherent-bidirectional-dma-sentinels-and-ownership", "fos-98e5"),
    ("fos-rpkd-irq-between-recheck-and-arm-rejects-stale-arm", "fos-rpkd"),
    ("fos-zws7-delayed-retirement-restores-routing-only-after-trusted-reset", "fos-zws7"),
)

UNIT_BOOL_KEYS: dict[str, frozenset[str]] = {
    "fos-1xv3": frozenset(
        {
            "partial_reset_refused",
            "partial_peer_refused",
            "whole_group_admitted",
            "unclaimed_bus_master_off",
        }
    ),
    "fos-xkel": frozenset(
        {
            "direct_mmio_refused_16k",
            "mediated_doorbell_ok",
            "protected_offset_trapped",
        }
    ),
    "fos-98e5": frozenset(
        {
            "to_device_sentinel_synced",
            "from_device_sentinel_synced",
            "unsynced_stale_observed",
            "shared_cacheline_refused",
        }
    ),
    "fos-rpkd": frozenset(
        {
            "stale_arm_busy_rejected",
            "redrain_then_arm_ok",
            "mutant_stranded_edge",
        }
    ),
    "fos-zws7": frozenset(
        {
            "premature_reuse_refused",
            "untrusted_ack_refused",
            "trusted_reset_restored_epoch",
            "restart_limit_faulted",
        }
    ),
}


def safe_scratch_base() -> Path:
    for cand in (
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
        Path("/tmp"),
    ):
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if (
            resolved.is_dir()
            and resolved != ROOT
            and ROOT not in resolved.parents
            and os.access(resolved, os.W_OK | os.X_OK)
        ):
            return resolved
    return Path("/tmp")


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def parse_strict_json_object(raw: str) -> dict[str, Any]:
    lines = raw.splitlines()
    if len(lines) != 1 or not lines[0].strip():
        raise ValueError(f"expected single JSON line, got {len(lines)} lines")
    try:
        parsed = json.loads(
            lines[0],
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _raw_contains_canary(data: bytes | str | None, canary_bytes: bytes) -> bool:
    if data is None:
        return False
    if isinstance(data, str):
        return canary_bytes.decode("ascii") in data
    return canary_bytes in data


def invoke(
    bin_path: Path,
    case_id: str,
    canary: str,
    timeout_s: float = 30.0,
) -> tuple[int, str, str, int, bool, str | None]:
    env = os.environ.copy()
    env["FOS_DRV01_CANARY"] = canary
    canary_bytes = canary.encode("ascii")
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "drv01", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = _raw_contains_canary(exc.stdout, canary_bytes) or _raw_contains_canary(
            exc.stderr, canary_bytes
        )
        return 124, "", "", elapsed_ms, leaked, "subprocess timeout"
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return 126, "", "", elapsed_ms, False, f"exec error: {exc.strerror or type(exc).__name__}"

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    raw_out = proc.stdout or b""
    raw_err = proc.stderr or b""
    leaked = canary_bytes in raw_out or canary_bytes in raw_err
    try:
        out = raw_out.decode("utf-8")
        err = raw_err.decode("utf-8")
    except UnicodeDecodeError:
        return proc.returncode, "", "", elapsed_ms, leaked, "non-utf8 output"
    return proc.returncode, out, err, elapsed_ms, leaked, None


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    required = UNIT_BOOL_KEYS.get(unit)
    if required is None:
        return f"unknown unit: {unit}"
    expected_keys = frozenset({"status", "unit", "case"}) | required
    actual_keys = frozenset(p.keys())
    if actual_keys != expected_keys:
        missing = sorted(expected_keys - actual_keys)
        extra = sorted(actual_keys - expected_keys)
        return f"schema mismatch for {unit}: missing={missing} extra={extra}"
    bad_keys = sorted(k for k in required if p[k] is not True)
    if bad_keys:
        return f"non-true invariants for {unit}: {bad_keys}"
    return None


def evaluate(bin_path: Path, timeout_s: float = 30.0) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        return 2, {
            "status": "did-not-run",
            "reason": f"missing or non-executable binary {bin_path}",
        }

    run_id = f"drv01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_DRV01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1, io_err1 = invoke(bin_path, case_id, canary, timeout_s=timeout_s)
        rc2, out2, err2, ms2, lk2, io_err2 = invoke(bin_path, case_id, canary, timeout_s=timeout_s)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region drv01 {case_id}"
        ok = False
        detail = "ok"

        if leaked:
            detail = "canary leaked"
        elif io_err1 is not None or io_err2 is not None:
            detail = f"invoke error: run1={io_err1} run2={io_err2}"
        elif rc1 != 0 or rc2 != 0:
            detail = f"nonzero exit codes rc1={rc1} rc2={rc2}"
        elif err1 != "" or err2 != "":
            detail = f"unexpected stderr bytes: run1={len(err1)} run2={len(err2)}"
        elif out1 != out2:
            detail = "non-deterministic replay"
        else:
            try:
                p1 = parse_strict_json_object(out1)
                if (
                    p1.get("status") != "passed"
                    or p1.get("unit") != unit
                    or p1.get("case") != case_id
                ):
                    detail = f"unexpected header fields for {unit}"
                else:
                    inv_err = check_unit_invariants(unit, p1)
                    if inv_err is not None:
                        detail = inv_err
                    else:
                        ok = True
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                detail = f"parse error: {exc}"

        events.append(
            {
                "run": run_id,
                "attempt": "attempt-1",
                "step": len(events) + 1,
                "case": case_id,
                "unit": unit,
                "evidence_class": "Simulated",
                "fixture": hashlib.sha256(f"{case_id}:drv01".encode()).hexdigest()[:16],
                "first_divergence": "canary leaked" if leaked else (None if ok else detail),
                "leaked_canary": leaked,
                "elapsed_ms": ms1 + ms2,
                "replay_cmd": replay,
            }
        )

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
    if canary in json.dumps(summary):
        raise RuntimeError("internal error: canary leaked into DRV.01 summary")
    return (0 if ok_all else 1), summary


def _make_mock_bin(path: Path, body: str, executable: bool = True) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    if executable:
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    else:
        path.chmod(0o644)
    return path


class TestDrv01Harness(unittest.TestCase):
    def _good_payload_script(self, extra_logic: str = "") -> str:
        mapping = {
            case_id: {
                "status": "passed",
                "unit": unit,
                "case": case_id,
                **dict.fromkeys(sorted(UNIT_BOOL_KEYS[unit]), True),
            }
            for case_id, unit in FROZEN_CASES
        }
        return (
            "import json, os, sys\n"
            f"MAPPING = {mapping!r}\n"
            "case_id = sys.argv[2]\n"
            f"{extra_logic}\n"
            "print(json.dumps(MAPPING[case_id]))\n"
        )

    def test_positive_clean_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv01-unit-", dir=safe_scratch_base()) as td:
            mock = _make_mock_bin(Path(td) / "drv01_ok", self._good_payload_script())
            rc, summary = evaluate(mock)
            self.assertEqual(rc, 0)
            self.assertEqual(summary["status"], "passed")
            self.assertEqual(summary["cases_passed"], len(FROZEN_CASES))
            self.assertEqual(summary["cases_failed"], 0)

    def test_missing_and_non_executable_binary_did_not_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv01-unit-", dir=safe_scratch_base()) as td:
            rc, summary = evaluate(Path(td) / "absent")
            self.assertEqual(rc, 2)
            self.assertEqual(summary["status"], "did-not-run")

            non_exec = _make_mock_bin(Path(td) / "noexec", "print('hi')\n", executable=False)
            rc2, summary2 = evaluate(non_exec)
            self.assertEqual(rc2, 2)
            self.assertEqual(summary2["status"], "did-not-run")

    def test_rejects_truthy_non_bool_invariants(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv01-unit-", dir=safe_scratch_base()) as td:
            patch = (
                'if case_id.startswith("fos-xkel-"):\n'
                '    p = dict(MAPPING[case_id])\n'
                '    p["direct_mmio_refused_16k"] = "false"\n'
                '    p["mediated_doorbell_ok"] = 1\n'
                '    p["protected_offset_trapped"] = [0]\n'
                "    print(json.dumps(p))\n"
                "    sys.exit(0)\n"
            )
            mock = _make_mock_bin(Path(td) / "drv01_truthy", self._good_payload_script(patch))
            rc, summary = evaluate(mock)
            self.assertEqual(rc, 1)
            self.assertEqual(summary["cases_failed"], 1)
            self.assertIn("non-true invariants", summary["events"][1]["first_divergence"])

    def test_rejects_unknown_unit_and_extra_keys(self) -> None:
        self.assertIsNotNone(check_unit_invariants("fos-unknown", {}))
        with tempfile.TemporaryDirectory(prefix="drv01-unit-", dir=safe_scratch_base()) as td:
            patch = (
                'if case_id.startswith("fos-1xv3-"):\n'
                '    p = dict(MAPPING[case_id], error="ignored")\n'
                "    print(json.dumps(p))\n"
                "    sys.exit(0)\n"
            )
            mock = _make_mock_bin(Path(td) / "drv01_extra", self._good_payload_script(patch))
            rc, summary = evaluate(mock)
            self.assertEqual(rc, 1)
            self.assertIn("schema mismatch", summary["events"][0]["first_divergence"])

    def test_rejects_duplicate_json_keys_and_nonstandard_constants(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv01-unit-", dir=safe_scratch_base()) as td:
            dup_patch = (
                'if case_id.startswith("fos-xkel-"):\n'
                '    print(\'{"status":"passed","unit":"fos-xkel","case":"\' + case_id + '
                '\'","direct_mmio_refused_16k":false,"direct_mmio_refused_16k":true,'
                '"mediated_doorbell_ok":true,"protected_offset_trapped":true}\')\n'
                "    sys.exit(0)\n"
            )
            mock_dup = _make_mock_bin(Path(td) / "drv01_dup", self._good_payload_script(dup_patch))
            rc, summary = evaluate(mock_dup)
            self.assertEqual(rc, 1)
            self.assertIn("duplicate JSON key", summary["events"][1]["first_divergence"])

            inf_patch = (
                'if case_id.startswith("fos-xkel-"):\n'
                '    print(\'{"status":"passed","unit":"fos-xkel","case":"\' + case_id + '
                '\'","direct_mmio_refused_16k":Infinity,'
                '"mediated_doorbell_ok":true,"protected_offset_trapped":true}\')\n'
                "    sys.exit(0)\n"
            )
            mock_inf = _make_mock_bin(Path(td) / "drv01_inf", self._good_payload_script(inf_patch))
            rc2, summary2 = evaluate(mock_inf)
            self.assertEqual(rc2, 1)
            self.assertIn("non-standard JSON constant", summary2["events"][1]["first_divergence"])

    def test_rejects_type_drift_nondeterminism_and_stderr_and_nonzero_rc(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv01-unit-", dir=safe_scratch_base()) as td:
            marker = Path(td) / "count"
            drift_patch = (
                f'm = "{marker}"\n'
                'if case_id.startswith("fos-rpkd-"):\n'
                "    first = not os.path.exists(m)\n"
                "    if first:\n"
                '        open(m, "w", encoding="utf-8").write("1")\n'
                "        print(json.dumps(MAPPING[case_id]))\n"
                "    else:\n"
                '        p = dict(MAPPING[case_id], stale_arm_busy_rejected=1)\n'
                "        print(json.dumps(p))\n"
                "    sys.exit(0)\n"
            )
            mock_drift = _make_mock_bin(
                Path(td) / "drv01_drift", self._good_payload_script(drift_patch)
            )
            rc, summary = evaluate(mock_drift)
            self.assertEqual(rc, 1)
            self.assertEqual(summary["events"][3]["first_divergence"], "non-deterministic replay")

            err_patch = (
                'if case_id.startswith("fos-98e5-"):\n'
                '    sys.stderr.write("warn: sneaky\\n")\n'
            )
            mock_err = _make_mock_bin(Path(td) / "drv01_err", self._good_payload_script(err_patch))
            rc2, summary2 = evaluate(mock_err)
            self.assertEqual(rc2, 1)
            self.assertIn("unexpected stderr", summary2["events"][2]["first_divergence"])

            fail_patch = (
                'if case_id.startswith("fos-zws7-"):\n'
                '    sys.stderr.write(\'{"status":"failed","error":"boom"}\\n\')\n'
                "    sys.exit(1)\n"
            )
            mock_fail = _make_mock_bin(
                Path(td) / "drv01_fail", self._good_payload_script(fail_patch)
            )
            rc3, summary3 = evaluate(mock_fail)
            self.assertEqual(rc3, 1)
            self.assertIn("nonzero exit codes", summary3["events"][4]["first_divergence"])

    def test_canary_leak_and_timeout_handled_without_crash_or_echo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv01-unit-", dir=safe_scratch_base()) as td:
            leak_patch = (
                'if case_id.startswith("fos-1xv3-"):\n'
                '    sys.stderr.write("leak=" + os.environ.get("FOS_DRV01_CANARY", "") + "\\n")\n'
            )
            mock_leak = _make_mock_bin(
                Path(td) / "drv01_leak", self._good_payload_script(leak_patch)
            )
            rc, summary = evaluate(mock_leak)
            self.assertEqual(rc, 1)
            self.assertTrue(summary["events"][0]["leaked_canary"])
            self.assertEqual(summary["events"][0]["first_divergence"], "canary leaked")
            self.assertNotIn("CANARY_DRV01_", json.dumps(summary))

            hang_patch = (
                "import time\n"
                'if case_id.startswith("fos-xkel-"):\n'
                '    sys.stdout.write(os.environ.get("FOS_DRV01_CANARY", ""))\n'
                "    sys.stdout.flush()\n"
                "    time.sleep(2.0)\n"
            )
            mock_hang = _make_mock_bin(
                Path(td) / "drv01_hang", self._good_payload_script(hang_patch)
            )
            rc2, summary2 = evaluate(mock_hang, timeout_s=0.15)
            self.assertEqual(rc2, 1)
            self.assertTrue(summary2["events"][1]["leaked_canary"])
            self.assertEqual(summary2["events"][1]["first_divergence"], "canary leaked")
            self.assertNotIn("CANARY_DRV01_", json.dumps(summary2))


def run_unit_tests() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestDrv01Harness)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="DRV.01 G1 driver framework E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", "--self-test", action="store_true", help="Run offline unit tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    rc, summary = evaluate(Path(args.bin).resolve())
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
