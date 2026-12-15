#!/usr/bin/env python3
"""LAB.13 G1 readiness (`fos-c1u0f` / `fos-pdsa`) unit + integrated E2E harness.

Exercises `fos-h1ux`, `fos-c7e8`, and `fos-qcvc` across 6 frozen cases via
fresh-process invocations of `scripts/check_lab13.py`, verifying clean-room
sentinel-buffer provenance across x86_64 & aarch64, all 7 normalizer symbol
classes, refusal preservation, side-effect divergence with identical return
value, registered divergence attribution against `registries/graft_divergences.toml`,
two-attempt determinism, canary non-leakage, and honest exit-2 on unknown cases.

Prerequisites:
  - Python 3.11+
  - `scripts/check_lab13.py`
  - `registries/graft_divergences.toml`
  - `registries/linux_abi_observations.json`

Invocation:
  python3 -IB scripts/test_lab13_e2e.py --unit --e2e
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
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "check_lab13.py"

sys.path.insert(0, str(ROOT / "scripts"))
import check_lab13 as lab13  # noqa: E402

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-h1ux-sentinel-observations-x86_64-and-aarch64-verified", "fos-h1ux"),
    ("fos-h1ux-unpermitted-source-and-stride-mismatch-rejected", "fos-h1ux"),
    ("fos-c7e8-all-7-nondeterminism-classes-normalized-equivalently", "fos-c7e8"),
    ("fos-c7e8-refusal-change-preserved-while-normalizing-nondeterminism", "fos-c7e8"),
    ("fos-qcvc-side-effect-divergence-caught-with-identical-return-value", "fos-qcvc"),
    ("fos-qcvc-registered-divergence-distinguished-from-defect", "fos-qcvc"),
)


class Lab13UnitTests(unittest.TestCase):
    def test_sentinel_buffer_verification_and_clean_room_gate(self) -> None:
        r_ok = lab13.run_frozen_case("fos-h1ux-sentinel-observations-x86_64-and-aarch64-verified")
        r_bad = lab13.run_frozen_case("fos-h1ux-unpermitted-source-and-stride-mismatch-rejected")
        self.assertTrue(r_ok["matched"])
        self.assertTrue(r_bad["matched"])

    def test_all_7_symbol_classes_and_refusal_preservation(self) -> None:
        r_ok = lab13.run_frozen_case("fos-c7e8-all-7-nondeterminism-classes-normalized-equivalently")
        r_ref = lab13.run_frozen_case("fos-c7e8-refusal-change-preserved-while-normalizing-nondeterminism")
        self.assertTrue(r_ok["matched"])
        self.assertEqual(len(r_ok["symbol_classes_bound"]), 7)
        self.assertTrue(r_ref["matched"])

    def test_side_effect_divergence_and_registered_divergence(self) -> None:
        r_se = lab13.run_frozen_case("fos-qcvc-side-effect-divergence-caught-with-identical-return-value")
        r_reg = lab13.run_frozen_case("fos-qcvc-registered-divergence-distinguished-from-defect")
        self.assertTrue(r_se["matched"])
        self.assertTrue(r_reg["matched"])

    def test_divergence_registry_rejects_unpermitted_clean_room_source(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.toml"
            bad.write_text(
                'schema_version = 1\n'
                '[[divergence]]\n'
                'id = "DIV-999"\n'
                'syscall = "openat"\n'
                'field = "errno"\n'
                'linux_observed = "ENOENT"\n'
                'graft_expected = "EACCES"\n'
                'source = "linux/fs/open.c"\n'
                'decision = "DEC-16"\n'
                'owner = "GFT.01"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                lab13.load_divergence_registry(bad)


def run_case_subprocess(case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_LAB13_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-IB", str(CHECKER), "--case", case_id],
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


def run_e2e() -> int:
    if not CHECKER.is_file() or not lab13.DIVERGENCE_REGISTRY.is_file():
        print(json.dumps({"verdict": "did_not_run", "reason": "missing checker or divergence registry"}))
        return 2

    run_id = f"lab13-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_LAB13_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    first_divergence: str | None = None

    for step, (case_id, unit) in enumerate(FROZEN_CASES, 1):
        rc1, out1, err1, ms1, lk1 = run_case_subprocess(case_id, canary)
        rc2, out2, _, ms2, lk2 = run_case_subprocess(case_id, canary)
        leaked = lk1 or lk2
        deterministic = out1 == out2 and rc1 == rc2
        matched = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            matched = rc1 == 0 and deterministic and not leaked and p1.get("matched") is True
            if not matched:
                detail = f"rc1={rc1} det={deterministic} leaked={leaked} err={err1[:160]!r}"
        except json.JSONDecodeError as exc:
            detail = f"invalid_json:{exc}"
        if not matched and first_divergence is None:
            first_divergence = f"{case_id}:{detail}"
        events.append({
            "run": run_id,
            "step": step,
            "case": case_id,
            "unit": unit,
            "embedding": "FixtureReadiness",
            "passed": matched,
            "deterministic_two_attempts": deterministic,
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "detail": detail,
            "replay_cmd": f"python3 -IB scripts/check_lab13.py --case {case_id}",
        })

    rc_bad, _, _, _, _ = run_case_subprocess("unknown-foreign-lab13-case", canary)
    unknown_exit2 = rc_bad == 2
    if not unknown_exit2 and first_divergence is None:
        first_divergence = f"unknown_case_rc={rc_bad}"

    seen_counts = Counter(e["case"] for e in events)
    duplicates = [k for k, v in seen_counts.items() if v != 1]
    expected_ids = {c for c, _ in FROZEN_CASES}
    missing = sorted(expected_ids - set(seen_counts))
    passed_count = sum(1 for e in events if e["passed"])
    failed_count = len(events) - passed_count
    fixture_digest = "sha256:" + hashlib.sha256(
        json.dumps(
            [(e["case"], e["passed"], e["deterministic_two_attempts"]) for e in events],
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    all_ok = (
        passed_count == len(FROZEN_CASES)
        and failed_count == 0
        and not duplicates
        and not missing
        and unknown_exit2
    )
    summary = {
        "run": run_id,
        "target": "LAB.13 G1 readiness",
        "embedding": "FixtureReadiness",
        "qualifies_graft_product": False,
        "oracle_version": lab13.ORACLE_VERSION,
        "symbol_classes": list(lab13.NORMALIZER_SYMBOL_CLASSES),
        "fixture_digest": fixture_digest,
        "expected": len(FROZEN_CASES),
        "passed": passed_count,
        "failed": failed_count,
        "unrun": len(missing),
        "unknown_case_exit2": unknown_exit2,
        "first_divergence": first_divergence,
        "verdict": "passed" if all_ok else "failed",
        "replay_cmd": "python3 -IB scripts/test_lab13_e2e.py --unit --e2e",
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.13 G1 readiness unit + E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run unit tests")
    parser.add_argument("--e2e", action="store_true", help="Run integrated fresh-process E2E")
    args = parser.parse_args()
    run_u = args.unit or not args.e2e
    run_e = args.e2e or not args.unit

    if run_u:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab13UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if run_e:
        return run_e2e()
    return 0


if __name__ == "__main__":
    sys.exit(main())
