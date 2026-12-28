#!/usr/bin/env python3
"""FRM.11 G1 readiness independent fixture verifier (`fos-d38ur`).

Exercises the G1 allocator, translation-retirement, ring-generation TOCTOU harness,
Miri-excluded privileged instruction catalog, and §6.10 instruction dispatch on both
x86_64 and aarch64 using independent fixtures (`qualifies_frm11_integration: false`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-frm11` binary (pass `--bin PATH`, built via RCH:
    `RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --manifest-path crates/lab/fos-frm11/Cargo.toml --locked --offline --bin fos-frm11`)

Invocation:
  python3 -IB scripts/test_frm11_g1_e2e.py --bin <path-to-fos-frm11>
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from lab_cases import Cases, main


CASES = (
    "fos-d38ur-ring-clean-commit",
    "fos-d38ur-ring-gen-change-between-validate-and-commit-caught",
    "fos-d38ur-ring-weakened-guard-counterexample",
    "fos-d38ur-alloc-translation-retirement-clean",
    "fos-d38ur-alloc-translation-stale-reuse-caught",
    "fos-d38ur-miri-excluded-instructions-x86_64",
    "fos-d38ur-miri-excluded-instructions-aarch64",
    "fos-d38ur-instruction-dispatch-x86_64-fallback",
    "fos-d38ur-instruction-dispatch-aarch64-fallback",
    "fos-d38ur-unsupported-isa-unavailable-exit-2",
)


def _check_nonempty_counterexample(p: dict[str, Any]) -> str | None:
    ce = p.get("counterexample")
    if not isinstance(ce, str) or not ce.strip():
        return "missing or non-string counterexample"
    return None


def _check_miri_exclusion_rows(
    p: dict[str, Any], target_isa: str, want_count: int
) -> str | None:
    rows = p.get("rows")
    if not isinstance(rows, list) or len(rows) != want_count:
        return f"rows did not match count={want_count} isa={target_isa}"
    seen_instructions: set[tuple[str, str]] = set()
    for row in rows:
        if not isinstance(row, dict) or row.get("isa") != target_isa:
            return f"rows did not match count={want_count} isa={target_isa}"
        for field in ("instruction", "category", "exclusion_reason", "alternate_checker"):
            val = row.get(field)
            if not isinstance(val, str) or not val.strip():
                return f"missing or empty {field} in exclusion row"
        key = (target_isa, row["instruction"])
        if key in seen_instructions:
            return f"duplicate exclusion row for {target_isa}:{row['instruction']}"
        seen_instructions.add(key)
    return None


def _check_simd_fallback_evidence(p: dict[str, Any]) -> str | None:
    fb = p.get("fallback_evidence")
    if not isinstance(fb, str) or not fb.startswith("SimdRouteFallback:"):
        return "missing SimdRouteFallback evidence"
    return None


def run_suite(run: Cases) -> None:
    run.case(
        "fos-d38ur-ring-clean-commit",
        ["g1-ring-harness"],
        b"ring-clean",
        0,
        {
            "status": "passed",
            "evidence_class": "FixtureReadiness",
            "qualifies_frm11_integration": False,
            "code": "RING_CLEAN",
            "slots_checked": 4,
            "generation_race_injected": False,
            "guard_weakened": False,
            "reuse_caught": False,
            "miri_excluded_count": 7,
            "counterexample": None,
        },
    )
    run.case(
        "fos-d38ur-ring-gen-change-between-validate-and-commit-caught",
        ["g1-ring-harness", "--inject-gen-race"],
        b"ring-gen-race-sound",
        0,
        {
            "status": "passed",
            "evidence_class": "FixtureReadiness",
            "qualifies_frm11_integration": False,
            "code": "STALE_RING_GENERATION_CAUGHT",
            "generation_race_injected": True,
            "guard_weakened": False,
            "reuse_caught": True,
            "miri_excluded_count": 7,
            "counterexample": None,
        },
    )
    run.case(
        "fos-d38ur-ring-weakened-guard-counterexample",
        ["g1-ring-harness", "--inject-gen-race", "--weaken-guard"],
        b"ring-gen-race-weakened",
        1,
        {
            "status": "failed",
            "evidence_class": "FixtureReadiness",
            "qualifies_frm11_integration": False,
            "code": "RingGenerationReuseBug",
            "generation_race_injected": True,
            "guard_weakened": True,
            "reuse_caught": False,
        },
        _check_nonempty_counterexample,
    )
    run.case(
        "fos-d38ur-alloc-translation-retirement-clean",
        ["g1-alloc-translate"],
        b"alloc-translate-clean",
        0,
        {
            "status": "passed",
            "evidence_class": "FixtureReadiness",
            "qualifies_frm11_integration": False,
            "code": "ALLOC_TRANSLATION_RETIREMENT_OK",
            "frames_checked": 8,
            "stale_reuse_injected": False,
            "counterexample": None,
        },
    )
    run.case(
        "fos-d38ur-alloc-translation-stale-reuse-caught",
        ["g1-alloc-translate", "--inject-stale-reuse"],
        b"alloc-translate-stale",
        1,
        {
            "status": "failed",
            "evidence_class": "FixtureReadiness",
            "qualifies_frm11_integration": False,
            "code": "StaleTranslationFrameReuse",
            "stale_reuse_injected": True,
        },
        _check_nonempty_counterexample,
    )
    for isa, expected_count in (("x86_64", 4), ("aarch64", 3)):
        def check_rows(
            p: dict[str, Any], target_isa: str = isa, want_count: int = expected_count
        ) -> str | None:
            return _check_miri_exclusion_rows(p, target_isa, want_count)

        run.case(
            f"fos-d38ur-miri-excluded-instructions-{isa}",
            ["g1-miri-exclusions", "--isa", isa],
            f"miri-exclusions-{isa}".encode(),
            0,
            {
                "status": "passed",
                "evidence_class": "FixtureReadiness",
                "qualifies_frm11_integration": False,
                "classification": "unsupported_instruction",
                "excluded_count": expected_count,
            },
            check_rows,
        )
    for isa, supported_route in (("x86_64", "sse4.2-crc32"), ("aarch64", "armv8-crc32")):
        run.case(
            f"fos-d38ur-instruction-dispatch-{isa}-fallback",
            ["simd-selftest", "--isa", isa, "--inject-mismatch"],
            f"simd-fallback-{isa}".encode(),
            0,
            {
                "status": "passed",
                "isa": isa,
                "cpu_supported_route": supported_route,
                "executed_route": "scalar",
                "kat_passed": True,
                "differential_passed": False,
            },
            _check_simd_fallback_evidence,
        )
    run.case(
        "fos-d38ur-unsupported-isa-unavailable-exit-2",
        ["g1-miri-exclusions", "--isa", "riscv64"],
        b"unsupported-isa",
        2,
        {"status": "unavailable", "code": "INVALID_ARG"},
    )


class Frm11G1UnitTests(unittest.TestCase):
    def test_counterexample_validator_rejects_non_string_and_blank(self) -> None:
        self.assertIsNone(_check_nonempty_counterexample({"counterexample": "slot=0"}))
        for bad in (None, "", "   ", True, 1, ["slot=0"], {"a": 1}):
            self.assertIsNotNone(_check_nonempty_counterexample({"counterexample": bad}))

    def test_miri_exclusion_rows_rejects_duplicates_and_missing_fields(self) -> None:
        good = {
            "rows": [
                {
                    "isa": "aarch64",
                    "instruction": name,
                    "category": "cat",
                    "exclusion_reason": "unsupported",
                    "alternate_checker": "qemu",
                }
                for name in ("eret", "tlbi/dsb/isb", "pacda/autda")
            ]
        }
        self.assertIsNone(_check_miri_exclusion_rows(good, "aarch64", 3))
        dup = {"rows": [good["rows"][0], good["rows"][0], good["rows"][1]]}
        self.assertIsNotNone(_check_miri_exclusion_rows(dup, "aarch64", 3))
        blank = {"rows": [{**good["rows"][0], "exclusion_reason": "  "}, *good["rows"][1:]]}
        self.assertIsNotNone(_check_miri_exclusion_rows(blank, "aarch64", 3))
        self.assertIsNotNone(_check_miri_exclusion_rows({"rows": [{"isa": "aarch64"}] * 3}, "aarch64", 3))

    def test_simd_fallback_evidence_and_missing_binary_exit_2(self) -> None:
        self.assertIsNone(_check_simd_fallback_evidence({"fallback_evidence": "SimdRouteFallback:mismatch"}))
        self.assertIsNotNone(_check_simd_fallback_evidence({"fallback_evidence": None}))
        self.assertIsNotNone(_check_simd_fallback_evidence({"fallback_evidence": True}))
        self.assertIsNotNone(_check_simd_fallback_evidence({"fallback_evidence": "other"}))
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            proc = subprocess.run(
                [sys.executable, "-IB", str(Path(__file__).resolve()), "--bin", str(Path(td) / "missing")],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--unit":
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Frm11G1UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        sys.exit(0 if res.wasSuccessful() else 1)
    sys.exit(main("frm11_g1", __file__, "fos-frm11", CASES, run_suite))
