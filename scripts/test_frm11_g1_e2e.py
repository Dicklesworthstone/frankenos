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

import sys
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
            "reuse_caught": False,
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
            "reuse_caught": True,
            "miri_excluded_count": 7,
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
            "reuse_caught": False,
        },
        lambda p: None if p.get("counterexample") else "missing counterexample",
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
        lambda p: None if p.get("counterexample") else "missing counterexample",
    )
    for isa, expected_count in (("x86_64", 4), ("aarch64", 3)):
        def check_rows(
            p: dict[str, Any], target_isa: str = isa, want_count: int = expected_count
        ) -> str | None:
            rows = p.get("rows")
            if (
                not isinstance(rows, list)
                or len(rows) != want_count
                or not all(isinstance(r, dict) and r.get("isa") == target_isa for r in rows)
            ):
                return f"rows did not match count={want_count} isa={target_isa}"
            return None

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
    for isa in ("x86_64", "aarch64"):
        run.case(
            f"fos-d38ur-instruction-dispatch-{isa}-fallback",
            ["simd-selftest", "--isa", isa, "--inject-mismatch"],
            f"simd-fallback-{isa}".encode(),
            0,
            {
                "status": "passed",
                "isa": isa,
                "executed_route": "scalar",
                "kat_passed": True,
                "differential_passed": False,
            },
        )
    run.case(
        "fos-d38ur-unsupported-isa-unavailable-exit-2",
        ["g1-miri-exclusions", "--isa", "riscv64"],
        b"unsupported-isa",
        2,
        {"status": "unavailable", "code": "INVALID_ARG"},
    )


if __name__ == "__main__":
    sys.exit(main("frm11_g1", __file__, "fos-frm11", CASES, run_suite))
