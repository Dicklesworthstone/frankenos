#!/usr/bin/env python3
"""LAB.07 G1 readiness conformance harness & tiered pass-list verifier
(`fos-lceot`: `fos-9ydw`, `fos-fbo0`, `fos-rg1o`; plan §§29.5, 14.5, 29.10).

Enforces the three pass-list honesty rules (§29.5) and three-state verdict
discipline (§29.10) on independent fixtures:
  1. No silent shrinkage (`fos-9ydw`): moving a required Tier 0 application or
     mandatory passing case into `exclusions` or `not-applicable` without a
     recorded decision is rejected BEFORE scoring (`DENOMINATOR_SHRINKAGE_DETECTED`).
  2. Applicability argued per test: `not-applicable` requires a valid refusal
     citation (Appendix B.3 or outside-tier); `expected-fail` requires an owner
     and reason.
  3. Published denominator (`fos-fbo0`): every report states expected, passed,
     expected_fail, not_applicable, measured_compat_misses, failed, and unrun
     counts. Removing a mandatory passing case (`OMITTED_MANDATORY_CASE`),
     executing zero cases (`ZERO_TEST_RUN`), missing a target (`MISSING_TARGET`),
     duplicate or foreign cases (`DUPLICATE_CASE_RESULT` / `FOREIGN_CASE_RESULT`),
     and seeded regressions (`SEEDED_REGRESSION_DETECTED`) each yield distinct
     non-green outcomes.

Honest C5 discipline:
  - Emits `"embedding": "FixtureReadiness"` and
    `"qualifies_product_conformance": false`.
  - Supplies zero product Graft/Hybrid conformance credit; product integration
    remains due separately under `GFT.03` / `GFT.20` / `GFT.21`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import sys
from typing import Any

ORACLE_VERSION = "lab07-passlist-v1"
TARGET_ARCH = "x86_64"
TIER0_G1_FLOOR_PCT = 90.0
VALID_EXPECTED_STATUSES = frozenset({"pass", "expected-fail", "not-applicable"})
VALID_OUTCOMES = frozenset({"passed", "compat-miss", "hard-failure", "expected-fail", "not-applicable"})
B3_REFUSAL_CODES = frozenset({
    "B.3-ebpf",
    "B.3-kernel-module",
    "B.3-kexec",
    "B.3-raw-mem",
    "B.3-perf-event-open",
    "B.3-direct-port-io",
    "OUTSIDE-TIER-0",
})


@dataclass(frozen=True)
class RosterRow:
    case_id: str
    app_family: str
    suite: str
    tier: int
    arch: str
    expected_status: str  # "pass" | "expected-fail" | "not-applicable"
    mandatory_tier0: bool
    reason: str
    owner: str
    decision_id: str | None = None


def canonical_tier0_g1_roster() -> tuple[RosterRow, ...]:
    """Frozen Tier 0 + Hybrid smoke x86_64 roster for G1 (`fos-9ydw`, §14.5, §29.5)."""
    return (
        RosterRow("t0-busybox-ash-pipeline", "busybox", "tier0-smoke", 0, TARGET_ARCH, "pass", True, "mandatory Tier 0 shell pipeline", "GFT.03"),
        RosterRow("t0-busybox-file-ops", "busybox", "tier0-smoke", 0, TARGET_ARCH, "pass", True, "mandatory Tier 0 file ops", "GFT.03"),
        RosterRow("t0-busybox-tcp-echo", "busybox", "tier0-smoke", 0, TARGET_ARCH, "pass", True, "mandatory Tier 0 TCP echo", "GFT.07"),
        RosterRow("t0-busybox-http-fetch", "busybox", "tier0-smoke", 0, TARGET_ARCH, "pass", True, "mandatory Tier 0 HTTP fetch", "GFT.07"),
        RosterRow("t0-static-musl-exec", "static-musl", "tier0-smoke", 0, TARGET_ARCH, "pass", True, "static Rust/musl ELF startup", "GFT.02"),
        RosterRow("t0-static-musl-tls-threads", "static-musl", "tier0-smoke", 0, TARGET_ARCH, "pass", True, "static musl thread/TLS smoke", "GFT.02"),
        RosterRow("t0-asupersync-smoke", "asupersync-bin", "tier0-smoke", 0, TARGET_ARCH, "pass", True, "stock asupersync test binary smoke", "GFT.03"),
        RosterRow("t0-hybrid-service-smoke", "hybrid-service", "hybrid-smoke", 0, TARGET_ARCH, "pass", True, "hybrid system service smoke", "RTM.01"),
        RosterRow("t0-gvisor-pipe-rw", "gvisor-subset", "gvisor-tier0", 0, TARGET_ARCH, "pass", True, "Tier 0 pipe read/write", "GFT.03"),
        RosterRow("t0-gvisor-epoll-edge", "gvisor-subset", "gvisor-tier0", 0, TARGET_ARCH, "pass", True, "Tier 0 epoll readiness", "GFT.03"),
        RosterRow("t0-gvisor-statx-compat", "gvisor-subset", "gvisor-tier0", 0, TARGET_ARCH, "expected-fail", False, "optional statx extended mask tracked for G2", "GFT.05"),
        RosterRow("t0-gvisor-kexec-refused", "gvisor-subset", "gvisor-tier0", 0, TARGET_ARCH, "not-applicable", False, "B.3-kexec", "GFT.01"),
    )


def roster_digest(rows: tuple[RosterRow, ...]) -> str:
    payload = [
        {
            "case_id": r.case_id,
            "app_family": r.app_family,
            "suite": r.suite,
            "tier": r.tier,
            "arch": r.arch,
            "expected_status": r.expected_status,
            "mandatory_tier0": r.mandatory_tier0,
            "reason": r.reason,
            "owner": r.owner,
            "decision_id": r.decision_id,
        }
        for r in rows
    ]
    return "sha256:" + hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def validate_roster_against_frozen(
    candidate: tuple[RosterRow, ...],
    frozen: tuple[RosterRow, ...],
    exclusions: dict[str, dict[str, Any]] | None = None,
) -> tuple[bool, str | None, str | None]:
    """Validate candidate roster against the frozen Tier 0 G1 denominator (`fos-9ydw`).

    Returns `(ok, error_code, first_divergence)`.
    Rejects ANY denominator shrinkage or silent exclusion BEFORE scoring!
    """
    exclusions = exclusions or {}
    frozen_by_id = {r.case_id: r for r in frozen}
    cand_by_id: dict[str, RosterRow] = {}
    for row in candidate:
        if row.case_id in cand_by_id:
            return False, "DUPLICATE_ROSTER_ENTRY", f"duplicate roster entry `{row.case_id}`"
        if row.expected_status not in VALID_EXPECTED_STATUSES:
            return False, "INVALID_ROSTER_STATUS", f"{row.case_id}: invalid status `{row.expected_status}`"
        if row.expected_status == "not-applicable" and row.reason not in B3_REFUSAL_CODES:
            return (
                False,
                "UNARGUED_NOT_APPLICABLE",
                f"{row.case_id}: not-applicable reason `{row.reason}` lacks Appendix B.3 or tier citation",
            )
        if row.expected_status == "expected-fail" and (not row.owner or not row.reason):
            return False, "UNOWNED_EXPECTED_FAIL", f"{row.case_id}: expected-fail requires owner and reason"
        cand_by_id[row.case_id] = row

    # Check exclusions table for moved required Tier 0 applications or cases (`fos-9ydw`).
    frozen_mandatory_apps = {r.app_family for r in frozen if r.mandatory_tier0}
    for excl_key, meta in exclusions.items():
        decision = meta.get("decision_id")
        if excl_key in frozen_mandatory_apps or (
            excl_key in frozen_by_id and frozen_by_id[excl_key].mandatory_tier0
        ):
            if not decision:
                return (
                    False,
                    "DENOMINATOR_SHRINKAGE_DETECTED",
                    f"required Tier 0 target `{excl_key}` moved to exclusions without recorded decision",
                )

    # Check every frozen mandatory passing row is still in the active `pass` denominator!
    for cid, frow in frozen_by_id.items():
        if cid not in cand_by_id:
            return (
                False,
                "DENOMINATOR_SHRINKAGE_DETECTED",
                f"frozen case `{cid}` removed from pass-list denominator",
            )
        crow = cand_by_id[cid]
        if frow.expected_status == "pass" and crow.expected_status != "pass":
            if not crow.decision_id:
                return (
                    False,
                    "DENOMINATOR_SHRINKAGE_DETECTED",
                    f"mandatory pass case `{cid}` downgraded to `{crow.expected_status}` without recorded decision",
                )

    return True, None, None


def evaluate_conformance_run(
    *,
    roster: tuple[RosterRow, ...],
    frozen_roster: tuple[RosterRow, ...],
    observed_results: list[dict[str, Any]],
    target_present: bool = True,
    exclusions: dict[str, dict[str, Any]] | None = None,
    floor_pct: float = TIER0_G1_FLOOR_PCT,
) -> dict[str, Any]:
    """Score a conformance run against the frozen Tier 0 pass list (`fos-9ydw`, `fos-fbo0`).

    Strictly distinguishes:
      - `passed` (rc=0)
      - `failed` (rc=1): regression of a required pass case or hard failure or floor miss
      - `did_not_run` (rc=2): missing target, denominator shrinkage, omitted mandatory case,
        zero-test run, duplicate/foreign results
    """
    frozen_digest = roster_digest(frozen_roster)
    cand_digest = roster_digest(roster)
    applicable = [r for r in roster if r.expected_status != "not-applicable"]
    mandatory_pass = [r for r in roster if r.expected_status == "pass"]
    not_applicable_rows = [r for r in roster if r.expected_status == "not-applicable"]
    base_report: dict[str, Any] = {
        "oracle_version": ORACLE_VERSION,
        "arch": TARGET_ARCH,
        "embedding": "FixtureReadiness",
        "qualifies_product_conformance": False,
        "frozen_denominator_digest": frozen_digest,
        "candidate_denominator_digest": cand_digest,
        "floor_pct_target": floor_pct,
        "expected_applicable": len(applicable),
        "expected_mandatory_pass": len(mandatory_pass),
        "not_applicable_count": len(not_applicable_rows),
        "passed_count": 0,
        "expected_fail_count": 0,
        "measured_compat_miss_count": 0,
        "hard_failure_count": 0,
        "regression_count": 0,
        "unrun_count": len(applicable),
        "pass_pct_of_applicable": 0.0,
        "first_divergence": None,
        "reason_code": None,
        "verdict": "did_not_run",
        "exit_code": 2,
    }

    if not target_present:
        base_report["reason_code"] = "MISSING_TARGET"
        base_report["first_divergence"] = "missing_target: x86_64 Tier 0 conformance target unavailable"
        return base_report

    roster_ok, r_code, r_div = validate_roster_against_frozen(roster, frozen_roster, exclusions)
    if not roster_ok:
        base_report["reason_code"] = r_code
        base_report["first_divergence"] = r_div
        return base_report

    if len(observed_results) == 0:
        base_report["reason_code"] = "ZERO_TEST_RUN"
        base_report["first_divergence"] = "zero_test_run: runner exited with 0 observed cases"
        return base_report

    roster_by_id = {r.case_id: r for r in roster}
    seen_ids: set[str] = set()
    passed = 0
    expected_fail = 0
    compat_misses = 0
    hard_failures = 0
    regressions = 0
    first_div: str | None = None
    reason_code: str | None = None

    for item in observed_results:
        cid = item.get("case_id")
        outcome = item.get("outcome")
        if not isinstance(cid, str) or cid not in roster_by_id:
            base_report["reason_code"] = "FOREIGN_CASE_RESULT"
            base_report["first_divergence"] = f"foreign_case:{cid}"
            return base_report
        if cid in seen_ids:
            base_report["reason_code"] = "DUPLICATE_CASE_RESULT"
            base_report["first_divergence"] = f"duplicate_case:{cid}"
            return base_report
        if outcome not in VALID_OUTCOMES:
            base_report["reason_code"] = "INVALID_OUTCOME"
            base_report["first_divergence"] = f"invalid_outcome:{cid}:{outcome}"
            return base_report
        seen_ids.add(cid)

        row = roster_by_id[cid]
        if row.expected_status == "not-applicable":
            continue
        if outcome == "passed":
            passed += 1
        elif outcome == "expected-fail":
            if row.expected_status == "expected-fail":
                expected_fail += 1
            else:
                regressions += 1
                first_div = first_div or f"regression:{cid}:expected=pass,observed=expected-fail"
                reason_code = reason_code or "SEEDED_REGRESSION_DETECTED"
        elif outcome == "compat-miss":
            compat_misses += 1
            if row.expected_status == "pass":
                regressions += 1
                first_div = first_div or f"regression:{cid}:expected=pass,observed=compat-miss"
                reason_code = reason_code or "SEEDED_REGRESSION_DETECTED"
        elif outcome == "hard-failure":
            hard_failures += 1
            first_div = first_div or f"hard_failure:{cid}:expected={row.expected_status},observed=hard-failure"
            reason_code = reason_code or "HARD_FAILURE"

    missing_applicable = [r.case_id for r in applicable if r.case_id not in seen_ids]
    missing_mandatory = [r.case_id for r in mandatory_pass if r.case_id not in seen_ids]
    unrun = len(missing_applicable)
    pass_pct = (100.0 * passed / len(applicable)) if applicable else 0.0

    base_report.update({
        "passed_count": passed,
        "expected_fail_count": expected_fail,
        "measured_compat_miss_count": compat_misses,
        "hard_failure_count": hard_failures,
        "regression_count": regressions,
        "unrun_count": unrun,
        "missing_cases": missing_applicable,
        "pass_pct_of_applicable": round(pass_pct, 2),
    })

    # Order of precedence (§29.10):
    # 1. Missing mandatory observations -> did_not_run (rc=2), NEVER excused by aggregate!
    if missing_mandatory or unrun > 0:
        base_report["verdict"] = "did_not_run"
        base_report["exit_code"] = 2
        base_report["reason_code"] = "OMITTED_MANDATORY_CASE"
        base_report["first_divergence"] = f"omitted_case:{missing_mandatory[0] if missing_mandatory else missing_applicable[0]}"
        return base_report

    # 2. Any regression of a required pass case or hard failure -> failed (rc=1)!
    if regressions > 0 or hard_failures > 0:
        base_report["verdict"] = "failed"
        base_report["exit_code"] = 1
        base_report["reason_code"] = reason_code or "SEEDED_REGRESSION_DETECTED"
        base_report["first_divergence"] = first_div
        return base_report

    # 3. Floor check against applicable denominator!
    if pass_pct < floor_pct:
        base_report["verdict"] = "failed"
        base_report["exit_code"] = 1
        base_report["reason_code"] = "FLOOR_NOT_MET"
        base_report["first_divergence"] = f"floor_miss:{pass_pct:.2f}%<{floor_pct:.2f}%"
        return base_report

    base_report["verdict"] = "passed"
    base_report["exit_code"] = 0
    base_report["reason_code"] = "ALL_MANDATORY_PASSED"
    return base_report


def all_passing_observations(roster: tuple[RosterRow, ...]) -> list[dict[str, Any]]:
    out = []
    for row in roster:
        if row.expected_status == "not-applicable":
            continue
        out.append({
            "case_id": row.case_id,
            "outcome": "passed" if row.expected_status == "pass" else "expected-fail",
        })
    return out


def run_frozen_case(case_id: str) -> dict[str, Any]:
    """Execute one frozen LAB.07 G1 readiness case against independent fixtures."""
    frozen = canonical_tier0_g1_roster()
    clean_obs = all_passing_observations(frozen)

    if case_id == "fos-9ydw-clean-tier0-roster-meets-90pct-floor":
        rep = evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=clean_obs)
        ok = (
            rep["verdict"] == "passed"
            and rep["exit_code"] == 0
            and rep["passed_count"] == 10
            and rep["expected_fail_count"] == 1
            and rep["not_applicable_count"] == 1
            and rep["unrun_count"] == 0
            and rep["pass_pct_of_applicable"] >= TIER0_G1_FLOOR_PCT
        )
        return {"case": case_id, "unit": "fos-9ydw", "matched": ok, "expected_verdict": "passed", "report": rep}

    if case_id == "fos-9ydw-move-required-tier0-app-to-exclusions-rejected":
        exclusions = {"busybox": {"reason": "deferred in fixture", "decision_id": None}}
        rep = evaluate_conformance_run(
            roster=frozen, frozen_roster=frozen, observed_results=clean_obs, exclusions=exclusions
        )
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["reason_code"] == "DENOMINATOR_SHRINKAGE_DETECTED"
            and "busybox" in (rep["first_divergence"] or "")
        )
        return {"case": case_id, "unit": "fos-9ydw", "matched": ok, "expected_verdict": "did_not_run/DENOMINATOR_SHRINKAGE_DETECTED", "report": rep}

    if case_id == "fos-9ydw-downgrade-pass-row-without-decision-rejected":
        mutated = tuple(
            RosterRow(
                r.case_id, r.app_family, r.suite, r.tier, r.arch,
                "expected-fail" if r.case_id == "t0-busybox-ash-pipeline" else r.expected_status,
                r.mandatory_tier0, r.reason, r.owner, None,
            )
            for r in frozen
        )
        rep = evaluate_conformance_run(roster=mutated, frozen_roster=frozen, observed_results=clean_obs)
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["reason_code"] == "DENOMINATOR_SHRINKAGE_DETECTED"
        )
        return {"case": case_id, "unit": "fos-9ydw", "matched": ok, "expected_verdict": "did_not_run/DENOMINATOR_SHRINKAGE_DETECTED", "report": rep}

    if case_id == "fos-9ydw-unargued-not-applicable-rejected":
        mutated = tuple(
            RosterRow(
                r.case_id, r.app_family, r.suite, r.tier, r.arch,
                r.expected_status, r.mandatory_tier0,
                "too hard right now" if r.expected_status == "not-applicable" else r.reason,
                r.owner, r.decision_id,
            )
            for r in frozen
        )
        rep = evaluate_conformance_run(roster=mutated, frozen_roster=frozen, observed_results=clean_obs)
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["reason_code"] == "UNARGUED_NOT_APPLICABLE"
        )
        return {"case": case_id, "unit": "fos-9ydw", "matched": ok, "expected_verdict": "did_not_run/UNARGUED_NOT_APPLICABLE", "report": rep}

    if case_id == "fos-fbo0-seeded-regression-fails-distinct-from-unrun":
        obs = [dict(x) for x in clean_obs]
        for x in obs:
            if x["case_id"] == "t0-busybox-tcp-echo":
                x["outcome"] = "compat-miss"
        rep = evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=obs)
        ok = (
            rep["verdict"] == "failed"
            and rep["exit_code"] == 1
            and rep["reason_code"] == "SEEDED_REGRESSION_DETECTED"
            and rep["regression_count"] == 1
            and rep["measured_compat_miss_count"] == 1
            and rep["unrun_count"] == 0
        )
        return {"case": case_id, "unit": "fos-fbo0", "matched": ok, "expected_verdict": "failed/SEEDED_REGRESSION_DETECTED", "report": rep}

    if case_id == "fos-fbo0-missing-target-yields-did-not-run":
        rep = evaluate_conformance_run(
            roster=frozen, frozen_roster=frozen, observed_results=clean_obs, target_present=False
        )
        ok = rep["verdict"] == "did_not_run" and rep["exit_code"] == 2 and rep["reason_code"] == "MISSING_TARGET"
        return {"case": case_id, "unit": "fos-fbo0", "matched": ok, "expected_verdict": "did_not_run/MISSING_TARGET", "report": rep}

    if case_id == "fos-fbo0-omitted-mandatory-case-reports-missing-coverage":
        shortened = [x for x in clean_obs if x["case_id"] != "t0-hybrid-service-smoke"]
        rep = evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=shortened)
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["reason_code"] == "OMITTED_MANDATORY_CASE"
            and rep["unrun_count"] == 1
            and "t0-hybrid-service-smoke" in rep.get("missing_cases", [])
        )
        return {"case": case_id, "unit": "fos-fbo0", "matched": ok, "expected_verdict": "did_not_run/OMITTED_MANDATORY_CASE", "report": rep}

    if case_id == "fos-fbo0-zero-test-run-never-passes":
        rep = evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=[])
        ok = rep["verdict"] == "did_not_run" and rep["exit_code"] == 2 and rep["reason_code"] == "ZERO_TEST_RUN"
        return {"case": case_id, "unit": "fos-fbo0", "matched": ok, "expected_verdict": "did_not_run/ZERO_TEST_RUN", "report": rep}

    if case_id == "fos-fbo0-duplicate-and-foreign-results-rejected":
        dup = clean_obs + [clean_obs[0]]
        rep_dup = evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=dup)
        foreign = clean_obs + [{"case_id": "t99-invented-case", "outcome": "passed"}]
        rep_for = evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=foreign)
        ok = (
            rep_dup["verdict"] == "did_not_run"
            and rep_dup["reason_code"] == "DUPLICATE_CASE_RESULT"
            and rep_for["verdict"] == "did_not_run"
            and rep_for["reason_code"] == "FOREIGN_CASE_RESULT"
        )
        return {
            "case": case_id,
            "unit": "fos-fbo0",
            "matched": ok,
            "expected_verdict": "did_not_run/DUPLICATE+FOREIGN",
            "report": {"duplicate": rep_dup, "foreign": rep_for},
        }

    raise ValueError(f"unknown LAB.07 frozen case `{case_id}`")


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.07 G1 readiness conformance pass-list verifier")
    parser.add_argument("--case", required=True, help="Frozen LAB.07 case ID to execute")
    args = parser.parse_args()
    try:
        out = run_frozen_case(args.case)
    except ValueError as exc:
        print(json.dumps({"verdict": "did_not_run", "reason": str(exc)}))
        return 2
    print(json.dumps(out, sort_keys=True))
    return 0 if out["matched"] else 1


if __name__ == "__main__":
    sys.exit(main())
