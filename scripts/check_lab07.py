#!/usr/bin/env python3
"""LAB.07 G1 readiness conformance harness & tiered pass-list verifier
(`fos-lceot`: `fos-9ydw`, `fos-fbo0`, `fos-rg1o`; plan §§29.5, 14.5, 29.10).

Reads the published pass-list registry (`registries/conformance_tier0_x86_64.toml`),
cross-checks every Appendix B.3 refusal citation against the live Tier 4 rows of
`registries/linux_abi.toml`, and enforces the three pass-list honesty rules (§29.5)
plus three-state verdict discipline (§29.10):
  1. No silent shrinkage (`fos-9ydw`): moving a required Tier 0 application or
     mandatory passing case into `[exclusions]`, downgrading a `pass` row, or
     lowering `floor_pct_target` without a recorded `decision_id` is rejected
     BEFORE scoring (`scored: false`, exit 2).
  2. Applicability argued per test: `not-applicable` requires a valid refusal
     citation (Appendix B.3 backed by a real `status="refused", tier=4` row in
     `registries/linux_abi.toml`, or `OUTSIDE-TIER-0`); `expected-fail` requires
     an explicit `owner` and `reason`.
  3. Published denominator (`fos-fbo0`): every report states expected_applicable,
     expected_mandatory_pass, passed_count, expected_fail_count,
     not_applicable_count, measured_compat_miss_count, hard_failure_count,
     regression_count, and unrun_count. Removing a mandatory passing case
     (`OMITTED_MANDATORY_CASE`), executing zero cases (`ZERO_TEST_RUN`), missing
     a target (`MISSING_TARGET`), duplicate or foreign cases
     (`DUPLICATE_CASE_RESULT` / `FOREIGN_CASE_RESULT`), hard failures
     (`HARD_FAILURE`), floor misses (`FLOOR_NOT_MET`), and seeded regressions
     (`SEEDED_REGRESSION_DETECTED`) each yield distinct non-green outcomes.

CLI modes:
  - Frozen readiness case:
      python3 -IB scripts/check_lab07.py --case <case_id>
  - Standalone conformance evaluation (reusable by GFT.03 / GFT.20 / GFT.21):
      python3 -IB scripts/check_lab07.py --roster <toml> --observations <json>
        [--frozen <toml>] [--abi-registry <toml>] [--target-missing]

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
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ROSTER_PATH = ROOT / "registries" / "conformance_tier0_x86_64.toml"
DEFAULT_ABI_REGISTRY_PATH = ROOT / "registries" / "linux_abi.toml"

ORACLE_VERSION = "lab07-passlist-v2"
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
    "B.3-host-clock-or-swap",
    "OUTSIDE-TIER-0",
})
DECISION_ID_RE = re.compile(r"^(?:DEC-\d+|fos-[a-z0-9]+(?:\.[a-z0-9]+)*)$")


def _is_valid_decision_id(value: object) -> bool:
    return isinstance(value, str) and bool(DECISION_ID_RE.fullmatch(value.strip()))


def _finite_number(value: object) -> float | None:
    if type(value) not in (int, float):
        return None
    try:
        num = float(value)
    except OverflowError:
        return None
    return num if math.isfinite(num) else None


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
    refusal_syscall: str | None = None


@dataclass(frozen=True)
class PassListRegistry:
    registry_id: str
    arch: str
    gate: str
    tier: int
    floor_pct_target: float
    floor_status: str
    required_tier0_apps: tuple[str, ...]
    cases: tuple[RosterRow, ...]
    exclusions: dict[str, dict[str, Any]]
    floor_decision_id: str | None = None
    source_path: str | None = None


def load_b3_refused_syscalls(abi_path: Path = DEFAULT_ABI_REGISTRY_PATH) -> frozenset[str]:
    """Load the live Appendix B.3 permanent Tier 4 refusal syscall set from linux_abi.toml."""
    if not abi_path.is_file():
        raise FileNotFoundError(f"missing linux ABI registry: {abi_path}")
    data = tomllib.loads(abi_path.read_text(encoding="utf-8"))
    raw_syscalls = data.get("syscalls", [])
    if not isinstance(raw_syscalls, list):
        raise ValueError(f"`syscalls` in {abi_path} must be a list of tables")
    refused: set[str] = set()
    for row in raw_syscalls:
        if not isinstance(row, dict):
            raise ValueError(f"syscall entry in {abi_path} must be a table")
        if (
            row.get("status") == "refused"
            and type(row.get("tier")) is int
            and row["tier"] == 4
            and row.get("group") == "refused_by_design"
            and isinstance(row.get("name"), str)
        ):
            refused.add(row["name"])
    if not refused:
        raise ValueError(f"no Tier 4 refused_by_design rows found in {abi_path}")
    return frozenset(refused)


def load_roster_toml(path: Path = DEFAULT_ROSTER_PATH) -> PassListRegistry:
    """Parse a published LAB.07 pass-list TOML registry."""
    if not path.is_file():
        raise FileNotFoundError(f"missing pass-list registry: {path}")
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    if type(raw.get("schema_version")) is not int or raw["schema_version"] != 1:
        raise ValueError(f"unsupported pass-list schema_version: {raw.get('schema_version')!r}")
    rows: list[RosterRow] = []
    raw_cases = raw.get("cases", [])
    if not isinstance(raw_cases, list):
        raise ValueError("pass-list `cases` must be a list of tables")
    for item in raw_cases:
        if not isinstance(item, dict):
            raise ValueError("pass-list case entry must be a table")
        for req_str in ("case_id", "app_family", "suite", "arch", "expected_status"):
            if not isinstance(item.get(req_str), str) or not item[req_str].strip():
                raise ValueError(f"pass-list case missing or invalid string `{req_str}`")
        if type(item.get("tier")) is not int or item["tier"] < 0:
            raise ValueError(f"pass-list case {item['case_id']!r} tier must be a non-negative integer")
        if type(item.get("mandatory_tier0")) is not bool:
            raise ValueError(f"pass-list case {item['case_id']!r} mandatory_tier0 must be a boolean")
        reason = item.get("reason", "")
        owner = item.get("owner", "")
        if not isinstance(reason, str):
            raise ValueError(f"pass-list case {item['case_id']!r} reason must be a string")
        if not isinstance(owner, str):
            raise ValueError(f"pass-list case {item['case_id']!r} owner must be a string")
        decision_id = item.get("decision_id")
        if decision_id is not None and not isinstance(decision_id, str):
            raise ValueError(f"pass-list case {item['case_id']!r} decision_id must be a string")
        refusal_syscall = item.get("refusal_syscall")
        if refusal_syscall is not None and not isinstance(refusal_syscall, str):
            raise ValueError(f"pass-list case {item['case_id']!r} refusal_syscall must be a string")
        rows.append(
            RosterRow(
                case_id=item["case_id"],
                app_family=item["app_family"],
                suite=item["suite"],
                tier=item["tier"],
                arch=item["arch"],
                expected_status=item["expected_status"],
                mandatory_tier0=item["mandatory_tier0"],
                reason=reason,
                owner=owner,
                decision_id=decision_id,
                refusal_syscall=refusal_syscall,
            )
        )
    excl_raw = raw.get("exclusions", {})
    if not isinstance(excl_raw, dict):
        raise ValueError("pass-list `[exclusions]` must be a TOML table")
    exclusions: dict[str, dict[str, Any]] = {}
    for key, meta in excl_raw.items():
        if not isinstance(meta, dict):
            raise ValueError(f"exclusion `{key}` must be a table")
        exclusions[str(key)] = dict(meta)
    raw_req_apps = raw.get("required_tier0_apps", [])
    if not isinstance(raw_req_apps, list) or not all(isinstance(a, str) and a.strip() for a in raw_req_apps):
        raise ValueError("pass-list `required_tier0_apps` must be a list of non-empty strings")
    req_apps = tuple(raw_req_apps)
    raw_tier = raw.get("tier", 0)
    if type(raw_tier) is not int or raw_tier < 0:
        raise ValueError(f"pass-list tier must be a non-negative integer, got {raw_tier!r}")
    raw_floor = raw.get("floor_pct_target", TIER0_G1_FLOOR_PCT)
    floor_val = _finite_number(raw_floor)
    if floor_val is None or floor_val < 0.0 or floor_val > 100.0:
        raise ValueError(f"pass-list floor_pct_target must be a finite number in [0, 100], got {raw_floor!r}")
    for opt_str in ("registry_id", "arch", "gate", "floor_status"):
        if opt_str in raw and not isinstance(raw[opt_str], str):
            raise ValueError(f"pass-list `{opt_str}` must be a string")
    floor_decision_id = raw.get("floor_decision_id")
    if floor_decision_id is not None and not isinstance(floor_decision_id, str):
        raise ValueError("pass-list `floor_decision_id` must be a string")
    return PassListRegistry(
        registry_id=raw.get("registry_id", ""),
        arch=raw.get("arch", ""),
        gate=raw.get("gate", ""),
        tier=raw_tier,
        floor_pct_target=float(raw_floor),
        floor_status=raw.get("floor_status", "TARGET"),
        required_tier0_apps=req_apps,
        cases=tuple(rows),
        exclusions=exclusions,
        floor_decision_id=floor_decision_id,
        source_path=str(path),
    )


def canonical_tier0_g1_registry(path: Path = DEFAULT_ROSTER_PATH) -> PassListRegistry:
    """Load the published Tier 0 + Hybrid smoke x86_64 registry (`fos-9ydw`)."""
    return load_roster_toml(path)


def canonical_tier0_g1_roster(path: Path = DEFAULT_ROSTER_PATH) -> tuple[RosterRow, ...]:
    """Return the frozen Tier 0 + Hybrid smoke x86_64 roster rows from the published registry."""
    return load_roster_toml(path).cases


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
            "refusal_syscall": r.refusal_syscall,
        }
        for r in rows
    ]
    return "sha256:" + hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    ).hexdigest()


def validate_roster_against_frozen(
    candidate: tuple[RosterRow, ...],
    frozen: tuple[RosterRow, ...],
    exclusions: dict[str, dict[str, Any]] | None = None,
    *,
    b3_refused_syscalls: frozenset[str] | None = None,
    required_tier0_apps: tuple[str, ...] | None = None,
    candidate_floor_pct: float | None = None,
    frozen_floor_pct: float = TIER0_G1_FLOOR_PCT,
    floor_decision_id: str | None = None,
) -> tuple[bool, str | None, str | None]:
    """Validate candidate roster against the frozen Tier 0 G1 denominator (`fos-9ydw`).

    Returns `(ok, error_code, first_divergence)`.
    Rejects ANY denominator shrinkage, silent exclusion, floor lowering without
    decision, or unargued `not-applicable` BEFORE scoring!
    """
    if exclusions is not None and not isinstance(exclusions, dict):
        return (
            False,
            "DENOMINATOR_SHRINKAGE_DETECTED",
            "exclusions must be a mapping",
        )
    exclusions = exclusions or {}
    if b3_refused_syscalls is None:
        b3_refused_syscalls = load_b3_refused_syscalls()

    frozen_floor_val = _finite_number(frozen_floor_pct)
    if frozen_floor_val is None or frozen_floor_val < 0.0 or frozen_floor_val > 100.0:
        return (
            False,
            "FLOOR_LOWERED_WITHOUT_DECISION",
            f"frozen floor_pct_target invalid ({frozen_floor_pct!r})",
        )

    if candidate_floor_pct is not None:
        has_floor_decision = _is_valid_decision_id(floor_decision_id)
        cand_floor_val = _finite_number(candidate_floor_pct)
        if (
            cand_floor_val is None
            or cand_floor_val < 0.0
            or cand_floor_val > 100.0
            or (cand_floor_val < frozen_floor_val and not has_floor_decision)
        ):
            return (
                False,
                "FLOOR_LOWERED_WITHOUT_DECISION",
                f"floor_pct_target lowered or invalid ({candidate_floor_pct!r} vs frozen {frozen_floor_val:.2f}%) without decision_id",
            )

    frozen_by_id: dict[str, RosterRow] = {}
    for frow in frozen:
        if frow.case_id in frozen_by_id:
            return False, "DUPLICATE_ROSTER_ENTRY", f"duplicate frozen roster entry `{frow.case_id}`"
        frozen_by_id[frow.case_id] = frow
    frozen_arches = {frow.arch for frow in frozen}
    cand_by_id: dict[str, RosterRow] = {}
    for row in candidate:
        if row.case_id in cand_by_id:
            return False, "DUPLICATE_ROSTER_ENTRY", f"duplicate roster entry `{row.case_id}`"
        if len(frozen_arches) == 1 and row.arch not in frozen_arches:
            expected_arch = next(iter(frozen_arches))
            return (
                False,
                "ROSTER_ARCH_MISMATCH",
                f"{row.case_id}: arch `{row.arch}` != expected `{expected_arch}`",
            )
        if row.expected_status not in VALID_EXPECTED_STATUSES:
            return False, "INVALID_ROSTER_STATUS", f"{row.case_id}: invalid status `{row.expected_status}`"
        if row.expected_status == "not-applicable":
            if row.reason not in B3_REFUSAL_CODES:
                return (
                    False,
                    "UNARGUED_NOT_APPLICABLE",
                    f"{row.case_id}: not-applicable reason `{row.reason}` lacks Appendix B.3 or tier citation",
                )
            if row.reason.startswith("B.3-"):
                if not row.refusal_syscall or row.refusal_syscall not in b3_refused_syscalls:
                    return (
                        False,
                        "UNARGUED_NOT_APPLICABLE",
                        f"{row.case_id}: B.3 refusal_syscall `{row.refusal_syscall}` is not a Tier 4 refused row in registries/linux_abi.toml",
                    )
        if row.expected_status == "expected-fail" and (not row.owner.strip() or not row.reason.strip()):
            return False, "UNOWNED_EXPECTED_FAIL", f"{row.case_id}: expected-fail requires owner and reason"
        cand_by_id[row.case_id] = row

    # Check exclusions table for moved required Tier 0 applications or cases (`fos-9ydw`).
    frozen_mandatory_apps = set(required_tier0_apps or ()) | {
        r.app_family for r in frozen if r.mandatory_tier0
    }
    for excl_key in sorted(exclusions, key=str):
        meta = exclusions[excl_key]
        if not isinstance(excl_key, str) or not excl_key.strip() or not isinstance(meta, dict):
            return (
                False,
                "DENOMINATOR_SHRINKAGE_DETECTED",
                f"malformed exclusion entry `{excl_key!r}`",
            )
        has_decision = _is_valid_decision_id(meta.get("decision_id"))
        frozen_row = frozen_by_id.get(excl_key)
        if excl_key in frozen_mandatory_apps or (
            frozen_row is not None
            and (frozen_row.mandatory_tier0 or frozen_row.expected_status != "not-applicable")
        ):
            if not has_decision:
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
        if crow.arch != frow.arch:
            return (
                False,
                "ROSTER_ARCH_MISMATCH",
                f"frozen case `{cid}` arch changed from `{frow.arch}` to `{crow.arch}`",
            )
        if (crow.tier != frow.tier or crow.app_family != frow.app_family) and not _is_valid_decision_id(crow.decision_id):
            return (
                False,
                "DENOMINATOR_SHRINKAGE_DETECTED",
                f"frozen case `{cid}` metadata changed (tier={crow.tier}, app_family={crow.app_family}) without recorded decision",
            )
        if frow.mandatory_tier0 and not crow.mandatory_tier0 and not _is_valid_decision_id(crow.decision_id):
            return (
                False,
                "DENOMINATOR_SHRINKAGE_DETECTED",
                f"mandatory Tier 0 case `{cid}` downgraded to non-mandatory without recorded decision",
            )
        if frow.expected_status == "pass" and crow.expected_status != "pass":
            has_row_decision = _is_valid_decision_id(crow.decision_id)
            if not has_row_decision:
                return (
                    False,
                    "DENOMINATOR_SHRINKAGE_DETECTED",
                    f"mandatory pass case `{cid}` downgraded to `{crow.expected_status}` without recorded decision",
                )
        if frow.expected_status == "expected-fail" and crow.expected_status == "not-applicable":
            has_row_decision = _is_valid_decision_id(crow.decision_id)
            if not has_row_decision:
                return (
                    False,
                    "DENOMINATOR_SHRINKAGE_DETECTED",
                    f"applicable expected-fail case `{cid}` moved to `not-applicable` without recorded decision",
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
    frozen_floor_pct: float = TIER0_G1_FLOOR_PCT,
    floor_decision_id: str | None = None,
    required_tier0_apps: tuple[str, ...] | None = None,
    b3_refused_syscalls: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Score a conformance run against the frozen Tier 0 pass list (`fos-9ydw`, `fos-fbo0`).

    Strictly distinguishes:
      - `passed` (rc=0)
      - `failed` (rc=1): regression of a required pass case, hard failure, or floor miss
      - `did_not_run` (rc=2): missing target, denominator shrinkage (`scored=false`),
        floor lowering without decision (`scored=false`), unargued not-applicable,
        omitted mandatory case, zero-test run, duplicate/foreign results
    """
    frozen_digest = roster_digest(frozen_roster)
    cand_digest = roster_digest(roster)
    applicable = [r for r in roster if r.expected_status != "not-applicable"]
    mandatory_pass = [r for r in roster if r.expected_status == "pass"]
    not_applicable_rows = [r for r in roster if r.expected_status == "not-applicable"]
    safe_floor_pct = _finite_number(floor_pct)
    base_report: dict[str, Any] = {
        "oracle_version": ORACLE_VERSION,
        "arch": TARGET_ARCH,
        "embedding": "FixtureReadiness",
        "qualifies_product_conformance": False,
        "scored": False,
        "frozen_denominator_digest": frozen_digest,
        "candidate_denominator_digest": cand_digest,
        "floor_pct_target": safe_floor_pct,
        "floor_status": "TARGET",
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

    if target_present is not True:
        base_report["reason_code"] = "MISSING_TARGET"
        base_report["first_divergence"] = "missing_target: x86_64 Tier 0 conformance target unavailable"
        return base_report

    roster_ok, r_code, r_div = validate_roster_against_frozen(
        roster,
        frozen_roster,
        exclusions,
        b3_refused_syscalls=b3_refused_syscalls,
        required_tier0_apps=required_tier0_apps,
        candidate_floor_pct=floor_pct,
        frozen_floor_pct=frozen_floor_pct,
        floor_decision_id=floor_decision_id,
    )
    if not roster_ok:
        base_report["reason_code"] = r_code
        base_report["first_divergence"] = r_div
        return base_report

    if len(applicable) == 0:
        base_report["reason_code"] = "ZERO_TEST_RUN"
        base_report["first_divergence"] = "zero_applicable_cases: denominator is empty"
        return base_report

    if not isinstance(observed_results, list):
        base_report["reason_code"] = "INVALID_OUTCOME"
        base_report["first_divergence"] = "malformed_observations:expected list"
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
    obs_err_code: str | None = None
    obs_err_div: str | None = None

    for item in observed_results:
        if not isinstance(item, dict):
            if obs_err_code is None:
                obs_err_code = "INVALID_OUTCOME"
                obs_err_div = f"malformed_observation:{type(item).__name__}"
            continue
        cid = item.get("case_id")
        outcome = item.get("outcome")
        if not isinstance(cid, str) or cid not in roster_by_id:
            if obs_err_code is None:
                obs_err_code = "FOREIGN_CASE_RESULT"
                obs_err_div = f"foreign_case:{cid}"
            continue
        if not isinstance(outcome, str) or outcome not in VALID_OUTCOMES:
            if obs_err_code is None:
                obs_err_code = "INVALID_OUTCOME"
                obs_err_div = f"invalid_outcome:{cid}:{outcome}"
            continue
        is_dup = cid in seen_ids
        if is_dup:
            if obs_err_code is None:
                obs_err_code = "DUPLICATE_CASE_RESULT"
                obs_err_div = f"duplicate_case:{cid}"
        else:
            seen_ids.add(cid)

        row = roster_by_id[cid]
        if row.expected_status == "not-applicable":
            if outcome == "hard-failure":
                hard_failures += 1
                first_div = first_div or f"hard_failure:{cid}:expected=not-applicable,observed=hard-failure"
                reason_code = reason_code or "HARD_FAILURE"
            elif outcome != "not-applicable" and obs_err_code is None:
                obs_err_code = "INVALID_OUTCOME"
                obs_err_div = f"invalid_outcome:{cid}:expected=not-applicable,observed={outcome}"
            continue
        if outcome == "not-applicable":
            if row.expected_status == "pass":
                regressions += 1
                first_div = first_div or f"regression:{cid}:expected=pass,observed=not-applicable"
                reason_code = reason_code or "SEEDED_REGRESSION_DETECTED"
            elif obs_err_code is None:
                obs_err_code = "INVALID_OUTCOME"
                obs_err_div = f"invalid_outcome:{cid}:expected={row.expected_status},observed=not-applicable"
        elif outcome == "passed":
            if not is_dup:
                passed += 1
        elif outcome == "expected-fail":
            if row.expected_status == "expected-fail":
                if not is_dup:
                    expected_fail += 1
            else:
                regressions += 1
                first_div = first_div or f"regression:{cid}:expected=pass,observed=expected-fail"
                reason_code = reason_code or "SEEDED_REGRESSION_DETECTED"
        elif outcome == "compat-miss":
            if not is_dup:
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

    # Order of precedence (§29.10):
    # 1. Any regression of a required pass case or hard failure -> failed (rc=1),
    #    even when accompanied by duplicate/foreign/malformed rows or early abort!
    if regressions > 0 or hard_failures > 0:
        base_report.update({
            "scored": obs_err_code is None,
            "passed_count": passed,
            "expected_fail_count": expected_fail,
            "measured_compat_miss_count": compat_misses,
            "hard_failure_count": hard_failures,
            "regression_count": regressions,
            "unrun_count": unrun,
            "missing_cases": missing_applicable,
            "pass_pct_of_applicable": round(pass_pct, 2),
            "verdict": "failed",
            "exit_code": 1,
            "reason_code": reason_code or "SEEDED_REGRESSION_DETECTED",
            "first_divergence": first_div,
        })
        return base_report

    # 2. Structural observation defects (foreign/duplicate/malformed rows) -> did_not_run (rc=2, scored=False).
    if obs_err_code is not None:
        base_report["reason_code"] = obs_err_code
        base_report["first_divergence"] = obs_err_div
        return base_report

    base_report.update({
        "scored": True,
        "passed_count": passed,
        "expected_fail_count": expected_fail,
        "measured_compat_miss_count": compat_misses,
        "hard_failure_count": hard_failures,
        "regression_count": regressions,
        "unrun_count": unrun,
        "missing_cases": missing_applicable,
        "pass_pct_of_applicable": round(pass_pct, 2),
    })

    # 3. Missing mandatory/applicable observations -> did_not_run (rc=2), NEVER excused by aggregate!
    if missing_mandatory or unrun > 0:
        base_report["verdict"] = "did_not_run"
        base_report["exit_code"] = 2
        base_report["reason_code"] = "OMITTED_MANDATORY_CASE"
        base_report["first_divergence"] = f"omitted_case:{missing_mandatory[0] if missing_mandatory else missing_applicable[0]}"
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
    reg = canonical_tier0_g1_registry()
    frozen = reg.cases
    b3_refused = load_b3_refused_syscalls()
    clean_obs = all_passing_observations(frozen)

    if case_id == "fos-9ydw-clean-tier0-roster-meets-90pct-floor":
        rep = evaluate_conformance_run(
            roster=frozen,
            frozen_roster=frozen,
            observed_results=clean_obs,
            exclusions=reg.exclusions,
            floor_pct=reg.floor_pct_target,
            frozen_floor_pct=reg.floor_pct_target,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep["verdict"] == "passed"
            and rep["exit_code"] == 0
            and rep["scored"] is True
            and rep["passed_count"] == 10
            and rep["expected_fail_count"] == 1
            and rep["not_applicable_count"] == 3
            and rep["unrun_count"] == 0
            and rep["pass_pct_of_applicable"] >= TIER0_G1_FLOOR_PCT
            and len(b3_refused) == 21
        )
        return {
            "case": case_id,
            "unit": "fos-9ydw",
            "matched": ok,
            "expected_verdict": "passed",
            "registry_id": reg.registry_id,
            "b3_refused_count": len(b3_refused),
            "report": rep,
        }

    if case_id == "fos-9ydw-move-required-tier0-app-to-exclusions-rejected":
        # Exact fos-9ydw Notes control: load a real TOML fixture moving required Tier 0
        # app `busybox` into `[exclusions]` and reject the changed denominator BEFORE scoring!
        raw_toml = DEFAULT_ROSTER_PATH.read_text(encoding="utf-8")
        mutated_toml = raw_toml.replace(
            "[exclusions]\n",
            '[exclusions.busybox]\nreason = "deferred in fixture"\nowner = "fixture"\n\n',
            1,
        )
        with tempfile.TemporaryDirectory(prefix="fos-lab07-excl-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            mut_path = Path(td) / "conformance_tier0_x86_64.toml"
            mut_path.write_text(mutated_toml, encoding="utf-8")
            cand_reg = load_roster_toml(mut_path)
        rep = evaluate_conformance_run(
            roster=cand_reg.cases,
            frozen_roster=frozen,
            observed_results=clean_obs,
            exclusions=cand_reg.exclusions,
            floor_pct=cand_reg.floor_pct_target,
            frozen_floor_pct=reg.floor_pct_target,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["scored"] is False
            and rep["reason_code"] == "DENOMINATOR_SHRINKAGE_DETECTED"
            and "busybox" in (rep["first_divergence"] or "")
        )
        return {
            "case": case_id,
            "unit": "fos-9ydw",
            "matched": ok,
            "expected_verdict": "did_not_run/DENOMINATOR_SHRINKAGE_DETECTED",
            "report": rep,
        }

    if case_id == "fos-9ydw-downgrade-pass-row-without-decision-rejected":
        mutated = tuple(
            RosterRow(
                r.case_id,
                r.app_family,
                r.suite,
                r.tier,
                r.arch,
                "expected-fail" if r.case_id == "t0-busybox-ash-pipeline" else r.expected_status,
                r.mandatory_tier0,
                r.reason,
                r.owner,
                None,
                r.refusal_syscall,
            )
            for r in frozen
        )
        rep = evaluate_conformance_run(
            roster=mutated,
            frozen_roster=frozen,
            observed_results=clean_obs,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["scored"] is False
            and rep["reason_code"] == "DENOMINATOR_SHRINKAGE_DETECTED"
        )
        return {
            "case": case_id,
            "unit": "fos-9ydw",
            "matched": ok,
            "expected_verdict": "did_not_run/DENOMINATOR_SHRINKAGE_DETECTED",
            "report": rep,
        }

    if case_id == "fos-9ydw-lower-floor-without-decision-rejected":
        rep = evaluate_conformance_run(
            roster=frozen,
            frozen_roster=frozen,
            observed_results=clean_obs,
            floor_pct=80.0,
            frozen_floor_pct=reg.floor_pct_target,
            floor_decision_id=None,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["scored"] is False
            and rep["reason_code"] == "FLOOR_LOWERED_WITHOUT_DECISION"
        )
        return {
            "case": case_id,
            "unit": "fos-9ydw",
            "matched": ok,
            "expected_verdict": "did_not_run/FLOOR_LOWERED_WITHOUT_DECISION",
            "report": rep,
        }

    if case_id == "fos-9ydw-unargued-not-applicable-rejected":
        mutated_bad_reason = tuple(
            RosterRow(
                r.case_id,
                r.app_family,
                r.suite,
                r.tier,
                r.arch,
                r.expected_status,
                r.mandatory_tier0,
                "too hard right now" if r.case_id == "t0-gvisor-kexec-refused" else r.reason,
                r.owner,
                r.decision_id,
                r.refusal_syscall,
            )
            for r in frozen
        )
        rep1 = evaluate_conformance_run(
            roster=mutated_bad_reason,
            frozen_roster=frozen,
            observed_results=clean_obs,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        # Also reject citing a non-Tier-4 syscall (`read`) as an Appendix B.3 refusal!
        mutated_non_b3_call = tuple(
            RosterRow(
                r.case_id,
                r.app_family,
                r.suite,
                r.tier,
                r.arch,
                r.expected_status,
                r.mandatory_tier0,
                r.reason,
                r.owner,
                r.decision_id,
                "read" if r.case_id == "t0-gvisor-kexec-refused" else r.refusal_syscall,
            )
            for r in frozen
        )
        rep2 = evaluate_conformance_run(
            roster=mutated_non_b3_call,
            frozen_roster=frozen,
            observed_results=clean_obs,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep1["verdict"] == "did_not_run"
            and rep1["exit_code"] == 2
            and rep1["scored"] is False
            and rep1["reason_code"] == "UNARGUED_NOT_APPLICABLE"
            and rep2["verdict"] == "did_not_run"
            and rep2["exit_code"] == 2
            and rep2["scored"] is False
            and rep2["reason_code"] == "UNARGUED_NOT_APPLICABLE"
        )
        return {
            "case": case_id,
            "unit": "fos-9ydw",
            "matched": ok,
            "expected_verdict": "did_not_run/UNARGUED_NOT_APPLICABLE",
            "report": {"bad_reason": rep1, "non_b3_syscall": rep2},
        }

    if case_id == "fos-fbo0-seeded-regression-fails-distinct-from-unrun":
        obs = [dict(x) for x in clean_obs]
        for x in obs:
            if x["case_id"] == "t0-busybox-tcp-echo":
                x["outcome"] = "compat-miss"
        rep = evaluate_conformance_run(
            roster=frozen,
            frozen_roster=frozen,
            observed_results=obs,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep["verdict"] == "failed"
            and rep["exit_code"] == 1
            and rep["scored"] is True
            and rep["reason_code"] == "SEEDED_REGRESSION_DETECTED"
            and rep["regression_count"] == 1
            and rep["measured_compat_miss_count"] == 1
            and rep["unrun_count"] == 0
        )
        return {
            "case": case_id,
            "unit": "fos-fbo0",
            "matched": ok,
            "expected_verdict": "failed/SEEDED_REGRESSION_DETECTED",
            "report": rep,
        }

    if case_id == "fos-fbo0-hard-failure-fails-even-above-floor":
        obs = [dict(x) for x in clean_obs]
        for x in obs:
            if x["case_id"] == "t0-gvisor-statx-compat":
                x["outcome"] = "hard-failure"
        rep = evaluate_conformance_run(
            roster=frozen,
            frozen_roster=frozen,
            observed_results=obs,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep["verdict"] == "failed"
            and rep["exit_code"] == 1
            and rep["scored"] is True
            and rep["reason_code"] == "HARD_FAILURE"
            and rep["hard_failure_count"] == 1
            and rep["pass_pct_of_applicable"] >= TIER0_G1_FLOOR_PCT
        )
        return {
            "case": case_id,
            "unit": "fos-fbo0",
            "matched": ok,
            "expected_verdict": "failed/HARD_FAILURE",
            "report": rep,
        }

    if case_id == "fos-fbo0-missing-target-yields-did-not-run":
        rep = evaluate_conformance_run(
            roster=frozen,
            frozen_roster=frozen,
            observed_results=clean_obs,
            target_present=False,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["scored"] is False
            and rep["reason_code"] == "MISSING_TARGET"
        )
        return {
            "case": case_id,
            "unit": "fos-fbo0",
            "matched": ok,
            "expected_verdict": "did_not_run/MISSING_TARGET",
            "report": rep,
        }

    if case_id == "fos-fbo0-omitted-mandatory-case-reports-missing-coverage":
        shortened = [x for x in clean_obs if x["case_id"] != "t0-hybrid-service-smoke"]
        rep = evaluate_conformance_run(
            roster=frozen,
            frozen_roster=frozen,
            observed_results=shortened,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["reason_code"] == "OMITTED_MANDATORY_CASE"
            and rep["unrun_count"] == 1
            and "t0-hybrid-service-smoke" in rep.get("missing_cases", [])
        )
        return {
            "case": case_id,
            "unit": "fos-fbo0",
            "matched": ok,
            "expected_verdict": "did_not_run/OMITTED_MANDATORY_CASE",
            "report": rep,
        }

    if case_id == "fos-fbo0-zero-test-run-never-passes":
        rep = evaluate_conformance_run(
            roster=frozen,
            frozen_roster=frozen,
            observed_results=[],
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        ok = (
            rep["verdict"] == "did_not_run"
            and rep["exit_code"] == 2
            and rep["scored"] is False
            and rep["reason_code"] == "ZERO_TEST_RUN"
        )
        return {
            "case": case_id,
            "unit": "fos-fbo0",
            "matched": ok,
            "expected_verdict": "did_not_run/ZERO_TEST_RUN",
            "report": rep,
        }

    if case_id == "fos-fbo0-duplicate-and-foreign-results-rejected":
        dup = clean_obs + [clean_obs[0]]
        rep_dup = evaluate_conformance_run(
            roster=frozen,
            frozen_roster=frozen,
            observed_results=dup,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        foreign = clean_obs + [{"case_id": "t99-invented-case", "outcome": "passed"}]
        rep_for = evaluate_conformance_run(
            roster=frozen,
            frozen_roster=frozen,
            observed_results=foreign,
            required_tier0_apps=reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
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
    parser.add_argument("--case", help="Frozen LAB.07 readiness case ID to execute")
    parser.add_argument("--roster", type=Path, help="Candidate pass-list TOML path")
    parser.add_argument("--frozen", type=Path, default=DEFAULT_ROSTER_PATH, help="Frozen baseline TOML path")
    parser.add_argument("--observations", type=Path, help="JSON file of observed case outcomes")
    parser.add_argument("--abi-registry", type=Path, default=DEFAULT_ABI_REGISTRY_PATH, help="linux_abi.toml path")
    parser.add_argument("--target-missing", action="store_true", help="Report target missing (did_not_run)")
    args = parser.parse_args()

    if args.case:
        try:
            out = run_frozen_case(args.case)
        except (ValueError, FileNotFoundError, OSError) as exc:
            print(json.dumps({"verdict": "did_not_run", "reason": str(exc)}, sort_keys=True, allow_nan=False))
            return 2
        print(json.dumps(out, sort_keys=True, allow_nan=False))
        return 0 if out["matched"] else 1

    if args.roster is not None and args.observations is not None:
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
            frozen_reg = load_roster_toml(args.frozen)
            cand_reg = load_roster_toml(args.roster)
            if frozen_reg.arch and cand_reg.arch and cand_reg.arch != frozen_reg.arch:
                raise ValueError(f"candidate roster arch `{cand_reg.arch}` != frozen arch `{frozen_reg.arch}`")
            b3_refused = load_b3_refused_syscalls(args.abi_registry)
            try:
                obs_payload = json.loads(
                    args.observations.read_text(encoding="utf-8"),
                    object_pairs_hook=_unique,
                    parse_constant=_reject_constant,
                )
            except (json.JSONDecodeError, RecursionError) as exc:
                raise ValueError(f"malformed observations JSON: {exc}") from exc
            if not isinstance(obs_payload, list):
                raise ValueError("observations JSON must be a list of {case_id, outcome}")
        except (ValueError, FileNotFoundError, OSError, RecursionError) as exc:
            print(json.dumps({"verdict": "did_not_run", "reason": str(exc)}, sort_keys=True, allow_nan=False))
            return 2
        rep = evaluate_conformance_run(
            roster=cand_reg.cases,
            frozen_roster=frozen_reg.cases,
            observed_results=obs_payload,
            target_present=not args.target_missing,
            exclusions=cand_reg.exclusions,
            floor_pct=cand_reg.floor_pct_target,
            frozen_floor_pct=frozen_reg.floor_pct_target,
            floor_decision_id=cand_reg.floor_decision_id,
            required_tier0_apps=frozen_reg.required_tier0_apps,
            b3_refused_syscalls=b3_refused,
        )
        print(json.dumps(rep, sort_keys=True, allow_nan=False))
        return int(rep["exit_code"])

    print(
        json.dumps(
            {
                "verdict": "did_not_run",
                "reason": "specify --case <id> or both --roster <toml> and --observations <json>",
            },
            sort_keys=True,
            allow_nan=False,
        )
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
