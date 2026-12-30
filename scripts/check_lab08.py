#!/usr/bin/env python3
"""LAB.08 G1 readiness fixture verifier (`fos-m0aj9`, `fos-pku`, `fos-5e0`, `fos-k5c`, `fos-ld3`).

Validates the paired ABBA benchmark contract, incumbent-matching & asymmetric-durability
refusal, log-ratio confidence intervals with outlier retention and predeclared stopping rule,
cost vs rate polarity controls, variance gate, and scaling/magnitude ledger honesty on
independent fixtures.

Honest C5 discipline:
  - Every report emitted by this readiness harness carries
    `"embedding": "FixtureReadiness"` and `"qualifies_product_performance": false`.
  - Fixtures verify the harness itself and supply zero product performance credit
    (product lane integration belongs to `fos-ooriy`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from typing import Any

# Minimum independent complete ABBA blocks required for a performance claim (§30.1).
MIN_ABBA_BLOCKS = 6
EXPECTED_ABBA_ORDER = ("incumbent", "candidate", "candidate", "incumbent")
NON_DURABLE_EXACT = frozenset({"none", "off", "disabled", "volatile", "async", "unsafe"})
NON_DURABLE_MARKERS = (
    "volatile",
    "non-durable",
    "nondurable",
    "non_durable",
    "no-fsync",
    "no_fsync",
    "nofsync",
    "unsynced",
    "fsync=off",
    "fsync=0",
)


def _is_non_durable_mode(mode: str) -> bool:
    norm = mode.strip().casefold()
    return norm in NON_DURABLE_EXACT or any(m in norm for m in NON_DURABLE_MARKERS)

# Exact two-sided Student-t 95% critical values by degrees of freedom (df = n - 1).
T_CRIT_95: dict[int, float] = {
    1: 12.7062,
    2: 4.3027,
    3: 3.1824,
    4: 2.7764,
    5: 2.5706,
    6: 2.4469,
    7: 2.3646,
    8: 2.3060,
    9: 2.2622,
    10: 2.2281,
    11: 2.2010,
    12: 2.1788,
    13: 2.1604,
    14: 2.1448,
    15: 2.1314,
    16: 2.1199,
    17: 2.1098,
    18: 2.1009,
    19: 2.0930,
    20: 2.0860,
}


def _to_finite_float(val: Any) -> float | None:
    if type(val) not in (int, float):
        return None
    try:
        num = float(val)
    except OverflowError:
        return None
    return num if math.isfinite(num) else None


def sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def t_critical_95(df: int) -> float:
    if type(df) is not int:
        raise TypeError("df must be an integer")
    if df in T_CRIT_95:
        return T_CRIT_95[df]
    if df <= 0:
        return T_CRIT_95[1]
    # 4-term Cornish-Fisher expansion for two-sided 95% Student-t (alpha/2 = 0.025).
    # Preserves strict monotonicity for all df > 20 with < 1e-5 error.
    z = 1.959963984540054
    z3 = z ** 3
    z5 = z ** 5
    z7 = z ** 7
    return (
        z
        + (z3 + z) / (4.0 * df)
        + (5.0 * z5 + 16.0 * z3 + 3.0 * z) / (96.0 * (df ** 2))
        + (3.0 * z7 + 19.0 * z5 + 17.0 * z3 - 15.0 * z) / (384.0 * (df ** 3))
    )


# ---------------------------------------------------------------------------
# `fos-pku`: ABBA block order, boot bundle identity, and randomized lane mirrors
# ---------------------------------------------------------------------------

def validate_abba_blocks(bundle: dict[str, Any]) -> dict[str, Any]:
    """Validate fixed ABBA boot order, invocation IDs, boot identities, and mirrored lane bundles.

    Swapped boot identities or missing boots NEVER silently drop a block: the invalid/incomplete
    block is preserved in `retained_blocks` and flagged in `invalid_blocks`.
    """
    if not isinstance(bundle, dict):
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "MALFORMED_BUNDLE",
            "detail": "bundle root must be an object",
        }
    predeclared = bundle.get("predeclared_blocks")
    blocks = bundle.get("blocks")
    instrumentation = bundle.get("instrumentation_valid", True)
    if instrumentation is not True:
        return {
            "status": "unavailable",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "INVALID_INSTRUMENTATION",
            "detail": "instrumentation validation failed; run is did-not-run (C5)",
            "retained_blocks": len(blocks) if isinstance(blocks, list) else 0,
        }
    if type(predeclared) is not int or predeclared <= 0 or not isinstance(blocks, list):
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "MALFORMED_BUNDLE",
            "detail": "missing positive predeclared_blocks or blocks list",
        }

    retained_blocks: list[dict[str, Any]] = []
    valid_blocks: list[dict[str, Any]] = []
    invalid_blocks: list[dict[str, Any]] = []
    seen_inv_ids: set[str] = set()
    seen_boot_ids: set[str] = set()

    for idx, blk in enumerate(blocks):
        if not isinstance(blk, dict):
            entry_record = {"block_index": idx, "invocation_id": None, "boot_count": 0}
            retained_blocks.append(entry_record)
            invalid_blocks.append({
                **entry_record,
                "reason": "MALFORMED_BLOCK",
                "detail": f"block {idx} is not an object",
            })
            continue
        inv_id = blk.get("invocation_id")
        boots = blk.get("boots")
        entry_record = {
            "block_index": idx,
            "invocation_id": inv_id,
            "boot_count": len(boots) if isinstance(boots, list) else 0,
        }
        retained_blocks.append(entry_record)
        if not isinstance(inv_id, str) or not inv_id.strip() or inv_id in seen_inv_ids:
            invalid_blocks.append({
                **entry_record,
                "reason": "ABBA_ASSIGNMENT_MISMATCH",
                "detail": f"block {idx} missing or duplicate invocation_id {inv_id!r}",
            })
            continue
        seen_inv_ids.add(inv_id)
        if not isinstance(boots, list) or len(boots) != 4:
            invalid_blocks.append({
                **entry_record,
                "reason": "BLOCK_INCOMPLETE_MISSING_BOOT",
                "detail": f"block {idx} has {entry_record['boot_count']} boots, expected 4 (ABBA)",
            })
            continue
        if any(not isinstance(b, dict) for b in boots):
            invalid_blocks.append({
                **entry_record,
                "reason": "MALFORMED_BLOCK",
                "detail": f"block {idx} contains non-object boot entry",
            })
            continue

        roles = tuple(b.get("role") for b in boots)
        if roles != EXPECTED_ABBA_ORDER:
            invalid_blocks.append({
                **entry_record,
                "reason": "ABBA_ORDER_MISMATCH",
                "detail": f"block {idx} roles {roles!r} != {EXPECTED_ABBA_ORDER!r}",
            })
            continue

        # Check boot identity prefix matches assigned role AND unique boot IDs across blocks!
        mismatch: str | None = None
        block_boot_ids: set[str] = set()
        for pos, b in enumerate(boots):
            bid = b.get("boot_id")
            role = b.get("role")
            expected_prefix = f"{role}-"
            if not isinstance(bid, str) or not bid.strip() or bid in block_boot_ids or bid in seen_boot_ids:
                mismatch = f"duplicate or missing boot_id at pos {pos}"
                break
            block_boot_ids.add(bid)
            if not bid.startswith(expected_prefix) or not bid[len(expected_prefix):].strip():
                mismatch = f"boot_id {bid!r} assigned to role {role!r} at pos {pos}"
                break
            if b.get("invocation_id") != inv_id:
                mismatch = f"boot {bid!r} invocation_id {b.get('invocation_id')!r} != {inv_id!r}"
                break
        if mismatch:
            invalid_blocks.append({
                **entry_record,
                "reason": "ABBA_ASSIGNMENT_MISMATCH",
                "detail": mismatch,
            })
            continue
        seen_boot_ids.update(block_boot_ids)

        # Check randomized lane bundle order is mirrored inside the ABBA quadruple:
        # either identical across all 4 boots or mirrored second half (L, L, rev(L), rev(L)).
        lanes = [b.get("lane_order") for b in boots]
        if any(not isinstance(lo, list) or not lo for lo in lanes):
            invalid_blocks.append({
                **entry_record,
                "reason": "MISSING_LANE_ORDER",
                "detail": f"block {idx} missing lane_order list",
            })
            continue
        if any(
            any(not isinstance(item, str) or not item.strip() for item in lo) or len(set(lo)) != len(lo)
            for lo in lanes
        ):
            invalid_blocks.append({
                **entry_record,
                "reason": "INVALID_LANE_ORDER",
                "detail": f"block {idx} lane_order must contain unique non-empty lane names",
            })
            continue
        same_all = lanes[0] == lanes[1] == lanes[2] == lanes[3]
        mirrored_pair = (
            lanes[0] == lanes[1]
            and lanes[2] == lanes[3]
            and lanes[2] == list(reversed(lanes[0]))
        )
        if not (same_all or mirrored_pair):
            invalid_blocks.append({
                **entry_record,
                "reason": "LANE_MIRROR_MISMATCH",
                "detail": f"block {idx} lane bundle not mirrored across ABBA pair",
            })
            continue

        valid_blocks.append(blk)

    stopping_violation = len(blocks) > predeclared or (
        len(valid_blocks) >= MIN_ABBA_BLOCKS and len(blocks) < predeclared
    )
    has_invalid = len(invalid_blocks) > 0
    if stopping_violation:
        status = "failed"
        code = "STOPPING_RULE_VIOLATION"
    elif has_invalid:
        status = "failed"
        code = invalid_blocks[0]["reason"]
    elif len(valid_blocks) < MIN_ABBA_BLOCKS:
        status = "failed"
        code = "BELOW_SIX_BLOCK_FLOOR"
    else:
        status = "passed"
        code = "OK"

    return {
        "status": status,
        "embedding": "FixtureReadiness",
        "qualifies_product_performance": False,
        "code": code,
        "predeclared_blocks": predeclared,
        "retained_block_count": len(retained_blocks),
        "valid_block_count": len(valid_blocks),
        "invalid_block_count": len(invalid_blocks),
        "invalid_blocks": invalid_blocks,
        "retained_blocks": retained_blocks,
    }


# ---------------------------------------------------------------------------
# `fos-5e0`: Incumbent contract matching & asymmetric durability refusal
# ---------------------------------------------------------------------------

def check_incumbent_contract(pair: dict[str, Any]) -> dict[str, Any]:
    """Verify incumbent/candidate parity strictly BEFORE computing any performance ratio."""
    if not isinstance(pair, dict):
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "MALFORMED_CONTRACT",
            "detail": "incumbent pair must be an object",
            "ratio_computed": False,
            "ratio": None,
        }
    for flag in ("destructive_precondition", "hardware_authorized", "allow_maintenance_self_compare"):
        if flag in pair and type(pair[flag]) is not bool:
            return {
                "status": "failed",
                "embedding": "FixtureReadiness",
                "qualifies_product_performance": False,
                "code": "MALFORMED_CONTRACT",
                "detail": f"flag `{flag}` must be a boolean",
                "ratio_computed": False,
                "ratio": None,
            }

    cand = pair.get("candidate") if isinstance(pair.get("candidate"), dict) else {}
    inc = pair.get("incumbent") if isinstance(pair.get("incumbent"), dict) else {}

    # Destructive storage preconditioning on bare metal requires explicit hardware authorization.
    if pair.get("destructive_precondition") is True and pair.get("hardware_authorized") is not True:
        return {
            "status": "unavailable",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "MISSING_HARDWARE_AUTHORIZATION",
            "ratio_computed": False,
            "ratio": None,
        }

    cand_os = cand.get("os")
    inc_os = inc.get("os")
    if not isinstance(cand_os, str) or not cand_os.strip() or not isinstance(inc_os, str) or not inc_os.strip():
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "MISSING_ENVIRONMENT_METADATA",
            "detail": "missing required field `os`",
            "ratio_computed": False,
            "ratio": None,
        }

    # Self-speedup without live external incumbent is MAINTENANCE, never a comparative win.
    if cand_os.strip().casefold() == inc_os.strip().casefold() and pair.get("allow_maintenance_self_compare") is not True:
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "SELF_SPEEDUP_MAINTENANCE_ONLY",
            "classification": "MAINTENANCE",
            "ratio_computed": False,
            "ratio": None,
        }

    cand_dur = cand.get("durability")
    inc_dur = inc.get("durability")
    if not isinstance(cand_dur, str) or not cand_dur.strip() or not isinstance(inc_dur, str) or not inc_dur.strip():
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "MISSING_ENVIRONMENT_METADATA",
            "detail": "missing required field `durability`",
            "ratio_computed": False,
            "ratio": None,
        }

    # Asymmetric durability MUST be rejected BEFORE computing any ratio (`fos-5e0`)!
    if cand_dur != inc_dur:
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "ASYMMETRIC_DURABILITY",
            "detail": f"candidate durability={cand_dur!r} != incumbent durability={inc_dur!r}",
            "ratio_computed": False,
            "ratio": None,
        }

    # Doctrine C9: a non-durable mode may NEVER be reported as a benchmark result even when matched!
    if _is_non_durable_mode(cand_dur):
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "NON_DURABLE_MODE_FORBIDDEN",
            "detail": f"non-durable durability mode {cand_dur!r} is prohibited as a benchmark result (C9)",
            "ratio_computed": False,
            "ratio": None,
        }

    # Required matched environment metadata (§30.1).
    for field in ("mitigations", "idle_state", "storage_preconditioning", "cache_state"):
        cv = cand.get(field)
        iv = inc.get(field)
        if not isinstance(cv, str) or not cv.strip() or not isinstance(iv, str) or not iv.strip():
            return {
                "status": "failed",
                "embedding": "FixtureReadiness",
                "qualifies_product_performance": False,
                "code": "MISSING_ENVIRONMENT_METADATA",
                "detail": f"missing required field `{field}`",
                "ratio_computed": False,
                "ratio": None,
            }
        if cv != iv:
            return {
                "status": "failed",
                "embedding": "FixtureReadiness",
                "qualifies_product_performance": False,
                "code": "INCUMBENT_ENV_MISMATCH",
                "detail": f"field `{field}` mismatch: cand={cv!r} inc={iv!r}",
                "ratio_computed": False,
                "ratio": None,
            }

    # Wrong or missing output digest disqualifies regardless of speed!
    cand_sha = cand.get("output_sha256")
    inc_sha = inc.get("output_sha256")
    if not isinstance(cand_sha, str) or not cand_sha.strip() or not isinstance(inc_sha, str) or not inc_sha.strip():
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "MISSING_ENVIRONMENT_METADATA",
            "detail": "missing required field `output_sha256`",
            "ratio_computed": False,
            "ratio": None,
        }
    if cand_sha != inc_sha:
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "WRONG_OUTPUT_DISQUALIFIED",
            "ratio_computed": False,
            "ratio": None,
        }

    return {
        "status": "passed",
        "embedding": "FixtureReadiness",
        "qualifies_product_performance": False,
        "code": "CONTRACT_MATCHED",
        "ratio_computed": True,
    }


# ---------------------------------------------------------------------------
# `fos-k5c`: Paired log-ratio intervals, outlier retention, polarity & stopping rule
# ---------------------------------------------------------------------------

def evaluate_paired_series(spec: dict[str, Any]) -> dict[str, Any]:
    """Compute exact geometric mean ratio & 95% Student-t CI on log(cand/inc) across all blocks.

    - Retains ALL blocks (never drops outliers!).
    - Rejects selective reruns exceeding `predeclared_blocks`.
    - Handles both `cost` (lower is better: ratio < 1 -> WIN, ratio > 1 -> LOSS)
      and `rate` (higher is better: ratio > 1 -> WIN, ratio < 1 -> LOSS).
    - Checks variance/stability gate via geometric CV / half-width threshold.
    """
    if not isinstance(spec, dict):
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "MALFORMED_SERIES",
            "detail": "series spec must be an object",
        }
    polarity = spec.get("polarity")
    if polarity not in ("cost", "rate"):
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "INVALID_POLARITY",
        }
    predeclared = spec.get("predeclared_blocks", MIN_ABBA_BLOCKS)
    if type(predeclared) is not int or predeclared <= 0:
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "MALFORMED_SERIES",
            "detail": "predeclared_blocks must be a positive integer",
        }
    pairs = spec.get("block_pairs", [])
    raw_sd = spec.get("max_log_sd", 0.25)
    max_log_sd_opt = _to_finite_float(raw_sd)
    if max_log_sd_opt is None or max_log_sd_opt < 0.0:
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "INVALID_VARIANCE_THRESHOLD",
            "detail": f"max_log_sd must be a finite non-negative number, got {raw_sd!r}",
        }
    max_log_sd = max_log_sd_opt

    if not isinstance(pairs, list) or not pairs:
        return {
            "status": "unavailable",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "EMPTY_SERIES",
        }

    if len(pairs) > predeclared:
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "STOPPING_RULE_VIOLATION",
            "detail": f"observed {len(pairs)} blocks exceeds predeclared stopping rule {predeclared}",
            "retained_samples": len(pairs),
        }

    log_ratios: list[float] = []
    for idx, row in enumerate(pairs):
        if not isinstance(row, dict):
            return {
                "status": "failed",
                "embedding": "FixtureReadiness",
                "qualifies_product_performance": False,
                "code": "NON_POSITIVE_SAMPLE",
                "detail": f"block {idx} is not an object",
            }
        raw_inc = row.get("incumbent")
        raw_cand = row.get("candidate")
        if type(raw_inc) not in (int, float) or type(raw_cand) not in (int, float):
            return {
                "status": "failed",
                "embedding": "FixtureReadiness",
                "qualifies_product_performance": False,
                "code": "NON_POSITIVE_SAMPLE",
                "detail": f"block {idx} has non-numeric measurement",
            }
        inc = _to_finite_float(raw_inc)
        cand = _to_finite_float(raw_cand)
        if inc is None or cand is None or inc <= 0.0 or cand <= 0.0:
            return {
                "status": "failed",
                "embedding": "FixtureReadiness",
                "qualifies_product_performance": False,
                "code": "NON_POSITIVE_SAMPLE",
                "detail": f"block {idx} has non-finite or non-positive measurement",
            }
        log_r = math.log(cand) - math.log(inc)
        log_ratios.append(log_r)

    n = len(log_ratios)
    if n >= MIN_ABBA_BLOCKS and n < predeclared:
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": "STOPPING_RULE_VIOLATION",
            "detail": f"observed {n} blocks stopped early before predeclared stopping rule {predeclared}",
            "retained_samples": n,
        }
    mean_log = sum(log_ratios) / n
    if n > 1:
        var_log = sum((x - mean_log) ** 2 for x in log_ratios) / (n - 1)
        sd_log = math.sqrt(var_log) if math.isfinite(var_log) and var_log >= 0.0 else float("inf")
        se_log = sd_log / math.sqrt(n)
        t_val = t_critical_95(n - 1)
        lo_log = mean_log - t_val * se_log
        hi_log = mean_log + t_val * se_log
    else:
        sd_log = 0.0
        lo_log = mean_log
        hi_log = mean_log

    def _safe_exp(val: float) -> float | None:
        if not math.isfinite(val):
            return None
        try:
            out = math.exp(val)
        except OverflowError:
            return None
        return out if math.isfinite(out) else None

    geom_mean = _safe_exp(mean_log)
    ci_low = _safe_exp(lo_log)
    ci_high = _safe_exp(hi_log)
    descriptive_only = n < MIN_ABBA_BLOCKS
    variance_failed = (not math.isfinite(sd_log)) or (sd_log > max_log_sd)
    numeric_overflow = geom_mean is None or ci_low is None or ci_high is None

    if variance_failed:
        verdict = "VARIANCE_GATE_FAILED"
    elif numeric_overflow:
        verdict = "NUMERIC_OVERFLOW"
    elif descriptive_only:
        verdict = "DESCRIPTIVE_ONLY"
    elif polarity == "cost":
        if ci_high < 1.0:
            verdict = "WIN"
        elif ci_low > 1.0:
            verdict = "LOSS"
        else:
            verdict = "INCONCLUSIVE"
    else:
        if ci_low > 1.0:
            verdict = "WIN"
        elif ci_high < 1.0:
            verdict = "LOSS"
        else:
            verdict = "INCONCLUSIVE"

    return {
        "status": "failed" if (variance_failed or numeric_overflow) else "passed",
        "embedding": "FixtureReadiness",
        "qualifies_product_performance": False,
        "polarity": polarity,
        "predeclared_blocks": predeclared,
        "retained_samples": n,
        "dropped_outliers": 0,
        "descriptive_only": descriptive_only,
        "geom_mean_ratio": round(geom_mean, 6) if geom_mean is not None else None,
        "ci_95_low": round(ci_low, 6) if ci_low is not None else None,
        "ci_95_high": round(ci_high, 6) if ci_high is not None else None,
        "log_sd": round(sd_log, 6) if math.isfinite(sd_log) else None,
        "variance_failed": variance_failed,
        "verdict": verdict,
    }


# ---------------------------------------------------------------------------
# `fos-ld3`: Scaling-cell failures & ledger honesty enforcement
# ---------------------------------------------------------------------------

def evaluate_scaling_and_ledger(report: dict[str, Any]) -> dict[str, Any]:
    """Validate scaling cells and ledger claims.

    - Any failed cell (e.g. high-core-count 128-core cell) MUST be preserved in the ledger
      and MUST withhold BOTH scaling and magnitude claims (`fos-ld3`).
    - Any measured claim without a matching ledger row fails (`MISSING_LEDGER_ROW`).
    - Any `[TARGET]` row presented as a measured result fails (`TARGET_NOT_MEASUREMENT`).
    """
    def malformed(code: str, detail: str) -> dict[str, Any]:
        return {
            "status": "failed",
            "embedding": "FixtureReadiness",
            "qualifies_product_performance": False,
            "code": code,
            "detail": detail,
            "preserved_cells": [],
            "failed_cells": [],
            "scaling_claim_withheld": True,
            "magnitude_claim_withheld": True,
            "ledger_violations": [f"{code}:{detail}"],
        }

    if not isinstance(report, dict):
        return malformed("MALFORMED_LEDGER_REPORT", "report root must be an object")

    cells = report.get("scaling_cells")
    ledger_rows = report.get("ledger_rows", [])
    claims = report.get("claims", [])
    if not isinstance(cells, list) or not cells:
        return malformed("EMPTY_SCALING_CELLS", "scaling_cells must be a non-empty list")
    if not isinstance(ledger_rows, list) or not isinstance(claims, list):
        return malformed("MALFORMED_LEDGER_REPORT", "ledger_rows and claims must be lists")

    preserved_cells: list[dict[str, Any]] = []
    failed_cores: list[int] = []
    seen_cores: set[int] = set()
    for idx, cell in enumerate(cells):
        if not isinstance(cell, dict):
            return malformed("MALFORMED_SCALING_CELL", f"cell {idx} is not an object")
        cores = cell.get("cores")
        if type(cores) is not int or cores <= 0:
            return malformed("MALFORMED_SCALING_CELL", f"cell {idx} cores must be a positive integer")
        if cores in seen_cores:
            return malformed("DUPLICATE_SCALING_CELL", f"duplicate scaling cell for cores={cores}")
        seen_cores.add(cores)
        cell_status = cell.get("status")
        if cell_status not in ("passed", "failed", "did-not-run"):
            return malformed("MALFORMED_SCALING_CELL", f"cell {cores} has invalid status {cell_status!r}")
        ratio = cell.get("ratio")
        if cell_status == "passed":
            ratio_f = _to_finite_float(ratio)
            if ratio_f is None or ratio_f <= 0.0:
                return malformed("MALFORMED_SCALING_CELL", f"passed cell {cores} must have a finite positive ratio")
        elif ratio is not None:
            ratio_f = _to_finite_float(ratio)
            if ratio_f is None or ratio_f <= 0.0:
                return malformed("MALFORMED_SCALING_CELL", f"non-passed cell {cores} ratio must be null or finite positive")
        preserved_cells.append({
            "cores": cores,
            "status": cell_status,
            "reason": cell.get("reason"),
            "ratio": ratio,
        })
        if cell_status != "passed":
            failed_cores.append(cores)

    scaling_withheld = len(failed_cores) > 0
    magnitude_withheld = len(failed_cores) > 0

    ledger_by_id: dict[str, dict[str, Any]] = {}
    ledger_violations: list[str] = []
    for idx, row in enumerate(ledger_rows):
        if not isinstance(row, dict):
            ledger_violations.append(f"MALFORMED_LEDGER_ROW:index={idx}")
            continue
        rid = row.get("id")
        if not isinstance(rid, str) or not rid.strip():
            ledger_violations.append(f"MALFORMED_LEDGER_ROW:index={idx}")
            continue
        if rid in ledger_by_id:
            ledger_violations.append(f"DUPLICATE_LEDGER_ROW:{rid}")
            continue
        ledger_by_id[rid] = row

    for idx, claim in enumerate(claims):
        if not isinstance(claim, dict):
            ledger_violations.append(f"MALFORMED_CLAIM:index={idx}")
            continue
        cid = claim.get("ledger_id")
        if not isinstance(cid, str) or not cid.strip():
            ledger_violations.append(f"MALFORMED_CLAIM:index={idx}")
            continue
        if "presented_as_measurement" in claim and type(claim["presented_as_measurement"]) is not bool:
            ledger_violations.append(f"MALFORMED_CLAIM:{cid}")
            continue
        if cid not in ledger_by_id:
            ledger_violations.append(f"MISSING_LEDGER_ROW:{cid}")
            continue
        row = ledger_by_id[cid]
        if claim.get("presented_as_measurement") is True:
            tag = row.get("tag")
            if tag == "[TARGET]":
                ledger_violations.append(f"TARGET_NOT_MEASUREMENT:{cid}")
            elif tag != "[MEASURED]":
                ledger_violations.append(f"UNMEASURED_LEDGER_ROW:{cid}")

    if ledger_violations:
        status = "failed"
        code = ledger_violations[0].split(":", 1)[0]
    elif failed_cores:
        status = "failed"
        code = "SCALING_CELL_FAILED_CLAIMS_WITHHELD"
    else:
        status = "passed"
        code = "LEDGER_VERIFIED"

    return {
        "status": status,
        "embedding": "FixtureReadiness",
        "qualifies_product_performance": False,
        "code": code,
        "preserved_cells": preserved_cells,
        "failed_cells": failed_cores,
        "scaling_claim_withheld": scaling_withheld or bool(ledger_violations),
        "magnitude_claim_withheld": magnitude_withheld or bool(ledger_violations),
        "ledger_violations": ledger_violations,
    }


# ---------------------------------------------------------------------------
# Built-in deterministic fixtures + CLI
# ---------------------------------------------------------------------------

def make_valid_abba_bundle(blocks: int = 6) -> dict[str, Any]:
    out = []
    lane_orders = [
        ["PL-syscall", "PL-ipc", "PL-sched", "PL-vm", "PL-boot"],
        ["PL-vm", "PL-boot", "PL-syscall", "PL-ipc", "PL-sched"],
        ["PL-ipc", "PL-sched", "PL-vm", "PL-boot", "PL-syscall"],
        ["PL-boot", "PL-syscall", "PL-vm", "PL-ipc", "PL-sched"],
        ["PL-sched", "PL-vm", "PL-ipc", "PL-boot", "PL-syscall"],
        ["PL-syscall", "PL-vm", "PL-boot", "PL-sched", "PL-ipc"],
    ]
    for i in range(blocks):
        inv = f"inv-{i:02d}"
        lo = lane_orders[i % len(lane_orders)]
        boots = [
            {"role": "incumbent", "boot_id": f"incumbent-{i}-a1", "invocation_id": inv, "lane_order": lo},
            {"role": "candidate", "boot_id": f"candidate-{i}-b1", "invocation_id": inv, "lane_order": lo},
            {"role": "candidate", "boot_id": f"candidate-{i}-b2", "invocation_id": inv, "lane_order": lo},
            {"role": "incumbent", "boot_id": f"incumbent-{i}-a2", "invocation_id": inv, "lane_order": lo},
        ]
        out.append({"invocation_id": inv, "boots": boots})
    return {
        "predeclared_blocks": blocks,
        "instrumentation_valid": True,
        "blocks": out,
    }


def make_valid_incumbent_pair() -> dict[str, Any]:
    common = {
        "durability": "fsync-durable",
        "mitigations": "spectre_v2=retpoline",
        "idle_state": "C1-disabled",
        "storage_preconditioning": "fixed-fill-4g-steady",
        "cache_state": "cold-washed",
        "output_sha256": "a" * 64,
    }
    return {
        "candidate": {"os": "frankenos", **common},
        "incumbent": {"os": "linux-6.12", **common},
    }


def run_cli_case(group: str, case: str) -> tuple[int, dict[str, Any]]:
    if group == "abba":
        bundle = make_valid_abba_bundle(6)
        if case == "valid":
            res = validate_abba_blocks(bundle)
            return (0 if res["status"] == "passed" else 1), res
        if case == "swapped-boot-id":
            # Swap boot_id between pos 0 (incumbent) and pos 1 (candidate) in block 2!
            b0 = bundle["blocks"][2]["boots"][0]
            b1 = bundle["blocks"][2]["boots"][1]
            b0["boot_id"], b1["boot_id"] = b1["boot_id"], b0["boot_id"]
            res = validate_abba_blocks(bundle)
            return (1 if res["status"] == "failed" else 0), res
        if case == "missing-boot":
            bundle["blocks"][4]["boots"].pop()
            res = validate_abba_blocks(bundle)
            return (1 if res["status"] == "failed" else 0), res
        if case == "invalid-instrumentation":
            bundle["instrumentation_valid"] = False
            res = validate_abba_blocks(bundle)
            return (2 if res["status"] == "unavailable" else 0), res

    if group == "incumbent":
        pair = make_valid_incumbent_pair()
        if case == "valid":
            res = check_incumbent_contract(pair)
            return (0 if res["status"] == "passed" else 1), res
        if case == "asymmetric-durability":
            pair["incumbent"]["durability"] = "buffered-volatile"
            res = check_incumbent_contract(pair)
            return (1 if res["status"] == "failed" else 0), res
        if case == "wrong-output":
            pair["candidate"]["output_sha256"] = "b" * 64
            res = check_incumbent_contract(pair)
            return (1 if res["status"] == "failed" else 0), res
        if case == "missing-hw-auth":
            pair["destructive_precondition"] = True
            pair["hardware_authorized"] = False
            res = check_incumbent_contract(pair)
            return (2 if res["status"] == "unavailable" else 0), res

    if group == "interval":
        # Known ratio series with ONE outlier (blocks 0..4 ~ 0.80, block 5 outlier = 0.95).
        outlier_pairs = [
            {"incumbent": 100.0, "candidate": 80.0},
            {"incumbent": 100.0, "candidate": 81.0},
            {"incumbent": 100.0, "candidate": 79.0},
            {"incumbent": 100.0, "candidate": 80.0},
            {"incumbent": 100.0, "candidate": 80.0},
            {"incumbent": 100.0, "candidate": 95.0},
        ]
        if case == "outlier-cost":
            res = evaluate_paired_series({
                "polarity": "cost",
                "predeclared_blocks": 6,
                "block_pairs": outlier_pairs,
                "max_log_sd": 0.25,
            })
            return (0 if res["status"] == "passed" else 1), res
        if case == "polarity-rate-vs-cost":
            # Ratio 1.20 across 6 blocks: WIN for rate, LOSS for cost!
            pairs = [{"incumbent": 100.0, "candidate": 120.0} for _ in range(6)]
            cost = evaluate_paired_series({"polarity": "cost", "predeclared_blocks": 6, "block_pairs": pairs})
            rate = evaluate_paired_series({"polarity": "rate", "predeclared_blocks": 6, "block_pairs": pairs})
            ok = cost["verdict"] == "LOSS" and rate["verdict"] == "WIN"
            return (0 if ok else 1), {
                "status": "passed" if ok else "failed",
                "embedding": "FixtureReadiness",
                "qualifies_product_performance": False,
                "cost_verdict": cost["verdict"],
                "rate_verdict": rate["verdict"],
                "ratio": cost["geom_mean_ratio"],
            }
        if case == "stopping-rule-violation":
            extra = [*outlier_pairs, {"incumbent": 100.0, "candidate": 79.0}]
            res = evaluate_paired_series({
                "polarity": "cost",
                "predeclared_blocks": 6,
                "block_pairs": extra,
            })
            return (1 if res["status"] == "failed" else 0), res
        if case == "variable-fails-stability":
            noisy = [
                {"incumbent": 100.0, "candidate": 50.0},
                {"incumbent": 100.0, "candidate": 160.0},
                {"incumbent": 100.0, "candidate": 45.0},
                {"incumbent": 100.0, "candidate": 170.0},
                {"incumbent": 100.0, "candidate": 55.0},
                {"incumbent": 100.0, "candidate": 150.0},
            ]
            res = evaluate_paired_series({
                "polarity": "cost",
                "predeclared_blocks": 6,
                "block_pairs": noisy,
                "max_log_sd": 0.25,
            })
            return (1 if res["status"] == "failed" else 0), res

    if group == "ledger":
        if case == "failed-high-core-cell":
            res = evaluate_scaling_and_ledger({
                "scaling_cells": [
                    {"cores": 1, "status": "passed", "ratio": 0.85},
                    {"cores": 8, "status": "passed", "ratio": 0.86},
                    {"cores": 32, "status": "passed", "ratio": 0.88},
                    {"cores": 128, "status": "failed", "reason": "lock_contention_timeout", "ratio": None},
                ],
                "ledger_rows": [],
                "claims": [],
            })
            return (1 if res["status"] == "failed" else 0), res
        if case == "target-as-measurement":
            res = evaluate_scaling_and_ledger({
                "scaling_cells": [{"cores": 1, "status": "passed", "ratio": 0.9}],
                "ledger_rows": [{"id": "PL-syscall-target", "tag": "[TARGET]", "value": 100}],
                "claims": [{"ledger_id": "PL-syscall-target", "presented_as_measurement": True}],
            })
            return (1 if res["status"] == "failed" else 0), res
        if case == "missing-ledger-row":
            res = evaluate_scaling_and_ledger({
                "scaling_cells": [{"cores": 1, "status": "passed", "ratio": 0.9}],
                "ledger_rows": [],
                "claims": [{"ledger_id": "PL-ipc-unregistered", "presented_as_measurement": True}],
            })
            return (1 if res["status"] == "failed" else 0), res

    return 2, {"status": "unavailable", "code": "UNKNOWN_CASE", "group": group, "case": case}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.08 G1 readiness checker")
    parser.add_argument("group", choices=("abba", "incumbent", "interval", "ledger"))
    parser.add_argument("--case", required=True)
    args = parser.parse_args(argv)
    code, payload = run_cli_case(args.group, args.case)
    print(json.dumps(payload, sort_keys=True, allow_nan=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
