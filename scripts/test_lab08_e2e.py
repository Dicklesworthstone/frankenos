#!/usr/bin/env python3
"""LAB.08 G1 readiness integrated fixture verifier (`fos-hob` / `fos-m0aj9`).

Joins all four LAB.08 G1 readiness work units on independent fixtures (supplying zero
product performance credit; `"qualifies_product_performance": false`):
  - `fos-pku`: Paired ABBA block order, boot-identity swap detection retaining invalid blocks,
               missing-boot block invalidation, mirrored lane bundles, and exit-2 invalid
               instrumentation.
  - `fos-5e0`: Incumbent contract matching, asymmetric durability refusal BEFORE computing any
               ratio, wrong-output disqualification, self-speedup maintenance classification, and
               exit-2 missing hardware authorization for destructive preconditioning.
  - `fos-k5c`: Known ratio series with one outlier retaining all blocks & matching hand-worked
               log-ratio Student-t 95% CI, cost vs rate opposite-verdict polarity controls, flat
               loss retention, variance/stability failure retaining all samples, and stopping-rule
               refusal on selective extra blocks.
  - `fos-ld3`: Failed high-core-count (128-core) cell preserved while withholding scaling and
               magnitude claims, unregistered ledger claim refusal, and `[TARGET]` presented as
               measurement refusal.

Prerequisites:
  - Python 3.11+ (stdlib only)

Invocation:
  python3 -IB scripts/test_lab08_e2e.py --unit -v
  python3 -IB scripts/test_lab08_e2e.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab08 as lab08  # noqa: E402
from lab_cases import check_fields, reconcile  # noqa: E402
from oracle_readiness import Invalid, Unavailable, decode, digest  # noqa: E402

CHECKER_SCRIPT = ROOT / "scripts" / "check_lab08.py"

CASES = (
    "fos-pku-valid-6-block-abba-and-mirrored-lanes",
    "fos-pku-swapped-boot-id-detected-and-block-retained",
    "fos-pku-missing-boot-invalidates-and-retains-block",
    "fos-pku-invalid-instrumentation-did-not-run-exit-2",
    "fos-5e0-matched-incumbent-contract-passes",
    "fos-5e0-asymmetric-durability-rejected-before-ratio",
    "fos-5e0-wrong-output-disqualified",
    "fos-5e0-missing-hw-auth-did-not-run-exit-2",
    "fos-k5c-outlier-series-retained-matches-hand-ci",
    "fos-k5c-cost-vs-rate-opposite-verdicts-same-ratio",
    "fos-k5c-stopping-rule-rejects-selective-rerun",
    "fos-k5c-variable-series-fails-stability-retains-all",
    "fos-ld3-failed-high-core-cell-preserved-claims-withheld",
    "fos-ld3-target-as-measurement-and-missing-ledger-rejected",
)


def hand_computed_outlier_ci() -> tuple[float, float, float]:
    """Independent hand calculation of geometric mean & 95% Student-t CI for the 6-block outlier series."""
    ratios = [0.80, 0.81, 0.79, 0.80, 0.80, 0.95]
    logs = [math.log(r) for r in ratios]
    mean = sum(logs) / 6.0
    sd = math.sqrt(sum((x - mean) ** 2 for x in logs) / 5.0)
    t_5 = 2.5706
    half = t_5 * (sd / math.sqrt(6.0))
    return (
        round(math.exp(mean), 6),
        round(math.exp(mean - half), 6),
        round(math.exp(mean + half), 6),
    )


class Lab08UnitTests(unittest.TestCase):
    def test_fos_pku_swapped_boot_and_six_block_floor(self) -> None:
        short = lab08.make_valid_abba_bundle(5)
        r_short = lab08.validate_abba_blocks(short)
        self.assertEqual(r_short["status"], "failed")
        self.assertEqual(r_short["code"], "BELOW_SIX_BLOCK_FLOOR")
        self.assertEqual(r_short["retained_block_count"], 5)

        swapped = lab08.make_valid_abba_bundle(6)
        b0, b1 = swapped["blocks"][1]["boots"][0], swapped["blocks"][1]["boots"][1]
        b0["boot_id"], b1["boot_id"] = b1["boot_id"], b0["boot_id"]
        r_swap = lab08.validate_abba_blocks(swapped)
        self.assertEqual(r_swap["status"], "failed")
        self.assertEqual(r_swap["code"], "ABBA_ASSIGNMENT_MISMATCH")
        self.assertEqual(r_swap["retained_block_count"], 6)
        self.assertEqual(r_swap["invalid_block_count"], 1)

    def test_fos_5e0_asymmetric_durability_and_self_speedup(self) -> None:
        pair = lab08.make_valid_incumbent_pair()
        pair["incumbent"]["durability"] = "buffered-volatile"
        res = lab08.check_incumbent_contract(pair)
        self.assertEqual(res["status"], "failed")
        self.assertEqual(res["code"], "ASYMMETRIC_DURABILITY")
        self.assertFalse(res["ratio_computed"])
        self.assertIsNone(res["ratio"])

        # Doctrine C9: matched non-durable modes must STILL be rejected before computing any ratio!
        for bad_mode in ("buffered-volatile", "non-durable", "no-fsync", "none", "disabled"):
            with self.subTest(bad_mode=bad_mode):
                non_dur = lab08.make_valid_incumbent_pair()
                non_dur["candidate"]["durability"] = bad_mode
                non_dur["incumbent"]["durability"] = bad_mode
                r_nd = lab08.check_incumbent_contract(non_dur)
                self.assertEqual((r_nd["status"], r_nd["code"]), ("failed", "NON_DURABLE_MODE_FORBIDDEN"))
                self.assertFalse(r_nd["ratio_computed"])
                self.assertIsNone(r_nd["ratio"])

        same_os = lab08.make_valid_incumbent_pair()
        same_os["incumbent"]["os"] = "frankenos"
        r_self = lab08.check_incumbent_contract(same_os)
        self.assertEqual(r_self["status"], "failed")
        self.assertEqual(r_self["classification"], "MAINTENANCE")
        self.assertFalse(r_self["ratio_computed"])

        # Non-bool strings like "false" must never bypass hardware authorization or self-compare checks.
        str_hw = lab08.make_valid_incumbent_pair()
        str_hw["destructive_precondition"] = True
        str_hw["hardware_authorized"] = "false"
        self.assertEqual((lab08.check_incumbent_contract(str_hw)["status"], lab08.check_incumbent_contract(str_hw)["code"]), ("failed", "MALFORMED_CONTRACT"))

        str_self = lab08.make_valid_incumbent_pair()
        str_self["incumbent"]["os"] = "frankenos"
        str_self["allow_maintenance_self_compare"] = "false"
        self.assertEqual((lab08.check_incumbent_contract(str_self)["status"], lab08.check_incumbent_contract(str_self)["code"]), ("failed", "MALFORMED_CONTRACT"))

    def test_fos_k5c_hand_ci_outlier_polarity_and_flat_loss(self) -> None:
        gm, lo, hi = hand_computed_outlier_ci()
        code, obs = lab08.run_cli_case("interval", "outlier-cost")
        self.assertEqual(code, 0)
        self.assertEqual(obs["retained_samples"], 6)
        self.assertEqual(obs["dropped_outliers"], 0)
        self.assertEqual(obs["geom_mean_ratio"], gm)
        self.assertEqual(obs["ci_95_low"], lo)
        self.assertEqual(obs["ci_95_high"], hi)
        self.assertEqual(obs["verdict"], "WIN")

        # Flat injected loss (+15% slower on cost metric) is retained as LOSS.
        flat_loss = lab08.evaluate_paired_series({
            "polarity": "cost",
            "predeclared_blocks": 6,
            "block_pairs": [{"incumbent": 100.0, "candidate": 115.0} for _ in range(6)],
        })
        self.assertEqual(flat_loss["verdict"], "LOSS")
        self.assertEqual(flat_loss["retained_samples"], 6)

        # Small sample (< 6 blocks) is descriptive only.
        small = lab08.evaluate_paired_series({
            "polarity": "cost",
            "predeclared_blocks": 4,
            "block_pairs": [{"incumbent": 100.0, "candidate": 80.0} for _ in range(4)],
        })
        self.assertTrue(small["descriptive_only"])
        self.assertEqual(small["verdict"], "DESCRIPTIVE_ONLY")

        # Student-t critical values must decrease strictly across df=1..20 (no df=16 jump above df=15).
        for df in range(1, 20):
            self.assertGreater(lab08.t_critical_95(df), lab08.t_critical_95(df + 1))

        # Early stopping (6 observed < 8 predeclared) fails the stopping rule.
        early = lab08.evaluate_paired_series({
            "polarity": "cost",
            "predeclared_blocks": 8,
            "block_pairs": [{"incumbent": 100.0, "candidate": 80.0} for _ in range(6)],
        })
        self.assertEqual((early["status"], early["code"]), ("failed", "STOPPING_RULE_VIOLATION"))

    def test_fos_ld3_failed_cell_and_ledger_honesty(self) -> None:
        code, obs = lab08.run_cli_case("ledger", "failed-high-core-cell")
        self.assertEqual(code, 1)
        self.assertEqual(obs["failed_cells"], [128])
        self.assertEqual(len(obs["preserved_cells"]), 4)
        self.assertTrue(obs["scaling_claim_withheld"])
        self.assertTrue(obs["magnitude_claim_withheld"])

        c_t, obs_t = lab08.run_cli_case("ledger", "target-as-measurement")
        self.assertEqual(c_t, 1)
        self.assertEqual(obs_t["code"], "TARGET_NOT_MEASUREMENT")

        c_m, obs_m = lab08.run_cli_case("ledger", "missing-ledger-row")
        self.assertEqual(c_m, 1)
        self.assertEqual(obs_m["code"], "MISSING_LEDGER_ROW")

        # Empty scaling table, bool cores, duplicate cores, and duplicate ledger IDs shadowing [TARGET] fail closed.
        self.assertEqual(
            lab08.evaluate_scaling_and_ledger({"scaling_cells": [], "ledger_rows": [], "claims": []})["code"],
            "EMPTY_SCALING_CELLS",
        )
        self.assertEqual(
            lab08.evaluate_scaling_and_ledger({
                "scaling_cells": [{"cores": True, "status": "passed", "ratio": 0.9}],
                "ledger_rows": [],
                "claims": [],
            })["code"],
            "MALFORMED_SCALING_CELL",
        )
        self.assertEqual(
            lab08.evaluate_scaling_and_ledger({
                "scaling_cells": [
                    {"cores": 8, "status": "passed", "ratio": 0.9},
                    {"cores": 8, "status": "passed", "ratio": 0.85},
                ],
                "ledger_rows": [],
                "claims": [],
            })["code"],
            "DUPLICATE_SCALING_CELL",
        )
        dup_shadow = lab08.evaluate_scaling_and_ledger({
            "scaling_cells": [{"cores": 1, "status": "passed", "ratio": 0.9}],
            "ledger_rows": [
                {"id": "PL-syscall", "tag": "[TARGET]", "value": 100},
                {"id": "PL-syscall", "tag": "[MEASURED]", "value": 100},
            ],
            "claims": [{"ledger_id": "PL-syscall", "presented_as_measurement": True}],
        })
        self.assertEqual((dup_shadow["status"], dup_shadow["code"]), ("failed", "DUPLICATE_LEDGER_ROW"))
        bad_claim_flag = lab08.evaluate_scaling_and_ledger({
            "scaling_cells": [{"cores": 1, "status": "passed", "ratio": 0.9}],
            "ledger_rows": [{"id": "PL-syscall", "tag": "[TARGET]", "value": 100}],
            "claims": [{"ledger_id": "PL-syscall", "presented_as_measurement": "false"}],
        })
        self.assertEqual((bad_claim_flag["status"], bad_claim_flag["code"]), ("failed", "MALFORMED_CLAIM"))

    def test_nan_and_unmirrored_lanes_rejected(self) -> None:
        bad_nan = lab08.evaluate_paired_series({
            "polarity": "cost",
            "predeclared_blocks": 6,
            "block_pairs": [{"incumbent": float("nan"), "candidate": 80.0}],
        })
        self.assertEqual(bad_nan["status"], "failed")
        self.assertEqual(bad_nan["code"], "NON_POSITIVE_SAMPLE")

        unmirrored = lab08.make_valid_abba_bundle(6)
        unmirrored["blocks"][0]["boots"][1]["lane_order"] = ["PL-boot", "PL-vm"]
        res = lab08.validate_abba_blocks(unmirrored)
        self.assertEqual(res["status"], "failed")
        self.assertEqual(res["code"], "LANE_MIRROR_MISMATCH")
        self.assertEqual(res["retained_block_count"], 6)

        # Duplicate block / replayed invocation_id across blocks must fail closed.
        replayed = lab08.make_valid_abba_bundle(6)
        replayed["blocks"][1] = dict(replayed["blocks"][0])
        r_rep = lab08.validate_abba_blocks(replayed)
        self.assertEqual(r_rep["status"], "failed")
        self.assertEqual(r_rep["code"], "ABBA_ASSIGNMENT_MISMATCH")

        # Missing durability or output_sha256 on both sides must not match None == None.
        missing_dur = lab08.make_valid_incumbent_pair()
        missing_dur["candidate"].pop("durability")
        missing_dur["incumbent"].pop("durability")
        self.assertEqual(lab08.check_incumbent_contract(missing_dur)["code"], "MISSING_ENVIRONMENT_METADATA")
        missing_sha = lab08.make_valid_incumbent_pair()
        missing_sha["candidate"].pop("output_sha256")
        missing_sha["incumbent"].pop("output_sha256")
        self.assertEqual(lab08.check_incumbent_contract(missing_sha)["code"], "MISSING_ENVIRONMENT_METADATA")

        # NaN max_log_sd must not bypass the variance gate; bool sample must be refused.
        nan_sd = lab08.evaluate_paired_series({
            "polarity": "cost",
            "predeclared_blocks": 6,
            "max_log_sd": float("nan"),
            "block_pairs": [{"incumbent": 100.0, "candidate": 80.0} for _ in range(6)],
        })
        self.assertEqual((nan_sd["status"], nan_sd["code"]), ("failed", "INVALID_VARIANCE_THRESHOLD"))
        bool_sample = lab08.evaluate_paired_series({
            "polarity": "cost",
            "predeclared_blocks": 6,
            "block_pairs": [{"incumbent": True, "candidate": 80.0}],
        })
        self.assertEqual((bool_sample["status"], bool_sample["code"]), ("failed", "NON_POSITIVE_SAMPLE"))

    def test_t_critical_accuracy_above_df20_and_variance_not_hidden_by_descriptive_only(self) -> None:
        # Strict monotonicity across df=1..50 and accurate Student-t at df=21 (~2.0796, not 1.9600).
        for df in range(1, 50):
            self.assertGreater(lab08.t_critical_95(df), lab08.t_critical_95(df + 1))
        self.assertGreater(lab08.t_critical_95(21), 2.079)
        self.assertLess(lab08.t_critical_95(21), 2.081)
        self.assertGreater(lab08.t_critical_95(1000), 1.9599)

        # Construct an n=22 (df=21) cost series that would falsely claim WIN under z=1.9600
        # but is genuinely INCONCLUSIVE under the true Student-t critical value t_21=2.0796.
        d = 0.08
        se = d / math.sqrt(21.0)
        mean_log = -2.02 * se
        pairs = (
            [{"incumbent": 100.0, "candidate": 100.0 * math.exp(mean_log - d)} for _ in range(11)]
            + [{"incumbent": 100.0, "candidate": 100.0 * math.exp(mean_log + d)} for _ in range(11)]
        )
        res = lab08.evaluate_paired_series({
            "polarity": "cost",
            "predeclared_blocks": 22,
            "block_pairs": pairs,
            "max_log_sd": 0.25,
        })
        self.assertEqual(res["status"], "passed")
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertGreater(res["ci_95_high"], 1.0)

        # A noisy n < 6 series must report VARIANCE_GATE_FAILED rather than hiding behind DESCRIPTIVE_ONLY.
        noisy_small = lab08.evaluate_paired_series({
            "polarity": "cost",
            "predeclared_blocks": 4,
            "block_pairs": [
                {"incumbent": 100.0, "candidate": 50.0},
                {"incumbent": 100.0, "candidate": 170.0},
                {"incumbent": 100.0, "candidate": 45.0},
                {"incumbent": 100.0, "candidate": 160.0},
            ],
            "max_log_sd": 0.25,
        })
        self.assertEqual(noisy_small["status"], "failed")
        self.assertTrue(noisy_small["variance_failed"])
        self.assertTrue(noisy_small["descriptive_only"])
        self.assertEqual(noisy_small["verdict"], "VARIANCE_GATE_FAILED")

    def test_unmeasured_ledger_tags_and_duplicate_or_non_string_lane_order_rejected(self) -> None:
        # Claims presented as measurements require an explicit `[MEASURED]` ledger tag (C5/RH-2).
        for bad_tag in (None, "", "TARGET", "[ESTIMATE]", "[PROJECTED]"):
            with self.subTest(bad_tag=bad_tag):
                row: dict[str, Any] = {"id": "PL-syscall-row", "value": 95}
                if bad_tag is not None:
                    row["tag"] = bad_tag
                rep = lab08.evaluate_scaling_and_ledger({
                    "scaling_cells": [{"cores": 1, "status": "passed", "ratio": 0.9}],
                    "ledger_rows": [row],
                    "claims": [{"ledger_id": "PL-syscall-row", "presented_as_measurement": True}],
                })
                self.assertEqual((rep["status"], rep["code"]), ("failed", "UNMEASURED_LEDGER_ROW"))
                self.assertTrue(rep["scaling_claim_withheld"])
                self.assertTrue(rep["magnitude_claim_withheld"])

        ok_rep = lab08.evaluate_scaling_and_ledger({
            "scaling_cells": [{"cores": 1, "status": "passed", "ratio": 0.9}],
            "ledger_rows": [{"id": "PL-syscall-row", "tag": "[MEASURED]", "value": 95}],
            "claims": [{"ledger_id": "PL-syscall-row", "presented_as_measurement": True}],
        })
        self.assertEqual((ok_rep["status"], ok_rep["code"]), ("passed", "LEDGER_VERIFIED"))

        # Duplicate, whitespace, or non-string entries in ABBA lane_order fail closed while retaining blocks.
        for bad_lanes in (["PL-syscall", "PL-syscall"], ["PL-syscall", 123], ["PL-syscall", "  "]):
            with self.subTest(bad_lanes=bad_lanes):
                bundle = lab08.make_valid_abba_bundle(6)
                for b in bundle["blocks"][0]["boots"]:
                    b["lane_order"] = list(bad_lanes)
                res = lab08.validate_abba_blocks(bundle)
                self.assertEqual((res["status"], res["code"]), ("failed", "INVALID_LANE_ORDER"))
                self.assertEqual(res["retained_block_count"], 6)
                self.assertEqual(res["invalid_block_count"], 1)


def run_e2e(events_path: Path | None, tree: str) -> int:
    scratch = Path(tempfile.mkdtemp(prefix="lab08-e2e-", dir=os.getenv("BIG_SCRATCH")))
    run_id = f"lab08-{uuid.uuid4().hex}"
    meta = {
        "run": run_id,
        "tree": tree,
        "runner_sha256": digest(Path(__file__).read_bytes()),
        "checker_sha256": digest(CHECKER_SCRIPT.read_bytes()),
        "target": f"{platform.machine()}-{platform.system()}",
        "embedding": "FixtureReadiness",
        "qualifies_product_performance": False,
    }
    events: list[dict[str, Any]] = []
    gm, lo, hi = hand_computed_outlier_ci()

    def exec_case(
        name: str,
        args: list[str],
        expected_exit: int,
        expected: dict[str, Any],
        validate: Any = None,
        attempt: int = 1,
    ) -> None:
        cmd = [sys.executable, "-IB", str(CHECKER_SCRIPT), *args]
        canary = f"CANARY_LAB08_{uuid.uuid4().hex}"
        t0 = time.monotonic()
        observed: dict[str, Any] = {}
        status, reason, leaked = "did-not-run", None, False
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=30,
                check=False,
                env={**os.environ, "FOS_LAB08_CANARY_TOKEN": canary},
            )
            observed = {"exit": proc.returncode, "stdout_sha256": digest(proc.stdout)}
            leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
            if leaked:
                raise Invalid("canary leaked")
            if proc.returncode != expected_exit:
                raise Invalid(f"unexpected exit {proc.returncode}, expected {expected_exit}")
            payload = decode(proc.stdout)
            if not isinstance(payload, dict):
                raise Invalid("expected JSON object")
            if payload.get("qualifies_product_performance") is not False:
                raise Invalid("readiness fixture must set qualifies_product_performance=false")
            observed["status"] = payload.get("status")
            if validate:
                reason = validate(payload)
            reason = reason or check_fields(expected, payload)
            status = "failed" if reason else "passed"
        except Invalid as exc:
            status, reason = "failed", str(exc)
        except Unavailable as exc:
            reason = str(exc)
        except subprocess.TimeoutExpired as exc:
            out_b = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8", errors="replace")
            err_b = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8", errors="replace")
            leaked = canary.encode() in out_b or canary.encode() in err_b
            status = "failed"
            reason = "canary leaked" if leaked else "checker timed out"
        except OSError:
            reason = "checker unavailable"
        events.append({
            **meta,
            "case": name,
            "attempt": attempt,
            "step": len(events) + 1,
            "status": status,
            "first_divergence": reason,
            "leaked_canary": leaked,
            "expected": {"exit": expected_exit, **expected},
            "observed": observed,
            "fixture": hashlib.sha256(name.encode()).hexdigest(),
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": shlex.join(cmd),
        })

    exec_case(
        "fos-pku-valid-6-block-abba-and-mirrored-lanes",
        ["abba", "--case", "valid"],
        0,
        {"status": "passed", "code": "OK", "valid_block_count": 6, "retained_block_count": 6},
    )
    exec_case(
        "fos-pku-swapped-boot-id-detected-and-block-retained",
        ["abba", "--case", "swapped-boot-id"],
        1,
        {
            "status": "failed",
            "code": "ABBA_ASSIGNMENT_MISMATCH",
            "retained_block_count": 6,
            "invalid_block_count": 1,
        },
    )
    exec_case(
        "fos-pku-missing-boot-invalidates-and-retains-block",
        ["abba", "--case", "missing-boot"],
        1,
        {
            "status": "failed",
            "code": "BLOCK_INCOMPLETE_MISSING_BOOT",
            "retained_block_count": 6,
            "invalid_block_count": 1,
        },
    )
    exec_case(
        "fos-pku-invalid-instrumentation-did-not-run-exit-2",
        ["abba", "--case", "invalid-instrumentation"],
        2,
        {"status": "unavailable", "code": "INVALID_INSTRUMENTATION"},
    )
    exec_case(
        "fos-5e0-matched-incumbent-contract-passes",
        ["incumbent", "--case", "valid"],
        0,
        {"status": "passed", "code": "CONTRACT_MATCHED", "ratio_computed": True},
    )
    exec_case(
        "fos-5e0-asymmetric-durability-rejected-before-ratio",
        ["incumbent", "--case", "asymmetric-durability"],
        1,
        {
            "status": "failed",
            "code": "ASYMMETRIC_DURABILITY",
            "ratio_computed": False,
            "ratio": None,
        },
    )
    exec_case(
        "fos-5e0-wrong-output-disqualified",
        ["incumbent", "--case", "wrong-output"],
        1,
        {"status": "failed", "code": "WRONG_OUTPUT_DISQUALIFIED", "ratio_computed": False},
    )
    exec_case(
        "fos-5e0-missing-hw-auth-did-not-run-exit-2",
        ["incumbent", "--case", "missing-hw-auth"],
        2,
        {"status": "unavailable", "code": "MISSING_HARDWARE_AUTHORIZATION", "ratio_computed": False},
    )
    exec_case(
        "fos-k5c-outlier-series-retained-matches-hand-ci",
        ["interval", "--case", "outlier-cost"],
        0,
        {
            "status": "passed",
            "retained_samples": 6,
            "dropped_outliers": 0,
            "geom_mean_ratio": gm,
            "ci_95_low": lo,
            "ci_95_high": hi,
            "verdict": "WIN",
        },
    )
    exec_case(
        "fos-k5c-cost-vs-rate-opposite-verdicts-same-ratio",
        ["interval", "--case", "polarity-rate-vs-cost"],
        0,
        {"status": "passed", "cost_verdict": "LOSS", "rate_verdict": "WIN"},
    )
    exec_case(
        "fos-k5c-stopping-rule-rejects-selective-rerun",
        ["interval", "--case", "stopping-rule-violation"],
        1,
        {"status": "failed", "code": "STOPPING_RULE_VIOLATION", "retained_samples": 7},
    )
    exec_case(
        "fos-k5c-variable-series-fails-stability-retains-all",
        ["interval", "--case", "variable-fails-stability"],
        1,
        {
            "status": "failed",
            "verdict": "VARIANCE_GATE_FAILED",
            "retained_samples": 6,
            "dropped_outliers": 0,
        },
    )
    exec_case(
        "fos-ld3-failed-high-core-cell-preserved-claims-withheld",
        ["ledger", "--case", "failed-high-core-cell"],
        1,
        {
            "status": "failed",
            "code": "SCALING_CELL_FAILED_CLAIMS_WITHHELD",
            "failed_cells": [128],
            "scaling_claim_withheld": True,
            "magnitude_claim_withheld": True,
        },
        lambda p: None if len(p.get("preserved_cells", [])) == 4 else "failed cell not preserved",
    )
    # Run both target-as-measurement and missing-ledger-row inside the 14th case.
    def check_missing_ledger_too(_p: dict[str, Any]) -> str | None:
        c2, o2 = lab08.run_cli_case("ledger", "missing-ledger-row")
        if c2 != 1 or o2.get("code") != "MISSING_LEDGER_ROW":
            return f"missing-ledger-row check failed: code={c2} obs={o2!r}"
        return None

    exec_case(
        "fos-ld3-target-as-measurement-and-missing-ledger-rejected",
        ["ledger", "--case", "target-as-measurement"],
        1,
        {"status": "failed", "code": "TARGET_NOT_MEASUREMENT"},
        check_missing_ledger_too,
    )

    code, summary = reconcile(CASES, events)
    out_path = events_path or (scratch / "events.jsonl")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("x", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")
    print(json.dumps({**meta, "events_path": str(out_path), **summary}, sort_keys=True, indent=2))
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.08 G1 readiness E2E + unit harness")
    parser.add_argument("--unit", action="store_true", help="Run unittest controls only")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    parser.add_argument("--events", type=Path, help="New JSONL file path for redacted events")
    parser.add_argument("--tree", default=os.getenv("FOS_SOURCE_TREE", "unbound"))
    args = parser.parse_args(argv)
    if not re.fullmatch(r"unbound|[0-9a-f]{40}|[0-9a-f]{64}", args.tree):
        parser.error("expected full tree ID or unbound")
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab08UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    return run_e2e(args.events, args.tree)


if __name__ == "__main__":
    sys.exit(main())
