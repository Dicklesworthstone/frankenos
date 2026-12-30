#!/usr/bin/env python3
"""LAB.07 G1 readiness (`fos-lceot` / `fos-rg1o`) unit + integrated E2E harness.

Exercises `fos-9ydw` and `fos-fbo0` across 11 frozen cases via fresh-process
invocations of `scripts/check_lab07.py` backed by the published pass-list
registry `registries/conformance_tier0_x86_64.toml` and `registries/linux_abi.toml`.
Verifies:
  - exact tree, run, attempt (1 & 2), case, and ordered step JSONL event logging
  - frozen case reconciliation (rejecting missing, duplicate, foreign, or
    mixed-attempt events)
  - deterministic two-attempt replay equality
  - canary non-leakage across stdout, stderr, replay commands, and JSONL logs
  - honest exit-2 `did-not-run` on missing/bad cases
  - distinct non-green outcomes for regression, hard failure, floor miss,
    missing target, denominator shrinkage, floor lowering, omitted mandatory
    case, zero-test run, and duplicate/foreign results
  - oracle sensitivity control (mutating a negative-control outcome to a false
    pass fails reconciliation)

Prerequisites:
  - Python 3.11+
  - `scripts/check_lab07.py`
  - `registries/conformance_tier0_x86_64.toml`
  - `registries/linux_abi.toml`

Invocation:
  python3 -IB scripts/test_lab07_e2e.py --unit --e2e [--events-out PATH]
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "check_lab07.py"

sys.path.insert(0, str(ROOT / "scripts"))
import check_lab07 as lab07  # noqa: E402

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-9ydw-clean-tier0-roster-meets-90pct-floor", "fos-9ydw"),
    ("fos-9ydw-move-required-tier0-app-to-exclusions-rejected", "fos-9ydw"),
    ("fos-9ydw-downgrade-pass-row-without-decision-rejected", "fos-9ydw"),
    ("fos-9ydw-lower-floor-without-decision-rejected", "fos-9ydw"),
    ("fos-9ydw-unargued-not-applicable-rejected", "fos-9ydw"),
    ("fos-fbo0-seeded-regression-fails-distinct-from-unrun", "fos-fbo0"),
    ("fos-fbo0-hard-failure-fails-even-above-floor", "fos-fbo0"),
    ("fos-fbo0-missing-target-yields-did-not-run", "fos-fbo0"),
    ("fos-fbo0-omitted-mandatory-case-reports-missing-coverage", "fos-fbo0"),
    ("fos-fbo0-zero-test-run-never-passes", "fos-fbo0"),
    ("fos-fbo0-duplicate-and-foreign-results-rejected", "fos-fbo0"),
)


def current_tree_hash() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD^{tree}"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unknown-tree"


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _strict_json_loads(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_unique_json_object,
        parse_constant=_reject_json_constant,
    )


def _obj_contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if canary in cur:
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and canary in k:
                    return True
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _text_contains_canary(text: str | bytes | None, canary: str) -> bool:
    if not canary or not text:
        return False
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    if canary in text:
        return True
    if "\\" in text:
        try:
            if _obj_contains_canary(json.loads(text), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in text.splitlines():
            if "\\" not in line:
                continue
            try:
                if _obj_contains_canary(json.loads(line), canary):
                    return True
            except (ValueError, RecursionError):
                pass
        if "\\u" in text or "\\/" in text:
            unescaped = re.sub(
                r"\\u([0-9a-fA-F]{4})",
                lambda m: chr(int(m.group(1), 16)),
                text.replace("\\/", "/"),
            )
            if canary in unescaped:
                return True
    return False


def reconcile_events(
    events: list[dict[str, Any]],
    *,
    expected_cases: tuple[tuple[str, str], ...],
    expected_run: str,
    expected_tree: str,
    required_attempts: tuple[int, ...] = (1, 2),
) -> dict[str, Any]:
    """Reconcile frozen case list against terminal JSONL attempt events (`fos-rg1o`)."""
    expected_ids = {c for c, _ in expected_cases}
    seen_pairs: Counter[tuple[str, int]] = Counter()
    foreign: list[str] = []
    mixed_binding: list[str] = []
    failed_cases: set[str] = set()
    passed_pairs: set[tuple[str, int]] = set()
    first_divergence: str | None = None

    for ev in events:
        if not isinstance(ev, dict):
            foreign.append(f"<non-dict:{type(ev).__name__}>")
            first_divergence = first_divergence or f"malformed_event:{type(ev).__name__}"
            continue
        cid = ev.get("case")
        att = ev.get("attempt")
        if ev.get("run") != expected_run or ev.get("tree") != expected_tree:
            mixed_binding.append(f"{cid}:run={ev.get('run')}:tree={ev.get('tree')}")
            first_divergence = first_divergence or f"mixed_binding:{cid}"
            continue
        if not isinstance(cid, str) or type(att) is not int or cid not in expected_ids or att not in required_attempts:
            foreign.append(f"{cid}@attempt={att}")
            first_divergence = first_divergence or f"foreign_event:{cid}@attempt={att}"
            continue
        seen_pairs[(cid, att)] += 1
        if ev.get("passed") is True and ev.get("leaked_canary") is False:
            passed_pairs.add((cid, att))
        else:
            failed_cases.add(cid)
            first_divergence = first_divergence or f"failed:{cid}@attempt={att}:{ev.get('reason')}"

    duplicates = sorted(f"{c}@attempt={a}" for (c, a), cnt in seen_pairs.items() if cnt != 1)
    missing = sorted(
        f"{c}@attempt={a}"
        for c in sorted(expected_ids)
        for a in required_attempts
        if seen_pairs[(c, a)] == 0
    )
    if duplicates and first_divergence is None:
        first_divergence = f"duplicate:{duplicates[0]}"
    if missing and first_divergence is None:
        first_divergence = f"missing:{missing[0]}"

    passed_cases = sorted(
        c for c in expected_ids if all((c, a) in passed_pairs for a in required_attempts) and c not in failed_cases
    )
    unrun_cases = sorted(
        c for c in expected_ids if any(seen_pairs[(c, a)] == 0 for a in required_attempts)
    )
    ok = (
        len(passed_cases) == len(expected_ids)
        and not failed_cases
        and not duplicates
        and not foreign
        and not mixed_binding
        and not missing
    )
    return {
        "ok": ok,
        "expected": len(expected_ids),
        "passed": len(passed_cases),
        "failed": len(failed_cases),
        "unrun": len(unrun_cases),
        "duplicates": duplicates,
        "foreign": foreign,
        "mixed_binding": mixed_binding,
        "missing": missing,
        "first_divergence": first_divergence,
    }


class Lab07UnitTests(unittest.TestCase):
    def test_published_toml_registry_loads_and_matches_linux_abi_b3_rows(self) -> None:
        reg = lab07.canonical_tier0_g1_registry()
        self.assertEqual(reg.registry_id, "lab07-tier0-x86_64")
        self.assertEqual(reg.arch, "x86_64")
        self.assertEqual(reg.gate, "G1")
        self.assertEqual(reg.floor_pct_target, 90.0)
        self.assertEqual(reg.floor_status, "TARGET")
        self.assertEqual(len(reg.cases), 14)
        res = lab07.run_frozen_case("fos-9ydw-clean-tier0-roster-meets-90pct-floor")
        self.assertTrue(res["matched"])
        self.assertEqual(res["b3_refused_count"], 21)
        self.assertEqual(res["report"]["embedding"], "FixtureReadiness")
        self.assertFalse(res["report"]["qualifies_product_conformance"])

    def test_moving_required_tier0_app_to_exclusions_rejects_before_scoring(self) -> None:
        res = lab07.run_frozen_case("fos-9ydw-move-required-tier0-app-to-exclusions-rejected")
        self.assertTrue(res["matched"])
        self.assertFalse(res["report"]["scored"])
        self.assertEqual(res["report"]["reason_code"], "DENOMINATOR_SHRINKAGE_DETECTED")

    def test_downgrade_lower_floor_and_unargued_not_applicable_reject_before_scoring(self) -> None:
        r_down = lab07.run_frozen_case("fos-9ydw-downgrade-pass-row-without-decision-rejected")
        r_flr = lab07.run_frozen_case("fos-9ydw-lower-floor-without-decision-rejected")
        r_na = lab07.run_frozen_case("fos-9ydw-unargued-not-applicable-rejected")
        self.assertTrue(r_down["matched"])
        self.assertFalse(r_down["report"]["scored"])
        self.assertTrue(r_flr["matched"])
        self.assertFalse(r_flr["report"]["scored"])
        self.assertTrue(r_na["matched"])
        self.assertFalse(r_na["report"]["bad_reason"]["scored"])
        self.assertFalse(r_na["report"]["non_b3_syscall"]["scored"])

    def test_regression_hard_failure_missing_target_omitted_case_and_zero_run_are_distinct(self) -> None:
        r_reg = lab07.run_frozen_case("fos-fbo0-seeded-regression-fails-distinct-from-unrun")["report"]
        r_hrd = lab07.run_frozen_case("fos-fbo0-hard-failure-fails-even-above-floor")["report"]
        r_tgt = lab07.run_frozen_case("fos-fbo0-missing-target-yields-did-not-run")["report"]
        r_omi = lab07.run_frozen_case("fos-fbo0-omitted-mandatory-case-reports-missing-coverage")["report"]
        r_zer = lab07.run_frozen_case("fos-fbo0-zero-test-run-never-passes")["report"]
        self.assertEqual(r_reg["verdict"], "failed")
        self.assertEqual(r_hrd["verdict"], "failed")
        self.assertEqual(r_tgt["verdict"], "did_not_run")
        self.assertEqual(r_omi["verdict"], "did_not_run")
        self.assertEqual(r_zer["verdict"], "did_not_run")
        codes = {
            r_reg["reason_code"],
            r_hrd["reason_code"],
            r_tgt["reason_code"],
            r_omi["reason_code"],
            r_zer["reason_code"],
        }
        self.assertEqual(len(codes), 5)

    def test_section_29_10_compat_miss_vs_missing_vs_regression_distinction(self) -> None:
        frozen = lab07.canonical_tier0_g1_roster()
        obs = lab07.all_passing_observations(frozen)
        # Ordinary compat-miss on non-mandatory expected-fail row keeps 10/11 (90.91% >= 90%) green
        # while explicitly preserving measured_compat_miss_count == 1.
        for item in obs:
            if item["case_id"] == "t0-gvisor-statx-compat":
                item["outcome"] = "compat-miss"
        rep_ok = lab07.evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=obs)
        self.assertEqual(rep_ok["verdict"], "passed")
        self.assertEqual(rep_ok["measured_compat_miss_count"], 1)
        # Omitting that same row makes it unrun (did_not_run), never excused by 10/11 floor!
        obs_missing = [x for x in obs if x["case_id"] != "t0-gvisor-statx-compat"]
        rep_unrun = lab07.evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=obs_missing)
        self.assertEqual(rep_unrun["verdict"], "did_not_run")
        self.assertEqual(rep_unrun["unrun_count"], 1)

        # Emitting outcome="not-applicable" on a mandatory pass row or expected-fail row must fail closed!
        obs_na_pass = [dict(x) for x in lab07.all_passing_observations(frozen)]
        obs_na_pass[0]["outcome"] = "not-applicable"
        rep_na_pass = lab07.evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=obs_na_pass)
        self.assertEqual(rep_na_pass["verdict"], "failed")
        self.assertEqual(rep_na_pass["reason_code"], "SEEDED_REGRESSION_DETECTED")
        self.assertEqual(rep_na_pass["regression_count"], 1)

        obs_na_xfail = [dict(x) for x in lab07.all_passing_observations(frozen)]
        for item in obs_na_xfail:
            if item["case_id"] == "t0-gvisor-statx-compat":
                item["outcome"] = "not-applicable"
        rep_na_xfail = lab07.evaluate_conformance_run(roster=frozen, frozen_roster=frozen, observed_results=obs_na_xfail)
        self.assertEqual(rep_na_xfail["verdict"], "did_not_run")
        self.assertEqual(rep_na_xfail["reason_code"], "INVALID_OUTCOME")

        # Non-finite floor_pct_target (NaN) and whitespace-only decision_id must be refused before scoring.
        rep_nan_floor = lab07.evaluate_conformance_run(
            roster=frozen, frozen_roster=frozen, observed_results=lab07.all_passing_observations(frozen),
            floor_pct=float("nan"),
        )
        self.assertFalse(rep_nan_floor["scored"])
        self.assertEqual(rep_nan_floor["reason_code"], "FLOOR_LOWERED_WITHOUT_DECISION")
        rep_ws_dec = lab07.evaluate_conformance_run(
            roster=frozen, frozen_roster=frozen, observed_results=lab07.all_passing_observations(frozen),
            floor_pct=50.0, floor_decision_id="   ",
        )
        self.assertFalse(rep_ws_dec["scored"])
        self.assertEqual(rep_ws_dec["reason_code"], "FLOOR_LOWERED_WITHOUT_DECISION")

        # Moving an applicable expected-fail case to not-applicable without a decision shrinks the
        # denominator and must be rejected BEFORE scoring.
        shrunk_xfail = tuple(
            lab07.RosterRow(
                r.case_id, r.app_family, r.suite, r.tier, r.arch,
                "not-applicable" if r.case_id == "t0-gvisor-statx-compat" else r.expected_status,
                r.mandatory_tier0,
                "OUTSIDE-TIER-0" if r.case_id == "t0-gvisor-statx-compat" else r.reason,
                r.owner, None, r.refusal_syscall,
            )
            for r in frozen
        )
        rep_shrunk = lab07.evaluate_conformance_run(
            roster=shrunk_xfail, frozen_roster=frozen, observed_results=lab07.all_passing_observations(shrunk_xfail)
        )
        self.assertFalse(rep_shrunk["scored"])
        self.assertEqual(rep_shrunk["reason_code"], "DENOMINATOR_SHRINKAGE_DETECTED")

        # A hard-failure observed on a not-applicable row must fail closed instead of being ignored.
        obs_na_hard = lab07.all_passing_observations(frozen) + [
            {"case_id": "t0-gvisor-kexec-refused", "outcome": "hard-failure"}
        ]
        rep_na_hard = lab07.evaluate_conformance_run(
            roster=frozen, frozen_roster=frozen, observed_results=obs_na_hard
        )
        self.assertEqual(rep_na_hard["verdict"], "failed")
        self.assertEqual(rep_na_hard["reason_code"], "HARD_FAILURE")
        self.assertEqual(rep_na_hard["hard_failure_count"], 1)

        # A hard-failure or regression combined with unrun/omitted trailing cases (e.g. runner crash)
        # must report `failed` (exit 1), NEVER downgraded to `did_not_run` (exit 2).
        obs_crash_abort = [
            {"case_id": "t0-busybox-ash-pipeline", "outcome": "hard-failure"},
        ]
        rep_crash_abort = lab07.evaluate_conformance_run(
            roster=frozen, frozen_roster=frozen, observed_results=obs_crash_abort
        )
        self.assertEqual(rep_crash_abort["verdict"], "failed")
        self.assertEqual(rep_crash_abort["exit_code"], 1)
        self.assertEqual(rep_crash_abort["reason_code"], "HARD_FAILURE")
        self.assertEqual(rep_crash_abort["hard_failure_count"], 1)
        self.assertGreater(rep_crash_abort["unrun_count"], 0)

        obs_reg_abort = [
            {"case_id": "t0-busybox-ash-pipeline", "outcome": "compat-miss"},
        ]
        rep_reg_abort = lab07.evaluate_conformance_run(
            roster=frozen, frozen_roster=frozen, observed_results=obs_reg_abort
        )
        self.assertEqual(rep_reg_abort["verdict"], "failed")
        self.assertEqual(rep_reg_abort["exit_code"], 1)
        self.assertEqual(rep_reg_abort["reason_code"], "SEEDED_REGRESSION_DETECTED")
        self.assertEqual(rep_reg_abort["regression_count"], 1)
        self.assertGreater(rep_reg_abort["unrun_count"], 0)

    def test_floor_not_met_without_regression_fails_rc1(self) -> None:
        frozen = lab07.canonical_tier0_g1_roster()
        # Simulate a decision-approved downgrade of one mandatory pass row to expected-fail:
        # denominator shrinkage is authorized by `decision_id`, zero regressions occur,
        # yet 9/11 = 81.82% < 90.0% floor -> must fail with FLOOR_NOT_MET (rc=1).
        approved_roster = tuple(
            lab07.RosterRow(
                r.case_id,
                r.app_family,
                r.suite,
                r.tier,
                r.arch,
                "expected-fail" if r.case_id == "t0-busybox-ash-pipeline" else r.expected_status,
                r.mandatory_tier0,
                r.reason,
                r.owner,
                "DEC-99" if r.case_id == "t0-busybox-ash-pipeline" else r.decision_id,
                r.refusal_syscall,
            )
            for r in frozen
        )
        obs = lab07.all_passing_observations(approved_roster)
        rep = lab07.evaluate_conformance_run(roster=approved_roster, frozen_roster=frozen, observed_results=obs)
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["exit_code"], 1)
        self.assertEqual(rep["reason_code"], "FLOOR_NOT_MET")
        self.assertEqual(rep["regression_count"], 0)
        self.assertLess(rep["pass_pct_of_applicable"], 90.0)

    def test_standalone_cli_evaluates_published_toml_and_rejects_mutated_fixture(self) -> None:
        reg = lab07.canonical_tier0_g1_registry()
        obs = lab07.all_passing_observations(reg.cases)
        with tempfile.TemporaryDirectory(prefix="fos-lab07-cli-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            obs_path = Path(td) / "obs.json"
            obs_path.write_text(json.dumps(obs), encoding="utf-8")
            proc_ok = subprocess.run(
                [
                    sys.executable,
                    "-IB",
                    str(CHECKER),
                    "--roster",
                    str(lab07.DEFAULT_ROSTER_PATH),
                    "--observations",
                    str(obs_path),
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            rep_ok = json.loads(proc_ok.stdout)
            self.assertEqual(rep_ok["verdict"], "passed")
            self.assertEqual(rep_ok["passed_count"], 10)

            # Mutate the TOML roster to exclude `busybox` -> CLI must exit 2 before scoring!
            bad_toml = Path(td) / "bad_roster.toml"
            bad_toml.write_text(
                lab07.DEFAULT_ROSTER_PATH.read_text(encoding="utf-8").replace(
                    "[exclusions]\n",
                    '[exclusions.busybox]\nreason = "unapproved"\nowner = "fixture"\n\n',
                    1,
                ),
                encoding="utf-8",
            )
            proc_bad = subprocess.run(
                [
                    sys.executable,
                    "-IB",
                    str(CHECKER),
                    "--roster",
                    str(bad_toml),
                    "--observations",
                    str(obs_path),
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc_bad.returncode, 2)
            rep_bad = json.loads(proc_bad.stdout)
            self.assertEqual(rep_bad["reason_code"], "DENOMINATOR_SHRINKAGE_DETECTED")
            self.assertFalse(rep_bad["scored"])

            # Duplicate JSON key shadowing hard-failure with passed must fail closed (exit 2)!
            dup_obs = Path(td) / "dup_obs.json"
            dup_obs.write_text('[{"case_id":"t0-busybox-ash-pipeline","outcome":"hard-failure","outcome":"passed"}]', encoding="utf-8")
            proc_dup = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), "--roster", str(lab07.DEFAULT_ROSTER_PATH), "--observations", str(dup_obs)],
                cwd=str(ROOT), capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(proc_dup.returncode, 2)

            # Bool floor_pct_target or non-bool mandatory_tier0 in TOML must be refused cleanly.
            bool_floor = Path(td) / "bool_floor.toml"
            bool_floor.write_text(
                lab07.DEFAULT_ROSTER_PATH.read_text(encoding="utf-8").replace("floor_pct_target = 90.0", "floor_pct_target = true", 1),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                lab07.load_roster_toml(bool_floor)

    def test_reconciler_rejects_omitted_duplicate_foreign_and_mixed_attempt_events(self) -> None:
        sample_cases = (("c1", "fos-9ydw"), ("c2", "fos-fbo0"))
        valid = [
            {"run": "r1", "tree": "t1", "attempt": a, "case": c, "passed": True, "leaked_canary": False}
            for c, _ in sample_cases
            for a in (1, 2)
        ]
        self.assertTrue(reconcile_events(valid, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"])
        self.assertFalse(
            reconcile_events(valid[:-1], expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        self.assertFalse(
            reconcile_events(valid + [valid[0]], expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        foreign = valid + [
            {"run": "r1", "tree": "t1", "attempt": 1, "case": "c99", "passed": True, "leaked_canary": False}
        ]
        self.assertFalse(
            reconcile_events(foreign, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        mixed = list(valid)
        mixed[0] = dict(mixed[0], run="r-other")
        self.assertFalse(
            reconcile_events(mixed, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        # Non-dict events, unhashable case IDs, and bool attempt (True == 1) must fail closed cleanly.
        self.assertFalse(
            reconcile_events(["not-a-dict", *valid], expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]  # type: ignore[list-item]
        )
        unhashable = [*valid, {"run": "r1", "tree": "t1", "attempt": 1, "case": ["c1"], "passed": True, "leaked_canary": False}]
        self.assertFalse(
            reconcile_events(unhashable, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        bool_att = [dict(valid[0], attempt=True), *valid[1:]]
        self.assertFalse(
            reconcile_events(bool_att, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        # Escaped canary detection, timeout-as-failed, and symlink --events-out refusal.
        canary = "CANARY_LAB07_SECRET"
        escaped_json = '{"msg":"\\u0043ANARY_LAB07_SECRET"}'
        self.assertNotIn(canary, escaped_json)
        self.assertTrue(_text_contains_canary(escaped_json, canary))
        self.assertFalse(_text_contains_canary('{"msg":"clean"}', canary))
        from unittest import mock

        with mock.patch.object(
            subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(["x"], 1, output=escaped_json.encode(), stderr=b""),
        ):
            rc_t, _, _, _, lk_t = run_case_subprocess("c1", canary)
        self.assertEqual(rc_t, 124)
        self.assertTrue(lk_t)
        with mock.patch.object(subprocess, "run", side_effect=OSError("missing")):
            rc_o, _, _, _, lk_o = run_case_subprocess("c1", canary)
        self.assertIsNone(rc_o)
        self.assertFalse(lk_o)
        with tempfile.TemporaryDirectory(prefix="fos-lab07-sym-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            target = Path(td) / "real.jsonl"
            target.write_text("", encoding="utf-8")
            sym = Path(td) / "sym.jsonl"
            sym.symlink_to(target)
            self.assertEqual(run_e2e(events_out=sym), 1)

    def test_placeholder_decision_ids_cannot_authorize_shrinkage_or_floor_lowering(self) -> None:
        reg = lab07.canonical_tier0_g1_registry()
        frozen = reg.cases
        obs = lab07.all_passing_observations(frozen)

        for placeholder in ("TODO", "TBD", "none", "later", "N/A", "DEC-", "fos-"):
            with self.subTest(placeholder=placeholder):
                rep_floor = lab07.evaluate_conformance_run(
                    roster=frozen,
                    frozen_roster=frozen,
                    observed_results=obs,
                    floor_pct=80.0,
                    frozen_floor_pct=reg.floor_pct_target,
                    floor_decision_id=placeholder,
                    required_tier0_apps=reg.required_tier0_apps,
                )
                self.assertFalse(rep_floor["scored"])
                self.assertEqual(rep_floor["reason_code"], "FLOOR_LOWERED_WITHOUT_DECISION")

                downgraded = tuple(
                    lab07.RosterRow(
                        r.case_id, r.app_family, r.suite, r.tier, r.arch,
                        "expected-fail" if r.case_id == "t0-busybox-ash-pipeline" else r.expected_status,
                        r.mandatory_tier0, r.reason, r.owner,
                        placeholder if r.case_id == "t0-busybox-ash-pipeline" else r.decision_id,
                        r.refusal_syscall,
                    )
                    for r in frozen
                )
                rep_down = lab07.evaluate_conformance_run(
                    roster=downgraded,
                    frozen_roster=frozen,
                    observed_results=lab07.all_passing_observations(downgraded),
                    required_tier0_apps=reg.required_tier0_apps,
                )
                self.assertFalse(rep_down["scored"])
                self.assertEqual(rep_down["reason_code"], "DENOMINATOR_SHRINKAGE_DETECTED")

                rep_excl = lab07.evaluate_conformance_run(
                    roster=frozen,
                    frozen_roster=frozen,
                    observed_results=obs,
                    exclusions={"busybox": {"reason": "deferred", "decision_id": placeholder}},
                    required_tier0_apps=reg.required_tier0_apps,
                )
                self.assertFalse(rep_excl["scored"])
                self.assertEqual(rep_excl["reason_code"], "DENOMINATOR_SHRINKAGE_DETECTED")

        # Even a non-mandatory frozen `pass` row cannot be moved to `[exclusions]` without a real decision ID.
        non_mand_pass = lab07.RosterRow(
            "t0-extra-pass", "extra-app", "tier0-smoke", 0, "x86_64",
            "pass", False, "pass case", "GFT.03",
        )
        frozen_plus = (*frozen, non_mand_pass)
        obs_plus = lab07.all_passing_observations(frozen_plus)
        rep_nm = lab07.evaluate_conformance_run(
            roster=frozen_plus,
            frozen_roster=frozen_plus,
            observed_results=obs_plus,
            exclusions={"t0-extra-pass": {"reason": "deferred", "decision_id": "TODO"}},
            required_tier0_apps=reg.required_tier0_apps,
        )
        self.assertFalse(rep_nm["scored"])
        self.assertEqual(rep_nm["reason_code"], "DENOMINATOR_SHRINKAGE_DETECTED")

        # Positive control: structured decision IDs (`DEC-99`, `fos-lceot`) are accepted.
        for valid_dec in ("DEC-99", "fos-lceot", "fos-gmu0o.4"):
            rep_ok = lab07.evaluate_conformance_run(
                roster=frozen,
                frozen_roster=frozen,
                observed_results=obs,
                floor_pct=85.0,
                frozen_floor_pct=reg.floor_pct_target,
                floor_decision_id=valid_dec,
                required_tier0_apps=reg.required_tier0_apps,
            )
            self.assertEqual(rep_ok["verdict"], "passed", valid_dec)


def run_case_subprocess(case_id: str, canary: str) -> tuple[int | None, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_LAB07_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, "-IB", str(CHECKER), "--case", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = _text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary)
        return 124, "", "timeout", elapsed_ms, leaked
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return None, "", f"exec_error:{exc.strerror or type(exc).__name__}", elapsed_ms, False
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = _text_contains_canary(out, canary) or _text_contains_canary(err, canary)
    return proc.returncode, out, err, elapsed_ms, leaked


def run_e2e(events_out: Path | None = None) -> int:
    if events_out is not None and events_out.is_symlink():
        print(json.dumps({"verdict": "failed", "reason": "refusing symlink events_out path"}))
        return 1
    if (
        not CHECKER.is_file()
        or not lab07.DEFAULT_ROSTER_PATH.is_file()
        or not lab07.DEFAULT_ABI_REGISTRY_PATH.is_file()
    ):
        print(json.dumps({"verdict": "did_not_run", "reason": "missing checker, roster, or ABI registry"}))
        return 2

    tree = current_tree_hash()
    run_id = f"lab07-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_LAB07_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    first_divergence: str | None = None
    step_num = 0
    all_deterministic = True

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = run_case_subprocess(case_id, canary)
        rc2, out2, err2, ms2, lk2 = run_case_subprocess(case_id, canary)
        deterministic = out1 == out2 and rc1 == rc2
        if not deterministic:
            all_deterministic = False
            first_divergence = first_divergence or f"nondeterministic:{case_id}"

        for attempt, (rc, out, err, ms, lk) in (
            (1, (rc1, out1, err1, ms1, lk1)),
            (2, (rc2, out2, err2, ms2, lk2)),
        ):
            step_num += 1
            matched = False
            expected_v = "matched=true"
            observed_v = f"rc={rc}"
            reason = "ok"
            if lk:
                observed_v = "redacted"
                reason = "canary_leaked"
            else:
                try:
                    payload = _strict_json_loads(out)
                    if not isinstance(payload, dict):
                        raise ValueError(f"expected JSON object, got {type(payload).__name__}")
                    if _obj_contains_canary(payload, canary):
                        lk = True
                        observed_v = "redacted"
                        reason = "canary_leaked"
                    else:
                        expected_v = str(payload.get("expected_verdict", "matched=true"))
                        rep = payload.get("report", {})
                        observed_v = (
                            f"{rep.get('verdict')}/{rep.get('reason_code')}"
                            if isinstance(rep, dict) and "verdict" in rep
                            else "compound-matched"
                        )
                        matched = rc == 0 and deterministic and not lk and payload.get("matched") is True
                        if not matched:
                            reason = f"rc={rc} det={deterministic} leaked={lk} err={err[:120]!r}"
                except (ValueError, RecursionError) as exc:
                    reason = f"invalid_json:{exc}"
            if not matched and first_divergence is None:
                first_divergence = f"{case_id}@attempt={attempt}:{reason}"
            events.append({
                "tree": tree,
                "run": run_id,
                "attempt": attempt,
                "step": step_num,
                "case": case_id,
                "unit": unit,
                "embedding": "FixtureReadiness",
                "expected": expected_v,
                "observed": observed_v,
                "passed": matched,
                "deterministic_two_attempts": deterministic,
                "leaked_canary": lk,
                "elapsed_ms": ms,
                "reason": reason,
                "first_divergence": None if matched else f"{case_id}:{reason}",
                "replay_cmd": f"python3 -IB scripts/check_lab07.py --case {case_id}",
            })

    # Honest exit-2 negative control on unknown case.
    rc_bad, out_bad, err_bad, _, lk_bad = run_case_subprocess("unknown-foreign-lab07-case", canary)
    unknown_exit2 = (
        rc_bad == 2
        and not lk_bad
        and not _text_contains_canary(out_bad, canary)
        and not _text_contains_canary(err_bad, canary)
    )
    if not unknown_exit2 and first_divergence is None:
        first_divergence = f"unknown_case_rc={rc_bad}"

    jsonl_text = "\n".join(json.dumps(ev, sort_keys=True) for ev in events) + "\n"
    log_leaked_canary = _text_contains_canary(jsonl_text, canary)
    if log_leaked_canary and first_divergence is None:
        first_divergence = "canary_leaked_in_events_jsonl"

    if events_out is not None:
        events_out.parent.mkdir(parents=True, exist_ok=True)
        events_out.write_text(jsonl_text, encoding="utf-8")
        retained_events_path: str | None = str(events_out)
    else:
        with tempfile.NamedTemporaryFile(
            prefix="fos-lab07-events-",
            suffix=".jsonl",
            dir=os.getenv("BIG_SCRATCH") or None,
            delete=True,
        ) as tf:
            tf.write(jsonl_text.encode("utf-8"))
            tf.flush()
            try:
                parsed_back = [
                    json.loads(line)
                    for line in Path(tf.name).read_text(encoding="utf-8").splitlines()
                ]
            except json.JSONDecodeError as exc:
                parsed_back = []
                if first_divergence is None:
                    first_divergence = f"events_roundtrip_invalid_json:{exc}"
            if len(parsed_back) != len(events) and first_divergence is None:
                first_divergence = f"events_roundtrip_count_mismatch:{len(parsed_back)}!={len(events)}"
        retained_events_path = None

    rec = reconcile_events(
        events,
        expected_cases=FROZEN_CASES,
        expected_run=run_id,
        expected_tree=tree,
    )
    fixture_digest = "sha256:" + hashlib.sha256(
        json.dumps(
            [(e["case"], e["attempt"], e["passed"], e["deterministic_two_attempts"], e["observed"]) for e in events],
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    all_ok = (
        rec["ok"]
        and all_deterministic
        and unknown_exit2
        and not log_leaked_canary
        and first_divergence is None
    )
    summary = {
        "tree": tree,
        "run": run_id,
        "target": "LAB.07 G1 readiness",
        "embedding": "FixtureReadiness",
        "qualifies_product_conformance": False,
        "oracle_version": lab07.ORACLE_VERSION,
        "roster_registry": str(lab07.DEFAULT_ROSTER_PATH.relative_to(ROOT)),
        "roster_digest": lab07.roster_digest(lab07.canonical_tier0_g1_roster()),
        "fixture_digest": fixture_digest,
        "expected": rec["expected"],
        "passed": rec["passed"],
        "failed": rec["failed"],
        "unrun": rec["unrun"],
        "events_logged": len(events),
        "events_out": retained_events_path,
        "duplicates": rec["duplicates"],
        "foreign": rec["foreign"],
        "unknown_case_exit2": unknown_exit2,
        "leaked_canary": log_leaked_canary,
        "first_divergence": first_divergence or rec["first_divergence"],
        "verdict": "passed" if all_ok else "failed",
        "replay_cmd": "python3 -IB scripts/test_lab07_e2e.py --unit --e2e",
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.07 G1 readiness unit + E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run unit tests")
    parser.add_argument("--e2e", action="store_true", help="Run integrated fresh-process E2E")
    parser.add_argument("--events-out", type=Path, default=None, help="Optional path to retain redacted JSONL events")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    args = parser.parse_args()
    run_u = args.unit or not args.e2e
    run_e = args.e2e or not args.unit

    if run_u:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab07UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if run_e:
        return run_e2e(events_out=args.events_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
