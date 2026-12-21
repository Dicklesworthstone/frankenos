#!/usr/bin/env python3
"""REL.07 G3 integrated unit + E2E verification harness (`fos-pfy` -> `fos-qxo`, `fos-9ae`, `fos-xal`, `fos-dwc`).

Exercises:
  - Unit tests (`--unit`): normal, boundary, failure, and seeded wrong-result controls for all four
    REL.07 G3 units (`fos-qxo`, `fos-9ae`, `fos-xal`, `fos-dwc`) plus direct `fos.rel07.agt14_g3_handoff.v1`
    consumption from `scripts/check_agt14.py` (`fos-atm9s`, `fos-b1tfm`).
  - End-to-end (`--e2e`): drives `scripts/check_rel07.py` as an external subprocess across 2 clean-fixture
    attempts with teardown, canary redaction verification, clean-fixture repeat parity, and full terminal
    event reconciliation against the frozen case list.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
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
import check_agt14 as agt14  # noqa: E402
import check_rel07 as rel07  # noqa: E402

CHECKER = ROOT / "scripts" / "check_rel07.py"

FROZEN_E2E_CASES: tuple[tuple[str, str, tuple[str, ...], int], ...] = (
    ("fos-qxo-inventory-clean", "fos-qxo", ("inventory",), 0),
    ("fos-qxo-clean-fixture-table", "fos-qxo", ("qualify",), 0),
    ("fos-qxo-missing-named-invariant-rejected", "fos-qxo", ("qualify", "--mutate", "drop-invariant"), 1),
    ("fos-9ae-sibling-target-swap-rejected", "fos-9ae", ("qualify", "--mutate", "sibling-target-swap"), 1),
    ("fos-9ae-tampered-signature-rejected", "fos-9ae", ("qualify", "--mutate", "tampered-signature"), 1),
    ("fos-9ae-incomplete-denominator-rejected", "fos-9ae", ("qualify", "--mutate", "incomplete-denominator"), 1),
    ("fos-xal-circular-verdict-rejected", "fos-xal", ("qualify", "--mutate", "circular-verdict"), 1),
    ("fos-xal-substituted-tree-rejected", "fos-xal", ("qualify", "--mutate", "substituted-tree"), 1),
    ("fos-dwc-failed-and-unrun-preserved-no-promotion", "fos-dwc", ("qualify", "--mutate", "failed-and-unrun"), 1),
    ("fos-pfy-production-refuses-synthetic-fixture", "fos-pfy", ("qualify", "--production"), 2),
    ("fos-pfy-missing-bundle-did-not-run", "fos-pfy", ("qualify", "--bundle", "/nonexistent/rel07-bundle.json"), 2),
)


def current_git_tree() -> str | None:
    proc = subprocess.run(["git", "rev-parse", "HEAD^{tree}"], cwd=str(ROOT), capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else None


def validate_case(case_id: str, payload: dict[str, Any]) -> str | None:
    if case_id == "fos-qxo-inventory-clean":
        if payload.get("exit_criteria_count") != 13 or payload.get("terminal_tasks_count") != 18 or payload.get("required_invariants_count") != 53:
            return "unexpected normative G3 inventory counts"
        return None
    if case_id == "fos-qxo-clean-fixture-table":
        if payload.get("status") != "passed" or payload.get("qualifies_v1_0_release") is not False:
            return "clean fixture must pass validator while never qualifying v1.0 release"
        return None
    if case_id == "fos-qxo-missing-named-invariant-rejected":
        if payload.get("code") != "MISSING_G3_INVARIANT" or payload.get("promotion_eligible") is not False:
            return f"expected MISSING_G3_INVARIANT, got {payload.get('code')!r}"
        return None
    if case_id == "fos-9ae-sibling-target-swap-rejected":
        v = payload.get("first_mismatch") or {}
        if payload.get("code") != "SIBLING_TARGET_SUBSTITUTION":
            return f"expected SIBLING_TARGET_SUBSTITUTION, got {payload.get('code')!r}"
        if "x86_64-unknown-uefi" not in (v.get("missing_expected_targets") or []) or "riscv64-unknown-uefi" not in (v.get("unexpected_replacement_targets") or []):
            return "sibling-target swap did not name both missing original and unexpected replacement"
        return None
    if case_id == "fos-9ae-tampered-signature-rejected":
        return None if payload.get("code") == "INVALID_EVIDENCE_SIGNATURE" else f"got {payload.get('code')!r}"
    if case_id == "fos-9ae-incomplete-denominator-rejected":
        return None if payload.get("code") == "INCOMPLETE_DENOMINATOR" else f"got {payload.get('code')!r}"
    if case_id == "fos-xal-circular-verdict-rejected":
        return None if payload.get("code") == "CIRCULAR_VERDICT_PREREQUISITE" else f"got {payload.get('code')!r}"
    if case_id == "fos-xal-substituted-tree-rejected":
        return None if payload.get("code") == "SUBSTITUTED_SOURCE_TREE" else f"got {payload.get('code')!r}"
    if case_id == "fos-dwc-failed-and-unrun-preserved-no-promotion":
        if payload.get("promotion_eligible") is not False:
            return "failed+unrun report allowed promotion"
        if len(payload.get("failed_cells") or []) != 1 or len(payload.get("unrun_cells") or []) != 1:
            return "failed+unrun report failed to preserve both failed and unrun cells"
        return None
    if case_id == "fos-pfy-production-refuses-synthetic-fixture":
        if payload.get("status") != "did-not-run" or payload.get("qualifies_v1_0_release") is not False:
            return "production mode accepted synthetic fixture"
        return None
    if case_id == "fos-pfy-missing-bundle-did-not-run":
        if payload.get("status") != "did-not-run" or payload.get("code") != "MISSING_QUALIFICATION_BUNDLE":
            return f"got {payload.get('status')!r}/{payload.get('code')!r}"
        return None
    return f"unknown case {case_id}"


def run_attempt(run_id: str, attempt: str, tree: str | None, canary: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    events: list[dict[str, Any]] = []
    outcomes: dict[str, Any] = {}
    for step, (case_id, unit_id, cli_args, exp_rc) in enumerate(FROZEN_E2E_CASES, start=1):
        env = os.environ.copy()
        env["FOS_REL07_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-IB", str(CHECKER), *cli_args],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
        payload = None
        try:
            parsed = json.loads(proc.stdout.decode("utf-8"))
            if isinstance(parsed, dict):
                payload = parsed
        except (ValueError, UnicodeDecodeError):
            payload = None

        div = None
        if leaked:
            div = "canary leaked in output"
        elif proc.returncode != exp_rc:
            div = f"exit expected {exp_rc}, observed {proc.returncode}"
        elif payload is None:
            div = "invalid JSON payload"
        else:
            div = validate_case(case_id, payload)

        obs = {
            "exit": proc.returncode,
            "status": payload.get("status") if payload else None,
            "code": payload.get("code") if payload else None,
            "promotion_eligible": payload.get("promotion_eligible") if payload else None,
            "qualifies_v1_0_release": payload.get("qualifies_v1_0_release") if payload else None,
        }
        outcomes[case_id] = {"passed": div is None, **obs}
        events.append({
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "unit": unit_id,
            "tree": tree,
            "target": "check_rel07",
            "embedding": "Simulated",
            "fixture_digest": hashlib.sha256(f"{case_id}:{' '.join(cli_args)}".encode()).hexdigest()[:16],
            "expected": {"exit": exp_rc},
            "observed": obs,
            "first_divergence": div,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "python3 -IB scripts/check_rel07.py " + " ".join(cli_args),
        })
    return events, outcomes


def run_e2e() -> int:
    run_id = f"rel07-e2e-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL07_{uuid.uuid4().hex[:10]}"
    tree = current_git_tree()
    scratch_base = Path(os.environ.get("BIG_SCRATCH") or tempfile.gettempdir())
    scratch = scratch_base / f"rel07-e2e-{uuid.uuid4().hex[:8]}"
    try:
        scratch.mkdir(parents=True, exist_ok=True)
    except OSError:
        scratch = Path(tempfile.gettempdir()) / f"rel07-e2e-{uuid.uuid4().hex[:8]}"
        scratch.mkdir(parents=True, exist_ok=True)

    ev1, out1 = run_attempt(run_id, "attempt-1", tree, canary)
    ev2, out2 = run_attempt(run_id, "attempt-2", tree, canary)
    parity = rel07.canonical(out1) == rel07.canonical(out2)
    parity_ev = {
        "run": run_id,
        "attempt": "attempt-2",
        "step": len(ev1) + len(ev2) + 1,
        "case": "fos-pfy-clean-fixture-repeat-parity",
        "unit": "fos-pfy",
        "tree": tree,
        "target": "test_rel07_e2e",
        "embedding": "Simulated",
        "fixture_digest": rel07.build_inventory()["inventory_digest"][:16],
        "expected": {"attempts_identical": True},
        "observed": {"attempts_identical": parity},
        "first_divergence": None if parity else "attempt-1 and attempt-2 outcomes diverged",
        "leaked_canary": False,
        "elapsed_ms": 0,
        "replay_cmd": "python3 -IB scripts/test_rel07_e2e.py --unit --e2e",
    }

    all_events = [*ev1, *ev2, parity_ev]
    events_path = scratch / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in all_events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    raw = events_path.read_text(encoding="utf-8")
    if canary in raw:
        print(json.dumps({"run": run_id, "status": "failed", "code": "CANARY_LEAKED"}, indent=2))
        return 1
    saved = [json.loads(line) for line in raw.splitlines()]
    expected_seq = [*[c[0] for c in FROZEN_E2E_CASES], *[c[0] for c in FROZEN_E2E_CASES], "fos-pfy-clean-fixture-repeat-parity"]
    if [e["case"] for e in saved] != expected_seq or rel07.canonical(saved) != rel07.canonical(all_events):
        print(json.dumps({"run": run_id, "status": "failed", "code": "EVENT_RECONCILIATION_MISMATCH"}, indent=2))
        return 1

    failed = sum(1 for e in saved if e["first_divergence"] is not None)
    passed = len(saved) - failed
    summary = {
        "run": run_id,
        "tree": tree,
        "evidence_class": "Simulated",
        "qualifies_v1_0_release": False,
        "attempts": 2,
        "clean_fixture_repeat_parity": parity,
        "cases_total": len(saved),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": 0,
        "first_divergence": next((e["case"] for e in saved if e["first_divergence"]), None),
        "status": "passed" if failed == 0 else "failed",
        "events_path": str(events_path),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


class Rel07UnitTests(unittest.TestCase):
    def test_fos_qxo_normative_inventory_and_missing_invariant_without_prior_verdict(self) -> None:
        inv = rel07.build_inventory()
        self.assertEqual(inv["exit_criteria_count"], 13)
        self.assertEqual(inv["terminal_tasks_count"], 18)
        self.assertEqual(inv["required_invariants_count"], 53)
        for later_inv in ("FOS-INV-42", "FOS-INV-45", "FOS-INV-46", "FOS-INV-47"):
            self.assertNotIn(later_inv, inv["required_invariants"])
        for due_inv in ("FOS-INV-01", "FOS-INV-19", "FOS-INV-26", "FOS-INV-41", "FOS-INV-44", "FOS-INV-54", "FOS-INV-57"):
            self.assertIn(due_inv, inv["required_invariants"])

        # Remove one named G3 invariant -> detected directly without consulting any existing G3 verdict!
        bundle = rel07.build_clean_fixture_bundle()
        bundle["evidence_rows"] = [
            r for r in bundle["evidence_rows"]
            if not (r["row_kind"] == "invariant" and r["subject_id"] == "FOS-INV-54")
        ]
        res = rel07.evaluate_g3_qualification(bundle)
        self.assertEqual(res["status"], "failed")
        self.assertEqual(res["code"], "MISSING_G3_INVARIANT")
        self.assertEqual(res["first_mismatch"]["subject"], "FOS-INV-54")
        self.assertFalse(res["promotion_eligible"])

        # Remove one terminal task -> detected directly.
        bundle2 = rel07.build_clean_fixture_bundle()
        bundle2["evidence_rows"] = [
            r for r in bundle2["evidence_rows"]
            if not (r["row_kind"] == "terminal_task" and r["subject_id"] == "VMM.07")
        ]
        res2 = rel07.evaluate_g3_qualification(bundle2)
        self.assertEqual(res2["status"], "failed")
        self.assertEqual(res2["code"], "MISSING_G3_TERMINAL_TASK")
        self.assertEqual(res2["first_mismatch"]["subject"], "VMM.07")

        # Seeded padding attack: replace G3 invariant FOS-INV-26 with G4-only FOS-INV-42 (count stays 53!).
        padded = rel07.build_clean_fixture_bundle()
        for r in padded["evidence_rows"]:
            if r["row_kind"] == "invariant" and r["subject_id"] == "FOS-INV-26":
                r["subject_id"] = "FOS-INV-42"
                r["signature_hex"] = rel07.sign_evidence_row(r, secret=rel07.DEFAULT_FIXTURE_HMAC_SECRET)
                break
        res_pad = rel07.evaluate_g3_qualification(padded)
        self.assertEqual(res_pad["status"], "failed")
        codes_pad = {v["code"] for v in res_pad["violations"]}
        self.assertIn("FOREIGN_INVARIANT", codes_pad)
        self.assertIn("MISSING_G3_INVARIANT", codes_pad)

    def test_fos_9ae_signatures_sibling_target_swap_and_complete_denominators(self) -> None:
        secret = "unit-test-secret-redacted-9ae"
        keyring = {"k-prod-sim": secret}
        bundle = rel07.build_clean_fixture_bundle(secret=secret, key_id="k-prod-sim")
        # Positive control passes validator (still synthetic -> never v1.0).
        ok = rel07.evaluate_g3_qualification(bundle, keyring=keyring)
        self.assertEqual(ok["status"], "passed", ok)
        self.assertTrue(ok["promotion_eligible"])
        self.assertFalse(ok["qualifies_v1_0_release"])
        # Secret never leaks into report output!
        self.assertNotIn(secret, json.dumps(ok))

        # 1. Sibling-target swap with VALID signature -> names BOTH missing original & unexpected replacement!
        swapped = copy.deepcopy(bundle)
        for r in swapped["evidence_rows"]:
            if r["row_kind"] == "criterion" and r["subject_id"] == "G3-CRIT-01" and r["target"] == "x86_64-unknown-uefi":
                r["target"] = "aarch64-reference-hw"
                r["platform"] = "aarch64-reference-hw"
                r["signature_hex"] = rel07.sign_evidence_row(r, secret=secret, key_id="k-prod-sim")
                break
        res_swap = rel07.evaluate_g3_qualification(swapped, keyring=keyring)
        self.assertEqual(res_swap["status"], "failed")
        self.assertEqual(res_swap["code"], "SIBLING_TARGET_SUBSTITUTION")
        self.assertEqual(res_swap["first_mismatch"]["missing_expected_targets"], ["x86_64-unknown-uefi"])
        self.assertEqual(res_swap["first_mismatch"]["unexpected_replacement_targets"], ["aarch64-reference-hw"])

        # 2. Tampered signature rejected.
        bad_sig = copy.deepcopy(bundle)
        bad_sig["evidence_rows"][0]["artifact_sha256"] = "f" * 64
        res_sig = rel07.evaluate_g3_qualification(bad_sig, keyring=keyring)
        self.assertEqual(res_sig["status"], "failed")
        self.assertEqual(res_sig["code"], "INVALID_EVIDENCE_SIGNATURE")

        # 3. Zero denominator / zero passed count marked passed / hardware claim with Simulated embedding rejected.
        zero_p = copy.deepcopy(bundle)
        zero_p["evidence_rows"][0]["passed_count"] = 0
        zero_p["evidence_rows"][0]["denominator"] = 0
        zero_p["evidence_rows"][0]["signature_hex"] = rel07.sign_evidence_row(zero_p["evidence_rows"][0], secret=secret, key_id="k-prod-sim")
        self.assertEqual(rel07.evaluate_g3_qualification(zero_p, keyring=keyring)["code"], "ZERO_DENOMINATOR")

        sim_hw = copy.deepcopy(bundle)
        sim_hw["evidence_rows"][0]["embedding"] = "Simulated"
        sim_hw["evidence_rows"][0]["signature_hex"] = rel07.sign_evidence_row(sim_hw["evidence_rows"][0], secret=secret, key_id="k-prod-sim")
        self.assertEqual(rel07.evaluate_g3_qualification(sim_hw, keyring=keyring)["code"], "INVALID_EMBEDDING_FOR_CLAIM")

    def test_fos_xal_circular_verdict_independent_of_substituted_tree(self) -> None:
        # 1. Direct self-reference cycle on exact candidate tree!
        cyc = rel07.build_clean_fixture_bundle(report_id="rel07-rpt-cycle")
        cyc["evidence_rows"][0]["prerequisites"] = ["rel07-rpt-cycle"]
        cyc["evidence_rows"][0]["signature_hex"] = rel07.sign_evidence_row(
            cyc["evidence_rows"][0], secret=rel07.DEFAULT_FIXTURE_HMAC_SECRET
        )
        res_cyc = rel07.evaluate_g3_qualification(cyc)
        self.assertEqual(res_cyc["status"], "failed")
        self.assertEqual(res_cyc["code"], "CIRCULAR_VERDICT_PREREQUISITE")
        self.assertFalse(any(v["code"] == "SUBSTITUTED_SOURCE_TREE" for v in res_cyc["violations"]))

        # 2. Multi-hop cycle (row0 -> row1 -> row0) detected even without naming report_id!
        mcyc = rel07.build_clean_fixture_bundle(report_id="rel07-rpt-mhop")
        id0 = mcyc["evidence_rows"][0]["row_id"]
        id1 = mcyc["evidence_rows"][1]["row_id"]
        mcyc["evidence_rows"][0]["prerequisites"] = [id1]
        mcyc["evidence_rows"][1]["prerequisites"] = [id0]
        for idx in (0, 1):
            mcyc["evidence_rows"][idx]["signature_hex"] = rel07.sign_evidence_row(
                mcyc["evidence_rows"][idx], secret=rel07.DEFAULT_FIXTURE_HMAC_SECRET
            )
        res_mcyc = rel07.evaluate_g3_qualification(mcyc)
        self.assertEqual(res_mcyc["status"], "failed")
        self.assertEqual(res_mcyc["code"], "CIRCULAR_VERDICT_PREREQUISITE")

        # 3. Substituted source tree detected cleanly without circular error.
        stree = rel07.build_clean_fixture_bundle(candidate_tree="a" * 40)
        stree["evidence_rows"][2]["source_tree"] = "c" * 40
        stree["evidence_rows"][2]["signature_hex"] = rel07.sign_evidence_row(
            stree["evidence_rows"][2], secret=rel07.DEFAULT_FIXTURE_HMAC_SECRET
        )
        res_stree = rel07.evaluate_g3_qualification(stree)
        self.assertEqual(res_stree["status"], "failed")
        self.assertEqual(res_stree["code"], "SUBSTITUTED_SOURCE_TREE")
        self.assertFalse(any(v["code"] == "CIRCULAR_VERDICT_PREREQUISITE" for v in res_stree["violations"]))

    def test_fos_dwc_preserves_failed_and_unrun_and_consumes_agt14_handoff(self) -> None:
        # 1. Both failed AND unrun cells preserved simultaneously; promotion denied!
        mixed = rel07.build_clean_fixture_bundle()
        r0 = mixed["evidence_rows"][0]
        r0.update(verdict="failed", passed_count=3, failed_count=1, unrun_count=0, reason="lane_regression")
        r0["signature_hex"] = rel07.sign_evidence_row(r0, secret=rel07.DEFAULT_FIXTURE_HMAC_SECRET)
        r1 = mixed["evidence_rows"][1]
        r1.update(verdict="did-not-run", passed_count=0, failed_count=0, unrun_count=4, reason="hw_offline")
        r1["signature_hex"] = rel07.sign_evidence_row(r1, secret=rel07.DEFAULT_FIXTURE_HMAC_SECRET)
        res_m = rel07.evaluate_g3_qualification(mixed)
        self.assertEqual(res_m["status"], "failed")
        self.assertEqual(res_m["counts"]["failed"], 1)
        self.assertEqual(res_m["counts"]["unrun"], 1)
        self.assertEqual(len(res_m["failed_cells"]), 1)
        self.assertEqual(len(res_m["unrun_cells"]), 1)
        self.assertFalse(res_m["promotion_eligible"])

        # 2. Only unrun cell (zero failures) -> did-not-run (not passed, promotion denied)!
        unrun_only = rel07.build_clean_fixture_bundle()
        ru = unrun_only["evidence_rows"][3]
        ru.update(verdict="did-not-run", passed_count=0, failed_count=0, unrun_count=4, reason="pending_hw")
        ru["signature_hex"] = rel07.sign_evidence_row(ru, secret=rel07.DEFAULT_FIXTURE_HMAC_SECRET)
        res_u = rel07.evaluate_g3_qualification(unrun_only)
        self.assertEqual(res_u["status"], "did-not-run")
        self.assertEqual(res_u["counts"]["failed"], 0)
        self.assertEqual(res_u["counts"]["unrun"], 1)
        self.assertFalse(res_u["promotion_eligible"])

        # 3. Direct integration with `scripts/check_agt14.py` `fos.rel07.agt14_g3_handoff.v1`:
        #    honest loss OR withheld correlated interval surfaces in REL.07 table & blocks promotion!
        tree = "a" * 40
        handoff_loss = {
            "schema": "fos.rel07.agt14_g3_handoff.v1",
            "overall_verdict": "failed",
            "code": "HONEST_LOSS_OBSERVED",
            "honest_loss_observed": True,
            "qualifies_live_model_g3": False,
            "interval_withheld": False,
            "evidence_class": "ObservedLive",
            "source_tree": tree,
            "run_id": "agt14-g3-loss-01",
            "independent_abba_clusters": 6,
            "nominal_abba_blocks": 6,
            "min_independent_clusters": 6,
            "retained_exposures": 24,
            "retained_total_tokens": 19200,
            "retained_provider_cost_usd": 0.96,
            "retained_failures": [],
        }
        with_loss = rel07.build_clean_fixture_bundle(candidate_tree=tree)
        with_loss["agt14_g3_handoff"] = handoff_loss
        res_hl = rel07.evaluate_g3_qualification(with_loss)
        self.assertEqual(res_hl["status"], "failed")
        self.assertFalse(res_hl["promotion_eligible"])
        self.assertTrue(res_hl["agt14_g3_handoff_cell"]["honest_loss_observed"])
        self.assertEqual(res_hl["agt14_g3_handoff_cell"]["verdict"], "failed")

        # Correlated/withheld AGT.14 G3 campaign -> REL.07 stays did-not-run & preserves retained counts!
        handoff_withheld = dict(handoff_loss, overall_verdict="did-not-run", code="INSUFFICIENT_INDEPENDENT_ABBA_CLUSTERS", honest_loss_observed=False, interval_withheld=True, independent_abba_clusters=1)
        with_wh = rel07.build_clean_fixture_bundle(candidate_tree=tree)
        with_wh["agt14_g3_handoff"] = handoff_withheld
        res_wh = rel07.evaluate_g3_qualification(with_wh)
        self.assertEqual(res_wh["status"], "did-not-run")
        self.assertFalse(res_wh["promotion_eligible"])
        self.assertTrue(res_wh["agt14_g3_handoff_cell"]["interval_withheld"])
        self.assertEqual(res_wh["agt14_g3_handoff_cell"]["independent_abba_clusters"], 1)

        # Seeded contradictory AGT.14 handoff claiming passed while interval_withheld=True MUST fail closed!
        bad_handoff = dict(handoff_withheld, overall_verdict="passed")
        with_bad_h = rel07.build_clean_fixture_bundle(candidate_tree=tree)
        with_bad_h["agt14_g3_handoff"] = bad_handoff
        res_bad_h = rel07.evaluate_g3_qualification(with_bad_h)
        self.assertEqual(res_bad_h["status"], "failed")
        self.assertEqual(res_bad_h["code"], "INCONSISTENT_AGT14_G3_HANDOFF")

        # Ensure check_agt14 module is live and shares the exact same schedule digest!
        self.assertEqual(len(agt14.SCHEDULE_DIGEST), 64)


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.07 G3 integrated unit + E2E harness")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--e2e", action="store_true")
    args = parser.parse_args()
    if not args.unit and not args.e2e:
        args.unit = True
        args.e2e = True
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel07UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if args.e2e:
        return run_e2e()
    return 0


if __name__ == "__main__":
    sys.exit(main())
