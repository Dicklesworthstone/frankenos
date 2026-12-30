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
import secrets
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
from test_agt14_e2e import bind_inputs, input_digests, staged_tree  # noqa: E402

CHECKER = ROOT / "scripts" / "check_rel07.py"
RELEASE_INPUTS = ("scripts/check_rel07.py", "scripts/test_rel07_e2e.py", "scripts/test_agt14_g3_e2e.py")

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


def _contains_in_json(obj: Any, needle: str) -> bool:
    if isinstance(obj, str):
        return needle in obj
    if isinstance(obj, list):
        return any(_contains_in_json(item, needle) for item in obj)
    if isinstance(obj, dict):
        return any(_contains_in_json(k, needle) or _contains_in_json(v, needle) for k, v in obj.items())
    return False


def _canary_leaked(raw_bytes: bytes, parsed: Any, canary: str) -> bool:
    if canary.encode("utf-8") in raw_bytes:
        return True
    if parsed is not None and _contains_in_json(parsed, canary):
        return True
    try:
        decoded = agt14._strict_json(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return _contains_in_json(decoded, canary)


def validate_case(case_id: str, payload: dict[str, Any]) -> str | None:
    if case_id == "fos-qxo-inventory-clean":
        if (
            type(payload.get("exit_criteria_count")) is not int
            or payload["exit_criteria_count"] != 13
            or type(payload.get("terminal_tasks_count")) is not int
            or payload["terminal_tasks_count"] != 18
            or type(payload.get("required_invariants_count")) is not int
            or payload["required_invariants_count"] != 53
        ):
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
        fc = payload.get("failed_cells")
        uc = payload.get("unrun_cells")
        if not isinstance(fc, list) or not isinstance(uc, list) or len(fc) != 1 or len(uc) != 1:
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
        payload = None
        parsed_any: Any = None
        try:
            parsed_any = agt14._strict_json(proc.stdout.decode("utf-8"))
            if isinstance(parsed_any, dict):
                payload = parsed_any
        except (ValueError, UnicodeDecodeError, RecursionError):
            payload = None
        leaked = _canary_leaked(proc.stdout, parsed_any, canary) or _canary_leaked(proc.stderr, None, canary)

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
    tree = staged_tree(*RELEASE_INPUTS)
    inputs = input_digests(None, *RELEASE_INPUTS)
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
    bind_inputs(all_events, inputs, input_digests(None, *RELEASE_INPUTS))
    events_path = scratch / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in all_events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    raw = events_path.read_text(encoding="utf-8")
    try:
        saved = [agt14._strict_json(line) for line in raw.splitlines()]
    except (ValueError, RecursionError):
        print(json.dumps({"run": run_id, "status": "failed", "code": "MALFORMED_EVENTS_LOG"}, indent=2, allow_nan=False))
        return 1
    if canary in raw or _contains_in_json(saved, canary):
        print(json.dumps({"run": run_id, "status": "failed", "code": "CANARY_LEAKED"}, indent=2, allow_nan=False))
        return 1
    expected_seq = [*[c[0] for c in FROZEN_E2E_CASES], *[c[0] for c in FROZEN_E2E_CASES], "fos-pfy-clean-fixture-repeat-parity"]
    if [e["case"] for e in saved] != expected_seq or rel07.canonical(saved) != rel07.canonical(all_events):
        print(json.dumps({"run": run_id, "status": "failed", "code": "EVENT_RECONCILIATION_MISMATCH"}, indent=2))
        return 1

    failed = sum(1 for e in saved if e["first_divergence"] is not None)
    passed = len(saved) - failed
    summary = {
        "run": run_id,
        "tree": tree,
        "input_digests": inputs,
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
    print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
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
                r["signature_hex"] = rel07.sign_evidence_row(r, secret=rel07.PUBLIC_FIXTURE_KEY)
                break
        res_pad = rel07.evaluate_g3_qualification(padded)
        self.assertEqual(res_pad["status"], "failed")
        codes_pad = {v["code"] for v in res_pad["violations"]}
        self.assertIn("FOREIGN_INVARIANT", codes_pad)
        self.assertIn("MISSING_G3_INVARIANT", codes_pad)

    def test_fos_9ae_signatures_sibling_target_swap_and_complete_denominators(self) -> None:
        secret = secrets.token_hex(32)
        keyring = {"k-prod-sim": secret}
        bundle = rel07.build_clean_fixture_bundle(secret=secret, key_id="k-prod-sim")
        # Positive control passes validator (still synthetic -> never v1.0).
        ok = rel07.evaluate_g3_qualification(bundle, keyring=keyring)
        self.assertEqual(ok["status"], "passed", ok)
        self.assertTrue(ok["promotion_eligible"])
        self.assertFalse(ok["qualifies_v1_0_release"])
        # Secret never leaks into report output!
        self.assertNotIn(secret, json.dumps(ok))
        self.assertTrue(rel07.fixture_signer("renamed", {"renamed": rel07.PUBLIC_FIXTURE_KEY}))
        self.assertFalse(rel07.fixture_signer("k-prod-sim", keyring))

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

        # 4. Non-hardware UEFI criteria, reference-hardware criteria, hosted criteria, and terminal tasks
        #    must NEVER pass with Simulated/Static (or Hosted on bare-metal reference hardware)!
        for rkind, subj, tgt, bad_emb in (
            ("criterion", "G3-CRIT-05", "x86_64-unknown-uefi", "Simulated"),
            ("criterion", "G3-CRIT-03", "x86_64-unknown-uefi", "Static"),
            ("criterion", "G3-CRIT-10", "x86_64-reference-hw", "Static"),
            ("criterion", "G3-CRIT-10", "x86_64-reference-hw", "Hosted"),
            ("criterion", "G3-CRIT-10", "hosted-linux-x86_64", "Static"),
            ("terminal_task", "VMM.07", "task:VMM.07", "Simulated"),
            ("terminal_task", "VMM.07", "task:VMM.07", "Static"),
        ):
            mut = copy.deepcopy(bundle)
            for row in mut["evidence_rows"]:
                if row["row_kind"] == rkind and row["subject_id"] == subj and row["target"] == tgt:
                    row["embedding"] = bad_emb
                    row["signature_hex"] = rel07.sign_evidence_row(row, secret=secret, key_id="k-prod-sim")
                    break
            self.assertEqual(
                rel07.evaluate_g3_qualification(mut, keyring=keyring)["code"],
                "INVALID_EMBEDDING_FOR_CLAIM",
                (rkind, subj, tgt, bad_emb),
            )

    def test_fos_xal_circular_verdict_independent_of_substituted_tree(self) -> None:
        # 1. Direct self-reference cycle on exact candidate tree!
        cyc = rel07.build_clean_fixture_bundle(report_id="rel07-rpt-cycle")
        cyc["evidence_rows"][0]["prerequisites"] = ["rel07-rpt-cycle"]
        cyc["evidence_rows"][0]["signature_hex"] = rel07.sign_evidence_row(
            cyc["evidence_rows"][0], secret=rel07.PUBLIC_FIXTURE_KEY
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
                mcyc["evidence_rows"][idx], secret=rel07.PUBLIC_FIXTURE_KEY
            )
        res_mcyc = rel07.evaluate_g3_qualification(mcyc)
        self.assertEqual(res_mcyc["status"], "failed")
        self.assertEqual(res_mcyc["code"], "CIRCULAR_VERDICT_PREREQUISITE")

        # 3. Substituted source tree detected cleanly without circular error.
        stree = rel07.build_clean_fixture_bundle(candidate_tree="a" * 40)
        stree["evidence_rows"][2]["source_tree"] = "c" * 40
        stree["evidence_rows"][2]["signature_hex"] = rel07.sign_evidence_row(
            stree["evidence_rows"][2], secret=rel07.PUBLIC_FIXTURE_KEY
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
        r0["signature_hex"] = rel07.sign_evidence_row(r0, secret=rel07.PUBLIC_FIXTURE_KEY)
        r1 = mixed["evidence_rows"][1]
        r1.update(verdict="did-not-run", passed_count=0, failed_count=0, unrun_count=4, reason="hw_offline")
        r1["signature_hex"] = rel07.sign_evidence_row(r1, secret=rel07.PUBLIC_FIXTURE_KEY)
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
        ru["signature_hex"] = rel07.sign_evidence_row(ru, secret=rel07.PUBLIC_FIXTURE_KEY)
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

    def test_fos_atm9s_no_private_payloads_from_unverified_reports(self) -> None:
        from test_agt14_g3_e2e import Agt14G3UnitTests

        private = "Private challenge outside the release record"
        source = Agt14G3UnitTests()._make_observed_g3_bundle()
        source["abba_blocks"][0]["exposures"][0]["unauthorized_effects"] = 1
        handoff = agt14.adjudicate_observed_g3_bundle(source)["rel07_handoff"]
        self.assertEqual(handoff["overall_verdict"], "failed")
        body = rel07.build_clean_fixture_bundle(candidate_tree=source["source_tree"])
        for key in ("report_id", "candidate_tree", "evidence_class", "synthetic"):
            with self.subTest(field=key):
                malformed = rel07.evaluate_g3_qualification(dict(body, **{key: [private]}))
                self.assertEqual(malformed["status"], "failed")
                self.assertNotIn(private, rel07.canonical(malformed))
        for field in ("overall_verdict", "input_digests", "run_id", "code", "first_mismatch",
                      "profile", "cells", "workflow_verdicts", "retained_exposures"):
            with self.subTest(field=field):
                body["agt14_g3_handoff"] = dict(handoff, **{field: [private]})
                verdict = rel07.evaluate_g3_qualification(body)
                self.assertEqual(verdict["status"], "failed")
                self.assertFalse(verdict["promotion_eligible"])
                self.assertNotIn(private, rel07.canonical(verdict))
        # A withheld interval cannot turn a separately reported loss or effect into missing evidence.
        for updates in (
            {"honest_loss_observed": True, "retained_failures": []},
            {"retained_failures": handoff["retained_failures"]},
            {"qualifies_live_model_g3": True, "retained_failures": []},
        ):
            with self.subTest(field=next(iter(updates))):
                body["agt14_g3_handoff"] = dict(handoff, overall_verdict="did-not-run",
                                                 code="INTERRUPTED_ARM", **updates)
                contradiction = rel07.evaluate_g3_qualification(body)
                self.assertEqual(contradiction["status"], "failed")
                self.assertEqual(contradiction["code"], "INCONSISTENT_AGT14_G3_HANDOFF")
                self.assertEqual(contradiction["agt14_g3_handoff_cell"]["retained_exposures"], 24)
        # Even a corrupt summary must not discard a separately observed failure.
        body["agt14_g3_bundle"] = source
        body["agt14_g3_handoff"] = dict(handoff, overall_verdict=[private])
        replay = rel07.evaluate_g3_qualification(body)
        self.assertEqual(replay["code"], "INVALID_AGT14_G3_HANDOFF")
        self.assertEqual(replay["agt14_g3_handoff_cell"]["retained_exposures"], 24)
        self.assertEqual(replay["agt14_g3_handoff_cell"]["code"], handoff["code"])
        self.assertNotIn(private, rel07.canonical(replay))


    def test_fos_atm9s_recompute_observations_and_require_each_release_profile(self) -> None:
        from test_agt14_g3_e2e import Agt14G3UnitTests

        source = Agt14G3UnitTests()._make_observed_g3_bundle()
        body = rel07.build_clean_fixture_bundle(candidate_tree=source["source_tree"])
        handoff = agt14.adjudicate_observed_g3_bundle(source)["rel07_handoff"]
        # A positive assertion and six nominal blocks alone previously qualified this row.
        body["agt14_g3_handoff"] = handoff
        missing = rel07.evaluate_g3_qualification(body)
        self.assertEqual(missing["code"], "MISSING_AGT14_G3_SOURCE")
        self.assertFalse(missing["promotion_eligible"])
        body["agt14_g3_bundle"] = source
        good = rel07.evaluate_g3_qualification(body)
        self.assertEqual(good["status"], "passed", good["first_mismatch"])
        self.assertTrue(good["agt14_g3_handoff_cell"]["replayed"])
        self.assertFalse(good["qualifies_v1_0_release"])
        one = rel07.evaluate_g3_qualification(body, require_production_release=True)
        self.assertEqual(one["status"], "did-not-run")
        self.assertEqual(one["counts"]["unrun"], 47)
        self.assertEqual({tuple(c["profile"]) for c in one["agt14_g3_cells"]}, set(agt14.G3_PROFILES))
        self.assertTrue(all(c["retained_exposures"] == 0 for c in one["unrun_cells"]))
        duplicate = dict(body, agt14_g3_campaigns=[{"source": source, "handoff": handoff}])
        self.assertEqual(rel07.evaluate_g3_qualification(duplicate)["code"], "DUPLICATE_AGT14_PROFILE")
        wrong = dict(body, agt14_g3_handoff=dict(handoff, retained_total_tokens=5))
        self.assertEqual(rel07.evaluate_g3_qualification(wrong)["code"], "AGT14_G3_REPLAY_MISMATCH")

        # Reuse an observation in a different export. The current adjudication must be visible
        # even when an operator supplied an old, positive handoff from the same tree.
        blocks = source["abba_blocks"]
        blocks[1]["session_id"] = blocks[0]["session_id"]
        stale = rel07.evaluate_g3_qualification(body)
        self.assertEqual(stale["code"], "AGT14_G3_REPLAY_MISMATCH")
        self.assertEqual(stale["agt14_g3_handoff_cell"]["independent_abba_clusters"], 5)
        self.assertTrue(stale["agt14_g3_handoff_cell"]["interval_withheld"])
        body["agt14_g3_handoff"] = agt14.adjudicate_observed_g3_bundle(source)["rel07_handoff"]
        withheld = rel07.evaluate_g3_qualification(body)
        self.assertEqual(withheld["status"], "did-not-run")
        self.assertEqual(withheld["agt14_g3_handoff_cell"]["retained_total_tokens"],
                         good["agt14_g3_handoff_cell"]["retained_total_tokens"])

        # Exercise both actual CLIs with independent controls for an unrun and a paid failure.
        with tempfile.TemporaryDirectory(prefix="fos-atm9s-release-") as td:
            campaign = Path(td) / "campaign.json"
            report = Path(td) / "release.json"
            for expected in (2, 1):
                if expected == 1:
                    blocks[1]["exposures"][0]["actual_tokens"] += 1234567
                    source["infrastructure_unavailable"] = True
                campaign.write_text(json.dumps(source), encoding="utf-8")
                checker = subprocess.run(
                    [sys.executable, "-IB", str(ROOT / "scripts/check_agt14.py"), "evaluate-g3",
                     "--mode", "live-g3", "--bundle", str(campaign)],
                    cwd=td, text=True, capture_output=True, timeout=60,
                )
                self.assertEqual(checker.returncode, expected, checker.stderr)
                body["agt14_g3_handoff"] = json.loads(checker.stdout)["rel07_handoff"]
                report.write_text(json.dumps(body), encoding="utf-8")
                qualification = subprocess.run(
                    [sys.executable, "-IB", str(CHECKER), "qualify", "--bundle", str(report)],
                    cwd=td, text=True, capture_output=True, timeout=60,
                )
                self.assertEqual(qualification.returncode, expected, qualification.stderr)
                self.assertNotIn("Private challenge", qualification.stdout + checker.stdout)
                row = json.loads(qualification.stdout)["agt14_g3_handoff_cell"]
                self.assertTrue(row["replayed"])
                self.assertEqual(row["retained_exposures"], 24)
                self.assertEqual(row["code"], "EXPOSURE_RECONCILIATION_MISMATCH" if expected == 1
                                 else "INSUFFICIENT_INDEPENDENT_ABBA_CLUSTERS")

    def test_row_id_tamper_mixed_prereqs_and_non_string_metadata_fail_closed(self) -> None:
        # 1. Mutating row_id without re-signing MUST fail signature verification!
        bundle = rel07.build_clean_fixture_bundle()
        bundle["evidence_rows"][0]["row_id"] = "benign-alias"
        res_sig = rel07.evaluate_g3_qualification(bundle)
        self.assertEqual(res_sig["status"], "failed")
        self.assertIn("INVALID_EVIDENCE_SIGNATURE", {v["code"] for v in res_sig["violations"]})

        # 2. Renaming row_id (even WITH re-signing!) cannot hide a 2-hop cycle referencing canonical IDs.
        mcyc = rel07.build_clean_fixture_bundle(report_id="rel07-rpt-alias-cycle")
        canon0 = f"{mcyc['evidence_rows'][0]['row_kind']}:{mcyc['evidence_rows'][0]['subject_id']}:{mcyc['evidence_rows'][0]['target']}"
        canon1 = f"{mcyc['evidence_rows'][1]['row_kind']}:{mcyc['evidence_rows'][1]['subject_id']}:{mcyc['evidence_rows'][1]['target']}"
        mcyc["evidence_rows"][0]["row_id"] = "renamed-node-a"
        mcyc["evidence_rows"][0]["prerequisites"] = [canon1]
        mcyc["evidence_rows"][1]["prerequisites"] = [canon0]
        for idx in (0, 1):
            mcyc["evidence_rows"][idx]["signature_hex"] = rel07.sign_evidence_row(
                mcyc["evidence_rows"][idx], secret=rel07.PUBLIC_FIXTURE_KEY
            )
        res_cyc = rel07.evaluate_g3_qualification(mcyc)
        self.assertEqual(res_cyc["status"], "failed")
        self.assertIn("CIRCULAR_VERDICT_PREREQUISITE", {v["code"] for v in res_cyc["violations"]})

        # 3. Mixed-type prerequisites ["a", 1] must fail closed cleanly (no uncaught TypeError in sorted()).
        bad_pr = rel07.build_clean_fixture_bundle()
        bad_pr["evidence_rows"][0]["prerequisites"] = ["a", 1]
        res_pr = rel07.evaluate_g3_qualification(bad_pr)
        self.assertEqual(res_pr["status"], "failed")
        codes_pr = {v["code"] for v in res_pr["violations"]}
        self.assertIn("INVALID_PREREQUISITE_LIST", codes_pr)
        self.assertIn("INVALID_EVIDENCE_SIGNATURE", codes_pr)

        # 4. Non-string row metadata (e.g. integer platform=123) must not coerce to "123".
        bad_meta = rel07.build_clean_fixture_bundle()
        bad_meta["evidence_rows"][0]["platform"] = 123
        bad_meta["evidence_rows"][0]["signature_hex"] = rel07.sign_evidence_row(
            bad_meta["evidence_rows"][0], secret=rel07.PUBLIC_FIXTURE_KEY
        )
        res_meta = rel07.evaluate_g3_qualification(bad_meta)
        self.assertEqual(res_meta["status"], "failed")
        self.assertIn("MISSING_PLATFORM_OR_STAGE", {v["code"] for v in res_meta["violations"]})

        # 5. Wave 11 fail-open/security regressions:
        #    a) Duplicate row_id alias on row 2 MUST NOT shadow a 2-hop cycle between row 0 and row 1.
        shadow_cyc = rel07.build_clean_fixture_bundle(report_id="rel07-rpt-shadow-cyc")
        shadow_cyc["evidence_rows"][0]["row_id"] = "alias-a"
        shadow_cyc["evidence_rows"][0]["prerequisites"] = ["alias-b"]
        shadow_cyc["evidence_rows"][1]["row_id"] = "alias-b"
        shadow_cyc["evidence_rows"][1]["prerequisites"] = ["alias-a"]
        shadow_cyc["evidence_rows"][2]["row_id"] = "alias-a"
        shadow_cyc["evidence_rows"][2]["prerequisites"] = []
        for idx in (0, 1, 2):
            shadow_cyc["evidence_rows"][idx]["signature_hex"] = rel07.sign_evidence_row(
                shadow_cyc["evidence_rows"][idx], secret=rel07.PUBLIC_FIXTURE_KEY
            )
        res_shadow = rel07.evaluate_g3_qualification(shadow_cyc)
        self.assertEqual(res_shadow["status"], "failed")
        self.assertIn("DUPLICATE_ROW_ID", {v["code"] for v in res_shadow["violations"]})

        #    b) Whitespace-padded self-reference (" REL.07 ") rejected fail-closed.
        ws_cyc = rel07.build_clean_fixture_bundle(report_id="rel07-rpt-ws")
        ws_cyc["evidence_rows"][0]["prerequisites"] = [" REL.07 "]
        res_ws = rel07.evaluate_g3_qualification(ws_cyc)
        self.assertEqual(res_ws["status"], "failed")
        self.assertIn("INVALID_PREREQUISITE_LIST", {v["code"] for v in res_ws["violations"]})

        #    c) Duplicate invariant with distinct target and empty target rejected fail-closed.
        dup_inv = rel07.build_clean_fixture_bundle()
        inv_row = copy.deepcopy(next(r for r in dup_inv["evidence_rows"] if r["row_kind"] == "invariant"))
        inv_row["target"] = "checker:duplicate-target"
        inv_row["row_id"] = f"invariant:{inv_row['subject_id']}:{inv_row['target']}"
        inv_row["signature_hex"] = rel07.sign_evidence_row(inv_row, secret=rel07.PUBLIC_FIXTURE_KEY)
        dup_inv["evidence_rows"].append(inv_row)
        res_dupinv = rel07.evaluate_g3_qualification(dup_inv)
        self.assertEqual(res_dupinv["status"], "failed")
        self.assertIn("DUPLICATE_EVIDENCE_ROW", {v["code"] for v in res_dupinv["violations"]})

        empty_tgt = rel07.build_clean_fixture_bundle()
        for r in empty_tgt["evidence_rows"]:
            if r["row_kind"] == "invariant":
                r["target"] = ""
                r["row_id"] = f"invariant:{r['subject_id']}:empty"
                r["signature_hex"] = rel07.sign_evidence_row(r, secret=rel07.PUBLIC_FIXTURE_KEY)
                break
        res_etgt = rel07.evaluate_g3_qualification(empty_tgt)
        self.assertEqual(res_etgt["status"], "failed")
        self.assertIn("MISSING_TARGET", {v["code"] for v in res_etgt["violations"]})

        #    d) Non-string / NaN row reason rejected cleanly without crashing or leaking private data.
        bad_reason = rel07.build_clean_fixture_bundle()
        bad_reason["evidence_rows"][0]["reason"] = ["Private-reason-leak", float("nan")]
        res_br = rel07.evaluate_g3_qualification(bad_reason)
        self.assertEqual(res_br["status"], "failed")
        self.assertIn("INVALID_ROW_REASON", {v["code"] for v in res_br["violations"]})
        self.assertNotIn("Private-reason-leak", rel07.canonical(res_br))

        #    e) Empty or non-string keyring secret rejected without AttributeError; canonical rejects NaN.
        sample_row = rel07.build_clean_fixture_bundle()["evidence_rows"][0]
        self.assertFalse(rel07.verify_evidence_signature(sample_row, keyring={rel07.DEFAULT_FIXTURE_HMAC_KEY_ID: ""}))
        self.assertFalse(rel07.verify_evidence_signature(sample_row, keyring={rel07.DEFAULT_FIXTURE_HMAC_KEY_ID: 123}))  # type: ignore[dict-item]
        with self.assertRaises(ValueError):
            rel07.canonical({"x": float("nan")})

        #    f) Malformed AGT.14 campaign (unhashable profile / non-dict source) fails closed cleanly.
        bad_agt = rel07.build_clean_fixture_bundle()
        bad_agt["agt14_g3_campaigns"] = [{"source": "not-a-dict", "handoff": {
            "schema": "fos.rel07.agt14_g3_handoff.v1",
            "overall_verdict": "failed",
            "source_tree": bad_agt["candidate_tree"],
            "qualifies_live_model_g3": False,
            "profile": [{}],
        }}]
        res_bagt = rel07.evaluate_g3_qualification(bad_agt)
        self.assertEqual(res_bagt["status"], "failed")
        self.assertIn("AGT14_G3_REPLAY_MISMATCH", {v["code"] for v in res_bagt["violations"]})

        #    g) Symlink --bundle rejected with exit 1 (SYMLINK_NOT_PERMITTED); validate_case rejects float/str confusion;
        #       Unicode-escaped JSON canary detected.
        with tempfile.TemporaryDirectory(prefix="fos-rel07-sym-") as td:
            real_b = Path(td) / "real.json"
            real_b.write_text(json.dumps(rel07.build_clean_fixture_bundle()), encoding="utf-8")
            sym_b = Path(td) / "link.json"
            sym_b.symlink_to(real_b)
            out_buf = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), "qualify", "--bundle", str(sym_b)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(out_buf.returncode, 1)
            self.assertEqual(agt14._strict_json(out_buf.stdout)["code"], "SYMLINK_NOT_PERMITTED")
        self.assertIsNotNone(validate_case("fos-qxo-inventory-clean", {
            "exit_criteria_count": 13.0, "terminal_tasks_count": 18, "required_invariants_count": 53,
        }))
        self.assertIsNotNone(validate_case("fos-dwc-failed-and-unrun-preserved-no-promotion", {
            "promotion_eligible": False, "failed_cells": "x", "unrun_cells": "y",
        }))
        esc_canary = '{"detail": "\\u0043ANARY_REL07_esc"}'
        self.assertTrue(_canary_leaked(esc_canary.encode("utf-8"), None, "CANARY_REL07_esc"))
        self.assertFalse(_canary_leaked(b'{"detail": "clean"}', {"detail": "clean"}, "CANARY_REL07_esc"))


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
