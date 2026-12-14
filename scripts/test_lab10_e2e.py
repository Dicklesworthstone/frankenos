#!/usr/bin/env python3
"""LAB.10 G0 readiness integrated unit + E2E harness (`fos-gsp` / `fos-zqz0o`).

Joins every required LAB.10 G0 readiness unit row against `models/` and
`registries/proof_manifest.toml` via `scripts/check_lab10.py`:
  - `fos-9me`: M1 bounded model (clean + premature-close + duplicate-settle mutants)
  - `fos-eo8`: M2 bounded model (clean + amplify-on-transfer + accept-stale-gen mutants)
  - `fos-lkr`: RC11 weak-memory publication fixture (Release/Acquire clean + Relaxed stale-read witness)
  - `fos-wa8`: Proof-lane manifest digest & scope verifier (clean + drop-m1, wrong-gate,
    wrong-owner, stale-input, stale-tool)
  - `fos-czq`: `fos-refine` independent history mapper (clean + empty, drop-required,
    premature-close, duplicate-commit, stale-accept).

Honest C5 three-state verdicts:
  - `--lane bounded-readiness` (default for unit/readiness fixture checks) validates all
    20 bounded/axiomatic/manifest/refinement controls and explicitly records
    `external_tlc_lane: "did-not-run"`, `external_genmc_lane: "did-not-run"`, and
    `qualifies_external_tlc_genmc: false`.
  - `--lane full-external` exits `2` (`did-not-run`) unless external TLC and GenMC lanes
    actually executed and passed.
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
import tempfile
import time
import unittest
import uuid
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab10 as lab10  # noqa: E402

CHECKER_SCRIPT = ROOT / "scripts" / "check_lab10.py"

FROZEN_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-9me-m1-clean", ["m1-check", "--mutant", "none"], 0),
    ("fos-9me-m1-premature-close-mutant", ["m1-check", "--mutant", "premature-close"], 1),
    ("fos-9me-m1-duplicate-settle-mutant", ["m1-check", "--mutant", "duplicate-settle"], 1),
    ("fos-9me-m1-close-with-guest-mutant", ["m1-check", "--mutant", "close-with-guest"], 1),
    ("fos-eo8-m2-clean", ["m2-check", "--mutant", "none"], 0),
    ("fos-eo8-m2-amplify-on-transfer-mutant", ["m2-check", "--mutant", "amplify-on-transfer"], 1),
    ("fos-eo8-m2-accept-stale-gen-mutant", ["m2-check", "--mutant", "accept-stale-gen"], 1),
    ("fos-eo8-m2-accept-revoked-object-mutant", ["m2-check", "--mutant", "accept-revoked-object"], 1),
    ("fos-lkr-wm-release-acquire-clean", ["weak-memory-check", "--ordering", "release-acquire"], 0),
    ("fos-lkr-wm-release-relaxed-stale-witness", ["weak-memory-check", "--ordering", "release-relaxed"], 1),
    ("fos-wa8-manifest-valid", ["manifest-check", "--mutate", "none"], 0),
    ("fos-wa8-manifest-drop-m1", ["manifest-check", "--mutate", "drop-m1"], 1),
    ("fos-wa8-manifest-wrong-gate", ["manifest-check", "--mutate", "wrong-gate"], 1),
    ("fos-wa8-manifest-wrong-owner", ["manifest-check", "--mutate", "wrong-owner"], 1),
    ("fos-wa8-manifest-stale-input", ["manifest-check", "--mutate", "stale-input"], 1),
    ("fos-wa8-manifest-stale-tool", ["manifest-check", "--mutate", "stale-tool"], 1),
    ("fos-wa8-manifest-wrong-input-path", ["manifest-check", "--mutate", "wrong-input-path"], 1),
    ("fos-wa8-manifest-unexpected-subject", ["manifest-check", "--mutate", "unexpected-subject"], 1),
    ("fos-czq-refine-valid-history", ["refine-check", "--case", "valid"], 0),
    ("fos-czq-refine-empty-rejected", ["refine-check", "--case", "empty"], 1),
    ("fos-czq-refine-drop-required-rejected", ["refine-check", "--case", "drop-required"], 1),
    ("fos-czq-refine-premature-close-rejected", ["refine-check", "--case", "premature-close"], 1),
    ("fos-czq-refine-duplicate-commit-rejected", ["refine-check", "--case", "duplicate-commit"], 1),
    ("fos-czq-refine-stale-accept-rejected", ["refine-check", "--case", "stale-accept"], 1),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def current_git_head() -> str:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def make_scratch_dir() -> Path:
    base = os.environ.get("BIG_SCRATCH") or tempfile.gettempdir()
    path = Path(base) / f"lab10-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def reconcile_events(
    events: list[dict[str, object]],
    expected_cases: list[str],
    expected_run: str,
) -> dict[str, object]:
    """Reconcile terminal events against frozen inventory; reject missing, duplicate, or foreign rows."""
    seen = Counter(str(e.get("case", "")) for e in events)
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    foreign_runs = [str(e.get("run", "")) for e in events if e.get("run") != expected_run]
    unexpected_cases = sorted(set(seen) - set(expected_cases))
    missing_cases = sorted(set(expected_cases) - set(seen))
    failed_cases = [
        str(e.get("case", ""))
        for e in events
        if e.get("first_divergence") is not None or e.get("leaked_canary") is not False
    ]
    passed_cases = [
        str(e.get("case", ""))
        for e in events
        if e.get("first_divergence") is None
        and e.get("leaked_canary") is False
        and e.get("run") == expected_run
        and str(e.get("case", "")) in expected_cases
    ]
    errors: list[str] = []
    if duplicates:
        errors.append(f"duplicate cases: {duplicates}")
    if foreign_runs:
        errors.append(f"foreign run IDs: {sorted(set(foreign_runs))}")
    if unexpected_cases:
        errors.append(f"unexpected cases: {unexpected_cases}")
    if missing_cases:
        errors.append(f"missing cases: {missing_cases}")
    if failed_cases:
        errors.append(f"failed cases: {failed_cases}")
    if len(passed_cases) != len(expected_cases) and not errors:
        errors.append(f"passed count {len(passed_cases)} != expected {len(expected_cases)}")
    return {
        "ok": not errors,
        "expected": len(expected_cases),
        "passed": len(passed_cases),
        "failed": len(failed_cases),
        "unrun": len(missing_cases),
        "duplicates": duplicates,
        "foreign_runs": sorted(set(foreign_runs)),
        "missing": missing_cases,
        "errors": errors,
    }


def validate_case(case_id: str, payload: dict[str, object]) -> str | None:
    checks: dict[str, Callable[[dict[str, object]], bool]] = {
        "fos-9me-m1-clean": lambda p: (
            p.get("status") == "passed"
            and isinstance(p.get("states_explored"), int)
            and int(p["states_explored"]) > 10
            and int(p.get("closed_states_reached", 0)) > 0
            and int(p.get("forced_finalize_reached", 0)) > 0
            and int(p.get("guests_exercised", 0)) > 0
        ),
        "fos-9me-m1-premature-close-mutant": lambda p: (
            p.get("status") == "failed"
            and "InvQuiescenceAtClose" in str(p.get("violated_invariant", ""))
            and p.get("first_bad_transition") == "CloseRegion(1)"
            and bool(p.get("minimized_trace"))
        ),
        "fos-9me-m1-duplicate-settle-mutant": lambda p: (
            p.get("status") == "failed"
            and "InvObligationLinearity" in str(p.get("violated_invariant", ""))
            and bool(p.get("minimized_trace"))
        ),
        "fos-9me-m1-close-with-guest-mutant": lambda p: (
            p.get("status") == "failed"
            and "InvQuiescenceAtClose" in str(p.get("violated_invariant", ""))
            and p.get("first_bad_transition") == "CloseRegion(1)"
            and bool(p.get("minimized_trace"))
        ),
        "fos-eo8-m2-clean": lambda p: (
            p.get("status") == "passed"
            and int(p.get("transfers_explored", 0)) > 0
            and int(p.get("slot_reuses_explored", 0)) > 0
            and int(p.get("tier2_revocations_explored", 0)) > 0
            and int(p.get("stale_probes_refused", 0)) > 0
            and int(p.get("revoked_probes_refused", 0)) > 0
        ),
        "fos-eo8-m2-amplify-on-transfer-mutant": lambda p: (
            p.get("status") == "failed"
            and "InvRightsNeverGrow" in str(p.get("violated_invariant", ""))
            and bool(p.get("minimized_trace"))
        ),
        "fos-eo8-m2-accept-stale-gen-mutant": lambda p: (
            p.get("status") == "failed"
            and "InvNoStaleOrRevokedAccess" in str(p.get("violated_invariant", ""))
            and bool(p.get("minimized_trace"))
        ),
        "fos-eo8-m2-accept-revoked-object-mutant": lambda p: (
            p.get("status") == "failed"
            and "InvNoStaleOrRevokedAccess" in str(p.get("violated_invariant", ""))
            and "Access_MUTANT_REVOKED" in str(p.get("first_bad_transition", ""))
            and bool(p.get("minimized_trace"))
        ),
        "fos-lkr-wm-release-acquire-clean": lambda p: (
            p.get("status") == "passed"
            and int(p.get("consistent_executions", 0)) == 2
            and int(p.get("stale_witness_count", -1)) == 0
        ),
        "fos-lkr-wm-release-relaxed-stale-witness": lambda p: (
            p.get("status") == "failed"
            and int(p.get("stale_witness_count", 0)) == 1
            and isinstance(p.get("stale_witness"), dict)
            and p["stale_witness"].get("r0_ready") == 1
            and p["stale_witness"].get("r1_payload") == 0
        ),
        "fos-wa8-manifest-valid": lambda p: (
            p.get("status") == "passed"
            and p.get("due_models_checked") == ["M1", "M2"]
            and p.get("mismatch_count") == 0
        ),
        "fos-wa8-manifest-drop-m1": lambda p: (
            isinstance(p.get("first_mismatch"), dict)
            and p["first_mismatch"].get("code") == "MissingSubject"
            and p["first_mismatch"].get("model_id") == "M1"
        ),
        "fos-wa8-manifest-wrong-gate": lambda p: (
            isinstance(p.get("first_mismatch"), dict)
            and p["first_mismatch"].get("code") == "GateMismatch"
        ),
        "fos-wa8-manifest-wrong-owner": lambda p: (
            isinstance(p.get("first_mismatch"), dict)
            and p["first_mismatch"].get("code") == "OwnerMismatch"
        ),
        "fos-wa8-manifest-stale-input": lambda p: (
            isinstance(p.get("first_mismatch"), dict)
            and p["first_mismatch"].get("code") == "StaleInputDigest"
        ),
        "fos-wa8-manifest-stale-tool": lambda p: (
            isinstance(p.get("first_mismatch"), dict)
            and p["first_mismatch"].get("code") == "StaleToolDigest"
        ),
        "fos-wa8-manifest-wrong-input-path": lambda p: (
            isinstance(p.get("first_mismatch"), dict)
            and p["first_mismatch"].get("code") == "WrongModelInputPath"
        ),
        "fos-wa8-manifest-unexpected-subject": lambda p: (
            isinstance(p.get("first_mismatch"), dict)
            and p["first_mismatch"].get("code") == "UnexpectedSubject"
        ),
        "fos-czq-refine-valid-history": lambda p: (
            p.get("status") == "passed"
            and p.get("terminal_region_phase") == "Closed"
            and p.get("missing_required_kinds") == []
        ),
        "fos-czq-refine-empty-rejected": lambda p: p.get("error_code") == "EmptyOrIncompleteHistory",
        "fos-czq-refine-drop-required-rejected": lambda p: (
            p.get("error_code") == "EmptyOrIncompleteHistory"
            and "TransferHandle" in list(p.get("missing_required_kinds", []))
        ),
        "fos-czq-refine-premature-close-rejected": lambda p: p.get("error_code") == "PrematureClose",
        "fos-czq-refine-duplicate-commit-rejected": lambda p: p.get("error_code") == "DuplicateCommit",
        "fos-czq-refine-stale-accept-rejected": lambda p: p.get("error_code") == "ReorderedGeneration",
    }
    fn = checks.get(case_id)
    if fn is None:
        return f"no validator for {case_id}"
    return None if fn(payload) else f"payload mismatch for {case_id}: {payload}"


def run_e2e(events_path: Path | None, lane: str) -> int:
    run_id = f"lab10-{uuid.uuid4().hex[:8]}"
    attempt = "attempt-1"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_LAB10_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []
    manifest_before = lab10.sha256_file(lab10.PROOF_MANIFEST_PATH)

    for step, (case_id, cli_args, expected_exit) in enumerate(FROZEN_CASES, start=1):
        env = os.environ.copy()
        env["FOS_LAB10_CANARY_TOKEN"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-IB", str(CHECKER_SCRIPT), *cli_args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = (canary in proc.stdout) or (canary in proc.stderr)
        payload: dict[str, object] | None = None
        try:
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = None

        divergence: str | None = None
        if proc.returncode != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
        elif payload is None:
            divergence = f"non-JSON stdout: {proc.stdout[:200]!r}"
        else:
            divergence = validate_case(case_id, payload)

        events.append(
            {
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": case_id,
                "tree": tree,
                "fixture": sha256_bytes(f"{case_id}:{' '.join(cli_args)}".encode())[:16],
                "expected": {"exit": expected_exit},
                "observed": {
                    "exit": proc.returncode,
                    "status": payload.get("status") if payload else None,
                },
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"python3 -IB scripts/check_lab10.py {' '.join(cli_args)}",
            }
        )

    manifest_after = lab10.sha256_file(lab10.PROOF_MANIFEST_PATH)
    reconciliation = reconcile_events(events, [c[0] for c in FROZEN_CASES], run_id)
    ext = lab10.probe_external_tools()

    out_events = events_path or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    missing_lanes: list[str] = []
    if lane == "full-external":
        if ext["external_tlc_lane"] != "passed":
            missing_lanes.append("external_tlc")
        if ext["external_genmc_lane"] != "passed":
            missing_lanes.append("external_genmc")

    if not reconciliation["ok"] or manifest_before != manifest_after:
        overall_status = "failed"
        exit_code = 1
    elif missing_lanes:
        overall_status = "did-not-run"
        exit_code = 2
    else:
        overall_status = "passed"
        exit_code = 0

    summary = {
        "run": run_id,
        "attempt": attempt,
        "tree": tree,
        "lane": lane,
        "evidence_class": "Simulated+Static",
        "status": overall_status,
        "qualifies_external_tlc_genmc": lane == "full-external" and exit_code == 0,
        "proof_manifest_sha256_unchanged": manifest_before == manifest_after,
        "reconciliation": reconciliation,
        "external_tools": ext,
        "missing_lanes": missing_lanes,
        "events_path": str(out_events),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return exit_code


class Lab10UnitTests(unittest.TestCase):
    def test_fos_9me_m1_clean_and_mutants(self) -> None:
        clean = lab10.check_m1("none")
        self.assertEqual(clean["status"], "passed")
        self.assertGreater(int(clean["states_explored"]), 10)
        self.assertGreater(int(clean["closed_states_reached"]), 0)
        self.assertGreater(int(clean["forced_finalize_reached"]), 0)

        premature = lab10.check_m1("premature-close")
        self.assertEqual(premature["status"], "failed")
        self.assertIn("InvQuiescenceAtClose", str(premature["violated_invariant"]))
        self.assertEqual(premature["first_bad_transition"], "CloseRegion(1)")

        dup = lab10.check_m1("duplicate-settle")
        self.assertEqual(dup["status"], "failed")
        self.assertIn("InvObligationLinearity", str(dup["violated_invariant"]))

    def test_fos_eo8_m2_clean_and_mutants(self) -> None:
        clean = lab10.check_m2("none")
        self.assertEqual(clean["status"], "passed")
        self.assertGreater(int(clean["transfers_explored"]), 0)
        self.assertGreater(int(clean["slot_reuses_explored"]), 0)

        amp = lab10.check_m2("amplify-on-transfer")
        self.assertEqual(amp["status"], "failed")
        self.assertIn("InvRightsNeverGrow", str(amp["violated_invariant"]))

        stale = lab10.check_m2("accept-stale-gen")
        self.assertEqual(stale["status"], "failed")
        self.assertIn("InvNoStaleOrRevokedAccess", str(stale["violated_invariant"]))

    def test_fos_lkr_weak_memory_clean_and_relaxed_mutant(self) -> None:
        clean = lab10.check_weak_memory("release-acquire")
        self.assertEqual(clean["status"], "passed")
        self.assertEqual(clean["stale_witness_count"], 0)

        weak = lab10.check_weak_memory("release-relaxed")
        self.assertEqual(weak["status"], "failed")
        self.assertEqual(weak["stale_witness_count"], 1)
        witness = weak["stale_witness"]
        if not isinstance(witness, dict):
            self.fail(f"expected dict stale_witness, got {witness!r}")
        self.assertEqual((witness["r0_ready"], witness["r1_payload"]), (1, 0))

    def test_fos_wa8_manifest_rejects_each_stale_dimension(self) -> None:
        m1 = lab10.check_m1("none")
        m2 = lab10.check_m2("none")
        base = lab10.build_valid_g0_receipts(m1, m2)
        self.assertEqual(lab10.check_manifest(lab10.PROOF_MANIFEST_PATH, base)["status"], "passed")

        for expected_code, mutator in (
            ("MissingSubject", lambda rs: [r for r in rs if r["id"] != "M2"]),
            ("GateMismatch", lambda rs: [{**rs[0], "due_gate": "G1"}, rs[1]]),
            ("OwnerMismatch", lambda rs: [{**rs[0], "owner": "NUC.01"}, rs[1]]),
            ("StaleInputDigest", lambda rs: [{**rs[0], "input_sha256": "f" * 64}, rs[1]]),
            ("StaleToolDigest", lambda rs: [rs[0], {**rs[1], "tool_digest": "other-tool"}]),
            ("MissingScopeOrNonClaims", lambda rs: [{**rs[0], "non_claims": []}, rs[1]]),
        ):
            res = lab10.check_manifest(lab10.PROOF_MANIFEST_PATH, mutator(base))
            self.assertEqual(res["status"], "failed", expected_code)
            fm = res["first_mismatch"]
            if not isinstance(fm, dict):
                self.fail(f"expected dict first_mismatch, got {fm!r}")
            self.assertEqual(fm["code"], expected_code)

    def test_fos_czq_refinement_accepts_valid_and_rejects_vacuity_and_faults(self) -> None:
        valid = lab10.check_refinement(lab10.canonical_valid_history())
        self.assertEqual(valid["status"], "passed")
        self.assertEqual(lab10.check_refinement([])["error_code"], "EmptyOrIncompleteHistory")

        dropped = [e for e in lab10.canonical_valid_history() if int(e["step"]) not in (6, 7, 8, 9)]
        dropped_res = lab10.check_refinement(dropped)
        self.assertEqual(dropped_res["error_code"], "EmptyOrIncompleteHistory")
        self.assertIn("TransferHandle", list(dropped_res["missing_required_kinds"]))

        no_abort = [e for e in lab10.canonical_valid_history() if e["kind"] != "AbortObligation"]
        self.assertEqual(lab10.check_refinement(no_abort)["error_code"], "PrematureClose")

        # Non-monotone step numbers and malformed missing-key events must fail closed.
        bad_step = [
            {"step": 5, "kind": "CarveChild"},
            {"step": 2, "kind": "RequestCancel"},
        ]
        self.assertEqual(lab10.check_refinement(bad_step)["error_code"], "NonMonotoneStep")
        malformed = [
            {"step": 1, "kind": "CarveChild"},
            {"step": 2, "kind": "ReserveObligation"},  # missing ticket
        ]
        self.assertEqual(lab10.check_refinement(malformed)["error_code"], "MalformedHistoryEvent")
        # Post-close use of a region-1 handle must fail (CloseRegion fences region-1 entries).
        post_close_dup = [
            *lab10.canonical_valid_history(),
            {"step": 15, "kind": "DuplicateHandle", "src_slot": 0, "dst_slot": 3, "gen": 1, "rights": 1},
        ]
        self.assertEqual(lab10.check_refinement(post_close_dup)["error_code"], "InvalidSourceHandle")

    def test_fos_gsp_reconciler_rejects_missing_duplicate_and_foreign_rows(self) -> None:
        expected = ["a", "b"]
        good = [
            {"run": "r1", "case": "a", "first_divergence": None, "leaked_canary": False},
            {"run": "r1", "case": "b", "first_divergence": None, "leaked_canary": False},
        ]
        self.assertTrue(reconcile_events(good, expected, "r1")["ok"])
        self.assertFalse(reconcile_events(good[:1], expected, "r1")["ok"])
        self.assertFalse(reconcile_events([*good, good[0]], expected, "r1")["ok"])
        foreign = [good[0], {**good[1], "run": "r-foreign"}]
        self.assertFalse(reconcile_events(foreign, expected, "r1")["ok"])
        # Omitted leaked_canary (None) must fail closed, never pass!
        missing_canary = [good[0], {"run": "r1", "case": "b", "first_divergence": None}]
        self.assertFalse(reconcile_events(missing_canary, expected, "r1")["ok"])

    def test_full_external_lane_exits_2_when_tlc_or_genmc_unrun(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--lane", "full-external"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout)
        try:
            summary = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"non-JSON summary from --lane full-external: {exc}: {proc.stdout!r}")
        self.assertEqual(summary["status"], "did-not-run")
        self.assertFalse(summary["qualifies_external_tlc_genmc"])
        self.assertIn("external_tlc", summary["missing_lanes"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.10 G0 readiness unit + E2E harness (fos-gsp).")
    parser.add_argument("--unit", action="store_true", help="Run focused unittest suite")
    parser.add_argument(
        "--lane",
        choices=("bounded-readiness", "full-external"),
        default="bounded-readiness",
        help="Execution lane: bounded-readiness (20 controls, honest external did-not-run) or full-external (exit 2 unless external TLC+GenMC ran)",
    )
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events output path")
    args, rest = parser.parse_known_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab10UnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if "-v" in rest else 1)
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1
    return run_e2e(args.events, args.lane)


if __name__ == "__main__":
    sys.exit(main())
