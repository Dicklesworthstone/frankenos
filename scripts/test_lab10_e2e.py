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
    the frozen bounded/axiomatic/manifest/refinement controls and explicitly records
    `external_tlc_lane: "did-not-run"`, `external_genmc_lane: "did-not-run"`, and
    `qualifies_external_tlc_genmc: false`.
  - `--lane full-external` also runs the TLC trace controls with FOS_TLC_JAR
    and the RC11 publication pair with FOS_GENMC. Standalone TLC state-space
    exhaustion remains a separate requirement.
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
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab10 as lab10  # noqa: E402
import genmc_publication as genmc
import oracle_readiness as oracle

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


WM_CASES = {
    "fos-lkr-wm-release-acquire-clean": "acquire",
    "fos-lkr-wm-release-relaxed-stale-witness": "relaxed",
}


def publication_expectation(order: str) -> dict:
    """Use the published litmus outcomes independently of the enumerator."""
    program = lab10.publication(lab10.read_publication(), "release-" + order)
    stale = order == "relaxed"
    outcomes = [dict(r0_ready=0, r1_payload=None), dict(r0_ready=1, r1_payload=42)]
    witness = None
    if stale:
        outcomes.append(dict(r0_ready=1, r1_payload=0))
        witness = dict(
            r0_ready=1, r1_payload=0, rf={"R_r": "W_r", "R_p": "I_p"}, sw=[],
            co=[["I_p", "W_p"], ["I_r", "W_r"]], fr=[["R_p", "W_p"]],
            schedule=["I_p: W(payload=0)", "I_r: W(ready=0)", "P0: W_rlx(payload=42)",
                      "P0: W_rel(ready=1)", "P1: R_relaxed(ready)->1 [rf=W_r]",
                      "P1: R_rlx(payload)->0 [rf=I_p]"],
        )
    return dict(
        model="WM-MP", unit="fos-lkr", evidence_class="Simulated",
        model_sha256=program.source_sha256, effective_sha256=sha256_bytes(program.effective),
        bounds=dict(threads=2, locations=["payload", "ready"], values=dict(payload=[0, 42], ready=[0, 1])),
        ordering="release-" + order, reader_ready_order=order, candidates_explored=3,
        consistent_executions=len(outcomes), consistent_outcomes=outcomes,
        status="failed" if stale else "passed", stale_witness_count=int(stale),
        first_mismatch_step=6 if stale else None, stale_witness=witness,
    )


def validate_publication(expected: dict, payload: dict) -> str | None:
    # Exact JSON types matter here. Python otherwise equates false with zero.
    for key, value in expected.items():
        try:
            if json.dumps(payload[key], sort_keys=True, allow_nan=False) == json.dumps(value, sort_keys=True):
                continue
        except (KeyError, ValueError, TypeError, RecursionError):
            pass
        return f"publication mismatch in {key}"
    return None


def validate_case(case_id: str, payload: dict[str, object]) -> str | None:
    if case_id in WM_CASES:
        try:
            return validate_publication(publication_expectation(WM_CASES[case_id]), payload)
        except (OSError, ValueError):
            return "missing or invalid publication fixture"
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
    return None if fn(payload) else f"payload mismatch for {case_id}"


# Expected first illegal source step, or None for a complete legal history.
TRACE_CASES = {
    "forced-finalize": None, "overdraw": 1, "outstanding-ticket": 13,
    "duplicate-commit": 13, "active-guest": 14, "revoke-transferred": None,
    "revoked-read": 9, "amplified-transfer": 6, "generation-skip": 8,
    "stale-read": 9, "current-as-stale": 9, "observed-cost": None,
    "false-refusal": 2, "missing-escrow": 6, "double-refund": 18, "hand-worked": None,
    "lt0-clean": None, "lt0-rights": 5, "lt0-stale": 9,
    "spent-root": None, "root-escrow": 2, "released-all": None, "retired-all": None,
    "still-held": 5, "fresh-object": 4,
}


def trace_matches(row: dict) -> bool:
    case = row.get("case")
    if not isinstance(case, str) or case not in TRACE_CASES:
        return False
    mismatch = TRACE_CASES[case]
    size = row.get("expected_steps")
    if (type(size) is not int or size <= 0
            or any(type(row.get(k)) is not int for k in ("exit", "states", "steps"))
            or row["states"] != row["steps"] + 1):
        return False
    if mismatch is None:
        return (row.get("status") == "passed" and row.get("exit") == 0
                and row["steps"] == size
                and "first_mismatch_step" not in row)
    return (row.get("status") == "failed" and row.get("exit") == 11
            and row.get("reason") == "no successor" and size >= mismatch
            and type(row.get("first_mismatch_step")) is int
            and row["first_mismatch_step"] == mismatch and row["steps"] == mismatch - 1)


def run_tlc_traces(scratch: Path) -> dict:
    """A successful query suite cannot qualify the separate standalone searches."""
    summary = dict(status="did-not-run", expected=len(TRACE_CASES), matched=0)
    try:
        proc = subprocess.run(
            [sys.executable, "-IB", str(ROOT / "scripts/test_fos_refine.py"), "Trace"],
            cwd=ROOT, capture_output=True, timeout=120, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return dict(summary, reason="trace suite unavailable or timed out")
    if proc.returncode == 2:
        return dict(summary, reason="provide Java and FOS_TLC_JAR")
    log = scratch / "tlc-traces.jsonl"
    with log.open("xb") as out:
        out.write(proc.stdout)
    summary.update(log=str(log), exit=proc.returncode, sha256=sha256_bytes(proc.stdout))
    try:
        rows = [oracle.decode(line) for line in proc.stdout.splitlines()]
    except (oracle.Invalid, oracle.Unavailable):
        return dict(summary, status="failed", reason="malformed TLC results")
    if not all(isinstance(row, dict) and isinstance(row.get("case"), str) for row in rows):
        return dict(summary, status="failed", reason="missing case identity")
    counts = Counter(row["case"] for row in rows)
    summary["matched"] = sum(counts[r["case"]] == 1 and trace_matches(r) for r in rows)
    if (any(n != 1 or name not in TRACE_CASES for name, n in counts.items())
            or any(r.get("status") != "did-not-run" and not trace_matches(r) for r in rows)):
        return dict(summary, status="failed", reason="unexpected TLC verdict")
    if any(r.get("status") == "did-not-run" for r in rows):
        return dict(summary, reason="incomplete TLC execution")
    if proc.returncode != 0 or summary["matched"] != len(TRACE_CASES):
        return dict(summary, status="failed", reason="suite failed or case inventory mismatch")
    return dict(summary, status="passed")


def run_e2e(events_path: Path | None, lane: str, tree: str) -> int:
    run_id = f"lab10-{uuid.uuid4().hex[:8]}"
    attempt = "attempt-1"
    scratch = make_scratch_dir()
    canary = f"CANARY_LAB10_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []
    publications = {}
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
            parsed = json.loads(proc.stdout, object_pairs_hook=oracle.unique)
            if isinstance(parsed, dict):
                payload = parsed
        except (ValueError, RecursionError):
            payload = None

        divergence: str | None = None
        expected = {"exit": expected_exit}
        observed = {"exit": proc.returncode}
        fixture = sha256_bytes(f"{case_id}:{' '.join(cli_args)}".encode())[:16]
        if leaked:
            divergence = "canary leaked"
        elif case_id in WM_CASES:
            order = WM_CASES[case_id]
            try:
                wanted = publication_expectation(order)
                expected["publication"] = wanted
                fixture = wanted["model_sha256"]
                divergence = validate_publication(wanted, payload or {})
                if proc.returncode != expected_exit:
                    divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
                if divergence is None and payload:
                    publications[order] = {key: payload[key] for key in wanted}
                    observed["publication"] = publications[order]
            except (OSError, ValueError):
                divergence = "missing or invalid publication fixture"
        elif proc.returncode != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
        elif payload is None:
            divergence = "missing or invalid JSON object"
        else:
            divergence = validate_case(case_id, payload)

        events.append(
            {
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": case_id,
                "tree": tree,
                "fixture": fixture,
                "expected": expected,
                "observed": {
                    **observed,
                    "status": payload.get("status") if payload and not divergence else None,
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
    traces = None
    publication = None
    if lane == "full-external":
        traces = run_tlc_traces(scratch)
        publication = genmc.run_pair(scratch, publications)
        ext["external_genmc_lane"] = publication["status"]
        ext["external_genmc_scope"] = publication["scope"]
        if traces["status"] == "did-not-run":
            missing_lanes.append("tlc_traces")
        if ext["external_tlc_lane"] != "passed":
            missing_lanes.append("external_tlc")
        if ext["external_genmc_lane"] == "did-not-run":
            missing_lanes.append("external_genmc")

    if (not reconciliation["ok"] or manifest_before != manifest_after
            or (traces and traces["status"] == "failed")
            or (publication and publication["status"] == "failed")):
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
        "tlc_traces": traces,
        "genmc_publication": publication,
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

    def test_publication_checks_the_executed_program_and_forbidden_outcome(self) -> None:
        scratch = make_scratch_dir()
        raw = lab10.read_publication()
        clean = lab10.publication(raw, "release-acquire")
        weak = lab10.publication(raw, "release-relaxed")
        self.assertEqual(clean.effective.count(b"memory_order_acquire"), 1)
        self.assertEqual(weak.effective, clean.effective.replace(b"memory_order_acquire", b"memory_order_relaxed"))
        self.assertEqual(lab10.check_weak_memory(fixture=scratch / "missing")["error_code"], "MissingFixture")
        for name, data, verdict in (
            ("original", raw, "passed"),
            ("empty", b"", "did-not-run"),
            ("oversize", raw + b" " * 65536, "failed"),
            ("weak", raw.replace(b"memory_order_acquire", b"memory_order_relaxed"), "failed"),
            ("store", raw.replace(b"memory_order_release", b"memory_order_relaxed"), "failed"),
            ("initial", raw.replace(b"payload = 0;", b"payload = 1;"), "failed"),
            ("skip", raw.replace(b"if (r0 == 1)", b"if (r0 == 0)"), "failed"),
            ("exists", raw.replace(b"1:r1=0", b"1:r1=42"), "failed"),
            ("extra", raw + b"\natomic_thread_fence(memory_order_seq_cst);", "failed"),
        ):
            with self.subTest(name=name):
                path = scratch / name
                with path.open("xb") as out:
                    out.write(data)
                result = lab10.check_weak_memory(fixture=path)
                self.assertEqual(result["status"], verdict)
                if verdict != "passed":
                    self.assertNotIn("consistent_executions", result)
                    self.assertNotIn("stale_witness", result)

    def test_publication_rejects_forged_receipts_even_with_matching_counts(self) -> None:
        for case, order in WM_CASES.items():
            p = lab10.check_weak_memory("release-" + order)
            self.assertIsNone(validate_case(case, p))
            for field in publication_expectation(order):
                missing = p.copy()
                del missing[field]
                self.assertIsNotNone(validate_case(case, missing), field)
            for bad in (dict(p, model_sha256="0" * 64), dict(p, effective_sha256=p["model_sha256"]),
                        dict(p, first_mismatch_step=5), dict(p, bounds={"threads": 2}),
                        dict(p, consistent_outcomes=[p["consistent_outcomes"][0]] * p["consistent_executions"]),
                        dict(p, stale_witness_count=bool(p["stale_witness_count"]))):
                self.assertIsNotNone(validate_case(case, bad))
            w = p["stale_witness"]
            if w:
                for bad in (dict(w, rf={"R_r": "W_r", "R_p": "W_p"}), dict(w, fr=[]),
                            dict(w, sw=[["W_r", "R_r"]]), dict(w, schedule=w["schedule"][:-1])):
                    self.assertIsNotNone(validate_case(case, dict(p, stale_witness=bad)))

    @unittest.skipUnless(os.environ.get("FOS_GENMC"), "set FOS_GENMC for the live RC11 controls")
    def test_genmc_checks_real_graphs_loaded_ir_and_fresh_writer(self) -> None:
        traces = {order: lab10.check_weak_memory("release-" + order) for order in WM_CASES.values()}
        result = genmc.run_pair(make_scratch_dir(), traces)
        self.assertEqual((result["status"], result["matched"]), ("passed", 2), result)
        clean, weak = result["cases"]
        self.assertEqual(clean["outcomes"], [[0, None], [1, 42]])
        self.assertEqual(weak["witness"]["rf"], {"R_r": "W_r", "R_p": "I_p"})
        for case in (clean, weak):
            cwd = Path(case["directory"])
            source = (cwd / "publication.ll").read_text()
            loaded = (cwd / "loaded.ll").read_text()
            with self.assertRaises(oracle.Invalid):
                genmc.check_loaded(source, loaded.replace("@ready release", "@ready monotonic"))
            stdout, stderr = (cwd / "stdout").read_text(), (cwd / "stderr").read_text()
            writer, code = case["writer"], case["exit"]
            for args in (("other", code, stdout, stderr), (writer, 1, stdout, stderr),
                         (writer, code, "", stderr), (writer, code, stdout, stderr + stderr),
                         (writer, code, stdout.replace("[(1, 2)]", "[INIT]"),
                          stderr.replace("[(1, 2)]", "[INIT]"))):
                with self.assertRaises(oracle.Invalid):
                    genmc.judge(case["order"], *args)
        with self.assertRaises(oracle.Invalid):
            genmc.judge("relaxed", writer, 0, stdout, stderr)
        traces["relaxed"]["effective_sha256"] = traces["acquire"]["effective_sha256"]
        self.assertEqual(genmc.run_pair(make_scratch_dir(), traces)["status"], "failed")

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

    def test_trace_verdict_binds_first_mismatch_and_denominator(self) -> None:
        clean = dict(case="lt0-clean", expected_steps=9, steps=9, states=10, status="passed", exit=0)
        stale = dict(clean, case="lt0-stale", steps=8, states=9, status="failed", exit=11,
                     reason="no successor", first_mismatch_step=9)
        self.assertTrue(trace_matches(clean))
        self.assertTrue(trace_matches(stale))
        for row in (dict(clean, steps=0, states=1), dict(clean, exit=False),
                    dict(clean, case="foreign"), dict(stale, first_mismatch_step=8),
                    dict(stale, exit=1), dict(stale, reason="tool error"), dict(stale, states=0)):
            self.assertFalse(trace_matches(row))

    def test_full_external_lane_exits_2_when_tlc_or_genmc_unrun(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--lane", "full-external"],
            cwd=str(ROOT),
            env=dict(os.environ, FOS_TLC_JAR="", FOS_GENMC=str(make_scratch_dir() / "missing")),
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
        self.assertIn("tlc_traces", summary["missing_lanes"])
        self.assertEqual(summary["tlc_traces"]["matched"], 0)
        self.assertIn("external_genmc", summary["missing_lanes"])
        self.assertEqual(summary["genmc_publication"]["matched"], 0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.10 G0 readiness unit + E2E harness (fos-gsp).")
    parser.add_argument("--unit", action="store_true", help="Run focused unittest suite")
    parser.add_argument(
        "--lane",
        choices=("bounded-readiness", "full-external"),
        default="bounded-readiness",
        help=f"Run {len(FROZEN_CASES)} local controls or include the external checks (exit 2 when incomplete)",
    )
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events output path")
    parser.add_argument("--tree", default="unbound", help="Full harness tree label from the snapshot export")
    args, rest = parser.parse_known_args(argv)
    if not re.fullmatch(r"(unbound|[0-9a-f]{40}|[0-9a-f]{64})", args.tree):
        parser.error("expected a full tree id")
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab10UnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if "-v" in rest else 1)
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1
    return run_e2e(args.events, args.lane, args.tree)


if __name__ == "__main__":
    sys.exit(main())
