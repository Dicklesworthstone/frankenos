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
  - `--lane full-external` also runs the TLC trace controls and both standalone
    searches with FOS_TLC_JAR and the RC11 publication pair with the GOV.09 kit or FOS_GENMC.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import uuid
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab10 as lab10  # noqa: E402
import fos_refine as refine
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
    ("fos-wa8-manifest-stale-producer", ["manifest-check", "--mutate", "stale-producer"], 1),
    ("fos-wa8-manifest-swap-models", ["manifest-check", "--mutate", "swap-models"], 1),
    ("fos-wa8-manifest-reduced-depth", ["manifest-check", "--mutate", "reduced-depth"], 1),
    ("fos-wa8-manifest-false-count", ["manifest-check", "--mutate", "false-count"], 1),
    ("fos-czq-refine-valid-history", ["refine-check", "--case", "valid"], 0),
    ("fos-czq-refine-empty-rejected", ["refine-check", "--case", "empty"], 1),
    ("fos-czq-refine-drop-required-rejected", ["refine-check", "--case", "drop-required"], 1),
    ("fos-czq-refine-premature-close-rejected", ["refine-check", "--case", "premature-close"], 1),
    ("fos-czq-refine-duplicate-commit-rejected", ["refine-check", "--case", "duplicate-commit"], 1),
    ("fos-czq-refine-stale-accept-rejected", ["refine-check", "--case", "stale-accept"], 1),
)


MAX_JSON_DEPTH = 128


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _to_bytes(value: object) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace")
    return b""


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _check_json_depth(value: object, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        if isinstance(cur, dict):
            nxt = depth + 1
            for item in cur.values():
                if isinstance(item, (dict, list)):
                    stack.append((item, nxt))
        elif isinstance(cur, list):
            nxt = depth + 1
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, nxt))


def _strict_json_loads(raw: str | bytes) -> object:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=oracle.unique,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, TypeError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    _check_json_depth(parsed)
    return parsed


def _contains_canary(obj: object, canary: str) -> bool:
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


def _text_contains_canary(raw: bytes | str | None, canary: str) -> bool:
    if not canary or not raw:
        return False
    if isinstance(raw, bytes):
        if canary.encode() in raw:
            return True
        text = raw.decode("utf-8", errors="replace")
    else:
        text = raw
        if canary in text:
            return True
    if "\\" in text:
        try:
            if _contains_canary(json.loads(text), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in text.splitlines():
            if "\\" not in line:
                continue
            try:
                if _contains_canary(json.loads(line), canary):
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


def make_scratch_dir() -> Path:
    raw = os.environ.get("BIG_SCRATCH", "").strip()
    root_res = ROOT.resolve()
    base = Path(tempfile.gettempdir()).resolve()
    if raw:
        try:
            cand = Path(raw).resolve()
            if cand != root_res and root_res not in cand.parents:
                base = cand
        except OSError:
            pass
    path = base / f"lab10-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def cleanup_scratch(
    scratch: Path,
    out_events: Path,
    exit_code: int,
    *,
    remove_all: bool = False,
) -> None:
    """Clean scratch on passing runs; keep everything on failed or did-not-run runs (fos-twvy0)."""
    if exit_code != 0 or not scratch.exists():
        return
    resolved_scratch = scratch.resolve()
    resolved_events = out_events.resolve()
    if remove_all or not resolved_events.is_relative_to(resolved_scratch):
        shutil.rmtree(scratch, ignore_errors=True)
        return
    for child in list(scratch.iterdir()):
        if child.resolve() == resolved_events:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)
        else:
            try:
                child.unlink(missing_ok=True)
            except OSError:
                pass


def reconcile_events(
    events: list[dict[str, object]],
    expected_cases: list[str],
    expected_run: str,
) -> dict[str, object]:
    """Reconcile terminal events against frozen inventory; reject missing, duplicate, or foreign rows."""
    dict_events: list[dict[str, object]] = []
    malformed_rows = 0
    for e in events:
        if not isinstance(e, dict) or not isinstance(e.get("case"), str) or not e["case"]:
            malformed_rows += 1
            continue
        dict_events.append(e)
    seen = Counter(str(e["case"]) for e in dict_events)
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    foreign_runs = [str(e.get("run", "")) for e in dict_events if e.get("run") != expected_run]
    unexpected_cases = sorted(set(seen) - set(expected_cases))
    missing_cases = sorted(set(expected_cases) - set(seen))
    failed_cases, passed_cases, unavailable = [], [], []
    for e in dict_events:
        case = str(e["case"])
        if case not in expected_cases or seen[case] != 1:
            continue
        unavail_val = e.get("unavailable")
        if (e.get("leaked_canary") is not False or e.get("run") != expected_run
                or "first_divergence" not in e
                or (unavail_val is not None and not isinstance(unavail_val, bool))):
            failed_cases.append(case)
        elif unavail_val is True:
            unavailable.append(case)
        elif e["first_divergence"] is not None:
            failed_cases.append(case)
        else:
            passed_cases.append(case)
    errors: list[str] = []
    if not expected_cases or len(set(expected_cases)) != len(expected_cases):
        errors.append("empty or duplicate expected case inventory")
    if malformed_rows:
        errors.append(f"malformed event rows: {malformed_rows}")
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
    if len(passed_cases) + len(unavailable) != len(expected_cases) and not errors:
        errors.append(f"passed count {len(passed_cases)} != expected {len(expected_cases)}")
    return {
        "ok": not errors and not unavailable,
        "status": "failed" if errors else "did-not-run" if unavailable else "passed",
        "expected": len(expected_cases),
        "passed": len(passed_cases),
        "failed": len(failed_cases) + len(set(duplicates).intersection(expected_cases)) + malformed_rows,
        "unrun": len(missing_cases) + len(unavailable),
        "unavailable": unavailable,
        "duplicates": duplicates,
        "foreign_runs": sorted(set(foreign_runs)),
        "missing": missing_cases,
        "errors": errors,
    }


WM_CASES = {
    "fos-lkr-wm-release-acquire-clean": "acquire",
    "fos-lkr-wm-release-relaxed-stale-witness": "relaxed",
}

MANIFEST_FAILURES = {
    "fos-wa8-manifest-drop-m1": [("MissingSubject", "M1")],
    "fos-wa8-manifest-wrong-gate": [("GateMismatch", "M1")],
    "fos-wa8-manifest-wrong-owner": [("OwnerMismatch", "M2")],
    "fos-wa8-manifest-stale-input": [("StaleInputDigest", "M1")],
    "fos-wa8-manifest-stale-tool": [("StaleToolDigest", "M2")],
    "fos-wa8-manifest-wrong-input-path": [("WrongModelInputPath", "M1")],
    "fos-wa8-manifest-unexpected-subject": [("UnexpectedSubject", "M99")],
    "fos-wa8-manifest-stale-producer": [("StaleInputDigest", "M1")],
    "fos-wa8-manifest-swap-models": [("OwnerMismatch", "M1"), ("OwnerMismatch", "M2")],
    "fos-wa8-manifest-reduced-depth": [("ReplayMismatch", "M1")],
    "fos-wa8-manifest-false-count": [("ReplayMismatch", "M2")],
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
    if case_id in MANIFEST_FAILURES or case_id == "fos-wa8-manifest-valid":
        expected = MANIFEST_FAILURES.get(case_id, [])
        observed = payload.get("mismatches")
        if (payload.get("status") != ("failed" if expected else "passed")
                or payload.get("manifest_sha256") != lab10.sha256_file(lab10.PROOF_MANIFEST_PATH)
                or payload.get("due_models_checked") != ["M1", "M2"]
                or type(payload.get("mismatch_count")) is not int
                or payload["mismatch_count"] != len(expected)
                or not isinstance(observed, list) or len(observed) != len(expected)
                or not all(isinstance(m, dict) for m in observed)
                or [(m.get("code"), m.get("model_id")) for m in observed] != expected
                or "first_mismatch" not in payload
                or payload["first_mismatch"] != (observed[0] if observed else None)):
            return "manifest evidence mismatch"
        return None
    if case_id in WM_CASES:
        try:
            return validate_publication(publication_expectation(WM_CASES[case_id]), payload)
        except (OSError, ValueError):
            return "missing or invalid publication fixture"
    def is_pos_int(v: object, minimum: int = 1) -> bool:
        return type(v) is int and v >= minimum

    def is_trace(v: object) -> bool:
        return isinstance(v, list) and bool(v) and all(isinstance(item, str) and item for item in v)

    checks: dict[str, Callable[[dict[str, object]], bool]] = {
        "fos-9me-m1-clean": lambda p: (
            p.get("status") == "passed"
            and is_pos_int(p.get("states_explored"), 11)
            and is_pos_int(p.get("closed_states_reached"))
            and is_pos_int(p.get("forced_finalize_reached"))
            and is_pos_int(p.get("guests_exercised"))
        ),
        "fos-9me-m1-premature-close-mutant": lambda p: (
            p.get("status") == "failed"
            and isinstance(p.get("violated_invariant"), str)
            and "InvQuiescenceAtClose" in p["violated_invariant"]
            and p.get("first_bad_transition") == "CloseRegion(1)"
            and is_trace(p.get("minimized_trace"))
        ),
        "fos-9me-m1-duplicate-settle-mutant": lambda p: (
            p.get("status") == "failed"
            and isinstance(p.get("violated_invariant"), str)
            and "InvObligationLinearity" in p["violated_invariant"]
            and is_trace(p.get("minimized_trace"))
        ),
        "fos-9me-m1-close-with-guest-mutant": lambda p: (
            p.get("status") == "failed"
            and isinstance(p.get("violated_invariant"), str)
            and "InvQuiescenceAtClose" in p["violated_invariant"]
            and p.get("first_bad_transition") == "CloseRegion(1)"
            and is_trace(p.get("minimized_trace"))
        ),
        "fos-eo8-m2-clean": lambda p: (
            p.get("status") == "passed"
            and is_pos_int(p.get("transfers_explored"))
            and is_pos_int(p.get("slot_reuses_explored"))
            and is_pos_int(p.get("tier2_revocations_explored"))
            and is_pos_int(p.get("stale_probes_refused"))
            and is_pos_int(p.get("revoked_probes_refused"))
        ),
        "fos-eo8-m2-amplify-on-transfer-mutant": lambda p: (
            p.get("status") == "failed"
            and isinstance(p.get("violated_invariant"), str)
            and "InvRightsNeverGrow" in p["violated_invariant"]
            and is_trace(p.get("minimized_trace"))
        ),
        "fos-eo8-m2-accept-stale-gen-mutant": lambda p: (
            p.get("status") == "failed"
            and isinstance(p.get("violated_invariant"), str)
            and "InvNoStaleOrRevokedAccess" in p["violated_invariant"]
            and is_trace(p.get("minimized_trace"))
        ),
        "fos-eo8-m2-accept-revoked-object-mutant": lambda p: (
            p.get("status") == "failed"
            and isinstance(p.get("violated_invariant"), str)
            and "InvNoStaleOrRevokedAccess" in p["violated_invariant"]
            and isinstance(p.get("first_bad_transition"), str)
            and "Access_MUTANT_REVOKED" in p["first_bad_transition"]
            and is_trace(p.get("minimized_trace"))
        ),
        "fos-czq-refine-valid-history": lambda p: (
            p.get("status") == "passed"
            and p.get("error_code") is None
            and p.get("terminal_region_phase") == "Closed"
            and p.get("missing_required_kinds") == []
        ),
        "fos-czq-refine-empty-rejected": lambda p: (
            p.get("status") == "failed" and p.get("error_code") == "EmptyOrIncompleteHistory"
        ),
        "fos-czq-refine-drop-required-rejected": lambda p: (
            p.get("status") == "failed"
            and p.get("error_code") == "EmptyOrIncompleteHistory"
            and isinstance(p.get("missing_required_kinds"), list)
            and "TransferHandle" in p["missing_required_kinds"]
        ),
        "fos-czq-refine-premature-close-rejected": lambda p: (
            p.get("status") == "failed" and p.get("error_code") == "PrematureClose"
        ),
        "fos-czq-refine-duplicate-commit-rejected": lambda p: (
            p.get("status") == "failed" and p.get("error_code") == "DuplicateCommit"
        ),
        "fos-czq-refine-stale-accept-rejected": lambda p: (
            p.get("status") == "failed" and p.get("error_code") == "ReorderedGeneration"
        ),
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
    "stale-read": 9, "current-as-stale": 9, "stale-without-read": 9, "observed-cost": None,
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
    except subprocess.TimeoutExpired:
        return dict(summary, status="failed", reason="trace suite timed out")
    except OSError:
        return dict(summary, reason="trace suite unavailable")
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


# An exhausted search with fewer participants, invariants or generations
# cannot stand in for the G0 search even if TLC itself reports success.
SEARCH_CONFIG = {
    "M1": """SPECIFICATION Spec CONSTANTS Regions = {0, 1, 2} Obligations = {0, 1}
             RootBudget = 6 CleanupReserve = 2 INVARIANTS TypeOK InvQuiescenceAtClose
             InvObligationLinearity InvBudgetConservation InvCleanupBounded""",
    "M2": """SPECIFICATION Spec CONSTANTS Regions = {1, 2} Slots = {0, 1} Objects = {0, 1}
             MaxGen = 3 INVARIANTS TypeOK InvRightsNeverGrow InvNoStaleOrRevokedAccess""",
}


def check_search_config(model: str, config: bytes) -> None:
    if config.split() != SEARCH_CONFIG[model].encode().split():
        raise oracle.Invalid("unexpected standalone TLC bounds or invariants")


def search_counts(log: str, source: Path) -> dict:
    """Validate TLC's machine messages and bind the run to its private input."""
    messages = re.findall(r"(?ms)^@!@!@STARTMSG (\d+):0 @!@!@\n(.*?)\n@!@!@ENDMSG \1 @!@!@$", log)
    fixed = [int(k) for k, _ in messages if k != "2200"]
    if (len(messages) != log.count("@!@!@STARTMSG") or len(messages) != log.count("@!@!@ENDMSG")
            or fixed != [2262, 2187, 2220, 2219, 2185, 2189, 2190, 2193, 2199, 2194, 2268, 2186]
            or not log.rstrip().endswith("@!@!@ENDMSG 2186 @!@!@")):
        raise oracle.Invalid("unexpected, incomplete or duplicate TLC messages")
    body = dict(messages)
    if (body["2262"] != "TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)"
            or not body["2187"].startswith("Running breadth-first search Model-Checking with fp 0 and seed 17 with 1 worker ")
            or log.splitlines().count(f"Parsing file {source}") != 1
            or log.splitlines().count(f"Semantic processing of module {source.stem}") != 1
            or not body["2190"].startswith("Finished computing initial states: 1 distinct state generated at ")
            or not body["2193"].startswith("Model checking completed. No error has been found.")):
        raise oracle.Invalid("foreign standalone TLC run or incomplete search")
    counts = re.fullmatch(r"(\d+) states generated, (\d+) distinct states found, 0 states left on queue\.", body["2199"])
    depth = re.fullmatch(r"The depth of the complete state graph search is (\d+)\.", body["2194"])
    if not counts or not depth:
        raise oracle.Invalid("missing search totals or unfinished queue")
    generated, distinct = map(int, counts.groups())
    level = int(depth[1])
    if not 1 < level <= distinct <= generated:
        raise oracle.Invalid("vacuous or inconsistent TLC search")
    return dict(generated=generated, distinct=distinct, depth=level, queued=0)


def execute_search(work: Path, java: str, jar: bytes, source: Path, config: bytes, seconds: int) -> dict:
    """Execute one search. The caller checks the exact admission bounds."""
    work.mkdir()
    inputs = {source.name: source.read_bytes(), source.stem + ".cfg": config, "tla2tools.jar": jar}
    for name, data in inputs.items():
        with (work / name).open("xb") as out:
            out.write(data)
    command = [java, "-Djava.io.tmpdir=.", "-XX:+UseParallelGC", "-XX:ActiveProcessorCount=2",
               "-Xmx256m", "-jar", "tla2tools.jar", "-workers", "1", "-tool", "-seed", "17",
               "-fp", "0", "-config", source.stem + ".cfg", source.name]
    row = dict(directory=str(work), command=command, timeout_seconds=seconds,
               inputs={name: sha256_bytes(data) for name, data in inputs.items()})
    started = time.monotonic()
    with (work / "tlc.log").open("xb") as out:
        try:
            code = subprocess.run(command, cwd=work, env={"HOME": str(work), "LANG": "C"},
                                  stdout=out, stderr=subprocess.STDOUT, timeout=seconds,
                                  check=False).returncode
        except (subprocess.TimeoutExpired, OSError):
            code = None
    log = (work / "tlc.log").read_bytes()
    row.update(exit=code, log_sha256=sha256_bytes(log), elapsed_ms=int(1000 * (time.monotonic() - started)))
    if any((work / name).read_bytes() != data for name, data in inputs.items()):
        return dict(row, status="failed", reason="changed standalone TLC input")
    if code not in (0, None) or re.search(rb"@!@!@STARTMSG \d+:1 ", log):
        return dict(row, status="failed", reason="TLC reported a model or tool error")
    if code is None or not log.strip():
        return dict(row, status="did-not-run", reason="search timed out or no TLC observations")
    try:
        return dict(row, status="passed", **search_counts(log.decode(), work / source.name))
    except (UnicodeError, oracle.Invalid):
        return dict(row, status="failed", reason="invalid standalone TLC transcript")


def run_searches(scratch: Path, seconds: int) -> dict:
    results = []
    java = shutil.which("java")
    archive = os.environ.get("FOS_TLC_JAR")
    for model in SEARCH_CONFIG:
        row = dict(model=model, status="did-not-run")
        results.append(row)
        if not java or not archive:
            row.update(reason="provide Java and FOS_TLC_JAR")
            continue
        try:
            jar = Path(archive).read_bytes()
            ledger = (ROOT / "registries/deps.toml").read_text()
            row.update(tool_decision=refine.check_tool(ledger, jar), ledger_sha256=sha256_bytes(ledger.encode()))
            source = lab10.MODEL_FILES[model]
            config = source.with_suffix(".cfg").read_bytes()
            check_search_config(model, config)
            row.update(execute_search(scratch.resolve() / model, java, jar, source, config, seconds))
        except OSError:
            row.update(reason="unavailable TLC, model or private scratch")
        except (KeyError, TypeError, ValueError):
            row.update(status="failed", reason="invalid TLC tool, model or configuration")
    matched = sum(row["status"] == "passed" for row in results)
    failed = any(row["status"] == "failed" for row in results)
    return dict(status="failed" if failed else "passed" if matched == 2 else "did-not-run",
                expected=2, matched=matched, cases=results)


def manifest_digest() -> str | None:
    try:
        return lab10.sha256_file(lab10.PROOF_MANIFEST_PATH)
    except OSError:
        return None


def run_e2e(events_path: Path | None, lane: str, tree: str, search_seconds: int,
            landing_run: uuid.UUID | None = None) -> int:
    if events_path is not None and events_path.is_symlink():
        print(json.dumps({"status": "failed", "reason": "refusing symlink events path"}, sort_keys=True))
        return 1
    run_id = str(landing_run) if landing_run else f"lab10-{uuid.uuid4().hex[:8]}"
    attempt = "attempt-1"
    scratch = make_scratch_dir()
    canary = f"CANARY_LAB10_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []
    publications = {}
    manifest_before = manifest_digest()

    for step, (case_id, cli_args, expected_exit) in enumerate(FROZEN_CASES, start=1):
        env = os.environ.copy()
        env["FOS_LAB10_CANARY_TOKEN"] = canary
        t0 = time.monotonic()
        timed_out = False
        try:
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER_SCRIPT), *cli_args],
                cwd=str(ROOT), capture_output=True, env=env, check=False, timeout=30,
            )
            code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            code, stdout, stderr = 124, _to_bytes(exc.stdout), _to_bytes(exc.stderr)
        except OSError:
            code, stdout, stderr = None, b"", b""
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        payload: dict[str, object] | None = None
        try:
            parsed = _strict_json_loads(stdout)
            if isinstance(parsed, dict):
                payload = parsed
        except (ValueError, RecursionError):
            payload = None
        leaked = (
            _text_contains_canary(stdout, canary)
            or _text_contains_canary(stderr, canary)
            or (payload is not None and _contains_canary(payload, canary))
        )

        divergence: str | None = None
        expected = {"exit": expected_exit}
        observed = {"exit": code}
        unavailable = code is None or (code == 2 and payload is not None
                                       and payload.get("status") in ("did-not-run", "unavailable"))
        fixture = sha256_bytes(f"{case_id}:{' '.join(cli_args)}".encode())[:16]
        if leaked:
            divergence = "canary leaked"
        elif timed_out:
            divergence = "checker timed out"
        elif unavailable:
            divergence = "checker unavailable" if code is None else "fixture unavailable"
        elif code != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {code}"
        elif payload is None:
            divergence = "missing or invalid JSON object"
        elif case_id in WM_CASES:
            order = WM_CASES[case_id]
            try:
                wanted = publication_expectation(order)
                expected["publication"] = wanted
                fixture = wanted["model_sha256"]
                divergence = validate_publication(wanted, payload)
                if divergence is None:
                    publications[order] = {key: payload[key] for key in wanted}
                    observed["publication"] = publications[order]
            except (OSError, ValueError):
                divergence = "missing or invalid publication fixture"
        else:
            try:
                divergence = validate_case(case_id, payload)
            except (OSError, TypeError, ValueError, OverflowError):
                divergence = "invalid case evidence"
            if cli_args[0] == "manifest-check":
                fixture = manifest_before
                expected["mismatches"] = MANIFEST_FAILURES.get(case_id, [])
                if not divergence:
                    observed["mismatches"] = [(m["code"], m["model_id"]) for m in payload["mismatches"]]
            elif not divergence and cli_args[0] in ("m1-check", "m2-check"):
                model = cli_args[0][:2].upper()
                fixture = lab10.sha256_file(lab10.MODEL_FILES[model])
                if (payload.get("model_sha256") != fixture or payload.get("model") != model
                        or payload.get("mutant") != cli_args[-1]
                        or payload.get("checker_sha256") != lab10.sha256_file(CHECKER_SCRIPT)):
                    divergence = "wrong model input or checker"
                elif (type(payload.get("states_explored")) is not int
                        or type(payload.get("transitions_checked")) is not int
                        or "violated_invariant" not in payload):
                    divergence = "missing or non-integer model search counts"
                else:
                    observed.update(states=payload["states_explored"], transitions=payload["transitions_checked"],
                                    fault=payload["violated_invariant"])
            elif not divergence and cli_args[0] == "refine-check":
                observed["fault"] = payload.get("error_code")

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
                    "status": "did-not-run" if unavailable else payload.get("status") if payload and not divergence else None,
                },
                "unavailable": unavailable,
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"python3 -IB scripts/check_lab10.py {' '.join(cli_args)}",
            }
        )

    manifest_after = manifest_digest()
    reconciliation = reconcile_events(events, [c[0] for c in FROZEN_CASES], run_id)
    ext = lab10.probe_external_tools()

    out_events = events_path or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    missing_lanes = ["bounded-readiness"] if reconciliation["unavailable"] else []
    if manifest_before is None:
        missing_lanes.append("proof_manifest")
    traces = None
    publication = None
    searches = None
    if lane == "full-external":
        traces = run_tlc_traces(scratch)
        publication = genmc.run_pair(scratch, publications)
        searches = run_searches(scratch, search_seconds)
        ext["external_tlc_lane"] = searches["status"]
        ext["external_genmc_lane"] = publication["status"]
        ext["external_genmc_scope"] = publication["scope"]
        if traces["status"] == "did-not-run":
            missing_lanes.append("tlc_traces")
        if ext["external_tlc_lane"] == "did-not-run":
            missing_lanes.append("external_tlc")
        if ext["external_genmc_lane"] == "did-not-run":
            missing_lanes.append("external_genmc")

    if (reconciliation["status"] == "failed" or manifest_before != manifest_after
            or (traces and traces["status"] == "failed")
            or (searches and searches["status"] == "failed")
            or (publication and publication["status"] == "failed")):
        overall_status = "failed"
        exit_code = 1
    elif missing_lanes:
        overall_status = "did-not-run"
        exit_code = 2
    else:
        overall_status = "passed"
        exit_code = 0

    cleanup_scratch(scratch, out_events, exit_code, remove_all=bool(landing_run))

    summary = {
        "run": run_id,
        "attempt": attempt,
        "tree": tree,
        "lane": lane,
        "evidence_class": "Simulated+Static",
        "status": overall_status,
        "qualifies_external_tlc_genmc": lane == "full-external" and exit_code == 0,
        "proof_manifest_sha256_unchanged": manifest_before is not None and manifest_before == manifest_after,
        "reconciliation": reconciliation,
        "external_tools": ext,
        "tlc_traces": traces,
        "tlc_searches": searches,
        "genmc_publication": publication,
        "missing_lanes": missing_lanes,
        "events_path": str(out_events) if out_events.is_file() else None,
    }
    if landing_run:
        for event in events:
            print("row=lab10 " + json.dumps(event, sort_keys=True))
    else:
        print(json.dumps(summary, indent=2, sort_keys=True))
    return exit_code


class Lab10UnitTests(unittest.TestCase):
    def _scratch(self) -> Path:
        path = make_scratch_dir()
        self.addCleanup(shutil.rmtree, path, ignore_errors=True)
        return path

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

    def test_fos_2wjgr_bounded_actions_carry_upstream_rule_names(self) -> None:
        m1, m2 = lab10.check_m1("none"), lab10.check_m2("none")
        self.assertLessEqual({"kp.budget.carve", "kp.budget.spend", "kp.budget.return",
                              "rule.obligation.reserve", "frankenos:NUC.20 forced retirement (G1)"},
                             set(m1["upstream_rules_exercised"]))
        self.assertIn("kp.close.retire_authority", m2["upstream_rules_exercised"])
        premature = lab10.check_m1("premature-close")
        self.assertEqual(premature["upstream_rules"], ["rule.region.close_complete", "kp.budget.return"])
        dup = lab10.check_m1("duplicate-settle")
        self.assertEqual(dup["upstream_rules"], ["rule.obligation.abort"])
        with self.assertRaisesRegex(ValueError, "no upstream rule"):
            lab10.upstream_rules("Teleport(1)")
        with mock.patch.object(lab10, "UCR21_FIXTURE_SHA256", "0" * 64):
            for check in (lab10.check_m1, lab10.check_m2):
                with self.assertRaisesRegex(ValueError, "qualified upstream fixture"):
                    check("none")
        with mock.patch.dict(lab10.UPSTREAM_RULES, {"Spend": ("kp.budget.overdraft",)}):
            with self.assertRaisesRegex(ValueError, "kp.budget.overdraft"):
                lab10.check_m1("none")
        self.assertEqual(len(lab10.protocol_actions(lab10.MODEL_FILES["M1"])), 12)
        self.assertEqual(len(lab10.protocol_actions(lab10.MODEL_FILES["M2"])), 6)
        with mock.patch.dict(lab10.UPSTREAM_RULES, {"Teleport": ("frankenos:none",)}):
            with self.assertRaisesRegex(ValueError, "Teleport"):
                lab10.check_m2("none")
        unmapped = dict(lab10.UPSTREAM_RULES)
        del unmapped["ForcedFinalizeStep"]
        with mock.patch.object(lab10, "UPSTREAM_RULES", unmapped):
            with self.assertRaisesRegex(ValueError, "ForcedFinalizeStep"):
                lab10.check_m1("none")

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
        scratch = self._scratch()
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

    @unittest.skipUnless(genmc.runnable(genmc.find()), "install the GOV.09 kit or set FOS_GENMC for the live RC11 controls")
    def test_genmc_checks_real_graphs_loaded_ir_and_fresh_writer(self) -> None:
        with self.assertRaises(oracle.Invalid):
            genmc.invoke(genmc.find(), "0" * 64, ["--version"], self._scratch())
        traces = {order: lab10.check_weak_memory("release-" + order) for order in WM_CASES.values()}
        result = genmc.run_pair(self._scratch(), traces)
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
        self.assertEqual(genmc.run_pair(self._scratch(), traces)["status"], "failed")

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
            ("ReplayMismatch", lambda rs: [dict(rs[0], bounds={"max_depth": 1}), rs[1]]),
            ("ReplayMismatch", lambda rs: [rs[0], dict(rs[1], checked_states=1)]),
            ("ReplayMismatch", lambda rs: [dict(rs[0], non_claims=["none"]), rs[1]]),
            ("OwnerMismatch", lambda rs: lab10.build_valid_g0_receipts(m2, m1)),
            ("StaleInputDigest", lambda rs: lab10.build_valid_g0_receipts(dict(m1, model_sha256="0"*64), m2)),
            ("StaleToolDigest", lambda rs: lab10.build_valid_g0_receipts(m1, dict(m2, checker_sha256="0"*64))),
            ("MalformedReceipt", lambda rs: ["not-a-dict", rs[1]]),
        ):
            res = lab10.check_manifest(lab10.PROOF_MANIFEST_PATH, mutator(base))
            self.assertEqual(res["status"], "failed", expected_code)
            fm = res["first_mismatch"]
            if not isinstance(fm, dict):
                self.fail(f"expected dict first_mismatch, got {fm!r}")
            self.assertEqual(fm["code"], expected_code)

    def test_manifest_cannot_choose_its_own_required_subjects(self) -> None:
        base = lab10.build_valid_g0_receipts(lab10.check_m1(), lab10.check_m2())
        original = lab10.PROOF_MANIFEST_PATH.read_text()
        scratch = self._scratch()
        missing = lab10.check_manifest(scratch / "missing", base)
        self.assertEqual((missing["status"], missing["due_models_checked"]), ("did-not-run", []))
        m2_start = original.index('[[models]]\nid = "M2"')
        m2_end = original.index("\n[[models]]", m2_start + 1)
        m2_block = original[m2_start:m2_end]
        for name, text, rows, code in (
            ("removed-together", original[:m2_start] + original[m2_end:], base[:1], "ManifestInventory"),
            ("duplicate-model", original + "\n" + m2_block, base, "ManifestInventory"),
            ("unknown-schema", original.replace("schema = 1", "schema = true"), base, "InvalidSchema"),
            ("broken", "[[models", base, "InvalidSchema"),
            ("claimed", original.replace('receipt_status = "pending"', 'receipt_status = "passed"'), base, "ManifestBinding"),
            ("wrong-task", original.replace('task = "NUC.01"', 'task = "NUC.02"'), base, "ManifestBinding"),
            ("wrong-link", original.replace("FOS-INV-04", "FOS-INV-06"), base, "ManifestBinding"),
            ("late", original.replace('receipt_gate = "G0"', 'receipt_gate = "G1"'), base, "ManifestBinding"),
        ):
            with self.subTest(name=name):
                path = scratch / name
                with path.open("x") as out:
                    out.write(text)
                result = lab10.check_manifest(path, rows)
                self.assertEqual(result["status"], "failed")
                self.assertEqual(result["first_mismatch"]["code"], code)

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

        # Negative/out-of-mask rights, non-positive gen, commit in Finalizing, and transfer into Closed region 1 must fail.
        neg_rights = [
            {"step": 1, "kind": "CarveChild", "parent": 0, "child": 1, "cost": 5},
            {"step": 2, "kind": "CreateHandle", "region": 1, "slot": 0, "gen": 1, "obj": 0, "rights": -1},
        ]
        self.assertEqual(lab10.check_refinement(neg_rights)["error_code"], "RightsAmplification")
        zero_gen = [
            {"step": 1, "kind": "CarveChild", "parent": 0, "child": 1, "cost": 5},
            {"step": 2, "kind": "CreateHandle", "region": 1, "slot": 0, "gen": 0, "obj": 0, "rights": 1},
        ]
        self.assertEqual(lab10.check_refinement(zero_gen)["error_code"], "ReorderedGeneration")
        commit_in_finalizing = [
            {"step": 1, "kind": "CarveChild", "parent": 0, "child": 1, "cost": 5},
            {"step": 2, "kind": "ReserveObligation", "region": 1, "ticket": 0, "cost": 1},
            {"step": 3, "kind": "RequestCancel", "region": 1},
            {"step": 4, "kind": "EnterDrain", "region": 1},
            {"step": 5, "kind": "EnterFinalize", "region": 1},
            {"step": 6, "kind": "CommitObligation", "ticket": 0},
        ]
        self.assertEqual(lab10.check_refinement(commit_in_finalizing)["error_code"], "InvalidPhase")
        transfer_into_closed = [
            *lab10.canonical_valid_history(),
            {"step": 15, "kind": "TransferHandle", "src_slot": 2, "dst_slot": 3, "target_region": 1, "gen": 1, "rights": 1},
        ]
        self.assertEqual(lab10.check_refinement(transfer_into_closed)["error_code"], "InvalidPhase")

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
        self.assertFalse(reconcile_events([], [], "r1")["ok"])
        self.assertFalse(reconcile_events([dict(run="r1", case="a", leaked_canary=False)], ["a"], "r1")["ok"])
        absent = dict(good[0], unavailable=True, first_divergence="fixture unavailable")
        partial = reconcile_events([absent, good[1]], expected, "r1")
        self.assertFalse(partial["ok"])
        self.assertEqual((partial["status"], partial["passed"], partial["failed"], partial["unrun"]),
                         ("did-not-run", 1, 0, 1))
        failure = dict(good[1], first_divergence="unexpected success")
        mixed = reconcile_events([absent, failure], expected, "r1")
        self.assertEqual((mixed["status"], mixed["failed"], mixed["unrun"]), ("failed", 1, 1))
        self.assertEqual(reconcile_events([dict(absent, leaked_canary=True), good[1]], expected, "r1")["status"],
                         "failed")
        # Non-dict rows, non-string cases, and non-bool unavailable must fail closed cleanly.
        malformed_row = reconcile_events(["not-a-dict", good[0], good[1]], expected, "r1")  # type: ignore[list-item]
        self.assertEqual(malformed_row["status"], "failed")
        self.assertGreaterEqual(malformed_row["failed"], 1)
        non_str_case = reconcile_events([dict(good[0], case=123), good[1]], expected, "r1")
        self.assertEqual(non_str_case["status"], "failed")
        for bad_u in ("true", 1, 0):
            bad_unavail = reconcile_events([dict(good[0], unavailable=bad_u), good[1]], expected, "r1")
            self.assertEqual(bad_unavail["status"], "failed", bad_u)
        # Strict JSON rejects NaN, duplicate keys, and excessive nesting; canary check catches Unicode escapes.
        self.assertEqual(_strict_json_loads('{"ok": true}'), {"ok": True})
        for raw in ('{"x": NaN}', '{"x": Infinity}', '{"x": 1, "x": 2}', "[" * 1500 + "]" * 1500):
            with self.assertRaises(ValueError):
                _strict_json_loads(raw)
        tok = "CANARY_LAB10_deadbeef"
        escaped = json.dumps({"msg": "\\u0043ANARY_LAB10_deadbeef"}).replace("\\\\u0043", "\\u0043")
        self.assertNotIn(tok, escaped)
        decoded = _strict_json_loads(escaped)
        self.assertTrue(_contains_canary(decoded, tok))
        self.assertTrue(_text_contains_canary(b"stderr: \\u0043ANARY_LAB10_deadbeef", tok))
        self.assertFalse(_contains_canary({"msg": "clean"}, tok))
        self.assertEqual(genmc.run_pair(self._scratch(), {})["status"], "did-not-run")
        # Trace suite timeout must fail (not did-not-run), while OSError stays did-not-run.
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 1)):
            self.assertEqual(run_tlc_traces(self._scratch())["status"], "failed")
        with mock.patch.object(subprocess, "run", side_effect=OSError("missing")):
            self.assertEqual(run_tlc_traces(self._scratch())["status"], "did-not-run")
        # Symlink --events output path must be refused.
        sym_dir = self._scratch()
        real_ev = sym_dir / "real.jsonl"
        real_ev.write_text("", encoding="utf-8")
        sym_ev = sym_dir / "sym.jsonl"
        sym_ev.symlink_to(real_ev)
        self.assertEqual(run_e2e(sym_ev, "bounded-readiness", "unbound", 1), 1)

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

    def test_standalone_rejects_reduced_bounds_and_missing_invariants(self) -> None:
        for model, bound, reduced in (("M1", b"RootBudget = 6", b"RootBudget = 2"),
                                      ("M2", b"MaxGen = 3", b"MaxGen = 2")):
            config = lab10.MODEL_FILES[model].with_suffix(".cfg").read_bytes()
            check_search_config(model, config)
            for changed in (config.replace(bound, reduced), config.replace(b"TypeOK", b""),
                            config + b"\nCHECK_DEADLOCK FALSE\n"):
                with self.assertRaises(oracle.Invalid):
                    check_search_config(model, changed)

    @unittest.skipUnless(os.environ.get("FOS_TLC_JAR"), "set FOS_TLC_JAR for the live TLC controls")
    def test_live_tlc_search_parser_rejects_replay_and_unfinished_queues(self) -> None:
        jar = Path(os.environ["FOS_TLC_JAR"]).read_bytes()
        refine.check_tool((ROOT / "registries/deps.toml").read_text(), jar)
        java = shutil.which("java")
        self.assertIsNotNone(java)
        scratch = self._scratch().resolve()
        # Exercise TLC's real completion path cheaply. Neither diagnostic
        # configuration is admissible as a standalone G0 result.
        for model, bound in (("M1", b"RootBudget = 6"), ("M2", b"MaxGen = 3")):
            source = lab10.MODEL_FILES[model]
            config = source.with_suffix(".cfg").read_bytes().replace(bound, bound[:-1] + b"1")
            with self.assertRaises(oracle.Invalid):
                check_search_config(model, config)
            work = scratch / model
            row = execute_search(work, java, jar, source, config, 30)
            self.assertEqual(row["status"], "passed", row)
            self.assertGreater(row["distinct"], 1)
            self.assertEqual(row["queued"], 0)
            log = (work / "tlc.log").read_text()
            with self.assertRaises(oracle.Invalid):
                search_counts(log, source)
            for changed in (log + log, log[:len(log) // 2],
                            log.replace("0 states left on queue.", "1 states left on queue."),
                            log.replace("seed 17", "seed 18"),
                            log.replace(f'{row["distinct"]} distinct states found', "0 distinct states found")):
                with self.assertRaises(oracle.Invalid):
                    search_counts(changed, work / source.name)

    def test_validate_case_rejects_bool_as_int_and_non_list_traces(self) -> None:
        clean_m1 = {
            "status": "passed",
            "states_explored": 12,
            "closed_states_reached": 1,
            "forced_finalize_reached": 1,
            "guests_exercised": 1,
        }
        self.assertIsNone(validate_case("fos-9me-m1-clean", clean_m1))
        self.assertIsNotNone(validate_case("fos-9me-m1-clean", dict(clean_m1, closed_states_reached=True)))
        self.assertIsNotNone(validate_case("fos-9me-m1-clean", dict(clean_m1, guests_exercised="1")))

        clean_m2 = {
            "status": "passed",
            "transfers_explored": 1,
            "slot_reuses_explored": 1,
            "tier2_revocations_explored": 1,
            "stale_probes_refused": 1,
            "revoked_probes_refused": 1,
        }
        self.assertIsNone(validate_case("fos-eo8-m2-clean", clean_m2))
        self.assertIsNotNone(validate_case("fos-eo8-m2-clean", dict(clean_m2, transfers_explored=True)))

        mutant = {
            "status": "failed",
            "violated_invariant": "InvQuiescenceAtClose",
            "first_bad_transition": "CloseRegion(1)",
            "minimized_trace": ["CloseRegion(1)"],
        }
        self.assertIsNone(validate_case("fos-9me-m1-premature-close-mutant", mutant))
        self.assertIsNotNone(validate_case("fos-9me-m1-premature-close-mutant", dict(mutant, minimized_trace="none")))
        self.assertIsNotNone(validate_case("fos-9me-m1-premature-close-mutant", dict(mutant, minimized_trace=[""])))
        self.assertIsNotNone(validate_case("fos-9me-m1-premature-close-mutant", dict(mutant, violated_invariant=["InvQuiescenceAtClose"])))

        self.assertIsNotNone(
            validate_case("fos-czq-refine-drop-required-rejected", {"status": "failed", "error_code": "EmptyOrIncompleteHistory", "missing_required_kinds": None})
        )
        # Refine rejection validators must require status=="failed"; valid history rejects non-None error_code.
        self.assertIsNone(
            validate_case("fos-czq-refine-valid-history", {"status": "passed", "terminal_region_phase": "Closed", "missing_required_kinds": []})
        )
        self.assertIsNotNone(
            validate_case("fos-czq-refine-valid-history", {"status": "passed", "error_code": "PrematureClose", "terminal_region_phase": "Closed", "missing_required_kinds": []})
        )
        for case_id, code in (
            ("fos-czq-refine-empty-rejected", "EmptyOrIncompleteHistory"),
            ("fos-czq-refine-premature-close-rejected", "PrematureClose"),
            ("fos-czq-refine-duplicate-commit-rejected", "DuplicateCommit"),
            ("fos-czq-refine-stale-accept-rejected", "ReorderedGeneration"),
        ):
            self.assertIsNone(validate_case(case_id, {"status": "failed", "error_code": code}))
            self.assertIsNotNone(validate_case(case_id, {"status": "passed", "error_code": code}))
        self.assertIsNone(
            validate_case("fos-czq-refine-drop-required-rejected", {"status": "failed", "error_code": "EmptyOrIncompleteHistory", "missing_required_kinds": ["TransferHandle"]})
        )
        self.assertIsNotNone(
            validate_case("fos-czq-refine-drop-required-rejected", {"status": "passed", "error_code": "EmptyOrIncompleteHistory", "missing_required_kinds": ["TransferHandle"]})
        )

    def test_full_external_lane_exits_2_when_tlc_or_genmc_unrun(self) -> None:
        child_scratch = self._scratch()
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--lane", "full-external"],
            cwd=str(ROOT),
            env=dict(
                os.environ,
                BIG_SCRATCH=str(child_scratch),
                FOS_TLC_JAR="",
                FOS_GENMC=str(child_scratch / "missing"),
            ),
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
        # Did-not-run MUST retain its scratch directory for diagnosis/replay (fos-twvy0).
        self.assertTrue(Path(summary["events_path"]).is_file())
        self.assertFalse(summary["qualifies_external_tlc_genmc"])
        self.assertIn("external_tlc", summary["missing_lanes"])
        self.assertEqual(summary["tlc_searches"]["matched"], 0)
        self.assertEqual([c["model"] for c in summary["tlc_searches"]["cases"]], ["M1", "M2"])
        self.assertIn("tlc_traces", summary["missing_lanes"])
        self.assertEqual(summary["tlc_traces"]["matched"], 0)
        self.assertIn("external_genmc", summary["missing_lanes"])
        self.assertEqual(summary["genmc_publication"]["matched"], 0)

    def test_fos_twvy0_scratch_cleanup_on_pass_and_retention_on_failure(self) -> None:
        base = self._scratch()
        # 1. Passing landing-run removes the entire scratch dir.
        s1 = base / "landing"
        (s1 / "tlc_states").mkdir(parents=True)
        (s1 / "tlc_states" / "big.bin").write_bytes(b"x" * 1024)
        ev1 = s1 / "events.jsonl"
        ev1.write_text("{}\n", encoding="utf-8")
        cleanup_scratch(s1, ev1, 0, remove_all=True)
        self.assertFalse(s1.exists())

        # 2. Passing run with external --events removes the entire scratch dir and keeps external events.
        s2 = base / "external"
        (s2 / "genmc").mkdir(parents=True)
        (s2 / "genmc" / "pub.ll").write_text("ir", encoding="utf-8")
        ev2 = base / "kept_events.jsonl"
        ev2.write_text("{}\n", encoding="utf-8")
        cleanup_scratch(s2, ev2, 0)
        self.assertFalse(s2.exists())
        self.assertTrue(ev2.is_file())

        # 3. Passing standalone run prunes heavy subdirs and retains only events.jsonl.
        s3 = base / "standalone"
        (s3 / "states").mkdir(parents=True)
        (s3 / "states" / "dump.bin").write_bytes(b"y" * 2048)
        ev3 = s3 / "events.jsonl"
        ev3.write_text("{}\n", encoding="utf-8")
        cleanup_scratch(s3, ev3, 0)
        self.assertEqual(sorted(p.name for p in s3.iterdir()), ["events.jsonl"])

        # 4. Failed (1) and did-not-run (2) retain all replay artifacts untouched.
        for rc in (1, 2):
            sf = base / f"rc-{rc}"
            (sf / "states").mkdir(parents=True)
            (sf / "states" / "dump.bin").write_bytes(b"z" * 128)
            evf = sf / "events.jsonl"
            evf.write_text("{}\n", encoding="utf-8")
            cleanup_scratch(sf, evf, rc)
            self.assertTrue((sf / "states" / "dump.bin").is_file())
            self.assertTrue(evf.is_file())

    def test_protocol_actions_ignores_tla_comments_and_rejects_missing_protocol(self) -> None:
        scratch = self._scratch()
        tla = scratch / "Commented.tla"
        tla.write_text(
            "---- MODULE Commented ----\n"
            "Protocol ==\n"
            "  \\/ RealAction(1)\n"
            "  \\* \\/ LineCommentedAction(2) (* open in line comment must not eat next line\n"
            "  \\/ RealAfterLine(2)\n"
            "  (* \\/ OuterComment (* inner *) StillCommented(3) *)\n"
            "  \\/ StrAction(\"(*\") /\\ AfterStrAction(4) (* close *) \n\n"
            "Idle == TRUE\n====\n",
            encoding="utf-8",
        )
        self.assertEqual(
            lab10.protocol_actions(tla),
            {"RealAction", "RealAfterLine", "StrAction", "AfterStrAction"},
        )

        missing = scratch / "Missing.tla"
        missing.write_text("---- MODULE Missing ----\nNext == TRUE\n====\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "exactly one Protocol"):
            lab10.protocol_actions(missing)

    def test_probe_external_tools_rejects_directory_paths(self) -> None:
        scratch = self._scratch()
        with (
            mock.patch.object(lab10.shutil, "which", return_value=None),
            mock.patch.dict(os.environ, {"FOS_TLC_JAR": str(scratch), "FOS_GENMC": str(scratch)}),
        ):
            probed = lab10.probe_external_tools()
            self.assertEqual(probed["external_tlc_detected"], "false")
            self.assertEqual(probed["external_genmc_detected"], "false")

    def test_manifest_rejects_absolute_input_path(self) -> None:
        base = lab10.build_valid_g0_receipts(lab10.check_m1("none"), lab10.check_m2("none"))
        forged = [dict(base[0], input_path=str(lab10.MODEL_FILES["M1"].resolve())), base[1]]
        res = lab10.check_manifest(lab10.PROOF_MANIFEST_PATH, forged)
        self.assertEqual(res["status"], "failed")
        self.assertEqual(res["first_mismatch"]["code"], "WrongModelInputPath")

    def test_full_22_model_manifest_and_negative_controls(self) -> None:
        clean = lab10.check_full_manifest(lab10.PROOF_MANIFEST_PATH, ROOT)
        self.assertEqual(clean["status"], "passed", clean)
        self.assertEqual(clean["model_count"], 22)
        self.assertEqual(clean["mismatch_count"], 0)

        scratch = self._scratch()
        orig = lab10.PROOF_MANIFEST_PATH.read_text(encoding="utf-8")
        # 1. Missing G5 model M13 in manifest fails closed.
        m13_idx = orig.index('[[models]]\nid = "M13"')
        m14_idx = orig.index('[[models]]\nid = "M14"')
        drop_m13 = scratch / "drop_m13.toml"
        drop_m13.write_text(orig[:m13_idx] + orig[m14_idx:], encoding="utf-8")
        res_drop = lab10.check_full_manifest(drop_m13, ROOT)
        self.assertEqual(res_drop["status"], "failed")
        self.assertEqual(res_drop["first_mismatch"]["code"], "ManifestInventory")

        # 2. Wrong gate on M6 fails closed.
        wrong_gate = scratch / "wrong_gate.toml"
        wrong_gate.write_text(
            orig.replace('id = "M6"\ntask = "STA.08"\ndue_gate = "G3"', 'id = "M6"\ntask = "STA.08"\ndue_gate = "G2"', 1),
            encoding="utf-8",
        )
        res_gate = lab10.check_full_manifest(wrong_gate, ROOT)
        self.assertEqual(res_gate["status"], "failed")
        self.assertEqual(res_gate["first_mismatch"]["code"], "ManifestBinding")

        # 3. Missing model file or commented-out .cfg TypeOK fails closed.
        fake_root = scratch / "fake_root"
        (fake_root / "models").mkdir(parents=True)
        for p in (ROOT / "models").iterdir():
            if p.is_file():
                shutil.copyfile(p, fake_root / "models" / p.name)
        m13_cfg = fake_root / "models" / "M13_portable_authority.cfg"
        m13_cfg.write_text(
            m13_cfg.read_text(encoding="utf-8").replace("TypeOK", "\\* TypeOK", 1),
            encoding="utf-8",
        )
        res_cfg = lab10.check_full_manifest(lab10.PROOF_MANIFEST_PATH, fake_root)
        self.assertEqual(res_cfg["status"], "failed")
        self.assertEqual(res_cfg["first_mismatch"]["code"], "InvalidCfgDirectives")

        # 4. Commented-out temporal property on M9 fails closed.
        shutil.copyfile(ROOT / "models" / "M13_portable_authority.cfg", m13_cfg)
        m9_cfg = fake_root / "models" / "M9_subscriptions.cfg"
        m9_cfg.write_text(
            m9_cfg.read_text(encoding="utf-8").replace("LivenessConverges", "\\* LivenessConverges", 1),
            encoding="utf-8",
        )
        res_prop = lab10.check_full_manifest(lab10.PROOF_MANIFEST_PATH, fake_root)
        self.assertEqual(res_prop["status"], "failed")
        self.assertEqual(res_prop["first_mismatch"]["code"], "MissingTemporalProperty")

        # 5. Symlinked manifest, model file, or cfg file must fail closed.
        shutil.copyfile(ROOT / "models" / "M9_subscriptions.cfg", m9_cfg)
        sym_manifest = scratch / "sym_manifest.toml"
        sym_manifest.symlink_to(lab10.PROOF_MANIFEST_PATH)
        self.assertEqual(lab10.check_full_manifest(sym_manifest, fake_root)["first_mismatch"]["code"], "SymlinkManifest")
        base_rec = lab10.build_valid_g0_receipts(lab10.check_m1("none"), lab10.check_m2("none"))
        self.assertEqual(lab10.check_manifest(sym_manifest, base_rec, fake_root)["first_mismatch"]["code"], "SymlinkManifest")

        m1_sym = fake_root / "models" / "M1_regions.tla"
        m1_sym.unlink()
        m1_sym.symlink_to(ROOT / "models" / "M1_regions.tla")
        self.assertEqual(lab10.check_full_manifest(lab10.PROOF_MANIFEST_PATH, fake_root)["first_mismatch"]["code"], "MissingModelFile")
        self.assertEqual(lab10.check_manifest(lab10.PROOF_MANIFEST_PATH, base_rec, fake_root)["first_mismatch"]["code"], "MissingInputFile")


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
    parser.add_argument("--landing-run", type=uuid.UUID, help="Emit bounded case rows for an exported landing run")
    parser.add_argument("--search-seconds", type=int, default=60, help="Wall time budget per standalone TLC search")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unit test output")
    args = parser.parse_args(argv)
    if args.landing_run and (args.lane != "bounded-readiness" or args.tree == "unbound" or args.unit):
        parser.error("--landing-run requires a tree-bound bounded-readiness run")
    if not 1 <= args.search_seconds <= 86400:
        parser.error("expected 1 to 86400 seconds per search")
    if not re.fullmatch(r"(unbound|[0-9a-f]{40}|[0-9a-f]{64})", args.tree):
        parser.error("expected a full tree id")
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab10UnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1
    return run_e2e(args.events, args.lane, args.tree, args.search_seconds, args.landing_run)


if __name__ == "__main__":
    sys.exit(main())
