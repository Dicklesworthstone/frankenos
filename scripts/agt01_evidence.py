"""Independent G0 expectations for the AGT.01 Nerve surfaces lane (fos-o8h0r)."""
from __future__ import annotations

import hashlib
import re

LANE = "AGT.01 Nerve surfaces"
TEST = "agt01_e2e_harness_passes_all_23_cases"
REPLAY = "python3 -IB scripts/test_agt01_e2e.py --bin crates/tools/nervec/target/debug/nervec"
EMBEDDING = "Hosted+Contract"
SURFACES = ("ipc", "mcp", "cli")
HOSTED_CASES = frozenset({
    "fos-jdt-hosted-sample-three-surfaces",
    "clean-fixture-repeat-hosted-sample",
})

# Frozen case inventory independent of the producer and candidate artifacts:
# (case_id, expected_exit_code, surface_scope)
CASES: tuple[tuple[str, int, str], ...] = (
    ("clean-lease-parse", 0, "parser"),
    ("fos-gad-missing-effect-class", 1, "parser"),
    ("fos-gad-opaque-channel-rejected", 1, "parser"),
    ("fos-gad-unsafe-open-enum-fallback-rejected", 1, "parser"),
    ("fos-ixi-generate-eight-artifacts-a", 0, "codegen"),
    ("fos-ixi-generate-eight-artifacts-deterministic", 0, "codegen"),
    ("fos-ixi-v1-wire-accept-ipc", 0, "ipc"),
    ("fos-ixi-v1-wire-accept-mcp", 0, "mcp"),
    ("fos-ixi-v1-wire-accept-cli", 0, "cli"),
    ("fos-ixi-generate-mutated-arg-type", 0, "codegen"),
    ("fos-ixi-mutated-wire-reject-ipc", 1, "ipc"),
    ("fos-ixi-mutated-wire-reject-mcp", 1, "mcp"),
    ("fos-ixi-mutated-wire-reject-cli", 1, "cli"),
    ("fos-jdt-hosted-sample-three-surfaces", 0, "hosted"),
    ("fos-mqo-evolution-breaking-rejected", 1, "evolution"),
    ("fos-mqo-evolution-compatible-accepted", 0, "evolution"),
    ("fos-mqo-freeze-as-durable-rejected", 1, "binding"),
    ("fos-mqo-cancelled-authority-reuse-rejected", 1, "binding"),
    ("fos-mqo-collapsed-syncpending-ready-rejected", 1, "binding"),
    ("fos-mqo-bare-u64-precision-loss-rejected", 1, "binding"),
    ("fos-mqo-duplicate-json-key-rejected", 2, "binding"),
    ("fos-mqo-clean-binding-trace-accepted", 0, "binding"),
    ("clean-fixture-repeat-hosted-sample", 0, "hosted"),
)

EXPECTED_KEYS = frozenset({
    "attempt",
    "case",
    "elapsed_ms",
    "embedding",
    "expected",
    "first_divergence",
    "fixture",
    "leaked_canary",
    "matched",
    "observed",
    "replay_cmd",
    "run",
    "step",
    "surface_scope",
    "surfaces",
    "target",
    "tree",
})

SUMMARY_KEYS = frozenset({
    "attempt",
    "duplicates",
    "embedding",
    "events",
    "expected",
    "failed",
    "foreign",
    "passed",
    "replay_cmd",
    "run",
    "source_sha256_unchanged",
    "tree",
    "unrun",
})


def _is_nonneg_int(val: object) -> bool:
    return type(val) is int and val >= 0


def _contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def _exact_equal(actual: object, expected: object) -> bool:
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    return isinstance(actual, type(expected)) and actual == expected


def complete(log: str, manifest: dict, decode, interrupted: bool) -> bool:
    """Return True only when all 23 AGT.01 cases and all 3 surfaces (IPC, MCP, CLI) passed.

    Return False for honest incomplete coverage (e.g. omitted MCP execution, zero
    MCP surface denominator, empty rows, or interrupted run without contradictions).
    Raise ValueError on any contradiction, foreign/duplicate/stale receipt, leaked
    canary, forged summary, or unexpected observation.
    """
    run, base = manifest["run"], manifest["base"]
    canary = hashlib.sha256(run.encode()).hexdigest()
    if canary in log:
        raise ValueError("unredacted AGT.01 evidence")
    overlay = manifest["mode"] == "staged" and "--overlay-path" in manifest["commands"][LANE]
    source = re.escape(base) + (r"-overlay-[a-f0-9]{64}" if overlay else "")
    fixtures = manifest["agt01_inputs"]
    lines = [line for line in log.splitlines() if line.startswith("row=agt01")]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()
    summary = None
    if lines and lines[-1].startswith("row=agt01-summary "):
        summary = decode(lines.pop().partition(" ")[2])
        if _contains_canary(summary, canary):
            raise ValueError("unredacted AGT.01 canary in summary")
    count = len(CASES)
    if not lines or not count:
        if summary is not None:
            if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
                raise ValueError("invalid AGT.01 summary")
            if (
                not isinstance(summary["attempt"], str)
                or not re.fullmatch(r"fos-agt01-e2e-[\w-]+", summary["attempt"])
                or not isinstance(summary["tree"], str)
                or not re.fullmatch(source, summary["tree"])
                or summary["run"] != run
                or summary["embedding"] != EMBEDDING
                or summary["events"] != "events.jsonl"
                or summary["replay_cmd"] != REPLAY
                or type(summary["passed"]) is not int
                or type(summary["expected"]) is not int
                or summary["passed"] != 0
                or summary["expected"] != count
                or summary["failed"] != []
                or summary["duplicates"] != []
                or summary["foreign"] != []
                or summary["unrun"] != [case for case, _, _ in CASES]
                or summary["source_sha256_unchanged"] is not True
            ):
                raise ValueError("forged AGT.01 summary for zero rows")
        return False

    seen: set[int] = set()
    seen_cases: set[str] = set()
    identity: tuple[str, str] | None = None
    all_surfaces_executed = True
    prev_step = 0

    for line in lines:
        if not line.startswith("row=agt01 "):
            raise ValueError("unexpected AGT.01 row")
        row = decode(line.partition(" ")[2])
        if _contains_canary(row, canary):
            raise ValueError("unredacted AGT.01 canary in row")
        if not isinstance(row, dict) or set(row.keys()) != EXPECTED_KEYS:
            raise ValueError("malformed AGT.01 row keys")
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step in seen:
            raise ValueError("duplicate or unknown AGT.01 step")
        if step <= prev_step:
            raise ValueError("out-of-order AGT.01 step")
        prev_step = step
        seen.add(step)
        case, expected_exit, scope = CASES[step - 1]
        seen_cases.add(case)

        if identity is None:
            identity = (row["attempt"], row["tree"])
        if (
            not isinstance(row["attempt"], str)
            or not isinstance(row["tree"], str)
            or (row["attempt"], row["tree"]) != identity
            or row["run"] != run
            or not re.fullmatch(r"fos-agt01-e2e-[\w-]+", row["attempt"])
            or not re.fullmatch(source, row["tree"])
            or row["case"] != case
            or row["surface_scope"] != scope
            or row["embedding"] != EMBEDDING
            or row["target"] != "nervec"
            or row["fixture"] != fixtures[case]
            or row["replay_cmd"] != REPLAY
            or not _is_nonneg_int(row["elapsed_ms"])
            or type(row["expected"]) is not int
            or row["expected"] != expected_exit
            or type(row["observed"]) is not int
            or row["observed"] != expected_exit
            or row["first_divergence"] is not None
            or row["matched"] is not True
            or row["leaked_canary"] is not False
        ):
            raise ValueError(f"invalid AGT.01 observation at step {step}")

        surfaces = row["surfaces"]
        if case in HOSTED_CASES:
            if (
                not isinstance(surfaces, dict)
                or set(surfaces.keys()) != set(SURFACES)
                or not all(_is_nonneg_int(surfaces[s]) for s in SURFACES)
            ):
                raise ValueError(f"malformed AGT.01 surface denominators at step {step}")
            if any(surfaces[s] == 0 for s in SURFACES):
                all_surfaces_executed = False
        elif surfaces is not None:
            raise ValueError(f"unexpected surface denominators at step {step}")

    missing_cases = [case for case, _, _ in CASES if case not in seen_cases]
    exact = (len(seen) == count) and all_surfaces_executed and (summary is not None)

    if summary is not None:
        if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
            raise ValueError("invalid AGT.01 summary keys")
        expected_summary = dict(
            run=run,
            attempt=identity[0],
            tree=identity[1],
            embedding=EMBEDDING,
            expected=count,
            passed=len(seen),
            failed=[],
            unrun=missing_cases,
            duplicates=[],
            foreign=[],
            events="events.jsonl",
            replay_cmd=REPLAY,
            source_sha256_unchanged=True,
        )
        if any(not _exact_equal(summary[k], v) for k, v in expected_summary.items()):
            raise ValueError("invalid AGT.01 summary")
        if missing_cases or not all_surfaces_executed:
            return False

    return exact
