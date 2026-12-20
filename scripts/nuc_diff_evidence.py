#!/usr/bin/env python3
"""Independent G0 verifier and evidence contract for NUC.01/02 differential (fos-60ssf).

Exercises the compiled `fos-refine` binary (real `fos-nucleus-object` + `fos-nucleus-region`
checked side-by-side against `fos-reference::Model` and `fos-lab::oracle::check`) across:
  1. `hand-worked-two-granule-and-7-faults`: 4 KiB + 16 KiB hand-worked traces, empty
     rights intersection, all 7 seeded oracle faults and an additional wrong-granule
     registration control. Keep the original case ID for the frozen inventory.
  2. `funded-guests-grace-and-leak-oracle`: funded-close, guest scopes, grace, deadlines,
     and `ObligationLeaked` persistence across region close.
  3. `objects-v1-4k-1024-seeds`: 1,024 seeds x 64 steps = 65,536 differential operations
     at 4 KiB page size with zero divergences and zero oracle faults.
  4. `objects-v1-16k-256-seeds`: 256 seeds x 64 steps = 16,384 differential operations
     at 16 KiB page size with zero divergences and zero oracle faults.
  5. `neg-drop-last-op-matching-digest` (exact `fos-60ssf` Notes control): drop the last
     differential operation (`65535` instead of `65536`) while retaining the exact matching
     digest -> independent operation-count check rejects short coverage (`ShortOperationCount`).
  6. `objects-v1-4k-repeat-determinism`: fresh-process repeat verifying identical counts,
     step denominator (`65536`), and digest.

Usage:
    python3 -IB scripts/nuc_diff_evidence.py --bin <path-to-fos-refine>
    python3 -IB scripts/nuc_diff_evidence.py --self-test
"""
from __future__ import annotations

import argparse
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


ROOT = Path(__file__).resolve().parents[1]
OBLIGATION = "NUC.01/02 differential"
CHECKER = "nuc-diff"
TEST = "refine_e2e_harness_passes_controls"
HARNESS_KEY = "tests/refine_e2e.rs refine_e2e"
EMBEDDING = "Simulated"
TARGET = "crates/lab/fos-refine"
KIND = "differential"
ROW_PREFIX = "row=nuc-diff "
SUMMARY_PREFIX = "row=nuc-diff-summary "
REPLAY_CMD = "python3 -IB scripts/nuc_diff_evidence.py --bin crates/lab/fos-refine/target/debug/fos-refine"

STEPS_PER_SEED = 64
SEEDS_4K = 1024
SEEDS_16K = 256

EXPECTED_SEEDED_FAULTS = [
    "RefusalMutated",
    "Rights",
    "Settlement",
    "Budget",
    "Quiescence",
    "Ownership",
    "Authority",
    "WrongGranule",
]

# Independent hand-worked answers from docs/spec/nucleus-objects.md. Keep
# the two abstract cost traces separate from the eight registrations each.
HAND_WORKED = dict(
    check="hand-worked-diff", status="passed", page_sizes=[4096, 16384],
    buffer_requests_per_profile=8, registered_slots=[3, 5],
    empty_rights_intersection_verified=True, seeded_faults_caught=EXPECTED_SEEDED_FAULTS,
)
HAND_DIGEST = hashlib.sha256(json.dumps(HAND_WORKED, sort_keys=True).encode()).hexdigest()
HAND_DIAGNOSTIC = "page_sizes=4096,16384 faults=8 buffer_requests=8 slots=3,5"

FUNDED_GUESTS = dict(
    check="funded-guests-grace-diff",
    status="passed",
    oracle_obligation_leaked_verified=True,
)
FUNDED_GUESTS_DIGEST = hashlib.sha256(
    json.dumps(FUNDED_GUESTS, sort_keys=True).encode()
).hexdigest()
FUNDED_GUESTS_DIAGNOSTIC = "funded_guests=ok obligation_leaked=verified"

FROZEN_INPUT_PATHS: tuple[str, ...] = (
    "scripts/nuc_diff_evidence.py",
    "crates/lab/fos-lab/src/lib.rs",
    "crates/nucleus/fos-nucleus-region/src/ring.rs",
    "crates/lab/fos-refine/src/lib.rs",
    "crates/lab/fos-refine/src/main.rs",
    "crates/lab/fos-refine/tests/refine_e2e.rs",
    "crates/lab/fos-refine/Cargo.lock",
)

# Frozen case inventory: (case_id, expected_exit_code, expected_ops)
CASES: tuple[tuple[str, int, int], ...] = (
    ("hand-worked-two-granule-and-7-faults", 0, 2),
    ("funded-guests-grace-and-leak-oracle", 0, 23),
    ("objects-v1-4k-1024-seeds", 0, SEEDS_4K * STEPS_PER_SEED),
    ("objects-v1-16k-256-seeds", 0, SEEDS_16K * STEPS_PER_SEED),
    ("neg-drop-last-op-matching-digest", 1, SEEDS_4K * STEPS_PER_SEED),
    ("objects-v1-4k-repeat-determinism", 0, SEEDS_4K * STEPS_PER_SEED),
)

ROW_KEYS = frozenset({
    "attempt",
    "case",
    "diagnostic",
    "elapsed_ms",
    "embedding",
    "expected",
    "expected_ops",
    "first_divergence",
    "fixture",
    "leaked_canary",
    "matched",
    "observed",
    "observed_ops",
    "replay_cmd",
    "result_digest",
    "run",
    "step",
    "target",
    "tree",
})

SUMMARY_KEYS = frozenset({
    "attempt",
    "duplicates",
    "embedding",
    "expected",
    "failed",
    "fixture",
    "foreign",
    "passed",
    "replay_cmd",
    "run",
    "target",
    "tree",
    "unrun",
})


def fixture_digest(root: Path = ROOT) -> str:
    """Deterministic SHA-256 over the frozen NUC.01/02 differential harness inputs."""
    h = hashlib.sha256()
    root = Path(root).resolve()
    for rel in FROZEN_INPUT_PATHS:
        path = root / rel
        h.update(rel.encode("utf-8") + b"\0")
        if path.is_file() and not path.is_symlink():
            h.update(hashlib.sha256(path.read_bytes()).hexdigest().encode("ascii") + b"\n")
        else:
            h.update(b"MISSING\n")
    return h.hexdigest()


def tree_identity(root: Path = ROOT) -> str:
    env_src = os.getenv("RCH_BUILD_SOURCE")
    if env_src:
        return env_src
    return "nuc-diff:" + fixture_digest(root)


def payload_digest(payload: dict) -> str:
    """Compute a digest over the differential outcome counters (excluding total_steps)."""
    keys = (
        "check",
        "status",
        "page_size",
        "seeds",
        "commits",
        "aborts",
        "home_first_revoked",
        "receiver_first_stale",
        "divergences",
        "oracle_faults",
    )
    projected = {k: payload.get(k) for k in keys if k in payload}
    return hashlib.sha256(json.dumps(projected, sort_keys=True, allow_nan=False).encode("utf-8")).hexdigest()


def objects_diagnostic(page: int, seeds: int) -> str:
    return (f"page_size={page} seeds={seeds} total_steps={seeds * STEPS_PER_SEED} "
            "divergences=0 oracle_faults=0")


EXPECTED_OBJECTS_KEYS = frozenset({
    "check",
    "status",
    "page_size",
    "seeds",
    "total_steps",
    "commits",
    "aborts",
    "home_first_revoked",
    "receiver_first_stale",
    "divergences",
    "oracle_faults",
})


def validate_objects_v1_payload(
    payload: dict,
    *,
    expected_seeds: int,
    expected_page_size: int,
    expected_digest: str | None = None,
) -> tuple[bool, int, str, str | None]:
    """Independently validate a `fos-refine objects-v1` JSON payload.

    Explicitly verifies `total_steps == expected_seeds * 64` BEFORE accepting a matching
    digest, so dropping the last operation while reporting a matching digest is ALWAYS rejected.
    """
    expected_ops = expected_seeds * STEPS_PER_SEED
    obs_ops = payload.get("total_steps")
    digest = payload_digest(payload)
    if type(obs_ops) is not int:
        return False, 0, "missing_total_steps", "missing integer total_steps"
    if obs_ops != expected_ops:
        diag = f"ShortOperationCount:expected={expected_ops},observed={obs_ops}"
        return False, obs_ops, diag, diag
    if (
        set(payload.keys()) != EXPECTED_OBJECTS_KEYS
        or payload.get("check") != "objects-v1-diff"
        or payload.get("status") != "passed"
        or any(type(payload.get(k)) is not int for k in ("page_size", "seeds", "divergences", "oracle_faults"))
        or payload.get("page_size") != expected_page_size
        or payload.get("seeds") != expected_seeds
        or payload.get("divergences") != 0
        or payload.get("oracle_faults") != 0
    ):
        return False, obs_ops, "unexpected_diff_payload", f"invalid payload {payload}"
    for counter in ("commits", "aborts", "home_first_revoked", "receiver_first_stale"):
        val = payload.get(counter)
        if type(val) is not int or val <= 0:
            return False, obs_ops, f"non_positive_{counter}", f"{counter} must be > 0"
    # Every schedule settles ticket 0 once and probes the foreign handle
    # once between the home and receiver closes.
    if (payload["commits"] + payload["aborts"] != expected_seeds
            or payload["home_first_revoked"] + payload["receiver_first_stale"] != expected_seeds):
        return False, obs_ops, "incomplete_outcomes", "outcome counts do not cover the seeds"
    if expected_digest is not None and digest != expected_digest:
        return False, obs_ops, "digest_mismatch", f"expected {expected_digest}, observed {digest}"
    return True, obs_ops, objects_diagnostic(expected_page_size, expected_seeds), None


def _decode_unique(text: str) -> dict:
    def _unique(pairs):
        if len(pairs) != len(dict(pairs)):
            raise ValueError("duplicate JSON key")
        return dict(pairs)

    def _reject_constant(token: str):
        raise ValueError(f"non-finite JSON constant: {token!r}")

    return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)


def _run_bin(binary: Path, args: list[str], canary: str, timeout: int = 180) -> tuple[int, dict | None, bool, str]:
    env = {**os.environ, "FOS_NUC_DIFF_CANARY": canary}
    try:
        proc = subprocess.run(
            [str(binary), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        combined = out_s + "\n" + err_s
        return 124, None, (canary in combined), combined
    combined = proc.stdout + "\n" + proc.stderr
    leaked = canary in combined
    payload = None
    if proc.stdout.strip():
        try:
            # Only one disposition is allowed. An earlier error followed
            # by a valid-looking last line is not a successful run.
            payload = _decode_unique(proc.stdout)
        except (ValueError, RecursionError):
            payload = None
    return proc.returncode, payload, leaked, combined


def _check_cargo_harness(log: str, rc: int | None) -> str:
    """Verify the remote RCH cargo test harness executed exactly refine_e2e_harness_passes_controls."""
    # Any explicit failure, ignored test, failure summary, or duplicate banner/result
    # must fail closed even when a passing line for TEST also appears in the log.
    if (
        re.search(r"(?m)^test .+ \.\.\. (?:FAILED|ignored)\b", log)
        or re.search(r"(?m)^(?:failures:|error: test failed|test result: FAILED\.)", log)
        or re.search(r"(?m)^test result:.*?\b[1-9]\d* (?:failed|ignored);", log)
    ):
        return "failed"
    all_banners = re.findall(r"(?m)^\s*Running ", log)
    all_passes = re.findall(r"(?m)^test .+ \.\.\. ok[ \t]*$", log)
    all_results = re.findall(r"(?m)^test result:", log)
    if len(all_banners) > 1 or len(all_passes) > 1 or len(all_results) > 1:
        return "failed"
    interrupted = rc is None or rc in (102, 103, 120, 124) or rc < 0
    if rc != 0 and not interrupted:
        return "failed"
    if rc != 0:
        return "did not run"
    has_remote = len(re.findall(r"(?m)^\[RCH\] remote \S+ \([\d.]+s\)$", log)) == 1
    has_banner = (
        len(all_banners) == 1
        and bool(re.search(r"(?m)^\s*Running tests/refine_e2e\.rs \(.*/refine_e2e-[0-9a-f]+\)$", log))
    )
    has_pass = (
        len(all_passes) == 1
        and len(re.findall(rf"(?m)^test {re.escape(TEST)} \.\.\. ok[ \t]*$", log)) == 1
    )
    has_summary = (
        len(all_results) == 1
        and bool(
            re.search(
                r"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
                log,
            )
        )
    )
    if has_remote and has_banner and has_pass and has_summary:
        return "passed"
    return "did not run"


def complete(log: str, manifest: dict, decode=_decode_unique, interrupted: bool = False) -> bool:
    """Independently verify captured `row=nuc-diff` evidence against the frozen manifest.

    Returns True iff all 6 frozen cases executed in exact order with verified operation counts,
    zero divergences, matching repeat digest, exact Notes short-coverage rejection, and
    matching summary. Returns False for honest incomplete/zero runs. Raises ValueError on
    any contradiction, short operation count, foreign receipt, forged summary, or leaked canary.
    """
    run = manifest["run"]
    base = manifest["base"]
    lane_row = manifest["subjects"][OBLIGATION]
    expected_fixture = lane_row["fixture"]
    canary = hashlib.sha256(run.encode("utf-8")).hexdigest()
    if canary in log:
        raise ValueError("unredacted nuc-diff canary in log")

    cmd = manifest.get("commands", {}).get(OBLIGATION, [])
    overlay = manifest.get("mode") == "staged" and "--overlay-path" in cmd
    source_re = re.escape(base) + (r"-overlay-[a-f0-9]{64}" if overlay else "")

    lines = [line for line in log.splitlines() if line.startswith("row=nuc-diff")]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()

    summary = None
    if lines and lines[-1].startswith(SUMMARY_PREFIX):
        summary = decode(lines.pop()[len(SUMMARY_PREFIX):])

    count = len(CASES)
    if not lines:
        if summary is not None:
            if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
                raise ValueError("malformed nuc-diff summary")
            if (
                not isinstance(summary["attempt"], str)
                or not re.fullmatch(r"fos-nuc-diff-[\w-]+", summary["attempt"])
                or not isinstance(summary["tree"], str)
                or not re.fullmatch(source_re, summary["tree"])
                or summary["run"] != run
                or summary["embedding"] != EMBEDDING
                or summary["target"] != TARGET
                or summary["fixture"] != expected_fixture
                or summary["replay_cmd"] != REPLAY_CMD
                or type(summary["passed"]) is not int
                or summary["passed"] != 0
                or type(summary["expected"]) is not int
                or summary["expected"] != count
                or summary["failed"] != []
                or summary["duplicates"] != []
                or summary["foreign"] != []
                or not isinstance(summary["unrun"], list)
                or any(not isinstance(x, str) for x in summary["unrun"])
            ):
                raise ValueError("forged nuc-diff summary for zero rows")
        return False

    seen: set[int] = set()
    identity: tuple[str, str] | None = None
    prev_step = 0
    digest_4k: str | None = None

    for line in lines:
        if not line.startswith(ROW_PREFIX):
            raise ValueError("unexpected nuc-diff row prefix")
        row = decode(line[len(ROW_PREFIX):])
        if not isinstance(row, dict) or set(row.keys()) != ROW_KEYS:
            raise ValueError("malformed nuc-diff row keys")
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step != prev_step + 1:
            raise ValueError("duplicate, unknown, or out-of-order nuc-diff step")
        prev_step = step
        seen.add(step)
        case_id, expected_rc, expected_ops = CASES[step - 1]
        if identity is None:
            identity = (row["attempt"], row["tree"])
        if (
            not isinstance(identity[0], str)
            or not isinstance(identity[1], str)
            or not re.fullmatch(r"fos-nuc-diff-[\w-]+", identity[0])
            or (row["attempt"], row["tree"]) != identity
            or not re.fullmatch(source_re, row["tree"])
            or row["run"] != run
            or row["case"] != case_id
            or row["embedding"] != EMBEDDING
            or row["target"] != TARGET
            or row["fixture"] != expected_fixture
            or row["replay_cmd"] != REPLAY_CMD
            or type(row["elapsed_ms"]) is not int
            or row["elapsed_ms"] < 0
            or type(row["expected"]) is not int
            or row["expected"] != expected_rc
            or type(row["observed"]) is not int
            or row["observed"] != expected_rc
            or type(row["expected_ops"]) is not int
            or row["expected_ops"] != expected_ops
            or type(row["observed_ops"]) is not int
            or not isinstance(row["result_digest"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", row["result_digest"])
            or row["result_digest"] == "0" * 64
            or row["matched"] is not True
            or row["first_divergence"] is not None
            or row["leaked_canary"] is not False
        ):
            raise ValueError(f"invalid nuc-diff observation at step {step}")

        if case_id == "neg-drop-last-op-matching-digest":
            # Exact Notes control: must have dropped 1 op (expected_ops - 1), kept matching digest,
            # and rejected short coverage with ShortOperationCount!
            want_short = expected_ops - 1
            if (
                row["observed_ops"] != want_short
                or digest_4k is None
                or row["result_digest"] != digest_4k
                or row["diagnostic"] != f"ShortOperationCount:expected={expected_ops},observed={want_short}"
            ):
                raise ValueError("invalid short-coverage negative control row")
        else:
            # Independent operation count check: NEVER accept short coverage even with matching digest!
            if row["observed_ops"] != expected_ops:
                raise ValueError(
                    f"short differential coverage at step {step}: expected {expected_ops}, observed {row['observed_ops']}"
                )
            if case_id == "hand-worked-two-granule-and-7-faults":
                if row["result_digest"] != HAND_DIGEST or row["diagnostic"] != HAND_DIAGNOSTIC:
                    raise ValueError("missing or inconsistent granule differential")
            elif case_id == "funded-guests-grace-and-leak-oracle":
                if (
                    row["result_digest"] != FUNDED_GUESTS_DIGEST
                    or row["diagnostic"] != FUNDED_GUESTS_DIAGNOSTIC
                ):
                    raise ValueError("missing funded guest control")
            elif case_id == "objects-v1-16k-256-seeds":
                # The digest includes both page size and seed count and must not reuse an earlier step's digest.
                if (
                    row["diagnostic"] != objects_diagnostic(16384, SEEDS_16K)
                    or row["result_digest"] in (digest_4k, HAND_DIGEST, FUNDED_GUESTS_DIGEST)
                ):
                    raise ValueError("missing or repeated 16 KiB campaign")
            else:
                if (
                    row["diagnostic"] != objects_diagnostic(4096, SEEDS_4K)
                    or row["result_digest"] in (HAND_DIGEST, FUNDED_GUESTS_DIGEST)
                ):
                    raise ValueError("inconsistent 4 KiB campaign")
                if case_id == "objects-v1-4k-1024-seeds":
                    digest_4k = row["result_digest"]
                elif digest_4k is None or row["result_digest"] != digest_4k:
                    raise ValueError("non-deterministic repeat digest on objects-v1")

    if summary is not None:
        if len(seen) != count:
            raise ValueError("forged nuc-diff summary with omitted rows")
        if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
            raise ValueError("malformed nuc-diff summary")
        want_summary = dict(
            run=run,
            attempt=identity[0],
            tree=identity[1],
            embedding=EMBEDDING,
            target=TARGET,
            fixture=expected_fixture,
            expected=count,
            passed=count,
            failed=[],
            unrun=[],
            duplicates=[],
            foreign=[],
            replay_cmd=REPLAY_CMD,
        )
        if (type(summary["expected"]) is not int or type(summary["passed"]) is not int
                or summary != want_summary):
            raise ValueError("invalid nuc-diff summary")

    return len(seen) == count and summary is not None


def judge(log: str, rc: int | None, expected: dict, lane_row: dict) -> str:
    """Three-state landing-gate verifier callable for `NUC.01/02 differential`."""
    if lane_row.get("embedding") != EMBEDDING or lane_row.get("target") != TARGET:
        return "failed"
    interrupted = rc is None or rc in (102, 103, 120, 124) or rc < 0
    if rc != 0 and not interrupted:
        return "failed"
    try:
        done = complete(log, expected, _decode_unique, interrupted)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return "failed"
    harness = _check_cargo_harness(log, rc)
    if harness == "failed":
        return "failed"
    return "passed" if (done and harness == "passed") else "did not run"


def run_cli(binary: Path, root: Path = ROOT) -> int:
    """Run all 6 frozen NUC.01/02 differential cases against `binary` and emit `row=nuc-diff` lines."""
    binary = binary.resolve()
    if not binary.is_file():
        print(json.dumps(dict(status="unavailable", error="fos-refine binary not found")), file=sys.stderr)
        return 2

    raw_run = os.getenv("FOS_NUC_DIFF_RUN")
    run_id = str(uuid.UUID(raw_run)) if raw_run else str(uuid.uuid4())
    tree = tree_identity(root)
    fixture = fixture_digest(root)
    attempt = f"fos-nuc-diff-{uuid.uuid4().hex[:12]}"
    canary = hashlib.sha256(run_id.encode("utf-8")).hexdigest()

    passed = 0
    failed: list[str] = []
    unrun: list[str] = []
    first_4k_payload: dict | None = None
    first_4k_digest: str | None = None

    for step, (case_id, expected_rc, expected_ops) in enumerate(CASES, 1):
        t0 = time.monotonic()
        observed_rc = 2
        observed_ops = 0
        res_digest = "0" * 64
        diag = "unrun"
        div: str | None = None
        leaked = False

        if case_id == "hand-worked-two-granule-and-7-faults":
            rc, payload, leaked, _ = _run_bin(binary, ["hand-worked"], canary)
            observed_rc = rc
            if rc == 0 and isinstance(payload, dict):
                res_digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
                ok = res_digest == HAND_DIGEST
                observed_ops = len(payload["page_sizes"]) if ok else 0
                diag = HAND_DIAGNOSTIC if ok else "hand_worked_mismatch"
                div = None if ok else f"unexpected hand-worked payload: {payload}"
            else:
                div = f"hand-worked exited {rc}"

        elif case_id == "funded-guests-grace-and-leak-oracle":
            rc, payload, leaked, _ = _run_bin(binary, ["funded-guests-grace"], canary)
            observed_rc = rc
            if rc == 0 and isinstance(payload, dict):
                res_digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
                ok = res_digest == FUNDED_GUESTS_DIGEST
                observed_ops = 23 if ok else 0
                diag = FUNDED_GUESTS_DIAGNOSTIC if ok else "funded_guests_mismatch"
                div = None if ok else f"unexpected funded-guests payload: {payload}"
            else:
                div = f"funded-guests-grace exited {rc}"

        elif case_id == "objects-v1-4k-1024-seeds":
            rc, payload, leaked, _ = _run_bin(binary, ["objects-v1", str(SEEDS_4K), "4096"], canary)
            observed_rc = rc
            if rc == 0 and isinstance(payload, dict):
                ok, observed_ops, diag, div = validate_objects_v1_payload(
                    payload, expected_seeds=SEEDS_4K, expected_page_size=4096
                )
                res_digest = payload_digest(payload)
                if ok:
                    first_4k_payload = payload
                    first_4k_digest = res_digest
            else:
                div = f"objects-v1 4k exited {rc}"

        elif case_id == "objects-v1-16k-256-seeds":
            rc, payload, leaked, _ = _run_bin(binary, ["objects-v1", str(SEEDS_16K), "16384"], canary)
            observed_rc = rc
            if rc == 0 and isinstance(payload, dict):
                ok, observed_ops, diag, div = validate_objects_v1_payload(
                    payload, expected_seeds=SEEDS_16K, expected_page_size=16384
                )
                res_digest = payload_digest(payload)
            else:
                div = f"objects-v1 16k exited {rc}"

        elif case_id == "neg-drop-last-op-matching-digest":
            # Exact fos-60ssf Notes control: drop the last differential op while keeping exact digest.
            if first_4k_payload is None or first_4k_digest is None:
                observed_rc = 2
                diag = "missing_baseline_payload"
                div = "baseline objects-v1-4k payload unavailable"
            else:
                short_payload = dict(first_4k_payload, total_steps=expected_ops - 1)
                res_digest = payload_digest(short_payload)
                ok, observed_ops, diag, err = validate_objects_v1_payload(
                    short_payload,
                    expected_seeds=SEEDS_4K,
                    expected_page_size=4096,
                    expected_digest=first_4k_digest,
                )
                want_diag = f"ShortOperationCount:expected={expected_ops},observed={expected_ops - 1}"
                if (not ok) and res_digest == first_4k_digest and diag == want_diag:
                    observed_rc = 1
                    div = None
                else:
                    observed_rc = 0
                    div = f"short coverage was not rejected: ok={ok} diag={diag} err={err}"

        elif case_id == "objects-v1-4k-repeat-determinism":
            if first_4k_digest is None:
                observed_rc = 1
                div = "baseline objects-v1-4k digest unavailable"
            else:
                rc, payload, leaked, _ = _run_bin(binary, ["objects-v1", str(SEEDS_4K), "4096"], canary)
                observed_rc = rc
                if rc == 0 and isinstance(payload, dict):
                    ok, observed_ops, diag, div = validate_objects_v1_payload(
                        payload,
                        expected_seeds=SEEDS_4K,
                        expected_page_size=4096,
                        expected_digest=first_4k_digest,
                    )
                    res_digest = payload_digest(payload)
                else:
                    div = f"objects-v1 repeat exited {rc}"

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if leaked:
            diag = "REDACTED_CANARY"
            div = "canary leaked in output"
        matched = (observed_rc == expected_rc and div is None and not leaked)
        if leaked:
            failed.append(case_id)
        elif observed_rc == 2 and expected_rc != 2:
            unrun.append(case_id)
        elif matched:
            passed += 1
        else:
            failed.append(case_id)

        row = dict(
            run=run_id,
            attempt=attempt,
            tree=tree,
            step=step,
            case=case_id,
            embedding=EMBEDDING,
            target=TARGET,
            fixture=fixture,
            expected=expected_rc,
            observed=observed_rc,
            expected_ops=expected_ops,
            observed_ops=observed_ops,
            result_digest=res_digest,
            diagnostic=diag,
            matched=matched,
            first_divergence=div,
            leaked_canary=leaked,
            elapsed_ms=elapsed_ms,
            replay_cmd=REPLAY_CMD,
        )
        print(ROW_PREFIX + json.dumps(row, sort_keys=True), flush=True)

    summary = dict(
        run=run_id,
        attempt=attempt,
        tree=tree,
        embedding=EMBEDDING,
        target=TARGET,
        fixture=fixture,
        expected=len(CASES),
        passed=passed,
        failed=failed,
        unrun=unrun,
        duplicates=[],
        foreign=[],
        replay_cmd=REPLAY_CMD,
    )
    print(SUMMARY_PREFIX + json.dumps(summary, sort_keys=True), flush=True)
    if failed:
        return 1
    if unrun or passed != len(CASES):
        return 2
    return 0


def verifier_descriptor(remote: list[str], run: str, root: Path = ROOT) -> dict:
    """Return the landing_gate.py QUALIFIED_G0_VERIFIERS entry for `NUC.01/02 differential`."""
    return dict(
        obligation=OBLIGATION,
        gate="G0",
        increment="NUC.01/02",
        target=TARGET,
        embedding=EMBEDDING,
        kind=KIND,
        min_cases=1,
        checker=CHECKER,
        fixture=fixture_digest(root),
        cases=[case_id for case_id, _, _ in CASES],
        command=remote + [
            "test", "--manifest-path", "crates/lab/fos-refine/Cargo.toml",
            "--locked", "--offline", "-j", "1", "--test", "refine_e2e",
            "--config", f'env.FOS_NUC_DIFF_RUN="{run}"', "--", "--show-output",
        ],
        judge=judge,
        require_source_receipt=True,
        local_static=False,
    )


class NucDiffEvidenceTests(unittest.TestCase):
    """Self-contained controls for fos-60ssf (valid, short-op Notes control, omitted, foreign, zero, canary)."""

    def _sample(self):
        run = "00000000-0000-0000-0000-000000006001"
        base = "a" * 40
        attempt = "fos-nuc-diff-unit0001"
        fx = fixture_digest(ROOT)
        d4k = "1" * 64
        d16k = "2" * 64
        manifest = dict(
            mode="committed",
            base=base,
            tree=base,
            run=run,
            commands={OBLIGATION: ["--no-overlay"]},
            subjects={
                OBLIGATION: dict(
                    embedding=EMBEDDING,
                    target=TARGET,
                    fixture=fx,
                    cases=[c for c, _, _ in CASES],
                )
            },
        )
        harness = (
            "     Running tests/refine_e2e.rs (target/debug/deps/refine_e2e-deadbeef)\n"
            "running 1 test\n"
            f"test {TEST} ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            "[RCH] remote worker (1.0s)\n"
        )
        diags = [
            HAND_DIAGNOSTIC,
            FUNDED_GUESTS_DIAGNOSTIC,
            f"page_size=4096 seeds={SEEDS_4K} total_steps={SEEDS_4K * 64} divergences=0 oracle_faults=0",
            f"page_size=16384 seeds={SEEDS_16K} total_steps={SEEDS_16K * 64} divergences=0 oracle_faults=0",
            f"ShortOperationCount:expected={SEEDS_4K * 64},observed={SEEDS_4K * 64 - 1}",
            f"page_size=4096 seeds={SEEDS_4K} total_steps={SEEDS_4K * 64} divergences=0 oracle_faults=0",
        ]
        digests = [HAND_DIGEST, FUNDED_GUESTS_DIGEST, d4k, d16k, d4k, d4k]
        rows = []
        for step, ((case_id, exp_rc, exp_ops), diag, dig) in enumerate(
            zip(CASES, diags, digests, strict=True), 1
        ):
            obs_ops = exp_ops - 1 if case_id == "neg-drop-last-op-matching-digest" else exp_ops
            rows.append(dict(
                run=run,
                attempt=attempt,
                tree=base,
                step=step,
                case=case_id,
                embedding=EMBEDDING,
                target=TARGET,
                fixture=fx,
                expected=exp_rc,
                observed=exp_rc,
                expected_ops=exp_ops,
                observed_ops=obs_ops,
                result_digest=dig,
                diagnostic=diag,
                matched=True,
                first_divergence=None,
                leaked_canary=False,
                elapsed_ms=3,
                replay_cmd=REPLAY_CMD,
            ))
        summary = dict(
            run=run,
            attempt=attempt,
            tree=base,
            embedding=EMBEDDING,
            target=TARGET,
            fixture=fx,
            expected=len(CASES),
            passed=len(CASES),
            failed=[],
            unrun=[],
            duplicates=[],
            foreign=[],
            replay_cmd=REPLAY_CMD,
        )
        return manifest, harness, rows, summary

    def _render(self, harness, rows, summary):
        out = harness + "".join(ROW_PREFIX + json.dumps(r, sort_keys=True) + "\n" for r in rows)
        if summary is not None:
            out += SUMMARY_PREFIX + json.dumps(summary, sort_keys=True) + "\n"
        return out

    def test_granule_control_is_required_on_replay(self):
        manifest, harness, rows, summary = self._sample()
        lane = manifest["subjects"][OBLIGATION]

        def reject(**changed):
            altered = [dict(rows[0], **changed), *rows[1:]]
            self.assertEqual(judge(self._render(harness, altered, summary), 0, manifest, lane), "failed")

        reject(diagnostic="page_sizes=4096,16384 faults=7")
        reject(diagnostic="page_sizes=4096,16384 faults=8 buffer_requests=8 slots=3,3")
        for bad in (
            dict(HAND_WORKED, registered_slots=[3, 3]),
            dict(HAND_WORKED, buffer_requests_per_profile=7),
            dict(HAND_WORKED, seeded_faults_caught=EXPECTED_SEEDED_FAULTS[:-1]),
        ):
            reject(result_digest=hashlib.sha256(json.dumps(bad, sort_keys=True).encode()).hexdigest())

    def test_contradictory_campaign_evidence(self):
        manifest, harness, rows, summary = self._sample()
        lane = manifest["subjects"][OBLIGATION]
        for change in (
            dict(diagnostic=rows[2]["diagnostic"]),
            dict(result_digest=rows[2]["result_digest"]),
            dict(result_digest=HAND_DIGEST),
            dict(result_digest=FUNDED_GUESTS_DIGEST),
            dict(result_digest="0" * 64),
        ):
            altered = [*rows[:3], dict(rows[3], **change), *rows[4:]]
            self.assertEqual(judge(self._render(harness, altered, summary), 0, manifest, lane), "failed")
        # Step 2 (funded-guests-grace) must not accept a substituted digest.
        for bad_step2 in (HAND_DIGEST, rows[2]["result_digest"], "4" * 64):
            altered2 = [rows[0], dict(rows[1], result_digest=bad_step2), *rows[2:]]
            self.assertEqual(judge(self._render(harness, altered2, summary), 0, manifest, lane), "failed")
        log = self._render(harness, rows, summary)
        for contradiction in (
            f"test {TEST} ... FAILED",
            "test another_case ... FAILED",
            "test another_case ... ignored",
            "failures:",
            "error: test failed, to rerun pass `--test refine_e2e`",
            "test result: FAILED. 0 passed; 1 failed;",
            f"test {TEST} ... ok",
            "     Running tests/other.rs (target/debug/deps/other-deadbeef)",
        ):
            self.assertEqual(judge(log + contradiction + "\n", 0, manifest, lane), "failed")
        bad_summary_harness = harness.replace(
            "1 passed; 0 failed;",
            "1 passed; 1 failed;",
        )
        self.assertEqual(
            judge(self._render(bad_summary_harness, rows, summary), 0, manifest, lane),
            "failed",
        )
        self.assertEqual(judge(log, 124, manifest, lane), "did not run")
        self.assertEqual(judge(log + "test another_case ... FAILED\n", 124, manifest, lane), "failed")

    def test_valid_and_notes_short_op_rejection_and_controls(self):
        manifest, harness, rows, summary = self._sample()
        lane = manifest["subjects"][OBLIGATION]
        valid_log = self._render(harness, rows, summary)
        self.assertEqual(judge(valid_log, 0, manifest, lane), "passed")

        # Exact fos-60ssf Notes control: drop last differential op while keeping exact matching digest!
        short_rows = [dict(r) for r in rows]
        short_rows[2]["observed_ops"] = SEEDS_4K * 64 - 1
        self.assertEqual(judge(self._render(harness, short_rows, summary), 0, manifest, lane), "failed")

        # Direct validator Notes control: payload with dropped last op & matching digest fails!
        clean_payload = dict(
            check="objects-v1-diff", status="passed", page_size=4096, seeds=SEEDS_4K,
            total_steps=SEEDS_4K * 64, commits=10, aborts=SEEDS_4K - 10, home_first_revoked=5,
            receiver_first_stale=SEEDS_4K - 5, divergences=0, oracle_faults=0,
        )
        clean_dig = payload_digest(clean_payload)
        ok_clean, _, _, _ = validate_objects_v1_payload(
            clean_payload, expected_seeds=SEEDS_4K, expected_page_size=4096, expected_digest=clean_dig
        )
        self.assertTrue(ok_clean)
        for change in (dict(aborts=10), dict(receiver_first_stale=5), dict(divergences=False),
                       dict(page_size=4096.0), dict(seeds=float(SEEDS_4K))):
            self.assertFalse(validate_objects_v1_payload(
                dict(clean_payload, **change), expected_seeds=SEEDS_4K, expected_page_size=4096,
            )[0])
        short_payload = dict(clean_payload, total_steps=SEEDS_4K * 64 - 1)
        self.assertEqual(payload_digest(short_payload), clean_dig)
        ok_short, _, diag_short, _ = validate_objects_v1_payload(
            short_payload, expected_seeds=SEEDS_4K, expected_page_size=4096, expected_digest=clean_dig
        )
        self.assertFalse(ok_short)
        self.assertIn("ShortOperationCount", diag_short)

        # Zero executed rows -> did not run; bool-as-int zero summary -> failed.
        self.assertEqual(judge(harness, 0, manifest, lane), "did not run")
        bool_zero_summary = dict(summary, passed=False)
        self.assertEqual(judge(self._render(harness, [], bool_zero_summary), 0, manifest, lane), "failed")
        # Omitted row with forged summary -> failed.
        self.assertEqual(judge(self._render(harness, rows[:-1], summary), 0, manifest, lane), "failed")
        # Foreign run / tree -> failed.
        self.assertEqual(judge(valid_log, 0, dict(manifest, run="00000000-0000-0000-0000-00000000ffff"), lane), "failed")
        self.assertEqual(judge(valid_log, 0, dict(manifest, base="b" * 40), lane), "failed")
        # Leaked canary -> failed.
        canary = hashlib.sha256(manifest["run"].encode("utf-8")).hexdigest()
        self.assertEqual(judge(valid_log + canary + "\n", 0, manifest, lane), "failed")

        # Canary leak paired with child exit code 2 must record failure (exit 1), never unrun (exit 2).
        import contextlib
        import io
        with tempfile.TemporaryDirectory(prefix="fos-nuc-diff-leak-", dir=os.environ.get("BIG_SCRATCH")) as tmp:
            leaky_bin = Path(tmp) / "leaky_refine.py"
            leaky_bin.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "print(os.environ.get('FOS_NUC_DIFF_CANARY', ''), file=sys.stderr)\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            leaky_bin.chmod(0o755)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                leak_rc = run_cli(leaky_bin, ROOT)
            self.assertEqual(leak_rc, 1)
            leak_summary = json.loads(
                next(ln for ln in buf.getvalue().splitlines() if ln.startswith(SUMMARY_PREFIX))[len(SUMMARY_PREFIX):]
            )
            self.assertIn("hand-worked-two-granule-and-7-faults", leak_summary["failed"])
            self.assertNotIn("hand-worked-two-granule-and-7-faults", leak_summary["unrun"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NUC.01/02 differential verifier (fos-60ssf).")
    parser.add_argument("--bin", dest="binary", type=Path, default=None)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(NucDiffEvidenceTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if args.binary is None:
        parser.error("--bin is required unless --self-test is set")
    return run_cli(args.binary, args.root)


if __name__ == "__main__":
    sys.exit(main())
