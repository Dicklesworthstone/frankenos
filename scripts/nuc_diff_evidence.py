#!/usr/bin/env python3
"""Independent G0 verifier and evidence contract for NUC.01/02 differential & LAB.11 (`fos-60ssf`, `fos-yoqv9`, `fos-ldap6`).

Exercises the compiled `fos-refine` binary (real `fos-nucleus-object` + `fos-nucleus-region`
checked side-by-side against `fos-reference::Model` and `fos-lab::oracle::check`) plus the
divergence registry (`registries/divergences.toml` + `crates/lab/fos-reference/tests/divergences.rs`)
across all eight frozen G0 cases:
  1. `hand-worked-two-granule-and-7-faults`: 4 KiB + 16 KiB hand-worked traces, empty
     rights intersection, all 7 seeded oracle faults plus the wrong-granule registration control.
  2. `funded-guests-grace-and-leak-oracle`: funded-close, guest scopes, grace, deadlines,
     and `ObligationLeaked` persistence across region close.
  3. `objects-v1-4k-16384-seeds`: full 16,384 seeds x 64 steps = 1,048,576 differential operations
     at 4 KiB page size with zero divergences, zero oracle faults, and bound `coverage_sha256`.
  4. `objects-v1-16k-16384-seeds`: full 16,384 seeds x 64 steps = 1,048,576 differential operations
     at 16 KiB page size with zero divergences, zero oracle faults, and distinct `coverage_sha256`.
  5. `neg-drop-last-op-matching-digest` (exact `fos-60ssf` Notes control): drop the last
     differential operation (`1048575` instead of `1048576`) while retaining the exact matching
     summary digest -> independent operation-count check rejects short coverage (`ShortOperationCount`).
  6. `objects-v1-4k-repeat-determinism`: fresh-process repeat at 4 KiB verifying identical counts,
     step denominator (`1048576`), summary digest, and `coverage_sha256`.
  7. `objects-v1-16k-repeat-determinism`: fresh-process repeat at 16 KiB verifying identical counts,
     step denominator (`1048576`), summary digest, and `coverage_sha256` (distinct from 4 KiB).
  8. `divergences-registry-and-campaigns`: runs `check_divergences.py` against
     `registries/divergences.toml`, `fos-reference` independence, `tests/divergences.rs` 8/8
     inventory, all 4 seeded divergence controls, and the actual 1,048,576-op 4 KiB & 16 KiB
     campaign outputs.

Short developer runs (`--seeds N` with `N < 16384`) are preserved as explicitly scoped local
diagnostics (`promotion_eligible=false`) and are NEVER accepted by `complete()` or `judge()`.

Usage:
    python3 -IB scripts/nuc_diff_evidence.py --bin <path-to-fos-refine> [--seeds N]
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
import tomllib
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import check_divergences as div_check  # noqa: E402

OBLIGATION = "NUC.01/02 differential"
CHECKER = "nuc-diff"
TEST = "refine_e2e_harness_passes_controls"
HARNESS_KEY = "tests/refine_e2e.rs refine_e2e"
EMBEDDING = "Simulated"
TARGET = "crates/lab/fos-refine"
TARGET_IDENTITY = "fos-nucleus-object+fos-nucleus-region"
KIND = "differential"
ROW_PREFIX = "row=nuc-diff "
SUMMARY_PREFIX = "row=nuc-diff-summary "
REPLAY_CMD = "python3 -IB scripts/nuc_diff_evidence.py --bin crates/lab/fos-refine/target/debug/fos-refine"

STEPS_PER_SEED = 64
SEEDS_4K = 16384
SEEDS_16K = 16384
FULL_OPS_PER_GRANULE = SEEDS_4K * STEPS_PER_SEED  # 1,048,576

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

DIVERGENCES_DIAGNOSTIC = "rows=8/8 independence=ok controls=4/4 pages=4096,16384 steps=1048576"

STATIC_CLOSURE_EXTRAS: tuple[str, ...] = (
    "scripts/nuc_diff_evidence.py",
    "scripts/check_divergences.py",
    "scripts/test_lab11_integration.py",
    "scripts/test_lab11_e2e.py",
    "registries/divergences.toml",
    "crates/lab/fos-reference/tests/divergences.rs",
    "crates/lab/fos-refine/Cargo.lock",
    "crates/lab/fos-refine/tests/refine.rs",
    "crates/lab/fos-refine/tests/refine_e2e.rs",
)

# Frozen case inventory: (case_id, expected_exit_code, expected_ops)
CASES: tuple[tuple[str, int, int], ...] = (
    ("hand-worked-two-granule-and-7-faults", 0, 2),
    ("funded-guests-grace-and-leak-oracle", 0, 23),
    ("objects-v1-4k-16384-seeds", 0, SEEDS_4K * STEPS_PER_SEED),
    ("objects-v1-16k-16384-seeds", 0, SEEDS_16K * STEPS_PER_SEED),
    ("neg-drop-last-op-matching-digest", 1, SEEDS_4K * STEPS_PER_SEED),
    ("objects-v1-4k-repeat-determinism", 0, SEEDS_4K * STEPS_PER_SEED),
    ("objects-v1-16k-repeat-determinism", 0, SEEDS_16K * STEPS_PER_SEED),
    ("divergences-registry-and-campaigns", 0, len(div_check.EXPECTED_IDS)),
)

CAMPAIGN_CASES = frozenset({
    "objects-v1-4k-16384-seeds",
    "objects-v1-16k-16384-seeds",
    "neg-drop-last-op-matching-digest",
    "objects-v1-4k-repeat-determinism",
    "objects-v1-16k-repeat-determinism",
})

ROW_KEYS = frozenset({
    "attempt",
    "case",
    "coverage_sha256",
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


def compute_source_closure(root: Path = ROOT) -> tuple[str, ...]:
    """Walk `fos-refine`'s full transitive Cargo path-dependency closure plus registry/scripts.

    Includes transitive `fos-lab` files such as `crashpack.rs` and `qemu_capture.rs`,
    `fos-reference`, `fos-nucleus-object`, `fos-nucleus-region`, `fos-frame-sync`, and
    `registries/divergences.toml`. Never relies on mtimes or `.git`.
    """
    root = Path(root).resolve()
    crates_seen: set[Path] = set()
    files: set[str] = set(STATIC_CLOSURE_EXTRAS)

    def visit_crate(crate_dir: Path) -> None:
        crate_dir = crate_dir.resolve()
        if crate_dir in crates_seen:
            return
        crates_seen.add(crate_dir)
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file() or manifest.is_symlink():
            return
        try:
            rel_manifest = manifest.relative_to(root).as_posix()
        except ValueError:
            return
        files.add(rel_manifest)
        lock = crate_dir / "Cargo.lock"
        if lock.is_file() and not lock.is_symlink():
            files.add(lock.relative_to(root).as_posix())
        src_dir = crate_dir / "src"
        if src_dir.is_dir():
            for rs in sorted(src_dir.rglob("*.rs")):
                if rs.is_file() and not rs.is_symlink():
                    files.add(rs.relative_to(root).as_posix())
        try:
            doc = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return
        for section in ("dependencies", "build-dependencies"):
            deps = doc.get(section)
            if not isinstance(deps, dict):
                continue
            for spec in deps.values():
                if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                    visit_crate(crate_dir / spec["path"])

    visit_crate(root / "crates/lab/fos-refine")
    return tuple(sorted(files))


def fixture_digest(root: Path = ROOT) -> str:
    """Deterministic SHA-256 over the full transitive NUC.01/02 & LAB.11 source closure."""
    h = hashlib.sha256()
    root = Path(root).resolve()
    for rel in compute_source_closure(root):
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
    """Compute a digest over the differential outcome counters (excluding total_steps and coverage_sha256)."""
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
    "seed_start",
    "seeds",
    "steps_per_seed",
    "total_steps",
    "commits",
    "aborts",
    "home_first_revoked",
    "receiver_first_stale",
    "divergences",
    "oracle_faults",
    "target",
    "permitted_divergences",
    "coverage_sha256",
})


def validate_objects_v1_payload(
    payload: dict,
    *,
    expected_seeds: int,
    expected_page_size: int,
    expected_digest: str | None = None,
    expected_coverage_sha256: str | None = None,
    forbidden_coverage_sha256: str | None = None,
) -> tuple[bool, int, str, str | None]:
    """Independently validate a `fos-refine objects-v1` JSON payload.

    Explicitly verifies `total_steps == expected_seeds * 64` BEFORE accepting a matching
    summary digest, so dropping the last operation while reporting a matching digest is ALWAYS
    rejected. Also verifies `seed_start == 0`, `steps_per_seed == 64`, target identity, empty
    `permitted_divergences`, and nonzero `coverage_sha256` distinct across page sizes.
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
        or any(
            type(payload.get(k)) is not int
            for k in ("page_size", "seed_start", "seeds", "steps_per_seed", "divergences", "oracle_faults")
        )
        or payload.get("page_size") != expected_page_size
        or payload.get("seed_start") != 0
        or payload.get("seeds") != expected_seeds
        or payload.get("steps_per_seed") != STEPS_PER_SEED
        or payload.get("divergences") != 0
        or payload.get("oracle_faults") != 0
        or payload.get("target") != TARGET_IDENTITY
        or payload.get("permitted_divergences") != []
    ):
        return False, obs_ops, "unexpected_diff_payload", f"invalid payload {payload}"
    cov = payload.get("coverage_sha256")
    if not isinstance(cov, str) or not re.fullmatch(r"[0-9a-f]{64}", cov) or cov == "0" * 64:
        return False, obs_ops, "invalid_coverage_sha256", f"invalid coverage_sha256 {cov!r}"
    if forbidden_coverage_sha256 is not None and cov == forbidden_coverage_sha256:
        return False, obs_ops, "duplicate_granule_coverage", "coverage_sha256 duplicates other granule"
    if expected_coverage_sha256 is not None and cov != expected_coverage_sha256:
        return False, obs_ops, "coverage_digest_mismatch", f"expected {expected_coverage_sha256}, observed {cov}"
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

    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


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


def _run_bin(binary: Path, args: list[str], canary: str, timeout: int = 300) -> tuple[int, dict | None, bool, str]:
    resolved = binary.resolve()
    bin_str = str(resolved)
    if "\x00" in bin_str or not resolved.is_file() or not os.access(resolved, os.X_OK):
        return 2, None, False, "binary_unavailable"
    env = {**os.environ, "FOS_NUC_DIFF_CANARY": canary}
    try:
        proc = subprocess.run(  # ubs:ignore — resolved executable verified regular+X_OK, argv list without shell
            [bin_str, *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        combined = out_s + "\n" + err_s
        return 124, None, (canary in combined), combined
    except OSError as exc:
        return 2, None, False, type(exc).__name__
    combined = proc.stdout + "\n" + proc.stderr
    leaked = canary in combined
    payload = None
    if proc.stdout.strip():
        try:
            # Only one disposition is allowed. An earlier error followed
            # by a valid-looking last line is not a successful run.
            payload = _decode_unique(proc.stdout)
            if _contains_canary(payload, canary):
                leaked = True
        except (ValueError, RecursionError):
            payload = None
    return proc.returncode, payload, leaked, combined


def _check_cargo_harness(log: str, rc: int | None) -> str:
    """Verify the remote RCH cargo test harness executed exactly refine_e2e_harness_passes_controls."""
    if rc is not None and type(rc) is not int:
        return "failed"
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


def evaluate_granule_verdicts(rows: list[dict], manifest: dict) -> dict[int, str]:
    """Evaluate 4 KiB and 16 KiB campaign rows independently so a short 16 KiB run preserves 4 KiB."""
    run = manifest["run"]
    expected_fixture = manifest["subjects"][OBLIGATION]["fixture"]
    by_case: dict[str, list[dict]] = {}
    for r in rows:
        if isinstance(r, dict) and isinstance(r.get("case"), str):
            by_case.setdefault(r["case"], []).append(r)
    out: dict[int, str] = {}
    cov_by_page: dict[int, str] = {}
    for page, primary, repeat, seeds in (
        (4096, "objects-v1-4k-16384-seeds", "objects-v1-4k-repeat-determinism", SEEDS_4K),
        (16384, "objects-v1-16k-16384-seeds", "objects-v1-16k-repeat-determinism", SEEDS_16K),
    ):
        l1, l2 = by_case.get(primary, []), by_case.get(repeat, [])
        if not l1 and not l2:
            out[page] = "did not run"
            continue
        if len(l1) != 1 or len(l2) != 1:
            out[page] = "failed"
            continue
        r1, r2 = l1[0], l2[0]
        want_ops = seeds * STEPS_PER_SEED
        want_diag = objects_diagnostic(page, seeds)
        ok = True
        for r in (r1, r2):
            cov = r.get("coverage_sha256")
            dig = r.get("result_digest")
            if (
                r.get("run") != run
                or r.get("fixture") != expected_fixture
                or type(r.get("expected")) is not int
                or r.get("expected") != 0
                or type(r.get("observed")) is not int
                or r.get("observed") != 0
                or type(r.get("expected_ops")) is not int
                or r.get("expected_ops") != want_ops
                or type(r.get("observed_ops")) is not int
                or r.get("observed_ops") != want_ops
                or r.get("diagnostic") != want_diag
                or r.get("matched") is not True
                or r.get("first_divergence") is not None
                or r.get("leaked_canary") is not False
                or not isinstance(dig, str)
                or not re.fullmatch(r"[0-9a-f]{64}", dig)
                or dig == "0" * 64
                or not isinstance(cov, str)
                or not re.fullmatch(r"[0-9a-f]{64}", cov)
                or cov == "0" * 64
            ):
                ok = False
        if ok and (
            r1.get("result_digest") != r2.get("result_digest")
            or r1.get("coverage_sha256") != r2.get("coverage_sha256")
        ):
            ok = False
        if ok:
            cov_by_page[page] = r1["coverage_sha256"]
        out[page] = "passed" if ok else "failed"
    if (
        out.get(4096) == "passed"
        and out.get(16384) == "passed"
        and cov_by_page[4096] == cov_by_page[16384]
    ):
        out[16384] = "failed"
    return out


def complete(log: str, manifest: dict, decode=_decode_unique, interrupted: bool = False) -> bool:
    """Independently verify captured `row=nuc-diff` evidence against the frozen manifest.

    Returns True iff all 8 frozen cases executed in exact order with verified 1,048,576-op
    counts at both 4 KiB and 16 KiB, distinct nonzero `coverage_sha256` per granule, identical
    repeat digests, exact Notes short-coverage rejection, passing divergence registry/campaign
    check, and matching summary. Returns False for honest incomplete/zero runs. Raises ValueError
    on any contradiction, short operation count, foreign receipt, forged summary, or leaked canary.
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
        if _contains_canary(summary, canary):
            raise ValueError("unredacted nuc-diff canary in summary")

    count = len(CASES)
    if not lines:
        if summary is not None:
            expected_unrun = [case_id for case_id, _, _ in CASES]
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
                or summary["unrun"] != expected_unrun
            ):
                raise ValueError("forged nuc-diff summary for zero rows")
        return False

    seen: set[int] = set()
    identity: tuple[str, str] | None = None
    prev_step = 0
    digest_4k: str | None = None
    digest_16k: str | None = None
    cov_4k: str | None = None
    cov_16k: str | None = None

    for line in lines:
        if not line.startswith(ROW_PREFIX):
            raise ValueError("unexpected nuc-diff row prefix")
        row = decode(line[len(ROW_PREFIX):])
        if _contains_canary(row, canary):
            raise ValueError("unredacted nuc-diff canary in row")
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
            or not isinstance(row["coverage_sha256"], str)
            or row["matched"] is not True
            or row["first_divergence"] is not None
            or row["leaked_canary"] is not False
        ):
            raise ValueError(f"invalid nuc-diff observation at step {step}")

        cov = row["coverage_sha256"]
        if case_id in CAMPAIGN_CASES:
            if not re.fullmatch(r"[0-9a-f]{64}", cov) or cov == "0" * 64:
                raise ValueError(f"missing or zero coverage_sha256 at step {step}")
        elif cov != "":
            raise ValueError(f"unexpected coverage_sha256 on non-campaign step {step}")

        if case_id == "neg-drop-last-op-matching-digest":
            want_short = expected_ops - 1
            if (
                row["observed_ops"] != want_short
                or digest_4k is None
                or cov_4k is None
                or row["result_digest"] != digest_4k
                or cov != cov_4k
                or row["diagnostic"] != f"ShortOperationCount:expected={expected_ops},observed={want_short}"
            ):
                raise ValueError("invalid short-coverage negative control row")
        else:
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
            elif case_id == "objects-v1-4k-16384-seeds":
                if (
                    row["diagnostic"] != objects_diagnostic(4096, SEEDS_4K)
                    or row["result_digest"] in (HAND_DIGEST, FUNDED_GUESTS_DIGEST)
                ):
                    raise ValueError("inconsistent 4 KiB campaign")
                digest_4k = row["result_digest"]
                cov_4k = cov
            elif case_id == "objects-v1-16k-16384-seeds":
                # Keep 4 KiB and 16 KiB distinct via coverage_sha256 even if summary counts match.
                if (
                    row["diagnostic"] != objects_diagnostic(16384, SEEDS_16K)
                    or row["result_digest"] in (digest_4k, HAND_DIGEST, FUNDED_GUESTS_DIGEST)
                    or cov == cov_4k
                ):
                    raise ValueError("missing or repeated 16 KiB campaign")
                digest_16k = row["result_digest"]
                cov_16k = cov
            elif case_id == "objects-v1-4k-repeat-determinism":
                if (
                    row["diagnostic"] != objects_diagnostic(4096, SEEDS_4K)
                    or digest_4k is None
                    or cov_4k is None
                    or row["result_digest"] != digest_4k
                    or cov != cov_4k
                ):
                    raise ValueError("non-deterministic repeat digest on 4 KiB objects-v1")
            elif case_id == "objects-v1-16k-repeat-determinism":
                if (
                    row["diagnostic"] != objects_diagnostic(16384, SEEDS_16K)
                    or digest_16k is None
                    or cov_16k is None
                    or row["result_digest"] != digest_16k
                    or cov != cov_16k
                    or cov == cov_4k
                ):
                    raise ValueError("non-deterministic repeat digest on 16 KiB objects-v1")
            elif case_id == "divergences-registry-and-campaigns":
                if (
                    row["diagnostic"] != DIVERGENCES_DIAGNOSTIC
                    or row["result_digest"] in (HAND_DIGEST, FUNDED_GUESTS_DIGEST, digest_4k, digest_16k)
                ):
                    raise ValueError("invalid divergences-registry-and-campaigns row")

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
    if rc is not None and type(rc) is not int:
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


def run_cli(binary: Path, root: Path = ROOT, *, seeds: int = SEEDS_4K) -> int:
    """Run all 8 frozen NUC.01/02 & LAB.11 cases against `binary` and emit `row=nuc-diff` lines.

    When `seeds != 16384`, runs as an explicitly scoped local developer diagnostic
    (`promotion_eligible=false`) whose rows can never satisfy `complete()` or G0.
    """
    binary = binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(json.dumps(dict(status="unavailable", error="fos-refine binary not found or not executable")), file=sys.stderr)
        return 2
    if type(seeds) is not int or seeds < 1:
        print(json.dumps(dict(status="failed", error="seeds must be a positive integer")), file=sys.stderr)
        return 1

    developer_diagnostic = seeds != SEEDS_4K
    raw_run = os.getenv("FOS_NUC_DIFF_RUN")
    try:
        run_id = str(uuid.UUID(raw_run)) if raw_run else str(uuid.uuid4())
    except ValueError:
        print(json.dumps(dict(status="failed", error="invalid FOS_NUC_DIFF_RUN UUID")), file=sys.stderr)
        return 1
    tree = tree_identity(root)
    fixture = fixture_digest(root)
    attempt = (
        f"fos-nuc-diff-dev-{uuid.uuid4().hex[:12]}"
        if developer_diagnostic
        else f"fos-nuc-diff-{uuid.uuid4().hex[:12]}"
    )
    canary = hashlib.sha256(run_id.encode("utf-8")).hexdigest()

    passed = 0
    failed: list[str] = []
    unrun: list[str] = []
    first_4k_payload: dict | None = None
    first_4k_digest: str | None = None
    first_4k_cov: str | None = None
    first_16k_payload: dict | None = None
    first_16k_digest: str | None = None
    first_16k_cov: str | None = None

    active_cases = (
        tuple(
            (case_id, exp_rc, seeds * STEPS_PER_SEED if case_id in CAMPAIGN_CASES else exp_ops)
            for case_id, exp_rc, exp_ops in CASES
        )
        if developer_diagnostic
        else CASES
    )

    for step, (case_id, expected_rc, expected_ops) in enumerate(active_cases, 1):
        t0 = time.monotonic()
        observed_rc = 2
        observed_ops = 0
        res_digest = "0" * 64
        cov_digest = ""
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

        elif case_id == "objects-v1-4k-16384-seeds":
            rc, payload, leaked, _ = _run_bin(binary, ["objects-v1", str(seeds), "4096"], canary)
            observed_rc = rc
            if rc == 0 and isinstance(payload, dict):
                ok, observed_ops, diag, div = validate_objects_v1_payload(
                    payload, expected_seeds=seeds, expected_page_size=4096
                )
                res_digest = payload_digest(payload)
                cov_digest = str(payload.get("coverage_sha256", ""))
                if ok:
                    first_4k_payload = payload
                    first_4k_digest = res_digest
                    first_4k_cov = cov_digest
            else:
                div = f"objects-v1 4k exited {rc}"

        elif case_id == "objects-v1-16k-16384-seeds":
            rc, payload, leaked, _ = _run_bin(binary, ["objects-v1", str(seeds), "16384"], canary)
            observed_rc = rc
            if rc == 0 and isinstance(payload, dict):
                ok, observed_ops, diag, div = validate_objects_v1_payload(
                    payload,
                    expected_seeds=seeds,
                    expected_page_size=16384,
                    forbidden_coverage_sha256=first_4k_cov,
                )
                res_digest = payload_digest(payload)
                cov_digest = str(payload.get("coverage_sha256", ""))
                if ok:
                    first_16k_payload = payload
                    first_16k_digest = res_digest
                    first_16k_cov = cov_digest
            else:
                div = f"objects-v1 16k exited {rc}"

        elif case_id == "neg-drop-last-op-matching-digest":
            if first_4k_payload is None or first_4k_digest is None or first_4k_cov is None:
                observed_rc = 2
                diag = "missing_baseline_payload"
                div = "baseline objects-v1-4k payload unavailable"
            else:
                short_payload = dict(first_4k_payload, total_steps=expected_ops - 1)
                res_digest = payload_digest(short_payload)
                cov_digest = first_4k_cov
                ok, observed_ops, diag, err = validate_objects_v1_payload(
                    short_payload,
                    expected_seeds=seeds,
                    expected_page_size=4096,
                    expected_digest=first_4k_digest,
                    expected_coverage_sha256=first_4k_cov,
                )
                want_diag = f"ShortOperationCount:expected={expected_ops},observed={expected_ops - 1}"
                if (not ok) and res_digest == first_4k_digest and diag == want_diag:
                    observed_rc = 1
                    div = None
                else:
                    observed_rc = 0
                    div = f"short coverage was not rejected: ok={ok} diag={diag} err={err}"

        elif case_id == "objects-v1-4k-repeat-determinism":
            if first_4k_digest is None or first_4k_cov is None:
                observed_rc = 1
                div = "baseline objects-v1-4k digest unavailable"
            else:
                rc, payload, leaked, _ = _run_bin(binary, ["objects-v1", str(seeds), "4096"], canary)
                observed_rc = rc
                if rc == 0 and isinstance(payload, dict):
                    ok, observed_ops, diag, div = validate_objects_v1_payload(
                        payload,
                        expected_seeds=seeds,
                        expected_page_size=4096,
                        expected_digest=first_4k_digest,
                        expected_coverage_sha256=first_4k_cov,
                    )
                    res_digest = payload_digest(payload)
                    cov_digest = str(payload.get("coverage_sha256", ""))
                else:
                    div = f"objects-v1 4k repeat exited {rc}"

        elif case_id == "objects-v1-16k-repeat-determinism":
            if first_16k_digest is None or first_16k_cov is None:
                observed_rc = 1
                div = "baseline objects-v1-16k digest unavailable"
            else:
                rc, payload, leaked, _ = _run_bin(binary, ["objects-v1", str(seeds), "16384"], canary)
                observed_rc = rc
                if rc == 0 and isinstance(payload, dict):
                    ok, observed_ops, diag, div = validate_objects_v1_payload(
                        payload,
                        expected_seeds=seeds,
                        expected_page_size=16384,
                        expected_digest=first_16k_digest,
                        expected_coverage_sha256=first_16k_cov,
                        forbidden_coverage_sha256=first_4k_cov,
                    )
                    res_digest = payload_digest(payload)
                    cov_digest = str(payload.get("coverage_sha256", ""))
                else:
                    div = f"objects-v1 16k repeat exited {rc}"

        elif case_id == "divergences-registry-and-campaigns":
            reg_path = root / "registries/divergences.toml"
            test_file = root / "crates/lab/fos-reference/tests/divergences.rs"
            ref_crate = root / "crates/lab/fos-reference"
            if (
                first_4k_payload is None
                or first_16k_payload is None
                or not reg_path.is_file()
                or not test_file.is_file()
            ):
                observed_rc = 2
                diag = "missing_divergence_inputs"
                div = "missing campaign payloads, registry, or divergences.rs"
            else:
                try:
                    reg_toml = reg_path.read_text(encoding="utf-8")
                    div_src = test_file.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    observed_rc = 2
                    diag = "divergence_input_read_error"
                    div = f"failed reading divergence inputs: {type(exc).__name__}"
                else:
                    div_tests = div_check.discover_rust_tests(div_src)
                    reg_res = div_check.validate_registry(reg_toml, {"divergences": div_tests})
                    indep_errs = div_check.check_fos_reference_independence(ref_crate)
                    camp_res = div_check.validate_differential_campaign(
                        [first_4k_payload, first_16k_payload], expected_seeds=seeds
                    )
                    ctrls = div_check.run_seeded_controls(reg_toml, div_src, [first_4k_payload, first_16k_payload])
                    all_ok = (
                        reg_res["status"] == "passed"
                        and reg_res["row_count"] == len(div_check.EXPECTED_IDS)
                        and not indep_errs
                        and camp_res["status"] == "passed"
                        and len(ctrls) == 4
                        and all(c["caught"] for c in ctrls)
                    )
                    joined_obj = dict(
                        registry_rows=reg_res["ids"],
                        independence_errors=indep_errs,
                        campaign=camp_res,
                        controls=ctrls,
                        cov_4k=first_4k_cov,
                        cov_16k=first_16k_cov,
                    )
                    res_digest = hashlib.sha256(
                        json.dumps(joined_obj, sort_keys=True).encode("utf-8")
                    ).hexdigest()
                    if all_ok:
                        observed_rc = 0
                        observed_ops = len(div_check.EXPECTED_IDS)
                        diag = (
                            f"rows={reg_res['row_count']}/{len(div_check.EXPECTED_IDS)} "
                            f"independence=ok controls={len(ctrls)}/{len(ctrls)} "
                            f"pages=4096,16384 steps={seeds * STEPS_PER_SEED}"
                        )
                        div = None
                    else:
                        observed_rc = 1
                        observed_ops = 0
                        diag = "divergence_check_failed"
                        div = (
                            f"reg={reg_res['status']} indep={len(indep_errs)} "
                            f"camp={camp_res['status']} ctrls={ctrls}"
                        )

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
            coverage_sha256=cov_digest,
            diagnostic=diag,
            matched=matched,
            first_divergence=div,
            leaked_canary=leaked,
            elapsed_ms=elapsed_ms,
            replay_cmd=REPLAY_CMD,
        )
        if developer_diagnostic:
            row["scope"] = "developer_diagnostic"
            row["promotion_eligible"] = False
        print(ROW_PREFIX + json.dumps(row, sort_keys=True), flush=True)

    summary = dict(
        run=run_id,
        attempt=attempt,
        tree=tree,
        embedding=EMBEDDING,
        target=TARGET,
        fixture=fixture,
        expected=len(active_cases),
        passed=passed,
        failed=failed,
        unrun=unrun,
        duplicates=[],
        foreign=[],
        replay_cmd=REPLAY_CMD,
    )
    if developer_diagnostic:
        summary["scope"] = "developer_diagnostic"
        summary["promotion_eligible"] = False
    print(SUMMARY_PREFIX + json.dumps(summary, sort_keys=True), flush=True)
    if failed:
        return 1
    if unrun or passed != len(active_cases):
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
    """Self-contained controls for fos-60ssf, fos-yoqv9, and fos-ldap6."""

    def _sample(self):
        run = "00000000-0000-0000-0000-000000006001"
        base = "a" * 40
        attempt = "fos-nuc-diff-unit0001"
        fx = fixture_digest(ROOT)
        d4k = "1" * 64
        d16k = "2" * 64
        ddiv = "3" * 64
        c4k = "a" * 64
        c16k = "b" * 64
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
            objects_diagnostic(4096, SEEDS_4K),
            objects_diagnostic(16384, SEEDS_16K),
            f"ShortOperationCount:expected={SEEDS_4K * 64},observed={SEEDS_4K * 64 - 1}",
            objects_diagnostic(4096, SEEDS_4K),
            objects_diagnostic(16384, SEEDS_16K),
            DIVERGENCES_DIAGNOSTIC,
        ]
        digests = [HAND_DIGEST, FUNDED_GUESTS_DIGEST, d4k, d16k, d4k, d4k, d16k, ddiv]
        covs = ["", "", c4k, c16k, c4k, c4k, c16k, ""]
        rows = []
        for step, ((case_id, exp_rc, exp_ops), diag, dig, cov) in enumerate(
            zip(CASES, diags, digests, covs, strict=True), 1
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
                coverage_sha256=cov,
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

    def test_transitive_closure_includes_fos_lab_and_divergences(self):
        closure = set(compute_source_closure(ROOT))
        for required in (
            "crates/lab/fos-lab/src/crashpack.rs",
            "crates/lab/fos-lab/src/qemu_capture.rs",
            "crates/lab/fos-lab/src/oracle.rs",
            "crates/lab/fos-lab/src/objects.rs",
            "crates/lab/fos-reference/src/lib.rs",
            "crates/lab/fos-reference/tests/divergences.rs",
            "crates/nucleus/fos-nucleus-object/src/lib.rs",
            "crates/nucleus/fos-nucleus-region/src/lib.rs",
            "crates/frame/fos-frame-sync/src/lib.rs",
            "registries/divergences.toml",
        ):
            self.assertIn(required, closure)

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

    def test_contradictory_campaign_evidence_and_independent_granule_verdicts(self):
        manifest, harness, rows, summary = self._sample()
        lane = manifest["subjects"][OBLIGATION]
        self.assertEqual(evaluate_granule_verdicts(rows, manifest), {4096: "passed", 16384: "passed"})

        # Replacing ONLY the 16 KiB campaign with a shorter genuine run preserves 4 KiB independently!
        short_16k = [dict(r) for r in rows]
        for idx in (3, 6):
            short_16k[idx]["observed_ops"] = 256 * 64
            short_16k[idx]["expected_ops"] = 256 * 64
            short_16k[idx]["diagnostic"] = objects_diagnostic(16384, 256)
        self.assertEqual(evaluate_granule_verdicts(short_16k, manifest), {4096: "passed", 16384: "failed"})
        self.assertEqual(judge(self._render(harness, short_16k, summary), 0, manifest, lane), "failed")

        for change in (
            dict(diagnostic=rows[2]["diagnostic"]),
            dict(result_digest=rows[2]["result_digest"]),
            dict(coverage_sha256=rows[2]["coverage_sha256"]),
            dict(coverage_sha256="0" * 64),
            dict(result_digest=HAND_DIGEST),
            dict(result_digest=FUNDED_GUESTS_DIGEST),
            dict(result_digest="0" * 64),
        ):
            altered = [*rows[:3], dict(rows[3], **change), *rows[4:]]
            self.assertEqual(judge(self._render(harness, altered, summary), 0, manifest, lane), "failed")

        # 16 KiB repeat must match 16 KiB primary coverage_sha256.
        bad_repeat = [*rows[:6], dict(rows[6], coverage_sha256="f" * 64), rows[7]]
        self.assertEqual(judge(self._render(harness, bad_repeat, summary), 0, manifest, lane), "failed")

        # Step 8 (divergences) must reject wrong diagnostic or borrowed digest.
        bad_div = [*rows[:7], dict(rows[7], diagnostic="rows=7/8 independence=ok controls=4/4 pages=4096,16384 steps=1048576")]
        self.assertEqual(judge(self._render(harness, bad_div, summary), 0, manifest, lane), "failed")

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
        bad_summary_harness = harness.replace("1 passed; 0 failed;", "1 passed; 1 failed;")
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

        # Direct validator Notes control: payload with dropped last op & matching summary digest fails!
        clean_payload = dict(
            check="objects-v1-diff", status="passed", page_size=4096, seed_start=0, seeds=SEEDS_4K,
            steps_per_seed=64, total_steps=SEEDS_4K * 64, commits=10, aborts=SEEDS_4K - 10,
            home_first_revoked=5, receiver_first_stale=SEEDS_4K - 5, divergences=0, oracle_faults=0,
            target=TARGET_IDENTITY, permitted_divergences=[], coverage_sha256="a" * 64,
        )
        clean_dig = payload_digest(clean_payload)
        ok_clean, _, _, _ = validate_objects_v1_payload(
            clean_payload, expected_seeds=SEEDS_4K, expected_page_size=4096,
            expected_digest=clean_dig, expected_coverage_sha256="a" * 64,
        )
        self.assertTrue(ok_clean)
        for change in (
            dict(aborts=10), dict(receiver_first_stale=5), dict(divergences=False),
            dict(page_size=4096.0), dict(seeds=float(SEEDS_4K)), dict(seed_start=1),
            dict(steps_per_seed=63), dict(target="wrong"), dict(permitted_divergences=["DIV-ASY-03"]),
            dict(coverage_sha256="0" * 64),
        ):
            self.assertFalse(validate_objects_v1_payload(
                dict(clean_payload, **change), expected_seeds=SEEDS_4K, expected_page_size=4096,
            )[0])
        self.assertFalse(validate_objects_v1_payload(
            clean_payload, expected_seeds=SEEDS_4K, expected_page_size=4096,
            forbidden_coverage_sha256="a" * 64,
        )[0])
        short_payload = dict(clean_payload, total_steps=SEEDS_4K * 64 - 1)
        self.assertEqual(payload_digest(short_payload), clean_dig)
        ok_short, _, diag_short, _ = validate_objects_v1_payload(
            short_payload, expected_seeds=SEEDS_4K, expected_page_size=4096, expected_digest=clean_dig
        )
        self.assertFalse(ok_short)
        self.assertIn("ShortOperationCount", diag_short)

        # Duplicate campaign row masking a failure, bool/float coercion, and zero result_digest must fail.
        dup_masked = [dict(rows[2], observed_ops=1, matched=False), *rows]
        self.assertEqual(evaluate_granule_verdicts(dup_masked, manifest), {4096: "failed", 16384: "passed"})
        for bad_4k in (
            dict(expected=False),
            dict(observed=False),
            dict(expected_ops=float(SEEDS_4K * 64)),
            dict(observed_ops=float(SEEDS_4K * 64)),
            dict(result_digest="0" * 64),
            dict(result_digest=None),
        ):
            mutated = [dict(r) for r in rows]
            mutated[2] = dict(mutated[2], **bad_4k)
            mutated[5] = dict(mutated[5], **bad_4k)
            self.assertEqual(
                evaluate_granule_verdicts(mutated, manifest),
                {4096: "failed", 16384: "passed"},
                bad_4k,
            )

        # Zero executed rows -> did not run; valid zero summary -> did not run; forged unrun or bool -> failed.
        self.assertEqual(judge(harness, 0, manifest, lane), "did not run")
        valid_zero_summary = dict(summary, passed=0, unrun=[c for c, _, _ in CASES])
        self.assertEqual(judge(self._render(harness, [], valid_zero_summary), 0, manifest, lane), "did not run")
        forged_unrun_summary = dict(summary, passed=0, unrun=[])
        self.assertEqual(judge(self._render(harness, [], forged_unrun_summary), 0, manifest, lane), "failed")
        bogus_unrun_summary = dict(summary, passed=0, unrun=["fabricated-case"])
        self.assertEqual(judge(self._render(harness, [], bogus_unrun_summary), 0, manifest, lane), "failed")
        bool_zero_summary = dict(summary, passed=False)
        self.assertEqual(judge(self._render(harness, [], bool_zero_summary), 0, manifest, lane), "failed")
        # Omitted row with forged summary -> failed.
        self.assertEqual(judge(self._render(harness, rows[:-1], summary), 0, manifest, lane), "failed")
        # Foreign run / tree -> failed.
        self.assertEqual(judge(valid_log, 0, dict(manifest, run="00000000-0000-0000-0000-00000000ffff"), lane), "failed")
        self.assertEqual(judge(valid_log, 0, dict(manifest, base="b" * 40), lane), "failed")
        # Leaked canary (raw or JSON-escaped) and non-int/bool rc -> failed.
        canary = hashlib.sha256(manifest["run"].encode("utf-8")).hexdigest()
        self.assertEqual(judge(valid_log + canary + "\n", 0, manifest, lane), "failed")
        for bad_rc in (False, True, 0.0, "0"):
            self.assertEqual(judge(valid_log, bad_rc, manifest, lane), "failed")  # type: ignore[arg-type]
            self.assertEqual(_check_cargo_harness(valid_log, bad_rc), "failed")  # type: ignore[arg-type]
        esc_canary = canary[:32] + ("\\u%04x" % ord(canary[32])) + canary[33:]
        esc_row_log = valid_log.replace(f'"attempt": "{rows[0]["attempt"]}"', f'"attempt": "{esc_canary}"', 1)
        self.assertNotIn(canary, esc_row_log)
        self.assertEqual(judge(esc_row_log, 0, manifest, lane), "failed")
        esc_sum_log = valid_log.replace(
            SUMMARY_PREFIX + json.dumps(summary, sort_keys=True),
            SUMMARY_PREFIX + json.dumps(summary, sort_keys=True).replace(summary["attempt"], esc_canary, 1),
        )
        self.assertNotIn(canary, esc_sum_log)
        self.assertEqual(judge(esc_sum_log, 0, manifest, lane), "failed")

        # Canary leak paired with child exit code 2 must record failure (exit 1), never unrun (exit 2).
        import contextlib
        import io
        with tempfile.TemporaryDirectory(prefix="fos-nuc-diff-leak-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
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
            leak_summary = _decode_unique(
                next(ln for ln in buf.getvalue().splitlines() if ln.startswith(SUMMARY_PREFIX))[len(SUMMARY_PREFIX):]
            )
            self.assertIn("hand-worked-two-granule-and-7-faults", leak_summary["failed"])
            self.assertNotIn("hand-worked-two-granule-and-7-faults", leak_summary["unrun"])

            # Non-executable binary returns 2 (unavailable) without crashing; malformed FOS_NUC_DIFF_RUN returns 1.
            non_exec = Path(tmp) / "not_exec.bin"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                self.assertEqual(run_cli(non_exec, ROOT), 2)
            old_env = os.environ.get("FOS_NUC_DIFF_RUN")
            os.environ["FOS_NUC_DIFF_RUN"] = "not-a-uuid"
            try:
                with contextlib.redirect_stderr(err_buf):
                    self.assertEqual(run_cli(leaky_bin, ROOT), 1)
            finally:
                if old_env is None:
                    os.environ.pop("FOS_NUC_DIFF_RUN", None)
                else:
                    os.environ["FOS_NUC_DIFF_RUN"] = old_env


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NUC.01/02 & LAB.11 G0 differential verifier (fos-60ssf, fos-yoqv9, fos-ldap6).")
    parser.add_argument("--bin", dest="binary", type=Path, default=None)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--seeds", type=int, default=SEEDS_4K,
                        help="Seeds per page size (16384 for G0 landing; smaller runs are local diagnostics only).")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(NucDiffEvidenceTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if args.binary is None:
        parser.error("--bin is required unless --self-test is set")
    return run_cli(args.binary, args.root, seeds=args.seeds)


if __name__ == "__main__":
    sys.exit(main())
