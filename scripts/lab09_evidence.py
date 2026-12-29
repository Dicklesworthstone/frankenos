#!/usr/bin/env python3
"""Independent G0 verifier and evidence contract for LAB.09 fuzz replay (fos-4otap).

Validates the 29 frozen LAB.09 G0 cases executed against the compiled `fos-fuzz` binary:
  - Frozen G0 corpus replay covering BOTH `boot_info` (4 KiB + 16 KiB) and `handle_ops`,
    plus `unfuzzed-target-rejected` coverage enforcement.
  - Seeded defect routing (`fos-4rf`: `boot_info` `ExtentOverflow` vs `handle_ops`
    `StaleHandleGeneration`), valid/truncated/invalid-rights/wide-spend boundary controls.
  - Padded defect minimization & fresh-process minimized replay (`fos-2ii`) for BOTH
    `boot_info` and `handle_ops`, enforcing strict same-target digest binding so
    substituting a minimized input from another parser target is ALWAYS rejected
    (`cross-target minimized replay substitution`), even if the command succeeds!
  - Deterministic seeded fuzz campaign replay (`seed=133742, iterations=128`) and
    3-layout EFI loader corpus replay (`x86_64/4096`, `aarch64/4096`, `aarch64/16384`).

Usage:
    python3 -IB scripts/lab09_evidence.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
OBLIGATION = "LAB.09 fuzz replay"
CHECKER = "lab09-fuzz"
TEST = "lab09_e2e_harness_passes_all_cases"
HARNESS_KEY = "tests/lab09_e2e.rs lab09_e2e"
EMBEDDING = "Simulated"
TARGET = "crates/lab/fos-fuzz"
KIND = "corpus"
ROW_PREFIX = "row=lab09 "
SUMMARY_PREFIX = "row=lab09-summary "
REPLAY_CMD = "python3 -IB scripts/test_lab09_e2e.py --bin crates/lab/fos-fuzz/target/debug/fos-fuzz"

FROZEN_INPUT_PATHS: tuple[str, ...] = (
    "scripts/lab09_evidence.py",
    "scripts/lab_cases.py",
    "scripts/test_lab09_e2e.py",
    "crates/lab/fos-fuzz/src/lib.rs",
    "crates/lab/fos-fuzz/src/main.rs",
    "crates/lab/fos-fuzz/src/boot_info.rs",
    "crates/lab/fos-fuzz/src/handle_ops.rs",
    "crates/lab/fos-fuzz/src/minimize.rs",
    "crates/lab/fos-fuzz/tests/lab09_e2e.rs",
    "crates/lab/fos-fuzz/Cargo.lock",
)

LOADER_LAYOUTS = (("x86_64", 4096), ("aarch64", 4096), ("aarch64", 16384))

# Independently frozen 29-case LAB.09 G0 inventory:
# (case_id, expected_exit_code, expected_parser_target, expected_error_code)
CASES: tuple[tuple[str, int, str | None, str | None], ...] = (
    ("corpus-replay-both-targets", 0, None, None),
    ("unfuzzed-target-rejected", 1, None, None),
    ("emit-deterministic-seed-fixtures", 0, None, None),
    ("fos-4rf-route-overflowing-loader-extent", 1, "boot_info", "ExtentOverflow"),
    ("fos-4rf-route-stale-handle-generation", 1, "handle_ops", "StaleHandleGeneration"),
    ("fos-2ii-minimize-padded-boot-overflow", 0, "boot_info", "ExtentOverflow"),
    ("fos-2ii-replay-minimized-boot-overflow", 1, "boot_info", "ExtentOverflow"),
    ("fos-2ii-minimize-padded-stale-generation", 0, "handle_ops", "StaleHandleGeneration"),
    ("fos-2ii-replay-minimized-stale-generation", 1, "handle_ops", "StaleHandleGeneration"),
    ("seeded-fuzz-campaign-run-a", 0, None, None),
    ("seeded-fuzz-campaign-determinism-b", 0, None, None),
    ("clean-fixture-repeat-corpus-replay", 0, None, None),
    ("fos-4rf-valid-extent", 0, "boot_info", None),
    ("fos-4rf-current-generation", 0, "handle_ops", None),
    ("fos-4rf-short-boot", 1, "boot_info", "TruncatedPayload"),
    ("fos-4rf-short-handle", 1, "handle_ops", "TruncatedOp"),
    ("fos-4rf-invalid-rights", 1, "handle_ops", "InvalidRightsMask"),
    ("fos-4rf-wide-spend", 1, "handle_ops", "BudgetExhausted"),
    *(
        (f"efi-{arch}-{page}-{attempt}", 0, "fos-boot", None)
        for arch, page in LOADER_LAYOUTS
        for attempt in (1, 2)
    ),
    ("efi-divergence", 1, None, None),
    ("efi-reduced-divergence", 1, None, None),
    ("efi-missing", 1, None, None),
    ("efi-truncated", 1, None, None),
    ("efi-trailing", 1, None, None),
)

MINIMIZE_CASES = {
    "fos-2ii-minimize-padded-boot-overflow": "boot_info",
    "fos-2ii-minimize-padded-stale-generation": "handle_ops",
}

REPLAY_MINIMIZED_CASES = {
    "fos-2ii-replay-minimized-boot-overflow": "boot_info",
    "fos-2ii-replay-minimized-stale-generation": "handle_ops",
}

ROW_KEYS = frozenset({
    "attempt",
    "case",
    "elapsed_ms",
    "embedding",
    "error_code",
    "expected",
    "first_divergence",
    "fixture",
    "input_sha256",
    "leaked_canary",
    "matched",
    "minimized_sha256",
    "observed",
    "parser_target",
    "replay_cmd",
    "replay_digest",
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
    """Deterministic SHA-256 over the frozen LAB.09 G0 fuzz replay inputs."""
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


def _check_cargo_harness(log: str, rc: int | None) -> str:
    if rc is not None and type(rc) is not int:
        return "failed"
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
        and bool(
            re.search(r"(?m)^\s*Running tests/lab09_e2e\.rs \(.*/lab09_e2e-[0-9a-f]+\)$", log)
        )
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
    """Independently verify captured `row=lab09` evidence against the frozen manifest.

    Enforces strict parser-target binding between minimization and minimized replay:
    substituting a minimized input from another parser target (`handle_ops` <-> `boot_info`)
    ALWAYS raises ValueError (`cross-target minimized replay substitution`) even if the
    command succeeded!
    """
    run = manifest["run"]
    base = manifest["base"]
    lane_row = manifest["subjects"][OBLIGATION]
    expected_fixture = lane_row["fixture"]
    if not isinstance(expected_fixture, str) or not expected_fixture:
        raise ValueError("missing lab09 expected fixture digest")
    canary = hashlib.sha256(run.encode("utf-8")).hexdigest()
    if canary in log:
        raise ValueError("unredacted lab09 canary in log")

    cmd = manifest.get("commands", {}).get(OBLIGATION, [])
    overlay = manifest.get("mode") == "staged" and "--overlay-path" in cmd
    source_re = re.escape(base) + (r"-overlay-[a-f0-9]{64}" if overlay else "")

    lines = [line for line in log.splitlines() if line.startswith("row=lab09")]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()

    summary = None
    if lines and lines[-1].startswith(SUMMARY_PREFIX):
        summary = decode(lines.pop()[len(SUMMARY_PREFIX):])
        if _contains_canary(summary, canary):
            raise ValueError("unredacted lab09 canary in summary")

    count = len(CASES)
    if not lines:
        if summary is not None:
            expected_unrun = [case_id for case_id, _, _, _ in CASES]
            if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
                raise ValueError("malformed lab09 summary")
            if (
                summary["run"] != run
                or not isinstance(summary["attempt"], str)
                or not re.fullmatch(r"fos-lab09-[\w-]+", summary["attempt"])
                or not isinstance(summary["tree"], str)
                or not re.fullmatch(source_re, summary["tree"])
                or summary["embedding"] != EMBEDDING
                or summary["target"] != TARGET
                or summary["fixture"] != expected_fixture
                or summary["replay_cmd"] != REPLAY_CMD
                or type(summary["passed"]) is not int
                or type(summary["expected"]) is not int
                or summary["passed"] != 0
                or summary["expected"] != count
                or summary["failed"] != []
                or summary["duplicates"] != []
                or summary["foreign"] != []
                or summary["unrun"] != expected_unrun
            ):
                raise ValueError("forged lab09 summary for zero rows")
        return False

    seen_steps: set[int] = set()
    identity: tuple[str, str] | None = None
    prev_step = 0
    minimized_hashes: dict[str, str] = {}
    minimized_replays: dict[str, str] = {}
    replay_hashes: dict[str, str] = {}

    for line in lines:
        if not line.startswith(ROW_PREFIX):
            raise ValueError("unexpected lab09 row prefix")
        row = decode(line[len(ROW_PREFIX):])
        if _contains_canary(row, canary):
            raise ValueError("unredacted lab09 canary in row")
        if not isinstance(row, dict) or set(row.keys()) != ROW_KEYS:
            raise ValueError("malformed lab09 row keys")
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step in seen_steps or step <= prev_step:
            raise ValueError("duplicate, unknown, or out-of-order lab09 step")
        prev_step = step
        seen_steps.add(step)
        case_id, expected_rc, want_target, want_err = CASES[step - 1]

        if identity is None:
            identity = (row["attempt"], row["tree"])
        if (
            not isinstance(identity[0], str)
            or not isinstance(identity[1], str)
            or not re.fullmatch(r"fos-lab09-[\w-]+", identity[0])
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
            or row["matched"] is not True
            or row["first_divergence"] is not None
            or row["leaked_canary"] is not False
        ):
            raise ValueError(f"invalid lab09 observation at step {step}")

        if row["parser_target"] != want_target:
            raise ValueError(
                f"cross-target minimized replay substitution at step {step}: "
                f"expected target {want_target}, observed {row['parser_target']}"
            )
        if row["error_code"] != want_err:
            raise ValueError(
                f"wrong parser defect classification at step {step}: "
                f"expected {want_err}, observed {row['error_code']}"
            )
        rep_dig = row["replay_digest"]
        if want_err is not None:
            if not isinstance(rep_dig, str) or not re.fullmatch(r"[0-9a-f]{64}", rep_dig) or rep_dig == "0" * 64:
                raise ValueError(f"invalid or missing replay_digest at step {step}")
        elif rep_dig is not None:
            raise ValueError(f"unexpected replay_digest on non-defect step {step}")

        if case_id in MINIMIZE_CASES:
            tgt = MINIMIZE_CASES[case_id]
            min_sha = row["minimized_sha256"]
            if not isinstance(min_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", min_sha) or min_sha == "0" * 64:
                raise ValueError(f"missing minimized_sha256 for {case_id}")
            minimized_hashes[tgt] = min_sha
            minimized_replays[tgt] = rep_dig
        elif case_id in REPLAY_MINIMIZED_CASES:
            tgt = REPLAY_MINIMIZED_CASES[case_id]
            inp_sha = row["input_sha256"]
            if not isinstance(inp_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", inp_sha) or inp_sha == "0" * 64:
                raise ValueError(f"missing input_sha256 for {case_id}")
            if tgt not in minimized_hashes or inp_sha != minimized_hashes[tgt]:
                raise ValueError(
                    f"cross-target minimized replay substitution for {tgt}: "
                    f"input {inp_sha} != minimized {minimized_hashes.get(tgt)}"
                )
            if rep_dig != minimized_replays.get(tgt):
                raise ValueError(
                    f"replay_digest mismatch for minimized {tgt}: {rep_dig} != {minimized_replays.get(tgt)}"
                )
            replay_hashes[tgt] = inp_sha

    if "boot_info" in minimized_hashes and "handle_ops" in minimized_hashes:
        if minimized_hashes["boot_info"] == minimized_hashes["handle_ops"]:
            raise ValueError("cross-target minimized replay substitution: identical digests across targets")
    if "boot_info" in replay_hashes and "handle_ops" in minimized_hashes:
        if replay_hashes["boot_info"] == minimized_hashes["handle_ops"]:
            raise ValueError("cross-target minimized replay substitution: handle_ops input replayed as boot_info")
    if "handle_ops" in replay_hashes and "boot_info" in minimized_hashes:
        if replay_hashes["handle_ops"] == minimized_hashes["boot_info"]:
            raise ValueError("cross-target minimized replay substitution: boot_info input replayed as handle_ops")

    if summary is not None:
        if len(seen_steps) != count:
            raise ValueError("forged lab09 summary with omitted rows")
        if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
            raise ValueError("malformed lab09 summary")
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
        if any(type(summary[k]) is not type(v) or summary[k] != v for k, v in want_summary.items()):
            raise ValueError("invalid lab09 summary")

    return len(seen_steps) == count and summary is not None


def judge(log: str, rc: int | None, expected: dict, lane_row: dict) -> str:
    """Three-state landing-gate verifier callable for `LAB.09 fuzz replay`."""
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


def verifier_descriptor(remote: list[str], run: str, root: Path = ROOT) -> dict:
    """Return the landing_gate.py QUALIFIED_G0_VERIFIERS entry for `LAB.09 fuzz replay`."""
    return dict(
        obligation=OBLIGATION,
        gate="G0",
        increment="LAB.09",
        target=TARGET,
        embedding=EMBEDDING,
        kind=KIND,
        min_cases=1,
        checker=CHECKER,
        fixture=fixture_digest(root),
        cases=[case_id for case_id, _, _, _ in CASES],
        command=remote + [
            "test", "--manifest-path", "crates/lab/fos-fuzz/Cargo.toml",
            "--locked", "--offline", "-j", "1", "--test", "lab09_e2e",
            "--config", f'env.FOS_LAB09_RUN="{run}"', "--", "--show-output",
        ],
        judge=judge,
        require_source_receipt=True,
        local_static=False,
    )


class Lab09EvidenceTests(unittest.TestCase):
    """Self-contained controls for fos-4otap (valid, Notes cross-target substitution, omitted, foreign, zero, canary)."""

    def _sample(self):
        run = "00000000-0000-0000-0000-000000004099"
        base = "a" * 40
        attempt = "fos-lab09-unit0001"
        fx = fixture_digest(ROOT)
        boot_min = "1" * 64
        handle_min = "2" * 64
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
                    cases=[c for c, _, _, _ in CASES],
                )
            },
        )
        harness = (
            "     Running tests/lab09_e2e.rs (target/debug/deps/lab09_e2e-deadbeef)\n"
            "running 1 test\n"
            f"test {TEST} ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            "[RCH] remote worker (1.0s)\n"
        )
        rows = []
        for step, (case_id, exp_rc, want_target, want_err) in enumerate(CASES, 1):
            min_sha = (
                boot_min if case_id == "fos-2ii-minimize-padded-boot-overflow"
                else handle_min if case_id == "fos-2ii-minimize-padded-stale-generation"
                else None
            )
            inp_sha = (
                boot_min if case_id == "fos-2ii-replay-minimized-boot-overflow"
                else handle_min if case_id == "fos-2ii-replay-minimized-stale-generation"
                else None
            )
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
                parser_target=want_target,
                error_code=want_err,
                replay_digest=(
                    ("3" * 64 if want_target == "boot_info" else "4" * 64) if want_err else None
                ),
                input_sha256=inp_sha,
                minimized_sha256=min_sha,
                matched=True,
                first_divergence=None,
                leaked_canary=False,
                elapsed_ms=2,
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

    def test_valid_and_notes_cross_target_substitution_and_controls(self):
        manifest, harness, rows, summary = self._sample()
        lane = manifest["subjects"][OBLIGATION]
        valid_log = self._render(harness, rows, summary)
        self.assertEqual(judge(valid_log, 0, manifest, lane), "passed")

        # Exact fos-4otap Notes control #1: substitute handle_ops minimized input into boot_info replay
        # even when command succeeded & matched=True!
        swapped_digest = [dict(r) for r in rows]
        boot_replay_idx = next(i for i, r in enumerate(rows) if r["case"] == "fos-2ii-replay-minimized-boot-overflow")
        swapped_digest[boot_replay_idx]["input_sha256"] = "2" * 64  # handle_ops minimized digest!
        with self.assertRaisesRegex(ValueError, "cross-target minimized replay substitution"):
            complete(self._render(harness, swapped_digest, summary), manifest)
        self.assertEqual(judge(self._render(harness, swapped_digest, summary), 0, manifest, lane), "failed")

        # Exact fos-4otap Notes control #2: substitute handle_ops target into boot_info replay row!
        swapped_target = [dict(r) for r in rows]
        swapped_target[boot_replay_idx]["parser_target"] = "handle_ops"
        with self.assertRaisesRegex(ValueError, "cross-target minimized replay substitution"):
            complete(self._render(harness, swapped_target, summary), manifest)
        self.assertEqual(judge(self._render(harness, swapped_target, summary), 0, manifest, lane), "failed")

        # Zero executed rows -> did not run; valid zero summary -> did not run; forged unrun -> failed.
        self.assertEqual(judge(harness, 0, manifest, lane), "did not run")
        valid_zero_summary = dict(summary, passed=0, unrun=[c for c, _, _, _ in CASES])
        self.assertEqual(judge(self._render(harness, [], valid_zero_summary), 0, manifest, lane), "did not run")
        forged_unrun_summary = dict(summary, passed=0, unrun=[])
        self.assertEqual(judge(self._render(harness, [], forged_unrun_summary), 0, manifest, lane), "failed")
        bogus_unrun_summary = dict(summary, passed=0, unrun=["fabricated-case"])
        self.assertEqual(judge(self._render(harness, [], bogus_unrun_summary), 0, manifest, lane), "failed")

        # Missing/zero replay_digest, all-zero minimized digest, mismatched replay_digest, or unexpected defect on positive row -> failed.
        bad_rep_none = [dict(r) for r in rows]
        bad_rep_none[boot_replay_idx]["replay_digest"] = None
        self.assertEqual(judge(self._render(harness, bad_rep_none, summary), 0, manifest, lane), "failed")
        bad_rep_zero = [dict(r) for r in rows]
        bad_rep_zero[boot_replay_idx]["replay_digest"] = "0" * 64
        self.assertEqual(judge(self._render(harness, bad_rep_zero, summary), 0, manifest, lane), "failed")
        bad_rep_mismatch = [dict(r) for r in rows]
        bad_rep_mismatch[boot_replay_idx]["replay_digest"] = "9" * 64
        self.assertEqual(judge(self._render(harness, bad_rep_mismatch, summary), 0, manifest, lane), "failed")
        boot_min_idx = next(i for i, r in enumerate(rows) if r["case"] == "fos-2ii-minimize-padded-boot-overflow")
        zero_min = [dict(r) for r in rows]
        zero_min[boot_min_idx]["minimized_sha256"] = "0" * 64
        zero_min[boot_replay_idx]["input_sha256"] = "0" * 64
        self.assertEqual(judge(self._render(harness, zero_min, summary), 0, manifest, lane), "failed")
        injected_err = [dict(r) for r in rows]
        injected_err[0]["error_code"] = "ExtentOverflow"
        self.assertEqual(judge(self._render(harness, injected_err, summary), 0, manifest, lane), "failed")
        # Omitted row with forged summary -> failed.
        self.assertEqual(judge(self._render(harness, rows[:-1], summary), 0, manifest, lane), "failed")
        # Foreign run / tree -> failed.
        self.assertEqual(judge(valid_log, 0, dict(manifest, run="00000000-0000-0000-0000-00000000ffff"), lane), "failed")
        self.assertEqual(judge(valid_log, 0, dict(manifest, base="b" * 40), lane), "failed")
        # Leaked canary -> failed.
        canary = hashlib.sha256(manifest["run"].encode("utf-8")).hexdigest()
        self.assertEqual(judge(valid_log + canary + "\n", 0, manifest, lane), "failed")

        # Contradictory cargo harness evidence alongside a pass must fail closed.
        for contradiction in (
            f"test {TEST} ... FAILED",
            "test another_case ... FAILED",
            "test another_case ... ignored",
            "failures:",
            "error: test failed, to rerun pass `--test lab09_e2e`",
            "test result: FAILED. 0 passed; 1 failed;",
            f"test {TEST} ... ok",
            "     Running tests/other.rs (target/debug/deps/other-deadbeef)",
        ):
            self.assertEqual(judge(valid_log + contradiction + "\n", 0, manifest, lane), "failed")
        bad_summary_harness = harness.replace("1 passed; 0 failed;", "1 passed; 1 failed;")
        self.assertEqual(
            judge(self._render(bad_summary_harness, rows, summary), 0, manifest, lane),
            "failed",
        )
        self.assertEqual(judge(valid_log, 124, manifest, lane), "did not run")
        self.assertEqual(judge(valid_log + "test another_case ... FAILED\n", 124, manifest, lane), "failed")
        # Zero-row summary with bool passed=False, float-spoofed counts, non-int/bool rc, escaped canary, and NaN constants must fail closed.
        bool_zero_summary = dict(summary, passed=False)
        self.assertEqual(judge(self._render(harness, [], bool_zero_summary), 0, manifest, lane), "failed")
        float_summary = dict(summary, passed=float(len(CASES)))
        self.assertEqual(judge(self._render(harness, rows, float_summary), 0, manifest, lane), "failed")
        nan_log = valid_log.replace('"elapsed_ms": 2', '"elapsed_ms": NaN', 1)
        self.assertEqual(judge(nan_log, 0, manifest, lane), "failed")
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.09 fuzz replay verifier (fos-4otap).")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab09EvidenceTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    parser.error("use --self-test or invoke via scripts/test_lab09_e2e.py with FOS_LAB09_RUN")
    return 2


if __name__ == "__main__":
    sys.exit(main())
