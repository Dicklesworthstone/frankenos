#!/usr/bin/env python3
"""Independent G0 verifier and evidence contract for LAB.04 kernel oracles (fos-7o1s9).

Validates the 12 frozen LAB.04 G0 cases executed against the compiled `fos-oracle-readiness`
binary across both 4 KiB and 16 KiB page sizes (`fos-vfw`, `fos-1iq`, `fos-lt0`, `fos-ofj`):
  - Positive traces (`fos-vfw-foreign-reference-survival`, `fos-1iq-hand-worked-12-unit-{4096,16384}`,
    `clean-fixture-repeat-12-unit-4k`)
  - Seeded defect sensitivity controls (including BOTH `fos-1iq-double-refund-4096` and
    `fos-1iq-double-refund-16384`, proving that keeping the positive traces while removing
    the seeded double-refund control is independently detected and NEVER passes).

Usage:
    python3 -IB scripts/lab04_evidence.py --self-test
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
SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import oracle_readiness as oracle  # noqa: E402


OBLIGATION = "LAB.04 kernel oracles"
CHECKER = "lab04-oracles"
TEST = "lab11_and_lab04_e2e_harnesses_pass_all_cases"
HARNESS_KEY = "tests/lab04_lab11_e2e.rs lab04_lab11_e2e"
EMBEDDING = "Simulated"
TARGET = "crates/lab/fos-oracle-readiness"
KIND = "oracle"
ROW_PREFIX = "row=lab04 "
SUMMARY_PREFIX = "row=lab04-summary "
REPLAY_CMD = "python3 -IB scripts/test_lab04_e2e.py --bin crates/lab/fos-oracle-readiness/target/debug/fos-oracle-readiness"

FROZEN_INPUT_PATHS: tuple[str, ...] = (
    "scripts/lab04_evidence.py",
    "scripts/oracle_readiness.py",
    "scripts/test_lab04_e2e.py",
    "crates/lab/fos-oracle-readiness/src/lib.rs",
    "crates/lab/fos-oracle-readiness/src/main.rs",
    "crates/lab/fos-oracle-readiness/tests/lab04_lab11_e2e.rs",
    "crates/lab/fos-oracle-readiness/Cargo.lock",
)

# Independently frozen 12-case LAB.04 G0 inventory: (case_id, unit, page_size, is_sensitivity)
CASES: tuple[tuple[str, str, int, bool], ...] = (
    ("fos-vfw-foreign-reference-survival", "fos-vfw-pos", 4096, False),
    ("fos-vfw-omitted-retained-mapping-4096", "fos-vfw", 4096, True),
    ("fos-vfw-omitted-retained-mapping-16384", "fos-vfw", 16384, True),
    ("fos-1iq-hand-worked-12-unit-4096", "lab11-trace", 4096, False),
    ("fos-1iq-hand-worked-12-unit-16384", "lab11-trace", 16384, False),
    ("fos-1iq-double-refund-4096", "fos-1iq", 4096, True),
    ("fos-1iq-double-refund-16384", "fos-1iq", 16384, True),
    ("fos-lt0-revived-rights-and-obsolete-gen-4096", "fos-lt0", 4096, True),
    ("fos-lt0-revived-rights-and-obsolete-gen-16384", "fos-lt0", 16384, True),
    ("fos-ofj-quiescence-and-obligation-linearity-4096", "fos-ofj", 4096, True),
    ("fos-ofj-quiescence-and-obligation-linearity-16384", "fos-ofj", 16384, True),
    ("clean-fixture-repeat-12-unit-4k", "lab11-trace", 4096, False),
)

DOUBLE_REFUND_CASES = frozenset({
    "fos-1iq-double-refund-4096",
    "fos-1iq-double-refund-16384",
})

SENSITIVITY_CASES = frozenset(c for c, _, _, is_sens in CASES if is_sens)

ROW_KEYS = frozenset({
    "attempt",
    "case",
    "detected_faults",
    "elapsed_ms",
    "embedding",
    "expected",
    "first_divergence",
    "fixture",
    "is_sensitivity",
    "leaked_canary",
    "matched",
    "observed",
    "page_size",
    "replay_cmd",
    "run",
    "step",
    "target",
    "tree",
    "unit",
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
    "sensitivity_passed",
    "target",
    "tree",
    "unrun",
})


def fixture_digest(root: Path = ROOT) -> str:
    """Deterministic SHA-256 over the frozen LAB.04 G0 kernel-oracle inputs."""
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


def expected_fault_specs(unit: str) -> list[str]:
    """Return allowed fault sets per control entry for `unit`."""
    if unit not in oracle.CONTROLS:
        return []
    return [faults for _, _, _, faults in oracle.CONTROLS[unit]]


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
            re.search(
                r"(?m)^\s*Running tests/lab04_lab11_e2e\.rs \(.*/lab04_lab11_e2e-[0-9a-f]+\)$",
                log,
            )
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
    """Independently verify captured `row=lab04` evidence against the frozen manifest.

    Enforces that ALL 12 cases — including every seeded sensitivity control (notably both
    `fos-1iq-double-refund-4096` and `fos-1iq-double-refund-16384`) — ran and caught their
    exact faults. Keeping positive traces while removing a seeded double refund ALWAYS fails
    when finalized or remains incomplete (`did not run`) if truncated.
    """
    run = manifest["run"]
    base = manifest["base"]
    lane_row = manifest["subjects"][OBLIGATION]
    expected_fixture = lane_row["fixture"]
    if not isinstance(expected_fixture, str) or not expected_fixture:
        raise ValueError("missing lab04 expected fixture digest")
    canary = hashlib.sha256(run.encode("utf-8")).hexdigest()
    if canary in log:
        raise ValueError("unredacted lab04 canary in log")

    cmd = manifest.get("commands", {}).get(OBLIGATION, [])
    overlay = manifest.get("mode") == "staged" and "--overlay-path" in cmd
    source_re = re.escape(base) + (r"-overlay-[a-f0-9]{64}" if overlay else "")

    lines = [line for line in log.splitlines() if line.startswith("row=lab04")]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()

    summary = None
    if lines and lines[-1].startswith(SUMMARY_PREFIX):
        summary = decode(lines.pop()[len(SUMMARY_PREFIX):])
        if _contains_canary(summary, canary):
            raise ValueError("unredacted lab04 canary in summary")

    count = len(CASES)
    if not lines:
        if summary is not None:
            expected_unrun = [case_id for case_id, _, _, _ in CASES]
            if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
                raise ValueError("malformed lab04 summary")
            if (
                summary["run"] != run
                or not isinstance(summary["attempt"], str)
                or not re.fullmatch(r"fos-lab04-[\w-]+", summary["attempt"])
                or not isinstance(summary["tree"], str)
                or not re.fullmatch(source_re, summary["tree"])
                or summary["embedding"] != EMBEDDING
                or summary["target"] != TARGET
                or summary["fixture"] != expected_fixture
                or summary["replay_cmd"] != REPLAY_CMD
                or type(summary["passed"]) is not int
                or type(summary["expected"]) is not int
                or type(summary["sensitivity_passed"]) is not int
                or summary["passed"] != 0
                or summary["sensitivity_passed"] != 0
                or summary["expected"] != count
                or summary["failed"] != []
                or summary["duplicates"] != []
                or summary["foreign"] != []
                or summary["unrun"] != expected_unrun
            ):
                raise ValueError("forged lab04 summary for zero rows")
        return False

    seen_steps: set[int] = set()
    seen_cases: set[str] = set()
    identity: tuple[str, str] | None = None
    prev_step = 0
    sensitivity_seen = 0

    for line in lines:
        if not line.startswith(ROW_PREFIX):
            raise ValueError("unexpected lab04 row prefix")
        row = decode(line[len(ROW_PREFIX):])
        if _contains_canary(row, canary):
            raise ValueError("unredacted lab04 canary in row")
        if not isinstance(row, dict) or set(row.keys()) != ROW_KEYS:
            raise ValueError("malformed lab04 row keys")
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step in seen_steps or step <= prev_step:
            raise ValueError("duplicate, unknown, or out-of-order lab04 step")
        prev_step = step
        seen_steps.add(step)
        case_id, unit, page_size, is_sens = CASES[step - 1]
        if row["case"] != case_id:
            raise ValueError(f"lab04 case mismatch at step {step}: expected {case_id}, observed {row['case']}")
        seen_cases.add(case_id)

        if identity is None:
            identity = (row["attempt"], row["tree"])
        if (
            not isinstance(identity[0], str)
            or not isinstance(identity[1], str)
            or not re.fullmatch(r"fos-lab04-[\w-]+", identity[0])
            or (row["attempt"], row["tree"]) != identity
            or not re.fullmatch(source_re, row["tree"])
            or row["run"] != run
            or row["unit"] != unit
            or type(row["page_size"]) is not int
            or row["page_size"] != page_size
            or type(row["is_sensitivity"]) is not bool
            or row["is_sensitivity"] is not is_sens
            or row["embedding"] != EMBEDDING
            or row["target"] != TARGET
            or row["fixture"] != expected_fixture
            or row["replay_cmd"] != REPLAY_CMD
            or type(row["elapsed_ms"]) is not int
            or row["elapsed_ms"] < 0
            or type(row["expected"]) is not int
            or row["expected"] != 0
            or type(row["observed"]) is not int
            or row["observed"] != 0
            or row["matched"] is not True
            or row["first_divergence"] is not None
            or row["leaked_canary"] is not False
        ):
            raise ValueError(f"invalid lab04 observation at step {step}")

        faults = row["detected_faults"]
        if not isinstance(faults, list) or not all(isinstance(f, str) for f in faults):
            raise ValueError(f"invalid detected_faults at step {step}")
        allowed_specs = expected_fault_specs(unit)
        if is_sens:
            if not allowed_specs or len(faults) != len(allowed_specs):
                raise ValueError(f"sensitivity fault count mismatch at step {step}")
            for obs_f, allowed in zip(faults, allowed_specs, strict=True):
                if obs_f not in allowed.split("|"):
                    raise ValueError(f"wrong sensitivity fault {obs_f!r} at step {step}")
            sensitivity_seen += 1
        else:
            if faults != []:
                raise ValueError(f"unexpected faults on positive trace at step {step}")

    if summary is not None:
        missing_sens = sorted(SENSITIVITY_CASES - seen_cases)
        if missing_sens:
            raise ValueError(f"missing sensitivity control(s): {missing_sens}")
        if len(seen_steps) != count:
            raise ValueError("forged lab04 summary with omitted rows")
        if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
            raise ValueError("malformed lab04 summary")
        want_summary = dict(
            run=run,
            attempt=identity[0],
            tree=identity[1],
            embedding=EMBEDDING,
            target=TARGET,
            fixture=expected_fixture,
            expected=count,
            passed=count,
            sensitivity_passed=len(SENSITIVITY_CASES),
            failed=[],
            unrun=[],
            duplicates=[],
            foreign=[],
            replay_cmd=REPLAY_CMD,
        )
        if any(type(summary[k]) is not type(v) or summary[k] != v for k, v in want_summary.items()):
            raise ValueError("invalid lab04 summary")

    return (
        len(seen_steps) == count
        and SENSITIVITY_CASES.issubset(seen_cases)
        and sensitivity_seen == len(SENSITIVITY_CASES)
        and summary is not None
    )


def judge(log: str, rc: int | None, expected: dict, lane_row: dict) -> str:
    """Three-state landing-gate verifier callable for `LAB.04 kernel oracles`."""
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
    """Return the landing_gate.py QUALIFIED_G0_VERIFIERS entry for `LAB.04 kernel oracles`."""
    return dict(
        obligation=OBLIGATION,
        gate="G0",
        increment="LAB.04",
        target=TARGET,
        embedding=EMBEDDING,
        kind=KIND,
        min_cases=1,
        checker=CHECKER,
        fixture=fixture_digest(root),
        cases=[case_id for case_id, _, _, _ in CASES],
        command=remote + [
            "test", "--manifest-path", "crates/lab/fos-oracle-readiness/Cargo.toml",
            "--locked", "--offline", "-j", "1", "--test", "lab04_lab11_e2e",
            "--config", f'env.FOS_LAB04_RUN="{run}"', "--", "--show-output",
        ],
        judge=judge,
        require_source_receipt=True,
        local_static=False,
    )


class Lab04EvidenceTests(unittest.TestCase):
    """Self-contained controls for fos-7o1s9 (valid, Notes double-refund omission, foreign, zero, canary)."""

    def _sample(self):
        run = "00000000-0000-0000-0000-000000007019"
        base = "a" * 40
        attempt = "fos-lab04-unit0001"
        fx = fixture_digest(ROOT)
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
            "     Running tests/lab04_lab11_e2e.rs (target/debug/deps/lab04_lab11_e2e-deadbeef)\n"
            "running 1 test\n"
            f"test {TEST} ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            "[RCH] remote worker (1.0s)\n"
        )
        rows = []
        for step, (case_id, unit, page_size, is_sens) in enumerate(CASES, 1):
            faults = [spec.split("|")[0] for spec in expected_fault_specs(unit)] if is_sens else []
            rows.append(dict(
                run=run,
                attempt=attempt,
                tree=base,
                step=step,
                case=case_id,
                unit=unit,
                page_size=page_size,
                is_sensitivity=is_sens,
                detected_faults=faults,
                embedding=EMBEDDING,
                target=TARGET,
                fixture=fx,
                expected=0,
                observed=0,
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
            sensitivity_passed=len(SENSITIVITY_CASES),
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

    def test_valid_and_notes_missing_double_refund_and_controls(self):
        manifest, harness, rows, summary = self._sample()
        lane = manifest["subjects"][OBLIGATION]
        valid_log = self._render(harness, rows, summary)
        self.assertEqual(judge(valid_log, 0, manifest, lane), "passed")

        # Exact fos-7o1s9 Notes control: keep positive 12-unit traces, remove seeded double refund!
        no_double_refund = [r for r in rows if r["case"] not in DOUBLE_REFUND_CASES]
        self.assertTrue(any(r["case"] == "fos-1iq-hand-worked-12-unit-4096" for r in no_double_refund))
        # With summary -> detected immediately as failed (forged / missing sensitivity).
        with self.assertRaisesRegex(ValueError, "missing sensitivity control"):
            complete(self._render(harness, no_double_refund, summary), manifest)
        self.assertEqual(judge(self._render(harness, no_double_refund, summary), 0, manifest, lane), "failed")
        # Without summary -> incomplete, NEVER passes!
        self.assertEqual(judge(self._render(harness, no_double_refund, None), 0, manifest, lane), "did not run")

        # Zero executed rows -> did not run; valid zero summary -> did not run; forged unrun -> failed.
        self.assertEqual(judge(harness, 0, manifest, lane), "did not run")
        valid_zero_summary = dict(summary, passed=0, sensitivity_passed=0, unrun=[c for c, _, _, _ in CASES])
        self.assertEqual(judge(self._render(harness, [], valid_zero_summary), 0, manifest, lane), "did not run")
        forged_unrun_summary = dict(summary, passed=0, sensitivity_passed=0, unrun=[])
        self.assertEqual(judge(self._render(harness, [], forged_unrun_summary), 0, manifest, lane), "failed")
        bogus_unrun_summary = dict(summary, passed=0, sensitivity_passed=0, unrun=["fabricated-case"])
        self.assertEqual(judge(self._render(harness, [], bogus_unrun_summary), 0, manifest, lane), "failed")
        # Non-string tree in row -> raises ValueError cleanly and fails closed.
        non_str_tree = [dict(rows[0], tree=123), *rows[1:]]
        with self.assertRaises(ValueError):
            complete(self._render(harness, non_str_tree, summary), manifest)
        self.assertEqual(judge(self._render(harness, non_str_tree, summary), 0, manifest, lane), "failed")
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
            "error: test failed, to rerun pass `--test lab04_lab11_e2e`",
            "test result: FAILED. 0 passed; 1 failed;",
            f"test {TEST} ... ok",
            "     Running tests/other.rs (target/debug/deps/other-deadbeef)",
        ):
            self.assertEqual(judge(valid_log + contradiction + "\n", 0, manifest, lane), "failed")
        bad_summary_harness = harness.replace(
            "1 passed; 0 failed;",
            "1 passed; 1 failed;",
        )
        self.assertEqual(
            judge(self._render(bad_summary_harness, rows, summary), 0, manifest, lane),
            "failed",
        )
        self.assertEqual(judge(valid_log, 124, manifest, lane), "did not run")
        self.assertEqual(judge(valid_log + "test another_case ... FAILED\n", 124, manifest, lane), "failed")
        # Float-spoofed integer summary counts, non-int/bool rc, escaped canary, and non-finite JSON constants must fail closed.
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
        esc_sum_log = self._render(harness, rows, summary).replace(
            SUMMARY_PREFIX + json.dumps(summary, sort_keys=True),
            SUMMARY_PREFIX + json.dumps(summary, sort_keys=True).replace(summary["attempt"], esc_canary, 1),
        )
        self.assertNotIn(canary, esc_sum_log)
        self.assertEqual(judge(esc_sum_log, 0, manifest, lane), "failed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.04 kernel oracles verifier (fos-7o1s9).")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab04EvidenceTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    parser.error("use --self-test or invoke via scripts/test_lab04_e2e.py with FOS_LAB04_RUN")
    return 2


if __name__ == "__main__":
    sys.exit(main())
