#!/usr/bin/env python3
"""DRV.04 G1 (`fos-64e31` / `fos-hkqeg`) E2E readiness harness for virtio-net
(`FOS-INV-01`, `FOS-INV-13`):

Reconciles all 10 frozen `drv04` integration tests of `crates/drivers/fos-drv-virtio`:
  - feature selection (CTRL_VQ + MQ paired or neither) and NIC config parsing
  - multiqueue pair/control queue index layout
  - control queue `MQ_VQ_PAIRS_SET` activation and fail-closed validation
  - RX/TX Ethernet frame exchange with test peer (including 10-byte QEMU header compat)
  - hostile peer quarantine (short/overlong frame, merged buffers, GSO/flags, tx written, unknown token)
  - mid-transfer reset returns every posted buffer once and rejects late post-reset completions
  - refusal paths (link down, undersized RX buffer, invalid MTU/frame size) leave state unchanged

Prerequisites:
  - Python 3.11+
  - Compiled `drv04` integration test binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_drv04_e2e.py --bin <path-to-drv04-binary>
  python3 -IB scripts/test_drv04_e2e.py --self-test
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import test_spec_template as _spec_tpl  # noqa: E402

CRATE_DIR = ROOT / "crates" / "drivers" / "fos-drv-virtio"

FROZEN_DRV04_TESTS: tuple[str, ...] = (
    "drv04_features_and_configuration",
    "drv04_multiqueue_layout",
    "drv04_control_queue_sets_pairs",
    "drv04_control_queue_fails_closed",
    "drv04_frames_exchange_with_test_peer",
    "drv04_receive_takes_a_count_the_device_left_alone",
    "drv04_hostile_peer_stops_the_device",
    "drv04_reset_returns_every_buffer_once",
    "drv04_refusals_change_nothing",
    "drv04_late_completion_after_reset_frees_nothing",
)

FROZEN_ROWS: tuple[dict[str, Any], ...] = (
    {
        "case": "fos-64e31-features-config-and-multiqueue-control-plane",
        "unit": "fos-64e31",
        "tests": (
            "drv04_features_and_configuration",
            "drv04_multiqueue_layout",
            "drv04_control_queue_sets_pairs",
            "drv04_control_queue_fails_closed",
        ),
        "seeded_controls": (
            "NetError::Unsupported",
            "NetError::Config",
            "NetError::Refused",
            "NetAnomaly::CtrlWritten",
            "NetAnomaly::CtrlAck",
        ),
        "expected": "CTRL_VQ+MQ paired negotiation, valid queue indices, and fail-closed control-queue pair updates",
    },
    {
        "case": "fos-64e31-frame-exchange-and-unwritten-rx-num-buffers-compat",
        "unit": "fos-64e31",
        "tests": (
            "drv04_frames_exchange_with_test_peer",
            "drv04_receive_takes_a_count_the_device_left_alone",
        ),
        "seeded_controls": ("cleared_rx_header_zero_buffers_compat",),
        "expected": "full-checksum Ethernet frame exchange and safe handling when device leaves num_buffers unwritten",
    },
    {
        "case": "fos-64e31-hostile-peer-quarantine-and-refusal-noop",
        "unit": "fos-64e31",
        "tests": (
            "drv04_hostile_peer_stops_the_device",
            "drv04_refusals_change_nothing",
        ),
        "seeded_controls": (
            "NetAnomaly::ShortFrame",
            "NetAnomaly::Overlong",
            "NetAnomaly::MergedBuffers",
            "NetAnomaly::Segmented",
            "NetAnomaly::Flags",
            "NetAnomaly::TxWritten",
            "NetError::LinkDown",
        ),
        "expected": "hostile RX/TX completions quarantine NIC without freeing buffers; refusals leave slot state untouched",
    },
    {
        "case": "fos-hkqeg-reset-buffer-recovery-and-late-completion-safety",
        "unit": "fos-hkqeg",
        "tests": (
            "drv04_reset_returns_every_buffer_once",
            "drv04_late_completion_after_reset_frees_nothing",
        ),
        "seeded_controls": ("NetAnomaly::UnknownToken_post_reset",),
        "expected": "mid-transfer reset returns every posted buffer exactly once and late post-reset completions free nothing",
    },
)

_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_UNSAFE_TOKEN_RE = re.compile(r"\bunsafe(?:_code)?\b")


def safe_scratch_base() -> Path:
    for cand in (
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
        Path("/tmp"),
    ):
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if (
            resolved.is_dir()
            and resolved != ROOT
            and ROOT not in resolved.parents
            and os.access(resolved, os.W_OK | os.X_OK)
        ):
            return resolved
    return Path("/tmp")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_tree_short() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=str(ROOT),
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return out.decode("utf-8", errors="replace").strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _strip_rust_comments(text: str) -> str:
    return _spec_tpl.strip_rust_comments_and_strings(text)


def check_unsafe_hygiene(crate_dir: Path) -> list[str]:
    errors: list[str] = []
    src_dir = crate_dir / "src"
    if src_dir.is_symlink():
        return [f"symlinked {src_dir}"]
    lib_rs = src_dir / "lib.rs"
    if lib_rs.is_symlink() or not lib_rs.is_file():
        return [f"missing {lib_rs}"]
    lib_clean_lines = [line.strip() for line in _strip_rust_comments(lib_rs.read_text(encoding="utf-8")).splitlines()]
    if "#![no_std]" not in lib_clean_lines:
        errors.append("src/lib.rs missing active #![no_std]")
    if "#![forbid(unsafe_code)]" not in lib_clean_lines:
        errors.append("src/lib.rs missing active #![forbid(unsafe_code)]")
    for rs in sorted(src_dir.rglob("*.rs")):
        rel = rs.relative_to(crate_dir).as_posix()
        if rs.is_symlink():
            errors.append(f"{rel}: symlink not permitted")
            continue
        clean = _strip_rust_comments(rs.read_text(encoding="utf-8"))
        for lineno, line in enumerate(clean.splitlines(), start=1):
            code = line.strip()
            if rs == lib_rs and code == "#![forbid(unsafe_code)]":
                continue
            if _UNSAFE_TOKEN_RE.search(code):
                errors.append(f"{rel}:{lineno}: unexpected unsafe token")
    return errors


def _raw_contains_canary(data: bytes | str | None, canary_bytes: bytes) -> bool:
    if data is None:
        return False
    if isinstance(data, str):
        return canary_bytes.decode("ascii") in data
    return canary_bytes in data


def list_binary_tests(
    bin_path: Path, canary: str, timeout_s: float = 30.0
) -> tuple[int, list[str], str, bool]:
    env = os.environ.copy()
    env["FOS_DRV04_CANARY"] = canary
    canary_bytes = canary.encode("ascii")
    try:
        proc = subprocess.run(
            [str(bin_path), "--list"],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _raw_contains_canary(exc.stdout, canary_bytes) or _raw_contains_canary(
            exc.stderr, canary_bytes
        )
        return 124, [], "timeout", leaked
    except OSError as exc:
        return 126, [], f"exec error: {exc.strerror or type(exc).__name__}", False

    raw_out = proc.stdout or b""
    raw_err = proc.stderr or b""
    leaked = canary_bytes in raw_out or canary_bytes in raw_err
    try:
        out = raw_out.decode("utf-8")
        err = raw_err.decode("utf-8")
    except UnicodeDecodeError:
        return 1, [], "non-utf8 output", leaked
    if proc.returncode != 0:
        return proc.returncode, [], "nonzero --list exit", leaked
    if err != "":
        return 1, [], f"unexpected --list stderr bytes={len(err)}", leaked

    lines = [line for line in out.splitlines() if line.strip()]
    if not lines:
        return 1, [], "empty --list output", leaked
    names: list[str] = []
    for line in lines[:-1]:
        if not line.endswith(": test"):
            return 1, [], "unexpected non-test --list entry", leaked
        name = line[: -len(": test")]
        if not name or name != name.strip():
            return 1, [], "malformed test name in --list", leaked
        names.append(name)
    noun = "test" if len(names) == 1 else "tests"
    if lines[-1] != f"{len(names)} {noun}, 0 benchmarks":
        return 1, [], "unexpected --list summary footer", leaked
    return 0, names, "", leaked


def run_single_test(
    bin_path: Path, test_name: str, canary: str, timeout_s: float = 60.0
) -> tuple[int, str, str, int, bool, str | None]:
    env = os.environ.copy()
    env["FOS_DRV04_CANARY"] = canary
    canary_bytes = canary.encode("ascii")
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "--exact", test_name, "--nocapture"],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = _raw_contains_canary(exc.stdout, canary_bytes) or _raw_contains_canary(
            exc.stderr, canary_bytes
        )
        return 124, "", "", elapsed_ms, leaked, "subprocess timeout"
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return 126, "", "", elapsed_ms, False, f"exec error: {exc.strerror or type(exc).__name__}"

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    raw_out = proc.stdout or b""
    raw_err = proc.stderr or b""
    leaked = canary_bytes in raw_out or canary_bytes in raw_err
    try:
        out = raw_out.decode("utf-8")
        err = raw_err.decode("utf-8")
    except UnicodeDecodeError:
        return proc.returncode, "", "", elapsed_ms, leaked, "non-utf8 output"
    return proc.returncode, out, err, elapsed_ms, leaked, None


def parse_passed_one(stdout: str, test_name: str, total_tests: int) -> bool:
    if total_tests < 1:
        return False
    lines = [line for line in stdout.splitlines() if line.strip()]
    slow_notice = f"test {test_name} has been running for over 60 seconds"
    if len(lines) == 4 and lines[1] == slow_notice:
        lines = [lines[0], lines[2], lines[3]]
    if len(lines) != 3:
        return False
    if lines[0] != "running 1 test" or lines[1] != f"test {test_name} ... ok":
        return False
    filtered = total_tests - 1
    return (
        re.fullmatch(
            rf"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; {filtered} filtered out; finished in [0-9]+(?:\.[0-9]+)?s",
            lines[2],
        )
        is not None
    )


def evaluate(
    bin_path: Path,
    events_out: Path | None = None,
    crate_dir: Path = CRATE_DIR,
    timeout_s: float = 60.0,
) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        return 2, {
            "status": "did-not-run",
            "reason": f"missing or non-executable drv04 test binary: {bin_path}",
            "embedding": "Simulated",
            "evidence_class": "Simulated+Static",
            "cases_expected": len(FROZEN_ROWS),
            "cases_passed": 0,
            "cases_failed": 0,
            "cases_unrun": len(FROZEN_ROWS),
        }

    run_id = f"drv04-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_DRV04_{uuid.uuid4().hex[:10]}"
    hygiene_errors = check_unsafe_hygiene(crate_dir)
    gaps: list[str] = []

    fixture_path = crate_dir / "tests" / "drv04.rs"
    fixture_digest: str | None = None
    if fixture_path.is_file():
        fixture_digest = sha256_file(fixture_path)
    else:
        gaps.append(f"missing fixture source: {fixture_path}")

    lrc, discovered, lerr, list_leaked = list_binary_tests(bin_path, canary, timeout_s=min(30.0, timeout_s))
    if list_leaked:
        gaps.append("drv04 --list leaked redaction canary")
    elif lrc != 0:
        gaps.append(f"drv04 --list failed rc={lrc}: {lerr}")
    seen = Counter(discovered)
    missing_tests = sorted(set(FROZEN_DRV04_TESTS) - set(seen))
    unexpected_tests = sorted(set(seen) - set(FROZEN_DRV04_TESTS))
    duplicate_tests = sorted(name for name, cnt in seen.items() if cnt > 1)
    if missing_tests:
        gaps.append(f"missing frozen tests: {missing_tests}")
    if unexpected_tests:
        gaps.append(f"unexpected foreign tests: {unexpected_tests}")
    if duplicate_tests:
        gaps.append(f"duplicate tests: {duplicate_tests}")

    total_discovered = len(discovered)
    results: dict[str, dict[str, Any]] = {}
    for test_name in FROZEN_DRV04_TESTS:
        if test_name not in seen:
            results[test_name] = {
                "ok": False,
                "unrun": True,
                "leaked": False,
                "elapsed_ms": 0,
                "divergence": f"missing test in drv04: {test_name}",
            }
            continue
        rc1, out1, err1, ms1, lk1, io1 = run_single_test(bin_path, test_name, canary, timeout_s=timeout_s)
        rc2, out2, err2, ms2, lk2, io2 = run_single_test(bin_path, test_name, canary, timeout_s=timeout_s)
        leaked = lk1 or lk2
        ok1 = io1 is None and rc1 == 0 and err1 == "" and parse_passed_one(out1, test_name, total_discovered)
        ok2 = io2 is None and rc2 == 0 and err2 == "" and parse_passed_one(out2, test_name, total_discovered)
        if leaked:
            divergence: str | None = "redaction canary leaked in output"
        elif io1 is not None or io2 is not None:
            divergence = f"invoke error: run1={io1} run2={io2}"
        elif not ok1 or not ok2:
            divergence = (
                f"rc1={rc1} ok1={ok1} err1_bytes={len(err1)} "
                f"rc2={rc2} ok2={ok2} err2_bytes={len(err2)}"
            )
        else:
            divergence = None
        results[test_name] = {
            "ok": divergence is None,
            "unrun": False,
            "leaked": leaked,
            "elapsed_ms": ms1 + ms2,
            "divergence": divergence,
        }

    fixture_short = fixture_digest[:16] if fixture_digest is not None else "missing"
    events: list[dict[str, Any]] = []
    any_canary_leaked = list_leaked
    for step, row in enumerate(FROZEN_ROWS, start=1):
        unit_tests = list(row["tests"])
        sub = [results[t] for t in unit_tests]
        any_unrun = any(r["unrun"] for r in sub)
        any_leaked = any(r["leaked"] for r in sub)
        any_canary_leaked = any_canary_leaked or any_leaked
        any_failed = any((not r["unrun"]) and (not r["ok"] or r["leaked"]) for r in sub)
        first_div = next(
            (r["divergence"] for r in sub if (not r["unrun"]) and r["divergence"] is not None),
            next((r["divergence"] for r in sub if r["divergence"] is not None), None),
        )
        row_status = "failed" if any_failed else ("did-not-run" if any_unrun else "passed")
        events.append(
            {
                "run": run_id,
                "attempt": 1,
                "step": step,
                "case": row["case"],
                "unit": row["unit"],
                "unit_tests": unit_tests,
                "seeded_controls": list(row["seeded_controls"]),
                "evidence_class": "Simulated",
                "fixture_sha256": fixture_short,
                "expected": row["expected"],
                "observed": "all mapped unit/property/negative-control assertions passed on clean replay"
                if row_status == "passed"
                else (first_div or "unrun"),
                "status": row_status,
                "first_divergence": first_div,
                "leaked_canary": any_leaked,
                "elapsed_ms": sum(r["elapsed_ms"] for r in sub),
                "replay_cmd": " && ".join(f"{bin_path.name} --exact {t} --nocapture" for t in unit_tests),
            }
        )

    if events_out is not None:
        serialized_lines = [json.dumps(ev, sort_keys=True) for ev in events]
        if any(canary in line for line in serialized_lines):
            raise RuntimeError("internal error: canary leaked into DRV.04 event log")
        try:
            events_out.parent.mkdir(parents=True, exist_ok=True)
            with events_out.open("w", encoding="utf-8") as fh:
                for line in serialized_lines:
                    fh.write(line + "\n")
        except OSError as exc:
            gaps.append(f"events_out write failed: {exc.strerror or type(exc).__name__}")

    passed = sum(1 for ev in events if ev["status"] == "passed")
    failed = sum(1 for ev in events if ev["status"] == "failed")
    unrun = sum(1 for ev in events if ev["status"] == "did-not-run")
    negative_controls_expected = sum(len(r["seeded_controls"]) for r in FROZEN_ROWS)
    negative_controls_verified = sum(
        len(r["seeded_controls"])
        for r, ev in zip(FROZEN_ROWS, events, strict=True)
        if ev["status"] == "passed"
    )
    hard_errors = (
        failed > 0
        or lrc != 0
        or any_canary_leaked
        or fixture_digest is None
        or bool(hygiene_errors)
        or bool(unexpected_tests)
        or bool(duplicate_tests)
        or any(g.startswith("events_out write failed:") for g in gaps)
    )
    incomplete = unrun > 0 or bool(missing_tests)

    if hard_errors:
        status, rc = "failed", 1
    elif incomplete or passed != len(FROZEN_ROWS):
        status, rc = "did-not-run", 2
    else:
        status, rc = "passed", 0

    summary = {
        "run": run_id,
        "tree": git_tree_short(),
        "target": f"{platform.machine()}-{platform.system().lower()}",
        "embedding": "Simulated",
        "evidence_class": "Simulated+Static",
        "binary_sha256": sha256_file(bin_path),
        "fixture_sha256": fixture_digest,
        "cases_expected": len(FROZEN_ROWS),
        "cases_total": len(events),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "frozen_tests_expected": len(FROZEN_DRV04_TESTS),
        "frozen_tests_discovered": len(discovered),
        "missing_tests": missing_tests,
        "unexpected_tests": unexpected_tests,
        "duplicate_tests": duplicate_tests,
        "negative_controls": negative_controls_verified,
        "negative_controls_expected": negative_controls_expected,
        "unsafe_hygiene": "clean" if not hygiene_errors else "failed",
        "hygiene_errors": hygiene_errors,
        "leaked_canary": any_canary_leaked,
        "gaps": gaps,
        "qualifies_simulated_drv04_g1": status == "passed",
        "qualifies_native_qemu": False,
        "status": status,
        "events": events,
    }
    if canary in json.dumps(summary):
        raise RuntimeError("internal error: canary leaked into DRV.04 summary")
    return rc, summary


def make_mock_bin(path: Path, body: str, executable: bool = True) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    if executable:
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    else:
        path.chmod(0o644)
    return path


def _libtest_mock_body(tests: list[str], extra_run: str = "", footer: str | None = None) -> str:
    noun = "test" if len(tests) == 1 else "tests"
    list_footer = footer if footer is not None else f"{len(tests)} {noun}, 0 benchmarks"
    filtered = max(0, len(tests) - 1)
    return (
        "import os, sys\n"
        f"tests = {tests!r}\n"
        'if "--list" in sys.argv:\n'
        "    for t in tests:\n"
        '        print(f"{t}: test")\n'
        f"    print({list_footer!r})\n"
        "    sys.exit(0)\n"
        't = sys.argv[sys.argv.index("--exact") + 1]\n'
        f"{extra_run}\n"
        'print("running 1 test")\n'
        'print(f"test {t} ... ok")\n'
        f'print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; {filtered} filtered out; finished in 0.00s")\n'
    )


class TestDrv04Harness(unittest.TestCase):
    def test_positive_clean_and_events_out(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv04-selftest-", dir=safe_scratch_base()) as td:
            tmp = Path(td)
            ok_bin = make_mock_bin(tmp / "ok", _libtest_mock_body(list(FROZEN_DRV04_TESTS)))
            ev_path = tmp / "events.jsonl"
            rc, s = evaluate(ok_bin, events_out=ev_path)
            self.assertEqual(rc, 0, s)
            self.assertEqual(s["status"], "passed")
            self.assertEqual(s["cases_passed"], len(FROZEN_ROWS))
            self.assertEqual(s["negative_controls"], s["negative_controls_expected"])
            self.assertEqual(len(ev_path.read_text(encoding="utf-8").splitlines()), len(FROZEN_ROWS))

    def test_missing_nonexec_roster_and_core_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv04-selftest-", dir=safe_scratch_base()) as td:
            tmp = Path(td)
            rc, s = evaluate(tmp / "missing")
            self.assertEqual((rc, s["status"]), (2, "did-not-run"))

            non_exec = make_mock_bin(tmp / "noexec", _libtest_mock_body(list(FROZEN_DRV04_TESTS)), executable=False)
            rc, s = evaluate(non_exec)
            self.assertEqual((rc, s["status"]), (2, "did-not-run"))

            miss = make_mock_bin(tmp / "miss", _libtest_mock_body(list(FROZEN_DRV04_TESTS[:-1])))
            rc, s = evaluate(miss)
            self.assertEqual((rc, s["status"], s["cases_unrun"]), (2, "did-not-run", 1))
            self.assertTrue(s["missing_tests"])

            foreign = make_mock_bin(
                tmp / "foreign",
                _libtest_mock_body(list(FROZEN_DRV04_TESTS) + ["foreign_net_test"]),
            )
            rc, s = evaluate(foreign)
            self.assertEqual((rc, s["status"]), (1, "failed"))
            self.assertTrue(s["unexpected_tests"])

            dup = make_mock_bin(
                tmp / "dup",
                _libtest_mock_body(list(FROZEN_DRV04_TESTS) + [FROZEN_DRV04_TESTS[0]]),
            )
            rc, s = evaluate(dup)
            self.assertEqual((rc, s["status"]), (1, "failed"))
            self.assertTrue(s["duplicate_tests"])

            fail_run = (
                'if t == "drv04_late_completion_after_reset_frees_nothing":\n'
                '    print("running 1 test\\ntest " + t + " ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 9 filtered out; finished in 0.00s")\n'
                "    sys.exit(101)\n"
            )
            fail = make_mock_bin(tmp / "fail", _libtest_mock_body(list(FROZEN_DRV04_TESTS), fail_run))
            rc, s = evaluate(fail)
            self.assertEqual((rc, s["status"], s["cases_failed"]), (1, "failed", 1))
            self.assertLess(s["negative_controls"], s["negative_controls_expected"])

            leak_run = (
                'if t == "drv04_multiqueue_layout":\n'
                '    print("LEAK:", os.environ.get("FOS_DRV04_CANARY", ""))\n'
            )
            leak = make_mock_bin(tmp / "leak", _libtest_mock_body(list(FROZEN_DRV04_TESTS), leak_run))
            rc, s = evaluate(leak)
            self.assertEqual((rc, s["status"]), (1, "failed"))
            self.assertTrue(any(e["leaked_canary"] for e in s["events"]))
            self.assertNotIn("CANARY_DRV04_", json.dumps(s))

            mixed_fail = (
                'if t == "drv04_reset_returns_every_buffer_once":\n'
                '    print("running 1 test\\ntest " + t + " ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 8 filtered out; finished in 0.00s")\n'
                "    sys.exit(101)\n"
            )
            mixed = make_mock_bin(tmp / "mixed", _libtest_mock_body(list(FROZEN_DRV04_TESTS[:-1]), mixed_fail))
            rc, s = evaluate(mixed)
            self.assertEqual((rc, s["status"], s["cases_failed"]), (1, "failed", 1))
            self.assertTrue(s["missing_tests"])

            list_crash = make_mock_bin(tmp / "list_crash", "import sys\nsys.exit(1)\n")
            rc, s = evaluate(list_crash)
            self.assertEqual((rc, s["status"], s["cases_unrun"]), (1, "failed", len(FROZEN_ROWS)))

    def test_rejects_spoofed_counts_stderr_bad_footer_timeout_and_hygiene(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv04-selftest-", dir=safe_scratch_base()) as td:
            tmp = Path(td)
            spoof_11 = (
                'if t == "drv04_features_and_configuration":\n'
                '    print("running 1 test\\ntest " + t + " ... ok\\ntest result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out; finished in 0.00s")\n'
                "    sys.exit(0)\n"
            )
            rc, s = evaluate(make_mock_bin(tmp / "s11", _libtest_mock_body(list(FROZEN_DRV04_TESTS), spoof_11)))
            self.assertEqual((rc, s["status"]), (1, "failed"))

            stderr_noise = (
                'if t == "drv04_features_and_configuration":\n'
                '    sys.stderr.write("warn\\n")\n'
            )
            rc, s = evaluate(make_mock_bin(tmp / "err", _libtest_mock_body(list(FROZEN_DRV04_TESTS), stderr_noise)))
            self.assertEqual((rc, s["status"]), (1, "failed"))

            bad_footer = make_mock_bin(
                tmp / "bf", _libtest_mock_body(list(FROZEN_DRV04_TESTS), footer="10 tests, 1 benchmark")
            )
            rc, s = evaluate(bad_footer)
            self.assertEqual((rc, s["status"]), (1, "failed"))

            hang = (
                "import time\n"
                'if t == "drv04_features_and_configuration":\n'
                "    time.sleep(2.0)\n"
            )
            rc, s = evaluate(make_mock_bin(tmp / "hang", _libtest_mock_body(list(FROZEN_DRV04_TESTS), hang)), timeout_s=0.15)
            self.assertEqual((rc, s["status"]), (1, "failed"))

            crate = tmp / "crate"
            shutil.copytree(CRATE_DIR / "src", crate / "src")
            sub = crate / "src" / "sub"
            sub.mkdir()
            (sub / "evil.rs").write_text("#![allow(unsafe_code)]\n", encoding="utf-8")
            self.assertTrue(check_unsafe_hygiene(crate))
            (sub / "evil.rs").write_text('pub fn s() { let _ = "http://"; unsafe {} }\n', encoding="utf-8")
            self.assertTrue(check_unsafe_hygiene(crate))
            (sub / "evil.rs").write_text('pub fn s2() { let _ = "/*"; unsafe {} let _ = "*/"; }\n', encoding="utf-8")
            self.assertTrue(check_unsafe_hygiene(crate))
            (sub / "evil.rs").write_text('pub fn ok() { let _ = "unsafe"; /* a /* b */ unsafe {} */ }\n', encoding="utf-8")
            self.assertEqual(check_unsafe_hygiene(crate), [])


def run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestDrv04Harness)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="DRV.04 G1 (`fos-64e31`/`fos-hkqeg`) virtio-net E2E harness")
    parser.add_argument("--bin", help="Path to compiled `drv04` test binary")
    parser.add_argument("--events-out", help="Optional path to write JSONL event log")
    parser.add_argument("--self-test", "--unit", action="store_true", help="Run offline unit & negative-control self-tests")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.bin:
        parser.error("--bin is required unless --self-test is set")
    if args.events_out is not None and not args.events_out.strip():
        parser.error("--events-out must not be empty")
    rc, summary = evaluate(
        bin_path=Path(args.bin).resolve(),
        events_out=Path(args.events_out).resolve() if args.events_out is not None else None,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
