#!/usr/bin/env python3
"""DRV.02 G1 (`fos-9yzc9` / `fos-5asq`) integrated E2E harness for virtio core,
split virtqueues, virtio-console, and uncredited post-boot virtio-rng entropy
(`FOS-INV-01`, `FOS-INV-13`):

Covers every frozen work-unit row for `fos-9yzc9`:
  - `fos-qyv5`: guarded/translated split-ring geometry, out-of-order completion
    without live descriptor reuse, hostile used-ring quarantine, refusal no-op,
    wraparound differential, disk-over-split-ring E2E, monotonic post-reset tokens,
    and slot census negative control (`slots_census_sees_duplicates_and_strays`)
  - `fos-41qd`: virtio-console RX/TX round-trip, uncredited post-boot virtio-rng
    entropy (never substituted for boot seeding), hostile peer quarantine, and
    refusal no-op across both devices

Prerequisites:
  - Python 3.11+
  - Compiled `drv02` integration test binary (`--bin PATH`)
  - Compiled `drv02_console` integration test binary (`--console-bin PATH`)
  - Optional: compiled `fos_drv_virtio` lib test binary (`--lib-bin PATH`)

Invocation:
  python3 -IB scripts/test_drv02_e2e.py --bin <drv02> --console-bin <drv02_console> [--lib-bin <fos_drv_virtio>]
  python3 -IB scripts/test_drv02_e2e.py --self-test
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

FROZEN_DRV02_TESTS: tuple[str, ...] = (
    "drv02_ring_geometry_and_round_trip",
    "drv02_out_of_order_completion_never_reuses_live_descriptors",
    "drv02_hostile_used_ring_stops_the_queue",
    "drv02_refused_submissions_publish_nothing",
    "drv02_wraparound_differential",
    "drv02_disk_over_split_ring_end_to_end",
    "drv02_reset_forgets_chains_but_never_reuses_tokens",
)

FROZEN_CONSOLE_TESTS: tuple[str, ...] = (
    "drv02_console_round_trip",
    "drv02_entropy_is_exact_and_uncredited",
    "drv02_console_and_entropy_hostile_peers_stop",
    "drv02_console_and_entropy_refusals_change_nothing",
)

FROZEN_LIB_TESTS: tuple[str, ...] = (
    "tests::slots_census_sees_duplicates_and_strays",
)

FROZEN_ROWS: tuple[dict[str, Any], ...] = (
    {
        "case": "fos-qyv5-split-ring-geometry-out-of-order-wraparound-and-disk-e2e",
        "unit": "fos-qyv5",
        "target": "drv02",
        "tests": (
            "drv02_ring_geometry_and_round_trip",
            "drv02_out_of_order_completion_never_reuses_live_descriptors",
            "drv02_wraparound_differential",
            "drv02_disk_over_split_ring_end_to_end",
        ),
        "seeded_controls": ("RingError::Geometry", "QueueError::Full"),
        "expected": "valid split-ring geometry, oldest-first descriptor reuse, wraparound parity, and end-to-end block over split ring",
    },
    {
        "case": "fos-qyv5-hostile-used-ring-refusal-noop-and-monotonic-reset-tokens",
        "unit": "fos-qyv5",
        "target": "drv02",
        "tests": (
            "drv02_hostile_used_ring_stops_the_queue",
            "drv02_refused_submissions_publish_nothing",
            "drv02_reset_forgets_chains_but_never_reuses_tokens",
        ),
        "seeded_controls": (
            "RingAnomaly::IndexJump",
            "RingAnomaly::BadId",
            "RingAnomaly::NotHead",
            "RingAnomaly::Overlong",
            "QueueError::Refused",
        ),
        "expected": "hostile used rings quarantine queue without freeing descriptors, refusals publish nothing, reset preserves monotonic tokens",
    },
    {
        "case": "fos-41qd-console-round-trip-and-uncredited-post-boot-entropy",
        "unit": "fos-41qd",
        "target": "drv02_console",
        "tests": (
            "drv02_console_round_trip",
            "drv02_entropy_is_exact_and_uncredited",
        ),
        "seeded_controls": (
            "Uncredited_newtype_isolation",
            "CONSOLE_F_MULTIPORT_masked",
            "StreamError::Unsupported",
        ),
        "expected": "single-port console RX/TX round-trip and exact uncredited post-boot entropy never substituted for boot seeding",
    },
    {
        "case": "fos-41qd-console-and-entropy-hostile-peers-and-refusal-noop",
        "unit": "fos-41qd",
        "target": "drv02_console",
        "tests": (
            "drv02_console_and_entropy_hostile_peers_stop",
            "drv02_console_and_entropy_refusals_change_nothing",
        ),
        "seeded_controls": (
            "StreamAnomaly::UnknownToken",
            "StreamAnomaly::Overlong",
            "StreamAnomaly::TxWritten",
            "StreamError::Range",
            "StreamError::Busy",
            "StreamError::Queue(QueueError::Full)",
        ),
        "expected": "hostile console/entropy completions quarantine devices and all refusals leave slot/census state unchanged",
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
    # Strip Rust comments and string/char literals with nested block-comment & raw/byte/C string
    # support so `//` or `/*` inside strings can never hide trailing `unsafe` tokens.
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
    env["FOS_DRV02_CANARY"] = canary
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
    expected_footer = f"{len(names)} {noun}, 0 benchmarks"
    if lines[-1] != expected_footer:
        return 1, [], "unexpected --list summary footer", leaked
    return 0, names, "", leaked


def run_single_test(
    bin_path: Path, test_name: str, canary: str, timeout_s: float = 60.0
) -> tuple[int, str, str, int, bool, str | None]:
    env = os.environ.copy()
    env["FOS_DRV02_CANARY"] = canary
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


def verify_roster(
    label: str,
    bin_path: Path,
    expected: tuple[str, ...],
    canary: str,
    timeout_s: float = 60.0,
) -> tuple[dict[str, dict[str, Any]], list[str], list[str], list[str], list[str], bool, bool]:
    gaps: list[str] = []
    lrc, discovered, lerr, list_leaked = list_binary_tests(bin_path, canary, timeout_s=min(30.0, timeout_s))
    list_failed = lrc != 0 or list_leaked
    if list_leaked:
        gaps.append(f"{label} --list leaked redaction canary")
    elif lrc != 0:
        gaps.append(f"{label} --list failed rc={lrc}: {lerr}")
    seen = Counter(discovered)
    missing = sorted(set(expected) - set(seen))
    unexpected = sorted(set(seen) - set(expected))
    duplicates = sorted(name for name, cnt in seen.items() if cnt > 1)
    if missing:
        gaps.append(f"{label} missing tests: {missing}")
    if unexpected:
        gaps.append(f"{label} unexpected tests: {unexpected}")
    if duplicates:
        gaps.append(f"{label} duplicate tests: {duplicates}")

    total_discovered = len(discovered)
    results: dict[str, dict[str, Any]] = {}
    for test_name in expected:
        if test_name not in seen:
            results[test_name] = {
                "ok": False,
                "unrun": True,
                "leaked": False,
                "elapsed_ms": 0,
                "divergence": f"missing test in {label}: {test_name}",
            }
            continue
        rc1, out1, err1, ms1, lk1, io1 = run_single_test(bin_path, test_name, canary, timeout_s=timeout_s)
        rc2, out2, err2, ms2, lk2, io2 = run_single_test(bin_path, test_name, canary, timeout_s=timeout_s)
        leaked = lk1 or lk2
        ok1 = io1 is None and rc1 == 0 and err1 == "" and parse_passed_one(out1, test_name, total_discovered)
        ok2 = io2 is None and rc2 == 0 and err2 == "" and parse_passed_one(out2, test_name, total_discovered)
        divergence: str | None = None
        if leaked:
            divergence = "redaction canary leaked in output"
        elif io1 is not None or io2 is not None:
            divergence = f"invoke error: run1={io1} run2={io2}"
        elif not ok1 or not ok2:
            divergence = (
                f"rc1={rc1} ok1={ok1} err1_bytes={len(err1)} "
                f"rc2={rc2} ok2={ok2} err2_bytes={len(err2)}"
            )
        results[test_name] = {
            "ok": divergence is None,
            "unrun": False,
            "leaked": leaked,
            "elapsed_ms": ms1 + ms2,
            "divergence": divergence,
        }
    return results, gaps, missing, unexpected, duplicates, list_failed, list_leaked


def _is_executable_file(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def _hash_fixtures(paths: tuple[Path, ...]) -> tuple[str | None, list[str]]:
    missing_fixtures: list[str] = []
    h = hashlib.sha256()
    for path in paths:
        if not path.is_file():
            missing_fixtures.append(f"missing fixture source: {path}")
            continue
        data = path.read_bytes()
        h.update(f"{path.name}:{len(data)}\n".encode("ascii"))
        h.update(data)
    if missing_fixtures:
        return None, missing_fixtures
    return h.hexdigest(), []


def evaluate(
    bin_path: Path,
    console_bin: Path,
    lib_bin: Path | None = None,
    events_out: Path | None = None,
    crate_dir: Path = CRATE_DIR,
    timeout_s: float = 60.0,
) -> tuple[int, dict[str, Any]]:
    if not _is_executable_file(bin_path) or not _is_executable_file(console_bin):
        return 2, {
            "status": "did-not-run",
            "reason": (
                f"missing or non-executable binary "
                f"(drv02={_is_executable_file(bin_path)}, drv02_console={_is_executable_file(console_bin)})"
            ),
            "embedding": "Simulated",
            "evidence_class": "Simulated+Static",
            "cases_expected": len(FROZEN_ROWS),
            "cases_passed": 0,
            "cases_failed": 0,
            "cases_unrun": len(FROZEN_ROWS),
        }

    run_id = f"drv02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_DRV02_{uuid.uuid4().hex[:10]}"
    hygiene_errors = check_unsafe_hygiene(crate_dir)
    fixture_digest, fixture_errors = _hash_fixtures(
        (crate_dir / "tests" / "drv02.rs", crate_dir / "tests" / "drv02_console.rs")
    )

    res_drv02, gaps0, miss0, unexp0, dup0, lf0, lk0 = verify_roster(
        "drv02", bin_path, FROZEN_DRV02_TESTS, canary, timeout_s=timeout_s
    )
    res_con, gaps1, miss1, unexp1, dup1, lf1, lk1 = verify_roster(
        "drv02_console", console_bin, FROZEN_CONSOLE_TESTS, canary, timeout_s=timeout_s
    )
    gaps = fixture_errors + gaps0 + gaps1
    missing_tests = miss0 + miss1
    unexpected_tests = unexp0 + unexp1
    duplicate_tests = dup0 + dup1
    any_list_failed = lf0 or lf1
    any_canary_leaked = lk0 or lk1

    binary_sha256: dict[str, str] = {
        "drv02": sha256_file(bin_path),
        "drv02_console": sha256_file(console_bin),
    }

    lib_check = "skipped"
    if lib_bin is not None:
        if not _is_executable_file(lib_bin):
            gaps.append(f"missing or non-executable lib test binary: {lib_bin}")
            lib_check = "missing"
        else:
            binary_sha256["fos_drv_virtio"] = sha256_file(lib_bin)
            res_lib, gl, ml, ul, dl, lfl, lkl = verify_roster(
                "fos_drv_virtio", lib_bin, FROZEN_LIB_TESTS, canary, timeout_s=timeout_s
            )
            gaps += gl
            missing_tests += ml
            unexpected_tests += ul
            duplicate_tests += dl
            any_list_failed = any_list_failed or lfl
            any_canary_leaked = any_canary_leaked or lkl
            lib_hard_fail = lfl or bool(ul) or bool(dl)
            for tname, res in res_lib.items():
                if res["leaked"]:
                    any_canary_leaked = True
                    lib_hard_fail = True
                    gaps.append(f"fos_drv_virtio {tname}: redaction canary leaked in output")
                elif (not res["unrun"]) and (not res["ok"]):
                    lib_hard_fail = True
                    gaps.append(f"fos_drv_virtio {tname}: {res['divergence']}")
            if lib_hard_fail:
                lib_check = "failed"
            elif ml or any(r["unrun"] for r in res_lib.values()):
                lib_check = "did-not-run"
            else:
                lib_check = "passed"

    all_res = {"drv02": res_drv02, "drv02_console": res_con}
    bins = {"drv02": bin_path, "drv02_console": console_bin}
    fixture_short = fixture_digest[:16] if fixture_digest is not None else "missing"

    events: list[dict[str, Any]] = []
    for step, row in enumerate(FROZEN_ROWS, start=1):
        tgt = row["target"]
        unit_tests = list(row["tests"])
        sub = [all_res[tgt][t] for t in unit_tests]
        any_unrun = any(r["unrun"] for r in sub)
        any_leaked = any(r["leaked"] for r in sub)
        any_canary_leaked = any_canary_leaked or any_leaked
        any_failed = any((not r["unrun"]) and (not r["ok"] or r["leaked"]) for r in sub)
        first_div = next(
            (r["divergence"] for r in sub if (not r["unrun"]) and r["divergence"] is not None),
            next((r["divergence"] for r in sub if r["divergence"] is not None), None),
        )
        elapsed_ms = sum(r["elapsed_ms"] for r in sub)
        row_status = "failed" if any_failed else ("did-not-run" if any_unrun else "passed")
        replay_cmd = " && ".join(f"{bins[tgt].name} --exact {t} --nocapture" for t in unit_tests)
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
                "elapsed_ms": elapsed_ms,
                "replay_cmd": replay_cmd,
            }
        )

    if events_out is not None:
        serialized_lines = [json.dumps(ev, sort_keys=True) for ev in events]
        if any(canary in line for line in serialized_lines):
            raise RuntimeError("internal error: canary leaked into DRV.02 event log")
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
        or any_list_failed
        or any_canary_leaked
        or bool(hygiene_errors)
        or bool(fixture_errors)
        or bool(unexpected_tests)
        or bool(duplicate_tests)
        or lib_check == "failed"
        or any(g.startswith("events_out write failed:") for g in gaps)
    )
    incomplete = unrun > 0 or bool(missing_tests) or lib_check in ("missing", "did-not-run")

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
        "binary_sha256": binary_sha256,
        "fixture_sha256": fixture_digest,
        "cases_expected": len(FROZEN_ROWS),
        "cases_total": len(events),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "missing_tests": missing_tests,
        "unexpected_tests": unexpected_tests,
        "duplicate_tests": duplicate_tests,
        "negative_controls": negative_controls_verified,
        "negative_controls_expected": negative_controls_expected,
        "unsafe_hygiene": "clean" if not hygiene_errors else "failed",
        "hygiene_errors": hygiene_errors,
        "lib_census_test": lib_check,
        "leaked_canary": any_canary_leaked,
        "gaps": gaps,
        "qualifies_simulated_drv02_g1": status == "passed",
        "qualifies_native_qemu": False,
        "status": status,
        "events": events,
    }
    if canary in json.dumps(summary):
        raise RuntimeError("internal error: canary leaked into DRV.02 summary")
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


class TestDrv02Harness(unittest.TestCase):
    def test_positive_clean_with_lib_and_events_out(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv02-selftest-", dir=safe_scratch_base()) as td:
            tmp = Path(td)
            ok_drv = make_mock_bin(tmp / "ok_drv", _libtest_mock_body(list(FROZEN_DRV02_TESTS)))
            ok_con = make_mock_bin(tmp / "ok_con", _libtest_mock_body(list(FROZEN_CONSOLE_TESTS)))
            ok_lib = make_mock_bin(tmp / "ok_lib", _libtest_mock_body(list(FROZEN_LIB_TESTS)))
            ev_path = tmp / "events.jsonl"
            rc, s = evaluate(ok_drv, ok_con, lib_bin=ok_lib, events_out=ev_path)
            self.assertEqual(rc, 0, s)
            self.assertEqual(s["status"], "passed")
            self.assertEqual(s["cases_passed"], len(FROZEN_ROWS))
            self.assertEqual(s["lib_census_test"], "passed")
            self.assertEqual(s["negative_controls"], s["negative_controls_expected"])
            self.assertIn("fos_drv_virtio", s["binary_sha256"])
            lines = ev_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), len(FROZEN_ROWS))
            self.assertNotIn("CANARY_DRV02_", ev_path.read_text(encoding="utf-8"))

    def test_missing_nonexec_roster_and_core_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv02-selftest-", dir=safe_scratch_base()) as td:
            tmp = Path(td)
            ok_drv = make_mock_bin(tmp / "ok_drv", _libtest_mock_body(list(FROZEN_DRV02_TESTS)))
            ok_con = make_mock_bin(tmp / "ok_con", _libtest_mock_body(list(FROZEN_CONSOLE_TESTS)))

            rc, s = evaluate(tmp / "missing", ok_con)
            self.assertEqual((rc, s["status"]), (2, "did-not-run"))

            non_exec = make_mock_bin(tmp / "noexec", _libtest_mock_body(list(FROZEN_DRV02_TESTS)), executable=False)
            rc, s = evaluate(non_exec, ok_con)
            self.assertEqual((rc, s["status"]), (2, "did-not-run"))

            miss = make_mock_bin(tmp / "miss", _libtest_mock_body(list(FROZEN_DRV02_TESTS[:-1])))
            rc, s = evaluate(miss, ok_con)
            self.assertEqual((rc, s["status"], s["cases_unrun"]), (2, "did-not-run", 1))
            self.assertTrue(s["missing_tests"])

            foreign = make_mock_bin(
                tmp / "foreign",
                _libtest_mock_body(list(FROZEN_DRV02_TESTS) + ["foreign_virtio_test"]),
            )
            rc, s = evaluate(foreign, ok_con)
            self.assertEqual((rc, s["status"]), (1, "failed"))
            self.assertTrue(s["unexpected_tests"])

            dup = make_mock_bin(
                tmp / "dup",
                _libtest_mock_body(list(FROZEN_DRV02_TESTS) + [FROZEN_DRV02_TESTS[0]]),
            )
            rc, s = evaluate(dup, ok_con)
            self.assertEqual((rc, s["status"]), (1, "failed"))
            self.assertTrue(s["duplicate_tests"])

            fail_run = (
                'if t == "drv02_hostile_used_ring_stops_the_queue":\n'
                '    print("running 1 test\\ntest " + t + " ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 6 filtered out; finished in 0.00s")\n'
                "    sys.exit(101)\n"
            )
            fail = make_mock_bin(tmp / "fail", _libtest_mock_body(list(FROZEN_DRV02_TESTS), fail_run))
            rc, s = evaluate(fail, ok_con)
            self.assertEqual((rc, s["status"], s["cases_failed"]), (1, "failed", 1))
            self.assertLess(s["negative_controls"], s["negative_controls_expected"])

            leak_run = (
                'if t == "drv02_ring_geometry_and_round_trip":\n'
                '    print("LEAK:", os.environ.get("FOS_DRV02_CANARY", ""))\n'
            )
            leak = make_mock_bin(tmp / "leak", _libtest_mock_body(list(FROZEN_DRV02_TESTS), leak_run))
            rc, s = evaluate(leak, ok_con)
            self.assertEqual((rc, s["status"]), (1, "failed"))
            self.assertTrue(any(e["leaked_canary"] for e in s["events"]))
            self.assertNotIn("CANARY_DRV02_", json.dumps(s))

            mixed = make_mock_bin(tmp / "mixed", _libtest_mock_body(list(FROZEN_DRV02_TESTS[:-1]), fail_run))
            rc, s = evaluate(mixed, ok_con)
            self.assertEqual((rc, s["status"], s["cases_failed"]), (1, "failed", 1))
            self.assertTrue(s["missing_tests"])

            list_crash = make_mock_bin(tmp / "list_crash", "import sys\nsys.exit(1)\n")
            rc, s = evaluate(list_crash, ok_con)
            self.assertEqual((rc, s["status"], s["cases_unrun"]), (1, "failed", 2))

            # lib_bin missing test returns 2 (did-not-run); lib_bin canary leak returns 1 with gap detail.
            empty_lib = make_mock_bin(tmp / "empty_lib", _libtest_mock_body([]))
            rc, s = evaluate(ok_drv, ok_con, lib_bin=empty_lib)
            self.assertEqual((rc, s["status"], s["lib_census_test"]), (2, "did-not-run", "did-not-run"))

            leak_lib = make_mock_bin(
                tmp / "leak_lib",
                _libtest_mock_body(
                    list(FROZEN_LIB_TESTS),
                    'sys.stderr.write(os.environ.get("FOS_DRV02_CANARY", ""))\n',
                ),
            )
            rc, s = evaluate(ok_drv, ok_con, lib_bin=leak_lib)
            self.assertEqual((rc, s["status"], s["lib_census_test"]), (1, "failed", "failed"))
            self.assertTrue(s["leaked_canary"])
            self.assertNotIn("CANARY_DRV02_", json.dumps(s))

    def test_rejects_spoofed_counts_stderr_flaky_run2_bad_list_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv02-selftest-", dir=safe_scratch_base()) as td:
            tmp = Path(td)
            ok_con = make_mock_bin(tmp / "ok_con", _libtest_mock_body(list(FROZEN_CONSOLE_TESTS)))

            # Substring spoof: "11 passed; 0 failed; 0 ignored" must NOT pass.
            spoof_11 = (
                'if t == "drv02_ring_geometry_and_round_trip":\n'
                '    print("running 1 test\\ntest " + t + " ... ok\\ntest result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 0.00s")\n'
                "    sys.exit(0)\n"
            )
            mock_11 = make_mock_bin(tmp / "spoof11", _libtest_mock_body(list(FROZEN_DRV02_TESTS), spoof_11))
            rc, s = evaluate(mock_11, ok_con)
            self.assertEqual((rc, s["status"]), (1, "failed"))

            # Non-empty stderr on exit 0 must fail.
            stderr_noise = (
                'if t == "drv02_ring_geometry_and_round_trip":\n'
                '    sys.stderr.write("unexpected warning\\n")\n'
            )
            mock_err = make_mock_bin(tmp / "stderr", _libtest_mock_body(list(FROZEN_DRV02_TESTS), stderr_noise))
            rc, s = evaluate(mock_err, ok_con)
            self.assertEqual((rc, s["status"]), (1, "failed"))

            # Bad --list footer / benchmark entry must fail.
            bad_footer = make_mock_bin(
                tmp / "bad_footer",
                _libtest_mock_body(list(FROZEN_DRV02_TESTS), footer="7 tests, 1 benchmark"),
            )
            rc, s = evaluate(bad_footer, ok_con)
            self.assertEqual((rc, s["status"]), (1, "failed"))

            # Timeout must return failed JSON without uncaught exception.
            hang = (
                "import time\n"
                'if t == "drv02_ring_geometry_and_round_trip":\n'
                "    time.sleep(2.0)\n"
            )
            mock_hang = make_mock_bin(tmp / "hang", _libtest_mock_body(list(FROZEN_DRV02_TESTS), hang))
            rc, s = evaluate(mock_hang, ok_con, timeout_s=0.15)
            self.assertEqual((rc, s["status"]), (1, "failed"))

    def test_unsafe_hygiene_catches_commented_attrs_allow_and_subdirs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="drv02-hygiene-", dir=safe_scratch_base()) as td:
            crate = Path(td) / "crate"
            shutil.copytree(CRATE_DIR / "src", crate / "src")
            self.assertEqual(check_unsafe_hygiene(crate), [])

            # Commented-out #![forbid(unsafe_code)] must fail.
            lib_rs = crate / "src" / "lib.rs"
            orig = lib_rs.read_text(encoding="utf-8")
            lib_rs.write_text(orig.replace("#![forbid(unsafe_code)]", "// #![forbid(unsafe_code)]"), encoding="utf-8")
            self.assertTrue(check_unsafe_hygiene(crate))
            lib_rs.write_text(orig, encoding="utf-8")

            # Nested subdir with #[allow(unsafe_code)] must fail.
            sub = crate / "src" / "sub"
            sub.mkdir()
            (sub / "raw.rs").write_text("#[allow(unsafe_code)]\npub fn f() {}\n", encoding="utf-8")
            errs = check_unsafe_hygiene(crate)
            self.assertTrue(any("sub/raw.rs" in e for e in errs), errs)

            # `//` or `/*` inside string literals must NOT hide trailing `unsafe`, while
            # nested block comments and `"unsafe"` string literals must NOT false-positive.
            (sub / "raw.rs").write_text(
                'pub fn ok() { let _ = "unsafe"; /* outer /* inner */ unsafe {} */ }\n',
                encoding="utf-8",
            )
            self.assertEqual(check_unsafe_hygiene(crate), [])
            (sub / "raw.rs").write_text(
                'pub fn smuggle() { let _ = "https://x"; unsafe {} }\n',
                encoding="utf-8",
            )
            errs = check_unsafe_hygiene(crate)
            self.assertTrue(any("sub/raw.rs" in e for e in errs), errs)
            (sub / "raw.rs").write_text(
                'pub fn smuggle2() { let _ = "/*"; unsafe {} let _ = "*/"; }\n',
                encoding="utf-8",
            )
            errs = check_unsafe_hygiene(crate)
            self.assertTrue(any("sub/raw.rs" in e for e in errs), errs)


def run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestDrv02Harness)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="DRV.02 G1 (`fos-5asq`) virtio core/console/entropy E2E harness")
    parser.add_argument("--bin", help="Path to compiled `drv02` test binary")
    parser.add_argument("--console-bin", help="Path to compiled `drv02_console` test binary")
    parser.add_argument("--lib-bin", help="Optional path to compiled `fos_drv_virtio` lib test binary")
    parser.add_argument("--events-out", help="Optional path to write JSONL event log")
    parser.add_argument("--self-test", "--unit", action="store_true", help="Run offline unit & negative-control self-tests")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.bin or not args.console_bin:
        parser.error("--bin and --console-bin are required unless --self-test is set")
    if args.lib_bin is not None and not args.lib_bin.strip():
        parser.error("--lib-bin must not be empty")
    if args.events_out is not None and not args.events_out.strip():
        parser.error("--events-out must not be empty")
    rc, summary = evaluate(
        bin_path=Path(args.bin).resolve(),
        console_bin=Path(args.console_bin).resolve(),
        lib_bin=Path(args.lib_bin).resolve() if args.lib_bin is not None else None,
        events_out=Path(args.events_out).resolve() if args.events_out is not None else None,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
