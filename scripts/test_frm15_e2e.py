#!/usr/bin/env python3
r"""FRM.15 G5 16 KiB granule and Apple Silicon platform E2E verifier (`fos-o2nz`).

Joins all seven linked FRM.15 unit rows (`fos-zshh`, `fos-ypox`, `fos-eaj1`, `fos-iwm4`,
`fos-33nn`, `fos-zjfz`, `fos-844r`) under `fos-ku5ni`:
1. Executes the compiled `fos-frame-api` `frm15_granule16k` test binary (`--test-bin`) across
   every required unit and seeded-defect negative-control test (`--exact`, requiring exit 0
   and `test result: ok. 1 passed; 0 failed`), then repeats cleanly on a fresh attempt.
2. Enforces fail-closed Doctrine C5 exit 2 (`did_not_run`) when `--test-bin` is absent, and
   explicitly reports bare-metal Apple Silicon execution (`bare_metal_apple_silicon_status`)
   as `did_not_run` (Simulated/Static contract boundary honesty).
3. Emits reconciled machine-readable JSONL events keyed by run, attempt, case, and ordered
   step with canary redaction and clean pass-time scratch teardown.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

UNIT_CASES: tuple[tuple[str, str, str], ...] = (
    (
        "fos-zshh-16k-tables-32m-l2-forbid-l1",
        "fos-zshh",
        "fos_zshh_16k_tables_32m_l2_blocks_forbid_l1_and_split_boundary",
    ),
    (
        "fos-ypox-4k-elf-on-16k-host-granule",
        "fos-ypox",
        "fos_ypox_separate_4k_elf_permissions_sharing_16k_host_granule",
    ),
    (
        "fos-eaj1-firmware-handoff-retries-16k",
        "fos-eaj1",
        "fos_eaj1_firmware_handoff_retries_preserve_accepted_gen_and_16k_extents",
    ),
    (
        "fos-iwm4-subpage-bar-and-tpm-locality",
        "fos-iwm4",
        "fos_iwm4_mediate_subpage_bar_and_tpm_locality_refuse_crossings",
    ),
    (
        "fos-33nn-hetero-topology-clock-delayed-cpu",
        "fos-33nn",
        "fos_33nn_heterogeneous_topology_and_clock_exclude_delayed_cpu",
    ),
    (
        "fos-zjfz-apple-dart-16k-neighbor-sentinel",
        "fos-zjfz",
        "fos_zjfz_apple_dart_16k_isolation_preserves_neighbor_sentinel",
    ),
    (
        "fos-844r-g5-matrix-missing-g3-workload",
        "fos-844r",
        "fos_844r_g5_matrix_detects_missing_g3_workload_distinct_from_app_and_recovery",
    ),
)

ALL_CASES: tuple[str, ...] = (
    *(f"{cid}-run1" for cid, _, _ in UNIT_CASES),
    *(f"{cid}-repeat" for cid, _, _ in UNIT_CASES),
    "fos-o2nz-neg-missing-binary-did-not-run",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def current_git_tree() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
        ).strip()
        return out or "unbound"
    except (OSError, subprocess.SubprocessError):
        return "unbound"


def safe_scratch_base() -> Path:
    raw = os.environ.get("BIG_SCRATCH")
    if raw:
        p = Path(raw).resolve()
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    for cand in (
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
    ):
        try:
            p = cand.resolve()
        except OSError:
            continue
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    return Path("/tmp")


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _strict_json_loads(raw: str) -> Any:
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_non_finite)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def _eq_int(val: object, expected: int) -> bool:
    return type(val) is int and val == expected


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


_LIBTEST_OK_RE = re.compile(r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;")


def _text_contains_canary(text: str | bytes | None, canary: str | None) -> bool:
    if not canary or not text:
        return False
    s = _decode_stream(text)
    if canary in s:
        return True
    if "\\" in s:
        try:
            if _contains_canary(json.loads(s), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in s.splitlines():
            if "\\" not in line:
                continue
            try:
                if _contains_canary(json.loads(line), canary):
                    return True
            except (ValueError, RecursionError):
                pass
        if "\\u" in s or "\\/" in s:
            unescaped = re.sub(
                r"\\u([0-9a-fA-F]{4})",
                lambda m: chr(int(m.group(1), 16)),
                s.replace("\\/", "/"),
            )
            if canary in unescaped:
                return True
    return False


def run_rust_unit_test(
    bin_path: Path,
    test_name: str,
    *,
    timeout: int = 60,
    canary: str | None = None,
) -> tuple[bool, str, int]:
    """Execute one exact Rust integration test binary and require a nonzero 1-passed result."""
    t0 = time.monotonic()
    env = os.environ.copy()
    if canary:
        env["FOS_FRM15_CANARY"] = canary
    try:
        proc = subprocess.run(
            [str(bin_path), "--exact", test_name, "--nocapture"],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        if _text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary):
            return False, "canary_leaked", elapsed
        return False, "exec_error:TimeoutExpired", elapsed
    except (OSError, subprocess.SubprocessError) as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        return False, f"exec_error:{type(exc).__name__}", elapsed
    elapsed = int((time.monotonic() - t0) * 1000)
    if _text_contains_canary(proc.stdout, canary) or _text_contains_canary(proc.stderr, canary):
        return False, "canary_leaked", elapsed
    stdout_lines = [line.strip() for line in proc.stdout.splitlines()]
    has_test_ok = f"test {test_name} ... ok" in stdout_lines
    has_summary_ok = any(_LIBTEST_OK_RE.match(line) for line in stdout_lines)
    ok = proc.returncode == 0 and has_test_ok and has_summary_ok
    if ok:
        return True, f"executed {test_name} (1 passed)", elapsed
    return False, f"rc={proc.returncode} failed_or_zero_cases:{test_name}", elapsed


def cleanup_work_dir(
    work_dir: Path,
    events_path: Path,
    overall_rc: int,
    *,
    keep_scratch: bool = False,
) -> None:
    """Clean scratch on passing runs while retaining failure/did-not-run artifacts for replay."""
    if keep_scratch or overall_rc != 0 or not work_dir.exists():
        return
    resolved_work = work_dir.resolve()
    resolved_events = events_path.resolve()
    if not resolved_events.is_relative_to(resolved_work):
        shutil.rmtree(work_dir, ignore_errors=True)
        return
    for child in list(work_dir.iterdir()):
        if child.resolve() == resolved_events:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)
        else:
            try:
                child.unlink(missing_ok=True)
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="FRM.15 16 KiB granule and Apple Silicon platform E2E verifier"
    )
    parser.add_argument(
        "--unit",
        action="store_true",
        help="Run offline unit tests for the FRM.15 verifier",
    )
    parser.add_argument(
        "--test-bin",
        type=Path,
        default=None,
        help="Compiled fos-frame-api frm15_granule16k test binary",
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=None,
        help="Optional JSONL events output path",
    )
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Frm15UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1

    if args.timeout < 1:
        parser.error("timeout must be positive")
    if args.events is not None and args.events.is_symlink():
        print(json.dumps({"schema": "fos.frm15.e2e.summary.v1", "status": "fail", "reason": "refusing symlink events path", "exit_code": 1}, sort_keys=True))
        return 1

    run_id = f"frm15-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    scratch_parent = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_parent))
    events_path = args.events if args.events is not None else (work_dir / "events.jsonl")

    bin_bytes: bytes | None = None
    if args.test_bin is not None and args.test_bin.is_file() and os.access(args.test_bin, os.X_OK):
        try:
            bin_bytes = args.test_bin.read_bytes()
        except OSError:
            bin_bytes = None

    if bin_bytes is None:
        summary = {
            "schema": "fos.frm15.e2e.summary.v1",
            "run_id": run_id,
            "tree": tree,
            "embedding": "Simulated",
            "status": "did_not_run",
            "missing": [
                f"missing or non-executable --test-bin (fos-frame-api frm15_granule16k): {args.test_bin}"
            ],
            "expected": len(ALL_CASES),
            "passed": 0,
            "failed": 0,
            "unrun": len(ALL_CASES),
            "bare_metal_apple_silicon_status": "did_not_run",
            "exit_code": 2,
        }
        print(json.dumps(summary, sort_keys=True))
        if not args.keep_scratch:
            shutil.rmtree(work_dir, ignore_errors=True)
        return 2

    bin_sha = sha256_bytes(bin_bytes)
    events: list[dict[str, object]] = []
    step = 0

    for suffix, attempt_tag in (("run1", "attempt-1"), ("repeat", "attempt-2")):
        for base_cid, unit_id, test_fn in UNIT_CASES:
            step += 1
            ok, reason, elapsed_ms = run_rust_unit_test(
                args.test_bin, test_fn, timeout=args.timeout, canary=canary
            )
            leaked = reason == "canary_leaked"
            events.append(
                {
                    "schema": "fos.frm15.e2e.v1",
                    "run_id": run_id,
                    "attempt": f"{run_id}-{attempt_tag}",
                    "case_id": f"{base_cid}-{suffix}",
                    "unit_id": unit_id,
                    "step": step,
                    "embedding": "Simulated",
                    "isa": "aarch64",
                    "granule_bytes": 16384,
                    "fixture_digest": bin_sha,
                    "expected": "pass",
                    "observed": "pass" if ok else "fail",
                    "status": "pass" if ok else "fail",
                    "reason": reason,
                    "leaked_canary": leaked,
                    "elapsed_ms": elapsed_ms,
                    "first_divergence": None if ok else reason,
                    "test_name": test_fn,
                }
            )

    step += 1
    t0 = time.monotonic()
    bogus_bin = work_dir / "nonexistent-frm15-bin"
    neg_env = dict(os.environ, FOS_FRM15_CANARY=canary)
    neg_rc: int | None = None
    neg_leaked = False
    payload: dict[str, Any] = {}
    neg_reason = ""
    try:
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--test-bin", str(bogus_bin)],
            capture_output=True,
            text=True,
            env=neg_env,
            timeout=30,
            check=False,
        )
        neg_rc = proc.returncode
        neg_leaked = _text_contains_canary(proc.stdout, canary) or _text_contains_canary(proc.stderr, canary)
        try:
            parsed = _strict_json_loads(proc.stdout)
            if isinstance(parsed, dict):
                payload = parsed
                if _contains_canary(payload, canary):
                    neg_leaked = True
        except (ValueError, RecursionError):
            payload = {}
    except subprocess.TimeoutExpired as exc:
        neg_leaked = _text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary)
        neg_reason = "canary_leaked" if neg_leaked else "timeout"
    except OSError as exc:
        neg_reason = f"exec_error:{type(exc).__name__}"

    neg_ok = (
        not neg_leaked
        and neg_rc == 2
        and payload.get("status") == "did_not_run"
        and _eq_int(payload.get("passed"), 0)
        and _eq_int(payload.get("unrun"), len(ALL_CASES))
        and _eq_int(payload.get("exit_code"), 2)
    )
    if not neg_reason:
        neg_reason = (
            "canary_leaked"
            if neg_leaked
            else ("missing binary exited 2 did_not_run" if neg_ok else f"unexpected rc={neg_rc}")
        )
    events.append(
        {
            "schema": "fos.frm15.e2e.v1",
            "run_id": run_id,
            "attempt": f"{run_id}-neg",
            "case_id": "fos-o2nz-neg-missing-binary-did-not-run",
            "unit_id": "fos-o2nz",
            "step": step,
            "embedding": "Static",
            "isa": "aarch64",
            "granule_bytes": 16384,
            "fixture_digest": bin_sha,
            "expected": "did_not_run_rc_2",
            "observed": "canary_leaked" if neg_leaked else f"rc={neg_rc},status={payload.get('status')}",
            "status": "pass" if neg_ok else "fail",
            "reason": neg_reason,
            "leaked_canary": neg_leaked,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "first_divergence": None if neg_ok else neg_reason,
        }
    )

    seen = Counter(str(e["case_id"]) for e in events)
    expected_set = set(ALL_CASES)
    missing_cases = sorted(expected_set - set(seen))
    foreign_cases = sorted(set(seen) - expected_set)
    dup_cases = sorted(cid for cid, cnt in seen.items() if cnt != 1)

    canary_leaked_any = False
    for ev in events:
        if ev.get("leaked_canary") is True or _contains_canary(ev, canary):
            canary_leaked_any = True
            ev["leaked_canary"] = True
            ev["status"] = "fail"
            ev["observed"] = "redacted_canary_leak"
            ev["reason"] = "canary_leaked"
            ev["first_divergence"] = "canary_leaked"

    passed = sum(1 for e in events if e["status"] == "pass" and e.get("leaked_canary") is not True)
    failed = sum(1 for e in events if e["status"] != "pass" or e.get("leaked_canary") is True)
    if missing_cases or foreign_cases or dup_cases or canary_leaked_any:
        failed = max(failed, 1)

    replay_cmd = (
        f"python3 -IB scripts/test_frm15_e2e.py "
        f"--test-bin <frm15_granule16k-bin> --timeout {args.timeout}"
    )
    if canary in replay_cmd:
        failed = max(failed, 1)
        replay_cmd = "redacted"

    events_path.parent.mkdir(parents=True, exist_ok=True)
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            line = json.dumps(ev, sort_keys=True, allow_nan=False)
            if canary in line:
                failed = max(failed, 1)
                line = json.dumps({"case_id": ev.get("case_id"), "status": "fail", "reason": "canary_leaked"}, sort_keys=True)
            fh.write(line + "\n")

    overall_rc = 0 if failed == 0 and passed == len(ALL_CASES) else 1
    cleanup_work_dir(work_dir, events_path, overall_rc, keep_scratch=args.keep_scratch)
    summary = {
        "schema": "fos.frm15.e2e.summary.v1",
        "run_id": run_id,
        "tree": tree,
        "embedding": "Simulated",
        "test_bin_sha256": bin_sha,
        "expected": len(ALL_CASES),
        "passed": passed,
        "failed": failed,
        "unrun": len(missing_cases),
        "missing_cases": missing_cases,
        "foreign_cases": foreign_cases,
        "duplicate_cases": dup_cases,
        "qualifies_frm15_simulated_contract": overall_rc == 0,
        "bare_metal_apple_silicon_status": "did_not_run",
        "events_path": str(events_path) if events_path.is_file() else None,
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


class Frm15UnitTests(unittest.TestCase):
    def test_run_rust_unit_test_accepts_one_passed_and_rejects_zero_or_failed(self) -> None:
        test_fn = UNIT_CASES[0][2]
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            p = Path(td)
            ok_bin = p / "ok.sh"
            ok_bin.write_text(
                f"#!/bin/sh\necho 'test {test_fn} ... ok'\n"
                "echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'\n",
                encoding="utf-8",
            )
            ok_bin.chmod(0o755)
            ok, _, _ = run_rust_unit_test(ok_bin, test_fn, canary="CANARY_TEST_FRM15")
            self.assertTrue(ok)

            zero_bin = p / "zero.sh"
            zero_bin.write_text(
                "#!/bin/sh\necho 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured'\n",
                encoding="utf-8",
            )
            zero_bin.chmod(0o755)
            ok0, _, _ = run_rust_unit_test(zero_bin, test_fn)
            self.assertFalse(ok0)

            ignored_bin = p / "ignored.sh"
            ignored_bin.write_text(
                f"#!/bin/sh\necho 'test {test_fn} ... ok'\n"
                "echo 'test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured'\n",
                encoding="utf-8",
            )
            ignored_bin.chmod(0o755)
            ok_ign, _, _ = run_rust_unit_test(ignored_bin, test_fn)
            self.assertFalse(ok_ign)

            spoof_bin = p / "spoof.sh"
            spoof_bin.write_text(
                f"#!/bin/sh\necho 'not test {test_fn} ... ok'\n"
                "echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured'\n",
                encoding="utf-8",
            )
            spoof_bin.chmod(0o755)
            ok_sp, _, _ = run_rust_unit_test(spoof_bin, test_fn)
            self.assertFalse(ok_sp)

            leak_bin = p / "leak.sh"
            leak_bin.write_text(
                f"#!/bin/sh\necho \"leak $FOS_FRM15_CANARY\"\necho 'test {test_fn} ... ok'\n"
                "echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured'\n",
                encoding="utf-8",
            )
            leak_bin.chmod(0o755)
            ok_lk, reason_lk, _ = run_rust_unit_test(leak_bin, test_fn, canary="CANARY_TEST_FRM15")
            self.assertFalse(ok_lk)
            self.assertEqual(reason_lk, "canary_leaked")

            fail_bin = p / "fail.sh"
            fail_bin.write_text(
                f"#!/bin/sh\necho 'test {test_fn} ... FAILED'\nexit 101\n",
                encoding="utf-8",
            )
            fail_bin.chmod(0o755)
            okf, _, _ = run_rust_unit_test(fail_bin, test_fn)
            self.assertFalse(okf)

    def test_missing_prereq_exits_2_and_scratch_cleanup_policy(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            base = Path(td)
            env = dict(os.environ, BIG_SCRATCH=str(base), TMPDIR=str(base))
            proc = subprocess.run(
                [
                    sys.executable,
                    "-IB",
                    str(Path(__file__).resolve()),
                    "--test-bin",
                    str(base / "missing"),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            try:
                payload = _strict_json_loads(proc.stdout)
            except ValueError as exc:
                self.fail(f"invalid JSON on missing prereq: {exc}: {proc.stdout!r}")
            self.assertEqual(payload["status"], "did_not_run")
            self.assertEqual(payload["bare_metal_apple_silicon_status"], "did_not_run")
            self.assertEqual(list(base.iterdir()), [])

            nonexec = base / "nonexec-bin"
            nonexec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            nonexec.chmod(0o644)
            proc_nx = subprocess.run(
                [
                    sys.executable,
                    "-IB",
                    str(Path(__file__).resolve()),
                    "--test-bin",
                    str(nonexec),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_nx.returncode, 2)
            self.assertEqual(sorted(x.name for x in base.iterdir()), ["nonexec-bin"])

            with self.assertRaises(ValueError):
                _strict_json_loads('{"status":"passed","status":"failed"}')
            with self.assertRaises(ValueError):
                _strict_json_loads('{"x":NaN}')
            self.assertFalse(_eq_int(False, 0))
            self.assertFalse(_eq_int(0.0, 0))
            self.assertTrue(_contains_canary({"a": ["xSECRETy"]}, "SECRET"))

            w_ext = base / "w-ext"
            (w_ext / "sub").mkdir(parents=True)
            (w_ext / "sub" / "tmp").write_bytes(b"x")
            ext_ev = base / "ext.jsonl"
            ext_ev.write_text("{}\n", encoding="utf-8")
            cleanup_work_dir(w_ext, ext_ev, 0)
            self.assertFalse(w_ext.exists())
            self.assertTrue(ext_ev.is_file())
            self.assertTrue(_text_contains_canary('{"leak":"\\u0053ECRET"}', "SECRET"))
            sym_ev = base / "sym.jsonl"
            sym_ev.symlink_to(ext_ev)
            self.assertEqual(main(["--events", str(sym_ev), "--test-bin", str(base / "missing")]), 1)


if __name__ == "__main__":
    raise SystemExit(main())
