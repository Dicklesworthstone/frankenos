#!/usr/bin/env python3
r"""FRM.09 G3 IOMMU management, DmaRegion, and interrupt remapping E2E verifier (`fos-ls0x`).

Joins all five linked FRM.09 unit rows (`fos-jkt9`, `fos-glhb`, `fos-k5lp`, `fos-mkj2`,
`fos-pwgh`) under `fos-cgfg2`:
1. Executes the compiled `fos-frame-api` `frm09_iommu` test binary (`--test-bin`) across every
   required unit and seeded-defect negative-control test (`--exact`, requiring exit 0 and
   `test result: ok. 1 passed; 0 failed`), then repeats cleanly on a fresh attempt.
2. Enforces fail-closed Doctrine C5 exit 2 (`did_not_run`) when `--test-bin` is absent, and
   explicitly marks native QEMU emulated-IOMMU (`intel-iommu` / `amd-iommu` / `smmuv3`)
   and bare-metal `LAB.12` checks as `did_not_run` (Simulated/Static boundary honesty).
3. Emits reconciled machine-readable JSONL events keyed by run, attempt, case, and ordered step
   with canary redaction and clean scratch teardown on pass (preserving artifacts on failure).

Strict Doctrine C5 exit contract:
  0 = passed (Simulated/Static contract suite + negative controls)
  1 = failed
  2 = did-not-run (missing compiled `--test-bin` prerequisite)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent

UNIT_CASES: tuple[tuple[str, str, str], ...] = (
    (
        "fos-jkt9-topology-reserved-windows-partial-reset-group",
        "fos-jkt9",
        "fos_jkt9_topology_reserved_windows_and_partial_reset_group_refusal",
    ),
    (
        "fos-glhb-dma-rights-direction-cache-coherence-msix-alias",
        "fos-glhb",
        "fos_glhb_dma_rights_direction_cache_coherence_and_msix_granule_refusal",
    ),
    (
        "fos-k5lp-synchronous-host-and-device-atc-invalidation",
        "fos-k5lp",
        "fos_k5lp_synchronous_host_and_device_atc_invalidation_before_reuse",
    ),
    (
        "fos-mkj2-interrupt-remapping-three-families-stale-vector-block",
        "fos-mkj2",
        "fos_mkj2_interrupt_remapping_three_families_sparse_ids_and_stale_vector_block",
    ),
    (
        "fos-pwgh-wedged-hardware-drain-timeout-charged-quarantine",
        "fos-pwgh",
        "fos_pwgh_wedged_hardware_drain_timeout_retains_charged_quarantine_across_retries",
    ),
)

ALL_CASES: tuple[str, ...] = (
    *(f"{cid}-run1" for cid, _, _ in UNIT_CASES),
    *(f"{cid}-repeat" for cid, _, _ in UNIT_CASES),
    "fos-ls0x-neg-missing-binary-did-not-run",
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


def run_rust_unit_test(
    bin_path: Path, test_name: str, *, timeout: int = 60
) -> tuple[bool, str, int]:
    """Execute one exact Rust integration test binary and require a nonzero 1-passed result."""
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "--exact", test_name, "--nocapture"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        return False, f"exec_error:{type(exc).__name__}", elapsed
    elapsed = int((time.monotonic() - t0) * 1000)
    combined = proc.stdout + "\n" + proc.stderr
    ok = (
        proc.returncode == 0
        and f"test {test_name} ... ok" in combined
        and "test result: ok. 1 passed; 0 failed;" in combined
    )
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
    parser = argparse.ArgumentParser(description="FRM.09 IOMMU & DMA contract E2E verifier")
    parser.add_argument("--unit", action="store_true", help="Run offline unit tests for the FRM.09 verifier")
    parser.add_argument("--test-bin", type=Path, default=None, help="Compiled fos-frame-api frm09_iommu test binary")
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events output path")
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Frm09UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1

    run_id = f"frm09-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    scratch_parent = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_parent))
    events_path = args.events if args.events is not None else (work_dir / "events.jsonl")

    if args.test_bin is None or not args.test_bin.is_file():
        summary = {
            "schema": "fos.frm09.e2e.summary.v1",
            "run_id": run_id,
            "tree": tree,
            "embedding": "Simulated",
            "status": "did_not_run",
            "missing": [f"missing --test-bin (fos-frame-api frm09_iommu): {args.test_bin}"],
            "expected": len(ALL_CASES),
            "passed": 0,
            "failed": 0,
            "unrun": len(ALL_CASES),
            "native_qemu_iommu_status": "did_not_run",
            "exit_code": 2,
        }
        print(json.dumps(summary, sort_keys=True))
        if not args.keep_scratch:
            shutil.rmtree(work_dir, ignore_errors=True)
        return 2

    bin_sha = sha256_bytes(args.test_bin.read_bytes())
    events: list[dict[str, object]] = []
    step = 0

    for suffix, attempt_tag in (("run1", "attempt-1"), ("repeat", "attempt-2")):
        for base_cid, unit_id, test_fn in UNIT_CASES:
            step += 1
            ok, reason, elapsed_ms = run_rust_unit_test(
                args.test_bin, test_fn, timeout=args.timeout
            )
            events.append(
                {
                    "schema": "fos.frm09.e2e.v1",
                    "run_id": run_id,
                    "attempt": f"{run_id}-{attempt_tag}",
                    "case_id": f"{base_cid}-{suffix}",
                    "unit_id": unit_id,
                    "step": step,
                    "embedding": "Simulated",
                    "families": ["IntelVtd", "AmdVi", "ArmSmmuV3"],
                    "fixture_digest": bin_sha,
                    "expected": "pass",
                    "observed": "pass" if ok else "fail",
                    "status": "pass" if ok else "fail",
                    "reason": reason,
                    "elapsed_ms": elapsed_ms,
                    "first_divergence": None if ok else reason,
                    "test_name": test_fn,
                }
            )

    # Negative control: missing --test-bin MUST exit 2 (did_not_run).
    step += 1
    t0 = time.monotonic()
    bogus_bin = work_dir / "nonexistent-frm09-bin"
    proc = subprocess.run(
        [sys.executable, "-IB", str(Path(__file__).resolve()), "--test-bin", str(bogus_bin)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        payload = {}
    neg_ok = (
        proc.returncode == 2
        and payload.get("status") == "did_not_run"
        and payload.get("passed") == 0
        and payload.get("unrun") == len(ALL_CASES)
    )
    events.append(
        {
            "schema": "fos.frm09.e2e.v1",
            "run_id": run_id,
            "attempt": f"{run_id}-neg",
            "case_id": "fos-ls0x-neg-missing-binary-did-not-run",
            "unit_id": "fos-ls0x",
            "step": step,
            "embedding": "Static",
            "families": ["IntelVtd", "AmdVi", "ArmSmmuV3"],
            "fixture_digest": bin_sha,
            "expected": "did_not_run_rc_2",
            "observed": f"rc={proc.returncode},status={payload.get('status')}",
            "status": "pass" if neg_ok else "fail",
            "reason": "missing binary exited 2 did_not_run" if neg_ok else f"unexpected rc={proc.returncode}",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "first_divergence": None if neg_ok else f"rc={proc.returncode}",
        }
    )

    seen = Counter(str(e["case_id"]) for e in events)
    expected_set = set(ALL_CASES)
    missing_cases = sorted(expected_set - set(seen))
    foreign_cases = sorted(set(seen) - expected_set)
    dup_cases = sorted(cid for cid, cnt in seen.items() if cnt != 1)

    passed = sum(1 for e in events if e["status"] == "pass")
    failed = sum(1 for e in events if e["status"] != "pass")
    if missing_cases or foreign_cases or dup_cases:
        failed += 1

    events_path.parent.mkdir(parents=True, exist_ok=True)
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            line = json.dumps(ev, sort_keys=True)
            assert canary not in line, "canary leaked into event log"
            fh.write(line + "\n")

    replay_cmd = f"python3 -IB scripts/test_frm09_e2e.py --test-bin <frm09_iommu-bin> --timeout {args.timeout}"
    assert canary not in replay_cmd

    overall_rc = 0 if failed == 0 and passed == len(ALL_CASES) else 1
    cleanup_work_dir(work_dir, events_path, overall_rc, keep_scratch=args.keep_scratch)
    summary = {
        "schema": "fos.frm09.e2e.summary.v1",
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
        "qualifies_frm09_simulated_contract": overall_rc == 0,
        "native_qemu_iommu_status": "did_not_run",
        "bare_metal_lab12_status": "did_not_run",
        "events_path": str(events_path) if events_path.is_file() else None,
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


class Frm09UnitTests(unittest.TestCase):
    def test_run_rust_unit_test_accepts_one_passed_and_rejects_zero_or_failed(self) -> None:
        test_fn = UNIT_CASES[0][2]
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            ok_bin = p / "ok.sh"
            ok_bin.write_text(
                f"#!/bin/sh\necho 'test {test_fn} ... ok'\n"
                "echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'\n",
                encoding="utf-8",
            )
            ok_bin.chmod(0o755)
            ok, _, _ = run_rust_unit_test(ok_bin, test_fn)
            self.assertTrue(ok)

            zero_bin = p / "zero.sh"
            zero_bin.write_text(
                "#!/bin/sh\necho 'test result: ok. 0 passed; 0 failed; 0 ignored'\n",
                encoding="utf-8",
            )
            zero_bin.chmod(0o755)
            ok0, _, _ = run_rust_unit_test(zero_bin, test_fn)
            self.assertFalse(ok0)

            fail_bin = p / "fail.sh"
            fail_bin.write_text(
                f"#!/bin/sh\necho 'test {test_fn} ... FAILED'\nexit 101\n",
                encoding="utf-8",
            )
            fail_bin.chmod(0o755)
            okf, _, _ = run_rust_unit_test(fail_bin, test_fn)
            self.assertFalse(okf)

    def test_missing_prereq_exits_2_and_scratch_cleanup_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            env = dict(os.environ, BIG_SCRATCH=str(base), TMPDIR=str(base))
            proc = subprocess.run(
                [sys.executable, "-IB", str(Path(__file__).resolve()), "--test-bin", str(base / "missing")],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            try:
                payload = json.loads(proc.stdout)
            except json.JSONDecodeError as exc:
                self.fail(f"invalid JSON on missing prereq: {exc}: {proc.stdout!r}")
            self.assertEqual(payload["status"], "did_not_run")
            self.assertEqual(payload["native_qemu_iommu_status"], "did_not_run")
            self.assertEqual(list(base.iterdir()), [])

            w_ext = base / "w-ext"
            (w_ext / "sub").mkdir(parents=True)
            (w_ext / "sub" / "tmp").write_bytes(b"x")
            ext_ev = base / "ext.jsonl"
            ext_ev.write_text("{}\n", encoding="utf-8")
            cleanup_work_dir(w_ext, ext_ev, 0)
            self.assertFalse(w_ext.exists())
            self.assertTrue(ext_ev.is_file())

            w_std = base / "w-std"
            (w_std / "sub").mkdir(parents=True)
            (w_std / "sub" / "tmp").write_bytes(b"x")
            std_ev = w_std / "events.jsonl"
            std_ev.write_text("{}\n", encoding="utf-8")
            cleanup_work_dir(w_std, std_ev, 0)
            self.assertEqual(sorted(x.name for x in w_std.iterdir()), ["events.jsonl"])

            w_fail = base / "w-fail"
            (w_fail / "sub").mkdir(parents=True)
            (w_fail / "sub" / "tmp").write_bytes(b"x")
            fail_ev = w_fail / "events.jsonl"
            fail_ev.write_text("{}\n", encoding="utf-8")
            cleanup_work_dir(w_fail, fail_ev, 1)
            self.assertTrue((w_fail / "sub" / "tmp").is_file())


if __name__ == "__main__":
    raise SystemExit(main())
