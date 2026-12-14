#!/usr/bin/env python3
"""FRM.01 G0 readiness integrated unit + E2E harness (`fos-5qk` / `fos-hb9ap`).

Joins `fos-ytk` (`BootInfo` ownership, alignment, overflow, overlap, and round-trip controls)
and `fos-51l` (signed boot fixtures and 1-byte tamper matrix for both `x86_64` and `aarch64`).

Honest C5 three-state verdicts:
  - `--lane readiness-fixtures` (default): runs all 16 positive & negative fixture controls
    across both ISAs, explicitly recording `evidence_class: "Simulated+Static"` and
    `qemu_native_integration: "did-not-run"`.
  - `--lane full-qemu`: exits `2` (`did-not-run`) because live QEMU guest boot integration
    belongs to `FRM.02` / `FRM.03` / `LAB.06` integration (`fos-n2tl3`).
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402

CHECKER_SCRIPT = ROOT / "scripts" / "check_frm01.py"

FROZEN_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-ytk-bootinfo-x86_64-4k-valid", ["bootinfo-check", "--arch", "x86_64", "--granule", "4096"], 0),
    ("fos-ytk-bootinfo-aarch64-4k-valid", ["bootinfo-check", "--arch", "aarch64", "--granule", "4096"], 0),
    ("fos-ytk-bootinfo-aarch64-16k-valid", ["bootinfo-check", "--arch", "aarch64", "--granule", "16384"], 0),
    ("fos-ytk-bootinfo-x86_64-16k-refused", ["bootinfo-check", "--arch", "x86_64", "--granule", "16384"], 1),
    ("fos-ytk-bootinfo-overlap-reserved-usable-x86_64", ["bootinfo-check", "--arch", "x86_64", "--mutate", "overlap-reserved-usable"], 1),
    ("fos-ytk-bootinfo-overlap-reserved-usable-aarch64", ["bootinfo-check", "--arch", "aarch64", "--mutate", "overlap-reserved-usable"], 1),
    ("fos-ytk-bootinfo-truncated-refused", ["bootinfo-check", "--arch", "x86_64", "--mutate", "truncate"], 1),
    ("fos-ytk-bootinfo-overflow-refused", ["bootinfo-check", "--arch", "aarch64", "--mutate", "overflow"], 1),
    ("fos-ytk-bootinfo-unaligned-refused", ["bootinfo-check", "--arch", "aarch64", "--mutate", "unaligned"], 1),
    ("fos-ytk-bootinfo-missing-fw-ptr-refused", ["bootinfo-check", "--arch", "x86_64", "--mutate", "missing-fw-ptr"], 1),
    ("fos-ytk-bootinfo-fw-in-usable-refused", ["bootinfo-check", "--arch", "aarch64", "--mutate", "fw-in-usable"], 1),
    ("fos-ytk-bootinfo-unknown-flags-refused", ["bootinfo-check", "--arch", "x86_64", "--mutate", "unknown-extent-flags"], 1),
    ("fos-51l-fixture-x86_64-valid", ["fixture-check", "--arch", "x86_64", "--tamper", "none"], 0),
    ("fos-51l-fixture-aarch64-valid", ["fixture-check", "--arch", "aarch64", "--tamper", "none"], 0),
    ("fos-51l-fixture-x86_64-kernel-tamper", ["fixture-check", "--arch", "x86_64", "--tamper", "kernel-byte"], 1),
    ("fos-51l-fixture-aarch64-bootfs-tamper", ["fixture-check", "--arch", "aarch64", "--tamper", "bootfs-byte"], 1),
    ("fos-51l-fixture-manifest-tamper", ["fixture-check", "--arch", "x86_64", "--tamper", "manifest-byte"], 1),
    ("fos-51l-fixture-sig-tamper", ["fixture-check", "--arch", "aarch64", "--tamper", "sig-byte"], 1),
    ("fos-51l-fixture-wrong-arch-refused", ["fixture-check", "--arch", "aarch64", "--tamper", "wrong-arch"], 1),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def current_git_head() -> str:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def make_scratch_dir() -> Path:
    base = os.environ.get("BIG_SCRATCH") or tempfile.gettempdir()
    path = Path(base) / f"frm01-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def reconcile_events(
    events: list[dict[str, object]],
    expected_cases: list[str],
    expected_run: str,
) -> dict[str, object]:
    seen = Counter(str(e.get("case", "")) for e in events)
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    foreign_runs = [str(e.get("run", "")) for e in events if e.get("run") != expected_run]
    unexpected = sorted(set(seen) - set(expected_cases))
    missing = sorted(set(expected_cases) - set(seen))
    failed = [
        str(e.get("case", ""))
        for e in events
        if e.get("first_divergence") is not None or e.get("leaked_canary") is not False
    ]
    passed = [
        str(e.get("case", ""))
        for e in events
        if e.get("first_divergence") is None
        and e.get("leaked_canary") is False
        and e.get("run") == expected_run
        and str(e.get("case", "")) in expected_cases
    ]
    errors: list[str] = []
    if duplicates:
        errors.append(f"duplicate cases: {duplicates}")
    if foreign_runs:
        errors.append(f"foreign runs: {sorted(set(foreign_runs))}")
    if unexpected:
        errors.append(f"unexpected cases: {unexpected}")
    if missing:
        errors.append(f"missing cases: {missing}")
    if failed:
        errors.append(f"failed cases: {failed}")
    if len(passed) != len(expected_cases) and not errors:
        errors.append(f"passed {len(passed)} != expected {len(expected_cases)}")
    return {
        "ok": not errors,
        "expected": len(expected_cases),
        "passed": len(passed),
        "failed": len(failed),
        "unrun": len(missing),
        "errors": errors,
    }


def validate_case(case_id: str, payload: dict[str, object]) -> str | None:
    checks: dict[str, Callable[[dict[str, object]], bool]] = {
        "fos-ytk-bootinfo-x86_64-4k-valid": lambda p: p.get("status") == "passed" and p.get("roundtrip_exact") is True and p.get("page_granule") == 4096,
        "fos-ytk-bootinfo-aarch64-4k-valid": lambda p: p.get("status") == "passed" and p.get("roundtrip_exact") is True and p.get("page_granule") == 4096,
        "fos-ytk-bootinfo-aarch64-16k-valid": lambda p: p.get("status") == "passed" and p.get("roundtrip_exact") is True and p.get("page_granule") == 16384,
        "fos-ytk-bootinfo-x86_64-16k-refused": lambda p: p.get("error_code") == "UnsupportedGranule",
        "fos-ytk-bootinfo-overlap-reserved-usable-x86_64": lambda p: p.get("error_code") == "OverlappingReservedAndAllocatable",
        "fos-ytk-bootinfo-overlap-reserved-usable-aarch64": lambda p: p.get("error_code") == "OverlappingReservedAndAllocatable",
        "fos-ytk-bootinfo-truncated-refused": lambda p: p.get("error_code") == "TruncatedPayload",
        "fos-ytk-bootinfo-overflow-refused": lambda p: p.get("error_code") == "ExtentOverflow",
        "fos-ytk-bootinfo-unaligned-refused": lambda p: p.get("error_code") == "UnalignedExtent",
        "fos-ytk-bootinfo-missing-fw-ptr-refused": lambda p: p.get("error_code") == "MissingFirmwarePointer",
        "fos-ytk-bootinfo-fw-in-usable-refused": lambda p: p.get("error_code") == "FirmwarePointerNotProtected",
        "fos-ytk-bootinfo-unknown-flags-refused": lambda p: p.get("error_code") == "UnknownExtentFlags",
        "fos-51l-fixture-x86_64-valid": lambda p: p.get("status") == "passed" and p.get("handoff_admitted") is True and p.get("arch") == "x86_64",
        "fos-51l-fixture-aarch64-valid": lambda p: p.get("status") == "passed" and p.get("handoff_admitted") is True and p.get("arch") == "aarch64",
        "fos-51l-fixture-x86_64-kernel-tamper": lambda p: p.get("error_code") == "KernelTampered" and p.get("handoff_admitted") is False,
        "fos-51l-fixture-aarch64-bootfs-tamper": lambda p: p.get("error_code") == "BootfsTampered" and p.get("handoff_admitted") is False,
        "fos-51l-fixture-manifest-tamper": lambda p: p.get("error_code") == "SignatureMismatch" and p.get("handoff_admitted") is False,
        "fos-51l-fixture-sig-tamper": lambda p: p.get("error_code") == "SignatureMismatch" and p.get("handoff_admitted") is False,
        "fos-51l-fixture-wrong-arch-refused": lambda p: p.get("error_code") == "ArchMismatch" and p.get("handoff_admitted") is False,
    }
    fn = checks.get(case_id)
    if fn is None:
        return f"no validator for {case_id}"
    return None if fn(payload) else f"payload mismatch for {case_id}: {payload}"


def run_e2e(events_path: Path | None, lane: str) -> int:
    run_id = f"frm01-{uuid.uuid4().hex[:8]}"
    attempt = "attempt-1"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_FRM01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []

    for step, (case_id, cli_args, expected_exit) in enumerate(FROZEN_CASES, start=1):
        env = os.environ.copy()
        env["FOS_FRM01_ENTROPY_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-IB", str(CHECKER_SCRIPT), *cli_args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = (canary in proc.stdout) or (canary in proc.stderr)
        payload: dict[str, object] | None = None
        try:
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = None

        divergence: str | None = None
        if proc.returncode != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
        elif payload is None:
            divergence = f"non-JSON stdout: {proc.stdout[:200]!r}"
        else:
            divergence = validate_case(case_id, payload)

        events.append(
            {
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": case_id,
                "tree": tree,
                "fixture": sha256_bytes(f"{case_id}:{' '.join(cli_args)}".encode())[:16],
                "expected": {"exit": expected_exit},
                "observed": {
                    "exit": proc.returncode,
                    "status": payload.get("status") if payload else None,
                },
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"python3 -IB scripts/check_frm01.py {' '.join(cli_args)}",
            }
        )

    reconciliation = reconcile_events(events, [c[0] for c in FROZEN_CASES], run_id)
    out_events = events_path or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    missing_lanes = ["qemu_native_integration"] if lane == "full-qemu" else []
    if not reconciliation["ok"]:
        overall_status = "failed"
        exit_code = 1
    elif missing_lanes:
        overall_status = "did-not-run"
        exit_code = 2
    else:
        overall_status = "passed"
        exit_code = 0

    summary = {
        "run": run_id,
        "attempt": attempt,
        "tree": tree,
        "lane": lane,
        "evidence_class": "Simulated+Static",
        "status": overall_status,
        "qemu_native_integration": "did-not-run",
        "qualifies_qemu_boot": False,
        "missing_lanes": missing_lanes,
        "reconciliation": reconciliation,
        "events_path": str(out_events),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return exit_code


class Frm01UnitTests(unittest.TestCase):
    def test_fos_ytk_roundtrip_and_hostile_rejections(self) -> None:
        for arch, granule in (("x86_64", 4096), ("aarch64", 4096), ("aarch64", 16384)):
            bi = frm01.make_valid_boot_info(arch, granule=granule)
            wire = frm01.encode_boot_info(bi)
            decoded = frm01.decode_and_validate_boot_info(wire)
            self.assertEqual(decoded, bi)

        # Overlapping reserved & allocatable extents rejected before allocator handoff.
        bi = frm01.make_valid_boot_info("x86_64")
        overlap = bi._replace(extents=(*bi.extents, frm01.MemoryExtent(0x0001_0000, 0x0001_0000, frm01.KIND_USABLE)))
        with self.assertRaises(frm01.ValidationError) as ctx:
            frm01.decode_and_validate_boot_info(frm01.encode_boot_info(overlap))
        self.assertEqual(ctx.exception.code, "OverlappingReservedAndAllocatable")

        # Trailing garbage rejected.
        with self.assertRaises(frm01.ValidationError) as ctx2:
            frm01.decode_and_validate_boot_info(frm01.encode_boot_info(bi) + b"\x00")
        self.assertEqual(ctx2.exception.code, "TrailingBytes")

        # Firmware pointer inside Usable RAM rejected.
        with self.assertRaises(frm01.ValidationError) as ctx3:
            frm01.decode_and_validate_boot_info(frm01.encode_boot_info(bi._replace(firmware_ptr=0x0100_0000)))
        self.assertEqual(ctx3.exception.code, "FirmwarePointerNotProtected")

        # Bool-as-int version in fixture rejected (True == 1 trap).
        fx_bool = {**frm01.build_signed_fixture("x86_64"), "version": True}
        with self.assertRaises(frm01.ValidationError) as ctx4:
            frm01.verify_signed_fixture(fx_bool, "x86_64")
        self.assertEqual(ctx4.exception.code, "UnsupportedFixtureVersion")

    def test_fos_51l_signed_fixtures_and_one_byte_tamper_matrix(self) -> None:
        for arch in ("x86_64", "aarch64"):
            fx = frm01.build_signed_fixture(arch)
            res = frm01.verify_signed_fixture(fx, arch)
            self.assertEqual(res["status"], "passed")
            self.assertTrue(res["handoff_admitted"])

            # 1-byte kernel tamper -> KernelTampered
            fx_k = {**fx, "kernel": frm01.flip_byte(bytes(fx["kernel"]), 4)}
            with self.assertRaises(frm01.ValidationError) as ctx_k:
                frm01.verify_signed_fixture(fx_k, arch)
            self.assertEqual(ctx_k.exception.code, "KernelTampered")

            # 1-byte bootfs tamper -> BootfsTampered
            fx_b = {**fx, "bootfs": frm01.flip_byte(bytes(fx["bootfs"]), 0)}
            with self.assertRaises(frm01.ValidationError) as ctx_b:
                frm01.verify_signed_fixture(fx_b, arch)
            self.assertEqual(ctx_b.exception.code, "BootfsTampered")

            # 1-byte manifest tamper -> SignatureMismatch
            fx_m = {**fx, "manifest_bytes": frm01.flip_byte(bytes(fx["manifest_bytes"]), 1)}
            with self.assertRaises(frm01.ValidationError) as ctx_m:
                frm01.verify_signed_fixture(fx_m, arch)
            self.assertEqual(ctx_m.exception.code, "SignatureMismatch")

    def test_fos_5qk_full_qemu_lane_exits_2_did_not_run(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--lane", "full-qemu"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout)
        try:
            summary = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"non-JSON summary: {exc}: {proc.stdout!r}")
        self.assertEqual(summary["status"], "did-not-run")
        self.assertFalse(summary["qualifies_qemu_boot"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.01 G0 readiness harness (fos-5qk).")
    parser.add_argument("--unit", action="store_true", help="Run focused unittest suite")
    parser.add_argument(
        "--lane",
        choices=("readiness-fixtures", "full-qemu"),
        default="readiness-fixtures",
        help="Execution lane: readiness-fixtures (16 fixture controls) or full-qemu (exit 2 did-not-run)",
    )
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events path")
    args, rest = parser.parse_known_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Frm01UnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if "-v" in rest else 1)
        return 0 if runner.run(suite).wasSuccessful() else 1
    return run_e2e(args.events, args.lane)


if __name__ == "__main__":
    sys.exit(main())
