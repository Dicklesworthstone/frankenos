#!/usr/bin/env python3
r"""NUC.12 (`fos-edx4x`, `FOS-INV-33`) live dual-arch QEMU verification harness.

Exercises the native `fos-boot.efi` kernel on real headless QEMU (`x86_64` and `aarch64`)
across three scenarios per architecture:
  1. `default-clean`: unmodified default boot (`probe_audit_degraded` omitted) reaches
     `FOS_BOOT:ready ... ok` with zero regressions under `LAB.06` frame profile.
  2. `audit-degraded-enforce`: `probe_audit_degraded=enforce` overflows the kernel's
     teardown and supervision reserves with `witnessd` absent, proves the native dispatcher
     refuses non-exempt calls (`AbiErr::AuditDegraded`), proves `KernelWarden` refuses
     new R2/R3 permits (`WardenError::AuditDegraded`), proves `witnessd_drain_and_record_gap(false)`
     leaves `audit_degraded` set, proves `witnessd_drain_and_record_gap(true)` clears it
     after recording exact drop counts and restores dispatcher + Warden R2/R3, and
     reclaims all 64 heap pages cleanly (`heap=64 slab=1 reclaimed=64`).
  3. `audit-degraded-ignore`: seeded negative control (`probe_audit_degraded=ignore`) where
     `audit_degraded` is ignored despite reserve overflow; MUST fail closed at
     `FOS_BOOT:ready ... reason=audit_degraded_ignored fail` (never `ok`).

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every selected architecture passed stack bound + all 3 live QEMU cases)
  1 = failed (stack bound exceeded or any live QEMU case failed/diverged)
  2 = did-not-run (missing QEMU binary, EDK2 firmware, or compiled `fos-boot.efi`,
      or a guest never reached firmware handoff)
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import unittest
from unittest import mock
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import frame_evidence  # noqa: E402
from test_frm02_e2e import (  # noqa: E402
    build_fat16_esp_image,
    probe_inputs,
    run_qemu_case,
    safe_scratch_base,
)

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

ARCH_CONFIG = {
    "x86_64": {
        "qemu": "qemu-system-x86_64",
        "efi_83": b"BOOTX64 EFI",
        "machine": "q35",
        "cpu": frame_evidence.Q35,
    },
    "aarch64": {
        "qemu": "qemu-system-aarch64",
        "efi_83": b"BOOTAA64EFI",
        "machine": frame_evidence.VIRT,
        "cpu": "max",
    },
}

REQUIRED_ENFORCE_TOKENS = (
    "audit_degraded=1",
    "td_drops=1",
    "sup_drops=1",
    "disp_refused=1",
    "r2_refused=1",
    "r3_refused=1",
    "gap_kept=1",
    "gap_cleared=1",
    "recovered=1",
    "heap=64",
    "slab=1",
    "reclaimed=64",
)


def check_stack_depth(arch: str, efi_bytes: bytes) -> dict[str, object]:
    budget = frame_evidence.STACK_BUDGET
    try:
        if arch == "x86_64":
            depth, chain = frame_evidence.stack_depth_x86(efi_bytes)
        else:
            depth, chain = frame_evidence.stack_depth(efi_bytes)
        problem = None if depth <= budget else f"static stack depth {depth} exceeds {budget}"
    except ValueError as err:
        depth, chain, problem = None, [], f"static stack depth not bounded: {err}"
    return {
        "stack_depth": depth,
        "stack_budget": budget,
        "stack_chain": [f"{rva:#x}:{size}" for rva, size in chain],
        "problem": problem,
    }


def verify_arch(
    arch: str,
    efi_path: Path,
    timeout_s: float,
    scratch: Path,
    run_id: str,
) -> tuple[str, dict[str, object]]:
    cfg = ARCH_CONFIG[arch]
    qemu_bin = shutil.which(str(cfg["qemu"]))
    firmware = lab06.find_edk2_firmware(arch)
    missing: list[str] = []
    if qemu_bin is None:
        missing.append(str(cfg["qemu"]))
    if firmware is None:
        missing.append(f"edk2-{arch}-code.fd")
    if not efi_path.is_file():
        missing.append(str(efi_path))
    if missing:
        return "did-not-run", {
            "arch": arch,
            "status": "did-not-run",
            "missing_prerequisites": missing,
            "cases": [],
        }

    try:
        efi_bytes = efi_path.read_bytes()
    except OSError as err:
        return "did-not-run", {
            "arch": arch,
            "status": "did-not-run",
            "missing_prerequisites": [f"{efi_path}: {err}"],
            "cases": [],
        }
    efi_sha = hashlib.sha256(efi_bytes).hexdigest()
    stack = check_stack_depth(arch, efi_bytes)
    if stack["problem"] is not None:
        return "failed", {
            "arch": arch,
            "status": "failed",
            "efi_sha256": efi_sha,
            **stack,
            "cases": [],
        }

    try:
        info, _, _ = frm01.staging_inputs(arch)
        wire = frm01.encode_boot_info(info)
        frm01.decode_and_validate_boot_info(wire)
        probe = probe_inputs(arch, wire, "clean")
    except (OSError, ValueError) as err:
        return "failed", {
            "arch": arch,
            "status": "failed",
            "efi_sha256": efi_sha,
            **stack,
            "problem": f"staging probe inputs failed: {err}",
            "cases": [],
        }

    cases_spec = (
        ("default-clean", f"nuc12-def-{run_id}", "", "default"),
        (
            "audit-degraded-enforce",
            f"nuc12-enf-{run_id}",
            "probe_audit_degraded=enforce\n",
            "enforce",
        ),
        (
            "audit-degraded-ignore",
            f"nuc12-ign-{run_id}",
            "probe_audit_degraded=ignore\n",
            "ignore",
        ),
    )

    results: list[dict[str, object]] = []
    any_failed = False
    any_unreached = False

    for name, attempt, extra_cfg, mode in cases_spec:
        boot_cfg = f"attempt={attempt}\nprobe_boot_info=1\n{extra_cfg}".encode("utf-8")
        img = build_fat16_esp_image(
            scratch / f"{arch}-{name}.img",
            efi_bytes,
            bytes(cfg["efi_83"]),
            boot_cfg,
            probe,
            disk_signature=secrets.randbits(32),
        )
        res = run_qemu_case(
            arch,
            str(cfg["machine"]),
            qemu_bin,
            firmware,
            img,
            str(cfg["cpu"]),
            [],
            attempt,
            timeout_s=timeout_s,
        )
        markers: list[str] = res["marker_lines"]  # type: ignore[assignment]
        judged: dict[str, object] = res["judged"]  # type: ignore[assignment]
        failure: str | None = None

        if res["unreached"]:
            any_unreached = True
            failure = "guest never reached firmware handoff"
        elif mode == "default":
            if res["returncode"] != 0:
                failure = f"unexpected QEMU returncode {res['returncode']}"
            elif judged.get("verdict") != "passed":
                failure = f"LAB.06 frame_profile verdict {judged.get('verdict')} ({judged.get('error_code')})"
            elif any("audit_degraded=" in ln for ln in markers):
                failure = "default boot unexpectedly emitted audit_degraded marker"
        elif mode == "enforce":
            clean_judged = lab06.parse_and_judge_markers(
                "\n".join(markers) + "\n", arch, attempt, frame_profile=False
            )
            if res["returncode"] != 0:
                failure = f"unexpected QEMU returncode {res['returncode']}"
            elif clean_judged.get("verdict") != "passed":
                failure = f"ordered marker grammar failed: {clean_judged.get('error_code')}"
            else:
                ready_lines = [ln for ln in markers if ln.startswith("FOS_BOOT:ready ")]
                if len(ready_lines) != 1 or not ready_lines[0].endswith(" ok"):
                    failure = f"expected single ready ok line, got {ready_lines!r}"
                else:
                    toks = set(ready_lines[0].split(" "))
                    missing_toks = [t for t in REQUIRED_ENFORCE_TOKENS if t not in toks]
                    if missing_toks:
                        failure = f"missing required audit_degraded tokens: {missing_toks}"
        elif mode == "ignore":
            expected_fail = f"FOS_BOOT:ready arch={arch} attempt={attempt} reason=audit_degraded_ignored fail"
            previous = list(lab06.REQUIRED_STAGES[:-1])
            if res["returncode"] != 0:
                failure = f"unexpected QEMU returncode {res['returncode']}"
            elif judged.get("error_code") != "BootStageFailed" or judged.get("stages_passed") != previous:
                failure = (
                    f"expected BootStageFailed after {previous}, got "
                    f"{judged.get('error_code')} / {judged.get('stages_passed')}"
                )
            elif len(markers) != len(previous) + 1 or markers[-1] != expected_fail:
                failure = f"expected terminal {expected_fail!r}, got {markers[-1:]!r}"
            elif any(ln.startswith("FOS_BOOT:ready ") and ln.endswith(" ok") for ln in markers):
                failure = "seeded ignore negative control unexpectedly reached ready ok"

        if failure is not None and not res["unreached"]:
            any_failed = True
        results.append(
            {
                "case": f"{arch}-{name}",
                "mode": mode,
                "attempt": attempt,
                "returncode": res["returncode"],
                "elapsed_ms": res["elapsed_ms"],
                "unreached": res["unreached"],
                "status": "did-not-run" if res["unreached"] else ("failed" if failure else "passed"),
                "failure": failure,
                "marker_lines": markers,
                "replay_argv": res["argv"],
            }
        )

    status = "failed" if any_failed else ("did-not-run" if any_unreached else "passed")
    return status, {
        "arch": arch,
        "status": status,
        "efi_path": str(efi_path),
        "efi_sha256": efi_sha,
        "qemu_bin": qemu_bin,
        "firmware_path": firmware,
        **stack,
        "cases": results,
    }


class AuditDegradedUnitTests(unittest.TestCase):
    def test_check_stack_depth_fails_closed_on_invalid_efi(self) -> None:
        for arch in ("x86_64", "aarch64"):
            res = check_stack_depth(arch, b"not-a-pe-binary")
            self.assertIsNone(res["stack_depth"])
            self.assertIsNotNone(res["problem"])

    def test_missing_prerequisites_returns_did_not_run(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            missing_efi = Path(td) / "missing.efi"
            status, rep = verify_arch("x86_64", missing_efi, 5.0, Path(td), "u01")
            self.assertEqual(status, "did-not-run")
            self.assertEqual(rep["status"], "did-not-run")
            self.assertTrue(rep["missing_prerequisites"])

    def test_invalid_timeout_fails_closed(self) -> None:
        for bad in ("0", "-5", "nan", "inf"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                main(["--timeout", bad])
            self.assertEqual(cm.exception.code, 2)

    def test_verify_arch_positive_and_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            tmp = Path(td)
            efi = tmp / "fos-boot.efi"
            efi.write_bytes(b"MZ-unit-stub")
            previous = list(lab06.REQUIRED_STAGES[:-1])

            def _make_fake_qemu(drop_enforce_marker: str | None = None, ignore_ok: bool = False, default_leaks: bool = False):
                def _fake_run(arch, *run_args, timeout_s=25.0):
                    del timeout_s
                    attempt = run_args[6]
                    if "-def-" in attempt:
                        extra = " audit_degraded=1" if default_leaks else ""
                        lines = [f"FOS_BOOT:{st} arch={arch} attempt={attempt}{extra} ok" for st in lab06.REQUIRED_STAGES]
                        return {
                            "unreached": False,
                            "returncode": 0,
                            "elapsed_ms": 1,
                            "marker_lines": lines,
                            "judged": {"verdict": "passed", "error_code": None, "stages_passed": list(lab06.REQUIRED_STAGES)},
                            "argv": ["qemu-stub"],
                        }
                    if "-enf-" in attempt:
                        toks = [t for t in REQUIRED_ENFORCE_TOKENS if t != drop_enforce_marker]
                        lines = [f"FOS_BOOT:{st} arch={arch} attempt={attempt} ok" for st in previous]
                        lines.append(f"FOS_BOOT:ready arch={arch} attempt={attempt} {' '.join(toks)} ok")
                        return {
                            "unreached": False,
                            "returncode": 0,
                            "elapsed_ms": 1,
                            "marker_lines": lines,
                            "judged": {"verdict": "passed", "error_code": None, "stages_passed": list(lab06.REQUIRED_STAGES)},
                            "argv": ["qemu-stub"],
                        }
                    if ignore_ok:
                        lines = [f"FOS_BOOT:{st} arch={arch} attempt={attempt} ok" for st in lab06.REQUIRED_STAGES]
                        return {
                            "unreached": False,
                            "returncode": 0,
                            "elapsed_ms": 1,
                            "marker_lines": lines,
                            "judged": {"verdict": "passed", "error_code": None, "stages_passed": list(lab06.REQUIRED_STAGES)},
                            "argv": ["qemu-stub"],
                        }
                    lines = [f"FOS_BOOT:{st} arch={arch} attempt={attempt} ok" for st in previous]
                    lines.append(f"FOS_BOOT:ready arch={arch} attempt={attempt} reason=audit_degraded_ignored fail")
                    return {
                        "unreached": False,
                        "returncode": 0,
                        "elapsed_ms": 1,
                        "marker_lines": lines,
                        "judged": {"verdict": "failed", "error_code": "BootStageFailed", "stages_passed": previous},
                        "argv": ["qemu-stub"],
                    }
                return _fake_run

            good_stack = {"stack_depth": 4096, "stack_budget": frame_evidence.STACK_BUDGET, "stack_chain": [], "problem": None}
            with mock.patch.object(shutil, "which", return_value="/usr/bin/qemu-system-x86_64"), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value="/fake/edk2.fd"), \
                 mock.patch.object(sys.modules[__name__], "check_stack_depth", return_value=good_stack), \
                 mock.patch.object(sys.modules[__name__], "build_fat16_esp_image", side_effect=lambda p, *a, **kw: p):
                with mock.patch.object(sys.modules[__name__], "run_qemu_case", side_effect=_make_fake_qemu()):
                    st, rep = verify_arch("x86_64", efi, 5.0, tmp, "ok1")
                    self.assertEqual(st, "passed", rep)
                with mock.patch.object(sys.modules[__name__], "run_qemu_case", side_effect=_make_fake_qemu(drop_enforce_marker="r3_refused=1")):
                    st, _ = verify_arch("x86_64", efi, 5.0, tmp, "bad1")
                    self.assertEqual(st, "failed")
                with mock.patch.object(sys.modules[__name__], "run_qemu_case", side_effect=_make_fake_qemu(ignore_ok=True)):
                    st, _ = verify_arch("x86_64", efi, 5.0, tmp, "bad2")
                    self.assertEqual(st, "failed")
                with mock.patch.object(sys.modules[__name__], "run_qemu_case", side_effect=_make_fake_qemu(default_leaks=True)):
                    st, _ = verify_arch("x86_64", efi, 5.0, tmp, "bad3")
                    self.assertEqual(st, "failed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="NUC.12 (fos-edx4x) live dual-arch QEMU audit-degraded verifier."
    )
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--arch", choices=("both", "x86_64", "aarch64"), default="both")
    parser.add_argument("--timeout", type=float, default=25.0)
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit tests")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(AuditDegradedUnitTests)
        res = unittest.TextTestRunner(verbosity=1).run(suite)
        return 0 if res.wasSuccessful() else 1

    if not (math.isfinite(args.timeout) and args.timeout > 0):
        parser.error("--timeout must be a positive finite number")

    arches = ("x86_64", "aarch64") if args.arch == "both" else (args.arch,)
    run_id = uuid.uuid4().hex[:8]
    scratch = safe_scratch_base() / f"nuc12-audit-{run_id}"
    scratch.mkdir(parents=True, exist_ok=True)

    efi_map = {"x86_64": args.x86_efi, "aarch64": args.arm_efi}
    arch_reports: dict[str, dict[str, object]] = {}
    statuses: list[str] = []
    for arch in arches:
        st, rep = verify_arch(arch, efi_map[arch], args.timeout, scratch, run_id)
        statuses.append(st)
        arch_reports[arch] = rep

    if "failed" in statuses:
        overall, rc = "failed", 1
    elif "did-not-run" in statuses:
        overall, rc = "did-not-run", 2
    else:
        overall, rc = "passed", 0
        shutil.rmtree(scratch, ignore_errors=True)

    print(
        json.dumps(
            {
                "bead": "fos-edx4x",
                "evidence_class": "Native",
                "run": f"nuc12-audit-{run_id}",
                "status": overall,
                "scratch": str(scratch) if scratch.exists() else None,
                "architectures": arch_reports,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return rc


if __name__ == "__main__":
    sys.exit(main())
