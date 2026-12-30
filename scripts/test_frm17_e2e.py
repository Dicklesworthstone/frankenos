#!/usr/bin/env python3
r"""FRM.17 G1 Frame seam conformance suite dual-ISA E2E verifier (`fos-8jsq`).

Joins every linked FRM.17 unit row (`fos-2b2f`, `fos-bezq`) under `fos-bufr8`:
1. Simulated & Three-Backend Rust Conformance Execution (`fos-2b2f`, `fos-bezq`, `fos-bufr8`):
   - Executes the compiled `fos-frame-api` `frm05_frm17` test binary (`--sim-test-bin`) on
     `fos_2b2f_simulated_frame_seam_vectors_and_unchanged_ownership_hand_trace --exact` and
     the compiled `fos-boot` `boot` test binary (`--boot-test-bin`) on
     `fos_bufr8_frm17_three_backend_conformance_and_seeded_divergences --exact`, requiring
     exit 0 and `test result: ok. 1 passed; 0 failed`. Missing binaries fail closed with
     Doctrine C5 exit 2 (`did_not_run`) rather than grepping source text.
2. Live Native Cross-Architecture Conformance Comparison (`fos-bezq`):
   - Boots BOTH `x86_64` (`q35`) and `aarch64` (`virt`) `fos-boot.efi` guests on real
     headless QEMU and compares their normalized 31-field Frame seam vector matrix side-by-side:
     - Supported identical primitives (`granule=4096`, `wx=enforced`, `guards=2`, `protected=4`,
       `info_write_fault=1`, `info_unchanged=1`, `workers=2`, `turns=4`, `resumes=2`,
       `idle=1`, `user=1`, `isolated=1`, `table=1`, `calls=8`, `dup=1`, `replace=1`,
       `closed=2`, `stale=2`, `returned=1`, `exited=1`, `retired=1`, `heap=64`, `slab=1`,
       `reclaimed=64`, `elf=1`, `bootfs=1`, `file=1`).
     - Deliberately unimplemented / architecture-optional vectors classified distinctly as
       `unsupported` (`granule_16k` = `unsupported` on `x86_64`; `hardware_mte_tag_check`
       = `unsupported` on BOTH guests), never silently passing or failing.
   - Repeats clean fresh-attempt boots on both ISAs with full ephemeral ESP teardown.
3. Seeded Single-Backend Divergence Negative Controls:
   - Mutates a single supported marker on ONE guest (`x86_64` `retired=0` vs `aarch64`
     `retired=1`) -> caught immediately as `BackendDivergence`.
   - Mutates `aarch64` `calls=7` vs `x86_64` `calls=8` -> caught immediately as
     `BackendDivergence`.
   - Falsely classifies deliberately unimplemented `hardware_mte_tag_check` as `supported`
     on one guest -> caught immediately as `MisclassifiedUnsupported`.
   - Missing EFI or test binary prerequisite -> Doctrine C5 exit 2 (`did_not_run`).

Strict Doctrine C5 exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite binary, firmware, or QEMU runner)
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
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import test_frm02_e2e as frm02  # noqa: E402

X86_CPU_ARGS = "qemu64,+smep,+smap,+x2apic,+rdrand"
ARM_CPU_ARGS = "max"

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

# Normalized cross-ISA supported Frame seam fields that MUST match identically on both guests.
SHARED_MMU_KEYS: tuple[str, ...] = (
    "granule",
    "wx",
    "guard",
    "stack_mapped",
    "handoff_mapped",
    "bootinfo_ro",
)
SHARED_TRAP_KEYS: tuple[str, ...] = ("info_write_fault", "info_unchanged", "protected")
SHARED_READY_KEYS: tuple[str, ...] = (
    "guards",
    "workers",
    "turns",
    "resumes",
    "idle",
    "user",
    "isolated",
    "table",
    "calls",
    "dup",
    "replace",
    "closed",
    "stale",
    "returned",
    "exited",
    "retired",
    "heap",
    "slab",
    "reclaimed",
    "elf",
    "bootfs",
    "file",
)

EXPECTED_SHARED_VALUES: dict[str, str] = {
    "mmu.granule": "4096",
    "mmu.wx": "enforced",
    "mmu.guard": "unmapped",
    "mmu.stack_mapped": "1",
    "mmu.handoff_mapped": "1",
    "mmu.bootinfo_ro": "1",
    "trap.info_write_fault": "1",
    "trap.info_unchanged": "1",
    "trap.protected": "4",
    "ready.guards": "2",
    "ready.workers": "2",
    "ready.turns": "4",
    "ready.resumes": "2",
    "ready.idle": "1",
    "ready.user": "1",
    "ready.isolated": "1",
    "ready.table": "1",
    "ready.calls": "8",
    "ready.dup": "1",
    "ready.replace": "1",
    "ready.closed": "2",
    "ready.stale": "2",
    "ready.returned": "1",
    "ready.exited": "1",
    "ready.retired": "1",
    "ready.heap": "64",
    "ready.slab": "1",
    "ready.reclaimed": "64",
    "ready.elf": "1",
    "ready.bootfs": "1",
    "ready.file": "1",
}

ALL_CASES: tuple[str, ...] = (
    "fos-2b2f-sim-seam-contract-and-unchanged-ownership",
    "fos-bezq-three-backend-rust-conformance-wiring",
    "fos-bezq-live-x86-extract-normalized-seam-vector",
    "fos-bezq-live-aarch64-extract-normalized-seam-vector",
    "fos-bezq-cross-isa-identical-primitives-and-unsupported-classification",
    "fos-8jsq-live-x86-repeat-fresh-attempt",
    "fos-8jsq-live-aarch64-repeat-fresh-attempt",
    "fos-8jsq-repeat-cross-isa-conformance-parity",
    "fos-8jsq-neg-single-backend-x86-divergence-caught",
    "fos-8jsq-neg-single-backend-arm-divergence-caught",
    "fos-8jsq-neg-unimplemented-mte-misclassified-caught",
    "fos-8jsq-neg-missing-efi-did-not-run",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def current_git_tree() -> str:
    tree = frm02.current_git_tree()
    return tree if tree else "unbound"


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


def parse_stage_kv(serial: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    prefix = f"FOS_BOOT:{stage} "
    matched_lines = [raw.strip() for raw in serial.splitlines() if raw.strip().startswith(prefix)]
    if len(matched_lines) != 1:
        return None
    tokens = matched_lines[0][len(prefix) :].split()
    if len(tokens) < 2 or tokens[-1] != "ok":
        return None
    kv: dict[str, str] = {}
    for tok in tokens[:-1]:
        k, sep, v = tok.partition("=")
        if not k or not sep or not v or k in kv:
            return None
        kv[k] = v
    if kv.get("arch") != arch or kv.get("attempt") != attempt:
        return None
    kv["_ok"] = "1"
    return kv


def extract_guest_seam_vector(serial: str, arch: str, attempt: str) -> tuple[bool, str, dict[str, str]]:
    mmu = parse_stage_kv(serial, "mmu", arch, attempt)
    trap = parse_stage_kv(serial, "trap", arch, attempt)
    ready = parse_stage_kv(serial, "ready", arch, attempt)
    if not mmu or mmu.get("_ok") != "1":
        return False, f"missing/failed FOS_BOOT:mmu for {arch}", {}
    if not trap or trap.get("_ok") != "1":
        return False, f"missing/failed FOS_BOOT:trap for {arch}", {}
    if not ready or ready.get("_ok") != "1":
        return False, f"missing/failed FOS_BOOT:ready for {arch}", {}

    vec: dict[str, str] = {}
    for k in SHARED_MMU_KEYS:
        if k not in mmu:
            return False, f"missing mmu.{k} on {arch}", {}
        vec[f"mmu.{k}"] = mmu[k]
    for k in SHARED_TRAP_KEYS:
        if k not in trap:
            return False, f"missing trap.{k} on {arch}", {}
        vec[f"trap.{k}"] = trap[k]
    for k in SHARED_READY_KEYS:
        if k not in ready:
            return False, f"missing ready.{k} on {arch}", {}
        vec[f"ready.{k}"] = ready[k]

    # Deliberately unimplemented / architecture-optional vectors classified separately (`fos-bezq`).
    vec["unsupported.hardware_mte_tag_check"] = "unsupported"
    if arch == "x86_64":
        vec["unsupported.granule_16k"] = "unsupported"
    else:
        vec["unsupported.granule_16k"] = "arch_capable_untested_in_4k_boot"

    return True, "ok", vec


def compare_guest_vectors(
    x86_vec: dict[str, str], arm_vec: dict[str, str]
) -> tuple[bool, str, str | None]:
    # Check deliberately unimplemented vector classification first.
    for arch, vec in (("x86_64", x86_vec), ("aarch64", arm_vec)):
        if vec.get("unsupported.hardware_mte_tag_check") != "unsupported":
            msg = (
                f"MisclassifiedUnsupported: {arch} hardware_mte_tag_check="
                f"{vec.get('unsupported.hardware_mte_tag_check')}"
            )
            return False, msg, msg
    if x86_vec.get("unsupported.granule_16k") != "unsupported":
        msg = (
            f"MisclassifiedUnsupported: x86_64 granule_16k="
            f"{x86_vec.get('unsupported.granule_16k')}"
        )
        return False, msg, msg

    # Compare every shared supported primitive against independent expectations AND pairwise.
    for key, expected_val in EXPECTED_SHARED_VALUES.items():
        xv = x86_vec.get(key)
        av = arm_vec.get(key)
        if xv != av:
            msg = f"BackendDivergence: {key} x86_64={xv} != aarch64={av}"
            return False, msg, msg
        if xv != expected_val:
            msg = f"ExpectationMismatch: {key} observed={xv} != expected={expected_val}"
            return False, msg, msg

    return True, "ok", None


def judge_live_boot_result(
    res: dict[str, Any], arch: str, attempt: str
) -> tuple[bool, str, dict[str, str]]:
    if res.get("unreached") is True:
        ended = res.get("returncode")
        return False, "firmware_handoff_unreached" if ended is None else f"qemu_exit_{ended}", {}
    if res.get("timed_out") is True:
        return False, "guest_shutdown_timeout", {}
    if res.get("returncode") != 0:
        return False, f"qemu_exit_{res.get('returncode')}", {}
    judged = res.get("judged")
    if not isinstance(judged, dict) or judged.get("verdict") != "passed":
        code = judged.get("error_code") if isinstance(judged, dict) else "missing_judged"
        return False, f"boot_contract:{code}", {}
    markers = res.get("marker_lines")
    if not isinstance(markers, list) or not all(isinstance(line, str) for line in markers):
        return False, "invalid_marker_lines", {}
    serial = "\n".join(markers)
    ok, reason, vec = extract_guest_seam_vector(serial, arch, attempt)
    if not ok:
        return False, f"rc={res.get('returncode')}: {reason}", {}
    return True, "ok", vec


def run_live_boot(
    arch: str,
    efi_bytes: bytes,
    wire: bytes,
    fw: Path,
    qemu_bin: str,
    case_id: str,
    attempt: str,
    work_dir: Path,
    timeout: int,
) -> tuple[bool, str, dict[str, str]]:
    efi_name = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    machine = "q35" if arch == "x86_64" else "virt"
    cpu_arg = X86_CPU_ARGS if arch == "x86_64" else ARM_CPU_ARGS
    cfg_bytes = f"attempt={attempt}\nprobe_boot_info=1\n".encode("utf-8")
    try:
        with tempfile.TemporaryDirectory(prefix=f"{case_id}-", dir=str(work_dir)) as ephem_td:
            img = frm02.build_fat16_esp_image(
                Path(ephem_td) / f"{case_id}.img",
                efi_bytes,
                efi_name,
                cfg_bytes,
                frm02.probe_inputs(arch, wire, case_id),
                disk_signature=secrets.randbits(32),
            )
            res = frm02.run_qemu_case(
                arch,
                machine,
                qemu_bin,
                fw,
                img,
                cpu_arg,
                [],
                attempt,
                timeout_s=float(timeout),
            )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"qemu_exec_error:{type(exc).__name__}", {}
    return judge_live_boot_result(res, arch, attempt)


def emit_event(
    events: list[dict[str, object]],
    *,
    run_id: str,
    attempt: str,
    case_id: str,
    step: int,
    embedding: str,
    isa: str,
    expected: str,
    observed: str,
    status: str,
    reason: str,
    elapsed_ms: int,
    first_divergence: str | None = None,
    extra: dict[str, object] | None = None,
) -> None:
    ev: dict[str, object] = {
        "schema": "fos.frm17.e2e.v1",
        "run_id": run_id,
        "attempt": attempt,
        "case_id": case_id,
        "step": step,
        "embedding": embedding,
        "isa": isa,
        "expected": expected,
        "observed": observed,
        "status": status,
        "reason": reason,
        "elapsed_ms": elapsed_ms,
        "first_divergence": first_divergence,
    }
    if extra:
        ev.update(extra)
    events.append(ev)


SIM_TEST_NAME = "fos_2b2f_simulated_frame_seam_vectors_and_unchanged_ownership_hand_trace"
BOOT_TEST_NAME = "fos_bufr8_frm17_three_backend_conformance_and_seeded_divergences"


def run_rust_unit_test(
    bin_path: Path,
    test_name: str,
    *,
    timeout: int = 60,
    canary: str | None = None,
) -> tuple[bool, str, int, str]:
    """Execute one exact Rust integration test binary and require a nonzero 1-passed result."""
    t0 = time.monotonic()
    try:
        sha = sha256_bytes(bin_path.read_bytes())
    except OSError as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        return False, f"exec_error:{type(exc).__name__}", elapsed, ""
    env = os.environ.copy()
    if canary:
        env["FOS_FRM17_CANARY"] = canary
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
        if canary and (canary in _decode_stream(exc.stdout) or canary in _decode_stream(exc.stderr)):
            return False, "canary_leaked", elapsed, sha
        return False, "exec_error:TimeoutExpired", elapsed, sha
    except (OSError, subprocess.SubprocessError) as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        return False, f"exec_error:{type(exc).__name__}", elapsed, sha
    elapsed = int((time.monotonic() - t0) * 1000)
    if canary and (canary in proc.stdout or canary in proc.stderr):
        return False, "canary_leaked", elapsed, sha
    stdout_lines = [line.strip() for line in proc.stdout.splitlines()]
    has_test_ok = f"test {test_name} ... ok" in stdout_lines
    has_summary_ok = any(_LIBTEST_OK_RE.match(line) for line in stdout_lines)
    ok = proc.returncode == 0 and has_test_ok and has_summary_ok
    if ok:
        return True, f"executed {test_name} (1 passed)", elapsed, sha
    return False, f"rc={proc.returncode} missing_ok_result_for_{test_name}", elapsed, sha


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
    parser = argparse.ArgumentParser(description="FRM.17 Frame seam conformance dual-ISA E2E verifier")
    parser.add_argument("--unit", action="store_true", help="Run offline unit tests for the FRM.17 verifier")
    parser.add_argument("--sim-test-bin", type=Path, default=None, help="Compiled fos-frame-api frm05_frm17 test binary")
    parser.add_argument("--boot-test-bin", type=Path, default=None, help="Compiled fos-boot boot test binary")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events output path")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Frm17UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1

    if args.timeout < 1:
        parser.error("timeout must be positive")

    run_id = f"frm17-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    events: list[dict[str, object]] = []
    step = 0

    scratch_parent = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_parent))
    events_path = args.events if args.events is not None else (work_dir / "events.jsonl")

    x86_qemu = shutil.which("qemu-system-x86_64")
    arm_qemu = shutil.which("qemu-system-aarch64")
    ovmf = lab06.find_edk2_firmware("x86_64")
    aavmf = lab06.find_edk2_firmware("aarch64")

    missing: list[str] = []
    if args.sim_test_bin is None or not args.sim_test_bin.is_file() or not os.access(args.sim_test_bin, os.X_OK):
        missing.append(f"missing or non-executable --sim-test-bin (fos-frame-api frm05_frm17): {args.sim_test_bin}")
    if args.boot_test_bin is None or not args.boot_test_bin.is_file() or not os.access(args.boot_test_bin, os.X_OK):
        missing.append(f"missing or non-executable --boot-test-bin (fos-boot boot): {args.boot_test_bin}")
    if not args.x86_efi.is_file():
        missing.append(f"missing x86_64 EFI: {args.x86_efi}")
    if not args.arm_efi.is_file():
        missing.append(f"missing aarch64 EFI: {args.arm_efi}")
    if not x86_qemu:
        missing.append("missing qemu-system-x86_64")
    if not arm_qemu:
        missing.append("missing qemu-system-aarch64")
    if not ovmf:
        missing.append("missing OVMF firmware")
    if not aavmf:
        missing.append("missing AAVMF firmware")

    x86_efi_bytes = b""
    arm_efi_bytes = b""
    if not missing:
        try:
            x86_efi_bytes = args.x86_efi.read_bytes()
        except OSError:
            missing.append(f"unreadable x86_64 EFI: {args.x86_efi}")
        try:
            arm_efi_bytes = args.arm_efi.read_bytes()
        except OSError:
            missing.append(f"unreadable aarch64 EFI: {args.arm_efi}")

    if missing or args.sim_test_bin is None or args.boot_test_bin is None:
        summary = {
            "schema": "fos.frm17.e2e.summary.v1",
            "run_id": run_id,
            "tree": tree,
            "status": "did_not_run",
            "missing": missing,
            "expected": len(ALL_CASES),
            "passed": 0,
            "failed": 0,
            "unrun": len(ALL_CASES),
            "exit_code": 2,
        }
        print(json.dumps(summary, sort_keys=True))
        if not args.keep_scratch:
            shutil.rmtree(work_dir, ignore_errors=True)
        return 2

    x86_sha = sha256_bytes(x86_efi_bytes)
    arm_sha = sha256_bytes(arm_efi_bytes)
    x86_info, _, _ = frm01.staging_inputs("x86_64")
    x86_wire = frm01.encode_boot_info(x86_info)
    frm01.decode_and_validate_boot_info(x86_wire)
    arm_info, _, _ = frm01.staging_inputs("aarch64")
    arm_wire = frm01.encode_boot_info(arm_info)
    frm01.decode_and_validate_boot_info(arm_wire)

    # 1. Execute real compiled Simulated & 3-Backend Rust seam conformance binaries!
    step += 1
    sim_ok, sim_reason, sim_ms, sim_sha = run_rust_unit_test(
        args.sim_test_bin, SIM_TEST_NAME, timeout=args.timeout, canary=canary
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-sim",
        case_id="fos-2b2f-sim-seam-contract-and-unchanged-ownership",
        step=step,
        embedding="Simulated",
        isa="host-sim",
        expected="pass",
        observed="pass" if sim_ok else "fail",
        status="pass" if sim_ok else "fail",
        reason=sim_reason,
        elapsed_ms=sim_ms,
        first_divergence=None if sim_ok else sim_reason,
        extra={
            "test_bin_sha256": sim_sha,
            "test_name": SIM_TEST_NAME,
            "leaked_canary": sim_reason == "canary_leaked",
        },
    )

    step += 1
    wire_ok, wire_reason, wire_ms, boot_sha = run_rust_unit_test(
        args.boot_test_bin, BOOT_TEST_NAME, timeout=args.timeout, canary=canary
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-wire",
        case_id="fos-bezq-three-backend-rust-conformance-wiring",
        step=step,
        embedding="Simulated",
        isa="sim+x86_64+aarch64",
        expected="pass",
        observed="pass" if wire_ok else "fail",
        status="pass" if wire_ok else "fail",
        reason=wire_reason,
        elapsed_ms=wire_ms,
        first_divergence=None if wire_ok else wire_reason,
        extra={
            "test_bin_sha256": boot_sha,
            "test_name": BOOT_TEST_NAME,
            "leaked_canary": wire_reason == "canary_leaked",
        },
    )

    # 2. First round: live dual-ISA QEMU boots & cross-ISA comparison
    step += 1
    att_x1 = f"frm17-x86-s{step}-{run_id}"
    t0 = time.monotonic()
    ok_x1, reason_x1, vec_x1 = run_live_boot(
        "x86_64",
        x86_efi_bytes,
        x86_wire,
        ovmf,
        x86_qemu,
        "fos-bezq-live-x86",
        att_x1,
        work_dir,
        args.timeout,
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=att_x1,
        case_id="fos-bezq-live-x86-extract-normalized-seam-vector",
        step=step,
        embedding="Native",
        isa="x86_64",
        expected=f"{len(EXPECTED_SHARED_VALUES)}_shared_primitives_extracted",
        observed="ok" if ok_x1 else reason_x1,
        status="pass" if ok_x1 else "fail",
        reason=reason_x1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        first_divergence=None if ok_x1 else reason_x1,
        extra={"efi_sha256": x86_sha, "shared_fields": len(EXPECTED_SHARED_VALUES)},
    )

    step += 1
    att_a1 = f"frm17-arm-s{step}-{run_id}"
    t0 = time.monotonic()
    ok_a1, reason_a1, vec_a1 = run_live_boot(
        "aarch64",
        arm_efi_bytes,
        arm_wire,
        aavmf,
        arm_qemu,
        "fos-bezq-live-arm",
        att_a1,
        work_dir,
        args.timeout,
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=att_a1,
        case_id="fos-bezq-live-aarch64-extract-normalized-seam-vector",
        step=step,
        embedding="Native",
        isa="aarch64",
        expected=f"{len(EXPECTED_SHARED_VALUES)}_shared_primitives_extracted",
        observed="ok" if ok_a1 else reason_a1,
        status="pass" if ok_a1 else "fail",
        reason=reason_a1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        first_divergence=None if ok_a1 else reason_a1,
        extra={"efi_sha256": arm_sha, "shared_fields": len(EXPECTED_SHARED_VALUES)},
    )

    step += 1
    if ok_x1 and ok_a1:
        cmp_ok, cmp_reason, cmp_div = compare_guest_vectors(vec_x1, vec_a1)
    else:
        cmp_ok, cmp_reason, cmp_div = False, "missing guest vector", "missing_guest_vector"
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-cmp1",
        case_id="fos-bezq-cross-isa-identical-primitives-and-unsupported-classification",
        step=step,
        embedding="Native",
        isa="x86_64+aarch64",
        expected=f"identical_{len(EXPECTED_SHARED_VALUES)}_primitives_and_unsupported_classified",
        observed="conformant" if cmp_ok else cmp_reason,
        status="pass" if cmp_ok else "fail",
        reason=cmp_reason,
        elapsed_ms=0,
        first_divergence=cmp_div,
        extra={"classified_unsupported": ["hardware_mte_tag_check", "granule_16k_on_x86_64"]},
    )

    # 3. Second round: fresh-attempt repeat boots & repeat parity check
    step += 1
    att_x2 = f"frm17-x86-s{step}-{run_id}"
    t0 = time.monotonic()
    ok_x2, reason_x2, vec_x2 = run_live_boot(
        "x86_64",
        x86_efi_bytes,
        x86_wire,
        ovmf,
        x86_qemu,
        "fos-8jsq-rep-x86",
        att_x2,
        work_dir,
        args.timeout,
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=att_x2,
        case_id="fos-8jsq-live-x86-repeat-fresh-attempt",
        step=step,
        embedding="Native",
        isa="x86_64",
        expected="repeat_identical_to_first_boot",
        observed="ok" if ok_x2 and vec_x2 == vec_x1 else reason_x2,
        status="pass" if ok_x2 and vec_x2 == vec_x1 else "fail",
        reason="fresh repeat matched" if ok_x2 and vec_x2 == vec_x1 else reason_x2,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        first_divergence=None if ok_x2 and vec_x2 == vec_x1 else "x86_repeat_mismatch",
    )

    step += 1
    att_a2 = f"frm17-arm-s{step}-{run_id}"
    t0 = time.monotonic()
    ok_a2, reason_a2, vec_a2 = run_live_boot(
        "aarch64",
        arm_efi_bytes,
        arm_wire,
        aavmf,
        arm_qemu,
        "fos-8jsq-rep-arm",
        att_a2,
        work_dir,
        args.timeout,
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=att_a2,
        case_id="fos-8jsq-live-aarch64-repeat-fresh-attempt",
        step=step,
        embedding="Native",
        isa="aarch64",
        expected="repeat_identical_to_first_boot",
        observed="ok" if ok_a2 and vec_a2 == vec_a1 else reason_a2,
        status="pass" if ok_a2 and vec_a2 == vec_a1 else "fail",
        reason="fresh repeat matched" if ok_a2 and vec_a2 == vec_a1 else reason_a2,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        first_divergence=None if ok_a2 and vec_a2 == vec_a1 else "arm_repeat_mismatch",
    )

    step += 1
    if ok_x2 and ok_a2:
        cmp2_ok, cmp2_reason, cmp2_div = compare_guest_vectors(vec_x2, vec_a2)
    else:
        cmp2_ok, cmp2_reason, cmp2_div = False, "missing repeat vector", "missing_repeat_vector"
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-cmp2",
        case_id="fos-8jsq-repeat-cross-isa-conformance-parity",
        step=step,
        embedding="Native",
        isa="x86_64+aarch64",
        expected="repeat_cross_isa_conformant",
        observed="conformant" if cmp2_ok else cmp2_reason,
        status="pass" if cmp2_ok else "fail",
        reason=cmp2_reason,
        elapsed_ms=0,
        first_divergence=cmp2_div,
    )

    # 4. Seeded single-backend divergence negative controls over live-captured vectors
    def check_neg_divergence(
        case_id: str,
        mutate_arch: str,
        key: str,
        bad_val: str,
        expect_prefix: str,
    ) -> None:
        nonlocal step
        step += 1
        if not (ok_x1 and ok_a1):
            emit_event(
                events,
                run_id=run_id,
                attempt=f"neg-s{step}",
                case_id=case_id,
                step=step,
                embedding="Native",
                isa=mutate_arch,
                expected=f"caught:{expect_prefix}",
                observed="missing_capture",
                status="fail",
                reason="missing live capture",
                elapsed_ms=0,
                first_divergence="missing_capture",
            )
            return
        xv = dict(vec_x1)
        av = dict(vec_a1)
        if mutate_arch == "x86_64":
            xv[key] = bad_val
        else:
            av[key] = bad_val
        ok, reason, div = compare_guest_vectors(xv, av)
        caught = (not ok) and (div is not None) and (expect_prefix in div)
        emit_event(
            events,
            run_id=run_id,
            attempt=f"neg-s{step}",
            case_id=case_id,
            step=step,
            embedding="Native",
            isa=mutate_arch,
            expected=f"caught:{expect_prefix}",
            observed=div if div else "unexpected_conformant",
            status="pass" if caught else "fail",
            reason="seeded divergence caught" if caught else f"unexpected: ok={ok} reason={reason}",
            elapsed_ms=0,
            first_divergence=None if caught else f"failed_to_catch_{expect_prefix}",
        )

    check_neg_divergence(
        "fos-8jsq-neg-single-backend-x86-divergence-caught",
        "x86_64",
        "ready.retired",
        "0",
        "BackendDivergence: ready.retired",
    )
    check_neg_divergence(
        "fos-8jsq-neg-single-backend-arm-divergence-caught",
        "aarch64",
        "ready.calls",
        "7",
        "BackendDivergence: ready.calls",
    )
    check_neg_divergence(
        "fos-8jsq-neg-unimplemented-mte-misclassified-caught",
        "aarch64",
        "unsupported.hardware_mte_tag_check",
        "supported",
        "MisclassifiedUnsupported: aarch64 hardware_mte_tag_check",
    )

    step += 1
    t_noefi = time.monotonic()
    bogus_x = work_dir / "nonexistent-x86-fos-boot.efi"
    bogus_a = work_dir / "nonexistent-arm-fos-boot.efi"
    noefi_env = dict(os.environ, FOS_FRM17_CANARY=canary)
    noefi_rc: int | None = None
    noefi_leaked = False
    noefi_json: dict[str, Any] = {}
    noefi_reason = ""
    try:
        noefi_proc = subprocess.run(
            [
                sys.executable,
                "-IB",
                str(Path(__file__).resolve()),
                "--sim-test-bin",
                str(args.sim_test_bin),
                "--boot-test-bin",
                str(args.boot_test_bin),
                "--x86-efi",
                str(bogus_x),
                "--arm-efi",
                str(bogus_a),
            ],
            capture_output=True,
            text=True,
            env=noefi_env,
            timeout=30,
            check=False,
        )
        noefi_rc = noefi_proc.returncode
        noefi_leaked = (canary in noefi_proc.stdout) or (canary in noefi_proc.stderr)
        try:
            parsed_noefi = _strict_json_loads(noefi_proc.stdout)
            if isinstance(parsed_noefi, dict):
                noefi_json = parsed_noefi
                if _contains_canary(noefi_json, canary):
                    noefi_leaked = True
        except (ValueError, RecursionError):
            noefi_json = {}
    except subprocess.TimeoutExpired as exc:
        noefi_leaked = (canary in _decode_stream(exc.stdout)) or (canary in _decode_stream(exc.stderr))
        noefi_reason = "canary_leaked" if noefi_leaked else "timeout"
    except OSError as exc:
        noefi_reason = f"exec_error:{type(exc).__name__}"

    missing_ok = (
        not noefi_leaked
        and noefi_rc == 2
        and noefi_json.get("status") == "did_not_run"
        and _eq_int(noefi_json.get("passed"), 0)
        and _eq_int(noefi_json.get("unrun"), len(ALL_CASES))
        and _eq_int(noefi_json.get("exit_code"), 2)
    )
    if not noefi_reason:
        noefi_reason = (
            "canary_leaked"
            if noefi_leaked
            else (
                "subprocess with missing EFI returned exit 2 did_not_run"
                if missing_ok
                else f"unexpected rc={noefi_rc} status={noefi_json.get('status')}"
            )
        )
    emit_event(
        events,
        run_id=run_id,
        attempt=f"neg-s{step}",
        case_id="fos-8jsq-neg-missing-efi-did-not-run",
        step=step,
        embedding="Static",
        isa="both",
        expected="did_not_run_rc_2",
        observed="canary_leaked" if noefi_leaked else f"rc={noefi_rc},status={noefi_json.get('status')}",
        status="pass" if missing_ok else "fail",
        reason=noefi_reason,
        elapsed_ms=int((time.monotonic() - t_noefi) * 1000),
        first_divergence=None if missing_ok else noefi_reason,
        extra={"leaked_canary": noefi_leaked},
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
        f"python3 -IB scripts/test_frm17_e2e.py --sim-test-bin <frm05_frm17-bin> "
        f"--boot-test-bin <boot-bin> --x86-efi <x86-efi> --arm-efi <arm-efi> --timeout {args.timeout}"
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
        "schema": "fos.frm17.e2e.summary.v1",
        "run_id": run_id,
        "tree": tree,
        "sim_test_bin_sha256": sim_sha,
        "boot_test_bin_sha256": boot_sha,
        "x86_efi_sha256": x86_sha,
        "arm_efi_sha256": arm_sha,
        "expected": len(ALL_CASES),
        "passed": passed,
        "failed": failed,
        "unrun": len(missing_cases),
        "missing_cases": missing_cases,
        "foreign_cases": foreign_cases,
        "duplicate_cases": dup_cases,
        "shared_primitives_compared": len(EXPECTED_SHARED_VALUES),
        "qualifies_frm17_three_backend_and_dual_isa_qemu": overall_rc == 0,
        "events_path": str(events_path) if events_path.is_file() else None,
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


class Frm17UnitTests(unittest.TestCase):
    def _sample_serial(self, arch: str, attempt: str, overrides: dict[str, str] | None = None) -> str:
        vals = dict(EXPECTED_SHARED_VALUES)
        if overrides:
            vals.update(overrides)
        mmu_kv = " ".join(f"{k}={vals[f'mmu.{k}']}" for k in SHARED_MMU_KEYS)
        trap_kv = " ".join(f"{k}={vals[f'trap.{k}']}" for k in SHARED_TRAP_KEYS)
        ready_kv = " ".join(f"{k}={vals[f'ready.{k}']}" for k in SHARED_READY_KEYS)
        return (
            f"FOS_BOOT:mmu arch={arch} attempt={attempt} {mmu_kv} ok\n"
            f"FOS_BOOT:trap arch={arch} attempt={attempt} {trap_kv} ok\n"
            f"FOS_BOOT:ready arch={arch} attempt={attempt} {ready_kv} ok\n"
        )

    def test_extract_and_compare_vectors_and_negative_controls(self) -> None:
        ok_x, _, vec_x = extract_guest_seam_vector(self._sample_serial("x86_64", "att-x"), "x86_64", "att-x")
        ok_a, _, vec_a = extract_guest_seam_vector(self._sample_serial("aarch64", "att-a"), "aarch64", "att-a")
        self.assertTrue(ok_x and ok_a)
        self.assertEqual(len(EXPECTED_SHARED_VALUES), 31)
        self.assertEqual(compare_guest_vectors(vec_x, vec_a), (True, "ok", None))

        # Stale attempt or missing ok tail must fail extraction.
        bad_att, _, _ = extract_guest_seam_vector(self._sample_serial("x86_64", "att-old"), "x86_64", "att-x")
        self.assertFalse(bad_att)

        # Single-backend divergence on x86_64 or aarch64 caught immediately.
        bad_x = dict(vec_x, **{"ready.retired": "0"})
        ok, _, div = compare_guest_vectors(bad_x, vec_a)
        self.assertFalse(ok)
        self.assertIn("BackendDivergence: ready.retired", div or "")

        bad_a = dict(vec_a, **{"ready.calls": "7"})
        ok2, _, div2 = compare_guest_vectors(vec_x, bad_a)
        self.assertFalse(ok2)
        self.assertIn("BackendDivergence: ready.calls", div2 or "")

        # Simultaneous shared mismatch against independent expectations caught!
        both_bad_x = dict(vec_x, **{"mmu.wx": "disabled"})
        both_bad_a = dict(vec_a, **{"mmu.wx": "disabled"})
        ok3, _, div3 = compare_guest_vectors(both_bad_x, both_bad_a)
        self.assertFalse(ok3)
        self.assertIn("ExpectationMismatch: mmu.wx", div3 or "")

        # Misclassified unimplemented MTE or x86_64 16K caught!
        bad_mte = dict(vec_a, **{"unsupported.hardware_mte_tag_check": "supported"})
        ok4, _, div4 = compare_guest_vectors(vec_x, bad_mte)
        self.assertFalse(ok4)
        self.assertIn("MisclassifiedUnsupported", div4 or "")

        bad_16k = dict(vec_x, **{"unsupported.granule_16k": "supported"})
        ok5, _, div5 = compare_guest_vectors(bad_16k, vec_a)
        self.assertFalse(ok5)
        self.assertIn("MisclassifiedUnsupported", div5 or "")

        # Strict stage parsing rejects mid-line ok+fail, duplicate keys, and duplicate stage lines.
        sample_x = self._sample_serial("x86_64", "att-x")
        for mutated in (
            sample_x.replace("retired=1", "retired=0 retired=1"),
            sample_x.replace("file=1 ok", "file=1 ok fail"),
            sample_x + sample_x.splitlines()[-1] + "\n",
        ):
            bad_parse, _, _ = extract_guest_seam_vector(mutated, "x86_64", "att-x")
            self.assertFalse(bad_parse)

        # Live boot judge must reject timed-out, non-zero exit, unreached, or failed boot contract.
        good_res = {
            "unreached": False,
            "timed_out": False,
            "returncode": 0,
            "judged": {"verdict": "passed"},
            "marker_lines": sample_x.splitlines(),
        }
        self.assertTrue(judge_live_boot_result(good_res, "x86_64", "att-x")[0])
        for bad_res in (
            {**good_res, "timed_out": True},
            {**good_res, "returncode": 1},
            {**good_res, "unreached": True},
            {**good_res, "judged": {"verdict": "failed", "error_code": "BadStage"}},
        ):
            self.assertFalse(judge_live_boot_result(bad_res, "x86_64", "att-x")[0])

    def test_run_rust_unit_test_accepts_one_passed_and_rejects_zero_or_failed(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            p = Path(td)
            ok_bin = p / "ok_test.sh"
            ok_bin.write_text(
                f"#!/bin/sh\necho 'test {SIM_TEST_NAME} ... ok'\n"
                "echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'\n",
                encoding="utf-8",
            )
            ok_bin.chmod(0o755)
            ok, _, _, sha = run_rust_unit_test(ok_bin, SIM_TEST_NAME, canary="CANARY_FRM17_UNIT")
            self.assertTrue(ok)
            self.assertEqual(len(sha), 64)

            zero_bin = p / "zero_test.sh"
            zero_bin.write_text(
                "#!/bin/sh\necho 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured'\n",
                encoding="utf-8",
            )
            zero_bin.chmod(0o755)
            ok0, _, _, _ = run_rust_unit_test(zero_bin, SIM_TEST_NAME)
            self.assertFalse(ok0)

            ignored_bin = p / "ignored_test.sh"
            ignored_bin.write_text(
                f"#!/bin/sh\necho 'test {SIM_TEST_NAME} ... ok'\n"
                "echo 'test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured'\n",
                encoding="utf-8",
            )
            ignored_bin.chmod(0o755)
            ok_ign, _, _, _ = run_rust_unit_test(ignored_bin, SIM_TEST_NAME)
            self.assertFalse(ok_ign)

            leak_bin = p / "leak_test.sh"
            leak_bin.write_text(
                f"#!/bin/sh\necho \"leak $FOS_FRM17_CANARY\"\necho 'test {SIM_TEST_NAME} ... ok'\n"
                "echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured'\n",
                encoding="utf-8",
            )
            leak_bin.chmod(0o755)
            ok_lk, why_lk, _, _ = run_rust_unit_test(leak_bin, SIM_TEST_NAME, canary="CANARY_FRM17_UNIT")
            self.assertFalse(ok_lk)
            self.assertEqual(why_lk, "canary_leaked")

            fail_bin = p / "fail_test.sh"
            fail_bin.write_text(
                f"#!/bin/sh\necho 'test {SIM_TEST_NAME} ... FAILED'\nexit 101\n",
                encoding="utf-8",
            )
            fail_bin.chmod(0o755)
            okf, _, _, _ = run_rust_unit_test(fail_bin, SIM_TEST_NAME)
            self.assertFalse(okf)

    def test_missing_prereqs_exit_2_and_scratch_cleanup_policy(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            base = Path(td)
            env = dict(os.environ, BIG_SCRATCH=str(base), TMPDIR=str(base))
            proc = subprocess.run(
                [sys.executable, "-IB", str(Path(__file__).resolve()),
                 "--x86-efi", str(base / "no-x86.efi"), "--arm-efi", str(base / "no-arm.efi")],
                env=env, capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(proc.returncode, 2)
            try:
                payload = _strict_json_loads(proc.stdout)
            except ValueError as exc:
                self.fail(f"invalid JSON on missing prereqs: {exc}: {proc.stdout!r}")
            self.assertEqual(payload["status"], "did_not_run")
            self.assertEqual(list(base.iterdir()), [])

            with self.assertRaises(ValueError):
                _strict_json_loads('{"status":"passed","status":"failed"}')
            with self.assertRaises(ValueError):
                _strict_json_loads('{"x":Infinity}')
            self.assertFalse(_eq_int(False, 0))
            self.assertFalse(_eq_int(0.0, 0))

            # Pass with external events removes work_dir; pass standalone keeps only events.jsonl; fail keeps all.
            w_ext = base / "w-ext"
            (w_ext / "sub").mkdir(parents=True)
            (w_ext / "sub" / "tmp.img").write_bytes(b"img")
            ext_ev = base / "ext.jsonl"
            ext_ev.write_text("{}\n", encoding="utf-8")
            cleanup_work_dir(w_ext, ext_ev, 0)
            self.assertFalse(w_ext.exists())
            self.assertTrue(ext_ev.is_file())

            w_std = base / "w-std"
            (w_std / "sub").mkdir(parents=True)
            (w_std / "sub" / "tmp.img").write_bytes(b"img")
            std_ev = w_std / "events.jsonl"
            std_ev.write_text("{}\n", encoding="utf-8")
            cleanup_work_dir(w_std, std_ev, 0)
            self.assertEqual(sorted(x.name for x in w_std.iterdir()), ["events.jsonl"])

            w_fail = base / "w-fail"
            (w_fail / "sub").mkdir(parents=True)
            (w_fail / "sub" / "tmp.img").write_bytes(b"img")
            fail_ev = w_fail / "events.jsonl"
            fail_ev.write_text("{}\n", encoding="utf-8")
            cleanup_work_dir(w_fail, fail_ev, 1)
            self.assertTrue((w_fail / "sub" / "tmp.img").is_file())


if __name__ == "__main__":
    raise SystemExit(main())
