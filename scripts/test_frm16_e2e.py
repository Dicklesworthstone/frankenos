#!/usr/bin/env python3
r"""FRM.16 G1 component context retirement & user unwinding dual-ISA E2E verifier (`fos-yo9a`).

Joins every linked FRM.16 unit row (`fos-3ujm`, `fos-c288`) under `fos-odegf`:
1. Unit tests, simulated CPU schedules and static checks:
   - `fos-3ujm`: component stack-pivot interruption at every ownership-change phase,
     allocation-free exactly-once hold retirement, retired-stack return refusal, and
     referenced-stack reuse refusal (`crates/frame/fos-frame-api/src/unwind.rs`).
   - `fos-c288`: separate user-only bounded unwind-table parser & walker stopping cleanly
     at `ProtectedBoundary` with exact destructor counts, corrupt-table refusal, double-panic
     abort, and privileged-unwind prohibition.
   - Zero kernel unwind dependency audit: verifies `fos-boot` Cargo manifest/lockfile
     contains zero dependency on privileged unwinding crates (`gimli`, `unwinding`, `unwind`).
2. Live Native dual-ISA QEMU boots (`x86_64` q35 + `aarch64` virt):
   - Requires nine ordered component crossings after trap initialization and before
     the timer, including a nested caller and faults on guarded and private memory.
   - Verifies independent unmapped guard stacks (`guard=unmapped`, `guards=2`,
     `stack_mapped=1`) and clean isolated userspace context retirement (`user=1`,
     `isolated=1`, `table=1`, `retired=1`, `idle=1`) across fresh-attempt repeats with
     independently constructed ESP images retained beside the evidence.
3. Live-captured negative controls & subprocess exit-2 check:
   - Unretired user context (`retired=0`), missing guard stack (`guards=1`), non-idle
     terminal scheduler (`idle=0`), and missing-EFI subprocess exit 2 (`did_not_run`).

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
import tomllib
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import frame_evidence  # noqa: E402
import test_frm02_e2e as frm02  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

X86_CPU_ARGS = "qemu64,+smep,+smap,+x2apic,+rdrand"
ARM_CPU_ARGS = "max"

PIVOT_TESTS = (
    "fos_3ujm_interrupt_stack_pivot_at_every_ownership_change",
    "fos_3ujm_retirement_fences_new_pins_and_preserves_failed_return",
    "fos_3ujm_only_the_owner_can_activate_a_stack",
    "fos_3ujm_partial_holds_cannot_be_recorded_twice",
    "fos_3ujm_nested_faults_preserve_other_owners_and_deferred_stops",
)
UNWIND_TESTS = (
    "fos_c288_user_unwind_stops_at_protected_boundary_and_rejects_corrupt_tables",
)
LAB_TESTS = (
    "fos_3ujm_component_retirement_across_two_lab_cpus",
    "fos_3ujm_restricted_crossings_refuse_wrong_returns",
    "fos_3ujm_translation_and_fault_receipts_are_bound_to_actual_state",
)
COMPONENT_CASES = frame_evidence.COMPONENT_CASES
COMPONENT_PREFIX = frame_evidence.COMPONENT_PREFIX

ALL_CASES: tuple[str, ...] = (
    "fos-3ujm-sim-pivot-interruption-and-retired-stack-guard",
    "fos-c288-sim-user-unwind-protected-boundary-and-corrupt-table",
    "fos-3ujm-lab-two-cpu-retirement-and-restricted-crossings",
    "fos-yo9a-static-zero-kernel-unwind-dependency",
    "fos-3ujm-x86_64-loader-stack-bound",
    "fos-3ujm-aarch64-loader-stack-bound",
    "fos-yo9a-x86-live-guard-stacks-and-user-retirement",
    "fos-yo9a-aarch64-live-guard-stacks-and-user-retirement",
    "fos-yo9a-x86-repeat-fresh-attempt",
    "fos-yo9a-aarch64-repeat-fresh-attempt",
    "fos-yo9a-neg-unretired-user-context-detected",
    "fos-yo9a-neg-missing-guard-stack-detected",
    "fos-yo9a-neg-non-idle-scheduler-detected",
    "fos-3ujm-neg-x86-component-controls",
    "fos-3ujm-neg-aarch64-component-controls",
    "fos-yo9a-neg-missing-efi-did-not-run",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def loader_stack(arch: str, image: bytes) -> tuple[bool, str]:
    """Judge the very bytes sent to the guest. Keep addresses out of event logs."""
    measure = {"aarch64": frame_evidence.stack_depth, "x86_64": frame_evidence.stack_depth_x86}[arch]
    try:
        depth, _ = measure(image)
    except ValueError as exc:
        if "stack adjustment" in str(exc):
            return False, "unbounded_stack_adjustment"
        return False, "unmeasurable_loader_stack"
    return 0 < depth <= frame_evidence.STACK_BUDGET, f"stack_depth={depth}"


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
    tree = frm02.current_git_tree(
        "scripts/test_frm16_e2e.py", "crates/lab/fos-refine", "crates/lab/fos-lab", "crates/nucleus"
    )
    return tree if tree else "unbound"


def judge_tests(output: str, expected: tuple[str, ...], rc: int) -> tuple[str, str]:
    """Require one complete libtest run matching the frozen set of test names."""
    if rc != 0:
        return "fail", f"test_process_exit_{rc}"
    if not expected or len(set(expected)) != len(expected):
        return "fail", "invalid_expected_tests"
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines or "running 0 tests" in lines:
        return "did_not_run", "zero_tests"
    count = len(expected)
    if lines[0] != f"running {count} test" + ("s" if count != 1 else ""):
        return "fail", "wrong_test_count"
    observed = Counter(lines[1:-1])
    for name in expected:
        if observed[f"test {name} ... ok"] != 1:
            return "fail", f"missing_or_duplicate_success:{name}"
    if len(lines) != count + 2:
        return "fail", "foreign_test_output"
    summary = (
        rf"test result: ok\. {count} passed; 0 failed; 0 ignored; 0 measured; "
        r"\d+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s"
    )
    if not re.fullmatch(summary, lines[-1]):
        return "fail", "invalid_test_summary"
    return "pass", f"passed={count}"


def execute_tests(binary: Path | None, names: tuple[str, ...], timeout: int) -> tuple[str, str, str | None]:
    if binary is None or not binary.is_file() or not os.access(binary, os.X_OK):
        return "did_not_run", "missing_test_binary", None
    try:
        digest = sha256_bytes(binary.read_bytes())
        proc = subprocess.run(
            [str(binary.resolve()), *names, "--exact", "--test-threads=1", "--color=never"],
            cwd=ROOT,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if digest != sha256_bytes(binary.read_bytes()):
            return "fail", "test_binary_changed", digest
    except subprocess.TimeoutExpired:
        return "did_not_run", "test_timeout", None
    except OSError:
        return "did_not_run", "test_binary_unavailable", None
    status, why = judge_tests(proc.stdout.decode("utf-8", errors="replace"), names, proc.returncode)
    return status, why, digest


def judge_dependencies(manifest: str, lockfile: str) -> bool:
    """Catch renamed packages and target-specific dependencies as well as transitive edges."""
    forbidden = {"gimli", "unwinding", "unwind", "backtrace", "fos-frame-unwind"}
    try:
        cargo = tomllib.loads(manifest)
        packages = tomllib.loads(lockfile)["package"]
        if cargo["package"]["name"] != "fos-boot" or not packages:
            return False
        names = {pkg["name"] for pkg in packages}
        if "fos-boot" not in names or names & forbidden:
            return False
        for table in (cargo, *cargo.get("target", {}).values()):
            for key in ("dependencies", "build-dependencies", "dev-dependencies"):
                for alias, dep in table.get(key, {}).items():
                    package = dep.get("package", alias) if isinstance(dep, dict) else alias
                    if alias in forbidden or package in forbidden:
                        return False
    except (KeyError, TypeError, AttributeError, tomllib.TOMLDecodeError):
        return False
    return True


def parse_stage_kv(serial: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    prefix = f"FOS_BOOT:{stage} "
    lines = [line for line in serial.splitlines() if line.startswith(prefix)]
    if len(lines) != 1:
        return None
    tokens = lines[0][len(prefix):].split(" ")
    if tokens[-1] != "ok":
        return None
    kv: dict[str, str] = {}
    for token in tokens[:-1]:
        k, sep, v = token.partition("=")
        if not k or not sep or not v or k in kv:
            return None
        kv[k] = v
    if kv.get("arch") != arch or kv.get("attempt") != attempt:
        return None
    return kv


def judge_native_context_markers(serial: str, arch: str, attempt: str) -> tuple[bool, str]:
    mmu = parse_stage_kv(serial, "mmu", arch, attempt)
    ready = parse_stage_kv(serial, "ready", arch, attempt)
    if mmu is None:
        return False, f"missing/failed FOS_BOOT:mmu for {arch}"
    if ready is None:
        return False, f"missing/failed FOS_BOOT:ready for {arch}"
    # A guest-supplied value must not enter the event log on the error path.
    for observed, required in (
        (mmu, {"guard": "unmapped", "stack_mapped": "1"}),
        (ready, {"guards": "2", "user": "1", "isolated": "1", "table": "1",
                 "exited": "1", "retired": "1", "idle": "1"}),
    ):
        for field, value in required.items():
            if observed.get(field) != value:
                return False, f"{field}!={value}"
    lines = serial.splitlines()
    if issue := frame_evidence.component_divergence(lines, arch, attempt):
        return False, issue
    if any(parse_stage_kv(serial, stage, arch, attempt) is None for stage in ("trap", "timer")):
        return False, "component_boundary"
    stages = [line.split(" ", 1)[0] for line in lines]
    if not (stages.index("FOS_BOOT:mmu") < stages.index("FOS_BOOT:trap")
            < stages.index("FOS_BOOT:timer") < stages.index("FOS_BOOT:ready")):
        return False, "component_boundary"
    return True, "ok"


def check_component_controls(serial: str, arch: str, attempt: str, canary: str) -> tuple[bool, str]:
    """Mutate one field or boundary at a time in a passing live capture."""
    if not judge_native_context_markers(serial, arch, attempt)[0]:
        return False, "invalid_baseline"
    rows = [line for line in serial.splitlines() if line.startswith(COMPONENT_PREFIX)]
    controls = [
        ("missing", serial.replace(rows[0], ""), "component_count"),
        ("duplicate", serial + "\n" + rows[0], "component_count"),
        ("wrong_order", serial.replace(rows[0], rows[-1]), "component_clean"),
        ("conflicting_fields", serial.replace(rows[0], rows[0] + " resumes=0"), "component_clean"),
        ("before_traps", rows[0] + "\n" + serial.replace(rows[0], ""), "component_boundary"),
        ("after_ready", serial.replace(rows[-1], "") + "\n" + rows[-1], "component_boundary"),
        ("private_field", serial.replace("retired=1", f"retired={canary}"), "retired!=1"),
    ]
    for index, row in enumerate(rows):
        reason = f"component_{COMPONENT_CASES[index]}"
        for field, token in enumerate(row.split()[1:-1], 1):
            key, _, value = token.partition("=")
            if key in ("attempt", "arch", "case"):
                new = value + "X"
            elif key == "result":
                new = f"{int(value, 16) ^ 1:016x}"
            else:
                new = str(int(value) ^ 1)
            changed = row.split()
            changed[field] = f"{key}={new}"
            controls.append((f"{index}_{key}", serial.replace(row, " ".join(changed)), reason))
    for name, mutated, expected in controls:
        if mutated == serial or judge_native_context_markers(mutated, arch, attempt) != (False, expected):
            return False, f"undetected_or_wrong_divergence:{name}"
    return True, f"caught={len(controls)}"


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
) -> tuple[str, str, str]:
    efi_name = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    machine = "q35" if arch == "x86_64" else "virt"
    cpu_arg = X86_CPU_ARGS if arch == "x86_64" else ARM_CPU_ARGS
    cfg_bytes = f"attempt={attempt}\nprobe_boot_info=1\n".encode("utf-8")
    case_dir = Path(tempfile.mkdtemp(prefix=f"{case_id}-", dir=str(work_dir)))
    try:
        img = frm02.build_fat16_esp_image(
            case_dir / f"{case_id}.img",
            efi_bytes,
            efi_name,
            cfg_bytes,
            frm02.probe_inputs(arch, wire, case_id),
            disk_signature=secrets.randbits(32),
        )
        before = img.read_bytes()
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
            cap_s=max(120.0, float(timeout)),
        )
        after = img.read_bytes()
    except (OSError, subprocess.TimeoutExpired):
        return "did_not_run", "qemu_or_fixture_unavailable", ""
    status, why, serial = judge_boot_result(res, arch, attempt, machine, cpu_arg)
    if status != "fail" and (status == "pass" or res.get("unreached") is True):
        mode = "pass" if status == "pass" else "unreached"
        if frm02.image_divergence(before, after, mode):
            return "fail", "unexpected_disk_contents", ""
    return status, why, serial


def judge_boot_result(res, arch, attempt, machine, cpu_arg):
    """An observed fault still fails when the guest subsequently times out."""
    trace = res.get("component_trace")
    if trace is None:
        return "did_not_run", "missing_component_collector", ""
    if not isinstance(trace, list) or not all(isinstance(row, str) for row in trace):
        return "fail", "invalid_component_trace", ""
    serial = "\n".join(trace)
    for line in trace:
        if not line.startswith("FOS_COMPONENT:failure "):
            continue
        for step, case in enumerate(COMPONENT_CASES):
            prefix = f"FOS_COMPONENT:failure arch={arch} attempt={attempt} step={step} case={case} issue="
            for issue in ("state", "mapping", "context", "exception", "callback", "return", "stop", "release"):
                if line == f"{prefix}{issue} fail":
                    return "fail", f"component_{case}_{issue}", serial
        return "fail", "invalid_component_failure", serial
    if res["unreached"]:
        if trace or res["marker_lines"] or not res["timed_out"] or res["returncode"] is not None:
            return "fail", "contradictory_handoff", ""
        return "did_not_run", "firmware_handoff_unreached", ""
    if res["timed_out"]:
        return "fail", "guest_shutdown_timeout", ""
    if res["returncode"] != 0:
        return "fail", f"qemu_exit_{res['returncode']}", ""
    if res["judged"]["verdict"] != "passed":
        return "fail", "boot_contract:" + str(res["judged"]["error_code"]), ""
    boot = [line for line in trace if not line.startswith(COMPONENT_PREFIX)]
    if boot != res["marker_lines"] or trace != serial.splitlines():
        return "fail", "inconsistent_marker_stream", ""
    try:
        frame_evidence.marker_stream(boot, arch, machine, cpu_arg, attempt, None, 128)
    except ValueError:
        return "fail", "invalid_boot_fields", ""
    ok, reason = judge_native_context_markers(serial, arch, attempt)
    return ("pass" if ok else "fail"), reason, serial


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
) -> None:
    events.append(
        {
            "schema": "fos.frm16.e2e.v1",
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
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.16 component retirement & user unwind E2E verifier")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--test-bin", type=Path, help="Compiled fos-frame-api frm16_unwind tests")
    parser.add_argument("--refine-bin", type=Path, help="Compiled fos-refine refine tests")
    parser.add_argument("--runner-export", nargs=3, metavar=("BASE", "TREE", "MODE"),
                        help="Verify a check.sh export from the source checkout. Does not attest the binaries.")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--keep-scratch", action="store_true", help="Retain the scratch path in the summary")
    args = parser.parse_args(argv)
    if args.timeout < 1:
        parser.error("timeout must be positive")

    run_id = f"frm16-{uuid.uuid4().hex[:8]}"
    if args.runner_export:
        import lab05_qemu_replay
        try:
            lab05_qemu_replay._export_inputs(*args.runner_export)
        except (ValueError, OSError, subprocess.SubprocessError):
            print(json.dumps({"status": "failed", "reason": "unverified_runner_export", "exit_code": 1}))
            return 1
        tree = args.runner_export[1]
    else:
        tree = current_git_tree()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    events: list[dict[str, object]] = []
    step = 0

    scratch_parent = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_parent))
    events_path = work_dir / "events.jsonl"

    x86_qemu = shutil.which("qemu-system-x86_64")
    arm_qemu = shutil.which("qemu-system-aarch64")
    ovmf = lab06.find_edk2_firmware("x86_64")
    aavmf = lab06.find_edk2_firmware("aarch64")

    missing: list[str] = []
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

    if missing:
        summary = {
            "schema": "fos.frm16.e2e.summary.v1",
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
        return 2

    x86_efi_bytes = args.x86_efi.read_bytes()
    arm_efi_bytes = args.arm_efi.read_bytes()
    x86_sha = sha256_bytes(x86_efi_bytes)
    arm_sha = sha256_bytes(arm_efi_bytes)
    x86_info, _, _ = frm01.staging_inputs("x86_64")
    x86_wire = frm01.encode_boot_info(x86_info)
    frm01.decode_and_validate_boot_info(x86_wire)
    arm_info, _, _ = frm01.staging_inputs("aarch64")
    arm_wire = frm01.encode_boot_info(arm_info)
    frm01.decode_and_validate_boot_info(arm_wire)

    # 1. An executable result is required for each unit and lab test.
    for case, binary, names, embedding, target in (
        (ALL_CASES[0], args.test_bin, PIVOT_TESTS, "Unit", "frm16_unwind"),
        (ALL_CASES[1], args.test_bin, UNWIND_TESTS, "Unit", "frm16_unwind"),
        (ALL_CASES[2], args.refine_bin, LAB_TESTS, "Simulated", "refine"),
    ):
        step += 1
        start = time.monotonic()
        status, reason, digest = execute_tests(binary, names, args.timeout)
        emit_event(
            events, run_id=run_id, attempt=f"{run_id}-test-{step}", case_id=case, step=step,
            embedding=embedding, isa="host", expected=f"passed={len(names)}", observed=reason,
            status=status, reason=reason, elapsed_ms=int((time.monotonic() - start) * 1000),
            first_divergence=None if status == "pass" else reason,
        )
        events[-1].update(target=target, names=names, binary_sha256=digest)

    step += 1
    boot_toml = (ROOT / "crates/frame/fos-boot/Cargo.toml").read_text(encoding="utf-8")
    boot_lock = (ROOT / "crates/frame/fos-boot/Cargo.lock").read_text(encoding="utf-8")
    dep_ok = judge_dependencies(boot_toml, boot_lock)
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-static",
        case_id="fos-yo9a-static-zero-kernel-unwind-dependency",
        step=step,
        embedding="Static",
        isa="both",
        expected="zero_kernel_unwind_deps",
        observed="clean" if dep_ok else "forbidden_unwind_dep_found",
        status="pass" if dep_ok else "fail",
        reason="fos-boot manifest and lockfile contain zero privileged unwind dependencies"
        if dep_ok
        else "found forbidden kernel unwind crate in fos-boot",
        elapsed_ms=0,
        first_divergence=None if dep_ok else "kernel_unwind_dep",
    )

    # Judge the boot caller and the isolated trial separately. Preserve live
    # diagnostics even when the compiled stack proof failed.
    for arch, blob in (("x86_64", x86_efi_bytes), ("aarch64", arm_efi_bytes)):
        step += 1
        start = time.monotonic()
        bounded, measured = loader_stack(arch, blob)
        emit_event(
            events, run_id=run_id, attempt=f"{run_id}-stack-{arch}",
            case_id=f"fos-3ujm-{arch}-loader-stack-bound", step=step, embedding="Static",
            isa=arch, expected=f"0<stack_depth<={frame_evidence.STACK_BUDGET}", observed=measured,
            status="pass" if bounded else "fail", reason=measured,
            elapsed_ms=int((time.monotonic() - start) * 1000),
            first_divergence=None if bounded else "loader_stack",
        )
        events[-1]["efi_sha256"] = sha256_bytes(blob)

    # 2. Live dual-ISA QEMU boots & fresh-attempt repeats
    captured: dict[str, tuple[str, str]] = {}
    boot_specs = [
        ("fos-yo9a-x86-live-guard-stacks-and-user-retirement", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu),
        ("fos-yo9a-aarch64-live-guard-stacks-and-user-retirement", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu),
        ("fos-yo9a-x86-repeat-fresh-attempt", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu),
        ("fos-yo9a-aarch64-repeat-fresh-attempt", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu),
    ]
    for case_id, arch, efi_b, wire, fw, qbin in boot_specs:
        step += 1
        attempt = f"frm16-{arch[:3]}-s{step}-{run_id}"
        t0 = time.monotonic()
        status, reason, serial = run_live_boot(
            arch, efi_b, wire, fw, qbin, case_id, attempt, work_dir, args.timeout
        )
        if status == "pass" and arch not in captured:
            captured[arch] = (attempt, serial)
        emit_event(
            events,
            run_id=run_id,
            attempt=attempt,
            case_id=case_id,
            step=step,
            embedding="Native",
            isa=arch,
            expected="9_component_observations_guards_2_stack_mapped_1_user_1_retired_1_idle_1",
            observed="pass" if status == "pass" else reason,
            status=status,
            reason=reason,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            first_divergence=None if status == "pass" else reason,
        )
        # Only the fixed public fields, in the exact order seen by the collector.
        events[-1].update(
            efi_sha256=sha256_bytes(efi_b),
            boot_info_sha256=sha256_bytes(wire),
            fixture_sha256=sha256_bytes(serial.encode()) if serial else None,
            marker_lines=serial.splitlines() if status == "pass" else [],
        )

    # 3. Live-captured negative controls
    def run_neg(case_id: str, arch: str, old: str, new: str, expect_substr: str) -> None:
        nonlocal step
        step += 1
        if arch not in captured:
            emit_event(
                events,
                run_id=run_id,
                attempt=f"neg-s{step}",
                case_id=case_id,
                step=step,
                embedding="Static",
                isa=arch,
                expected=f"refused:{expect_substr}",
                observed="missing_capture",
                status="did_not_run",
                reason="missing live capture",
                elapsed_ms=0,
                first_divergence="missing_capture",
            )
            return
        att, serial = captured[arch]
        mutated = "\n".join(
            line.replace(old, new, 1) if line.startswith("FOS_BOOT:ready ") else line
            for line in serial.splitlines()
        )
        ok, reason = judge_native_context_markers(mutated, arch, att)
        caught = mutated != serial and (not ok) and (expect_substr in reason)
        emit_event(
            events,
            run_id=run_id,
            attempt=f"{att}-neg-{step}",
            case_id=case_id,
            step=step,
            embedding="Static",
            isa=arch,
            expected=f"refused:{expect_substr}",
            observed=f"refused:{reason}" if not ok else "unexpected_accept",
            status="pass" if caught else "fail",
            reason="negative control caught" if caught else f"unexpected: ok={ok} reason={reason}",
            elapsed_ms=0,
            first_divergence=None if caught else f"uncaught_{expect_substr}",
        )

    run_neg("fos-yo9a-neg-unretired-user-context-detected", "x86_64", "retired=1", "retired=0", "retired!=1")
    run_neg("fos-yo9a-neg-missing-guard-stack-detected", "aarch64", "guards=2", "guards=1", "guards!=2")
    run_neg("fos-yo9a-neg-non-idle-scheduler-detected", "x86_64", "idle=1", "idle=0", "idle!=1")

    for arch, name in (("x86_64", "x86"), ("aarch64", "aarch64")):
        step += 1
        start = time.monotonic()
        if arch in captured:
            att, serial = captured[arch]
            caught, reason = check_component_controls(serial, arch, att, canary)
            status = "pass" if caught else "fail"
        else:
            att, reason, status = run_id, "missing_capture", "did_not_run"
        emit_event(
            events, run_id=run_id, attempt=f"{att}-neg-{step}",
            case_id=f"fos-3ujm-neg-{name}-component-controls", step=step, embedding="Static",
            isa=arch, expected="every live mutation caught at its own step", observed=reason,
            status=status, reason=reason, elapsed_ms=int((time.monotonic() - start) * 1000),
            first_divergence=None if status == "pass" else reason,
        )

    step += 1
    t_noefi = time.monotonic()
    bogus_x = work_dir / "nonexistent-x86-fos-boot.efi"
    bogus_a = work_dir / "nonexistent-arm-fos-boot.efi"
    noefi_proc = subprocess.run(
        [
            sys.executable,
            "-IB",
            str(Path(__file__).resolve()),
            "--x86-efi",
            str(bogus_x),
            "--arm-efi",
            str(bogus_a),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    try:
        noefi_json = json.loads(noefi_proc.stdout)
    except json.JSONDecodeError:
        noefi_json = {}
    missing_ok = (
        noefi_proc.returncode == 2
        and noefi_json.get("status") == "did_not_run"
        and noefi_json.get("passed") == 0
        and noefi_json.get("unrun") == len(ALL_CASES)
        and noefi_json.get("exit_code") == 2
        and any("missing x86_64 EFI" in item for item in noefi_json.get("missing", ()))
        and any("missing aarch64 EFI" in item for item in noefi_json.get("missing", ()))
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=f"neg-s{step}",
        case_id="fos-yo9a-neg-missing-efi-did-not-run",
        step=step,
        embedding="Static",
        isa="both",
        expected="did_not_run_rc_2",
        observed=f"rc={noefi_proc.returncode},status={noefi_json.get('status')}",
        status="pass" if missing_ok else "fail",
        reason="subprocess with missing EFI returned exit 2 did_not_run"
        if missing_ok
        else f"unexpected rc={noefi_proc.returncode}",
        elapsed_ms=int((time.monotonic() - t_noefi) * 1000),
        first_divergence=None if missing_ok else f"exit={noefi_proc.returncode}",
    )

    seen = Counter(str(e["case_id"]) for e in events)
    expected_set = set(ALL_CASES)
    missing_cases = sorted(expected_set - set(seen))
    foreign_cases = sorted(set(seen) - expected_set)
    dup_cases = sorted(cid for cid, cnt in seen.items() if cnt != 1)

    passed = sum(1 for e in events if e["status"] == "pass")
    failed = sum(1 for e in events if e["status"] not in {"pass", "did_not_run"})
    unrun = sum(1 for e in events if e["status"] == "did_not_run") + len(missing_cases)
    if missing_cases or foreign_cases or dup_cases:
        failed += 1

    with events_path.open("x", encoding="utf-8") as fh:
        for ev in events:
            ev["tree"] = tree
            line = json.dumps(ev, sort_keys=True)
            if canary in line:
                raise ValueError("private value in event log")
            fh.write(line + "\n")

    replay_cmd = (
        "python3 -IB " + ('"$EXPORT"/' if args.runner_export else "")
        + "scripts/test_frm16_e2e.py --x86-efi \"$X86_EFI\" "
        "--arm-efi \"$ARM_EFI\" --test-bin \"$FRAME_TEST_BIN\" --refine-bin \"$REFINE_TEST_BIN\" "
        f"--timeout {args.timeout}"
    )
    if args.runner_export:
        replay_cmd += " --runner-export " + " ".join(args.runner_export)
    if canary in replay_cmd:
        raise ValueError("private value in replay command")
    overall_rc = 1 if failed else 2 if unrun or passed != len(ALL_CASES) else 0
    summary = {
        "schema": "fos.frm16.e2e.summary.v1",
        "run_id": run_id,
        "tree": tree,
        "status": ("passed", "failed", "did_not_run")[overall_rc],
        "x86_efi_sha256": x86_sha,
        "arm_efi_sha256": arm_sha,
        "expected": len(ALL_CASES),
        "passed": passed,
        "failed": failed,
        "unrun": unrun,
        "missing_cases": missing_cases,
        "foreign_cases": foreign_cases,
        "duplicate_cases": dup_cases,
        # The tree identifies the runner. Only a parent that verifies build
        # receipts for all four executables can attest the source of the inputs.
        "observed_all_frm16_cases": overall_rc == 0,
        "qualifies_frm16_sim_and_qemu_context_retirement": False,
        "qualifies_cet_pac_hardware_and_standalone_unwind_crate": False,
        "events_path": str(events_path),
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    if args.keep_scratch:
        summary["scratch_path"] = str(work_dir)
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


class Frm16Controls(unittest.TestCase):
    """Judge regressions. Synthetic input here never supplies a live row."""

    def test_only_a_pre_handoff_timeout_is_unreached(self):
        result = dict(timed_out=True, returncode=None, unreached=True, marker_lines=[],
                      component_trace=[], judged={"verdict": "passed"})

        def check(**args):
            return judge_boot_result({**result, **args}, "aarch64", "a", "virt", ARM_CPU_ARGS)[:2]

        self.assertEqual(check(), ("did_not_run", "firmware_handoff_unreached"))
        self.assertEqual(check(unreached=False), ("fail", "guest_shutdown_timeout"))
        self.assertEqual(check(component_trace=["FOS_BOOT:loader"]), ("fail", "contradictory_handoff"))
        fault = "FOS_COMPONENT:failure arch=aarch64 attempt=a step=0 case=clean issue=state fail"
        self.assertEqual(check(component_trace=[fault]), ("fail", "component_clean_state"))
        self.assertEqual(check(component_trace=[fault + " other"]), ("fail", "invalid_component_failure"))
        result.update(unreached=False, timed_out=False, returncode=0)
        # A collector saying "passed" cannot fill in dropped or contradictory evidence.
        self.assertEqual(check(), ("fail", "invalid_boot_fields"))
        self.assertEqual(check(marker_lines=["FOS_BOOT:loader"]), ("fail", "inconsistent_marker_stream"))

    def test_arm_trial_must_preserve_a_bounded_boot_frame(self):
        import struct

        # PE32+ with one code section. A direct BL reaches a second fixed frame.
        def image(switch):
            code = struct.pack("<6I", 0xA9BF7BF3, switch, 0x94000002, 0xD65F03C0,
                               0xA9BF7BFD, 0xD65F03C0)
            pe = bytearray(512)
            struct.pack_into("<I", pe, 0x3C, 64)
            struct.pack_into("<4sHH", pe, 64, b"PE\0\0", 0xAA64, 1)
            struct.pack_into("<HxxH", pe, 84, 240, 0x20B)
            struct.pack_into("<I", pe, 104, 4096)
            struct.pack_into("<8sIIII", pe, 328, b".text", len(code), 4096, len(code), 512)
            struct.pack_into("<I", pe, 364, 0x60000020)
            return bytes(pe) + code

        self.assertEqual(loader_stack("aarch64", image(0xD5184101)), (True, "stack_depth=32"))
        # Original boot failure: MOV SP,X1 from a caller-supplied register.
        self.assertEqual(loader_stack("aarch64", image(0x9100003F)), (False, "unbounded_stack_adjustment"))
        self.assertEqual(loader_stack("x86_64", image(0xD5184101)), (False, "unmeasurable_loader_stack"))

    def test_component_cuts_and_two_legacy_markers_are_each_required(self):
        for arch in ("x86_64", "aarch64"):
            mmu = f"FOS_BOOT:mmu arch={arch} attempt=a guard=unmapped stack_mapped=1 ok"
            trap = f"FOS_BOOT:trap arch={arch} attempt=a protected=4 ok"
            timer = f"FOS_BOOT:timer arch={arch} attempt=a irqs=1 ok"
            ready = (
                f"FOS_BOOT:ready arch={arch} attempt=a guards=2 user=1 isolated=1 "
                "table=1 exited=1 retired=1 idle=1 ok"
            )
            # A one-byte attempt gives nonce 65. The clean and suspended
            # callers save 64 and 72 respectively, and rotate to 8192 and 9216.
            facts = (
                ("clean", 1, 1, 0, 2, 1, 0xffffffffffffc03f),
                ("entry", 0, 0, 0, 2, 1, 0),
                ("body", 0, 0, 0, 2, 1, 0),
                ("pivot", 0, 0, 0, 2, 1, 0),
                ("core", 1, 0, 1, 2, 1, 0),
                ("return", 1, 0, 0, 2, 1, 0),
                ("guard", 0, 0, 0, 2, 1, 0),
                ("private", 0, 0, 0, 2, 1, 0),
                ("foreign", 1, 1, 0, 4, 2, 0xfffffffffffff847),
            )
            components = [
                f"FOS_COMPONENT:pivot arch={arch} attempt=a generation={n} case={case} "
                f"callbacks={calls} resumes={resumes} deferred={deferred} releases={released} "
                f"scrubs={scrubbed} result={answer:016x} ok"
                for n, (case, calls, resumes, deferred, released, scrubbed, answer) in enumerate(facts, 1)
            ]
            serial = "\n".join([mmu, trap, *components, timer, ready])
            self.assertEqual(judge_native_context_markers(serial, arch, "a"), (True, "ok"))
            canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
            self.assertEqual(check_component_controls(serial, arch, "a", canary), (True, "caught=97"))
            for key in ("retired", "stack_mapped", "releases"):
                private = serial.replace(f"{key}=", f"{key}={canary}")
                passed, why = judge_native_context_markers(private, arch, "a")
                self.assertFalse(passed)
                self.assertNotIn(canary, why)
            for invalid in (
                mmu + "\n" + ready,
                serial.replace(trap, timer),
                serial.replace(timer, trap),
                serial.replace(trap, trap + "\n" + trap),
                serial + "\n" + ready,
                serial + "\n" + mmu,
                serial.replace("retired=1", "retired=0 retired=1"),
                serial.replace("retired=1", "retired=0"),
                serial.replace("guards=2", "guards=1"),
                serial.replace("idle=1", "idle=0"),
                serial.replace("guard=unmapped", "guard=mapped"),
                serial.replace("retired=1 idle=1 ok", "retired=1 idle=1 ok fail"),
            ):
                self.assertFalse(judge_native_context_markers(invalid, arch, "a")[0])

    def test_duplicate_missing_foreign_ignored_and_zero_libtest_receipts(self):
        names = ("first", "second")
        output = (
            "running 2 tests\ntest first ... ok\ntest second ... ok\n"
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 0.01s\n"
        )
        self.assertEqual(judge_tests(output, names, 0), ("pass", "passed=2"))
        for invalid in (
            output.replace("first", "second"),
            output.replace("second", "foreign"),
            output.replace("test second ... ok\n", ""),
            output.replace("0 ignored", "1 ignored"),
            output.replace("first ... ok", "first ... FAILED"),
            output.replace("2 passed", "1 passed"),
            output + output,
            output.split("test result:")[0],
        ):
            self.assertEqual(judge_tests(invalid, names, 0)[0], "fail")
        self.assertEqual(judge_tests(output, names, 1)[0], "fail")
        self.assertEqual(judge_tests("running 0 tests\n", names, 0)[0], "did_not_run")
        self.assertEqual(execute_tests(None, names, 1)[0], "did_not_run")

    def test_manifest_rename_target_and_transitive_unwinder_are_rejected(self):
        manifest = '[package]\nname = "fos-boot"\n'
        lock = '[[package]]\nname = "fos-boot"\n'
        self.assertTrue(judge_dependencies(manifest, lock))
        for wrong in (
            '[dependencies]\ngimli = "1"',
            '[target.aarch64.dependencies]\ng = {package="fos-frame-unwind"}',
            '[build-dependencies]\nbacktrace = "1"',
        ):
            self.assertFalse(judge_dependencies(manifest + wrong, lock))
        self.assertFalse(judge_dependencies(manifest, lock + '[[package]]\nname="unwinding"'))
        self.assertFalse(judge_dependencies(manifest, ""))


if __name__ == "__main__":
    raise SystemExit(main())
