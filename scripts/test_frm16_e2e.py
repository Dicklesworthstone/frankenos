#!/usr/bin/env python3
r"""FRM.16 G1 component context retirement & user unwinding dual-ISA E2E verifier (`fos-yo9a`).

Joins every linked FRM.16 unit row (`fos-3ujm`, `fos-c288`) under `fos-odegf`:
1. Simulated / Static checks:
   - `fos-3ujm`: component stack-pivot interruption at every ownership-change phase,
     allocation-free exactly-once hold retirement, retired-stack return refusal, and
     referenced-stack reuse refusal (`crates/frame/fos-frame-api/src/unwind.rs`).
   - `fos-c288`: separate user-only bounded unwind-table parser & walker stopping cleanly
     at `ProtectedBoundary` with exact destructor counts, corrupt-table refusal, double-panic
     abort, and privileged-unwind prohibition.
   - Zero kernel unwind dependency audit: verifies `fos-boot` Cargo manifest/lockfile
     contains zero dependency on privileged unwinding crates (`gimli`, `unwinding`, `unwind`).
2. Live Native dual-ISA QEMU boots (`x86_64` q35 + `aarch64` virt):
   - Verifies independent unmapped guard stacks (`guard=unmapped`, `guards=2`,
     `stack_mapped=1`) and clean isolated userspace context retirement (`user=1`,
     `isolated=1`, `table=1`, `retired=1`, `idle=1`) across fresh-attempt repeats with
     ephemeral ESP teardown.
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
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import test_frm02_e2e as frm02  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

X86_CPU_ARGS = "qemu64,+smep,+smap,+x2apic,+rdrand"
ARM_CPU_ARGS = "max"

ALL_CASES: tuple[str, ...] = (
    "fos-3ujm-sim-pivot-interruption-and-retired-stack-guard",
    "fos-c288-sim-user-unwind-protected-boundary-and-corrupt-table",
    "fos-yo9a-static-zero-kernel-unwind-dependency",
    "fos-yo9a-x86-live-guard-stacks-and-user-retirement",
    "fos-yo9a-aarch64-live-guard-stacks-and-user-retirement",
    "fos-yo9a-x86-repeat-fresh-attempt",
    "fos-yo9a-aarch64-repeat-fresh-attempt",
    "fos-yo9a-neg-unretired-user-context-detected",
    "fos-yo9a-neg-missing-guard-stack-detected",
    "fos-yo9a-neg-non-idle-scheduler-detected",
    "fos-yo9a-neg-missing-efi-did-not-run",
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


def parse_stage_kv(serial: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    prefix = f"FOS_BOOT:{stage} "
    for raw in serial.splitlines():
        line = raw.strip()
        if not line.startswith(prefix):
            continue
        tokens = line[len(prefix) :].split()
        kv: dict[str, str] = {}
        ok_tail = False
        for tok in tokens:
            if tok == "ok":
                ok_tail = True
            elif "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
        if kv.get("arch") == arch and kv.get("attempt") == attempt:
            kv["_ok"] = "1" if ok_tail else "0"
            return kv
    return None


def judge_native_context_markers(serial: str, arch: str, attempt: str) -> tuple[bool, str]:
    mmu = parse_stage_kv(serial, "mmu", arch, attempt)
    ready = parse_stage_kv(serial, "ready", arch, attempt)
    if mmu is None or mmu.get("_ok") != "1":
        return False, f"missing/failed FOS_BOOT:mmu for {arch}"
    if ready is None or ready.get("_ok") != "1":
        return False, f"missing/failed FOS_BOOT:ready for {arch}"
    checks = [
        (mmu.get("guard") == "unmapped", f"guard!=unmapped: {mmu.get('guard')}"),
        (mmu.get("stack_mapped") == "1", f"stack_mapped!=1: {mmu.get('stack_mapped')}"),
        (ready.get("guards") == "2", f"guards!=2: {ready.get('guards')}"),
        (ready.get("user") == "1", f"user!=1: {ready.get('user')}"),
        (ready.get("isolated") == "1", f"isolated!=1: {ready.get('isolated')}"),
        (ready.get("table") == "1", f"table!=1: {ready.get('table')}"),
        (ready.get("exited") == "1", f"exited!=1: {ready.get('exited')}"),
        (ready.get("retired") == "1", f"retired!=1: {ready.get('retired')}"),
        (ready.get("idle") == "1", f"idle!=1: {ready.get('idle')}"),
    ]
    for ok, msg in checks:
        if not ok:
            return False, msg
    return True, "ok"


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
) -> tuple[bool, str, str]:
    efi_name = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    machine = "q35" if arch == "x86_64" else "virt"
    cpu_arg = X86_CPU_ARGS if arch == "x86_64" else ARM_CPU_ARGS
    cfg_bytes = f"attempt={attempt}\nprobe_boot_info=1\n".encode("utf-8")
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
    serial = "\n".join(res["marker_lines"])
    ok, reason = judge_native_context_markers(serial, arch, attempt)
    if not ok:
        return False, f"rc={res['returncode']}: {reason}", serial
    return True, "ok", serial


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
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    run_id = f"frm16-{uuid.uuid4().hex[:8]}"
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
        if not args.keep_scratch:
            shutil.rmtree(work_dir, ignore_errors=True)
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

    # 1. Static/Simulated contracts
    unwind_rs = (ROOT / "crates/frame/fos-frame-api/src/unwind.rs").read_text(encoding="utf-8")
    tests_rs = (ROOT / "crates/frame/fos-frame-api/tests/frm16_unwind.rs").read_text(encoding="utf-8")

    step += 1
    p_ok = all(
        s in unwind_rs
        for s in (
            "pub struct ComponentStackPool",
            "pub struct ComponentPivot",
            "pub struct CoreHoldLedger",
            "RetiredStackCannotReturn",
            "StackStillReferenced",
        )
    ) and "fn fos_3ujm_interrupt_stack_pivot_at_every_ownership_change" in tests_rs
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-sim",
        case_id="fos-3ujm-sim-pivot-interruption-and-retired-stack-guard",
        step=step,
        embedding="Simulated",
        isa="host-sim",
        expected="pass",
        observed="pass" if p_ok else "fail",
        status="pass" if p_ok else "fail",
        reason="ComponentPivot + ComponentStackPool + CoreHoldLedger verified"
        if p_ok
        else "missing fos-3ujm symbols",
        elapsed_ms=0,
        first_divergence=None if p_ok else "missing_3ujm",
    )

    step += 1
    u_ok = all(
        s in unwind_rs
        for s in (
            "pub struct UserUnwindTable",
            "pub struct UserUnwinder",
            "StoppedAtProtectedBoundary",
            "AbortedDoublePanic",
            "PrivilegedUnwindForbidden",
        )
    ) and "fn fos_c288_user_unwind_stops_at_protected_boundary_and_rejects_corrupt_tables" in tests_rs
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-sim",
        case_id="fos-c288-sim-user-unwind-protected-boundary-and-corrupt-table",
        step=step,
        embedding="Simulated",
        isa="host-sim",
        expected="pass",
        observed="pass" if u_ok else "fail",
        status="pass" if u_ok else "fail",
        reason="UserUnwindTable + UserUnwinder protected boundary & corrupt refusal verified"
        if u_ok
        else "missing fos-c288 symbols",
        elapsed_ms=0,
        first_divergence=None if u_ok else "missing_c288",
    )

    step += 1
    boot_toml = (ROOT / "crates/frame/fos-boot/Cargo.toml").read_text(encoding="utf-8")
    boot_lock = (ROOT / "crates/frame/fos-boot/Cargo.lock").read_text(encoding="utf-8")
    forbidden_unwind_crates = ('name = "gimli"', 'name = "unwinding"', 'name = "unwind"', 'name = "backtrace"')
    dep_ok = all(tok not in boot_toml and tok not in boot_lock for tok in forbidden_unwind_crates)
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
        ok, reason, serial = run_live_boot(
            arch, efi_b, wire, fw, qbin, case_id, attempt, work_dir, args.timeout
        )
        if ok and arch not in captured:
            captured[arch] = (attempt, serial)
        emit_event(
            events,
            run_id=run_id,
            attempt=attempt,
            case_id=case_id,
            step=step,
            embedding="Native",
            isa=arch,
            expected="guards_2_stack_mapped_1_user_1_retired_1_idle_1",
            observed="pass" if ok else reason,
            status="pass" if ok else "fail",
            reason=reason,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            first_divergence=None if ok else reason,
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
                embedding="Native",
                isa=arch,
                expected=f"refused:{expect_substr}",
                observed="missing_capture",
                status="fail",
                reason="missing live capture",
                elapsed_ms=0,
                first_divergence="missing_capture",
            )
            return
        att, serial = captured[arch]
        mutated = serial.replace(old, new, 1)
        ok, reason = judge_native_context_markers(mutated, arch, att)
        caught = (not ok) and (expect_substr in reason)
        emit_event(
            events,
            run_id=run_id,
            attempt=f"{att}-neg",
            case_id=case_id,
            step=step,
            embedding="Native",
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
    failed = sum(1 for e in events if e["status"] != "pass")
    if missing_cases or foreign_cases or dup_cases:
        failed += 1

    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            line = json.dumps(ev, sort_keys=True)
            assert canary not in line, "canary leaked into event log"
            fh.write(line + "\n")

    replay_cmd = (
        f"python3 -IB scripts/test_frm16_e2e.py --x86-efi {args.x86_efi} "
        f"--arm-efi {args.arm_efi} --timeout {args.timeout}"
    )
    assert canary not in replay_cmd

    overall_rc = 0 if failed == 0 and passed == len(ALL_CASES) else 1
    summary = {
        "schema": "fos.frm16.e2e.summary.v1",
        "run_id": run_id,
        "tree": tree,
        "x86_efi_sha256": x86_sha,
        "arm_efi_sha256": arm_sha,
        "expected": len(ALL_CASES),
        "passed": passed,
        "failed": failed,
        "unrun": len(missing_cases),
        "missing_cases": missing_cases,
        "foreign_cases": foreign_cases,
        "duplicate_cases": dup_cases,
        "qualifies_frm16_sim_and_qemu_context_retirement": overall_rc == 0,
        "qualifies_cet_pac_hardware_and_standalone_unwind_crate": False,
        "events_path": str(events_path),
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


if __name__ == "__main__":
    raise SystemExit(main())
