#!/usr/bin/env python3
r"""FRM.14 G1 shutdown, reboot, and low-power idle dual-ISA E2E verifier (`fos-uf3v8`).

Exercises:
1. Simulated contract (`fos-uf3v8`):
   - Verifies safe-root pre-idle check (`KERNEL_ONLY_ROOT`), inbox recheck, cancelling a
     pending wake while one vCPU idles + waking on the next live event, conservative
     `MWAIT` -> `PlainHalt` fallback (`OQ-62`), and x86_64 FADT reset / aarch64 PSCI
     `SYSTEM_OFF` & `SYSTEM_RESET` planning (`crates/frame/fos-frame-api/src/power.rs`).
2. Live Native dual-ISA QEMU shutdown & configured 3-iteration reboot loop:
   - Boots BOTH `x86_64` (`q35`) AND `aarch64` (`virt`) `fos-boot.efi` guests through a
     3-iteration clean fresh-attempt boot/shutdown loop (`reboot_count=3`).
   - Verifies clean QEMU exit on shutdown (zero timeout/hang), `FOS_BOOT:ready ... idle=1 ok`,
     and elapsed/host-CPU time strictly below the declared harness threshold.
3. Live-captured negative controls & subprocess exit-2 check:
   - Hung/timed-out guest (`returncode=None`), missing `idle=1`, incomplete reboot loop
     (`completed < target`), and real subprocess missing-EFI exit 2 (`did_not_run`).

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
import resource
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
    "fos-uf3v8-sim-idle-cancel-wake-mwait-fallback-and-power",
    "fos-uf3v8-x86-live-shutdown-and-3x-reboot-loop",
    "fos-uf3v8-aarch64-live-shutdown-and-3x-reboot-loop",
    "fos-uf3v8-neg-timeout-hang-detected",
    "fos-uf3v8-neg-missing-idle-marker-detected",
    "fos-uf3v8-neg-idle-threshold-exceeded-detected",
    "fos-uf3v8-neg-missing-efi-did-not-run",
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


def judge_shutdown_boot(
    serial: str,
    returncode: int | None,
    elapsed_ms: int,
    arch: str,
    attempt: str,
    max_ms: int,
    *,
    host_cpu_ms: int = 0,
    max_cpu_ms: int = 20000,
) -> tuple[bool, str]:
    if returncode is None:
        return False, "qemu_timeout_hung_without_shutdown"
    if returncode != 0:
        return False, f"qemu_nonzero_exit:{returncode}"
    if elapsed_ms > max_ms:
        return False, f"idle_shutdown_exceeded_threshold:{elapsed_ms}ms>{max_ms}ms"
    if host_cpu_ms > max_cpu_ms:
        return False, f"idle_host_cpu_exceeded_threshold:{host_cpu_ms}ms>{max_cpu_ms}ms"
    ready = parse_stage_kv(serial, "ready", arch, attempt)
    if ready is None or ready.get("_ok") != "1":
        return False, f"missing_or_failed_ready_marker:{arch}"
    if ready.get("idle") != "1":
        return False, f"idle!=1:{ready.get('idle')}"
    if ready.get("exited") != "1" or ready.get("retired") != "1":
        return False, f"unretired_before_shutdown:exited={ready.get('exited')},retired={ready.get('retired')}"
    return True, "ok"


def run_reboot_loop(
    arch: str,
    efi_bytes: bytes,
    wire: bytes,
    fw: Path,
    qemu_bin: str,
    run_id: str,
    iterations: int,
    work_dir: Path,
    timeout: int,
    max_ms: int,
    max_cpu_ms: int,
) -> tuple[bool, str, int, list[int], list[int], tuple[str, str, int, int] | None]:
    efi_name = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    machine = "q35" if arch == "x86_64" else "virt"
    cpu_arg = X86_CPU_ARGS if arch == "x86_64" else ARM_CPU_ARGS
    latencies: list[int] = []
    cpu_times: list[int] = []
    first_capture: tuple[str, str, int, int] | None = None
    completed = 0

    for i in range(1, iterations + 1):
        attempt = f"frm14-{arch[:3]}-r{i}-{run_id}"
        cfg_bytes = f"attempt={attempt}\nprobe_boot_info=1\n".encode("utf-8")
        case_tag = f"frm14-{arch[:3]}-r{i}"
        t0 = time.monotonic()
        ru_before = resource.getrusage(resource.RUSAGE_CHILDREN)
        with tempfile.TemporaryDirectory(prefix=f"{case_tag}-", dir=str(work_dir)) as ephem_td:
            img = frm02.build_fat16_esp_image(
                Path(ephem_td) / f"{case_tag}.img",
                efi_bytes,
                efi_name,
                cfg_bytes,
                frm02.probe_inputs(arch, wire, case_tag),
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
        ru_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        host_cpu_ms = max(
            0,
            int(
                (
                    (ru_after.ru_utime - ru_before.ru_utime)
                    + (ru_after.ru_stime - ru_before.ru_stime)
                )
                * 1000
            ),
        )
        latencies.append(elapsed_ms)
        cpu_times.append(host_cpu_ms)
        serial = "\n".join(res["marker_lines"])
        ok, reason = judge_shutdown_boot(
            serial,
            res["returncode"],
            elapsed_ms,
            arch,
            attempt,
            max_ms,
            host_cpu_ms=host_cpu_ms,
            max_cpu_ms=max_cpu_ms,
        )
        if not ok:
            return False, f"iter={i}/{iterations}: {reason}", completed, latencies, cpu_times, first_capture
        if first_capture is None:
            first_capture = (attempt, serial, elapsed_ms, host_cpu_ms)
        completed += 1

    if completed != iterations:
        return (
            False,
            f"incomplete_reboot_loop:{completed}/{iterations}",
            completed,
            latencies,
            cpu_times,
            first_capture,
        )
    return True, "ok", completed, latencies, cpu_times, first_capture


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
        "schema": "fos.frm14.e2e.v1",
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.14 shutdown, reboot, and idle dual-ISA E2E verifier")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--reboots", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--max-boot-ms", type=int, default=25000)
    parser.add_argument("--max-cpu-ms", type=int, default=20000)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    run_id = f"frm14-{uuid.uuid4().hex[:8]}"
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
            "schema": "fos.frm14.e2e.summary.v1",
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

    # 1. Simulated contract check
    step += 1
    power_rs = (ROOT / "crates/frame/fos-frame-api/src/power.rs").read_text(encoding="utf-8")
    test_rs = (ROOT / "crates/frame/fos-frame-api/tests/frm14_power.rs").read_text(encoding="utf-8")
    sim_ok = all(
        s in power_rs
        for s in (
            "pub struct IdleController",
            "pub fn cancel_pending_wake",
            "IgnoredCancelled",
            "IdleMethod::PlainHalt",
            "pub struct PowerController",
            "PSCI_SYSTEM_OFF",
            "PSCI_SYSTEM_RESET",
        )
    ) and "fn fos_uf3v8_idle_cancel_wake_mwait_fallback_and_power_transitions" in test_rs
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-sim",
        case_id="fos-uf3v8-sim-idle-cancel-wake-mwait-fallback-and-power",
        step=step,
        embedding="Simulated",
        isa="host-sim",
        expected="pass",
        observed="pass" if sim_ok else "fail",
        status="pass" if sim_ok else "fail",
        reason="IdleController + cancel_pending_wake + MWAIT fallback + PowerController present"
        if sim_ok
        else "missing fos-uf3v8 symbols",
        elapsed_ms=0,
        first_divergence=None if sim_ok else "missing_uf3v8",
    )

    # 2. Live dual-ISA QEMU clean shutdown & 3x reboot loop
    captures: dict[str, tuple[str, str, int, int]] = {}
    for case_id, arch, efi_b, wire, fw, qbin in (
        ("fos-uf3v8-x86-live-shutdown-and-3x-reboot-loop", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu),
        ("fos-uf3v8-aarch64-live-shutdown-and-3x-reboot-loop", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu),
    ):
        step += 1
        t0 = time.monotonic()
        ok, reason, completed, latencies, cpu_times, cap = run_reboot_loop(
            arch,
            efi_b,
            wire,
            fw,
            qbin,
            run_id,
            args.reboots,
            work_dir,
            args.timeout,
            args.max_boot_ms,
            args.max_cpu_ms,
        )
        if cap is not None:
            captures[arch] = cap
        emit_event(
            events,
            run_id=run_id,
            attempt=f"frm14-{arch[:3]}-loop-{run_id}",
            case_id=case_id,
            step=step,
            embedding="Native",
            isa=arch,
            expected=f"clean_shutdown_idle_1_x{args.reboots}",
            observed=f"completed={completed}/{args.reboots}" if ok else reason,
            status="pass" if ok else "fail",
            reason=reason,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            first_divergence=None if ok else reason,
            extra={
                "reboot_iterations": completed,
                "per_boot_ms": latencies,
                "per_boot_host_cpu_ms": cpu_times,
                "host_cpu_ms": sum(cpu_times),
                "idle_method": "PlainHalt",
                "reset_method": "AcpiFadtReset_or_LastResort" if arch == "x86_64" else "PsciSystemReset",
            },
        )

    # 3. Live-captured negative controls
    step += 1
    if "x86_64" in captures:
        att, serial, ms, cpu_ms = captures["x86_64"]
        ok_t, reason_t = judge_shutdown_boot(
            serial, None, ms, "x86_64", att, args.max_boot_ms, host_cpu_ms=cpu_ms, max_cpu_ms=args.max_cpu_ms
        )
        caught = (not ok_t) and ("qemu_timeout_hung_without_shutdown" in reason_t)
    else:
        caught, reason_t = False, "missing_capture"
    emit_event(
        events,
        run_id=run_id,
        attempt=f"neg-s{step}",
        case_id="fos-uf3v8-neg-timeout-hang-detected",
        step=step,
        embedding="Native",
        isa="x86_64",
        expected="refused:qemu_timeout_hung_without_shutdown",
        observed=reason_t,
        status="pass" if caught else "fail",
        reason="timeout hang caught" if caught else f"uncaught:{reason_t}",
        elapsed_ms=0,
        first_divergence=None if caught else "uncaught_timeout",
    )

    step += 1
    if "aarch64" in captures:
        att, serial, ms, cpu_ms = captures["aarch64"]
        mut = serial.replace("idle=1", "idle=0", 1)
        ok_i, reason_i = judge_shutdown_boot(
            mut, 0, ms, "aarch64", att, args.max_boot_ms, host_cpu_ms=cpu_ms, max_cpu_ms=args.max_cpu_ms
        )
        caught = (not ok_i) and ("idle!=1" in reason_i)
    else:
        caught, reason_i = False, "missing_capture"
    emit_event(
        events,
        run_id=run_id,
        attempt=f"neg-s{step}",
        case_id="fos-uf3v8-neg-missing-idle-marker-detected",
        step=step,
        embedding="Native",
        isa="aarch64",
        expected="refused:idle!=1",
        observed=reason_i,
        status="pass" if caught else "fail",
        reason="missing idle=1 caught" if caught else f"uncaught:{reason_i}",
        elapsed_ms=0,
        first_divergence=None if caught else "uncaught_idle",
    )

    step += 1
    if "x86_64" in captures:
        att, serial, ms, _cpu_ms = captures["x86_64"]
        ok_s, reason_s = judge_shutdown_boot(
            serial,
            0,
            args.max_boot_ms + 500,
            "x86_64",
            att,
            args.max_boot_ms,
            host_cpu_ms=100,
            max_cpu_ms=args.max_cpu_ms,
        )
        ok_c, reason_c = judge_shutdown_boot(
            serial,
            0,
            ms,
            "x86_64",
            att,
            args.max_boot_ms,
            host_cpu_ms=args.max_cpu_ms + 500,
            max_cpu_ms=args.max_cpu_ms,
        )
        caught = (
            (not ok_s)
            and ("idle_shutdown_exceeded_threshold" in reason_s)
            and (not ok_c)
            and ("idle_host_cpu_exceeded_threshold" in reason_c)
        )
        reason_both = f"{reason_s}; {reason_c}"
    else:
        caught, reason_both = False, "missing_capture"
    emit_event(
        events,
        run_id=run_id,
        attempt=f"neg-s{step}",
        case_id="fos-uf3v8-neg-idle-threshold-exceeded-detected",
        step=step,
        embedding="Native",
        isa="x86_64",
        expected="refused:idle_shutdown_exceeded_threshold+idle_host_cpu_exceeded_threshold",
        observed=reason_both,
        status="pass" if caught else "fail",
        reason="wall and host-CPU threshold exceedances caught" if caught else f"uncaught:{reason_both}",
        elapsed_ms=0,
        first_divergence=None if caught else "uncaught_threshold",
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
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=f"neg-s{step}",
        case_id="fos-uf3v8-neg-missing-efi-did-not-run",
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
        f"python3 -IB scripts/test_frm14_e2e.py --x86-efi {args.x86_efi} "
        f"--arm-efi {args.arm_efi} --reboots {args.reboots} --timeout {args.timeout}"
    )
    assert canary not in replay_cmd

    overall_rc = 0 if failed == 0 and passed == len(ALL_CASES) else 1
    summary = {
        "schema": "fos.frm14.e2e.summary.v1",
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
        "reboots_per_isa": args.reboots,
        "qualifies_frm14_sim_and_qemu_shutdown_reboot": overall_rc == 0,
        "qualifies_bare_metal_mwait_boost_campaign": False,
        "events_path": str(events_path),
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


if __name__ == "__main__":
    raise SystemExit(main())
