#!/usr/bin/env python3
r"""NUC.03 G1 multicore secondary-CPU scheduler dual-ISA E2E verifier (`fos-gmu0o.3.2`).

Exercises the real booted `fos-boot.efi` images on BOTH `x86_64` (`q35`) and
`aarch64` (`virt`) at 1, 2, 4, and the largest configured harness processor counts
(`12`-CPU 2-socket NUMA on `x86_64`, `8`-CPU 2-socket NUMA on `aarch64`):
  - Requires `FOS_CLOCK:cross_cpu ... ok` (`fos-i1e28` cross-CPU monotonic clock).
  - Requires `FOS_SCHED:smp ... ok` (`fos-gmu0o.3.2` lock-sharded per-CPU `SmpScheduler`):
      * Every online CPU dispatches scheduled threads (`active_cpus == online`, `min_disp >= 1`)
      * Zero shared run-queue locks (`unique_locks == cpus`)
      * Total completed work equals submitted work (`work=W/W`, `counter=W`)
      * Forced cross-CPU migration succeeds on multi-CPU boots (`migrations >= 1`, `wakes >= 1`)
      * Register patterns survive migration bit-for-bit (`reg_err=0`)
      * Single-queue membership preserved (`dq_err=0`, `drop_wake=0`)
      * Per-object linearizability holds for Channel, Port, and HandleSlot (`lin_objs=3/3`)
  - Exercises live-captured negative controls (dropped wake, double-queued thread,
    unlocked shared counter, shared run-queue lock, register corruption, broken
    linearizability, idle secondary CPU) and real subprocess missing-EFI exit 2.

Strict Doctrine C5 exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite EFI, firmware, or QEMU runner)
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
import test_frm06_cross_cpu_e2e as xcpu  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

ALL_CASES: tuple[str, ...] = (
    "fos-gmu0o.3.2-x86-1cpu-live",
    "fos-gmu0o.3.2-x86-2cpu-live",
    "fos-gmu0o.3.2-x86-4cpu-live",
    "fos-gmu0o.3.2-x86-12cpu-numa-live",
    "fos-gmu0o.3.2-aarch64-1cpu-live",
    "fos-gmu0o.3.2-aarch64-2cpu-live",
    "fos-gmu0o.3.2-aarch64-4cpu-live",
    "fos-gmu0o.3.2-aarch64-8cpu-numa-live",
    "fos-gmu0o.3.2-neg-dropped-wake-detected",
    "fos-gmu0o.3.2-neg-double-queued-detected",
    "fos-gmu0o.3.2-neg-unlocked-counter-detected",
    "fos-gmu0o.3.2-neg-shared-queue-lock-detected",
    "fos-gmu0o.3.2-neg-reg-corruption-detected",
    "fos-gmu0o.3.2-neg-linearizability-break-detected",
    "fos-gmu0o.3.2-neg-idle-secondary-detected",
    "fos-gmu0o.3.2-neg-missing-efi-did-not-run",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_sched_smp_lines(serial: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    prefix = "FOS_SCHED:smp "
    for raw in serial.splitlines():
        line = raw.strip()
        if not line.startswith(prefix):
            continue
        tokens = line[len(prefix) :].split()
        kv: dict[str, str] = {}
        ok_tail = False
        fail_tail = False
        for tok in tokens:
            if tok == "ok":
                ok_tail = True
            elif tok == "fail":
                fail_tail = True
            elif "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
        kv["_ok"] = "1" if (ok_tail and not fail_tail) else "0"
        out.append(kv)
    return out


def judge_sched_smp(serial: str, arch: str, attempt: str, expected_cpus: int) -> tuple[bool, str, dict[str, str]]:
    clk_ok, clk_reason, _ = xcpu.judge_cross_cpu_marker(serial, arch, attempt, expected_cpus)
    if not clk_ok:
        return False, f"cross_cpu_clock_failed:{clk_reason}", {}

    lines = parse_sched_smp_lines(serial)
    matched = [kv for kv in lines if kv.get("arch") == arch and kv.get("attempt") == attempt]
    if not matched:
        return False, f"missing_sched_smp_marker:{arch}:{attempt}", {}
    if len(matched) != 1:
        return False, f"duplicate_sched_smp_marker:count={len(matched)}", matched[0]
    kv = matched[0]

    def _int(key: str) -> int | None:
        try:
            return int(kv[key])
        except (KeyError, ValueError):
            return None

    def _pair(key: str) -> tuple[int, int] | None:
        raw = kv.get(key, "")
        if "/" not in raw:
            return None
        a, b = raw.split("/", 1)
        try:
            return int(a), int(b)
        except ValueError:
            return None

    cpus = _int("cpus")
    online = _int("online")
    unique_locks = _int("unique_locks")
    active_cpus = _int("active_cpus")
    min_disp = _int("min_disp")
    counter = _int("counter")
    migrations = _int("migrations")
    wakes = _int("wakes")
    reg_err = _int("reg_err")
    dq_err = _int("dq_err")
    drop_wake = _int("drop_wake")
    work = _pair("work")
    lin_objs = _pair("lin_objs")

    if any(
        v is None
        for v in (
            cpus,
            online,
            unique_locks,
            active_cpus,
            min_disp,
            counter,
            migrations,
            wakes,
            reg_err,
            dq_err,
            drop_wake,
            work,
            lin_objs,
        )
    ):
        return False, "malformed_sched_smp_fields", kv

    assert cpus is not None and online is not None and unique_locks is not None
    assert active_cpus is not None and min_disp is not None and counter is not None
    assert migrations is not None and wakes is not None and reg_err is not None
    assert dq_err is not None and drop_wake is not None and work is not None and lin_objs is not None

    work_done, work_sub = work
    lin_ok, lin_total = lin_objs

    if drop_wake != 0:
        return False, f"dropped_wake_detected:drop_wake={drop_wake}", kv
    if dq_err != 0:
        return False, f"double_queued_detected:dq_err={dq_err}", kv
    if reg_err != 0:
        return False, f"reg_corruption_detected:reg_err={reg_err}", kv
    if unique_locks != cpus or cpus != expected_cpus or online != expected_cpus:
        return False, f"shared_queue_lock_or_cpu_mismatch:locks={unique_locks},cpus={cpus},online={online},want={expected_cpus}", kv
    if active_cpus != online or min_disp < 1:
        return False, f"idle_secondary_cpu:active={active_cpus}/{online},min_disp={min_disp}", kv
    if work_sub <= 0 or work_done != work_sub:
        return False, f"work_incomplete:{work_done}/{work_sub}", kv
    if counter != work_sub:
        return False, f"unlocked_shared_counter_mismatch:counter={counter},want={work_sub}", kv
    if lin_total != 3 or lin_ok != lin_total:
        return False, f"linearizability_failed:{lin_ok}/{lin_total}", kv
    if expected_cpus >= 2 and (migrations < 1 or wakes < 1):
        return False, f"no_cross_cpu_migration:migrations={migrations},wakes={wakes}", kv
    if kv.get("_ok") != "1":
        return False, "sched_smp_tail_not_ok", kv
    return True, "ok", kv


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NUC.03 multicore secondary-CPU scheduler dual-ISA E2E verifier")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    run_id = f"nuc03-smp-{uuid.uuid4().hex[:8]}"
    tree = xcpu.current_git_tree()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    events: list[dict[str, object]] = []
    step = 0

    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=xcpu.safe_scratch_base()))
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
            "schema": "fos.nuc03.smp.e2e.summary.v1",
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

    matrix = [
        ("fos-gmu0o.3.2-x86-1cpu-live", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu, 1, []),
        ("fos-gmu0o.3.2-x86-2cpu-live", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu, 2, ["-smp", "2"]),
        ("fos-gmu0o.3.2-x86-4cpu-live", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu, 4, ["-smp", "4"]),
        ("fos-gmu0o.3.2-x86-12cpu-numa-live", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu, 12, xcpu.X86_NUMA_12_ARGS),
        ("fos-gmu0o.3.2-aarch64-1cpu-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 1, []),
        ("fos-gmu0o.3.2-aarch64-2cpu-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 2, ["-smp", "2"]),
        ("fos-gmu0o.3.2-aarch64-4cpu-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 4, ["-smp", "4"]),
        ("fos-gmu0o.3.2-aarch64-8cpu-numa-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 8, xcpu.ARM_NUMA_8_ARGS),
    ]

    captures: dict[str, tuple[str, str, int]] = {}
    for cid, arch, efi_b, wire, fw, qbin, ncpus, extra_args in matrix:
        step += 1
        attempt = f"smp-{arch[:3]}-{ncpus}c-{run_id}"
        serial, rc, elapsed_ms = xcpu.run_guest(
            arch, efi_b, wire, fw, qbin, attempt, extra_args, work_dir, args.timeout
        )
        ok, reason, kv = judge_sched_smp(serial, arch, attempt, ncpus)
        if ok and rc != 0:
            ok, reason = False, f"qemu_exit:{rc}"
        if ok and ncpus == 4:
            captures[arch] = (attempt, serial, ncpus)
        xcpu.emit_event(
            events,
            run_id=run_id,
            attempt=attempt,
            case_id=cid,
            step=step,
            embedding="Native",
            isa=arch,
            expected=f"cpus={ncpus},unique_locks={ncpus},active={ncpus},lin=3/3",
            observed=f"cpus={kv.get('cpus')},locks={kv.get('unique_locks')},active={kv.get('active_cpus')},work={kv.get('work')},mig={kv.get('migrations')},steals={kv.get('steals')}",
            status="pass" if ok else "fail",
            reason=reason,
            elapsed_ms=elapsed_ms,
            first_divergence=None if ok else reason,
            extra={"configured_cpus": ncpus, "marker": kv},
        )

    for cid, arch, mut_fn, expect_sub in (
        ("fos-gmu0o.3.2-neg-dropped-wake-detected", "x86_64", lambda s: s.replace("drop_wake=0", "drop_wake=1", 1), "dropped_wake_detected"),
        ("fos-gmu0o.3.2-neg-double-queued-detected", "aarch64", lambda s: s.replace("dq_err=0", "dq_err=1", 1), "double_queued_detected"),
        ("fos-gmu0o.3.2-neg-unlocked-counter-detected", "x86_64", lambda s: s.replace("counter=32", "counter=31", 1), "unlocked_shared_counter_mismatch"),
        ("fos-gmu0o.3.2-neg-shared-queue-lock-detected", "aarch64", lambda s: s.replace("unique_locks=4", "unique_locks=1", 1), "shared_queue_lock_or_cpu_mismatch"),
        ("fos-gmu0o.3.2-neg-reg-corruption-detected", "x86_64", lambda s: s.replace("reg_err=0", "reg_err=1", 1), "reg_corruption_detected"),
        ("fos-gmu0o.3.2-neg-linearizability-break-detected", "aarch64", lambda s: s.replace("lin_objs=3/3", "lin_objs=2/3", 1), "linearizability_failed"),
        ("fos-gmu0o.3.2-neg-idle-secondary-detected", "x86_64", lambda s: s.replace("active_cpus=4", "active_cpus=3", 1), "idle_secondary_cpu"),
    ):
        step += 1
        if arch in captures:
            att, ser, ncpus = captures[arch]
            ok_m, reason_m, _kv = judge_sched_smp(mut_fn(ser), arch, att, ncpus)
            caught = (not ok_m) and (expect_sub in reason_m)
        else:
            caught, reason_m = False, "missing_live_capture"
        xcpu.emit_event(
            events,
            run_id=run_id,
            attempt=f"neg-s{step}",
            case_id=cid,
            step=step,
            embedding="Native",
            isa=arch,
            expected=f"refused:{expect_sub}",
            observed=reason_m,
            status="pass" if caught else "fail",
            reason=f"caught:{expect_sub}" if caught else f"uncaught:{reason_m}",
            elapsed_ms=0,
            first_divergence=None if caught else f"uncaught:{reason_m}",
        )

    step += 1
    t_noefi = time.monotonic()
    noefi_proc = subprocess.run(
        [
            sys.executable,
            "-IB",
            str(Path(__file__).resolve()),
            "--x86-efi",
            str(work_dir / "nonexistent-x86.efi"),
            "--arm-efi",
            str(work_dir / "nonexistent-arm.efi"),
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
        and noefi_json.get("exit_code") == 2
    )
    xcpu.emit_event(
        events,
        run_id=run_id,
        attempt=f"neg-s{step}",
        case_id="fos-gmu0o.3.2-neg-missing-efi-did-not-run",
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
        f"python3 -IB scripts/test_nuc03_smp_e2e.py --x86-efi {args.x86_efi} "
        f"--arm-efi {args.arm_efi} --timeout {args.timeout}"
    )
    assert canary not in replay_cmd

    overall_rc = 0 if failed == 0 and passed == len(ALL_CASES) else 1
    summary = {
        "schema": "fos.nuc03.smp.e2e.summary.v1",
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
        "qualifies_qemu_tcg_dual_isa_smp_sched": overall_rc == 0,
        "events_path": str(events_path),
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


if __name__ == "__main__":
    raise SystemExit(main())
