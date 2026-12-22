#!/usr/bin/env python3
r"""FRM.06 G1 cross-CPU monotonic clock dual-ISA E2E verifier (`fos-i1e28`).

Verifies `FOS_CLOCK:cross_cpu` across BOTH `x86_64` (`q35`) and `aarch64` (`virt`)
at every configured processor count (`1`, `2`, `4`, and largest harness NUMA count:
`12` on `x86_64`, `8` on `aarch64`), plus optional live test-only negative-control
builds (`--features lab-clock-skew` and `--features lab-clock-unlocked`), live-captured
trace negative controls, and missing-EFI exit 2 (`did-not-run`).

Bounded-marker rule (`fos-i1e28`):
  - Only bounded counts and ordered CPU pair indices are permitted on `FOS_CLOCK:cross_cpu`.
  - Any raw timestamp key, missing ordered pair (`pairs_obs < pairs_exp`), backward step
    (`backward != 0`), or unlocked read (`unlocked != 0` or `locked != 1`) fails closed.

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

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

X86_CPU_ARGS = "qemu64,+smep,+smap,+x2apic,+rdrand"
ARM_CPU_ARGS = "max"

X86_NUMA_12_ARGS: list[str] = list(frm02.NUMA_ARGS)

ARM_NUMA_8_ARGS: list[str] = list(frm02.VIRT_NUMA_ARGS)

ALLOWED_KEYS = frozenset({
    "arch",
    "attempt",
    "cpus",
    "expected_cpus",
    "samples",
    "per_cpu_min",
    "pairs_obs",
    "pairs_exp",
    "min_pair",
    "max_pair",
    "backward",
    "unlocked",
    "wraps",
    "locked",
    "acquires",
    "contended",
    "spins",
    "first_backward",
    "first_missing",
    "_ok",
})

BASE_CASES: tuple[str, ...] = (
    "fos-i1e28-x86-1cpu-live",
    "fos-i1e28-x86-2cpu-live",
    "fos-i1e28-x86-4cpu-live",
    "fos-i1e28-x86-12cpu-numa-live",
    "fos-i1e28-aarch64-1cpu-live",
    "fos-i1e28-aarch64-2cpu-live",
    "fos-i1e28-aarch64-4cpu-live",
    "fos-i1e28-aarch64-8cpu-numa-live",
    "fos-i1e28-neg-missing-pair-detected",
    "fos-i1e28-neg-backward-step-detected",
    "fos-i1e28-neg-unlocked-read-detected",
    "fos-i1e28-neg-raw-timestamp-key-detected",
    "fos-i1e28-neg-missing-efi-did-not-run",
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


def parse_cross_cpu_lines(serial: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    prefix = "FOS_CLOCK:cross_cpu "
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


def judge_cross_cpu_marker(
    serial: str,
    arch: str,
    attempt: str,
    expected_cpus: int,
    min_samples_per_cpu: int = 64,
) -> tuple[bool, str, dict[str, str]]:
    lines = parse_cross_cpu_lines(serial)
    matched = [kv for kv in lines if kv.get("arch") == arch and kv.get("attempt") == attempt]
    if not matched:
        return False, f"missing_cross_cpu_marker:{arch}:{attempt}", {}
    if len(matched) != 1:
        return False, f"duplicate_cross_cpu_marker:count={len(matched)}", matched[0]
    kv = matched[0]
    foreign_keys = sorted(set(kv.keys()) - ALLOWED_KEYS)
    if foreign_keys:
        return False, f"disallowed_or_raw_timestamp_keys:{','.join(foreign_keys)}", kv

    def _int(key: str) -> int | None:
        try:
            return int(kv[key])
        except (KeyError, ValueError):
            return None

    cpus = _int("cpus")
    exp_cpus = _int("expected_cpus")
    samples = _int("samples")
    per_cpu_min = _int("per_cpu_min")
    pairs_obs = _int("pairs_obs")
    pairs_exp = _int("pairs_exp")
    min_pair = _int("min_pair")
    backward = _int("backward")
    unlocked = _int("unlocked")
    locked = _int("locked")
    acquires = _int("acquires")

    if any(
        v is None
        for v in (
            cpus,
            exp_cpus,
            samples,
            per_cpu_min,
            pairs_obs,
            pairs_exp,
            min_pair,
            backward,
            unlocked,
            locked,
            acquires,
        )
    ):
        return False, "malformed_numeric_fields", kv

    assert cpus is not None and exp_cpus is not None and samples is not None
    assert per_cpu_min is not None and pairs_obs is not None and pairs_exp is not None
    assert min_pair is not None and backward is not None and unlocked is not None
    assert locked is not None and acquires is not None

    if locked != 1 or unlocked != 0:
        return False, f"unlocked_clock_read:locked={locked},unlocked={unlocked}", kv
    if backward != 0 or "first_backward" in kv:
        return False, f"backward_clock_step:backward={backward},first={kv.get('first_backward')}", kv
    if cpus != expected_cpus or exp_cpus != expected_cpus:
        return False, f"cpu_count_mismatch:cpus={cpus},expected_cpus={exp_cpus},want={expected_cpus}", kv
    want_pairs = expected_cpus * max(0, expected_cpus - 1)
    if pairs_exp != want_pairs or pairs_obs != want_pairs or "first_missing" in kv:
        return (
            False,
            f"missing_cpu_pair:obs={pairs_obs},exp={pairs_exp},want={want_pairs},first={kv.get('first_missing')}",
            kv,
        )
    if expected_cpus >= 2 and min_pair < 1:
        return False, f"zero_min_pair_count:{min_pair}", kv
    if per_cpu_min < min_samples_per_cpu or samples < expected_cpus * min_samples_per_cpu:
        return False, f"insufficient_samples:samples={samples},per_cpu_min={per_cpu_min}", kv
    if acquires < samples:
        return False, f"lock_acquires_below_samples:acquires={acquires}<samples={samples}", kv
    if kv.get("_ok") != "1":
        return False, "marker_tail_not_ok", kv
    return True, "ok", kv


def run_guest(
    arch: str,
    efi_bytes: bytes,
    wire: bytes,
    fw: Path,
    qemu_bin: str,
    attempt: str,
    extra_args: list[str],
    work_dir: Path,
    timeout: int,
) -> tuple[str, int | None, int]:
    efi_name = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    machine = "q35" if arch == "x86_64" else "virt,gic-version=3"
    cpu_arg = X86_CPU_ARGS if arch == "x86_64" else ARM_CPU_ARGS
    cfg_bytes = f"attempt={attempt}\nprobe_boot_info=1\n".encode("utf-8")
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"{attempt}-", dir=str(work_dir)) as ephem_td:
        img = frm02.build_fat16_esp_image(
            Path(ephem_td) / f"{attempt}.img",
            efi_bytes,
            efi_name,
            cfg_bytes,
            frm02.probe_inputs(arch, wire, attempt),
            disk_signature=secrets.randbits(32),
        )
        mem_args = [] if "-m" in extra_args else ["-m", "128M"]
        argv = [
            qemu_bin,
            "-machine",
            machine,
            "-cpu",
            cpu_arg,
            *mem_args,
            "-nographic",
            "-serial",
            "stdio",
            "-monitor",
            "none",
            "-no-reboot",
            *frm02.vector_args(),
            *frm02.nic_args(attempt, extra_args),
            *frm02.console_args(img),
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={fw}",
            *frm02.firmware_vars(arch, str(fw), img, None),
            "-drive",
            f"if=virtio,format=raw,file={img}",
            *extra_args,
        ]
        rc, raw_out, _stop = lab06.watch_qemu_serial(
            argv, cap_sec=float(max(timeout * 3, 90)), quiet_sec=float(timeout)
        )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    serial = lab06.serial_text(raw_out)
    return serial, rc, elapsed_ms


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
        "schema": "fos.frm06.cross_cpu.e2e.v1",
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
    parser = argparse.ArgumentParser(description="FRM.06 cross-CPU monotonic clock dual-ISA E2E verifier")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--skew-x86-efi", type=Path, default=None)
    parser.add_argument("--unlocked-x86-efi", type=Path, default=None)
    parser.add_argument("--skew-arm-efi", type=Path, default=None)
    parser.add_argument("--unlocked-arm-efi", type=Path, default=None)
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    run_id = f"frm06-xcpu-{uuid.uuid4().hex[:8]}"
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

    planned_cases = list(BASE_CASES)
    neg_builds: list[tuple[str, str, Path, str]] = []
    if args.skew_x86_efi is not None:
        planned_cases.append("fos-i1e28-live-neg-build-x86-skew")
        neg_builds.append(("fos-i1e28-live-neg-build-x86-skew", "x86_64", args.skew_x86_efi, "backward_clock_step"))
    if args.unlocked_x86_efi is not None:
        planned_cases.append("fos-i1e28-live-neg-build-x86-unlocked")
        neg_builds.append(("fos-i1e28-live-neg-build-x86-unlocked", "x86_64", args.unlocked_x86_efi, "unlocked_clock_read"))
    if args.skew_arm_efi is not None:
        planned_cases.append("fos-i1e28-live-neg-build-aarch64-skew")
        neg_builds.append(("fos-i1e28-live-neg-build-aarch64-skew", "aarch64", args.skew_arm_efi, "backward_clock_step"))
    if args.unlocked_arm_efi is not None:
        planned_cases.append("fos-i1e28-live-neg-build-aarch64-unlocked")
        neg_builds.append(("fos-i1e28-live-neg-build-aarch64-unlocked", "aarch64", args.unlocked_arm_efi, "unlocked_clock_read"))

    missing: list[str] = []
    if not args.x86_efi.is_file():
        missing.append(f"missing x86_64 EFI: {args.x86_efi}")
    if not args.arm_efi.is_file():
        missing.append(f"missing aarch64 EFI: {args.arm_efi}")
    for cid, _isa, p, _expect in neg_builds:
        if not p.is_file():
            missing.append(f"missing negative-control EFI for {cid}: {p}")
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
            "schema": "fos.frm06.cross_cpu.e2e.summary.v1",
            "run_id": run_id,
            "tree": tree,
            "status": "did_not_run",
            "missing": missing,
            "expected": len(planned_cases),
            "passed": 0,
            "failed": 0,
            "unrun": len(planned_cases),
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

    matrix: list[tuple[str, str, bytes, bytes, Path, str, int, list[str]]] = [
        ("fos-i1e28-x86-1cpu-live", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu, 1, []),
        ("fos-i1e28-x86-2cpu-live", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu, 2, ["-smp", "2"]),
        ("fos-i1e28-x86-4cpu-live", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu, 4, ["-smp", "4"]),
        ("fos-i1e28-x86-12cpu-numa-live", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu, 12, X86_NUMA_12_ARGS),
        ("fos-i1e28-aarch64-1cpu-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 1, []),
        ("fos-i1e28-aarch64-2cpu-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 2, ["-smp", "2"]),
        ("fos-i1e28-aarch64-4cpu-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 4, ["-smp", "4"]),
        ("fos-i1e28-aarch64-8cpu-numa-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 8, ARM_NUMA_8_ARGS),
    ]

    captures: dict[str, tuple[str, str, int]] = {}
    for cid, arch, efi_b, wire, fw, qbin, ncpus, extra_args in matrix:
        step += 1
        attempt = f"xcpu-{arch[:3]}-{ncpus}c-{run_id}"
        serial, rc, elapsed_ms = run_guest(
            arch, efi_b, wire, fw, qbin, attempt, extra_args, work_dir, args.timeout
        )
        ok, reason, kv = judge_cross_cpu_marker(serial, arch, attempt, ncpus)
        if ok and rc != 0:
            ok, reason = False, f"qemu_exit:{rc}"
        if ok and ncpus == 4:
            captures[arch] = (attempt, serial, ncpus)
        emit_event(
            events,
            run_id=run_id,
            attempt=attempt,
            case_id=cid,
            step=step,
            embedding="Native",
            isa=arch,
            expected=f"cpus={ncpus},pairs={ncpus * max(0, ncpus - 1)},backward=0,locked=1",
            observed=f"cpus={kv.get('cpus')},pairs={kv.get('pairs_obs')}/{kv.get('pairs_exp')},backward={kv.get('backward')},locked={kv.get('locked')}",
            status="pass" if ok else "fail",
            reason=reason,
            elapsed_ms=elapsed_ms,
            first_divergence=None if ok else reason,
            extra={
                "configured_cpus": ncpus,
                "samples": kv.get("samples"),
                "per_cpu_min": kv.get("per_cpu_min"),
                "min_pair": kv.get("min_pair"),
                "max_pair": kv.get("max_pair"),
                "acquires": kv.get("acquires"),
                "contended": kv.get("contended"),
                "wraps": kv.get("wraps"),
            },
        )

    # Optional live test-only negative-control EFI builds (`lab-clock-skew`, `lab-clock-unlocked`).
    for cid, arch, efi_path, expect_err in neg_builds:
        step += 1
        attempt = f"xcpu-neg-{arch[:3]}-{step}-{run_id}"
        wire = x86_wire if arch == "x86_64" else arm_wire
        fw = ovmf if arch == "x86_64" else aavmf
        qbin = x86_qemu if arch == "x86_64" else arm_qemu
        serial, _rc, elapsed_ms = run_guest(
            arch, efi_path.read_bytes(), wire, fw, qbin, attempt, ["-smp", "2"], work_dir, args.timeout
        )
        ok_j, reason_j, kv = judge_cross_cpu_marker(serial, arch, attempt, 2)
        caught = (not ok_j) and (expect_err in reason_j)
        emit_event(
            events,
            run_id=run_id,
            attempt=attempt,
            case_id=cid,
            step=step,
            embedding="Native",
            isa=arch,
            expected=f"refused:{expect_err}",
            observed=reason_j,
            status="pass" if caught else "fail",
            reason=f"live negative build caught ({expect_err})" if caught else f"uncaught:{reason_j}",
            elapsed_ms=elapsed_ms,
            first_divergence=None if caught else f"uncaught:{reason_j}",
            extra={"efi_sha256": sha256_bytes(efi_path.read_bytes()), "marker": kv},
        )

    # Live-captured trace negative controls
    for cid, arch, mut_fn, expect_sub in (
        (
            "fos-i1e28-neg-missing-pair-detected",
            "x86_64",
            lambda s: s.replace("pairs_obs=12", "pairs_obs=11", 1),
            "missing_cpu_pair",
        ),
        (
            "fos-i1e28-neg-backward-step-detected",
            "aarch64",
            lambda s: s.replace("backward=0", "backward=1", 1),
            "backward_clock_step",
        ),
        (
            "fos-i1e28-neg-unlocked-read-detected",
            "x86_64",
            lambda s: s.replace(" unlocked=0 ", " unlocked=1 ", 1).replace(" locked=1 ", " locked=0 ", 1),
            "unlocked_clock_read",
        ),
        (
            "fos-i1e28-neg-raw-timestamp-key-detected",
            "aarch64",
            lambda s: s.replace("wraps=", "raw_tsc=12345 wraps=", 1),
            "disallowed_or_raw_timestamp_keys",
        ),
    ):
        step += 1
        if arch in captures:
            att, ser, ncpus = captures[arch]
            ok_m, reason_m, _kv = judge_cross_cpu_marker(mut_fn(ser), arch, att, ncpus)
            caught = (not ok_m) and (expect_sub in reason_m)
        else:
            caught, reason_m = False, "missing_live_capture"
        emit_event(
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

    # Real subprocess missing-EFI exit 2 control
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
    emit_event(
        events,
        run_id=run_id,
        attempt=f"neg-s{step}",
        case_id="fos-i1e28-neg-missing-efi-did-not-run",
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
    expected_set = set(planned_cases)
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
        f"python3 -IB scripts/test_frm06_cross_cpu_e2e.py --x86-efi {args.x86_efi} "
        f"--arm-efi {args.arm_efi} --timeout {args.timeout}"
    )
    assert canary not in replay_cmd

    overall_rc = 0 if failed == 0 and passed == len(planned_cases) else 1
    summary = {
        "schema": "fos.frm06.cross_cpu.e2e.summary.v1",
        "run_id": run_id,
        "tree": tree,
        "x86_efi_sha256": x86_sha,
        "arm_efi_sha256": arm_sha,
        "expected": len(planned_cases),
        "passed": passed,
        "failed": failed,
        "unrun": len(missing_cases),
        "missing_cases": missing_cases,
        "foreign_cases": foreign_cases,
        "duplicate_cases": dup_cases,
        "qualifies_qemu_tcg_dual_isa_cross_cpu_clock": overall_rc == 0,
        "qualifies_kvm_cross_cpu_clock": False,
        "events_path": str(events_path),
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


if __name__ == "__main__":
    raise SystemExit(main())
