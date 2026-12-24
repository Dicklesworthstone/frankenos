#!/usr/bin/env python3
r"""FRM.06 G1 cross-CPU monotonic clock dual-ISA E2E verifier (`fos-i1e28`).

Verifies `FOS_CLOCK:cross_cpu` across BOTH `x86_64` (`q35`) and `aarch64` (`virt`)
at every configured processor count (`1`, `2`, `4`, and largest harness NUMA count:
`12` on `x86_64`, `8` on `aarch64`), plus optional live test-only negative-control
builds (`--features lab-clock-skew` and `--features lab-clock-unlocked`), live-captured
trace negative controls, and missing-EFI exit 2 (`did-not-run`).

`--kvm` runs only the x86_64 image, on real processors through KVM: 2, 4 and 8 CPUs, with the
TSC-deadline and the invariant-TSC bit each shown and hidden, `KVM_BOOTS` boots each. Emulation
executes a guest's instructions in order, so it cannot show a clock that is read before the lock
is held; a real processor does (`fos-i1e28`: 25 of 60 boots stepped back before the read was
ordered). It has neither bit and no KVM clock, so only here does a guest take the other two timer
routes of plan §6.5 (`fos-qoppz.1`). Every boot must take the route of the bits it shows, wake its
deadlines in order and never early by the ACPI PM timer, and agree with that timer if it keeps its
time by KVM's clock. A host without a usable KVM device or with other firmware is did-not-run and
never falls back to emulation:

  python3 -IB scripts/test_frm06_cross_cpu_e2e.py --kvm --x86-efi fos-boot.efi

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
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import platform
import re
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
import test_frm06_e2e as frm06  # noqa: E402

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

# Fixed before the run. Four guests at a time keep the lane under a minute.
KVM_BOOTS = 5
KVM_AT_ONCE = 4
KVM_CPUS = (2, 4, 8)
# The processor of each cell, the two bits its guest must show and the route plan §6.5 gives them.
# QEMU offers the invariant bit only to a guest that cannot migrate.
KVM_CELLS = {
    f"deadline{deadline}-invtsc{invariant}": (
        ",".join((
            "host",
            f"{'+' if deadline else '-'}tsc-deadline",
            "migratable=no,+invtsc" if invariant else "-invtsc",
        )),
        f"tsc_deadline={deadline} invtsc={invariant}",
        "X86Paravirtual" if not invariant else "X86TscDeadline" if deadline else "X86CalibratedLapicAcpiPm",
    )
    for deadline in (1, 0) for invariant in (1, 0)
}
# `OVMF_CODE_4M.fd` of OVMF 2025.11-3ubuntu7.4. Other firmware is another platform.
KVM_FIRMWARE = "0d362a7daf354c9b16cf6b257f6853a3e4e10b274de414060652b33d4e8f3730"
PARAVIRT_LINE = re.compile(
    r"FOS_CLOCK:paravirt arch=x86_64 attempt=(\S+) clock_ns=(\d+) ref_ns=(\d+) ok"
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
    *,
    kvm_cpu: str | None = None,
    config: str = "",
) -> tuple[str, int | None, int]:
    efi_name = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    machine = "q35,accel=kvm" if kvm_cpu else "q35" if arch == "x86_64" else "virt,gic-version=3"
    cpu_arg = kvm_cpu or (X86_CPU_ARGS if arch == "x86_64" else ARM_CPU_ARGS)
    cfg_bytes = f"attempt={attempt}\nprobe_boot_info=1\n{config}".encode("utf-8")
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


def judge_kvm_route(serial: str, attempt: str, route: str) -> tuple[str, dict[str, str]]:
    """The wakes of the timer that `route` names and, on KVM's clock, how it agrees with the PM timer."""
    reason, obs = frm06.judge_interrupts("x86_64", attempt, serial, route)
    if reason != "ok":
        return f"timer_route:{reason}", {}
    kv = {"early_ppm": str(obs["early_ppm"])}
    lines = [line.strip() for line in serial.splitlines() if line.startswith("FOS_CLOCK:paravirt")]
    if route != "X86Paravirtual":
        return ("paravirt_clock_on_another_route" if lines else "ok"), kv
    match = PARAVIRT_LINE.fullmatch(lines[0]) if len(lines) == 1 else None
    if match is None or match[1] != attempt:
        return "paravirt_clock_refused", kv
    clock, ref = int(match[2]), int(match[3])
    # Both ran at least until the last deadline.
    if ref < max(frm02.DEADLINES_NS) or abs(clock - ref) * 1_000_000 > frm02.MAX_EARLY_PPM * ref:
        return f"paravirt_clock_off:{clock}/{ref}", kv
    kv["clock_ppm"] = str(abs(clock - ref) * 1_000_000 // ref)
    return "ok", kv


def judge_kvm_boot(serial: str, attempt: str, rc: int | None, cpus: int, cell: str) -> tuple[str, dict[str, str]]:
    """One KVM boot: the guest saw the processor of its cell, took its route, and no clock stepped back."""
    _cpu, shown, route = KVM_CELLS[cell]
    # What the guest itself read from CPUID.
    handoff = [line for line in serial.splitlines()
               if line.startswith("FOS_BOOT:handoff ") and f" attempt={attempt} " in line]
    if len(handoff) != 1 or not set(shown.split()) <= set(handoff[0].split()):
        return f"guest_did_not_see:{shown}", {}
    reason, timer = judge_kvm_route(serial, attempt, route)
    if reason != "ok":
        return reason, timer
    ok, reason, kv = judge_cross_cpu_marker(serial, "x86_64", attempt, cpus)
    return f"qemu_exit:{rc}" if ok and rc != 0 else reason, timer | kv


def main_kvm(efi: Path, device: Path, timeout: int) -> int:
    """Run the x86_64 image on real processors. Exit 2 where KVM, the image or QEMU is missing."""
    run_id = f"frm06-kvm-{uuid.uuid4().hex[:8]}"
    cells = [(f"fos-i1e28-x86-kvm-{cell}-{n}cpu", cell, n) for cell in KVM_CELLS for n in KVM_CPUS]
    controls = ("fos-i1e28-kvm-neg-backward-step-detected", "fos-i1e28-kvm-neg-wrong-cell-detected",
                "fos-qoppz.1-kvm-neg-claims-masked-deadline", "fos-qoppz.1-kvm-neg-wrong-route-detected",
                "fos-qoppz.1-kvm-neg-early-wake-detected", "fos-qoppz.1-kvm-neg-clock-drift-detected",
                "fos-i1e28-kvm-neg-no-device-did-not-run")
    planned = [cid for cid, _cell, _n in cells] + list(controls)
    qemu = shutil.which("qemu-system-x86_64")
    fw = lab06.find_edk2_firmware("x86_64")
    missing = [what for what, there in (
        (f"x86_64 EFI: {efi}", efi.is_file()),
        ("qemu-system-x86_64", qemu is not None),
        ("OVMF firmware", fw is not None),
        (f"the firmware this lane pins: sha256 {KVM_FIRMWARE}",
         fw is not None and sha256_bytes(Path(fw).read_bytes()) == KVM_FIRMWARE),
        (f"readable and writable KVM device: {device}", os.access(device, os.R_OK | os.W_OK)),
        ("x86_64 host", platform.machine() == "x86_64"),
    ) if not there]
    summary: dict[str, object] = {
        "schema": "fos.frm06.cross_cpu.e2e.summary.v1",
        "run_id": run_id,
        "tree": current_git_tree(),
        "expected": len(planned),
        "boots_per_cell": KVM_BOOTS,
    }
    if missing:
        summary |= {"status": "did_not_run", "missing": missing, "passed": 0, "failed": 0,
                    "unrun": len(planned), "exit_code": 2}
        print(json.dumps(summary, sort_keys=True))
        return 2
    assert qemu is not None and fw is not None

    efi_bytes = efi.read_bytes()
    wire = frm01.encode_boot_info(frm01.staging_inputs("x86_64")[0])
    frm01.decode_and_validate_boot_info(wire)
    model = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                  if line.startswith("model name")), "unknown")
    version = subprocess.run([qemu, "--version"], capture_output=True, text=True, check=False).stdout
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=safe_scratch_base()))
    events: list[dict[str, object]] = []
    captures: dict[str, tuple[str, str, int]] = {}

    def boot(job: tuple[str, str, int, int]) -> tuple[str, str, dict[str, str], str, str, int]:
        cid, cell, n, turn = job
        attempt = f"kvm-{cell}-{n}c-{turn}-{run_id}"
        serial, rc, ms = run_guest("x86_64", efi_bytes, wire, Path(fw), qemu, attempt, ["-smp", str(n)],
                                   work_dir, timeout, kvm_cpu=KVM_CELLS[cell][0])
        reason, kv = judge_kvm_boot(serial, attempt, rc, n, cell)
        return cid, reason, kv, attempt, serial, ms

    jobs = [(cid, cell, n, turn) for turn in range(KVM_BOOTS) for cid, cell, n in cells]
    results: dict[str, list[tuple[str, dict[str, str], int]]] = {cid: [] for cid, _cell, _n in cells}
    with concurrent.futures.ThreadPoolExecutor(KVM_AT_ONCE) as pool:
        for cid, reason, kv, attempt, serial, ms in pool.map(boot, jobs):
            results[cid].append((reason, kv, ms))
            if reason == "ok":
                captures.setdefault(cid, (attempt, serial, ms))
    for step, (cid, cell, n) in enumerate(cells, 1):
        rows = results[cid]
        bad = [reason for reason, _kv, _ms in rows if reason != "ok"]
        emit_event(
            events, run_id=run_id, attempt=f"kvm-{cell}-{n}c-*-{run_id}", case_id=cid, step=step,
            embedding="Native", isa="x86_64",
            expected=f"boots={KVM_BOOTS},cpus={n},pairs={n * (n - 1)},backward=0,{KVM_CELLS[cell][1]},"
                     f"source={KVM_CELLS[cell][2]}",
            observed=f"boots={len(rows)},passed={len(rows) - len(bad)}",
            status="pass" if len(rows) == KVM_BOOTS and not bad else "fail",
            reason=bad[0] if bad else "ok", elapsed_ms=sum(ms for _reason, _kv, ms in rows),
            first_divergence=bad[0] if bad else None,
            extra={"configured_cpus": n, "refusals": dict(Counter(bad)),
                   "samples": sum(int(kv.get("samples", 0)) for _reason, kv, _ms in rows),
                   "early_ppm": sorted(int(kv["early_ppm"]) for _reason, kv, _ms in rows if "early_ppm" in kv),
                   "clock_ppm": sorted(int(kv["clock_ppm"]) for _reason, kv, _ms in rows if "clock_ppm" in kv)},
        )

    # Each a boot of the cell `taken` with one thing changed, judged as a boot of `cell`.
    plain, masked, hidden = "deadline1-invtsc1", "deadline0-invtsc1", "deadline1-invtsc0"
    for cid, change, taken, cell, expect in (
        (controls[0], lambda text: text.replace("backward=0", "backward=1", 1), plain, plain, "backward_clock_step"),
        (controls[1], str, plain, hidden, "guest_did_not_see"),
        (controls[2], lambda text: text.replace("tsc_deadline=0", "tsc_deadline=1", 1), masked, masked,
         "guest_did_not_see"),
        (controls[3], lambda text: text.replace("source=X86CalibratedLapicAcpiPm", "source=X86TscDeadline", 1),
         masked, masked, "timer_route:ForeignDeadlines"),
        (controls[4], lambda text: frm06.altered_deadlines(text).get("EarlyWake", text), plain, plain,
         "timer_route:EarlyWake"),
        (controls[5], lambda text: text.replace(" clock_ns=", " clock_ns=9", 1), hidden, hidden,
         "paravirt_clock_off"),
    ):
        reason = "missing_live_capture"
        whole = f"fos-i1e28-x86-kvm-{taken}-4cpu"
        if whole in captures:
            attempt, serial, _ms = captures[whole]
            reason, _kv = judge_kvm_boot(change(serial), attempt, 0, 4, cell)
        caught = expect in reason
        emit_event(events, run_id=run_id, attempt=f"neg-{run_id}", case_id=cid, step=len(events) + 1,
                   embedding="Native", isa="x86_64", expected=f"refused:{expect}", observed=reason,
                   status="pass" if caught else "fail", reason=reason, elapsed_ms=0,
                   first_divergence=None if caught else f"uncaught:{reason}")
    none = subprocess.run([sys.executable, "-IB", str(Path(__file__).resolve()), "--kvm", "--x86-efi", str(efi),
                           "--kvm-device", str(work_dir / "no-kvm")], capture_output=True, text=True,
                          timeout=60, check=False)
    refused = none.returncode == 2 and '"status": "did_not_run"' in none.stdout and '"passed": 0' in none.stdout
    emit_event(events, run_id=run_id, attempt=f"neg-{run_id}", case_id=controls[-1], step=len(events) + 1,
               embedding="Static", isa="x86_64", expected="did_not_run_rc_2", observed=f"rc={none.returncode}",
               status="pass" if refused else "fail", reason="no KVM device returned exit 2 did_not_run"
               if refused else f"unexpected rc={none.returncode}", elapsed_ms=0,
               first_divergence=None if refused else f"exit={none.returncode}")

    passed = sum(1 for ev in events if ev["status"] == "pass")
    whole_set = sorted(str(ev["case_id"]) for ev in events) == sorted(planned)
    rc = 0 if whole_set and passed == len(planned) else 1
    events_path = work_dir / "events.jsonl"
    events_path.write_text("".join(json.dumps(ev, sort_keys=True) + "\n" for ev in events), encoding="utf-8")
    summary |= {
        "x86_efi_sha256": sha256_bytes(efi_bytes),
        "firmware_sha256": sha256_bytes(Path(fw).read_bytes()),
        "host_cpu": model,
        "host_kernel": platform.release(),
        "qemu": version.splitlines()[0] if version else "unknown",
        "passed": passed,
        "failed": len(events) - passed,
        "unrun": len(planned) - len(events),
        "first_divergence": next((ev["first_divergence"] for ev in events if ev["first_divergence"]), None),
        "cells": {str(ev["case_id"]): ev["observed"] for ev in events},
        "early_ppm": {str(ev["case_id"]): ev["early_ppm"] for ev in events if ev.get("early_ppm")},
        "clock_ppm": {str(ev["case_id"]): ev["clock_ppm"] for ev in events if ev.get("clock_ppm")},
        "qualifies_kvm_cross_cpu_clock": rc == 0,
        "qualifies_kvm_timer_routes": rc == 0,
        "events_path": str(events_path),
        "replay_cmd": f"python3 -IB scripts/test_frm06_cross_cpu_e2e.py --kvm --x86-efi {efi}",
        "exit_code": rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return rc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.06 cross-CPU monotonic clock dual-ISA E2E verifier")
    parser.add_argument("--kvm", action="store_true", help="run only the x86_64 image, on real processors")
    parser.add_argument("--kvm-device", type=Path, default=Path("/dev/kvm"))
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--skew-x86-efi", type=Path, default=None)
    parser.add_argument("--unlocked-x86-efi", type=Path, default=None)
    parser.add_argument("--skew-arm-efi", type=Path, default=None)
    parser.add_argument("--unlocked-arm-efi", type=Path, default=None)
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)
    if args.kvm:
        return main_kvm(args.x86_efi, args.kvm_device, args.timeout)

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
