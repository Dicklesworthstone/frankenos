#!/usr/bin/env python3
r"""NUC.03 G1 multicore secondary-CPU scheduler dual-ISA E2E verifier (`fos-gmu0o.3.2`, `fos-gmu0o.3.3`).

Exercises the real booted `fos-boot.efi` images on BOTH `x86_64` (`q35`) and
`aarch64` (`virt`) at 1, 2, 4, and the largest configured harness processor counts
(`12`-CPU 2-socket NUMA on `x86_64`, `8`-CPU 2-socket NUMA on `aarch64`):
  - Requires `FOS_CLOCK:cross_cpu ... ok` (`fos-i1e28` cross-CPU monotonic clock).
  - Requires `FOS_SCHED:threads ... ok`: threads of the kernel, each on a stack of its own, did on
    every CPU the work that BOOT.CFG asked for with a seed and rounds drawn for the boot. The
    expected numbers follow from QEMU's arguments and that plan (`test_frm02_e2e.threads_divergence`).
  - Requires `FOS_VM:programs ... ok`: these threads ran programs in address spaces of their own, with
    values from a seed drawn for the boot (`test_frm02_e2e.programs_divergence`). FRM.02 and FRM.03
    boot with the default seed and compare the answers with those of the lab.
  - Starts one guest whose third of four processors does not exist. The others keep their numbers
    and do all the work.
  - Asks one guest for more than its boot heap can carry, which it has to refuse with `reason=memory`.
  - Boots each guest again with a planted mistake (a lost call between CPUs, a CPU that none
    reaches, a count without its lock, a CPU sent to another's thread, a lost letter, a thread that
    goes on with interrupts off, a call that leaves no record, a thread that uses more stack than it
    has in many calls or in one; for the programs no shootdown, a shared page that can be written, an
    entry that stays, a page that is not copied, the space of another family), which the guest itself
    has to notice. Four are about the cleanup of closed regions (`fos-gmu0o.3.11`): all of it in one
    slice, a slice that the scheduler does not book, a close that no lane learns of, and a region
    that closes after its first slice.
  - Requires `FOS_SCHED:smp ... ok` (the records of the lock-sharded per-CPU `SmpScheduler`):
      * Every online CPU dispatches scheduled threads (`active_cpus == online`, `min_disp >= 1`)
      * Zero shared run-queue locks (`unique_locks == cpus`)
      * The work is what the kernel gives to that many CPUs (`smp_work`), whatever the line says was
        submitted, and each dispatch did one unit (`dispatches=W`, `work=W/W`, `counter=W`)
      * Forced cross-CPU migration succeeds on multi-CPU boots (`migrations >= 1`, `wakes >= 1`)
      * The register fields of a record survive its migration (`reg_err=0`). Real registers are
        what `FOS_SCHED:threads` checks.
      * Single-queue membership preserved (`dq_err=0`, `drop_wake=0`)
      * Per-object linearizability holds for Channel, Port, and HandleSlot (`lin_objs=3/3`)
  - Changes the captured line of a sound guest in one place for each rule of the judge (`DAMAGED`).
    These cases test the judge and boot nothing, so their records say `Static`.
  - Starts itself with an image that does not exist and requires exit 2.

This script reports what the images it was given did. It cannot know which source they were built
from, so it calls no result qualifying. The landing gate does: it builds both images itself and
runs `--arch` once for each (`frame_evidence.threads_observation`).

Strict Doctrine C5 exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite EFI, firmware, or QEMU runner)
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import struct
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
    "fos-gmu0o.3.2-aarch64-4cpu-gicv2-live",
    "fos-gmu0o.3.2-aarch64-8cpu-numa-live",
    "fos-gmu0o.3.2-aarch64-4cpu-gap-live",
    "fos-gmu0o.3.2-neg-dropped-wake-detected",
    "fos-gmu0o.3.2-neg-double-queued-detected",
    "fos-gmu0o.3.2-neg-unlocked-counter-detected",
    "fos-gmu0o.3.2-neg-shared-queue-lock-detected",
    "fos-gmu0o.3.2-neg-reg-corruption-detected",
    "fos-gmu0o.3.2-neg-linearizability-break-detected",
    "fos-gmu0o.3.2-neg-idle-secondary-detected",
    "fos-gmu0o.3.2-neg-no-dispatch-detected",
    "fos-gmu0o.3.2-neg-less-work-detected",
    "fos-gmu0o.3.2-neg-missing-efi-did-not-run",
    "fos-gmu0o.3.2-x86-12cpu-numa-memory",
    "fos-gmu0o.3.2-x86-planted-call",
    "fos-gmu0o.3.2-x86-planted-deaf",
    "fos-gmu0o.3.2-x86-planted-count",
    "fos-gmu0o.3.2-x86-planted-twice",
    "fos-gmu0o.3.2-x86-planted-letter",
    "fos-gmu0o.3.2-x86-planted-mask",
    "fos-gmu0o.3.2-x86-planted-record",
    "fos-gmu0o.3.2-x86-planted-deep",
    "fos-gmu0o.3.2-x86-planted-wide",
    "fos-gmu0o.3.2-x86-planted-whole",
    "fos-gmu0o.3.2-x86-planted-unpaid",
    "fos-gmu0o.3.2-x86-planted-unhanded",
    "fos-gmu0o.3.2-x86-planted-early",
    "fos-gmu0o.3.2-x86-planted-named",
    "fos-gmu0o.3.2-aarch64-planted-call",
    "fos-gmu0o.3.2-aarch64-planted-deaf",
    "fos-gmu0o.3.2-aarch64-planted-count",
    "fos-gmu0o.3.2-aarch64-planted-twice",
    "fos-gmu0o.3.2-aarch64-planted-letter",
    "fos-gmu0o.3.2-aarch64-planted-mask",
    "fos-gmu0o.3.2-aarch64-planted-record",
    "fos-gmu0o.3.2-aarch64-planted-deep",
    "fos-gmu0o.3.2-aarch64-planted-wide",
    "fos-gmu0o.3.2-aarch64-planted-whole",
    "fos-gmu0o.3.2-aarch64-planted-unpaid",
    "fos-gmu0o.3.2-aarch64-planted-unhanded",
    "fos-gmu0o.3.2-aarch64-planted-early",
    "fos-gmu0o.3.2-aarch64-planted-named",
    "fos-gmu0o.3.3-x86-programs-flush",
    "fos-gmu0o.3.3-x86-programs-write",
    "fos-gmu0o.3.3-x86-programs-clear",
    "fos-gmu0o.3.3-x86-programs-copy",
    "fos-gmu0o.3.3-x86-programs-root",
    "fos-gmu0o.3.3-aarch64-programs-flush",
    "fos-gmu0o.3.3-aarch64-programs-write",
    "fos-gmu0o.3.3-aarch64-programs-clear",
    "fos-gmu0o.3.3-aarch64-programs-copy",
    "fos-gmu0o.3.3-aarch64-programs-root",
)

# The mistakes that BOOT.CFG can plant, and what the judge has to say about each guest.
PLANTED = {
    "call": 'reason=Work("stands still")',
    "deaf": "threads reached=",
    "count": "threads count=",
    "twice": "reason=Switch(Busy)",
    "letter": 'reason=Work("another letter")',
    "mask": 'reason=Work("interrupts off")',
    "record": "/0x0/0x0/late",
    "deep": "reason=overflow stack=",
    "wide": "reason=overflow stack=",
    "whole": "threads late=",
    "unpaid": "threads unpaid=",
    "unhanded": 'reason=Work("stands still")',
    "early": "threads dirty=",
    "named": "threads left=",
}
# The same for the programs: the step at which an answer is wrong, or why the machine had to stop. The
# threads have done their own work by then, and their line is sound.
# With the first and the third mistake a program can never use its page. The number of its faults and its
# time are both limited, and it depends on the clock which limit it meets first.
ENDLESS = ('reason=Work("faults without an end")', 'reason=Work("nobody ends the program")')
PLANTED_PROGRAMS = {
    "flush": ENDLESS,
    "write": ("/frozen/",),
    "clear": ENDLESS,
    "copy": ("/fork-beside/",),
    "root": ("/whose/",),
}
# One damaged line of a sound guest for each rule of `judge_sched_smp`, and the answer it has to get.
DAMAGED = (
    ("neg-dropped-wake-detected", "x86_64", "drop_wake=0", "drop_wake=1", "dropped_wake_detected"),
    ("neg-double-queued-detected", "aarch64", "dq_err=0", "dq_err=1", "double_queued_detected"),
    ("neg-unlocked-counter-detected", "x86_64", "counter=32", "counter=31", "unlocked_shared_counter_mismatch"),
    ("neg-shared-queue-lock-detected", "aarch64", "unique_locks=4", "unique_locks=1", "shared_queue_lock_or_cpu_mismatch"),
    ("neg-reg-corruption-detected", "x86_64", "reg_err=0", "reg_err=1", "reg_corruption_detected"),
    ("neg-linearizability-break-detected", "aarch64", "lin_objs=3/3", "lin_objs=2/3", "linearizability_failed"),
    ("neg-idle-secondary-detected", "x86_64", "active_cpus=4", "active_cpus=3", "idle_secondary_cpu"),
    # Work without a dispatch, and a line that agrees with itself about far too little work.
    ("neg-no-dispatch-detected", "x86_64", "dispatches=32", "dispatches=0", "dispatches_mismatch"),
    ("neg-less-work-detected", "aarch64", "dispatches=32 work=32/32 counter=32", "dispatches=1 work=1/1 counter=1",
     "work_incomplete"),
)
PREFIX = "fos-gmu0o.3.2-"


def name_of(case: str) -> str:
    """The case without the bead that it belongs to."""
    return case.split("-", 2)[2]


ISA_OF = {PREFIX + case: arch for case, arch, *_ in DAMAGED} | {
    case: arch for case in ALL_CASES for short, arch in (("x86", "x86_64"), ("aarch64", "aarch64"))
    if name_of(case).startswith(f"{short}-")}


def cases_of(arch: str | None) -> list[str]:
    """The cases of one architecture, or all. The missing image belongs to both."""
    return [case for case in ALL_CASES if arch is None or ISA_OF.get(case, arch) == arch]


# The largest guest has to refuse TOO_MANY_ROUNDS with MEMORY: the records of one object then need
# more than a block of its heap. The others get at most MOST_ROUNDS.
MEMORY = "reason=memory"
TOO_MANY_ROUNDS = 256
MOST_ROUNDS = 8
# The address in the device tree that no processor has, and those that take part without it.
ABSENT, GAP = 0x102, 0b1011


def gap_args(qemu: str, work_dir: Path) -> list[str]:
    """`virt` with four processors and a device tree that gives the third one an address which none
    has. PSCI refuses to start that one, and the one behind it still starts."""
    tree = work_dir / "gap.dtb"
    subprocess.run([qemu, "-machine", f"virt,gic-version=3,acpi=off,dumpdtb={tree}", "-cpu", xcpu.ARM_CPU_ARGS,
                    "-m", "128M", "-smp", "4", "-nographic", "-nodefaults"],
                   check=True, capture_output=True, timeout=60)
    raw = bytearray(tree.read_bytes())
    (names,), (size,) = (struct.unpack_from(">I", raw, at) for at in (12, 32))
    # QEMU doubles the size that it is given, and the loader takes 2 MiB at most.
    raw = raw[:(names + size + 7) & ~7]
    raw[4:8] = struct.pack(">I", len(raw))
    reg = struct.pack(">4I", 3, 4, raw.index(b"reg\0", names) - names, 2)
    at = raw.index(reg, raw.index(b"cpu@2\0"))
    raw[at + 12:at + 16] = struct.pack(">I", ABSENT)
    tree.write_bytes(raw)
    return ["-smp", "4", "-machine", "acpi=off", "-dtb", str(tree)]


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


def smp_work(cpus: int) -> int:
    """The units that the kernel gives to so many CPUs: four for each thread, and two threads for each
    CPU, or three if there is only one."""
    return cpus * (3 if cpus == 1 else 2) * 4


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
    dispatches = _int("dispatches")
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
            dispatches,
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
    want = smp_work(expected_cpus)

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
    if work != (want, want):
        return False, f"work_incomplete:{work_done}/{work_sub},want={want}", kv
    if dispatches != want:
        return False, f"dispatches_mismatch:dispatches={dispatches},want={want}", kv
    if counter != want:
        return False, f"unlocked_shared_counter_mismatch:counter={counter},want={want}", kv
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
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), help="only the cases of this architecture")
    parser.add_argument("--timeout", type=int, default=120, help="seconds without a word before a guest counts as hung")
    parser.add_argument("--at-once", type=int, default=2, help="how many guests run at a time")
    parser.add_argument("--workload", type=int, default=secrets.randbits(32),
                        help="what the seeds and rounds of all boots are drawn from")
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)
    planned = cases_of(args.arch)
    x86, arm = (args.arch in (None, isa) for isa in ("x86_64", "aarch64"))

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
    if x86 and not args.x86_efi.is_file():
        missing.append(f"missing x86_64 EFI: {args.x86_efi}")
    if arm and not args.arm_efi.is_file():
        missing.append(f"missing aarch64 EFI: {args.arm_efi}")
    if x86 and not x86_qemu:
        missing.append("missing qemu-system-x86_64")
    if arm and not arm_qemu:
        missing.append("missing qemu-system-aarch64")
    if x86 and not ovmf:
        missing.append("missing OVMF firmware")
    if arm and not aavmf:
        missing.append("missing AAVMF firmware")

    if missing:
        summary = {
            "schema": "fos.nuc03.smp.e2e.summary.v1",
            "run_id": run_id,
            "tree": tree,
            "status": "did_not_run",
            "missing": missing,
            "expected": len(planned),
            "passed": 0,
            "failed": 0,
            "unrun": len(planned),
            "exit_code": 2,
        }
        print(json.dumps(summary, sort_keys=True))
        if not args.keep_scratch:
            shutil.rmtree(work_dir, ignore_errors=True)
        return 2

    x86_efi_bytes = args.x86_efi.read_bytes() if x86 else b""
    arm_efi_bytes = args.arm_efi.read_bytes() if arm else b""
    efi_sha = {isa: sha256_bytes(data) for isa, data in (("x86_64", x86_efi_bytes), ("aarch64", arm_efi_bytes)) if data}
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
        ("fos-gmu0o.3.2-aarch64-4cpu-gicv2-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 4,
         ["-smp", "4", "-machine", "gic-version=2"]),
        ("fos-gmu0o.3.2-aarch64-8cpu-numa-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 8, xcpu.ARM_NUMA_8_ARGS),
    ]
    matrix = [row for row in matrix if row[0] in planned]

    # What each boot has to do is drawn before it starts.
    draw = random.Random(args.workload)
    boots = []
    for cid, arch, efi_b, wire, fw, qbin, ncpus, extra_args in matrix:
        boots.append((cid, arch, efi_b, wire, fw, qbin, ncpus, extra_args, None))
        if ncpus == 12:
            boots.append((cid.removesuffix("live") + "memory", arch, efi_b, wire, fw, qbin, ncpus, extra_args, "memory"))
    if arm:
        boots.append(("fos-gmu0o.3.2-aarch64-4cpu-gap-live", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu, 4,
                      gap_args(arm_qemu, work_dir), "gap"))
    for cid, arch, efi_b, wire, fw, qbin, ncpus, extra_args in matrix:
        if cid.endswith("-4cpu-live"):
            boots += [(f"{cid.removesuffix('-4cpu-live')}-planted-{slip}", arch, efi_b, wire, fw, qbin, ncpus,
                       extra_args, slip) for slip in PLANTED]
            short = name_of(cid).removesuffix("-4cpu-live")
            boots += [(f"fos-gmu0o.3.3-{short}-programs-{slip}", arch, efi_b, wire, fw, qbin, ncpus,
                       extra_args, f"programs-{slip}") for slip in PLANTED_PROGRAMS]
    plans = [(draw.randrange(1, 1 << 24), draw.randint(4, MOST_ROUNDS)) for _ in boots]
    # The largest guests need the most of the boot heap: a draw must not spare them.
    plans = [(seed, TOO_MANY_ROUNDS if boot[-1] == "memory" else MOST_ROUNDS if boot[6] >= 8 else rounds)
             for boot, (seed, rounds) in zip(boots, plans)]
    # The default seed has its answers in FRM.02 and FRM.03. Here each boot has another one.
    seeds = [draw.randrange(frm02.PROGRAMS_DEFAULT[0] + 1, 1 << 24) for _ in boots]

    def start(boot: tuple, plan: tuple[int, int], values: int) -> tuple[str, str, int | None, int]:
        _cid, arch, efi_b, wire, fw, qbin, ncpus, extra_args, slip = boot
        attempt = f"smp-{arch[:3]}-{ncpus}c-{slip or 'live'}-{run_id}"
        wrong = (slip or "").removeprefix("programs-") if slip in ("programs-" + name for name in PLANTED_PROGRAMS) else ""
        config = (f"threads={plan[0]}:{plan[1]}{':' + slip if slip in PLANTED else ''}\n"
                  f"programs={values}:{frm02.PROGRAMS_DEFAULT[1]}{wrong and ':' + wrong}\n")
        return attempt, *xcpu.run_guest(arch, efi_b, wire, fw, qbin, attempt, extra_args, work_dir, args.timeout,
                                        config=config)

    with ThreadPoolExecutor(args.at_once) as pool:
        ran = list(pool.map(start, boots, plans, seeds))

    captures: dict[str, tuple[str, str, int]] = {}
    for boot, plan, values, (attempt, serial, rc, elapsed_ms) in zip(boots, plans, seeds, ran):
        cid, arch, *_, ncpus, _extra_args, slip = boot
        step += 1
        lines = frm02.threads_lines(serial)
        online = GAP if slip == "gap" else (1 << ncpus) - 1
        programs = frm02.programs_lines(serial)
        sockets = 2 if _extra_args in (xcpu.X86_NUMA_12_ARGS, xcpu.ARM_NUMA_8_ARGS) else 1
        wrong = frm02.threads_divergence(lines, arch, attempt, ncpus, online, plan, sockets)
        # They tell a processor that did not report in time from one that got lost on its way to the scheduler.
        came_up = [line.strip() for line in serial.splitlines()
                   if line.lstrip().startswith(("FOS_SMP:", "FOS_MM:smp"))]
        workload = {"configured_cpus": ncpus, "seed": plan[0], "rounds": plan[1], "start": came_up,
                    "threads": lines, "values": values, "programs": programs}
        ready = any("FOS_BOOT:ready" in line and line.rstrip().endswith(" ok") for line in serial.splitlines())
        if slip and slip.startswith("programs-"):
            # The threads' own work is done and sound. Then one line says what is wrong, that of the
            # programs or that of the threads which had to stop, and the guest does not go on.
            said = PLANTED_PROGRAMS[slip.removeprefix("programs-")]
            told = lines[1:] + programs
            sound = frm02.threads_divergence(lines[:1], arch, attempt, ncpus, online, plan, sockets)
            caught = (sound is None and len(told) == 1 and any(words in told[0] for words in said)
                      and told[0].endswith(" fail")
                      and {f"arch={arch}", f"attempt={attempt}"} <= set(told[0].split(" ")) and not ready)
            xcpu.emit_event(
                events, run_id=run_id, attempt=attempt, case_id=cid, step=step, embedding="Native", isa=arch,
                expected=f"refused:{' or '.join(said)}", observed=str(told), status="pass" if caught else "fail",
                reason=f"caught:{slip}" if caught else f"uncaught:{slip}", elapsed_ms=elapsed_ms,
                first_divergence=None if caught else f"uncaught:{sound or told}", extra=workload,
            )
            continue
        if slip not in (None, "gap"):
            # The guest has to say so itself, and must not go on as if nothing had happened.
            # A fault does not know the name of the boot.
            named = [f"arch={arch}", f"attempt={'unhandled' if slip in ('deep', 'wide') else attempt}"]
            said = PLANTED.get(slip, MEMORY)
            caught = (wrong is not None and said in wrong and len(lines) == 1
                      and set(named) <= set(lines[0].split(" ")) and lines[0].endswith(" fail")
                      and not programs and not ready)
            xcpu.emit_event(
                events, run_id=run_id, attempt=attempt, case_id=cid, step=step, embedding="Native", isa=arch,
                expected=f"refused:{said}", observed=str(wrong), status="pass" if caught else "fail",
                reason=f"caught:{slip}" if caught else f"uncaught:{slip}", elapsed_ms=elapsed_ms,
                first_divergence=None if caught else f"uncaught:{wrong}", extra=workload,
            )
            continue
        here = online.bit_count()
        ok, reason, kv = judge_sched_smp(serial, arch, attempt, here)
        wrong = wrong or frm02.programs_divergence(programs, arch, attempt, ncpus, online, values)
        if wrong:
            ok, reason = False, wrong
        gap = f"FOS_SMP:start arch={arch} attempt={attempt} listed=4 started=2 online=3 missing=1 first_missing={ABSENT} fail"
        if slip == "gap" and gap not in (line.strip() for line in serial.splitlines()):
            ok, reason = False, "no processor is missing"
        if ok and not ready:
            ok, reason = False, "the guest did not become ready"
        if ok and rc != 0:
            ok, reason = False, f"qemu_exit:{rc}"
        if ok and cid.endswith("-4cpu-live"):
            captures[arch] = (attempt, serial, ncpus)
        xcpu.emit_event(
            events,
            run_id=run_id,
            attempt=attempt,
            case_id=cid,
            step=step,
            embedding="Native",
            isa=arch,
            expected=f"cpus={here},unique_locks={here},active={here},dispatches={smp_work(here)},work={smp_work(here)},lin=3/3",
            observed=f"cpus={kv.get('cpus')},locks={kv.get('unique_locks')},active={kv.get('active_cpus')},dispatches={kv.get('dispatches')},work={kv.get('work')},mig={kv.get('migrations')},steals={kv.get('steals')}",
            status="pass" if ok else "fail",
            reason=reason,
            elapsed_ms=elapsed_ms,
            first_divergence=None if ok else reason,
            extra={**workload, "marker": kv},
        )

    for case, arch, sound, damaged, expect_sub in DAMAGED:
        cid = PREFIX + case
        if cid not in planned:
            continue
        step += 1
        if arch in captures:
            att, ser, ncpus = captures[arch]
            ok_m, reason_m, _kv = judge_sched_smp(ser.replace(sound, damaged, 1), arch, att, ncpus)
            caught = (not ok_m) and (expect_sub in reason_m)
        else:
            caught, reason_m = False, "missing_live_capture"
        xcpu.emit_event(
            events,
            run_id=run_id,
            attempt=f"neg-s{step}",
            case_id=cid,
            step=step,
            embedding="Static",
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
    expected_set = set(planned)
    missing_cases = sorted(expected_set - set(seen))
    foreign_cases = sorted(set(seen) - expected_set)
    dup_cases = sorted(cid for cid, cnt in seen.items() if cnt != 1)

    passed = sum(1 for e in events if e["status"] == "pass")
    failed = sum(1 for e in events if e["status"] != "pass")
    if missing_cases or foreign_cases or dup_cases:
        failed += 1

    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            line = json.dumps({**ev, "tree": tree}, sort_keys=True)
            assert canary not in line, "canary leaked into event log"
            fh.write(line + "\n")

    # Which images they were is in `efi_sha256`. Where they lay concerns only this host.
    images = {"x86_64": '--x86-efi "$X86_EFI" ', "aarch64": '--arm-efi "$ARM_EFI" '}
    replay_cmd = (
        f"python3 -IB scripts/test_nuc03_smp_e2e.py {''.join(images[isa] for isa in efi_sha)}"
        f"--timeout {args.timeout} --workload {args.workload}" + (f" --arch {args.arch}" if args.arch else "")
    )
    assert canary not in replay_cmd

    overall_rc = 0 if failed == 0 and passed == len(planned) else 1
    summary = {
        "schema": "fos.nuc03.smp.e2e.summary.v1",
        "run_id": run_id,
        "tree": tree,
        "efi_sha256": efi_sha,
        "expected": len(planned),
        "passed": passed,
        "failed": failed,
        "unrun": len(missing_cases),
        "missing_cases": missing_cases,
        "foreign_cases": foreign_cases,
        "duplicate_cases": dup_cases,
        "events_path": str(events_path),
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    landing = os.environ.get("FOS_FRAME_RUN")
    if landing and args.arch:
        # The only line that the landing gate keeps: public fields, no host paths or guest bytes.
        print("row=threads " + json.dumps({
            "arch": args.arch, "run": "threads-" + uuid.UUID(landing).hex, "tree": tree, "embedding": "Native",
            "efi_sha256": efi_sha[args.arch], "status": "failed" if overall_rc else "passed", "workload": args.workload,
            "cases": {name_of(str(e["case_id"])): e["status"] for e in events},
        }, sort_keys=True))
    return overall_rc


if __name__ == "__main__":
    raise SystemExit(main())
