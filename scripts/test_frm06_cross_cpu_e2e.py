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
import unittest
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

REQUIRED_NUMERIC_KEYS: tuple[str, ...] = (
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
)

ALLOWED_KEYS = frozenset({
    "arch",
    "attempt",
    *REQUIRED_NUMERIC_KEYS,
    "first_backward",
    "first_missing",
    "_ok",
})

UNSIGNED_DEC_RE = re.compile(r"^[0-9]+$")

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
    r"FOS_CLOCK:paravirt arch=x86_64 attempt=(\S+) clock_ns=([0-9]+) ref_ns=([0-9]+) ok"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_exact_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _unique_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(token: str) -> object:
    raise ValueError(f"non-standard JSON constant: {token!r}")


def strict_json_loads(raw: str) -> dict[str, object]:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _raw_contains_canary(data: bytes | str | None, canary: str) -> bool:
    if data is None or not canary:
        return False
    if isinstance(data, bytes):
        return canary.encode("utf-8") in data
    return canary in data


def _redact_canary(obj: object, canary: str) -> object:
    if not canary:
        return obj
    if isinstance(obj, str):
        return obj.replace(canary, "<redacted-canary>")
    if isinstance(obj, list):
        return [_redact_canary(item, canary) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_canary(v, canary) for k, v in obj.items()}
    return obj


def safe_scratch_base() -> Path:
    for cand in (
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
        Path("/tmp"),
    ):
        try:
            p = cand.resolve()
        except OSError:
            continue
        if (
            p.is_dir()
            and p != ROOT
            and ROOT not in p.parents
            and os.access(p, os.W_OK | os.X_OK)
        ):
            return p
    return Path("/tmp")


def _cleanup_work_dir(work_dir: Path, *, keep: bool, preserve_events: bool) -> None:
    if keep or not work_dir.exists():
        return
    if not preserve_events:
        shutil.rmtree(work_dir, ignore_errors=True)
        return
    for item in work_dir.iterdir():
        if item.name == "events.jsonl":
            continue
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item, ignore_errors=True)
        else:
            try:
                item.unlink()
            except OSError:
                pass


def current_git_tree() -> str:
    try:
        tree = frm02.current_git_tree("scripts/test_frm06_cross_cpu_e2e.py")
    except (OSError, subprocess.SubprocessError):
        return "unbound"
    return tree if tree else "unbound"


def _parse_cross_cpu_lines_strict(serial: str) -> tuple[list[dict[str, str]], str | None]:
    out: list[dict[str, str]] = []
    exact_tag = "FOS_CLOCK:cross_cpu"
    prefix = f"{exact_tag} "
    for raw in serial.split("\n"):
        line = raw.rstrip("\r").strip(" \t")
        if line != exact_tag and not line.startswith(prefix):
            continue
        if line == exact_tag:
            return out, "empty_cross_cpu_marker"
        tokens = line[len(prefix) :].split(" ")
        if not tokens or any(tok == "" or "\t" in tok for tok in tokens):
            return out, "malformed_whitespace_in_cross_cpu_marker"
        tail = tokens[-1]
        if tail not in ("ok", "fail"):
            return out, "missing_terminal_status_token"
        kv: dict[str, str] = {}
        for tok in tokens[:-1]:
            if "=" not in tok:
                return out, f"bare_token_in_cross_cpu_marker:{tok}"
            k, v = tok.split("=", 1)
            if not k or not v or k == "_ok":
                return out, f"invalid_kv_token:{tok}"
            if k in kv:
                return out, f"duplicate_key_in_cross_cpu_marker:{k}"
            kv[k] = v
        kv["_ok"] = "1" if tail == "ok" else "0"
        out.append(kv)
    return out, None


def parse_cross_cpu_lines(serial: str) -> list[dict[str, str]]:
    lines, err = _parse_cross_cpu_lines_strict(serial)
    return lines if err is None else []


def judge_cross_cpu_marker(
    serial: str,
    arch: str,
    attempt: str,
    expected_cpus: int,
    min_samples_per_cpu: int = 64,
) -> tuple[bool, str, dict[str, str]]:
    if not _is_exact_int(expected_cpus) or expected_cpus < 1:
        return False, f"invalid_expected_cpus:{expected_cpus}", {}
    lines, parse_err = _parse_cross_cpu_lines_strict(serial)
    if parse_err is not None:
        return False, parse_err, {}
    if not lines:
        return False, f"missing_cross_cpu_marker:{arch}:{attempt}", {}
    if len(lines) != 1:
        return False, f"duplicate_or_foreign_cross_cpu_marker:count={len(lines)}", lines[0]
    kv = lines[0]
    if kv.get("arch") != arch or kv.get("attempt") != attempt:
        return False, f"missing_cross_cpu_marker:{arch}:{attempt}", kv

    foreign_keys = sorted(set(kv.keys()) - ALLOWED_KEYS)
    if foreign_keys:
        return False, f"disallowed_or_raw_timestamp_keys:{','.join(foreign_keys)}", kv

    nums: dict[str, int] = {}
    for key in REQUIRED_NUMERIC_KEYS:
        raw_val = kv.get(key)
        if raw_val is None or UNSIGNED_DEC_RE.fullmatch(raw_val) is None:
            return False, f"malformed_numeric_fields:{key}", kv
        nums[key] = int(raw_val)

    cpus = nums["cpus"]
    exp_cpus = nums["expected_cpus"]
    samples = nums["samples"]
    per_cpu_min = nums["per_cpu_min"]
    pairs_obs = nums["pairs_obs"]
    pairs_exp = nums["pairs_exp"]
    min_pair = nums["min_pair"]
    max_pair = nums["max_pair"]
    backward = nums["backward"]
    unlocked = nums["unlocked"]
    locked = nums["locked"]
    acquires = nums["acquires"]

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
    if max_pair < min_pair:
        return False, f"max_pair_below_min_pair:{max_pair}<{min_pair}", kv
    if per_cpu_min < min_samples_per_cpu or samples < expected_cpus * min_samples_per_cpu:
        return False, f"insufficient_samples:samples={samples},per_cpu_min={per_cpu_min}", kv
    if acquires < samples:
        return False, f"lock_acquires_below_samples:acquires={acquires}<samples={samples}", kv
    if kv.get("_ok") != "1":
        return False, "marker_tail_not_ok", kv
    return True, "ok", kv


def _has_boot_stage_fail(serial: str) -> str | None:
    for raw in serial.split("\n"):
        line = raw.rstrip("\r").strip(" \t")
        if not line.startswith("FOS_BOOT:"):
            continue
        tokens = line.split(" ")
        if tokens and tokens[-1] == "fail":
            return tokens[0]
    return None


def _parse_handoff_strict(serial: str, arch: str, attempt: str) -> tuple[dict[str, str] | None, str | None]:
    prefix = "FOS_BOOT:handoff "
    matched: list[dict[str, str]] = []
    for raw in serial.split("\n"):
        line = raw.rstrip("\r").strip(" \t")
        if line != "FOS_BOOT:handoff" and not line.startswith(prefix):
            continue
        if line == "FOS_BOOT:handoff":
            return None, "empty_handoff_line"
        tokens = line[len(prefix) :].split(" ")
        if not tokens or any(tok == "" or "\t" in tok for tok in tokens):
            return None, "malformed_handoff_whitespace"
        tail = tokens[-1]
        if tail not in ("ok", "fail"):
            return None, "handoff_missing_tail"
        kv: dict[str, str] = {}
        for tok in tokens[:-1]:
            if "=" not in tok:
                return None, f"handoff_bare_token:{tok}"
            k, v = tok.split("=", 1)
            if not k or not v or k == "_ok" or k in kv:
                return None, f"handoff_invalid_or_duplicate_key:{tok}"
            kv[k] = v
        kv["_ok"] = "1" if tail == "ok" else "0"
        matched.append(kv)
    if len(matched) != 1:
        return None, f"handoff_count:{len(matched)}"
    kv = matched[0]
    if kv.get("arch") != arch or kv.get("attempt") != attempt:
        return None, "handoff_identity_mismatch"
    if kv.get("_ok") != "1":
        return None, "handoff_not_ok"
    return kv, None


def run_guest(
    arch: str,
    efi_bytes: bytes,
    wire: bytes,
    fw: Path | str,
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
    lines = []
    for raw in serial.split("\n"):
        stripped = raw.rstrip("\r").strip(" \t")
        if stripped == "FOS_CLOCK:paravirt" or stripped.startswith("FOS_CLOCK:paravirt "):
            lines.append(stripped)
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
    handoff, hoff_err = _parse_handoff_strict(serial, "x86_64", attempt)
    if handoff is None:
        return f"guest_did_not_see:{shown} ({hoff_err})", {}
    expected_pairs = dict(tok.split("=", 1) for tok in shown.split(" "))
    if any(handoff.get(k) != v for k, v in expected_pairs.items()):
        return f"guest_did_not_see:{shown}", {}
    stage_fail = _has_boot_stage_fail(serial)
    if stage_fail is not None:
        return f"boot_stage_failed:{stage_fail}", {}
    reason, timer = judge_kvm_route(serial, attempt, route)
    if reason != "ok":
        return reason, timer
    ok, reason, kv = judge_cross_cpu_marker(serial, "x86_64", attempt, cpus)
    merged = kv | timer
    return f"qemu_exit:{rc}" if ok and rc != 0 else reason, merged


def _safe_dec_int(mapping: dict[str, str], key: str) -> int | None:
    raw = mapping.get(key)
    if isinstance(raw, str) and UNSIGNED_DEC_RE.fullmatch(raw):
        return int(raw)
    return None


def _run_subprocess_did_not_run(
    argv: list[str],
    expected_missing_substrings: tuple[str, ...],
    canary: str,
) -> tuple[bool, int | None, dict[str, object], str, bool]:
    env = {**os.environ, "FOS_FRM06_CANARY": canary}
    try:
        proc = subprocess.run(
            argv,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return False, None, {}, "timeout", leaked
    except OSError as exc:
        return False, -1, {}, f"exec error: {exc.strerror or type(exc).__name__}", False

    leaked = _raw_contains_canary(proc.stdout, canary) or _raw_contains_canary(proc.stderr, canary)
    try:
        payload = strict_json_loads(proc.stdout)
    except ValueError as exc:
        return False, proc.returncode, {}, str(exc), leaked

    missing_list = payload.get("missing")
    missing_ok = isinstance(missing_list, list) and all(
        any(needle in str(item) for item in missing_list) for needle in expected_missing_substrings
    )
    ok = (
        not leaked
        and proc.returncode == 2
        and payload.get("status") == "did_not_run"
        and _is_exact_int(payload.get("passed"))
        and payload.get("passed") == 0
        and _is_exact_int(payload.get("exit_code"))
        and payload.get("exit_code") == 2
        and missing_ok
    )
    return ok, proc.returncode, payload, ("ok" if ok else f"rc={proc.returncode} stdout={proc.stdout[:160]}"), leaked


def main_kvm(efi: Path, device: Path, timeout: int, *, keep_scratch: bool = False) -> int:
    """Run the x86_64 image on real processors. Exit 2 where KVM, the image or QEMU is missing."""
    run_id = f"frm06-kvm-{uuid.uuid4().hex[:8]}"
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    cells = [(f"fos-i1e28-x86-kvm-{cell}-{n}cpu", cell, n) for cell in KVM_CELLS for n in KVM_CPUS]
    controls = (
        "fos-i1e28-kvm-neg-backward-step-detected",
        "fos-i1e28-kvm-neg-wrong-cell-detected",
        "fos-qoppz.1-kvm-neg-claims-masked-deadline",
        "fos-qoppz.1-kvm-neg-wrong-route-detected",
        "fos-qoppz.1-kvm-neg-early-wake-detected",
        "fos-qoppz.1-kvm-neg-clock-drift-detected",
        "fos-i1e28-kvm-neg-no-device-did-not-run",
    )
    planned = [cid for cid, _cell, _n in cells] + list(controls)
    qemu = shutil.which("qemu-system-x86_64")
    fw = lab06.find_edk2_firmware("x86_64")
    fw_sha: str | None = None
    if fw is not None:
        try:
            fw_sha = sha256_bytes(Path(fw).read_bytes())
        except OSError:
            fw_sha = None
    missing = [
        what
        for what, there in (
            (f"x86_64 EFI: {efi}", efi.is_file()),
            ("qemu-system-x86_64", qemu is not None),
            ("OVMF firmware", fw is not None),
            (
                f"the firmware this lane pins: sha256 {KVM_FIRMWARE}",
                fw_sha == KVM_FIRMWARE,
            ),
            (f"readable and writable KVM device: {device}", os.access(device, os.R_OK | os.W_OK)),
            ("x86_64 host", platform.machine() == "x86_64"),
        )
        if not there
    ]
    summary: dict[str, object] = {
        "schema": "fos.frm06.cross_cpu.e2e.summary.v1",
        "run_id": run_id,
        "tree": current_git_tree(),
        "expected": len(planned),
        "boots_per_cell": KVM_BOOTS,
    }
    if missing:
        summary |= {
            "status": "did_not_run",
            "missing": missing,
            "passed": 0,
            "failed": 0,
            "unrun": len(planned),
            "exit_code": 2,
        }
        print(json.dumps(summary, sort_keys=True, allow_nan=False))
        return 2
    if qemu is None or fw is None or fw_sha is None:
        raise RuntimeError("missing prerequisite escaped KVM preflight check")

    efi_bytes = efi.read_bytes()
    wire = frm01.encode_boot_info(frm01.staging_inputs("x86_64")[0])
    frm01.decode_and_validate_boot_info(wire)
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines()
        model = next((line.split(":", 1)[1].strip() for line in cpuinfo if line.startswith("model name")), "unknown")
    except OSError:
        model = "unknown"
    try:
        ver_proc = subprocess.run(
            [qemu, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        version = ver_proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        version = ""

    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=safe_scratch_base()))
    events_path = work_dir / "events.jsonl"
    events: list[dict[str, object]] = []
    captures: dict[str, tuple[str, str, int]] = {}
    canary_leaked = False

    try:
        def boot(job: tuple[str, str, int, int]) -> tuple[str, str, dict[str, str], str, str, int]:
            cid, cell, n, turn = job
            attempt = f"kvm-{cell}-{n}c-{turn}-{run_id}"
            serial, rc, ms = run_guest(
                "x86_64",
                efi_bytes,
                wire,
                Path(fw),
                qemu,
                attempt,
                ["-smp", str(n)],
                work_dir,
                timeout,
                kvm_cpu=KVM_CELLS[cell][0],
            )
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
            samples_sum = sum(v for _reason, kv, _ms in rows if (v := _safe_dec_int(kv, "samples")) is not None)
            early_ppms = sorted(v for _reason, kv, _ms in rows if (v := _safe_dec_int(kv, "early_ppm")) is not None)
            clock_ppms = sorted(v for _reason, kv, _ms in rows if (v := _safe_dec_int(kv, "clock_ppm")) is not None)
            emit_event(
                events,
                run_id=run_id,
                attempt=f"kvm-{cell}-{n}c-*-{run_id}",
                case_id=cid,
                step=step,
                embedding="Native",
                isa="x86_64",
                expected=f"boots={KVM_BOOTS},cpus={n},pairs={n * (n - 1)},backward=0,{KVM_CELLS[cell][1]},"
                f"source={KVM_CELLS[cell][2]}",
                observed=f"boots={len(rows)},passed={len(rows) - len(bad)}",
                status="pass" if len(rows) == KVM_BOOTS and not bad else "fail",
                reason=bad[0] if bad else "ok",
                elapsed_ms=sum(ms for _reason, _kv, ms in rows),
                first_divergence=bad[0] if bad else None,
                extra={
                    "configured_cpus": n,
                    "refusals": dict(Counter(bad)),
                    "samples": samples_sum,
                    "early_ppm": early_ppms,
                    "clock_ppm": clock_ppms,
                },
            )

        # Each a boot of the cell `taken` with one thing changed, judged as a boot of `cell`.
        plain, masked, hidden = "deadline1-invtsc1", "deadline0-invtsc1", "deadline1-invtsc0"
        for cid, change, taken, cell, expect in (
            (controls[0], lambda text: text.replace("backward=0", "backward=1", 1), plain, plain, "backward_clock_step"),
            (controls[1], str, plain, hidden, "guest_did_not_see"),
            (
                controls[2],
                lambda text: text.replace("tsc_deadline=0", "tsc_deadline=1", 1),
                masked,
                masked,
                "guest_did_not_see",
            ),
            (
                controls[3],
                lambda text: text.replace("source=X86CalibratedLapicAcpiPm", "source=X86TscDeadline", 1),
                masked,
                masked,
                "timer_route:ForeignDeadlines",
            ),
            (
                controls[4],
                lambda text: frm06.altered_deadlines(text).get("EarlyWake", text),
                plain,
                plain,
                "timer_route:EarlyWake",
            ),
            (
                controls[5],
                lambda text: text.replace(" clock_ns=", " clock_ns=9", 1),
                hidden,
                hidden,
                "paravirt_clock_off",
            ),
        ):
            reason = "missing_live_capture"
            mutated_ok = True
            whole = f"fos-i1e28-x86-kvm-{taken}-4cpu"
            if whole in captures:
                attempt, serial, _ms = captures[whole]
                altered = change(serial)
                if taken == cell and altered == serial:
                    mutated_ok = False
                    reason = "mutation_noop"
                else:
                    reason, _kv = judge_kvm_boot(altered, attempt, 0, 4, cell)
            caught = mutated_ok and expect in reason
            emit_event(
                events,
                run_id=run_id,
                attempt=f"neg-{run_id}",
                case_id=cid,
                step=len(events) + 1,
                embedding="Static",
                isa="x86_64",
                expected=f"refused:{expect}",
                observed=reason,
                status="pass" if caught else "fail",
                reason=reason,
                elapsed_ms=0,
                first_divergence=None if caught else f"uncaught:{reason}",
            )

        no_kvm_dev = work_dir / "no-kvm"
        refused, none_rc, _none_payload, none_detail, none_leaked = _run_subprocess_did_not_run(
            [
                sys.executable,
                "-IB",
                str(Path(__file__).resolve()),
                "--kvm",
                "--x86-efi",
                str(efi),
                "--kvm-device",
                str(no_kvm_dev),
            ],
            (str(no_kvm_dev),),
            canary,
        )
        canary_leaked = canary_leaked or none_leaked
        emit_event(
            events,
            run_id=run_id,
            attempt=f"neg-{run_id}",
            case_id=controls[-1],
            step=len(events) + 1,
            embedding="Static",
            isa="x86_64",
            expected="did_not_run_rc_2",
            observed=f"rc={none_rc}",
            status="pass" if refused else "fail",
            reason="no KVM device returned exit 2 did_not_run" if refused else f"unexpected: {none_detail}",
            elapsed_ms=0,
            first_divergence=None if refused else f"exit={none_rc}",
        )

        seen = Counter(str(ev["case_id"]) for ev in events)
        planned_set = set(planned)
        missing_cases = sorted(planned_set - set(seen))
        foreign_cases = sorted(set(seen) - planned_set)
        dup_cases = sorted(cid for cid, cnt in seen.items() if cnt != 1)
        passed = sum(1 for ev in events if ev["case_id"] in planned_set and ev["status"] == "pass")
        failed = sum(1 for ev in events if ev["status"] != "pass")
        if missing_cases or foreign_cases or dup_cases:
            failed += 1

        serialized: list[str] = []
        for ev in events:
            line = json.dumps(ev, sort_keys=True, allow_nan=False)
            if canary in line:
                canary_leaked = True
                line = json.dumps(_redact_canary(ev, canary), sort_keys=True, allow_nan=False)
            serialized.append(line)
        if canary_leaked:
            failed += 1
        events_path.write_text("".join(f"{ln}\n" for ln in serialized), encoding="utf-8")

        rc = 0 if failed == 0 and passed == len(planned) else 1
        summary |= {
            "status": "passed" if rc == 0 else "failed",
            "x86_efi_sha256": sha256_bytes(efi_bytes),
            "firmware_sha256": fw_sha,
            "host_cpu": model,
            "host_kernel": platform.release(),
            "qemu": version.splitlines()[0] if version else "unknown",
            "passed": passed,
            "failed": failed,
            "unrun": len(missing_cases),
            "missing_cases": missing_cases,
            "foreign_cases": foreign_cases,
            "duplicate_cases": dup_cases,
            "leaked_canary": canary_leaked,
            "first_divergence": next((ev["first_divergence"] for ev in events if ev["first_divergence"]), None),
            "cells": {str(ev["case_id"]): ev["observed"] for ev in events},
            "early_ppm": {str(ev["case_id"]): ev["early_ppm"] for ev in events if ev.get("early_ppm")},
            "clock_ppm": {str(ev["case_id"]): ev["clock_ppm"] for ev in events if ev.get("clock_ppm")},
            "qualifies_kvm_cross_cpu_clock": rc == 0,
            "qualifies_kvm_timer_routes": rc == 0,
            "events_path": str(events_path),
            "replay_cmd": f"python3 -IB scripts/test_frm06_cross_cpu_e2e.py --kvm --x86-efi {efi.name}",
            "exit_code": rc,
        }
        out_json = json.dumps(summary, sort_keys=True, allow_nan=False)
        if canary in out_json:
            summary = _redact_canary(summary, canary)  # type: ignore[assignment]
            summary["status"] = "failed"
            summary["exit_code"] = 1
            summary["leaked_canary"] = True
            rc = 1
            out_json = json.dumps(summary, sort_keys=True, allow_nan=False)
        print(out_json)
        return rc
    finally:
        _cleanup_work_dir(work_dir, keep=keep_scratch, preserve_events=events_path.is_file())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.06 cross-CPU monotonic clock dual-ISA E2E verifier")
    parser.add_argument("--unit", action="store_true", help="run offline pure-Python parser/judge unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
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

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestFrm06CrossCpuHarness)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    if args.timeout <= 0:
        parser.error("--timeout must be a positive integer")

    if args.kvm:
        return main_kvm(args.x86_efi, args.kvm_device, args.timeout, keep_scratch=args.keep_scratch)

    run_id = f"frm06-xcpu-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    events: list[dict[str, object]] = []
    step = 0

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
        print(json.dumps(summary, sort_keys=True, allow_nan=False))
        return 2

    if x86_qemu is None or arm_qemu is None or ovmf is None or aavmf is None:
        raise RuntimeError("missing prerequisite escaped preflight check")

    scratch_parent = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_parent))
    events_path = work_dir / "events.jsonl"
    canary_leaked = False

    try:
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
            ("fos-i1e28-x86-1cpu-live", "x86_64", x86_efi_bytes, x86_wire, Path(ovmf), x86_qemu, 1, []),
            ("fos-i1e28-x86-2cpu-live", "x86_64", x86_efi_bytes, x86_wire, Path(ovmf), x86_qemu, 2, ["-smp", "2"]),
            ("fos-i1e28-x86-4cpu-live", "x86_64", x86_efi_bytes, x86_wire, Path(ovmf), x86_qemu, 4, ["-smp", "4"]),
            ("fos-i1e28-x86-12cpu-numa-live", "x86_64", x86_efi_bytes, x86_wire, Path(ovmf), x86_qemu, 12, X86_NUMA_12_ARGS),
            ("fos-i1e28-aarch64-1cpu-live", "aarch64", arm_efi_bytes, arm_wire, Path(aavmf), arm_qemu, 1, []),
            ("fos-i1e28-aarch64-2cpu-live", "aarch64", arm_efi_bytes, arm_wire, Path(aavmf), arm_qemu, 2, ["-smp", "2"]),
            ("fos-i1e28-aarch64-4cpu-live", "aarch64", arm_efi_bytes, arm_wire, Path(aavmf), arm_qemu, 4, ["-smp", "4"]),
            ("fos-i1e28-aarch64-8cpu-numa-live", "aarch64", arm_efi_bytes, arm_wire, Path(aavmf), arm_qemu, 8, ARM_NUMA_8_ARGS),
        ]

        captures: dict[str, tuple[str, str, int]] = {}
        for cid, arch, efi_b, wire, fw, qbin, ncpus, extra_args in matrix:
            step += 1
            attempt = f"xcpu-{arch[:3]}-{ncpus}c-{run_id}"
            serial, rc, elapsed_ms = run_guest(
                arch, efi_b, wire, fw, qbin, attempt, extra_args, work_dir, args.timeout
            )
            ok, reason, kv = judge_cross_cpu_marker(serial, arch, attempt, ncpus)
            if ok:
                stage_fail = _has_boot_stage_fail(serial)
                if stage_fail is not None:
                    ok, reason = False, f"boot_stage_failed:{stage_fail}"
                elif rc != 0:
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
            fw = Path(ovmf if arch == "x86_64" else aavmf)
            qbin = x86_qemu if arch == "x86_64" else arm_qemu
            neg_bytes = efi_path.read_bytes()
            neg_sha = sha256_bytes(neg_bytes)
            serial, _rc, elapsed_ms = run_guest(
                arch, neg_bytes, wire, fw, qbin, attempt, ["-smp", "2"], work_dir, args.timeout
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
                extra={"efi_sha256": neg_sha, "marker": kv},
            )

        # Live-captured trace negative controls (offline mutation => Static embedding)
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
                altered = mut_fn(ser)
                if altered == ser:
                    caught, reason_m = False, "mutation_noop"
                else:
                    ok_m, reason_m, _kv = judge_cross_cpu_marker(altered, arch, att, ncpus)
                    caught = (not ok_m) and (expect_sub in reason_m)
            else:
                caught, reason_m = False, "missing_live_capture"
            emit_event(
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

        # Real subprocess missing-EFI exit 2 control
        step += 1
        t_noefi = time.monotonic()
        bogus_x = work_dir / "nonexistent-x86.efi"
        bogus_a = work_dir / "nonexistent-arm.efi"
        missing_ok, noefi_rc, noefi_json, noefi_detail, noefi_leaked = _run_subprocess_did_not_run(
            [
                sys.executable,
                "-IB",
                str(Path(__file__).resolve()),
                "--x86-efi",
                str(bogus_x),
                "--arm-efi",
                str(bogus_a),
            ],
            (str(bogus_x), str(bogus_a)),
            canary,
        )
        canary_leaked = canary_leaked or noefi_leaked
        emit_event(
            events,
            run_id=run_id,
            attempt=f"neg-s{step}",
            case_id="fos-i1e28-neg-missing-efi-did-not-run",
            step=step,
            embedding="Static",
            isa="both",
            expected="did_not_run_rc_2",
            observed=f"rc={noefi_rc},status={noefi_json.get('status')}",
            status="pass" if missing_ok else "fail",
            reason="subprocess with missing EFI returned exit 2 did_not_run"
            if missing_ok
            else f"unexpected: {noefi_detail}",
            elapsed_ms=int((time.monotonic() - t_noefi) * 1000),
            first_divergence=None if missing_ok else f"exit={noefi_rc}",
        )

        seen = Counter(str(e["case_id"]) for e in events)
        expected_set = set(planned_cases)
        missing_cases = sorted(expected_set - set(seen))
        foreign_cases = sorted(set(seen) - expected_set)
        dup_cases = sorted(cid for cid, cnt in seen.items() if cnt != 1)

        passed = sum(1 for e in events if e["case_id"] in expected_set and e["status"] == "pass")
        failed = sum(1 for e in events if e["status"] != "pass")
        if missing_cases or foreign_cases or dup_cases:
            failed += 1

        serialized: list[str] = []
        for ev in events:
            line = json.dumps(ev, sort_keys=True, allow_nan=False)
            if canary in line:
                canary_leaked = True
                line = json.dumps(_redact_canary(ev, canary), sort_keys=True, allow_nan=False)
            serialized.append(line)

        replay_parts = [
            "python3 -IB scripts/test_frm06_cross_cpu_e2e.py",
            f"--x86-efi {args.x86_efi.name}",
            f"--arm-efi {args.arm_efi.name}",
            f"--timeout {args.timeout}",
        ]
        for flag, path in (
            ("--skew-x86-efi", args.skew_x86_efi),
            ("--unlocked-x86-efi", args.unlocked_x86_efi),
            ("--skew-arm-efi", args.skew_arm_efi),
            ("--unlocked-arm-efi", args.unlocked_arm_efi),
        ):
            if path is not None:
                replay_parts.append(f"{flag} {path.name}")
        replay_cmd = " ".join(replay_parts)
        if canary in replay_cmd:
            canary_leaked = True
            replay_cmd = replay_cmd.replace(canary, "<redacted-canary>")

        if canary_leaked:
            failed += 1

        with events_path.open("w", encoding="utf-8") as fh:
            for line in serialized:
                fh.write(f"{line}\n")

        overall_rc = 0 if failed == 0 and passed == len(planned_cases) else 1
        summary = {
            "schema": "fos.frm06.cross_cpu.e2e.summary.v1",
            "run_id": run_id,
            "tree": tree,
            "status": "passed" if overall_rc == 0 else "failed",
            "x86_efi_sha256": x86_sha,
            "arm_efi_sha256": arm_sha,
            "expected": len(planned_cases),
            "passed": passed,
            "failed": failed,
            "unrun": len(missing_cases),
            "missing_cases": missing_cases,
            "foreign_cases": foreign_cases,
            "duplicate_cases": dup_cases,
            "leaked_canary": canary_leaked,
            "qualifies_qemu_tcg_dual_isa_cross_cpu_clock": overall_rc == 0,
            "qualifies_kvm_cross_cpu_clock": False,
            "events_path": str(events_path),
            "replay_cmd": replay_cmd,
            "exit_code": overall_rc,
        }
        out_json = json.dumps(summary, sort_keys=True, allow_nan=False)
        if canary in out_json:
            summary = _redact_canary(summary, canary)  # type: ignore[assignment]
            summary["status"] = "failed"
            summary["exit_code"] = 1
            summary["leaked_canary"] = True
            overall_rc = 1
            out_json = json.dumps(summary, sort_keys=True, allow_nan=False)
        print(out_json)
        return overall_rc
    finally:
        _cleanup_work_dir(work_dir, keep=args.keep_scratch, preserve_events=events_path.is_file())


class TestFrm06CrossCpuHarness(unittest.TestCase):
    def _valid_marker(self, arch: str = "x86_64", attempt: str = "a1", cpus: int = 2) -> str:
        pairs = cpus * max(0, cpus - 1)
        min_pair = 1 if cpus >= 2 else 0
        max_pair = 3 if cpus >= 2 else 0
        samples = cpus * 64
        return (
            f"FOS_CLOCK:cross_cpu arch={arch} attempt={attempt} cpus={cpus} expected_cpus={cpus} "
            f"samples={samples} per_cpu_min=64 pairs_obs={pairs} pairs_exp={pairs} "
            f"min_pair={min_pair} max_pair={max_pair} backward=0 unlocked=0 wraps=0 "
            f"locked=1 acquires={samples} contended=0 spins=0 ok"
        )

    def test_cross_cpu_positive_1cpu_and_multicpu(self) -> None:
        for cpus in (1, 2, 12):
            ok, reason, _kv = judge_cross_cpu_marker(self._valid_marker("x86_64", "a1", cpus), "x86_64", "a1", cpus)
            self.assertTrue(ok, reason)

    def test_cross_cpu_planted_negatives(self) -> None:
        base = self._valid_marker("x86_64", "a1", 2)

        # Duplicate key override (backward=1 backward=0).
        ok, reason, _ = judge_cross_cpu_marker(base.replace("backward=0", "backward=1 backward=0"), "x86_64", "a1", 2)
        self.assertFalse(ok)
        self.assertIn("duplicate_key", reason)

        # Bare junk token without '='.
        ok, reason, _ = judge_cross_cpu_marker(base.replace("spins=0 ok", "spins=0 raw_tsc_1234 ok"), "x86_64", "a1", 2)
        self.assertFalse(ok)
        self.assertIn("bare_token", reason)

        # Non-terminal ok token.
        ok, reason, _ = judge_cross_cpu_marker(
            base.replace("arch=x86_64", "ok arch=x86_64").removesuffix(" ok"), "x86_64", "a1", 2
        )
        self.assertFalse(ok)

        # Missing mandatory numeric field (`wraps` omitted).
        ok, reason, _ = judge_cross_cpu_marker(base.replace(" wraps=0", ""), "x86_64", "a1", 2)
        self.assertFalse(ok)
        self.assertIn("malformed_numeric_fields:wraps", reason)

        # 1-CPU negative min_pair or non-ASCII / underscored int.
        base1 = self._valid_marker("x86_64", "a1", 1)
        ok, reason, _ = judge_cross_cpu_marker(base1.replace("min_pair=0", "min_pair=-1"), "x86_64", "a1", 1)
        self.assertFalse(ok)
        ok, reason, _ = judge_cross_cpu_marker(base1.replace("samples=64", "samples=6_4"), "x86_64", "a1", 1)
        self.assertFalse(ok)

        # Foreign failing line alongside matching ok line must be refused.
        foreign = self._valid_marker("x86_64", "other", 2).replace("backward=0", "backward=9").replace(" ok", " fail")
        ok, reason, _ = judge_cross_cpu_marker(foreign + "\n" + base, "x86_64", "a1", 2)
        self.assertFalse(ok)
        self.assertIn("duplicate_or_foreign", reason)

    def test_kvm_boot_positive_and_planted_negatives(self) -> None:
        wakes = "1:2000000:2000100,2:4000000:4000100,0:6000000:6000100"
        good_tsc = "\n".join(
            [
                "FOS_BOOT:handoff arch=x86_64 attempt=a1 tsc_deadline=1 invtsc=1 ok",
                f"FOS_TIMER:deadlines arch=x86_64 attempt=a1 source=X86TscDeadline wakes={wakes} irqs=3 early_ppm=0 tries=1 ok",
                self._valid_marker("x86_64", "a1", 2),
                "FOS_BOOT:ready arch=x86_64 attempt=a1 ok",
            ]
        )
        reason, kv = judge_kvm_boot(good_tsc, "a1", 0, 2, "deadline1-invtsc1")
        self.assertEqual(reason, "ok")
        self.assertEqual(kv["early_ppm"], "0")

        # Paravirtual route with valid FOS_CLOCK:paravirt.
        good_pv = "\n".join(
            [
                "FOS_BOOT:handoff arch=x86_64 attempt=a1 tsc_deadline=1 invtsc=0 ok",
                f"FOS_TIMER:deadlines arch=x86_64 attempt=a1 source=X86Paravirtual wakes={wakes} irqs=3 early_ppm=0 tries=1 ok",
                "  FOS_CLOCK:paravirt arch=x86_64 attempt=a1 clock_ns=6000500 ref_ns=6000000 ok",
                self._valid_marker("x86_64", "a1", 2),
            ]
        )
        reason, kv = judge_kvm_boot(good_pv, "a1", 0, 2, "deadline1-invtsc0")
        self.assertEqual(reason, "ok")
        self.assertIn("clock_ppm", kv)

        # Planted negative: handoff wrong arch / fail tail / duplicate tsc_deadline.
        bad_hoff = good_tsc.replace("arch=x86_64 attempt=a1 tsc_deadline=1 invtsc=1 ok", "arch=aarch64 attempt=a1 tsc_deadline=1 invtsc=1 fail")
        self.assertIn("guest_did_not_see", judge_kvm_boot(bad_hoff, "a1", 0, 2, "deadline1-invtsc1")[0])

        dup_hoff = good_tsc.replace("tsc_deadline=1", "tsc_deadline=0 tsc_deadline=1")
        self.assertIn("guest_did_not_see", judge_kvm_boot(dup_hoff, "a1", 0, 2, "deadline1-invtsc1")[0])

        # Planted negative: leading-space FOS_CLOCK:paravirt on non-paravirt route rejected.
        bad_pv = good_tsc + "\n  FOS_CLOCK:paravirt arch=x86_64 attempt=a1 clock_ns=6000000 ref_ns=6000000 ok"
        self.assertEqual(judge_kvm_boot(bad_pv, "a1", 0, 2, "deadline1-invtsc1")[0], "paravirt_clock_on_another_route")

        # Planted negative: late FOS_BOOT:ready fail line rejected.
        bad_ready = good_tsc.replace("FOS_BOOT:ready arch=x86_64 attempt=a1 ok", "FOS_BOOT:ready arch=x86_64 attempt=a1 reason=loaded_refused fail")
        self.assertIn("boot_stage_failed", judge_kvm_boot(bad_ready, "a1", 0, 2, "deadline1-invtsc1")[0])

        # Safe integer extraction ignores malformed strings.
        self.assertIsNone(_safe_dec_int({"samples": "abc"}, "samples"))
        self.assertEqual(_safe_dec_int({"samples": "128"}, "samples"), 128)

    def test_missing_efi_and_no_kvm_subprocess_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frm06-xcpu-unit-", dir=safe_scratch_base()) as td:
            td_path = Path(td)
            bx = td_path / "missing-x86.efi"
            ba = td_path / "missing-arm.efi"
            ok, rc, payload, detail, leaked = _run_subprocess_did_not_run(
                [sys.executable, "-IB", str(Path(__file__).resolve()), "--x86-efi", str(bx), "--arm-efi", str(ba)],
                (str(bx), str(ba)),
                "UNIT-CANARY-FRM06-XCPU",
            )
            self.assertTrue(ok, detail)
            self.assertEqual(rc, 2)
            self.assertFalse(leaked)
            self.assertEqual(payload["status"], "did_not_run")

            no_kvm = td_path / "no-kvm-dev"
            ok_k, rc_k, payload_k, detail_k, leaked_k = _run_subprocess_did_not_run(
                [
                    sys.executable,
                    "-IB",
                    str(Path(__file__).resolve()),
                    "--kvm",
                    "--x86-efi",
                    str(bx),
                    "--kvm-device",
                    str(no_kvm),
                ],
                (str(no_kvm),),
                "UNIT-CANARY-FRM06-KVM",
            )
            self.assertTrue(ok_k, detail_k)
            self.assertEqual(rc_k, 2)
            self.assertFalse(leaked_k)
            self.assertEqual(payload_k["status"], "did_not_run")


if __name__ == "__main__":
    raise SystemExit(main())
