#!/usr/bin/env python3
"""LAB.06 G0 readiness verifier (`fos-3z000`: `fos-bf8`, `fos-8cs`, `fos-2ir`).

Implements:
  - Per-architecture `FOS_BOOT` ordered marker-line parser & judge bound to a single
    boot attempt, rejecting missing stages, stale/foreign attempts, malformed values,
    success after malformed mandatory markers, and success after failure (`fos-bf8`).
  - Strict C5 three-state boot verdict classifier distinguishing exercised guest hangs
    (`failed`, exit 1) and explicit boot refusals (`failed`, exit 1) from missing images
    and unavailable QEMU runners (`did-not-run`, exit 2), plus multi-ISA aggregation and
    real host QEMU `--version` probes (`fos-8cs`).
  - Synthetic `ReplayCapsule` importer validating contiguous sequence numbers and SHA-256
    event chaining, preserving interior gaps and refusing `complete-replay` whenever any
    boundary event is missing (`fos-2ir`).

Evidence honesty (Doctrine C5):
  - Readiness fixtures never claim live kernel boot (`FRM.02`/`FRM.03` native integration);
    every readiness result is tagged `Simulated+Static` or `HostToolProbe` (for `--version`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys

REQUIRED_STAGES = ("loader", "handoff", "mmu", "trap", "timer", "ready")
VALID_ARCHES = frozenset({"x86_64", "aarch64"})
MARKER_PREFIX = "FOS_BOOT:"
KEY_VAL_RE = re.compile(r"^[a-z][a-z0-9_]*=[A-Za-z0-9._:/-]+$")
STAGE_RE = re.compile(r"^[a-z][a-z0-9_-]*$")

# Native Frame probes carry stronger observations than the G0 grammar fixtures.
# Check fields at the stage that produced them, never by searching the whole console.
FRAME_FIELDS = {
    "x86_64": {
        "handoff": dict(nx="1", smep="1", smap="1", x2apic="1"),
        "mmu": dict(levels="4", smep="1", smap="1"),
        "trap": dict(bp_vector="3", bp_count="1", pf_vector="14", pf_count="1", pf_err="0", cr2_matched="1",
                     info_write_fault="1", info_err="3", info_unchanged="1"),
        "timer": dict(source="x2apic_oneshot", tsc_monotonic="1"),
    },
    "aarch64": {
        "handoff": dict(el="1", pan="1", lse="1", gic="3"),
        "mmu": dict(levels="3", pan="1", wxn="1", pl011="9000000", gicd="8000000", gicr="80a0000", hvc="1"),
        "trap": dict(vectors_mapped="1", brk_ec="0x3c", brk_count="1", abort_ec="0x25", abort_count="1",
                     dfsc="7", far_matched="1", info_write_fault="1", info_dfsc="15", info_unchanged="1"),
        "timer": dict(source="gicv3_generic_timer", ppi="30"),
    },
}
COMMON_FIELDS = {
    "loader": dict(slot="0", trial="0", exit_boot_services="1"),
    "handoff": dict(granule="4096", transfer_wiped="1"),
    "trap": dict(protected="4"),
    "mmu": dict(granule="4096", wx="enforced", guard="unmapped", stack_mapped="1",
                handoff_mapped="1", bootinfo_ro="1"),
    "timer": dict(irqs="1", deferred_while_masked="1"),
    "ready": dict(granule="4096", status="brought_up", passes="2", root="1",
                  workers="2", turns="4", resumes="2", idle="1", ticks="4", guards="2",
                  user="1", isolated="1", table="1", calls="8", dup="1", replace="1", closed="2", stale="2", returned="1", exited="1",
                  retired="1", heap="64", slab="1", reclaimed="64"),
}

# Fixed allowlist of QEMU binaries and EDK2 firmware paths inspected on host.
QEMU_BINARIES: dict[str, str] = {
    "x86_64": "qemu-system-x86_64",
    "aarch64": "qemu-system-aarch64",
}
EDK2_FIRMWARE_CANDIDATES: dict[str, tuple[str, ...]] = {
    "x86_64": (
        "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
        "/usr/local/share/qemu/edk2-x86_64-code.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/edk2/x64/OVMF_CODE.fd",
    ),
    "aarch64": (
        "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
        "/usr/local/share/qemu/edk2-aarch64-code.fd",
        "/usr/share/AAVMF/AAVMF_CODE.fd",
        "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
        "/usr/share/edk2/aarch64/QEMU_EFI.fd",
    ),
}
ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?=]*[A-Za-z]")


def serial_text(raw: bytes) -> str:
    """Allow firmware escape sequences before a marker, never repair damaged fields."""
    lines = []
    for line in raw.decode("utf-8", errors="replace").split("\n"):
        before, prefix, tail = line.partition(MARKER_PREFIX)
        lines.append(ANSI_CSI_RE.sub("", before) + prefix + tail)
    return "\n".join(lines)


def valid_frame_extras(arch, stage, extra):
    """Only allow public values before serial lines can enter a saved replay."""
    if stage == "ready":
        frames = extra.get("frames", "")
        return (set(extra) == {"frames", "restored"} and frames == extra["restored"]
                and re.fullmatch("[1-9][0-9]{0,5}", frames) is not None
                # Both QEMU profiles have 128 MiB, including the live image.
                and 64 < int(frames) < 128 * 256)
    if stage == "loader":
        return extra in ({}, {"bootinfo_validated": "1", "probe_signature": "1",
                              "probe_chain": "1", "probe_journal": "1"},
                         {"fault": "stall_after_loader"})
    if stage == "handoff":
        if arch == "aarch64":
            return (set(extra) == {"desc", "entropy_sources"}
                    and extra["desc"] in ("acpi", "dtb", "acpi_and_dtb")
                    and extra["entropy_sources"] in ("1", "2"))
        return (set(extra) == {"tsc_deadline", "invtsc", "acpi", "entropy_sources"}
                and extra["entropy_sources"] in ("1", "2", "3")
                and all(extra[k] in ("0", "1") for k in ("tsc_deadline", "invtsc", "acpi")))
    if stage == "mmu":
        size = extra.get("bootinfo_bytes")
        return (set(extra) == {"bootinfo_bytes"} and
                (size == "0" or (re.fullmatch("[1-5][0-9]{2}", size) and int(size) in range(272, 513, 24))))
    return not extra


# ---------------------------------------------------------------------------
# 1. Per-Architecture `FOS_BOOT` Marker Parser & Judge (`fos-bf8`)
# ---------------------------------------------------------------------------


def parse_and_judge_markers(
    console_text: str,
    expected_arch: str,
    expected_attempt: str,
    *,
    frame_profile: bool = False,
    gicv2_compat: bool = False,
) -> dict[str, object]:
    seen_stages: list[str] = []

    def reject(code: str, line_no: int, detail: str) -> dict[str, object]:
        # Only the location and trusted grammar belong in a failure report.
        return {
            "unit": "fos-bf8",
            "status": "failed",
            "verdict": "failed",
            "error_code": code,
            "detail": f"line {line_no}: {detail}",
            "first_bad_line": line_no,
            "stages_passed": seen_stages,
        }

    if expected_arch not in VALID_ARCHES:
        return {
            "unit": "fos-bf8",
            "status": "failed",
            "verdict": "failed",
            "error_code": "UnsupportedArch",
            "detail": f"unsupported arch `{expected_arch}`",
            "first_bad_line": None,
            "stages_passed": [],
        }
    if not expected_attempt or not re.fullmatch(r"[A-Za-z0-9._:/-]+", expected_attempt):
        return {
            "unit": "fos-bf8",
            "status": "failed",
            "verdict": "failed",
            "error_code": "InvalidAttemptId",
            "detail": f"invalid expected_attempt `{expected_attempt!r}`",
            "first_bad_line": None,
            "stages_passed": [],
        }

    failed_line: int | None = None
    stalled = False
    signed_probe = False
    parsed_records: list[dict[str, object]] = []

    # Serial framing is LF or CRLF. Unicode splitlines()/split() also
    # consume vertical tabs and other controls inside a damaged marker.
    for line_no, raw_line in enumerate(console_text.split("\n"), start=1):
        line = raw_line.removesuffix("\r").strip(" \t")
        if not line.startswith(MARKER_PREFIX):
            if MARKER_PREFIX in line and failed_line is None:
                return reject("MalformedMarker", line_no, "invalid marker prefix padding")
            continue

        if stalled:
            return reject("ProgressAfterStall", line_no, "marker after injected halt")
        tokens = line.split(" ")
        if failed_line is not None:
            if tokens[-1] == "ok":
                return reject("SuccessAfterFailure", failed_line, f"success followed a failed stage at line {line_no}")
            continue
        stage = tokens[0][len(MARKER_PREFIX) :]
        if (not STAGE_RE.fullmatch(stage) or len(tokens) < 4
                or not tokens[1].startswith("arch=") or not tokens[2].startswith("attempt=")):
            return reject("MalformedMarker", line_no, "expected stage, arch and attempt in order")

        verdict_tok = tokens[-1]
        if verdict_tok not in ("ok", "fail"):
            return reject("MalformedMarker", line_no, "expected terminal ok or fail")

        kv: dict[str, str] = {}
        for tok in tokens[1:-1]:
            if not KEY_VAL_RE.fullmatch(tok):
                return reject("MalformedMarker", line_no, "malformed field")
            k, v = tok.split("=", 1)
            if k in kv:
                return reject("MalformedMarker", line_no, "duplicate field")
            kv[k] = v

        if kv["arch"] != expected_arch:
            return reject("ArchMismatch", line_no, "marker belongs to another architecture")

        if kv["attempt"] != expected_attempt:
            return reject("ForeignAttemptMarker", line_no, "marker belongs to another attempt")

        if verdict_tok == "fail":
            failed_line = line_no
            continue

        if stage in seen_stages:
            return reject("DuplicateStage", line_no, "repeated stage")

        idx = len(seen_stages)
        if idx >= len(REQUIRED_STAGES) or stage != REQUIRED_STAGES[idx]:
            exp = REQUIRED_STAGES[idx] if idx < len(REQUIRED_STAGES) else "<end>"
            return reject("StageOutOfOrder", line_no, f"expected stage {exp}")

        if frame_profile:
            fields = COMMON_FIELDS.get(stage, {}) | FRAME_FIELDS[expected_arch].get(stage, {})
            if stage == "ready" and signed_probe:
                fields.update(elf="1", bootfs="1", file="1")
            if gicv2_compat and expected_arch == "aarch64":
                # Only the explicitly selected legacy virt fixture uses GICv2.
                fields.update({"handoff": {"gic": "2"}, "mmu": {"gicr": "0"},
                               "timer": {"source": "gicv2_generic_timer"}}.get(stage, {}))
            for key, value in fields.items():
                if kv.get(key) != value:
                    return reject("FrameObservationMismatch", line_no, f"expected {stage} {key}={value}")
            extra = {k: v for k, v in kv.items() if k not in fields and k not in ("arch", "attempt")}
            if not valid_frame_extras(expected_arch, stage, extra):
                return reject("FrameObservationMismatch", line_no, "unexpected or missing public fields")
            stalled = stage == "loader" and "fault" in extra
            if stage == "loader":
                signed_probe = "probe_signature" in extra
            if stage == "mmu" and signed_probe != (extra["bootinfo_bytes"] != "0"):
                return reject("FrameObservationMismatch", line_no, "BootInfo size disagrees with loader")
        seen_stages.append(stage)
        parsed_records.append({"line": line_no, "stage": stage, "verdict": verdict_tok,
                               "fields": {"arch": expected_arch, "attempt": expected_attempt}})

    if failed_line is not None:
        return reject("BootStageFailed", failed_line, "boot stage reported fail")

    missing = list(REQUIRED_STAGES[len(seen_stages):])
    if missing:
        return {
            "unit": "fos-bf8",
            "status": "failed",
            "verdict": "failed",
            "error_code": "MissingMandatoryStages",
            "detail": f"boot stream omitted mandatory stages: {missing}",
            "first_bad_line": None,
            "stages_passed": seen_stages,
            "missing_stages": missing,
        }

    return {
        "unit": "fos-bf8",
        "status": "passed",
        "verdict": "passed",
        "evidence_class": "Simulated+Static",
        "arch": expected_arch,
        "attempt": expected_attempt,
        "stages_passed": seen_stages,
        "stage_count": len(seen_stages),
        "records": parsed_records,
        "error_code": None,
    }


def make_valid_marker_stream(arch: str, attempt: str) -> str:
    granule = "4096" if arch == "x86_64" else "16384"
    lines = [
        f"FOS_BOOT:loader arch={arch} attempt={attempt} slot=0 digest=ok ok",
        f"FOS_BOOT:handoff arch={arch} attempt={attempt} granule={granule} ok",
        f"FOS_BOOT:mmu arch={arch} attempt={attempt} wx=enforced ok",
        f"FOS_BOOT:trap arch={arch} attempt={attempt} vectors=installed ok",
        f"FOS_BOOT:timer arch={arch} attempt={attempt} tick=1 ok",
        f"FOS_BOOT:ready arch={arch} attempt={attempt} status=g0_marker_complete ok",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 2. Three-State Boot Verdict & Host QEMU Probe (`fos-8cs`)
# ---------------------------------------------------------------------------


def find_edk2_firmware(arch: str) -> str | None:
    for cand in EDK2_FIRMWARE_CANDIDATES.get(arch, ()):
        p = Path(cand)
        if p.is_file():
            return str(p)
    return None


def build_qemu_argv(
    arch: str,
    qemu_bin: str,
    firmware_path: str,
    image_path: str | None = None,
    cpu_override: str | None = None,
) -> list[str]:
    if arch == "x86_64":
        argv = [
            qemu_bin,
            "-machine",
            "q35",
            "-cpu",
            cpu_override or "qemu64,+smep,+smap,+x2apic,+rdrand",
            "-m",
            "128M",
            "-nographic",
            "-serial",
            "stdio",
            "-monitor",
            "none",
            "-no-reboot",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={firmware_path}",
        ]
    elif arch == "aarch64":
        argv = [
            qemu_bin,
            "-machine",
            "virt,gic-version=3",
            "-cpu",
            cpu_override or "max",
            "-m",
            "128M",
            "-nographic",
            "-serial",
            "stdio",
            "-monitor",
            "none",
            "-no-reboot",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={firmware_path}",
        ]
    else:
        raise ValueError(f"unsupported arch {arch!r}")
    argv.extend(["-nic", "none"])
    if image_path is not None:
        argv.extend(["-drive", f"if=virtio,format=raw,readonly=on,file={image_path}"])
    return argv


def judge_serial(arch: str, attempt: str, raw: bytes, *, timed_out: bool,
                 firmware_only: bool = False, frame_profile: bool = False,
                 returncode: int = 0) -> dict[str, object]:
    """A deadline is a guest failure only after observing the requested target."""
    text = serial_text(raw)
    banner = any(tok in text for tok in ("UEFI", "EFI", "BdsDxe", "FOS_BOOT:"))
    markers = parse_and_judge_markers(text, arch, attempt, frame_profile=frame_profile)
    stages = markers["stages_passed"]
    error = markers["error_code"]
    if firmware_only:
        # A firmware-only timeout exercises the launcher, never a kernel.
        code, error = (1, "GuestTimeoutHang") if banner and timed_out else (2, "NoGuestObservation")
    elif error and error != "MissingMandatoryStages":
        code = 1
    elif not stages:
        code, error = 2, "NoGuestObservation"
    elif timed_out:
        code, error = 1, "GuestTimeoutHang" if error else "GuestShutdownTimeout"
    elif returncode != 0:
        code, error = 1, "GuestAbnormalExit"
    else:
        code = 1 if error else 0
    stall_marker = (f"FOS_BOOT:loader arch={arch} attempt={attempt} slot=0 trial=0 "
                    "exit_boot_services=1 fault=stall_after_loader ok")
    stall_observed = (not firmware_only and timed_out and error == "GuestTimeoutHang"
                      and stages == ["loader"] and any(line.removesuffix("\r") == stall_marker
                                                       for line in text.split("\n")))
    return dict(unit="fos-8cs", arch=arch, attempt=attempt,
                verdict=("passed", "failed", "did-not-run")[code], exit_code=code,
                error_code=error, firmware_banner_seen=banner, serial_bytes_captured=len(raw),
                stages_passed=stages, stage_count=len(stages), first_bad_line=markers.get("first_bad_line"),
                stall_observed=stall_observed)


def run_qemu_boot_attempt(
    arch: str,
    attempt: str,
    image_path: str | None = None,
    timeout_sec: float = 3.0,
    require_image: bool = True,
    cpu_override: str | None = None,
) -> dict[str, object]:
    """Execute a real headless QEMU guest attempt and judge captured serial output.

    Evidence honesty (C5):
      - Missing binary, missing firmware, or missing required image -> `did-not-run` (exit 2).
      - A matching loader marker followed by silence through the deadline fails.
        A launcher failure or an unobserved guest supplies no hang evidence.
      - Without a real FrankenOS boot image (`require_image=False`), evidence is tagged
        `HostQemuFirmwareProbe` and never qualifies native kernel boot.
    """
    if arch not in VALID_ARCHES:
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "UnsupportedArch",
            "detail": f"unsupported arch `{arch}`",
        }
    if not attempt or not re.fullmatch(r"[A-Za-z0-9._:/-]+", attempt):
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "InvalidAttemptId",
            "detail": f"invalid attempt `{attempt!r}`",
        }
    if not math.isfinite(timeout_sec) or timeout_sec <= 0:
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "InvalidTimeout",
            "detail": f"timeout_sec must be finite and positive, got {timeout_sec}",
        }
    if cpu_override is not None and not re.fullmatch(r"[A-Za-z0-9._,+=-]+", cpu_override):
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "InvalidCpuSpec",
            "detail": f"invalid cpu_override `{cpu_override!r}`",
        }
    if image_path is not None and ("," in image_path or "\n" in image_path or "\x00" in image_path):
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "InvalidImagePath",
            "detail": "image_path contains forbidden QEMU drive option delimiter",
        }
    bin_name = QEMU_BINARIES[arch]
    qemu_bin = shutil.which(bin_name)
    if qemu_bin is None:
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "did-not-run",
            "exit_code": 2,
            "error_code": "UnavailableRunner",
            "detail": f"QEMU binary `{bin_name}` not found in PATH",
        }
    firmware_path = find_edk2_firmware(arch)
    if firmware_path is None:
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "did-not-run",
            "exit_code": 2,
            "error_code": "MissingFirmware",
            "detail": f"EDK2 UEFI firmware for `{arch}` not found",
        }
    if (require_image or image_path is not None) and (image_path is None or not Path(image_path).is_file()):
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "did-not-run",
            "exit_code": 2,
            "error_code": "MissingBootImage",
            "detail": "a regular boot image is required (QEMU not launched)",
        }

    if image_path is not None:
        # Resolve as a local file before passing it to the QEMU drive parser.
        image_path = str(Path(image_path).resolve())
        if any(ch in image_path for ch in ",\n\r"):
            return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="failed",
                        exit_code=1, error_code="InvalidImagePath", qualifies_native_qemu_boot=False)
    argv = build_qemu_argv(arch, qemu_bin, firmware_path, image_path=image_path, cpu_override=cpu_override)
    evidence_class = "Native" if image_path is not None else "HostQemuFirmwareProbe"

    def inputs() -> dict[str, str]:
        digests = {}
        for name, path in (("image", image_path), ("firmware", firmware_path)):
            if path:
                with Path(path).open("rb") as source:
                    digests[name + "_sha256"] = hashlib.file_digest(source, "sha256").hexdigest()
        return digests

    try:
        before = inputs()
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_sec,
            check=False,
        )
        judged = judge_serial(arch, attempt, proc.stdout, timed_out=False,
                              firmware_only=image_path is None, frame_profile=image_path is not None,
                              returncode=proc.returncode)
        judged["qemu_returncode"] = proc.returncode
    except subprocess.TimeoutExpired as exc:
        judged = judge_serial(arch, attempt, exc.stdout or b"", timed_out=True,
                              firmware_only=image_path is None, frame_profile=image_path is not None)
    except OSError:
        return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="did-not-run",
                    exit_code=2, error_code="UnavailableRunner", qualifies_native_qemu_boot=False)
    try:
        if before != inputs():
            return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="failed",
                        exit_code=1, error_code="BootInputChanged", qualifies_native_qemu_boot=False)
    except OSError:
        return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="did-not-run",
                    exit_code=2, error_code="BootInputUnavailable", qualifies_native_qemu_boot=False)
    return dict(judged, **before, firmware_path=firmware_path, evidence_class=evidence_class,
                machine=argv[2], cpu=argv[4], timeout_sec=timeout_sec, replay_argv=argv,
                qualifies_native_qemu_boot=judged["verdict"] == "passed")


def probe_host_qemu(arch: str) -> dict[str, object]:
    """Probe real installed QEMU binary version on this host (read-only `--version`)."""
    bin_name = QEMU_BINARIES.get(arch)
    if bin_name is None:
        return {"arch": arch, "status": "did-not-run", "error_code": "UnsupportedArch"}
    resolved = shutil.which(bin_name)
    if resolved is None:
        return {
            "arch": arch,
            "status": "did-not-run",
            "binary": bin_name,
            "available": False,
            "error_code": "UnavailableRunner",
        }
    try:
        proc = subprocess.run([resolved, "--version"], capture_output=True, text=True,
                              check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return dict(arch=arch, status="did-not-run", available=False, error_code="RunnerProbeFailed")
    first_line = proc.stdout.splitlines()[0].strip() if proc.stdout.strip() else ""
    if proc.returncode != 0 or not first_line:
        return {
            "arch": arch,
            "status": "did-not-run",
            "binary": bin_name,
            "available": False,
            "error_code": "RunnerProbeFailed",
        }
    return {
        "arch": arch,
        "status": "available",
        "evidence_class": "HostToolProbe",
        "binary": bin_name,
        "version_line": first_line,
        "available": True,
    }


def classify_boot_outcome(
    arch: str,
    attempt: str,
    scenario: str,
    image_exists: bool = True,
    runner_available: bool = True,
    timeout_sec: float = 0.2,
) -> dict[str, object]:
    """Classify boot outcomes strictly into `passed`, `failed`, or `did-not-run` (`fos-8cs`)."""
    if arch not in VALID_ARCHES:
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "UnsupportedArch",
            "detail": f"unsupported arch `{arch}`",
        }
    if not math.isfinite(timeout_sec) or timeout_sec <= 0:
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "InvalidTimeout",
            "detail": f"timeout_sec must be finite and positive, got {timeout_sec}",
        }
    if not runner_available:
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "did-not-run",
            "exit_code": 2,
            "error_code": "UnavailableRunner",
            "detail": f"QEMU runner for {arch} is unavailable on host",
        }
    if not image_exists:
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "did-not-run",
            "exit_code": 2,
            "error_code": "MissingBootImage",
            "detail": f"boot image for {arch} does not exist (never launched)",
        }

    if not re.fullmatch(r"[A-Za-z0-9._:/-]+", attempt):
        return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="failed",
                    exit_code=1, error_code="InvalidAttemptId")
    if scenario == "hang":
        # Python startup isn't part of the simulated guest's hang deadline.
        # Require actual child output before starting that clock. A launcher
        # that never prints anything cannot satisfy the hang control.
        marker = f"FOS_BOOT:loader arch={arch} attempt={attempt} ok"
        try:
            with subprocess.Popen(
                [sys.executable, "-ISB", "-c",
                 "import sys, time; print(sys.argv[1], flush=True); time.sleep(5)", marker],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            ) as child, selectors.DefaultSelector() as ready:
                try:
                    ready.register(child.stdout, selectors.EVENT_READ)
                    if not ready.select(timeout=5):
                        return judge_serial(arch, attempt, b"", timed_out=True)
                    output, _ = child.communicate(timeout=timeout_sec)
                except subprocess.TimeoutExpired:
                    child.kill()
                    output, _ = child.communicate()
                    return judge_serial(arch, attempt, output, timed_out=True)
                finally:
                    if child.poll() is None:
                        child.kill()
                if not output:
                    return judge_serial(arch, attempt, output, timed_out=False)
            return {
                "unit": "fos-8cs",
                "arch": arch,
                "attempt": attempt,
                "verdict": "failed",
                "exit_code": 1,
                "error_code": "UnexpectedEarlyExit",
                "detail": "seeded hang guest exited without timing out",
            }
        except OSError:
            return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="did-not-run",
                        exit_code=2, error_code="UnavailableRunner")

    if scenario == "unobserved":
        return judge_serial(arch, attempt, b"UEFI firmware\r\n", timed_out=True)

    if scenario == "explicit-fail":
        stream = f"FOS_BOOT:loader arch={arch} attempt={attempt} reason=tamper_refused fail\n"
        return judge_serial(arch, attempt, stream.encode(), timed_out=False)

    if scenario == "valid-fixture":
        stream = make_valid_marker_stream(arch, attempt)
        return judge_serial(arch, attempt, stream.encode(), timed_out=False)

    return {
        "unit": "fos-8cs",
        "arch": arch,
        "attempt": attempt,
        "verdict": "did-not-run",
        "exit_code": 2,
        "error_code": "UnknownScenario",
        "detail": f"unknown scenario `{scenario}`",
    }


def aggregate_arch_verdicts(per_arch: dict[str, dict[str, object]]) -> dict[str, object]:
    """Strict C5 aggregation over fixed target list (x86_64, aarch64): no pass if any failed/unrun."""
    fixed_targets = ("x86_64", "aarch64")
    extra_targets = sorted(set(per_arch) - set(fixed_targets))
    failed: list[str] = []
    unrun: list[str] = []
    passed: list[str] = []
    for arch in fixed_targets:
        row = per_arch.get(arch)
        if row is None:
            unrun.append(arch)
        elif (not isinstance(row, dict) or row.get("arch") != arch
              or type(row.get("exit_code")) is not int):
            failed.append(arch)
        elif row.get("verdict") == "passed":
            if (row["exit_code"] == 0 and row.get("stages_passed") == list(REQUIRED_STAGES)
                    and row.get("stage_count") == len(REQUIRED_STAGES)
                    and row.get("error_code") is None and row.get("attempt")):
                passed.append(arch)
            else:
                failed.append(arch)
        elif row.get("verdict") == "did-not-run" and row["exit_code"] == 2:
            unrun.append(arch)
        else:
            failed.append(arch)
    if extra_targets:
        failed.extend(extra_targets)
    if failed:
        verdict, exit_code = "failed", 1
    elif unrun:
        verdict, exit_code = "did-not-run", 2
    else:
        verdict, exit_code = "passed", 0
    return {
        "verdict": verdict,
        "exit_code": exit_code,
        "passed": passed,
        "failed": failed,
        "unrun": unrun,
    }


# ---------------------------------------------------------------------------
# 3. Synthetic `ReplayCapsule` Importer & Gap Detector (`fos-2ir`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExpectedCapture:
    """The fixture owner retains this separately, before transport or fault injection."""
    arch: str
    attempt: str
    total_events: int
    head_sha256: str


def boundary_digest(*fields: object) -> str:
    # Frame the fields unambiguously even when a payload contains delimiters.
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode("ascii")).hexdigest()


def build_synthetic_replay_capsule(arch: str, attempt: str) -> dict[str, object]:
    raw_events = [
        (1, "boot_marker", f"loader:{arch}"),
        (2, "irq_boundary", "timer_irq:tick=10"),
        (3, "mmio_read", "virtio_blk:status=0x0f"),
        (4, "dma_completion", "virtio_blk:ring=0:bytes=4096"),
        (5, "boot_marker", f"ready:{arch}"),
    ]
    prev = boundary_digest("lab06-boundary-v1", arch, attempt, len(raw_events))
    events: list[dict[str, object]] = []
    for seq, kind, payload in raw_events:
        digest = boundary_digest(prev, seq, kind, payload)
        events.append(
            {
                "seq": seq,
                "kind": kind,
                "payload": payload,
                "prev_sha256": prev,
                "sha256": digest,
            }
        )
        prev = digest
    return {
        "schema": 1,
        "arch": arch,
        "attempt": attempt,
        "total_events": len(events),
        "head_sha256": prev,
        "events": events,
    }


def import_replay_capsule(capsule: dict[str, object], expected: ExpectedCapture) -> dict[str, object]:
    """Import a synthetic ReplayCapsule; preserve gaps and refuse complete-replay on any loss."""
    def refuse(code: str, **details: object) -> dict[str, object]:
        return dict(unit="fos-2ir", status="failed", verdict="refused",
                    complete_replay=False, error_code=code, gaps=[], **details)

    if not isinstance(capsule, dict) or set(capsule) != {
        "schema", "arch", "attempt", "total_events", "head_sha256", "events"
    }:
        return refuse("MalformedCapsule")
    schema = capsule.get("schema")
    if type(schema) is not int or schema != 1:
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "refused",
            "complete_replay": False,
            "error_code": "UnsupportedCapsuleSchema",
            "gaps": [],
        }
    arch = capsule.get("arch")
    if not isinstance(arch, str) or arch not in VALID_ARCHES:
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "refused",
            "complete_replay": False,
            "error_code": "UnsupportedArch",
            "gaps": [],
        }
    attempt = capsule.get("attempt")
    if not isinstance(attempt, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]+", attempt):
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "refused",
            "complete_replay": False,
            "error_code": "InvalidAttemptId",
            "gaps": [],
        }
    if (arch, attempt) != (expected.arch, expected.attempt):
        return refuse("ForeignCapture")
    head_sha = capsule.get("head_sha256")
    if not isinstance(head_sha, str) or not re.fullmatch("[0-9a-f]{64}", head_sha):
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "refused",
            "complete_replay": False,
            "error_code": "InvalidHeadDigest",
            "gaps": [],
        }
    total_events = capsule.get("total_events")
    events = capsule.get("events")
    if type(total_events) is not int or total_events <= 0 or not isinstance(events, list) or not events:
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "refused",
            "complete_replay": False,
            "error_code": "EmptyCapsule",
            "gaps": [],
        }

    # Bound gap expansion by the approved capture, never a transport-supplied count.
    if total_events > expected.total_events:
        return refuse("CaptureLengthMismatch")
    gaps: list[dict[str, int]] = []
    seen_seqs: set[int] = set()
    prev_seq = 0
    prev_hash = boundary_digest("lab06-boundary-v1", arch, attempt, total_events)
    chain_broken_at: int | None = None
    losses: list[int] = []

    for ev in events:
        if not isinstance(ev, dict) or set(ev) != {"seq", "kind", "payload", "prev_sha256", "sha256"}:
            return {
                "unit": "fos-2ir",
                "status": "failed",
                "verdict": "refused",
                "complete_replay": False,
                "error_code": "MalformedEvent",
                "gaps": gaps,
            }
        seq = ev.get("seq")
        kind = ev.get("kind")
        payload = ev.get("payload")
        ev_prev = ev.get("prev_sha256")
        ev_sha = ev.get("sha256")
        if type(seq) is not int or seq <= 0:
            return {
                "unit": "fos-2ir",
                "status": "failed",
                "verdict": "refused",
                "complete_replay": False,
                "error_code": "InvalidSeq",
                "gaps": gaps,
            }
        if seq > total_events:
            return {
                "unit": "fos-2ir",
                "status": "failed",
                "verdict": "refused",
                "complete_replay": False,
                "error_code": "SeqExceedsDeclaredTotal",
                "detail": f"seq {seq} exceeds declared total_events {total_events}",
                "gaps": gaps,
            }
        if not (
            isinstance(kind, str)
            and kind in ("boot_marker", "irq_boundary", "mmio_read", "dma_completion", "loss")
            and isinstance(payload, str)
            and payload
            and isinstance(ev_prev, str)
            and re.fullmatch("[0-9a-f]{64}", ev_prev)
            and isinstance(ev_sha, str)
            and re.fullmatch("[0-9a-f]{64}", ev_sha)
        ):
            return {
                "unit": "fos-2ir",
                "status": "failed",
                "verdict": "refused",
                "complete_replay": False,
                "error_code": "MalformedEvent",
                "gaps": gaps,
            }
        if seq in seen_seqs:
            return {
                "unit": "fos-2ir",
                "status": "failed",
                "verdict": "refused",
                "complete_replay": False,
                "error_code": "DuplicateEventSeq",
                "detail": f"duplicate sequence number {seq}",
                "gaps": gaps,
            }
        if seq < prev_seq:
            return {
                "unit": "fos-2ir",
                "status": "failed",
                "verdict": "refused",
                "complete_replay": False,
                "error_code": "OutOfOrderEventSeq",
                "detail": f"seq {seq} appeared after {prev_seq}",
                "gaps": gaps,
            }
        seen_seqs.add(seq)
        if kind == "loss":
            losses.append(seq)
        if seq > prev_seq + 1:
            for missing_seq in range(prev_seq + 1, seq):
                gaps.append({"missing_seq": missing_seq, "after_seq": prev_seq, "before_seq": seq})
            # Even after a gap, the event's own self-hash must match its recorded prev_sha256.
            if ev_sha != boundary_digest(ev_prev, seq, kind, payload):
                if chain_broken_at is None:
                    chain_broken_at = seq
        else:
            expected_digest = boundary_digest(prev_hash, seq, kind, payload)
            if ev_prev != prev_hash or ev_sha != expected_digest:
                if chain_broken_at is None:
                    chain_broken_at = seq
        prev_seq = seq
        prev_hash = ev_sha

    if prev_seq < total_events:
        for missing_seq in range(prev_seq + 1, total_events + 1):
            gaps.append({"missing_seq": missing_seq, "after_seq": prev_seq, "before_seq": total_events + 1})

    if gaps or losses:
        interior = any(g["before_seq"] <= total_events for g in gaps)
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "lossy-gap-detected",
            "complete_replay": False,
            "error_code": "InteriorEventGap" if interior else "TailEventGap" if gaps else "ExplicitLoss",
            "loss_markers": losses,
            "imported_events": len(events),
            "declared_total": total_events,
            "chain_broken_at": chain_broken_at,
            "gaps": gaps,
        }

    if total_events != expected.total_events:
        return refuse("CaptureLengthMismatch", first_bad_seq=total_events + 1)
    if chain_broken_at is not None or prev_hash != head_sha or head_sha != expected.head_sha256:
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "refused",
            "complete_replay": False,
            "error_code": "CapsuleChainCorrupted",
            "first_bad_seq": chain_broken_at or total_events,
            "gaps": [],
        }

    return {
        "unit": "fos-2ir",
        "status": "passed",
        "evidence_class": "Simulated+Static",
        "verdict": "complete-replay",
        "complete_replay": True,
        "arch": arch,
        "attempt": attempt,
        "imported_events": len(events),
        "declared_total": total_events,
        "head_sha256": prev_hash,
        "gaps": [],
        "error_code": None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.06 G0 readiness verifier (fos-3z000).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_mk = sub.add_parser("marker-check")
    p_mk.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p_mk.add_argument(
        "--case",
        choices=(
            "valid",
            "missing-stage",
            "stale-attempt",
            "wrong-arch",
            "malformed-then-ok",
            "fail-then-ok",
        ),
        default="valid",
    )

    p_vr = sub.add_parser("verdict-check")
    p_vr.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p_vr.add_argument(
        "--case",
        choices=("valid-fixture", "hang", "unobserved", "explicit-fail", "missing-image",
                 "unavailable-runner", "mixed-unrun-other-arch"),
        required=True,
    )

    p_cap = sub.add_parser("capsule-check")
    p_cap.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p_cap.add_argument(
        "--case",
        choices=("valid", "drop-interior", "drop-tail", "tamper-payload", "duplicate-seq",
                 "reorder", "foreign", "loss-marker"),
        default="valid",
    )

    sub.add_parser("probe-qemu")

    p_qs = sub.add_parser("qemu-smoke")
    p_qs.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p_qs.add_argument("--timeout", type=float, default=3.0)
    p_qs.add_argument("--image", default=None, help="Optional boot image path; when set, requires existing file")
    p_qs.add_argument("--require-image", action="store_true", help="Refuse launch with did-not-run if --image is missing")

    args = parser.parse_args(argv)

    if args.cmd == "qemu-smoke":
        res = run_qemu_boot_attempt(
            args.arch,
            f"qemu-smoke-{args.arch}",
            image_path=args.image,
            timeout_sec=args.timeout,
            require_image=args.require_image or (args.image is not None),
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return int(res["exit_code"])

    if args.cmd == "probe-qemu":
        probes = {arch: probe_host_qemu(arch) for arch in ("x86_64", "aarch64")}
        all_avail = all(bool(p.get("available")) for p in probes.values())
        print(
            json.dumps(
                {
                    "unit": "fos-8cs",
                    "evidence_class": "HostToolProbe",
                    "status": "passed" if all_avail else "did-not-run",
                    "probes": probes,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0 if all_avail else 2

    if args.cmd == "marker-check":
        attempt = "boot-att-001"
        stream = make_valid_marker_stream(args.arch, attempt)
        lines = stream.splitlines()
        if args.case == "missing-stage":
            lines = [ln for ln in lines if not ln.startswith("FOS_BOOT:mmu ")]
        elif args.case == "stale-attempt":
            lines[-1] = f"FOS_BOOT:ready arch={args.arch} attempt=boot-att-STALE status=g0 ok"
        elif args.case == "wrong-arch":
            other = "aarch64" if args.arch == "x86_64" else "x86_64"
            lines[2] = f"FOS_BOOT:mmu arch={other} attempt={attempt} wx=enforced ok"
        elif args.case == "malformed-then-ok":
            # Mandatory mmu marker is malformed, followed by an apparent valid `ready ... ok`!
            lines[2] = f"FOS_BOOT:mmu arch={args.arch} attempt={attempt} bad_field_without_equals ok"
        elif args.case == "fail-then-ok":
            lines[1] = f"FOS_BOOT:handoff arch={args.arch} attempt={attempt} reason=bad_map fail"
        res = parse_and_judge_markers("\n".join(lines) + "\n", args.arch, attempt)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["verdict"] == "passed" else 1

    if args.cmd == "verdict-check":
        attempt = "boot-verdict-001"
        if args.case == "missing-image":
            res = classify_boot_outcome(args.arch, attempt, "valid-fixture", image_exists=False, runner_available=True)
        elif args.case == "unavailable-runner":
            res = classify_boot_outcome(args.arch, attempt, "valid-fixture", image_exists=True, runner_available=False)
        elif args.case == "mixed-unrun-other-arch":
            other = "aarch64" if args.arch == "x86_64" else "x86_64"
            r_ok = classify_boot_outcome(args.arch, attempt, "valid-fixture")
            r_unrun = classify_boot_outcome(other, attempt, "valid-fixture", image_exists=False)
            agg = aggregate_arch_verdicts({args.arch: r_ok, other: r_unrun})
            res = {"unit": "fos-8cs", "per_arch": {args.arch: r_ok, other: r_unrun}, **agg}
        else:
            res = classify_boot_outcome(args.arch, attempt, args.case)
        print(json.dumps(res, indent=2, sort_keys=True))
        return int(res["exit_code"])

    if args.cmd == "capsule-check":
        cap = build_synthetic_replay_capsule(args.arch, "cap-att-001")
        expected = ExpectedCapture(args.arch, "cap-att-001", cap["total_events"], cap["head_sha256"])
        events = list(cap["events"])
        if args.case == "drop-interior":
            cap["events"] = [e for e in events if e["seq"] != 3]
        elif args.case == "drop-tail":
            cap["events"] = events[:-1]
        elif args.case == "tamper-payload":
            tampered = dict(events[2])
            tampered["payload"] = "virtio_blk:status=0xff"
            events[2] = tampered
            cap["events"] = events
        elif args.case == "duplicate-seq":
            events.insert(2, dict(events[1]))
            cap["events"] = events
        elif args.case == "reorder":
            events[1], events[2] = events[2], events[1]
            cap["events"] = events
        elif args.case == "foreign":
            cap = build_synthetic_replay_capsule(args.arch, "cap-att-002")
        elif args.case == "loss-marker":
            events[2]["kind"] = "loss"
        res = import_replay_capsule(cap, expected)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["status"] == "passed" else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
