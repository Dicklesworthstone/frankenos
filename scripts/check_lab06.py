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
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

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
        lines.append((ANSI_CSI_RE.sub("", before) + prefix + tail) if prefix else line)
    return "\n".join(lines)


def valid_frame_extras(arch, stage, extra, *, max_frames: int = 128 * 256):
    """Only allow public values before serial lines can enter a saved replay."""
    if type(max_frames) is not int or max_frames <= 64:
        return False
    if stage == "ready":
        frames = extra.get("frames", "")
        return (set(extra) == {"frames", "restored"} and frames == extra["restored"]
                and re.fullmatch("[1-9][0-9]{0,5}", frames) is not None
                # Default QEMU profiles have 128 MiB; 1 GiB+ profiles pass max_frames.
                and 64 < int(frames) < max_frames)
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
    supervised: bool = False,
    max_frames: int = 128 * 256,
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
    if not isinstance(expected_attempt, str) or not expected_attempt or not re.fullmatch(r"[A-Za-z0-9._:/-]+", expected_attempt):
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
            if MARKER_PREFIX in line:
                if failed_line is not None:
                    _, _, tail = line.partition(MARKER_PREFIX)
                    if tail.split(" ")[-1] == "ok":
                        return reject("SuccessAfterFailure", failed_line, f"success followed a failed stage at line {line_no}")
                else:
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
            if stage == "ready" and supervised:
                # fos-u1uu5: one more delivery ends the supervisor's back-off.
                fields.update(ticks="5")
            if gicv2_compat and expected_arch == "aarch64":
                # Only the explicitly selected legacy virt fixture uses GICv2.
                fields.update({"handoff": {"gic": "2"}, "mmu": {"gicr": "0"},
                               "timer": {"source": "gicv2_generic_timer"}}.get(stage, {}))
            for key, value in fields.items():
                if kv.get(key) != value:
                    return reject("FrameObservationMismatch", line_no, f"expected {stage} {key}={value}")
            extra = {k: v for k, v in kv.items() if k not in fields and k not in ("arch", "attempt")}
            if not valid_frame_extras(expected_arch, stage, extra, max_frames=max_frames):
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
    *,
    memory_mb: int = 128,
    smp_cpus: int | None = None,
) -> list[str]:
    if type(memory_mb) is not int or memory_mb <= 0:
        raise ValueError(f"memory_mb must be a positive int, got {memory_mb!r}")
    if smp_cpus is not None and (type(smp_cpus) is not int or smp_cpus <= 0):
        raise ValueError(f"smp_cpus must be a positive int or None, got {smp_cpus!r}")
    if arch == "x86_64":
        argv = [
            qemu_bin,
            "-machine",
            "q35",
            "-cpu",
            cpu_override or "qemu64,+smep,+smap,+x2apic,+rdrand",
            "-m",
            f"{memory_mb}M",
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
            f"{memory_mb}M",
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
    if smp_cpus is not None:
        argv.extend(["-smp", str(smp_cpus)])
    argv.extend(["-nic", "none"])
    if image_path is not None:
        argv.extend(["-drive", f"if=virtio,format=raw,readonly=on,file={image_path}"])
    return argv


def judge_serial(arch: str, attempt: str, raw: bytes, *, timed_out: bool,
                 firmware_only: bool = False, frame_profile: bool = False,
                 returncode: int = 0, max_frames: int = 128 * 256) -> dict[str, object]:
    """A deadline is a guest failure only after observing the requested target."""
    text = serial_text(raw)
    banner = any(tok in text for tok in ("UEFI", "EFI", "BdsDxe", "FOS_BOOT:"))
    markers = parse_and_judge_markers(
        text, arch, attempt, frame_profile=frame_profile, max_frames=max_frames
    )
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


def host_crowding() -> float:
    """How many threads wait for each processor of this host, at least 1. A guest is slower by about as much."""
    return max(1.0, os.getloadavg()[0] / (os.cpu_count() or 1))


# How long Nucleus waits for a disk request (WAIT_NS in fos-nucleus-region/src/virtio_ring_io.rs).
DISK_WAIT_MS = 30_000
# QEMU's trace events that begin (True) or end a request: the guest's own, and QEMU's work on the disk's
# file. A flush begins only in the second kind.
DISK_EVENTS = {"virtio_blk_handle_read": True, "virtio_blk_handle_write": True, "virtio_blk_req_complete": False,
               "thread_pool_submit_aio": True, "thread_pool_complete_aio": False}
_DISK_EVENT = re.compile(r"(\S+)Z (\w+) .*?\breq (0x[0-9a-f]+)\b(?:.* status (\d+))?")
# Two million lines. A guest that asks for more than that asks without an end, and must not fill the host's drive.
DISK_TRACE_BYTES = 256 << 20
# The first of these in the serial stream is the first word of our loader. It comes after the firmware's last request.
FIRST_WORD = b"FOS_"


class DiskTrace:
    """fos-viy14: how long the host took for the disk requests of one guest, from QEMU's own trace.
    QEMU begins and ends every request, so a guest cannot make one look longer than it was.
    Once our loader has said something, only the time after that counts: the firmware has all its answers by
    then, and what the firmware waited for explains no fault of ours. Unless one of its answers was an error:
    then our loader is right to refuse, and the firmware's time counts too."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.longest_ms = 0
        self.flooded = self.refused = False
        self.began: float | None = None
        self._early: list[tuple[float, float]] = []
        self._heard, self._looked = 0, time.time()
        self._open: dict[tuple[str, str], float] = {}
        self._at, self._rest = 0, b""

    def argv(self) -> list[str]:
        return ["-msg", "timestamp=on", "-D", str(self.path),
                *(arg for event in DISK_EVENTS for arg in ("-trace", event))]

    def _took(self, begun: float, ended: float) -> None:
        # Our loader may have spoken, and nobody has listened yet. Shorter ones decide nothing.
        if self.began is None and ended - begun >= 1.0:
            self._early.append((begun, ended))
        self.longest_ms = max(self.longest_ms, int((ended - max(begun, self.began or begun)) * 1000))

    def hear(self, serial: int) -> None:
        """Look for our loader's first word in what is new on the serial stream. The word may come in two pieces.
        It came after the last look. If the host held this process too, that was long ago, and what the disk
        took since then counts."""
        if self.began is None:
            looks, size = time.time(), os.fstat(serial).st_size
            start = max(self._heard + 1 - len(FIRST_WORD), 0)
            # pread leaves the offset alone that QEMU shares.
            if FIRST_WORD in os.pread(serial, size - start, start):
                self.began = self._looked
                if not self.refused:
                    self.longest_ms = 0
                    for begun, ended in self._early:
                        self._took(begun, ended)
            self._heard, self._looked = size, looks

    def _read(self) -> None:
        try:
            with self.path.open("rb") as trace:
                self.flooded = self.flooded or os.fstat(trace.fileno()).st_size > DISK_TRACE_BYTES
                if self.flooded:
                    return
                trace.seek(self._at)
                more = trace.read()
        except OSError:
            return
        self._at += len(more)
        *lines, self._rest = (self._rest + more).split(b"\n")
        for line in lines:
            match = _DISK_EVENT.match(line.decode("ascii", "replace"))
            begins = DISK_EVENTS.get(match[2]) if match else None
            if begins is None:
                continue
            try:
                at = datetime.fromisoformat(match[1] + "+00:00").timestamp()
            except ValueError:
                continue
            # QEMU uses the address of a finished request again.
            request = (match[2].split("_", 1)[0], match[3])
            if begins:
                self._open[request] = at
            elif request in self._open:
                self.refused = self.refused or match[4] not in (None, "0")
                self._took(self._open.pop(request), at)

    def held(self) -> float:
        """For how many seconds the host has had the oldest request that is still open."""
        self._read()
        return time.time() - min(self._open.values()) if self._open else 0.0

    def end(self) -> None:
        """The guest is about to be judged. A request that is still open took at least until now."""
        self._read()
        for begun in self._open.values():
            self._took(begun, time.time())
        if self.flooded:
            self.longest_ms = 0  # a part of the trace was not read, so it says nothing


def host_held(held_ms: object, returncode: object = None) -> str | None:
    """fos-viy14: why a case that did not pass says nothing about the kernel, or None if it does. The kernel
    gives a request up after DISK_WAIT_MS and is right to refuse what needs it. That ends no QEMU with an error."""
    if type(held_ms) is not int or held_ms <= DISK_WAIT_MS or returncode not in (0, None):
        return None
    return f"the host held a disk request for {held_ms / 1000:.1f} s, the kernel waits {DISK_WAIT_MS // 1000} s"


def capture_qemu_serial(argv: list[str], timeout_sec: float) -> tuple[int | None, bytes]:
    """Return the child status (None on deadline) and the exact serial stream."""
    rc, raw, _ = watch_qemu_serial(argv, timeout_sec, None)
    return rc, raw


def _valid_timeout(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and value > 0


# So much of what QEMU itself writes to stderr is kept (fos-5fnm1).
QEMU_SAID_BYTES = 4096


class FirstWords:
    """The beginning of what a child writes to stderr (fos-5fnm1). A thread empties the pipe and drops
    the rest, so a flood neither stops the child nor reaches a disk."""

    def __init__(self) -> None:
        self.kept = b""
        source, self.sink = os.pipe()
        self.reader = threading.Thread(target=self.empty, args=(source,), daemon=True)
        self.reader.start()

    def empty(self, source: int) -> None:
        with open(source, "rb", buffering=0) as pipe:
            while chunk := pipe.read(65536):
                self.kept += chunk[:QEMU_SAID_BYTES - len(self.kept)]

    def __enter__(self) -> "FirstWords":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self.sink >= 0:
            os.close(self.sink)
            self.sink = -1

    def text(self) -> str:
        """Asked once the child is reaped. A helper of it that still holds the pipe is not waited for."""
        self.close()
        self.reader.join(2.0)
        return self.kept.decode("utf-8", "replace").strip()


def watch_qemu_serial(argv: list[str], cap_sec: float, quiet_sec: float | None,
                      still=None, *, observer=None, disk: DiskTrace | None = None,
                      said: list[str] | None = None) -> tuple[int | None, bytes, str | None]:
    """Run QEMU to its exit, to cap_sec, or (fos-t9jbc) until its serial stream has not grown for
    quiet_sec. Return the child status (None on either limit), the exact serial stream and the limit
    that ended it: "quiet", "cap" or None, or "flood" for more disk requests than DISK_TRACE_BYTES of trace.
    Both limits are for a host with a processor for every thread. On a crowded one the firmware alone
    can stay silent for longer (fos-ay93u), so they grow with the most crowding seen during the run.
    That only delays giving up: a guest that prints too little still fails.
    Silence does not count while the host has had one request of `disk` for a second or more (fos-viy14).
    That time does not count towards cap_sec either, up to as much again: a guest needs all of its time after it.
    `still` (fos-w6o81, fos-se9p4) receives the serial file descriptor before launch so it can
    inspect the serial stream synchronously when a guest disk request arrives.
    A REL.01 observer can copy the existing clock state to a nonblocking pipe.
    The watchdog never reads the other console or waits for the reader.
    `said` (fos-5fnm1) receives the beginning of what QEMU wrote to stderr. If QEMU ends with an
    error of its own, this process repeats it on its stderr."""
    if not _valid_timeout(cap_sec):
        raise ValueError(f"cap_sec must be finite and positive, got {cap_sec!r}")
    if quiet_sec is not None and not _valid_timeout(quiet_sec):
        raise ValueError(f"quiet_sec must be finite and positive, got {quiet_sec!r}")
    # QEMU's stdio backend can drop bytes if a pipe fills while the host
    # reader is descheduled. Give it a private seekable stream instead. The
    # child shares its file offset, so watch the size and never seek until
    # the child is reaped. Its diagnostics are never judged.
    with tempfile.TemporaryFile() as serial, FirstWords() as errors:
        if still is not None:
            still.attach_serial(serial.fileno())
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=serial, stderr=errors.sink)
        errors.close()
        rc = stop = None
        try:
            start = last = waited = now = time.monotonic()
            seen, crowding, lost = 0, 1.0, 0.0
            while True:
                before, now = now, time.monotonic()
                size = os.fstat(serial.fileno()).st_size
                if size != seen:
                    seen, last = size, now
                if disk is not None:
                    disk.hear(serial.fileno())
                    if disk.held() >= 1.0:
                        waited, lost = now, min(lost + now - before, cap_sec)
                    if disk.flooded:
                        stop = "flood"
                        if observer is not None:
                            observer.decision_ns = int(now * 1_000_000_000)
                        break
                crowding = max(crowding, host_crowding())
                stop, limit = "cap", start + cap_sec * crowding + lost
                if quiet_sec is not None and max(last, waited) + quiet_sec * crowding < limit:
                    stop, limit = "quiet", max(last, waited) + quiet_sec * crowding
                if observer is not None:
                    observer.publish(start, now, last, limit, stop, size)
                if now >= limit:
                    if observer is not None:
                        observer.decision_ns = int(limit * 1_000_000_000)
                    break
                try:
                    rc = child.wait(timeout=min(0.1, limit - now))
                    stop = None
                    if observer is not None:
                        observer.decision_ns = int(time.monotonic() * 1_000_000_000)
                    break
                except subprocess.TimeoutExpired:
                    pass
        finally:
            try:
                if disk is not None:
                    disk.hear(serial.fileno())
                    disk.end()
            finally:
                try:
                    if rc is None:
                        child.kill()
                        child.wait()
                finally:
                    if still is not None:
                        still.stop()
        serial.seek(0)
        words = errors.text()
        if said is not None:
            said.append(words)
        if rc not in (0, None):
            print(f"{Path(argv[0]).name} ended with {rc}: {words or 'no reason given'}", file=sys.stderr)
        return rc, serial.read(), stop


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
    if not isinstance(attempt, str) or not attempt or not re.fullmatch(r"[A-Za-z0-9._:/-]+", attempt):
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "InvalidAttemptId",
            "detail": f"invalid attempt `{attempt!r}`",
        }
    if not _valid_timeout(timeout_sec):
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "InvalidTimeout",
            "detail": f"timeout_sec must be finite and positive, got {timeout_sec}",
        }
    if cpu_override is not None and (
        not isinstance(cpu_override, str) or not re.fullmatch(r"[A-Za-z0-9._,+=-]+", cpu_override)
    ):
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "InvalidCpuSpec",
            "detail": f"invalid cpu_override `{cpu_override!r}`",
        }
    if image_path is not None and (
        not isinstance(image_path, str) or any(ch in image_path for ch in ",\n\r\x00")
    ):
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
        rc, raw = capture_qemu_serial(argv, timeout_sec)
        judged = judge_serial(arch, attempt, raw, timed_out=rc is None,
                              firmware_only=image_path is None, frame_profile=image_path is not None,
                              returncode=rc if rc is not None else -1)
        if rc is not None:
            judged["qemu_returncode"] = rc
    except OSError:
        return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="did-not-run",
                    exit_code=2, error_code="UnavailableRunner", qualifies_native_qemu_boot=False)
    try:
        if before != inputs():
            return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="failed",
                        exit_code=1, error_code="BootInputChanged", qualifies_native_qemu_boot=False)
    except OSError:
        return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="failed",
                    exit_code=1, error_code="BootInputChanged", qualifies_native_qemu_boot=False)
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
    if not _valid_timeout(timeout_sec):
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "InvalidTimeout",
            "detail": f"timeout_sec must be finite and positive, got {timeout_sec}",
        }
    if not isinstance(attempt, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]+", attempt):
        return dict(unit="fos-8cs", arch=arch, attempt=attempt, verdict="failed",
                    exit_code=1, error_code="InvalidAttemptId")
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
                    try:
                        output, _ = child.communicate(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        output = b""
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
    if not isinstance(per_arch, dict):
        return {
            "verdict": "failed",
            "exit_code": 1,
            "passed": [],
            "failed": list(fixed_targets),
            "unrun": [],
        }
    extra_targets = [str(t) for t in sorted(set(per_arch) - set(fixed_targets), key=str)]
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
                    and type(row.get("stage_count")) is int and row["stage_count"] == len(REQUIRED_STAGES)
                    and row.get("error_code") is None
                    and isinstance(row.get("attempt"), str)
                    and bool(re.fullmatch(r"[A-Za-z0-9._:/-]+", row["attempt"]))):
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
    return hashlib.sha256(
        json.dumps(fields, separators=(",", ":"), allow_nan=False).encode("ascii")
    ).hexdigest()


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

    if (
        not isinstance(expected, ExpectedCapture)
        or not isinstance(expected.arch, str)
        or expected.arch not in VALID_ARCHES
        or not isinstance(expected.attempt, str)
        or not re.fullmatch(r"[A-Za-z0-9._:/-]+", expected.attempt)
        or type(expected.total_events) is not int
        or expected.total_events <= 0
        or not isinstance(expected.head_sha256, str)
        or not re.fullmatch("[0-9a-f]{64}", expected.head_sha256)
    ):
        return refuse("InvalidExpectedCapture")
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


# ---------------------------------------------------------------------------
# 4. Real QEMU TCG Icount Record, Cold/Checkpoint Replay & Capture (`fos-bh532`)
# ---------------------------------------------------------------------------

ORACLE_V2 = "lab06-marker-order-oracle-v2"
ORACLE_V3_STRICT_GUARD = "lab06-marker-order-oracle-v3-strict-guard"
ORACLE_COVERAGE_LIMIT = (
    "single-vcpu-tcg-icount;excludes-physical-smp-timing;no-hardware-signoff"
)
_ESP_TYPE_GUID = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
_DATA_TYPE_GUID = bytes.fromhex("4652414e4b454e4f5344415441303031")


def _sha256_file(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# The FAT16 boot partition of every test disk: 8 MiB in clusters of one sector, 16223 of them
# (FAT16 allows 4085 to 65524). `fos-image` refuses any other size.
ESP_SECTORS = 16384
ESP_FAT_SECTORS = 64
ESP_DATA_SECTORS = ESP_SECTORS - 1 - 2 * ESP_FAT_SECTORS - 32


def esp_room_problem(sizes: list[int]) -> str | None:
    """Why files of these sizes do not fit on the boot partition beside its three directories."""
    need = 3 + sum(max(1, -(-size // 512)) for size in sizes)
    if need <= ESP_DATA_SECTORS:
        return None
    return f"the boot files need {need * 512} bytes and the boot partition has {ESP_DATA_SECTORS * 512}"


def build_lab05_esp_image(
    dest: Path,
    efi_bytes: bytes,
    efi_filename_83: bytes,
    boot_cfg_bytes: bytes,
    workload_bytes: bytes | None = None,
    *,
    disk_signature: int,
) -> Path:
    """Create a 10 MiB GPT+FAT16 EFI System Partition image with optional `\\EFI\\FOS\\LAB05.IN`."""
    if efi_filename_83 not in (b"BOOTX64 EFI", b"BOOTAA64EFI"):
        raise ValueError("wrong EFI boot filename")
    if problem := esp_room_problem([len(data) for data in (efi_bytes, boot_cfg_bytes, workload_bytes) if data is not None]):
        # fos-ourhk: whichever suite wanted this disk, it ends as failed (exit 1) and says both sizes.
        raise SystemExit(f"status=failed {problem}")
    sector_size = 512
    part_start_lba = 2048
    part_sectors = ESP_SECTORS
    total_sectors = part_start_lba + part_sectors + 2048
    rsvd_sectors = 1
    num_fats = 2
    fat_sectors = ESP_FAT_SECTORS
    root_entries = 512
    root_sectors = (root_entries * 32) // sector_size
    data_start_rel = rsvd_sectors + num_fats * fat_sectors + root_sectors
    gpt_entries = 128

    img = bytearray(total_sectors * sector_size)
    img[446 : 446 + 16] = struct.pack(
        "<BBBBBBBBII", 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1, total_sectors - 1
    )
    struct.pack_into("<I", img, 440, disk_signature)
    img[510] = 0x55
    img[511] = 0xAA
    seed = disk_signature.to_bytes(4, "little")
    disk_guid = hashlib.sha256(b"lab05 disk " + seed).digest()[:16]
    part_guid = hashlib.sha256(b"lab05 esp " + seed).digest()[:16]
    data_guid = hashlib.sha256(b"lab05 data " + seed).digest()[:16]
    entries = bytearray(gpt_entries * 128)
    struct.pack_into(
        "<16s16sQQQ", entries, 0, _ESP_TYPE_GUID, part_guid, part_start_lba,
        part_start_lba + part_sectors - 1, 0,
    )
    entries[56:128] = "EFI System".encode("utf-16-le").ljust(72, b"\0")
    data_first = part_start_lba + part_sectors
    struct.pack_into(
        "<16s16sQQQ", entries, 128, _DATA_TYPE_GUID, data_guid, data_first, data_first + 1023, 0
    )
    entries[128 + 56 : 256] = "DATA".encode("utf-16-le").ljust(72, b"\0")
    entries_crc = zlib.crc32(entries)

    def gpt_header(own: int, other: int, entry_lba: int) -> bytes:
        header = bytearray(
            struct.pack(
                "<8sIIIIQQQQ16sQIII",
                b"EFI PART", 0x0001_0000, 92, 0, 0, own, other, 34, total_sectors - 34,
                disk_guid, entry_lba, gpt_entries, 128, entries_crc,
            )
        )
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        return bytes(header)

    backup = total_sectors - 33
    img[sector_size : sector_size + 92] = gpt_header(1, total_sectors - 1, 2)
    img[2 * sector_size : 2 * sector_size + len(entries)] = entries
    img[backup * sector_size : backup * sector_size + len(entries)] = entries
    last = (total_sectors - 1) * sector_size
    img[last : last + 92] = gpt_header(total_sectors - 1, 1, backup)

    p_off = part_start_lba * sector_size
    bpb = bytearray(sector_size)
    bpb[0:3] = b"\xEB\x3C\x90"
    bpb[3:11] = b"FRANKEN "
    struct.pack_into("<H", bpb, 11, sector_size)
    bpb[13] = 1
    struct.pack_into("<H", bpb, 14, rsvd_sectors)
    bpb[16] = num_fats
    struct.pack_into("<H", bpb, 17, root_entries)
    struct.pack_into("<H", bpb, 19, part_sectors)
    bpb[21] = 0xF8
    struct.pack_into("<H", bpb, 22, fat_sectors)
    struct.pack_into("<H", bpb, 24, 63)
    struct.pack_into("<H", bpb, 26, 255)
    struct.pack_into("<I", bpb, 28, part_start_lba)
    bpb[36] = 0x80
    bpb[38] = 0x29
    struct.pack_into("<I", bpb, 39, disk_signature)
    bpb[43:54] = b"FRANKENOS  "
    bpb[54:62] = b"FAT16   "
    bpb[510] = 0x55
    bpb[511] = 0xAA
    img[p_off : p_off + sector_size] = bpb

    fat = [0] * (fat_sectors * sector_size // 2)
    fat[0] = 0xFFF8
    fat[1] = 0xFFFF
    next_cluster = 2

    def alloc_chain(payload: bytes) -> int:
        nonlocal next_cluster
        n_clus = max(1, (len(payload) + sector_size - 1) // sector_size)
        first = next_cluster
        for i in range(n_clus):
            c = first + i
            fat[c] = (c + 1) if i + 1 < n_clus else 0xFFFF
            lba = part_start_lba + data_start_rel + (c - 2)
            chunk = payload[i * sector_size : (i + 1) * sector_size]
            img[lba * sector_size : lba * sector_size + len(chunk)] = chunk
        next_cluster += n_clus
        return first

    def dir_entry(name83: bytes, attr: int, first_cluster: int, size: int) -> bytes:
        entry = bytearray(32)
        entry[0:11] = name83
        entry[11] = attr
        struct.pack_into("<H", entry, 26, first_cluster)
        struct.pack_into("<I", entry, 28, size)
        return bytes(entry)

    efi_dir_c = next_cluster
    fat[efi_dir_c] = 0xFFFF
    next_cluster += 1
    boot_dir_c = next_cluster
    fat[boot_dir_c] = 0xFFFF
    next_cluster += 1
    fos_dir_c = next_cluster
    fat[fos_dir_c] = 0xFFFF
    next_cluster += 1

    efi_file_c = alloc_chain(efi_bytes)
    cfg_file_c = alloc_chain(boot_cfg_bytes)
    extra_entry = b""
    if workload_bytes is not None:
        wk_c = alloc_chain(workload_bytes)
        extra_entry = dir_entry(b"LAB05   IN ", 0x20, wk_c, len(workload_bytes))

    def write_cluster(c: int, data: bytes) -> None:
        lba = part_start_lba + data_start_rel + (c - 2)
        img[lba * sector_size : lba * sector_size + len(data)] = data

    root_off = (part_start_lba + rsvd_sectors + num_fats * fat_sectors) * sector_size
    img[root_off : root_off + 32] = dir_entry(b"EFI        ", 0x10, efi_dir_c, 0)
    write_cluster(
        efi_dir_c,
        dir_entry(b".          ", 0x10, efi_dir_c, 0)
        + dir_entry(b"..         ", 0x10, 0, 0)
        + dir_entry(b"BOOT       ", 0x10, boot_dir_c, 0)
        + dir_entry(b"FOS        ", 0x10, fos_dir_c, 0),
    )
    write_cluster(
        boot_dir_c,
        dir_entry(b".          ", 0x10, boot_dir_c, 0)
        + dir_entry(b"..         ", 0x10, efi_dir_c, 0)
        + dir_entry(efi_filename_83, 0x20, efi_file_c, len(efi_bytes)),
    )
    write_cluster(
        fos_dir_c,
        dir_entry(b".          ", 0x10, fos_dir_c, 0)
        + dir_entry(b"..         ", 0x10, efi_dir_c, 0)
        + dir_entry(b"BOOT    CFG", 0x20, cfg_file_c, len(boot_cfg_bytes))
        + extra_entry,
    )
    fat_bytes = struct.pack(f"<{len(fat)}H", *fat)
    for copy_idx in range(num_fats):
        f_off = (part_start_lba + rsvd_sectors + copy_idx * fat_sectors) * sector_size
        img[f_off : f_off + len(fat_bytes)] = fat_bytes
    dest.write_bytes(img)
    return dest


def serialize_permitted_inputs(
    arch: str,
    attempt_id: str,
    seed: int,
    raw_inputs: list[tuple[str, str]],
) -> tuple[str, str]:
    """Serialize ordered permitted inputs with contiguous seq=1..=N and SHA-256 chain (matches fos-lab)."""
    if not isinstance(arch, str) or arch not in VALID_ARCHES:
        raise ValueError(f"unsupported arch {arch!r}")
    if not isinstance(attempt_id, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]+", attempt_id):
        raise ValueError(f"invalid attempt_id {attempt_id!r}")
    if type(seed) is not int:
        raise ValueError(f"seed must be an int, got {seed!r}")
    if not isinstance(raw_inputs, list) or not raw_inputs:
        raise ValueError("permitted input list must be non-empty")
    total = len(raw_inputs)
    prev = _sha256_bytes(f"lab05-inputs-v1|{arch}|{attempt_id}|{seed}|{total}".encode("utf-8"))
    rows: list[str] = []
    for idx, item in enumerate(raw_inputs, start=1):
        if not isinstance(item, tuple) or len(item) != 2:
            raise ValueError(f"permitted input #{idx} must be a (kind, payload) tuple")
        kind, payload = item
        if not isinstance(kind, str) or not kind or not isinstance(payload, str):
            raise ValueError(f"permitted input #{idx} requires non-empty str kind and str payload")
        if any(ch in kind or ch in payload for ch in "|\n\r\x00"):
            raise ValueError(f"permitted input #{idx} contains forbidden framing delimiter")
        digest = _sha256_bytes(f"{prev}|{idx}|{kind}|{payload}".encode("utf-8"))
        rows.append(f"seq={idx}|kind={kind}|payload={payload}|prev={prev}|sha256={digest}")
        prev = digest
    text = f"total={total} head_sha256={prev}\n" + "\n".join(rows) + "\n"
    return text, prev


def compute_checkpoint_sha256(
    checkpoint_tag: str,
    checkpoint_icount: int,
    checkpoint_stage: str,
    snapshot_disk_sha256: str,
    pre_checkpoint_markers: str,
) -> str:
    """Canonical checkpoint digest matching `fos_lab::qemu_capture::compute_checkpoint_sha256`."""
    raw = (
        f"lab05-ckpt-v2|{checkpoint_tag}|{checkpoint_icount}|{checkpoint_stage}|"
        f"{snapshot_disk_sha256}|{pre_checkpoint_markers}"
    )
    return _sha256_bytes(raw.encode("utf-8"))


def build_qemu_tcg_icount_argv(
    arch: str,
    qemu_bin: str,
    firmware_path: str,
    overlay_qcow2: Path,
    rr_mode: str,
    rr_log_path: Path,
    *,
    rrsnapshot: str = "init",
    qmp_sock: Path | None = None,
    cpu_override: str | None = None,
) -> tuple[list[str], str, str, str]:
    """Build pinned single-vCPU QEMU TCG `-icount` record/replay argv (`fos-bh532`)."""
    if rr_mode not in ("record", "replay"):
        raise ValueError(f"unsupported rr_mode `{rr_mode}`")
    if arch == "x86_64":
        machine = "q35"
        cpu = cpu_override or "qemu64,+smep,+smap,+x2apic,+rdrand"
    elif arch == "aarch64":
        machine = "virt,gic-version=3"
        cpu = cpu_override or "max"
    else:
        raise ValueError(f"unsupported arch `{arch}`")
    shift = "1" if arch == "x86_64" else "auto"
    icount_spec = f"shift={shift},rr={rr_mode},rrfile={rr_log_path},rrsnapshot={rrsnapshot}"
    argv = [
        qemu_bin,
        "-machine", machine,
        "-cpu", cpu,
        "-m", "128M",
        "-nographic",
        "-serial", "stdio",
        "-monitor", "none",
        "-no-reboot",
        "-nic", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={firmware_path}",
        "-drive", f"file={overlay_qcow2},if=none,id=img-direct",
        "-drive", "driver=blkreplay,if=none,image=img-direct,id=img-blkreplay",
        "-device", "virtio-blk-pci,drive=img-blkreplay",
        "-icount", icount_spec,
    ]
    if qmp_sock is not None:
        argv.extend(["-qmp", f"unix:{qmp_sock},server=on,wait=off"])
    return argv, machine, cpu, f"shift={shift},rr={rr_mode},rrsnapshot={rrsnapshot}"


class QmpClient:
    """Minimal stdlib Unix-socket QMP client for deterministic QEMU checkpoint capture/restore."""

    MAX_LINE_BYTES = 1024 * 1024

    def __init__(self, sock_path: Path, timeout: float = 15.0) -> None:
        if not _valid_timeout(timeout):
            raise ValueError(f"QMP timeout must be finite and positive, got {timeout!r}")
        self._timeout = float(timeout)
        deadline = time.monotonic() + self._timeout
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        while True:
            try:
                self.sock.connect(str(sock_path))
                break
            except OSError:
                if time.monotonic() >= deadline:
                    self.sock.close()
                    raise
                time.sleep(0.05)
        self.sock.settimeout(self._timeout)
        self.stream = self.sock.makefile("rwb", buffering=0)
        try:
            greeting = self._read_msg()
            if not isinstance(greeting, dict) or "QMP" not in greeting:
                raise RuntimeError(f"unexpected QMP greeting: {greeting!r}")
            cap = self.cmd("qmp_capabilities")
            if not isinstance(cap, dict) or "error" in cap:
                raise RuntimeError(f"qmp_capabilities failed: {cap!r}")
        except Exception:
            self.close()
            raise

    def _read_msg(self) -> dict[str, object]:
        line = self.stream.readline(self.MAX_LINE_BYTES + 1)
        if not line:
            raise EOFError("QMP connection closed")
        if len(line) > self.MAX_LINE_BYTES:
            raise RuntimeError(f"QMP message exceeded {self.MAX_LINE_BYTES} byte limit")

        def _reject_constant(token: str) -> object:
            raise ValueError(f"non-finite JSON constant {token!r}")

        try:
            msg = json.loads(line.decode("utf-8"), parse_constant=_reject_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
            raise RuntimeError(f"malformed QMP JSON: {exc}") from exc
        if not isinstance(msg, dict):
            raise RuntimeError(f"unexpected non-object QMP message: {type(msg).__name__}")
        return msg

    def cmd(self, execute: str, arguments: dict[str, object] | None = None) -> dict[str, object]:
        req: dict[str, object] = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        self.stream.write((json.dumps(req, allow_nan=False) + "\n").encode("utf-8"))
        deadline = time.monotonic() + self._timeout
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"QMP command {execute!r} timed out waiting for reply")
                self.sock.settimeout(remaining)
                msg = self._read_msg()
                if "return" in msg or "error" in msg:
                    return msg
        finally:
            try:
                self.sock.settimeout(self._timeout)
            except OSError:
                pass

    def send_nowait(self, execute: str) -> None:
        self.stream.write((json.dumps({"execute": execute}) + "\n").encode("utf-8"))

    def close(self) -> None:
        try:
            self.stream.close()
        finally:
            self.sock.close()


def _drain_fd_nonblocking(fd: int, *, max_bytes: int = 1 << 20, max_sec: float = 1.0) -> bytes:
    import os as _os
    chunks = bytearray()
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    deadline = time.monotonic() + max_sec
    try:
        while len(chunks) < max_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if not sel.select(timeout=min(0.05, remaining)):
                break
            to_read = min(65536, max_bytes - len(chunks))
            chunk = _os.read(fd, to_read)
            if not chunk:
                break
            chunks.extend(chunk)
    finally:
        sel.close()
    return bytes(chunks)


ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
PEM_BLOCK_RE = re.compile(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", re.DOTALL)
PEM_OPEN_RE = re.compile(r"-----BEGIN [^-]+-----.*", re.DOTALL)
SECRET_PATTERNS_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])(?i:CANARY)_[A-Za-z0-9_.-]+|(?<![A-Za-z0-9_])(?i:SECRET)_[A-Za-z0-9_.-]+|"
    r"(?<![A-Za-z0-9_])(?i:BEARER|BASIC)\s+\S+|"
    r'(?<![A-Za-z0-9_])(?i:"?(?:TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|SECRET)"?)'
    r'(?:\s*[:=]\s*(?:"[^"]*(?:"|$)|[^\s",}\]]+)|\s+[^\s",}\]]+)|'
    r"(?<![A-Za-z0-9_])(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}))"
)
QMP_PATH_RE = re.compile(r"(?:(?<![A-Za-z0-9_])-qmp\s+\S+|unix:[^\s,'\"]+|[^\s,'\"]*qmp[^\s,'\"]*\.sock)")
RAW_ARGV_LIST_RE = re.compile(
    r"(?:Command\s+'?\[[^\]]*\]'?|\[(?:'[^']*'(?:,\s*)?){2,}\]|\[(?:\"[^\"]*\"(?:,\s*)?){2,}\])"
)
RAW_CLI_FLAG_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])-(?:machine|cpu|drive|icount|qmp|serial|monitor|m|nic)\s+\S+|(?<![A-Za-z0-9_])--[a-z][a-z0-9-]*(?:=|\s+)\S+)"
)
ABS_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._+-]+){2,}")
SPOOFED_STATUS_RE = re.compile(
    r'(?i)"?(?:status|verdict)"?\s*[:=]\s*"?(?:passed|ok|complete-replay)"?'
)
PUBLIC_CONTEXT_MAX_LEN = 240


def scrub_public_text(
    text: str,
    *,
    max_len: int = PUBLIC_CONTEXT_MAX_LEN,
    extra_secrets: tuple[str, ...] = (),
) -> str:
    """Scrub diagnostic text for public event rows: no ANSI/control bytes, QMP paths, raw argv, secrets, or spoofed success strings."""
    if type(max_len) is not int or max_len < 0:
        raise ValueError(f"max_len must be a non-negative int, got {max_len!r}")
    cleaned = str(text or "")
    for secret in extra_secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED_SECRET]")
    cleaned = PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_MATERIAL]", cleaned)
    cleaned = PEM_OPEN_RE.sub("[REDACTED_PRIVATE_MATERIAL]", cleaned)
    cleaned = ANSI_OSC_RE.sub("", cleaned)
    cleaned = ANSI_CSI_RE.sub("", cleaned)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = CONTROL_CHARS_RE.sub("", cleaned)
    # Re-apply secret and PEM redaction after ANSI/control stripping to defeat split-escape smuggling.
    for secret in extra_secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED_SECRET]")
    cleaned = PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_MATERIAL]", cleaned)
    cleaned = PEM_OPEN_RE.sub("[REDACTED_PRIVATE_MATERIAL]", cleaned)
    cleaned = SECRET_PATTERNS_RE.sub("[REDACTED_SECRET]", cleaned)
    cleaned = QMP_PATH_RE.sub("[REDACTED_QMP]", cleaned)
    cleaned = RAW_ARGV_LIST_RE.sub("[REDACTED_ARGV]", cleaned)
    cleaned = RAW_CLI_FLAG_RE.sub("[REDACTED_FLAG]", cleaned)
    cleaned = ABS_PATH_RE.sub("[REDACTED_PATH]", cleaned)
    cleaned = cleaned.replace(MARKER_PREFIX, "FOS_BOOT_DIAG:")
    cleaned = SPOOFED_STATUS_RE.sub("[REDACTED_STATUS]", cleaned)
    cleaned = " ".join(cleaned.split())
    if max_len > 3 and len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned[:max_len]


def _signal_name(rc: int | None) -> str | None:
    if type(rc) is not int or rc >= 0:
        return None
    try:
        return signal.Signals(-rc).name
    except ValueError:
        return f"SIG{-rc}"


def _extract_observed_stages(serial_bytes: bytes) -> list[str]:
    if not serial_bytes:
        return []
    text = serial_text(serial_bytes)
    observed: list[str] = []
    for ln in text.split("\n"):
        s = ln.removesuffix("\r").strip(" \t")
        if s.startswith(MARKER_PREFIX):
            st = s[len(MARKER_PREFIX) :].split(" ", 1)[0]
            if st in REQUIRED_STAGES and st not in observed:
                observed.append(st)
    return observed


def _read_rr_log_header_hex(rr_log: Path) -> str | None:
    if not rr_log.is_file():
        return None
    with rr_log.open("rb") as fh:
        head = fh.read(8)
    return head.hex()


def _classify_recording_failure(
    arch: str,
    stage: str,
    error_code: str,
    rc: int | None,
    rr_log_header_hex: str | None,
) -> tuple[str, str]:
    if error_code == "UnfinalizedReplayLogHeader" or (
        rr_log_header_hex is not None and rr_log_header_hex.startswith("00000000")
    ):
        return (
            "unfinalized_rr_log_header_qemu_terminated_before_replay_finish",
            f"reproduce_{arch}_cold_record_and_verify_guest_clean_exit_before_deadline",
        )
    if rc == -6 and stage == "checkpoint_restore":
        return (
            "qemu_sigabrt_during_checkpoint_restore",
            f"verify_{arch}_checkpoint_icount_and_clock_on_copied_qcow2_preserving_original",
        )
    if error_code in ("QemuRecordTimeout", "QemuColdRepeatTimeout", "CheckpointRestoreTimeout"):
        return (
            "qemu_deadline_exceeded_before_clean_exit",
            f"inspect_{arch}_last_observed_stage_and_icount_under_extended_timeout",
        )
    if error_code in ("MissingReplayLog", "EmptyReplayLog"):
        return (
            "rr_log_missing_or_empty",
            f"verify_{arch}_qemu_rrfile_creation_and_disk_capacity",
        )
    if error_code in ("CheckpointNotCaptured", "CheckpointCaptureFailed", "QemuQmpSavevmFailed"):
        return (
            "checkpoint_savevm_failed_or_marker_unreached",
            f"verify_{arch}_loader_marker_and_qmp_savevm_before_guest_exit",
        )
    return (
        f"recorder_failure_at_{stage}",
        f"reproduce_{arch}_{stage}_on_copied_inputs_and_inspect_first_failure_code",
    )


def _collect_capture_diagnostics(
    *,
    guest_efi_copy: Path | None,
    fw_path: str | None,
    initial_disk: Path | None,
    overlay_qcow2: Path | None,
    rr_log: Path | None,
    serial_cold_bytes: bytes,
    serial_repeat_bytes: bytes,
    serial_ckpt_bytes: bytes,
    manifest_path: Path | None,
    checkpoint_icount: int,
) -> tuple[dict[str, object], dict[str, int], list[str]]:
    rr_exists = rr_log is not None and rr_log.is_file()
    rr_bytes = rr_log.stat().st_size if rr_exists and rr_log is not None else 0
    rr_header = _read_rr_log_header_hex(rr_log) if rr_log is not None else None
    stages = _extract_observed_stages(serial_cold_bytes)
    digests: dict[str, object] = {
        "guest_binary_sha256": _sha256_file(guest_efi_copy) if guest_efi_copy is not None and guest_efi_copy.is_file() else None,
        "firmware_sha256": _sha256_file(Path(fw_path)) if fw_path is not None and Path(fw_path).is_file() else None,
        "initial_disk_sha256": _sha256_file(initial_disk) if initial_disk is not None and initial_disk.is_file() else None,
        "snapshot_disk_sha256": _sha256_file(overlay_qcow2) if overlay_qcow2 is not None and overlay_qcow2.is_file() else None,
        "rr_log_sha256": _sha256_file(rr_log) if rr_exists and rr_log is not None else None,
        "rr_log_bytes": rr_bytes,
        "rr_log_header_hex": rr_header,
        "serial_cold_sha256": _sha256_bytes(serial_cold_bytes) if serial_cold_bytes else None,
        "serial_cold_repeat_sha256": _sha256_bytes(serial_repeat_bytes) if serial_repeat_bytes else None,
        "serial_ckpt_sha256": _sha256_bytes(serial_ckpt_bytes) if serial_ckpt_bytes else None,
        "manifest_sha256": _sha256_file(manifest_path) if manifest_path is not None and manifest_path.is_file() else None,
    }
    counts: dict[str, int] = {
        "serial_bytes_observed": len(serial_cold_bytes),
        "serial_repeat_bytes_observed": len(serial_repeat_bytes),
        "serial_ckpt_bytes_observed": len(serial_ckpt_bytes),
        "rr_log_bytes": rr_bytes,
        "stages_observed_count": len(stages),
        "checkpoint_icount": checkpoint_icount,
    }
    return digests, counts, stages


def record_qemu_tcg_capture(
    capture_dir: Path,
    arch: str,
    efi_path: Path,
    attempt_id: str,
    *,
    candidate_tree: str,
    run_id: str,
    seed: int = 77,
    fault_policy: str = "none",
    boot_cfg_extra: str = "",
    workload_lines: list[str] | None = None,
    permitted_inputs: list[tuple[str, str]] | None = None,
    clearance: str = "Operator",
    checkpoint_tag: str = "ckpt_after_loader",
    checkpoint_stage: str = "loader",
    timeout_sec: float = 35.0,
) -> dict[str, object]:
    """Record a real file-backed QEMU TCG icount guest run, replay cold + checkpoint, and emit
    a complete v2 `QemuCaptureBundle` verifiable by `fos-lab verify-qemu-capture` (`fos-bh532`, `fos-dem2b`)."""
    sockets_box: list[Path] = []
    try:
        return _record_qemu_tcg_capture_impl(
            capture_dir,
            arch,
            efi_path,
            attempt_id,
            candidate_tree=candidate_tree,
            run_id=run_id,
            seed=seed,
            fault_policy=fault_policy,
            boot_cfg_extra=boot_cfg_extra,
            workload_lines=workload_lines,
            permitted_inputs=permitted_inputs,
            clearance=clearance,
            checkpoint_tag=checkpoint_tag,
            checkpoint_stage=checkpoint_stage,
            timeout_sec=timeout_sec,
            _sockets_box=sockets_box,
        )
    finally:
        for sock_dir in sockets_box:
            shutil.rmtree(sock_dir, ignore_errors=True)


def _record_qemu_tcg_capture_impl(
    capture_dir: Path,
    arch: str,
    efi_path: Path,
    attempt_id: str,
    *,
    candidate_tree: str,
    run_id: str,
    seed: int = 77,
    fault_policy: str = "none",
    boot_cfg_extra: str = "",
    workload_lines: list[str] | None = None,
    permitted_inputs: list[tuple[str, str]] | None = None,
    clearance: str = "Operator",
    checkpoint_tag: str = "ckpt_after_loader",
    checkpoint_stage: str = "loader",
    timeout_sec: float = 35.0,
    _sockets_box: list[Path],
) -> dict[str, object]:
    import os as _os

    stage_statuses: dict[str, str] = {
        "capture": "did-not-run",
        "cold_replay": "did-not-run",
        "checkpoint_capture": "did-not-run",
        "checkpoint_restore": "did-not-run",
    }
    guest_efi_copy: Path | None = None
    initial_disk: Path | None = None
    overlay_qcow2: Path | None = None
    rr_log: Path | None = None
    fw_path: str | None = None
    serial_cold_raw = b""
    serial_repeat_raw = b""
    serial_ckpt_raw = b""
    ckpt_icount = 0
    actual_ckpt_stage = checkpoint_stage
    rec_ms = 0
    rep_ms = 0
    ckpt_ms = 0

    def _fail_record(
        *,
        status: str,
        exit_code: int,
        stage: str,
        error_code: str,
        raw_context: str,
        qemu_rc: int | None = None,
        missing_prerequisites: list[str] | None = None,
    ) -> dict[str, object]:
        if stage in stage_statuses:
            stage_statuses[stage] = "failed"
        if serial_cold_raw and capture_dir.is_dir() and not (capture_dir / "serial_cold.txt").exists():
            (capture_dir / "serial_cold_partial.txt").write_bytes(serial_cold_raw)
        digests, counts, stages = _collect_capture_diagnostics(
            guest_efi_copy=guest_efi_copy,
            fw_path=fw_path,
            initial_disk=initial_disk,
            overlay_qcow2=overlay_qcow2,
            rr_log=rr_log,
            serial_cold_bytes=serial_cold_raw,
            serial_repeat_bytes=serial_repeat_raw,
            serial_ckpt_bytes=serial_ckpt_raw,
            manifest_path=capture_dir / "capture_manifest.txt",
            checkpoint_icount=ckpt_icount,
        )
        scrubbed = scrub_public_text(raw_context)
        rr_header = digests["rr_log_header_hex"] if isinstance(digests["rr_log_header_hex"], str) else None
        diag_class, next_probe = _classify_recording_failure(arch, stage, error_code, qemu_rc, rr_header)
        first_failure: dict[str, object] = {
            "stage": stage,
            "error_code": error_code,
            "qemu_returncode": qemu_rc,
            "signal_name": _signal_name(qemu_rc),
            "scrubbed_context": scrubbed,
            "diagnostic_classification": diag_class,
            "next_discriminating_probe": next_probe,
            "replay_symptom_only": False,
        }
        out: dict[str, object] = {
            "status": status,
            "exit_code": exit_code,
            "evidence_class": "NativeQemuTcg",
            "arch": arch,
            "attempt_id": attempt_id,
            "candidate_tree": candidate_tree,
            "run_id": run_id,
            "stage": stage,
            "error_code": error_code,
            "stage_statuses": dict(stage_statuses),
            "first_failure": first_failure,
            "detail": scrubbed,
            "non_secret_digests": digests,
            "counts": counts,
            "stages_observed": stages,
            "guest_binary_sha256": digests["guest_binary_sha256"],
            "firmware_sha256": digests["firmware_sha256"],
            "initial_disk_sha256": digests["initial_disk_sha256"],
            "snapshot_disk_sha256": digests["snapshot_disk_sha256"],
            "rr_log_sha256": digests["rr_log_sha256"],
            "rr_log_bytes": digests["rr_log_bytes"],
            "rr_log_header_hex": digests["rr_log_header_hex"],
            "manifest_sha256": digests["manifest_sha256"],
            "checkpoint_tag": checkpoint_tag,
            "checkpoint_icount": ckpt_icount,
            "checkpoint_stage": actual_ckpt_stage,
            "record_ms": rec_ms,
            "cold_repeat_ms": rep_ms,
            "checkpoint_restore_ms": ckpt_ms,
            "oracle_version": ORACLE_V2,
            "oracle_coverage_limit": ORACLE_COVERAGE_LIMIT,
        }
        if missing_prerequisites is not None:
            out["missing_prerequisites"] = missing_prerequisites
        return out

    if arch not in VALID_ARCHES:
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="UnsupportedArch",
            raw_context=f"unsupported arch {arch}",
        )
    if not _valid_timeout(timeout_sec):
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="InvalidTimeout",
            raw_context=f"timeout_sec must be finite and positive, got {timeout_sec!r}",
        )
    if not isinstance(attempt_id, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]+", attempt_id):
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="InvalidAttemptId",
            raw_context=f"invalid attempt_id {attempt_id!r}",
        )
    if not isinstance(checkpoint_tag, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", checkpoint_tag):
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="InvalidCheckpointTag",
            raw_context=f"invalid checkpoint_tag {checkpoint_tag!r}",
        )
    if checkpoint_stage not in REQUIRED_STAGES:
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="InvalidCheckpointStage",
            raw_context=f"invalid checkpoint_stage {checkpoint_stage!r}",
        )
    if (
        not isinstance(candidate_tree, str)
        or not re.fullmatch(r"[A-Za-z0-9._:/-]+", candidate_tree)
        or candidate_tree == ("0" * 40)
    ):
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="InvalidCandidateTree",
            raw_context=f"invalid candidate_tree {candidate_tree!r}",
        )
    if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]+", run_id):
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="InvalidRunId",
            raw_context=f"invalid run_id {run_id!r}",
        )
    if type(seed) is not int:
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="InvalidSeed",
            raw_context=f"seed must be an int, got {seed!r}",
        )
    if not isinstance(fault_policy, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]+", fault_policy):
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="InvalidFaultPolicy",
            raw_context=f"invalid fault_policy {fault_policy!r}",
        )
    if not isinstance(clearance, str) or clearance not in ("Public", "Operator", "PrivateSecret"):
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="prerequisites",
            error_code="InvalidClearance",
            raw_context=f"invalid clearance {clearance!r}",
        )
    probe = probe_host_qemu(arch)
    qemu_bin = shutil.which(QEMU_BINARIES[arch])
    qemu_img = shutil.which("qemu-img")
    fw_path = find_edk2_firmware(arch)
    missing: list[str] = []
    if not probe.get("available") or qemu_bin is None:
        missing.append(QEMU_BINARIES[arch])
    if qemu_img is None:
        missing.append("qemu-img")
    if fw_path is None:
        missing.append(f"edk2-{arch}-code.fd")
    if not efi_path.is_file():
        missing.append(efi_path.name or "guest.efi")
    if missing:
        return _fail_record(
            status="did-not-run",
            exit_code=2,
            stage="prerequisites",
            error_code="UnavailableRecordReplay",
            raw_context=f"missing prerequisites: {', '.join(missing)}",
            missing_prerequisites=missing,
        )

    if qemu_bin is None or qemu_img is None or fw_path is None:
        return _fail_record(
            status="did-not-run",
            exit_code=2,
            stage="prerequisites",
            error_code="UnavailableRecordReplay",
            raw_context="missing QEMU executable or firmware prerequisite",
            missing_prerequisites=missing,
        )
    if any(ch in str(path) for path in (capture_dir, fw_path) for ch in ",\n\r\x00"):
        return _fail_record(
            status="did-not-run", exit_code=2, stage="prerequisites", error_code="InvalidQmpPath",
            raw_context="QEMU requires comma- and control-free capture and firmware paths",
        )
    try:
        capture_dir.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        return _fail_record(
            status="failed", exit_code=1, stage="capture", error_code="CaptureAlreadyExists",
            raw_context="choose a new capture directory to preserve the previous attempt",
        )
    # Keep the disk and replay log in the capture directory. Only the control
    # sockets need a short private path. Check the longest name in bytes before
    # launching QEMU, and keep commas out of its option lists.
    sockets = None
    scratch_parent = os.getenv("BIG_SCRATCH") or None
    parents = (scratch_parent, "/tmp") if scratch_parent is not None else ("/tmp",)
    for parent in parents:
        try:
            candidate = Path(tempfile.mkdtemp(prefix="qmp-", dir=parent))
        except OSError:
            continue
        _sockets_box.append(candidate)
        if "," in str(candidate):
            continue
        if len(os.fsencode(candidate / "qmp_load.sock")) < 104:
            sockets = candidate
            break
    if sockets is None:
        return _fail_record(
            status="did-not-run", exit_code=2, stage="prerequisites", error_code="InvalidQmpPath",
            raw_context="QMP requires a short comma-free scratch directory",
        )
    efi_bytes = efi_path.read_bytes()
    guest_efi_copy = capture_dir / "guest.efi"
    guest_efi_copy.write_bytes(efi_bytes)

    cfg_text = f"attempt={attempt_id}\n" + boot_cfg_extra
    workload_bytes = ("\n".join(workload_lines) + "\n").encode("ascii") if workload_lines is not None else None
    efi_name_83 = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    disk_sig = int.from_bytes(hashlib.sha256(f"{arch}|{attempt_id}|{seed}".encode()).digest()[:4], "little")
    initial_disk = capture_dir / "initial_disk.raw"
    build_lab05_esp_image(
        initial_disk, efi_bytes, efi_name_83, cfg_text.encode("ascii"), workload_bytes,
        disk_signature=disk_sig,
    )

    overlay_qcow2 = capture_dir / "snapshot_disk.qcow2"
    try:
        subprocess.run(
            [qemu_img, "create", "-f", "qcow2", "-b", str(initial_disk.resolve()), "-F", "raw", str(overlay_qcow2)],
            check=True, capture_output=True, timeout=20.0,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        return _fail_record(
            status="failed",
            exit_code=1,
            stage="capture",
            error_code="QemuImgCreateFailed",
            raw_context=f"qemu-img create failed: {type(exc).__name__}",
        )
    rr_log = capture_dir / "replay.bin"

    def _run_with_qmp_savevm(rr_mode: str, sock_name: str) -> tuple[int, bytes, str, int, str, int, bool, str | None]:
        qmp_sock = sockets / sock_name
        argv, _, _, _ = build_qemu_tcg_icount_argv(
            arch, qemu_bin, fw_path, overlay_qcow2, rr_mode, rr_log, rrsnapshot="init", qmp_sock=qmp_sock,
        )
        # Start paused (`-S`) so QMP connects before instruction 0 (eliminating any
        # QMP-connect vs fast-boot shutdown race under host load).
        argv.append("-S")
        t_start = time.monotonic()
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        saved_icount = 0
        saved_stage = checkpoint_stage
        buf = bytearray()
        timed_out = False
        qmp_error: str | None = None
        qmp: QmpClient | None = None
        sel: selectors.BaseSelector | None = None
        try:
            qmp = QmpClient(qmp_sock, timeout=min(15.0, timeout_sec))
            cont_r = qmp.cmd("cont")
            if "error" in cont_r:
                raise RuntimeError(f"qmp_cont_error: {cont_r.get('error')}")
            sel = selectors.DefaultSelector()
            if proc.stdout is None:
                raise RuntimeError("QEMU stdout pipe unavailable")
            sel.register(proc.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + timeout_sec
            marker_trigger = f"FOS_BOOT:{checkpoint_stage}".encode("ascii")
            while time.monotonic() < deadline:
                if not sel.select(timeout=0.01):
                    if proc.poll() is not None:
                        break
                    continue
                chunk = _os.read(proc.stdout.fileno(), 256)
                if not chunk:
                    break
                buf.extend(chunk)
                idx = buf.find(marker_trigger)
                if saved_icount == 0 and idx != -1 and b"\n" in buf[idx:]:
                    stop_r = qmp.cmd("stop")
                    if "error" in stop_r:
                        raise RuntimeError(f"qmp_stop_error: {stop_r.get('error')}")
                    buf.extend(_drain_fd_nonblocking(proc.stdout.fileno()))
                    pre_save_text = serial_text(bytes(buf))
                    started_stages: list[str] = []
                    for ln in pre_save_text.split("\n"):
                        s = ln.removesuffix("\r").strip(" \t")
                        if s.startswith(MARKER_PREFIX):
                            st = s[len(MARKER_PREFIX):].split(" ", 1)[0]
                            if st in REQUIRED_STAGES:
                                started_stages.append(st)
                    if started_stages:
                        non_terminal = [st for st in started_stages if st != "ready"]
                        if non_terminal:
                            saved_stage = non_terminal[-1]
                    qr = qmp.cmd("query-replay")
                    if "error" in qr:
                        raise RuntimeError(f"qmp_query_replay_error: {qr.get('error')}")
                    ic = qr.get("return", {}).get("icount") if isinstance(qr.get("return"), dict) else None
                    if type(ic) is int and ic > 0:
                        saved_icount = ic
                    sv = qmp.cmd("human-monitor-command", {"command-line": f"savevm {checkpoint_tag}"})
                    if "error" in sv:
                        qmp_error = f"savevm_error:{sv.get('error')}"
                    elif isinstance(sv.get("return"), str) and sv["return"].strip():
                        qmp_error = f"savevm_hmp:{sv['return'].strip()}"
                    cont2_r = qmp.cmd("cont")
                    if "error" in cont2_r:
                        raise RuntimeError(f"qmp_cont_error: {cont2_r.get('error')}")
            if sel is not None:
                sel.close()
                sel = None
            if qmp is not None:
                qmp.close()
                qmp = None
            remaining = max(0.5, deadline - time.monotonic())
            if proc.poll() is None and time.monotonic() >= deadline:
                timed_out = True
                proc.kill()
                tail_out, err_b = proc.communicate(timeout=5.0)
                if tail_out:
                    buf.extend(tail_out)
                return (
                    proc.returncode if proc.returncode is not None else -9,
                    bytes(buf),
                    f"deadline_exceeded_after_{timeout_sec:.1f}s stderr={err_b.decode('utf-8', 'replace').strip()}",
                    saved_icount,
                    saved_stage,
                    int((time.monotonic() - t_start) * 1000),
                    True,
                    qmp_error,
                )
            try:
                tail_out, err_b = proc.communicate(timeout=remaining)
                if tail_out:
                    buf.extend(tail_out)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.kill()
                tail_out, err_b = proc.communicate(timeout=5.0)
                if tail_out:
                    buf.extend(tail_out)
                return (
                    proc.returncode if proc.returncode is not None else -9,
                    bytes(buf),
                    f"communicate_timeout_after_{timeout_sec:.1f}s stderr={err_b.decode('utf-8', 'replace').strip()}",
                    saved_icount,
                    saved_stage,
                    int((time.monotonic() - t_start) * 1000),
                    True,
                    qmp_error,
                )
            return (
                proc.returncode if proc.returncode is not None else 0,
                bytes(buf),
                err_b.decode("utf-8", "replace"),
                saved_icount,
                saved_stage,
                int((time.monotonic() - t_start) * 1000),
                timed_out,
                qmp_error,
            )
        except Exception as exc:
            proc.kill()
            try:
                tail_out, err_b = proc.communicate(timeout=5.0)
            except subprocess.TimeoutExpired:
                tail_out, err_b = b"", b""
            if tail_out:
                buf.extend(tail_out)
            err_detail = f"{type(exc).__name__}: {exc} stderr={err_b.decode('utf-8', 'replace').strip()}"
            return (
                proc.returncode if proc.returncode is not None else -1,
                bytes(buf),
                err_detail,
                saved_icount,
                saved_stage,
                int((time.monotonic() - t_start) * 1000),
                isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)),
                qmp_error or type(exc).__name__,
            )
        finally:
            if sel is not None:
                sel.close()
            if qmp is not None:
                try:
                    qmp.close()
                except OSError:
                    pass
            if proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=5.0)
                except (OSError, subprocess.SubprocessError):
                    pass

    # 1. Cold record (`rr=record,rrsnapshot=init`) and 2. Cold repeat replay (`rr=replay,rrsnapshot=init`).
    # On x86_64 (`shift=1`), capturing `savevm` during `rr=record` after the full `FOS_BOOT:loader\n`
    # newline keeps QEMU's `loadvm` clock state 100% deterministic; on aarch64 we capture `savevm`
    # during cold repeat replay and restore directly via `rrsnapshot=<checkpoint_tag>`.
    _, machine, cpu, icount_manifest = build_qemu_tcg_icount_argv(
        arch, qemu_bin, fw_path, overlay_qcow2, "record", rr_log, rrsnapshot="init",
    )
    if arch == "x86_64":
        rec_rc, serial_cold_raw, rec_err_txt, ckpt_icount, actual_ckpt_stage, rec_ms, rec_timeout, rec_qmp_err = (
            _run_with_qmp_savevm("record", "qmp_rec.sock")
        )
        rr_header = _read_rr_log_header_hex(rr_log)
        if rec_timeout:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="QemuRecordTimeout",
                raw_context=f"rc={rec_rc} ckpt_icount={ckpt_icount} qmp={rec_qmp_err} err={rec_err_txt}",
                qemu_rc=rec_rc,
            )
        if not rr_log.is_file():
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="MissingReplayLog",
                raw_context=f"rc={rec_rc} ckpt_icount={ckpt_icount} err={rec_err_txt}",
                qemu_rc=rec_rc,
            )
        if rr_log.stat().st_size == 0:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="EmptyReplayLog",
                raw_context=f"rc={rec_rc} ckpt_icount={ckpt_icount} err={rec_err_txt}",
                qemu_rc=rec_rc,
            )
        if rr_header is not None and rr_header.startswith("00000000"):
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="UnfinalizedReplayLogHeader",
                raw_context=f"rc={rec_rc} rr_header={rr_header} ckpt_icount={ckpt_icount} err={rec_err_txt}",
                qemu_rc=rec_rc,
            )
        if rec_rc != 0:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="QemuRecordFailed",
                raw_context=f"rc={rec_rc} ckpt_icount={ckpt_icount} qmp={rec_qmp_err} err={rec_err_txt}",
                qemu_rc=rec_rc,
            )
        if rec_qmp_err is not None or ckpt_icount <= 0:
            stage_statuses["capture"] = "passed"
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="checkpoint_capture",
                error_code="QemuQmpSavevmFailed" if rec_qmp_err is not None else "CheckpointNotCaptured",
                raw_context=f"rc={rec_rc} ckpt_icount={ckpt_icount} qmp={rec_qmp_err} err={rec_err_txt}",
                qemu_rc=rec_rc,
            )
        stage_statuses["capture"] = "passed"
        stage_statuses["checkpoint_capture"] = "passed"
        serial_cold_text = serial_text(serial_cold_raw)
        (capture_dir / "serial_cold.txt").write_text(serial_cold_text, encoding="utf-8")

        rep_argv, _, _, _ = build_qemu_tcg_icount_argv(
            arch, qemu_bin, fw_path, overlay_qcow2, "replay", rr_log, rrsnapshot="init",
        )
        t1 = time.monotonic()
        try:
            rep_proc = subprocess.run(
                rep_argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_sec, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            rep_ms = int((time.monotonic() - t1) * 1000)
            serial_repeat_raw = exc.stdout if isinstance(exc.stdout, bytes) else b""
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="cold_replay",
                error_code="QemuColdRepeatTimeout",
                raw_context=f"cold repeat timed out after {timeout_sec:.1f}s stdout_bytes={len(serial_repeat_raw)}",
                qemu_rc=-9,
            )
        rep_ms = int((time.monotonic() - t1) * 1000)
        serial_repeat_raw = rep_proc.stdout or b""
        if rep_proc.returncode != 0:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="cold_replay",
                error_code="QemuColdRepeatFailed",
                raw_context=f"rc={rep_proc.returncode} err={rep_proc.stderr.decode('utf-8', 'replace')}",
                qemu_rc=rep_proc.returncode,
            )
        stage_statuses["cold_replay"] = "passed"
        serial_repeat_text = serial_text(serial_repeat_raw)
        (capture_dir / "serial_cold_repeat.txt").write_text(serial_repeat_text, encoding="utf-8")
    else:
        rec_argv, _, _, _ = build_qemu_tcg_icount_argv(
            arch, qemu_bin, fw_path, overlay_qcow2, "record", rr_log, rrsnapshot="init",
        )
        t0 = time.monotonic()
        try:
            rec_proc = subprocess.run(
                rec_argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_sec, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            rec_ms = int((time.monotonic() - t0) * 1000)
            serial_cold_raw = exc.stdout if isinstance(exc.stdout, bytes) else b""
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="QemuRecordTimeout",
                raw_context=f"record timed out after {timeout_sec:.1f}s stdout_bytes={len(serial_cold_raw)}",
                qemu_rc=-9,
            )
        rec_ms = int((time.monotonic() - t0) * 1000)
        serial_cold_raw = rec_proc.stdout or b""
        rr_header = _read_rr_log_header_hex(rr_log)
        if not rr_log.is_file():
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="MissingReplayLog",
                raw_context=f"rc={rec_proc.returncode} err={rec_proc.stderr.decode('utf-8', 'replace')}",
                qemu_rc=rec_proc.returncode,
            )
        if rr_log.stat().st_size == 0:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="EmptyReplayLog",
                raw_context=f"rc={rec_proc.returncode} err={rec_proc.stderr.decode('utf-8', 'replace')}",
                qemu_rc=rec_proc.returncode,
            )
        if rr_header is not None and rr_header.startswith("00000000"):
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="UnfinalizedReplayLogHeader",
                raw_context=f"rc={rec_proc.returncode} rr_header={rr_header} err={rec_proc.stderr.decode('utf-8', 'replace')}",
                qemu_rc=rec_proc.returncode,
            )
        if rec_proc.returncode != 0:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="capture",
                error_code="QemuRecordFailed",
                raw_context=f"rc={rec_proc.returncode} err={rec_proc.stderr.decode('utf-8', 'replace')}",
                qemu_rc=rec_proc.returncode,
            )
        stage_statuses["capture"] = "passed"
        serial_cold_text = serial_text(serial_cold_raw)
        (capture_dir / "serial_cold.txt").write_text(serial_cold_text, encoding="utf-8")

        rep_rc, serial_repeat_raw, rep_err_txt, ckpt_icount, actual_ckpt_stage, rep_ms, rep_timeout, rep_qmp_err = (
            _run_with_qmp_savevm("replay", "qmp_save.sock")
        )
        if rep_timeout:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="checkpoint_capture",
                error_code="QemuColdRepeatTimeout",
                raw_context=f"rc={rep_rc} ckpt_icount={ckpt_icount} qmp={rep_qmp_err} err={rep_err_txt}",
                qemu_rc=rep_rc,
            )
        if rep_rc != 0 or rep_qmp_err is not None or ckpt_icount <= 0:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="checkpoint_capture",
                error_code="QemuQmpSavevmFailed" if rep_qmp_err is not None else "CheckpointCaptureFailed",
                raw_context=f"rc={rep_rc} ckpt_icount={ckpt_icount} qmp={rep_qmp_err} err={rep_err_txt}",
                qemu_rc=rep_rc,
            )
        stage_statuses["cold_replay"] = "passed"
        stage_statuses["checkpoint_capture"] = "passed"
        serial_repeat_text = serial_text(serial_repeat_raw)
        (capture_dir / "serial_cold_repeat.txt").write_text(serial_repeat_text, encoding="utf-8")

    # 3. Restore directly from the verified mid-boot checkpoint (`checkpoint_tag`)!
    t2 = time.monotonic()
    restored_icount: int | None = None
    if arch == "aarch64":
        restored_icount = ckpt_icount
        ckpt_argv, _, _, _ = build_qemu_tcg_icount_argv(
            arch, qemu_bin, fw_path, overlay_qcow2, "replay", rr_log, rrsnapshot=checkpoint_tag,
        )
        try:
            p_ck = subprocess.run(ckpt_argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_sec, check=False)
        except subprocess.TimeoutExpired as exc:
            ckpt_ms = int((time.monotonic() - t2) * 1000)
            serial_ckpt_raw = exc.stdout if isinstance(exc.stdout, bytes) else b""
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="checkpoint_restore",
                error_code="CheckpointRestoreTimeout",
                raw_context=f"checkpoint restore timed out after {timeout_sec:.1f}s stdout_bytes={len(serial_ckpt_raw)}",
                qemu_rc=-9,
            )
        ckpt_ms = int((time.monotonic() - t2) * 1000)
        serial_ckpt_raw = p_ck.stdout or b""
        if p_ck.returncode != 0:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="checkpoint_restore",
                error_code="CheckpointRestoreFailed",
                raw_context=f"rc={p_ck.returncode} err={p_ck.stderr.decode('utf-8', 'replace')}",
                qemu_rc=p_ck.returncode,
            )
        serial_ckpt_text = serial_text(serial_ckpt_raw)
    else:
        qmp_load = sockets / "qmp_load.sock"
        ckpt_argv, _, _, _ = build_qemu_tcg_icount_argv(
            arch, qemu_bin, fw_path, overlay_qcow2, "replay", rr_log, rrsnapshot="init", qmp_sock=qmp_load,
        )
        # Start paused (`-S`) so QMP connects before instruction 0 (matching `_run_with_qmp_savevm`
        # and eliminating any race between QMP `loadvm` and a fast-failing guest boot).
        ckpt_argv.append("-S")
        p_ck = subprocess.Popen(ckpt_argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        q2: QmpClient | None = None
        try:
            q2 = QmpClient(qmp_load, timeout=min(15.0, timeout_sec))
            stop2_r = q2.cmd("stop")
            if "error" in stop2_r:
                raise RuntimeError(f"qmp_stop_error: {stop2_r.get('error')}")
            lv = q2.cmd("human-monitor-command", {"command-line": f"loadvm {checkpoint_tag}"})
            if "error" in lv:
                raise RuntimeError(f"loadvm_error: {lv.get('error')}")
            if isinstance(lv.get("return"), str) and lv["return"].strip():
                raise RuntimeError(f"loadvm_hmp: {lv['return'].strip()}")
            qr2 = q2.cmd("query-replay")
            if "error" in qr2:
                raise RuntimeError(f"qmp_query_replay_error: {qr2.get('error')}")
            ic2 = qr2.get("return", {}).get("icount") if isinstance(qr2.get("return"), dict) else None
            if type(ic2) is int and ic2 > 0:
                restored_icount = ic2
            if p_ck.stdout is None:
                raise RuntimeError("QEMU stdout pipe unavailable")
            _drain_fd_nonblocking(p_ck.stdout.fileno())
            cont3_r = q2.cmd("cont")
            if "error" in cont3_r:
                raise RuntimeError(f"qmp_cont_error: {cont3_r.get('error')}")
            ck_out, ck_err = p_ck.communicate(timeout=timeout_sec)
        except Exception as exc:
            p_ck.kill()
            try:
                ck_out_exc, ck_err_exc = p_ck.communicate(timeout=5.0)
            except subprocess.TimeoutExpired:
                ck_out_exc, ck_err_exc = b"", b""
            serial_ckpt_raw = ck_out_exc or b""
            ckpt_ms = int((time.monotonic() - t2) * 1000)
            is_to = isinstance(exc, (TimeoutError, subprocess.TimeoutExpired))
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="checkpoint_restore",
                error_code="CheckpointRestoreTimeout" if is_to else "CheckpointRestoreFailed",
                raw_context=f"{type(exc).__name__}: {exc} stderr={ck_err_exc.decode('utf-8', 'replace')}",
                qemu_rc=p_ck.returncode if p_ck.returncode is not None else -1,
            )
        finally:
            if q2 is not None:
                try:
                    q2.close()
                except OSError:
                    pass
            if p_ck.poll() is None:
                try:
                    p_ck.kill()
                    p_ck.wait(timeout=5.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        ckpt_ms = int((time.monotonic() - t2) * 1000)
        serial_ckpt_raw = ck_out or b""
        if p_ck.returncode != 0 or restored_icount != ckpt_icount:
            return _fail_record(
                status="failed",
                exit_code=1,
                stage="checkpoint_restore",
                error_code="CheckpointRestoreMismatch",
                raw_context=f"rc={p_ck.returncode} restored_icount={restored_icount} expected={ckpt_icount} err={ck_err.decode('utf-8','replace')}",
                qemu_rc=p_ck.returncode,
            )
        serial_ckpt_text = serial_text(serial_ckpt_raw)
    stage_statuses["checkpoint_restore"] = "passed"
    (capture_dir / "serial_ckpt.txt").write_text(serial_ckpt_text, encoding="utf-8")

    # 4. Write permitted inputs log, extracted markers, and canonical v2 capture manifest!
    inputs_list = permitted_inputs if permitted_inputs is not None else [("boot_cfg", f"attempt={attempt_id}")]
    inputs_text, inputs_head = serialize_permitted_inputs(arch, attempt_id, seed, inputs_list)
    (capture_dir / "inputs.txt").write_text(inputs_text, encoding="utf-8")

    marker_lines = [
        ln.removesuffix("\r").strip(" \t")
        for ln in serial_cold_text.split("\n")
        if ln.removesuffix("\r").strip(" \t").startswith(MARKER_PREFIX)
    ]
    markers_text = ("\n".join(marker_lines) + "\n") if marker_lines else ""
    (capture_dir / "markers.txt").write_text(markers_text, encoding="utf-8")

    # Reconcile actual_ckpt_stage cleanly against the post-checkpoint observed marker stream:
    # if the first FOS_BOOT line in serial_ckpt_text is stage K (on a clean or multi-stage boot),
    # then every stage strictly preceding K was completed prior to restore.
    ckpt_marker_lines = [
        ln.removesuffix("\r").strip(" \t")
        for ln in serial_ckpt_text.split("\n")
        if ln.removesuffix("\r").strip(" \t").startswith(MARKER_PREFIX)
    ]
    if ckpt_marker_lines:
        first_post = ckpt_marker_lines[0][len(MARKER_PREFIX):].split(" ", 1)[0]
        if first_post in REQUIRED_STAGES:
            pos = REQUIRED_STAGES.index(first_post)
            # Only advance stage on clean/in-order progression; for an out-of-order `ready`
            # immediately after `loader`, keep `actual_ckpt_stage` (e.g. `loader`)!
            cold_stages_order = [
                ml[len(MARKER_PREFIX):].split(" ", 1)[0] for ml in marker_lines
            ]
            if pos > 0 and cold_stages_order[:pos] == list(REQUIRED_STAGES[:pos]):
                actual_ckpt_stage = REQUIRED_STAGES[pos - 1]

    pre_stages_count = REQUIRED_STAGES.index(actual_ckpt_stage) + 1 if actual_ckpt_stage in REQUIRED_STAGES else 0
    pre_prefix = "\n".join(marker_lines[:pre_stages_count])
    snap_sha = _sha256_file(overlay_qcow2)
    ckpt_sha = compute_checkpoint_sha256(checkpoint_tag, ckpt_icount, actual_ckpt_stage, snap_sha, pre_prefix)

    manifest_rows = [
        ("schema", "2"),
        ("capture_origin", "qemu_tcg_icount"),
        ("evidence_class", "NativeQemuTcg"),
        ("arch", arch),
        ("candidate_tree", candidate_tree),
        ("run_id", run_id),
        ("attempt_id", attempt_id),
        ("emulator_bin", QEMU_BINARIES[arch]),
        ("emulator_version", str(probe["version_line"])),
        ("machine", machine),
        ("cpu", cpu),
        ("icount_spec", icount_manifest),
        ("devices", "pflash-code-ro,virtio-blk-blkreplay,serial-stdio"),
        ("firmware_sha256", _sha256_file(Path(fw_path))),
        ("guest_binary_sha256", _sha256_file(guest_efi_copy)),
        ("guest_signing_authority", "local_controlled_boot_image"),
        ("initial_disk_sha256", _sha256_file(initial_disk)),
        ("initial_vars_sha256", "none"),
        ("snapshot_disk_sha256", snap_sha),
        ("rr_log_sha256", _sha256_file(rr_log)),
        ("rr_log_bytes", str(rr_log.stat().st_size)),
        ("seed", str(seed)),
        ("fault_policy", fault_policy),
        ("unrecorded_inputs_allowed", "false"),
        ("clearance", clearance),
        ("retention_policy", "local_7d_no_egress"),
        ("checkpoint_tag", checkpoint_tag),
        ("checkpoint_icount", str(ckpt_icount)),
        ("checkpoint_stage", actual_ckpt_stage),
        ("checkpoint_sha256", ckpt_sha),
        ("inputs_sha256", _sha256_bytes(inputs_text.encode("utf-8"))),
        ("serial_cold_sha256", _sha256_bytes(serial_cold_text.encode("utf-8"))),
        ("serial_cold_repeat_sha256", _sha256_bytes(serial_repeat_text.encode("utf-8"))),
        ("serial_ckpt_sha256", _sha256_bytes(serial_ckpt_text.encode("utf-8"))),
        ("markers_sha256", _sha256_bytes(markers_text.encode("utf-8"))),
        ("oracle_version", ORACLE_V2),
        ("oracle_coverage_limit", ORACLE_COVERAGE_LIMIT),
        ("replay_gap", "none"),
    ]
    manifest_text = "\n".join(f"{k}={v}" for k, v in manifest_rows) + "\n"
    (capture_dir / "capture_manifest.txt").write_text(manifest_text, encoding="utf-8")

    cold_judge = parse_and_judge_markers(serial_cold_text, arch, attempt_id)
    repeat_judge = parse_and_judge_markers(serial_repeat_text, arch, attempt_id)
    digests, counts, stages_obs = _collect_capture_diagnostics(
        guest_efi_copy=guest_efi_copy,
        fw_path=fw_path,
        initial_disk=initial_disk,
        overlay_qcow2=overlay_qcow2,
        rr_log=rr_log,
        serial_cold_bytes=serial_cold_text.encode("utf-8"),
        serial_repeat_bytes=serial_repeat_text.encode("utf-8"),
        serial_ckpt_bytes=serial_ckpt_text.encode("utf-8"),
        manifest_path=capture_dir / "capture_manifest.txt",
        checkpoint_icount=ckpt_icount,
    )
    return {
        "status": "passed",
        "exit_code": 0,
        "evidence_class": "NativeQemuTcg",
        "arch": arch,
        "attempt_id": attempt_id,
        "candidate_tree": candidate_tree,
        "run_id": run_id,
        "stage": "complete",
        "error_code": None,
        "stage_statuses": dict(stage_statuses),
        "first_failure": None,
        "non_secret_digests": digests,
        "counts": counts,
        "stages_observed": stages_obs,
        "capture_dir": str(capture_dir),
        "manifest_sha256": _sha256_bytes(manifest_text.encode("utf-8")),
        "guest_binary_sha256": _sha256_file(guest_efi_copy),
        "firmware_sha256": _sha256_file(Path(fw_path)),
        "initial_disk_sha256": _sha256_file(initial_disk),
        "snapshot_disk_sha256": snap_sha,
        "rr_log_sha256": _sha256_file(rr_log),
        "rr_log_bytes": rr_log.stat().st_size,
        "rr_log_header_hex": digests["rr_log_header_hex"],
        "inputs_count": len(inputs_list),
        "inputs_head_sha256": inputs_head,
        "checkpoint_tag": checkpoint_tag,
        "checkpoint_icount": ckpt_icount,
        "checkpoint_stage": actual_ckpt_stage,
        "cold_verdict": cold_judge["verdict"],
        "cold_error_code": cold_judge.get("error_code"),
        "cold_repeat_identical": (
            serial_cold_text == serial_repeat_text
            and cold_judge["verdict"] == repeat_judge["verdict"]
            and cold_judge.get("error_code") == repeat_judge.get("error_code")
            and cold_judge.get("stages_passed") == repeat_judge.get("stages_passed")
        ),
        "record_ms": rec_ms,
        "cold_repeat_ms": rep_ms,
        "checkpoint_restore_ms": ckpt_ms,
        "oracle_version": ORACLE_V2,
        "oracle_coverage_limit": ORACLE_COVERAGE_LIMIT,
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
    sub.add_parser("self-test")

    p_qs = sub.add_parser("qemu-smoke")
    p_qs.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p_qs.add_argument("--timeout", type=float, default=3.0)
    p_qs.add_argument("--image", default=None, help="Optional boot image path; when set, requires existing file")
    p_qs.add_argument("--require-image", action="store_true", help="Refuse launch with did-not-run if --image is missing")

    p_qc = sub.add_parser("qemu-capture")
    p_qc.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p_qc.add_argument("--efi", type=Path, required=True)
    p_qc.add_argument("--out", type=Path, required=True)
    p_qc.add_argument("--attempt", required=True)
    p_qc.add_argument("--tree", required=True)
    p_qc.add_argument("--run-id", default="lab06-capture")
    p_qc.add_argument("--seed", type=int, default=77)
    p_qc.add_argument("--fault-policy", default="none")
    p_qc.add_argument("--clearance", choices=("Public", "Operator", "PrivateSecret"), default="Operator")
    p_qc.add_argument("--timeout", type=float, default=35.0)

    args = parser.parse_args(argv)

    if args.cmd == "qemu-capture":
        res = record_qemu_tcg_capture(
            args.out,
            args.arch,
            args.efi,
            args.attempt,
            candidate_tree=args.tree,
            run_id=args.run_id,
            seed=args.seed,
            fault_policy=args.fault_policy,
            clearance=args.clearance,
            timeout_sec=args.timeout,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return int(res["exit_code"])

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

    if args.cmd == "self-test":
        return _run_self_test()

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


def _run_self_test() -> int:
    import unittest

    class Lab06HardeningTests(unittest.TestCase):
        def test_timeout_and_attempt_id_validation_and_precedence(self) -> None:
            for bad_t in (True, False, float("nan"), float("inf"), 0, -1.0, "3"):
                with self.subTest(bad_t=bad_t):
                    self.assertEqual(run_qemu_boot_attempt("x86_64", "att-1", timeout_sec=bad_t, require_image=False)["error_code"], "InvalidTimeout")  # type: ignore[arg-type]
                    self.assertEqual(classify_boot_outcome("x86_64", "att-1", "valid-fixture", timeout_sec=bad_t)["error_code"], "InvalidTimeout")  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        watch_qemu_serial([sys.executable, "-c", "pass"], bad_t, None)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                watch_qemu_serial([sys.executable, "-c", "pass"], 1.0, float("nan"))
            # InvalidAttemptId must fail closed BEFORE missing image / runner unavailable.
            r_inv = classify_boot_outcome("x86_64", "bad attempt!", "valid-fixture", image_exists=False, runner_available=False)
            self.assertEqual((r_inv["verdict"], r_inv["exit_code"], r_inv["error_code"]), ("failed", 1, "InvalidAttemptId"))
            r_nonstr = parse_and_judge_markers("", "x86_64", 123)  # type: ignore[arg-type]
            self.assertEqual(r_nonstr["error_code"], "InvalidAttemptId")
            # Bool/non-positive memory_mb, smp_cpus, max_frames, non-str cpu/image, NaN digest, bad ExpectedCapture.
            self.assertIn("128M", build_qemu_argv("x86_64", "qemu", "/fw", memory_mb=128, smp_cpus=2))
            for bad_mem in (True, False, 0, -64, "128"):
                with self.assertRaises(ValueError):
                    build_qemu_argv("x86_64", "qemu", "/fw", memory_mb=bad_mem)  # type: ignore[arg-type]
            for bad_smp in (True, False, 0, -1, "2"):
                with self.assertRaises(ValueError):
                    build_qemu_argv("x86_64", "qemu", "/fw", smp_cpus=bad_smp)  # type: ignore[arg-type]
            self.assertTrue(valid_frame_extras("x86_64", "ready", {"frames": "200", "restored": "200"}, max_frames=512))
            self.assertFalse(valid_frame_extras("x86_64", "ready", {"frames": "200", "restored": "200"}, max_frames=True))  # type: ignore[arg-type]
            self.assertFalse(valid_frame_extras("x86_64", "ready", {"frames": "200", "restored": "200"}, max_frames=64))
            self.assertEqual(run_qemu_boot_attempt("x86_64", "att-1", cpu_override=123, require_image=False)["error_code"], "InvalidCpuSpec")  # type: ignore[arg-type]
            self.assertEqual(run_qemu_boot_attempt("x86_64", "att-1", image_path=123, require_image=False)["error_code"], "InvalidImagePath")  # type: ignore[arg-type]
            self.assertEqual(run_qemu_boot_attempt("x86_64", "att-1", image_path="ok\rbad", require_image=False)["error_code"], "InvalidImagePath")
            with self.assertRaises(ValueError):
                boundary_digest("k", float("nan"))
            cap = build_synthetic_replay_capsule("x86_64", "cap-1")
            self.assertEqual(import_replay_capsule(cap, ExpectedCapture("x86_64", "cap-1", True, cap["head_sha256"]))["error_code"], "InvalidExpectedCapture")  # type: ignore[arg-type]
            self.assertEqual(import_replay_capsule(cap, None)["error_code"], "InvalidExpectedCapture")  # type: ignore[arg-type]

        def test_aggregate_rejects_bool_attempt_and_float_stage_count(self) -> None:
            good_x86 = classify_boot_outcome("x86_64", "att-1", "valid-fixture")
            good_arm = classify_boot_outcome("aarch64", "att-1", "valid-fixture")
            self.assertEqual(aggregate_arch_verdicts({"x86_64": good_x86, "aarch64": good_arm})["verdict"], "passed")
            for mut in ({"attempt": True}, {"attempt": "bad id!"}, {"stage_count": 6.0}):
                bad_x86 = {**good_x86, **mut}
                self.assertEqual(aggregate_arch_verdicts({"x86_64": bad_x86, "aarch64": good_arm})["verdict"], "failed")
            self.assertEqual(aggregate_arch_verdicts("not-a-dict")["verdict"], "failed")  # type: ignore[arg-type]
            mixed_extra = aggregate_arch_verdicts({"x86_64": good_x86, "aarch64": good_arm, 123: good_x86, "riscv64": good_x86})  # type: ignore[dict-item]
            self.assertEqual(mixed_extra["verdict"], "failed")
            self.assertIn("123", mixed_extra["failed"])
            # Scrubbing defeats ANSI/NUL smuggling, unclosed PEM, JSON-quoted secrets, case variants, and bad max_len.
            smuggled = scrub_public_text("MY_\x1b[31mCANARY_42", extra_secrets=("MY_CANARY_42",))
            self.assertNotIn("CANARY", smuggled)
            self.assertIn("[REDACTED_SECRET]", smuggled)
            smuggled_pem = scrub_public_text("-----BEGIN \x1b[0mPRIVATE KEY-----\nTOPSECRETBODY\n-----END PRIVATE KEY-----")
            self.assertNotIn("TOPSECRETBODY", smuggled_pem)
            unclosed_pem = scrub_public_text("prefix -----BEGIN RSA PRIVATE KEY-----\nMIIE_LEAKED_BODY")
            self.assertNotIn("MIIE_LEAKED_BODY", unclosed_pem)
            json_sec = scrub_public_text('{"password": "pw_secret_9", "api_key": "ak_secret_8"} canary_low secret_low Basic dXNlcjpwYXNz AKIAIOSFODNN7EXAMPLE')
            for leaked in ("pw_secret_9", "ak_secret_8", "canary_low", "secret_low", "dXNlcjpwYXNz", "AKIAIOSFODNN7EXAMPLE"):
                self.assertNotIn(leaked, json_sec)
            self.assertEqual(scrub_public_text("non_secret_digests"), "non_secret_digests")
            for bad_ml in (True, False, -1):
                with self.assertRaises(ValueError):
                    scrub_public_text("ok", max_len=bad_ml)  # type: ignore[arg-type]

        def test_record_capture_rejects_bad_inputs_and_loadvm_hmp_or_missing_icount(self) -> None:
            with tempfile.TemporaryDirectory(prefix="fos-lab06-st-", dir=os.getenv("BIG_SCRATCH") or None) as td:
                td_p = Path(td)
                efi = td_p / "guest.efi"
                efi.write_bytes(b"MZ" + b"\x00" * 64)
                self.assertEqual(record_qemu_tcg_capture(td_p / "c1", "x86_64", efi, "att-1", candidate_tree="a" * 40, run_id="run-st", timeout_sec=float("nan"))["error_code"], "InvalidTimeout")
                self.assertEqual(record_qemu_tcg_capture(td_p / "c2", "x86_64", efi, "att-1\ninject=1", candidate_tree="a" * 40, run_id="run-st")["error_code"], "InvalidAttemptId")
                self.assertEqual(record_qemu_tcg_capture(td_p / "c3", "x86_64", efi, "att-1", candidate_tree="a" * 40, run_id="run-st", checkpoint_tag="ckpt,rr=off")["error_code"], "InvalidCheckpointTag")
                self.assertEqual(record_qemu_tcg_capture(td_p / "c4", "x86_64", efi, "att-1", candidate_tree="a" * 40, run_id="run-st", checkpoint_stage="bogus")["error_code"], "InvalidCheckpointStage")
                self.assertEqual(record_qemu_tcg_capture(td_p / "c5", "x86_64", efi, "att-1", candidate_tree="a" * 40 + "\nreplay_gap=none", run_id="run-st")["error_code"], "InvalidCandidateTree")
                self.assertEqual(record_qemu_tcg_capture(td_p / "c6", "x86_64", efi, "att-1", candidate_tree="a" * 40, run_id="run-st\nseed=0")["error_code"], "InvalidRunId")
                self.assertEqual(record_qemu_tcg_capture(td_p / "c7", "x86_64", efi, "att-1", candidate_tree="a" * 40, run_id="run-st", seed=True)["error_code"], "InvalidSeed")  # type: ignore[arg-type]
                self.assertEqual(record_qemu_tcg_capture(td_p / "c8", "x86_64", efi, "att-1", candidate_tree="a" * 40, run_id="run-st", fault_policy="none\ninj=1")["error_code"], "InvalidFaultPolicy")
                self.assertEqual(record_qemu_tcg_capture(td_p / "c9", "x86_64", efi, "att-1", candidate_tree="a" * 40, run_id="run-st", clearance="Root")["error_code"], "InvalidClearance")
                self.assertEqual(record_qemu_tcg_capture(td_p / "c10", "x86_64", efi, "att-1", candidate_tree="0" * 40, run_id="run-st")["error_code"], "InvalidCandidateTree")

            # serial_text strips ANSI CSI only before FOS_BOOT:, preserving non-marker lines verbatim.
            st_out = serial_text(b"\x1b[31mplain\x1b[0m\n\x1b[31mFOS_BOOT:loader arch=x86_64 attempt=a1 ok\n")
            self.assertEqual(st_out.split("\n")[0], "\x1b[31mplain\x1b[0m")
            self.assertEqual(st_out.split("\n")[1], "FOS_BOOT:loader arch=x86_64 attempt=a1 ok")

            # Prefix-padded FOS_BOOT:... ok after a failed stage must reject with SuccessAfterFailure.
            bad_post_fail = (
                "FOS_BOOT:loader arch=x86_64 attempt=a1 fail\n"
                "junk FOS_BOOT:handoff arch=x86_64 attempt=a1 ok\n"
            )
            self.assertEqual(parse_and_judge_markers(bad_post_fail, "x86_64", "a1")["error_code"], "SuccessAfterFailure")

            # _drain_fd_nonblocking respects max_bytes cap cleanly.
            r_fd, w_fd = os.pipe()
            try:
                os.write(w_fd, b"X" * 1024)
                os.close(w_fd)
                w_fd = -1
                self.assertEqual(len(_drain_fd_nonblocking(r_fd, max_bytes=128)), 128)
            finally:
                os.close(r_fd)
                if w_fd >= 0:
                    os.close(w_fd)

            # serialize_permitted_inputs positive + framing-injection & bool seed negative controls.
            txt, head = serialize_permitted_inputs("x86_64", "att-1", 77, [("boot_cfg", "attempt=att-1")])
            self.assertIn(f"head_sha256={head}", txt)
            with self.assertRaises(ValueError):
                serialize_permitted_inputs("x86_64", "att-1", True, [("boot_cfg", "ok")])  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                serialize_permitted_inputs("x86_64", "att-1", 77, [("boot_cfg", "a|b")])
            with self.assertRaises(ValueError):
                serialize_permitted_inputs("x86_64", "att-1", 77, [("boot_cfg", "a\nb")])

            # QmpClient rejects NaN/bool timeout before connect loop.
            for bad_qt in (float("nan"), True, 0.0, -1.0):
                with self.assertRaises(ValueError):
                    QmpClient(Path("/tmp/nonexistent-qmp.sock"), timeout=bad_qt)  # type: ignore[arg-type]

            # Verify QmpClient closes socket on handshake failure, rejects NaN JSON, and bounds event spam.
            sock_dir = Path(tempfile.mkdtemp(prefix="qmp-st-", dir="/tmp"))
            srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            spam_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            nan_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                spath = sock_dir / "s.sock"
                srv_sock.bind(str(spath))
                srv_sock.listen(1)
                import threading

                def _bad_server() -> None:
                    conn, _ = srv_sock.accept()
                    try:
                        conn.sendall(b'{"QMP": {}}\n')
                        conn.recv(4096)
                        conn.sendall(b'{"error": {"class": "GenericError"}}\n')
                    finally:
                        conn.close()

                t = threading.Thread(target=_bad_server, daemon=True)
                t.start()
                with self.assertRaises(RuntimeError):
                    QmpClient(spath, timeout=2.0)
                t.join(timeout=2.0)

                # Continuous async event spam must hit wall-clock cmd() deadline instead of hanging forever.
                spam_path = sock_dir / "spam.sock"
                spam_sock.bind(str(spam_path))
                spam_sock.listen(1)
                stop_spam = threading.Event()

                def _spam_server() -> None:
                    conn, _ = spam_sock.accept()
                    try:
                        conn.sendall(b'{"QMP": {}}\n')
                        conn.recv(4096)
                        conn.sendall(b'{"return": {}}\n')
                        conn.recv(4096)
                        while not stop_spam.is_set():
                            try:
                                conn.sendall(b'{"event": "SPAM"}\n')
                            except OSError:
                                break
                            time.sleep(0.02)
                    finally:
                        conn.close()

                t_spam = threading.Thread(target=_spam_server, daemon=True)
                t_spam.start()
                qc = QmpClient(spam_path, timeout=0.25)
                try:
                    with self.assertRaises(TimeoutError):
                        qc.cmd("query-status")
                finally:
                    stop_spam.set()
                    qc.close()
                    t_spam.join(timeout=2.0)

                # Non-finite JSON constant (NaN) from QMP server must be rejected strictly.
                nan_path = sock_dir / "nan.sock"
                nan_sock.bind(str(nan_path))
                nan_sock.listen(1)

                def _nan_server() -> None:
                    conn, _ = nan_sock.accept()
                    try:
                        conn.sendall(b'{"QMP": NaN}\n')
                    finally:
                        conn.close()

                t_nan = threading.Thread(target=_nan_server, daemon=True)
                t_nan.start()
                with self.assertRaises(RuntimeError):
                    QmpClient(nan_path, timeout=2.0)
                t_nan.join(timeout=2.0)
            finally:
                srv_sock.close()
                spam_sock.close()
                nan_sock.close()
                shutil.rmtree(sock_dir, ignore_errors=True)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab06HardeningTests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
