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
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import subprocess
import sys

REQUIRED_STAGES = ("loader", "handoff", "mmu", "trap", "timer", "ready")
VALID_ARCHES = frozenset({"x86_64", "aarch64"})
MARKER_PREFIX = "FOS_BOOT:"
KEY_VAL_RE = re.compile(r"^[a-z][a-z0-9_]*=[A-Za-z0-9._:/-]+$")
STAGE_RE = re.compile(r"^[a-z][a-z0-9_-]*$")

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


# ---------------------------------------------------------------------------
# 1. Per-Architecture `FOS_BOOT` Marker Parser & Judge (`fos-bf8`)
# ---------------------------------------------------------------------------


def parse_and_judge_markers(
    console_text: str,
    expected_arch: str,
    expected_attempt: str,
    required_stages: tuple[str, ...] = REQUIRED_STAGES,
) -> dict[str, object]:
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

    seen_stages: list[str] = []
    expected_idx = 0
    saw_failure: tuple[int, str, str] | None = None
    saw_malformed: tuple[int, str, str] | None = None
    parsed_records: list[dict[str, object]] = []

    for line_no, raw_line in enumerate(console_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line.startswith(MARKER_PREFIX):
            continue

        tokens = line.split()
        stage = tokens[0][len(MARKER_PREFIX) :]
        if not stage or not STAGE_RE.fullmatch(stage) or len(tokens) < 3:
            if saw_malformed is None:
                saw_malformed = (line_no, "MalformedMarker", f"malformed FOS_BOOT line: {line!r}")
            continue

        verdict_tok = tokens[-1]
        if verdict_tok not in ("ok", "fail"):
            if saw_malformed is None:
                saw_malformed = (
                    line_no,
                    "MalformedMarker",
                    f"invalid terminal token `{verdict_tok}` on stage `{stage}`",
                )
            continue

        kv: dict[str, str] = {}
        kv_bad = False
        for tok in tokens[1:-1]:
            if not KEY_VAL_RE.fullmatch(tok):
                if saw_malformed is None:
                    saw_malformed = (line_no, "MalformedMarker", f"malformed field `{tok}` on stage `{stage}`")
                kv_bad = True
                break
            k, v = tok.split("=", 1)
            if k in kv:
                if saw_malformed is None:
                    saw_malformed = (line_no, "MalformedMarker", f"duplicate field `{k}` on stage `{stage}`")
                kv_bad = True
                break
            kv[k] = v
        if kv_bad:
            continue

        if "arch" not in kv or "attempt" not in kv:
            if saw_malformed is None:
                saw_malformed = (
                    line_no,
                    "MalformedMarker",
                    f"stage `{stage}` missing mandatory arch/attempt fields",
                )
            continue

        # Report an earlier malformed mandatory marker before inspecting subsequent markers.
        if saw_malformed is not None:
            bad_ln, code, detail = saw_malformed
            return {
                "unit": "fos-bf8",
                "status": "failed",
                "verdict": "failed",
                "error_code": code,
                "detail": f"line {bad_ln}: {detail} (later `{stage} {verdict_tok}` at line {line_no} rejected)",
                "first_bad_line": bad_ln,
                "stages_passed": seen_stages,
            }

        if kv["arch"] != expected_arch:
            return {
                "unit": "fos-bf8",
                "status": "failed",
                "verdict": "failed",
                "error_code": "ArchMismatch",
                "detail": f"line {line_no}: marker arch `{kv['arch']}` != expected `{expected_arch}`",
                "first_bad_line": line_no,
                "stages_passed": seen_stages,
            }

        if kv["attempt"] != expected_attempt:
            return {
                "unit": "fos-bf8",
                "status": "failed",
                "verdict": "failed",
                "error_code": "ForeignAttemptMarker",
                "detail": f"line {line_no}: marker attempt `{kv['attempt']}` != expected `{expected_attempt}`",
                "first_bad_line": line_no,
                "stages_passed": seen_stages,
            }

        if verdict_tok == "fail":
            if saw_failure is None:
                saw_failure = (line_no, "BootStageFailed", f"stage `{stage}` reported fail (fields={kv})")
            continue

        if saw_failure is not None:
            fail_ln, _code, detail = saw_failure
            return {
                "unit": "fos-bf8",
                "status": "failed",
                "verdict": "failed",
                "error_code": "SuccessAfterFailure",
                "detail": f"line {line_no}: `{stage} ok` appeared after failure at line {fail_ln} ({detail})",
                "first_bad_line": fail_ln,
                "stages_passed": seen_stages,
            }

        if stage in seen_stages:
            return {
                "unit": "fos-bf8",
                "status": "failed",
                "verdict": "failed",
                "error_code": "DuplicateStage",
                "detail": f"line {line_no}: duplicate stage `{stage}`",
                "first_bad_line": line_no,
                "stages_passed": seen_stages,
            }

        if expected_idx >= len(required_stages) or stage != required_stages[expected_idx]:
            exp = required_stages[expected_idx] if expected_idx < len(required_stages) else "<none>"
            return {
                "unit": "fos-bf8",
                "status": "failed",
                "verdict": "failed",
                "error_code": "StageOutOfOrder",
                "detail": f"line {line_no}: expected stage `{exp}`, observed `{stage}`",
                "first_bad_line": line_no,
                "stages_passed": seen_stages,
            }

        seen_stages.append(stage)
        expected_idx += 1
        parsed_records.append({"line": line_no, "stage": stage, "fields": kv, "verdict": verdict_tok})

    if saw_malformed is not None:
        bad_ln, code, detail = saw_malformed
        return {
            "unit": "fos-bf8",
            "status": "failed",
            "verdict": "failed",
            "error_code": code,
            "detail": f"line {bad_ln}: {detail}",
            "first_bad_line": bad_ln,
            "stages_passed": seen_stages,
        }

    if saw_failure is not None:
        fail_ln, code, detail = saw_failure
        return {
            "unit": "fos-bf8",
            "status": "failed",
            "verdict": "failed",
            "error_code": code,
            "detail": f"line {fail_ln}: {detail}",
            "first_bad_line": fail_ln,
            "stages_passed": seen_stages,
        }

    missing = list(required_stages[expected_idx:])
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
            cpu_override or "qemu64,+smep,+smap,+x2apic",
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
            "virt",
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
    if image_path is not None:
        argv.extend(["-drive", f"if=virtio,format=raw,readonly=on,file={image_path}"])
    return argv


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
      - Started QEMU process that times out without completing `FOS_BOOT:ready ok` -> `failed`
        (`GuestTimeoutHang`, exit 1), never `did-not-run`.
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
    if require_image and (image_path is None or not Path(image_path).is_file()):
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "did-not-run",
            "exit_code": 2,
            "error_code": "MissingBootImage",
            "detail": f"boot image `{image_path}` does not exist (QEMU not launched)",
        }

    argv = build_qemu_argv(arch, qemu_bin, firmware_path, image_path=image_path, cpu_override=cpu_override)
    evidence_class = "Native" if image_path is not None else "HostQemuFirmwareProbe"
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_sec,
            check=False,
        )
        raw_out = proc.stdout.decode("utf-8", errors="replace") if isinstance(proc.stdout, bytes) else str(proc.stdout or "")
        clean_out = ANSI_CSI_RE.sub("", raw_out)
        judged = parse_and_judge_markers(clean_out, arch, attempt)
        banner_seen = any(tok in clean_out for tok in ("UEFI", "EFI", "BdsDxe", "FOS_BOOT:"))
        passed = judged["verdict"] == "passed" and image_path is not None
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "evidence_class": evidence_class,
            "verdict": "passed" if passed else "failed",
            "exit_code": 0 if passed else 1,
            "error_code": None if passed else judged["error_code"],
            "firmware_path": firmware_path,
            "firmware_banner_seen": banner_seen,
            "serial_bytes_captured": len(raw_out.encode("utf-8")),
            "stages_passed": judged.get("stages_passed", []),
            "qemu_returncode": proc.returncode,
            "qualifies_native_qemu_boot": passed,
        }
    except subprocess.TimeoutExpired as exc:
        raw_bytes = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout.encode("utf-8") if isinstance(exc.stdout, str) else b"")
        raw_out = raw_bytes.decode("utf-8", errors="replace")
        clean_out = ANSI_CSI_RE.sub("", raw_out)
        banner_seen = any(tok in clean_out for tok in ("UEFI", "EFI", "BdsDxe", "FOS_BOOT:"))
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "evidence_class": evidence_class,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": "GuestTimeoutHang",
            "detail": f"live QEMU `{arch}` guest timed out after {timeout_sec:.2f}s without FOS_BOOT:ready ok",
            "firmware_path": firmware_path,
            "firmware_banner_seen": banner_seen,
            "serial_bytes_captured": len(raw_bytes),
            "qualifies_native_qemu_boot": False,
        }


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
    proc = subprocess.run(
        [resolved, "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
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

    if scenario == "hang":
        # Exercise a REAL child process that hangs past the boot timeout -> MUST classify `failed`!
        try:
            subprocess.run(
                [sys.executable, "-IB", "-c", "import time; time.sleep(5)"],
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout_sec,
            )
            return {
                "unit": "fos-8cs",
                "arch": arch,
                "attempt": attempt,
                "verdict": "failed",
                "exit_code": 1,
                "error_code": "UnexpectedEarlyExit",
                "detail": "seeded hang guest exited without timing out",
            }
        except subprocess.TimeoutExpired:
            return {
                "unit": "fos-8cs",
                "arch": arch,
                "attempt": attempt,
                "verdict": "failed",
                "exit_code": 1,
                "error_code": "GuestTimeoutHang",
                "detail": f"started guest hung past {timeout_sec:.2f}s deadline (failed boot, not did-not-run)",
            }

    if scenario == "explicit-fail":
        stream = f"FOS_BOOT:loader arch={arch} attempt={attempt} reason=tamper_refused fail\n"
        judged = parse_and_judge_markers(stream, arch, attempt)
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": "failed",
            "exit_code": 1,
            "error_code": judged["error_code"],
            "detail": judged["detail"],
        }

    if scenario == "valid-fixture":
        stream = make_valid_marker_stream(arch, attempt)
        judged = parse_and_judge_markers(stream, arch, attempt)
        return {
            "unit": "fos-8cs",
            "arch": arch,
            "attempt": attempt,
            "verdict": judged["verdict"],
            "exit_code": 0 if judged["verdict"] == "passed" else 1,
            "error_code": judged["error_code"],
            "stage_count": judged.get("stage_count", 0),
        }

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
        elif row.get("verdict") == "passed":
            passed.append(arch)
        elif row.get("verdict") == "did-not-run":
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


def event_digest(prev_hash: str, seq: int, kind: str, payload: str) -> str:
    raw = f"{prev_hash}|{seq}|{kind}|{payload}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_synthetic_replay_capsule(arch: str, attempt: str) -> dict[str, object]:
    raw_events = [
        (1, "boot_marker", f"loader:{arch}"),
        (2, "irq_boundary", "timer_irq:tick=10"),
        (3, "mmio_read", "virtio_blk:status=0x0f"),
        (4, "dma_completion", "virtio_blk:ring=0:bytes=4096"),
        (5, "boot_marker", f"ready:{arch}"),
    ]
    prev = "0" * 64
    events: list[dict[str, object]] = []
    for seq, kind, payload in raw_events:
        digest = event_digest(prev, seq, kind, payload)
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


def import_replay_capsule(capsule: dict[str, object]) -> dict[str, object]:
    """Import a synthetic ReplayCapsule; preserve gaps and refuse complete-replay on any loss."""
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
    if not isinstance(attempt, str) or not attempt:
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "refused",
            "complete_replay": False,
            "error_code": "InvalidAttemptId",
            "gaps": [],
        }
    head_sha = capsule.get("head_sha256")
    if not isinstance(head_sha, str) or len(head_sha) != 64:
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

    gaps: list[dict[str, int]] = []
    seen_seqs: set[int] = set()
    prev_seq = 0
    prev_hash = "0" * 64
    chain_broken_at: int | None = None

    for ev in events:
        if not isinstance(ev, dict):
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
            and bool(kind)
            and isinstance(payload, str)
            and isinstance(ev_prev, str)
            and isinstance(ev_sha, str)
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
        if seq > prev_seq + 1:
            for missing_seq in range(prev_seq + 1, seq):
                gaps.append({"missing_seq": missing_seq, "after_seq": prev_seq, "before_seq": seq})
            # Even after a gap, the event's own self-hash must match its recorded prev_sha256.
            if ev_sha != event_digest(ev_prev, seq, kind, payload):
                if chain_broken_at is None:
                    chain_broken_at = seq
        else:
            expected_digest = event_digest(prev_hash, seq, kind, payload)
            if ev_prev != prev_hash or ev_sha != expected_digest:
                if chain_broken_at is None:
                    chain_broken_at = seq
        prev_seq = seq
        prev_hash = ev_sha

    if prev_seq < total_events:
        for missing_seq in range(prev_seq + 1, total_events + 1):
            gaps.append({"missing_seq": missing_seq, "after_seq": prev_seq, "before_seq": total_events + 1})

    if gaps:
        interior = any(g["before_seq"] <= total_events for g in gaps)
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "lossy-gap-detected",
            "complete_replay": False,
            "error_code": "InteriorEventGap" if interior else "TailEventGap",
            "imported_events": len(events),
            "declared_total": total_events,
            "chain_broken_at": chain_broken_at,
            "gaps": gaps,
        }

    if chain_broken_at is not None or prev_hash != head_sha or len(events) != total_events:
        return {
            "unit": "fos-2ir",
            "status": "failed",
            "verdict": "refused",
            "complete_replay": False,
            "error_code": "CapsuleChainCorrupted",
            "first_bad_seq": chain_broken_at,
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
        choices=("valid-fixture", "hang", "explicit-fail", "missing-image", "unavailable-runner", "mixed-unrun-other-arch"),
        required=True,
    )

    p_cap = sub.add_parser("capsule-check")
    p_cap.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p_cap.add_argument(
        "--case",
        choices=("valid", "drop-interior", "drop-tail", "tamper-payload", "duplicate-seq"),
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
        res = import_replay_capsule(cap)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["status"] == "passed" else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
