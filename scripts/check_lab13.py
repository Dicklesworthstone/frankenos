#!/usr/bin/env python3
"""LAB.13 G1 readiness trace-differential oracle (`fos-c1u0f`: `fos-h1ux`,
`fos-c7e8`, `fos-qcvc`, `fos-pdsa`; plan §§29.6, 14.4, 32.7).

Implements:
  1. `fos-h1ux`: Real clean-room black-box stock Linux syscall + sentinel-buffer
     recorder (`--record-stock-linux`, using Linux `strace -n` / `ptrace` stops
     and caller-owned `0xA5`-filled buffers with zero kernel/UAPI headers) AND
     verifier of the committed dual-arch stock Linux `6.12.121` captures in
     `registries/lab13_linux_traces.json` cross-checked against
     `registries/linux_abi_layouts.json`, `registries/linux_abi_observations.json`,
     `registries/linux_abi_census.json`, and `registries/linux_abi.toml`.
  2. `fos-c7e8`: Deterministic trace normalizer binding ALL 7 permitted
     nondeterminism symbol classes at first appearance (`pid`, `tid`, `fd`,
     `addr`, `time`, `inode_dev`, `rand`) across real two-run stock Linux traces
     WITHOUT ever erasing `errno`/refusal differences or observable buffer/side-effect
     payloads.
  3. `fos-qcvc`: Trace-differential comparator/replayer against
     `registries/graft_divergences.toml` (cross-checked against `registries/linux_abi.toml`)
     detecting:
       - unregistered refusal changes (`REFUSAL_DIVERGENCE`)
       - observable side-effect / `buffers_out` divergences even when the
         syscall return value is identical (`SIDE_EFFECT_DIVERGENCE`)
       - registered differences cleanly tagged as `registered_divergence`
       - missing or malformed divergence registry (`REGISTRY_INVALID`)

CLI modes:
  - Frozen readiness case:
      python3 -IB scripts/check_lab13.py --case <case_id>
  - Live stock Linux black-box recorder (requires Linux host/QEMU + strace):
      python3 -IB scripts/check_lab13.py --record-stock-linux [--out PATH]
  - Compare two trace JSON files against `registries/graft_divergences.toml`:
      python3 -IB scripts/check_lab13.py --compare REF.json CAND.json

Honest C5 discipline:
  - Recording on stock Linux emits `"embedding": "Hosted"`.
  - Readiness fixture verification emits `"embedding": "FixtureReadiness"` and
    `"qualifies_graft_product": false`.
  - Clean-room rule (§32.7): zero Linux kernel source or UAPI headers used; uses
    only POSIX/man2 ABI contracts and black-box sentinel/ptrace observations.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DIVERGENCE_REGISTRY = ROOT / "registries" / "graft_divergences.toml"
ABI_REGISTRY = ROOT / "registries" / "linux_abi.toml"
ABI_OBSERVATIONS = ROOT / "registries" / "linux_abi_observations.json"
ABI_LAYOUTS = ROOT / "registries" / "linux_abi_layouts.json"
ABI_CENSUS = ROOT / "registries" / "linux_abi_census.json"
LINUX_TRACES = ROOT / "registries" / "lab13_linux_traces.json"

ORACLE_VERSION = "lab13-trace-diff-v2"

# Canonical trace schema symbol classes (§29.6) — every class has a dedicated test.
NORMALIZER_SYMBOL_CLASSES: tuple[str, ...] = (
    "pid",
    "tid",
    "fd",
    "addr",
    "time",
    "inode_dev",
    "rand",
)

PERMITTED_PROVENANCE_PREFIXES: tuple[str, ...] = (
    "probe:",
    "man ",
    "POSIX",
    "System V ABI",
    "plan Appendix",
)

# Clean-room POSIX/man2 constants for the live Linux probe (never from kernel source):
# - CLOCK_MONOTONIC = 1 (POSIX / man 2 clock_gettime)
# - PROT_READ|PROT_WRITE = 3, MAP_PRIVATE|MAP_ANONYMOUS = 0x22 (man 2 mmap, verified via ctypes)
# - Syscall numbers are read from registries/linux_abi_census.json for the live ISA.
STRACE_LINE_RE = re.compile(
    r"^(?:(?:\[pid\s+(?P<pid_b>\d+)\]|(?P<pid_p>\d+))\s+)?\[\s*(?P<nr>\d+)\]\s+(?P<name>[a-z_][a-z0-9_]*)\((?P<args>.*)\)\s+=\s+(?P<ret>.+)$"
)
STRACE_ERRNO_RE = re.compile(r"^-1\s+(?P<errno>E[A-Z0-9_]+)\b")


def parse_strace_events(log_text: str) -> list[dict[str, Any]]:
    """Parse `strace -n -f` output lines into raw observed `(pid, nr, name, ret, errno)` records."""
    events: list[dict[str, Any]] = []
    for raw_line in log_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("---") or line.startswith("+++"):
            continue
        m = STRACE_LINE_RE.match(line)
        if not m:
            continue
        pid_str = m.group("pid_b") or m.group("pid_p")
        ret_str = m.group("ret").strip()
        err_m = STRACE_ERRNO_RE.match(ret_str)
        errno = err_m.group("errno") if err_m else None
        events.append({
            "pid": int(pid_str) if pid_str else None,
            "nr": int(m.group("nr")),
            "name": m.group("name"),
            "args": m.group("args"),
            "ret": ret_str,
            "errno": errno,
        })
    return events


def _run_blackbox_probe_child(
    *,
    work_dir: Path,
    census_syscalls: dict[str, int],
    probe_out: Path,
    extra_fd_shift: int,
    extra_mmap_shift: int,
) -> int:
    """Execute the clean-room black-box syscall + dual-sentinel probe inside stock Linux."""
    libc = ctypes.CDLL(None, use_errno=True)
    syscall_fn = libc.syscall
    syscall_fn.restype = ctypes.c_long

    nr_openat = int(census_syscalls["openat"])
    nr_clock_gettime = int(census_syscalls["clock_gettime"])
    nr_pipe2 = int(census_syscalls["pipe2"])
    nr_getrandom = int(census_syscalls["getrandom"])
    nr_mmap = int(census_syscalls["mmap"])
    nr_munmap = int(census_syscalls["munmap"])

    # Shift open FDs and virtual addresses on run B so real nondeterminism differs!
    shift_fds: list[int] = []
    for idx in range(extra_fd_shift):
        p = work_dir / f"shift_{idx}.tmp"
        shift_fds.append(os.open(str(p), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600))

    shift_maps: list[int] = []
    for _ in range(extra_mmap_shift):
        addr_s = syscall_fn(
            ctypes.c_long(nr_mmap),
            ctypes.c_void_p(0),
            ctypes.c_size_t(4096),
            ctypes.c_int(3),
            ctypes.c_int(0x22),
            ctypes.c_int(-1),
            ctypes.c_long(0),
        )
        if addr_s > 0:
            shift_maps.append(int(addr_s))

    pid = os.getpid()
    tid = os.gettid() if hasattr(os, "gettid") else pid

    # Step 2 + 3 + 4: openat (direct so x86_64 does not lower to legacy open) -> write -> fstat
    probe_file = work_dir / "probe.dat"
    probe_file_b = os.fsencode(probe_file)
    fd = int(
        syscall_fn(
            ctypes.c_long(nr_openat),
            ctypes.c_int(-100),  # AT_FDCWD (man 2 openat)
            ctypes.c_char_p(probe_file_b),
            ctypes.c_int(os.O_RDWR | os.O_CREAT | os.O_TRUNC),
            ctypes.c_uint(0o600),
        )
    )
    if fd < 0:
        raise OSError(ctypes.get_errno(), "openat probe.dat failed")
    payload = b"hello"
    written = os.write(fd, payload)
    st = os.fstat(fd)
    disk_bytes = probe_file.read_bytes()

    # Step 5: mmap (anonymous 4096-byte page)
    mapped_addr = int(
        syscall_fn(
            ctypes.c_long(nr_mmap),
            ctypes.c_void_p(0),
            ctypes.c_size_t(4096),
            ctypes.c_int(3),  # PROT_READ | PROT_WRITE
            ctypes.c_int(0x22),  # MAP_PRIVATE | MAP_ANONYMOUS
            ctypes.c_int(-1),
            ctypes.c_long(0),
        )
    )
    if mapped_addr <= 0:
        raise OSError(ctypes.get_errno(), "mmap failed in black-box probe")

    # Step 6: Sentinel Record #1 — clock_gettime(CLOCK_MONOTONIC=1, 16-byte 0xA5 buffer)
    ts_before = b"\xa5" * 16
    ts_buf = ctypes.create_string_buffer(ts_before, 16)
    rc_clk = int(syscall_fn(ctypes.c_long(nr_clock_gettime), ctypes.c_int(1), ctypes.byref(ts_buf)))
    if rc_clk != 0:
        raise OSError(ctypes.get_errno(), "clock_gettime failed in black-box probe")
    ts_after = bytes(ts_buf.raw)
    sec = int.from_bytes(ts_after[0:8], "little", signed=False)
    nsec = int.from_bytes(ts_after[8:16], "little", signed=False)
    ts_ns = sec * 1_000_000_000 + nsec

    # Step 7: getrandom(8 bytes)
    rand_buf = ctypes.create_string_buffer(b"\x00" * 8, 8)
    rc_rnd = int(syscall_fn(ctypes.c_long(nr_getrandom), ctypes.byref(rand_buf), ctypes.c_size_t(8), ctypes.c_uint(0)))
    if rc_rnd != 8:
        raise OSError(ctypes.get_errno(), "getrandom failed in black-box probe")
    rand_hex = bytes(rand_buf.raw).hex()

    # Step 8: Sentinel Record #2 — pipe2(16-byte 0xA5 buffer, 0); writes 8-byte int[2], leaves bytes 8..16 untouched!
    p_before = b"\xa5" * 16
    p_buf = ctypes.create_string_buffer(p_before, 16)
    rc_pipe = int(syscall_fn(ctypes.c_long(nr_pipe2), ctypes.byref(p_buf), ctypes.c_int(0)))
    if rc_pipe != 0:
        raise OSError(ctypes.get_errno(), "pipe2 failed in black-box probe")
    p_after = bytes(p_buf.raw)
    p_rfd = int.from_bytes(p_after[0:4], "little", signed=True)
    p_wfd = int.from_bytes(p_after[4:8], "little", signed=True)
    os.close(p_rfd)
    os.close(p_wfd)

    # Step 9: Refusal — openat on nonexistent path -> ENOENT (direct so x86_64 emits openat too)
    missing_errno = None
    missing_b = os.fsencode(work_dir / "nonexistent_probe_target")
    ctypes.set_errno(0)
    rc_miss = int(
        syscall_fn(
            ctypes.c_long(nr_openat),
            ctypes.c_int(-100),  # AT_FDCWD
            ctypes.c_char_p(missing_b),
            ctypes.c_int(os.O_RDONLY),
            ctypes.c_uint(0),
        )
    )
    if rc_miss < 0:
        import errno as errno_mod
        err_num = ctypes.get_errno()
        missing_errno = errno_mod.errorcode.get(err_num, str(err_num))

    # Cleanup resources
    syscall_fn(ctypes.c_long(nr_munmap), ctypes.c_void_p(mapped_addr), ctypes.c_size_t(4096))
    for addr_s in shift_maps:
        syscall_fn(ctypes.c_long(nr_munmap), ctypes.c_void_p(addr_s), ctypes.c_size_t(4096))
    os.close(fd)
    for sfd in shift_fds:
        os.close(sfd)

    isa = platform.machine()
    record_payload = {
        "arch": isa,
        "kernel_release": platform.release(),
        "pid": pid,
        "tid": tid,
        "sentinels": [
            {
                "arch": isa,
                "syscall": "clock_gettime",
                "syscall_nr": nr_clock_gettime,
                "source": f"probe:lab13-stock-linux-{isa}",
                "clean_room_attested": True,
                "stride_bytes": 16,
                "sentinel_before_hex": ts_before.hex(),
                "observed_after_hex": ts_after.hex(),
                "expected_changed_offsets": [i for i, (b, a) in enumerate(zip(ts_before, ts_after)) if b != a],
            },
            {
                "arch": isa,
                "syscall": "pipe2",
                "syscall_nr": nr_pipe2,
                "source": f"probe:lab13-stock-linux-{isa}",
                "clean_room_attested": True,
                "stride_bytes": 16,
                "sentinel_before_hex": p_before.hex(),
                "observed_after_hex": p_after.hex(),
                "expected_changed_offsets": list(range(8)),
            },
        ],
        "trace": [
            {
                "thread": tid,
                "sequence": 1,
                "call": "getpid",
                "arguments": {},
                "buffers_in": {},
                "result": {"sym": "pid", "val": pid},
                "errno": None,
                "buffers_out": {},
                "side_effects": [],
                "signals": [],
            },
            {
                "thread": tid,
                "sequence": 2,
                "call": "openat",
                "arguments": {"path": "probe.dat", "flags": "O_RDWR|O_CREAT|O_TRUNC"},
                "buffers_in": {},
                "result": {"sym": "fd", "val": fd},
                "errno": None,
                "buffers_out": {"stat": {"ino_dev": {"sym": "inode_dev", "val": f"{st.st_dev}:{st.st_ino}"}}},
                "side_effects": [{"kind": "create", "path": "probe.dat"}],
                "signals": [],
            },
            {
                "thread": tid,
                "sequence": 3,
                "call": "write",
                "arguments": {"fd": {"sym": "fd", "val": fd}, "len": len(payload)},
                "buffers_in": {"data": payload.decode("ascii")},
                "result": written,
                "errno": None,
                "buffers_out": {"written_sha256": hashlib.sha256(disk_bytes).hexdigest()},
                "side_effects": [{"kind": "file_bytes", "path": "probe.dat", "bytes": disk_bytes.decode("ascii")}],
                "signals": [],
            },
            {
                "thread": tid,
                "sequence": 4,
                "call": "mmap",
                "arguments": {"len": 4096, "prot": "PROT_READ|PROT_WRITE"},
                "buffers_in": {},
                "result": {"sym": "addr", "val": hex(mapped_addr)},
                "errno": None,
                "buffers_out": {},
                "side_effects": [],
                "signals": [],
            },
            {
                "thread": tid,
                "sequence": 5,
                "call": "clock_gettime",
                "arguments": {"clk": "CLOCK_MONOTONIC"},
                "buffers_in": {},
                "result": rc_clk,
                "errno": None,
                "buffers_out": {"ts_ns": {"sym": "time", "val": ts_ns}},
                "side_effects": [],
                "signals": [],
            },
            {
                "thread": tid,
                "sequence": 6,
                "call": "getrandom",
                "arguments": {"len": 8},
                "buffers_in": {},
                "result": rc_rnd,
                "errno": None,
                "buffers_out": {"bytes": {"sym": "rand", "val": rand_hex}},
                "side_effects": [],
                "signals": [],
            },
            {
                "thread": tid,
                "sequence": 7,
                "call": "pipe2",
                "arguments": {"flags": 0},
                "buffers_in": {},
                "result": rc_pipe,
                "errno": None,
                "buffers_out": {
                    "read_fd": {"sym": "fd", "val": p_rfd},
                    "write_fd": {"sym": "fd", "val": p_wfd},
                },
                "side_effects": [],
                "signals": [],
            },
            {
                "thread": tid,
                "sequence": 8,
                "call": "openat",
                "arguments": {"path": "nonexistent_probe_target", "flags": "O_RDONLY"},
                "buffers_in": {},
                "result": -1,
                "errno": missing_errno,
                "buffers_out": {},
                "side_effects": [],
                "signals": [],
            },
        ],
    }
    probe_out.write_text(json.dumps(record_payload, sort_keys=True), encoding="utf-8")
    return 0


def record_stock_linux_pair(census_path: Path = ABI_CENSUS) -> dict[str, Any]:
    """Record two independent black-box runs on stock Linux under `strace -n` (ptrace)."""
    if sys.platform != "linux":
        raise RecorderUnavailableError(f"--record-stock-linux requires stock Linux host/guest, got {sys.platform}")
    strace_bin = shutil.which("strace")
    if not strace_bin:
        raise RecorderUnavailableError("strace not found on PATH (required for ptrace syscall capture)")
    isa = platform.machine()
    if isa not in ("x86_64", "aarch64"):
        raise RecorderUnavailableError(f"unsupported Linux ISA: {isa}")

    census = _strict_json_loads(census_path.read_text(encoding="utf-8"))
    census_syscalls: dict[str, int] = census[isa]["syscalls"]

    strace_ver_proc = subprocess.run(
        [strace_bin, "--version"], capture_output=True, text=True, check=False, timeout=30
    )
    strace_version = (strace_ver_proc.stdout.splitlines() or ["unknown"])[0].strip()

    runs: list[dict[str, Any]] = []
    for run_idx, (fd_shift, mmap_shift) in enumerate(((0, 0), (2, 2))):
        if run_idx > 0:
            time.sleep(0.02)
        with tempfile.TemporaryDirectory(prefix=f"fos-lab13-rec-{run_idx}-") as td:
            td_path = Path(td)
            probe_out = td_path / "probe.json"
            strace_log = td_path / "strace.log"
            cmd = [
                strace_bin,
                "-n",
                "-f",
                "-x",
                "-s",
                "256",
                "-e",
                "trace=getpid,openat,write,fstat,mmap,clock_gettime,getrandom,pipe2",
                "-o",
                str(strace_log),
                "--",
                sys.executable,
                "-IB",
                str(Path(__file__).resolve()),
                "--_probe-child",
                str(td_path),
                str(census_path),
                str(probe_out),
                str(fd_shift),
                str(mmap_shift),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=60)
            if proc.returncode != 0 or not probe_out.is_file() or not strace_log.is_file():
                raise RuntimeError(f"probe child run {run_idx} failed rc={proc.returncode}: {proc.stderr[:400]}")
            data = _strict_json_loads(probe_out.read_text(encoding="utf-8"))
            strace_text = strace_log.read_text(encoding="utf-8", errors="replace")
            raw_events = parse_strace_events(strace_text)

            # Verify ptrace actually observed our probe's key syscalls with exact census numbers!
            observed_pairs: dict[str, set[int]] = {}
            saw_enoent = False
            for ev in raw_events:
                observed_pairs.setdefault(ev["name"], set()).add(ev["nr"])
                if ev["name"] == "openat" and "nonexistent_probe_target" in ev["args"] and ev["errno"] == "ENOENT":
                    saw_enoent = True
            required_calls = ("openat", "write", "mmap", "clock_gettime", "getrandom", "pipe2")
            ptrace_verified_numbers: dict[str, int] = {}
            for call in required_calls:
                nrs = observed_pairs.get(call, set())
                expected_nr = census_syscalls[call]
                if expected_nr not in nrs:
                    raise RuntimeError(
                        f"ptrace/strace did not observe {call} nr={expected_nr} on {isa}; saw {sorted(nrs)}"
                    )
                ptrace_verified_numbers[call] = expected_nr
            if not saw_enoent:
                raise RuntimeError("ptrace/strace did not observe expected ENOENT refusal on nonexistent_probe_target")

            data["ptrace_verified_numbers"] = ptrace_verified_numbers
            data["ptrace_event_count"] = len(raw_events)
            data["ptrace_saw_enoent_refusal"] = saw_enoent
            runs.append(data)

    # Confirm all 7 nondeterminism classes genuinely differed in raw stock Linux runs A vs B!
    raw_diff_check = {
        "pid": runs[0]["pid"] != runs[1]["pid"],
        "tid": runs[0]["tid"] != runs[1]["tid"],
        "fd": runs[0]["trace"][1]["result"]["val"] != runs[1]["trace"][1]["result"]["val"],
        "addr": runs[0]["trace"][3]["result"]["val"] != runs[1]["trace"][3]["result"]["val"],
        "time": runs[0]["trace"][4]["buffers_out"]["ts_ns"]["val"] != runs[1]["trace"][4]["buffers_out"]["ts_ns"]["val"],
        "inode_dev": (
            runs[0]["trace"][1]["buffers_out"]["stat"]["ino_dev"]["val"]
            != runs[1]["trace"][1]["buffers_out"]["stat"]["ino_dev"]["val"]
        ),
        "rand": runs[0]["trace"][5]["buffers_out"]["bytes"]["val"] != runs[1]["trace"][5]["buffers_out"]["bytes"]["val"],
    }
    if not all(raw_diff_check.values()):
        raise RuntimeError(f"stock Linux runs A/B did not differ on all 7 symbol classes: {raw_diff_check}")

    # Verify normalized equivalence right at capture time!
    norm_a = normalize_trace(runs[0]["trace"])
    norm_b = normalize_trace(runs[1]["trace"])
    if norm_a != norm_b:
        raise RuntimeError("stock Linux runs A and B diverged after normalization")

    return {
        "schema_version": 1,
        "arch": isa,
        "embedding": "Hosted",
        "source": f"probe:lab13-stock-linux-{isa}",
        "clean_room_attested": True,
        "kernel_release": platform.release(),
        "strace_version": strace_version,
        "recorder_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "raw_nondeterminism_differed": raw_diff_check,
        "sentinels": runs[0]["sentinels"],
        "run_a": {
            "ptrace_verified_numbers": runs[0]["ptrace_verified_numbers"],
            "ptrace_event_count": runs[0]["ptrace_event_count"],
            "ptrace_saw_enoent_refusal": runs[0]["ptrace_saw_enoent_refusal"],
            "trace": runs[0]["trace"],
        },
        "run_b": {
            "ptrace_verified_numbers": runs[1]["ptrace_verified_numbers"],
            "ptrace_event_count": runs[1]["ptrace_event_count"],
            "ptrace_saw_enoent_refusal": runs[1]["ptrace_saw_enoent_refusal"],
            "trace": runs[1]["trace"],
        },
    }


def verify_sentinel_observation(obs: dict[str, Any]) -> tuple[bool, str | None, dict[str, Any]]:
    """Verify a black-box caller-owned sentinel buffer observation (`fos-h1ux`, §32.7).

    A sentinel probe fills an output struct buffer with repeating `sentinel_byte`
    (e.g. `0xA5`), invokes one Linux syscall, and records the observed bytes.
    Changed offsets and stride are derived purely from black-box byte diffs!
    """
    if not isinstance(obs, dict):
        return False, "invalid_observation:expected_object", {}
    arch = obs.get("arch")
    if arch not in ("x86_64", "aarch64"):
        return False, f"unsupported_arch:{arch}", {}
    syscall = obs.get("syscall")
    if not isinstance(syscall, str) or not syscall.strip():
        return False, "invalid_syscall:expected_nonempty_string", {}
    source = obs.get("source", "")
    if not isinstance(source, str) or not any(source.startswith(p) for p in PERMITTED_PROVENANCE_PREFIXES):
        return False, f"unpermitted_clean_room_source:{source}", {}
    if obs.get("clean_room_attested") is not True:
        return False, "missing_clean_room_attestation", {}

    before_hex = obs.get("sentinel_before_hex")
    after_hex = obs.get("observed_after_hex")
    if not isinstance(before_hex, str) or not isinstance(after_hex, str):
        return False, "invalid_hex:expected_string", {}
    try:
        before = bytes.fromhex(before_hex)
        after = bytes.fromhex(after_hex)
    except ValueError as exc:
        return False, f"invalid_hex:{exc}", {}
    if len(before) == 0 or len(before) != len(after):
        return False, "buffer_length_mismatch", {}

    changed_offsets = [i for i, (b, a) in enumerate(zip(before, after)) if b != a]
    if not changed_offsets:
        return False, "no_observed_sentinel_mutation", {}

    expected_offsets = obs.get("expected_changed_offsets")
    if expected_offsets is not None and (
        not isinstance(expected_offsets, list)
        or not all(type(x) is int for x in expected_offsets)
        or changed_offsets != expected_offsets
    ):
        return False, f"offset_mismatch:expected={expected_offsets},observed={changed_offsets}", {}

    declared_stride = obs.get("stride_bytes")
    if type(declared_stride) is not int or declared_stride != len(before):
        return False, f"stride_mismatch:declared={declared_stride},actual={len(before)}", {}

    trace_digest = "sha256:" + hashlib.sha256(
        json.dumps(
            {
                "arch": arch,
                "source": source,
                "syscall": obs.get("syscall"),
                "stride": declared_stride,
                "changed_offsets": changed_offsets,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return True, None, {
        "arch": arch,
        "syscall": obs.get("syscall"),
        "stride_bytes": declared_stride,
        "changed_offsets": changed_offsets,
        "source": source,
        "trace_digest": trace_digest,
    }


COMPARE_FIELDS: tuple[tuple[str, str], ...] = (
    ("call", "CALL_MISMATCH"),
    ("errno", "REFUSAL_DIVERGENCE"),
    ("result", "RESULT_DIVERGENCE"),
    ("buffers_out", "SIDE_EFFECT_DIVERGENCE"),
    ("side_effects", "SIDE_EFFECT_DIVERGENCE"),
    ("signals", "SIGNAL_DIVERGENCE"),
    ("arguments", "ARGUMENT_DIVERGENCE"),
    ("buffers_in", "BUFFER_IN_DIVERGENCE"),
    ("thread", "THREAD_DIVERGENCE"),
)
COMPARE_FIELD_NAMES: frozenset[str] = frozenset(name for name, _ in COMPARE_FIELDS)
DOTTED_SUBFIELD_ROOTS: frozenset[str] = frozenset({"arguments", "buffers_in", "buffers_out"})


def _is_valid_divergence_field(field: Any) -> bool:
    if not isinstance(field, str) or not field:
        return False
    if field in COMPARE_FIELD_NAMES:
        return True
    root, sep, rest = field.partition(".")
    if not sep or root not in DOTTED_SUBFIELD_ROOTS:
        return False
    parts = rest.split(".")
    return all(bool(p) and p.strip() == p for p in parts)


def normalize_trace(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize allowed nondeterministic symbol classes at first appearance (`fos-c7e8`).

    CRITICAL INVARIANT: `call`, `result` (when non-symbol or error), `errno`,
    `signals`, `buffers_in`, `buffers_out`, and `side_effects` are NEVER erased!
    Only explicitly tagged values in `NORMALIZER_SYMBOL_CLASSES` are bound to
    stable first-appearance typed symbol markers `{"$sym": "<class>#<n>"}` so
    plain literal strings like `"<rand#1>"` can never spoof a normalized symbol.
    """
    if not isinstance(records, list):
        raise TypeError("trace must be a list of syscall records")
    tables: dict[str, dict[Any, str]] = {cls: {} for cls in NORMALIZER_SYMBOL_CLASSES}

    def bind(cls: str, raw: Any) -> dict[str, str]:
        tbl = tables[cls]
        key = json.dumps(raw, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if key not in tbl:
            tbl[key] = f"<{cls}#{len(tbl) + 1}>"
        return {"$sym": tbl[key]}

    def norm_val(val: Any) -> Any:
        if isinstance(val, dict):
            # Explicit typed nondeterminism wrapper: {"sym": "<class>", "val": ...}
            if set(val.keys()) == {"sym", "val"} and isinstance(val["sym"], str) and val["sym"] in tables:
                return bind(val["sym"], val["val"])
            out = {k: norm_val(v) for k, v in sorted(val.items())}
            # Escape user dicts carrying internal marker keys so raw dicts cannot spoof `$sym`.
            if "$sym" in out or "$lit" in out:
                return {"$lit": out}
            return out
        if isinstance(val, list):
            return [norm_val(x) for x in val]
        if isinstance(val, float) and not math.isfinite(val):
            raise ValueError(f"non-finite float in trace: {val!r}")
        return val

    normalized: list[dict[str, Any]] = []
    for rec in records:
        if not isinstance(rec, dict):
            raise TypeError("syscall record must be an object")
        seq = rec["sequence"]
        if type(seq) is not int or seq < 1:
            raise ValueError(f"sequence must be a positive integer, got {seq!r}")
        call = rec["call"]
        if not isinstance(call, str) or not call.strip():
            raise ValueError(f"call must be a non-empty string, got {call!r}")
        arguments = rec.get("arguments", {})
        buffers_in = rec.get("buffers_in", {})
        buffers_out = rec.get("buffers_out", {})
        side_effects = rec.get("side_effects", [])
        signals = rec.get("signals", [])
        if (
            not isinstance(arguments, dict)
            or not isinstance(buffers_in, dict)
            or not isinstance(buffers_out, dict)
            or not isinstance(side_effects, list)
            or not isinstance(signals, list)
        ):
            raise TypeError("arguments/buffers_* must be objects and side_effects/signals must be lists")
        err_val = rec.get("errno")
        if err_val is not None and (not isinstance(err_val, str) or not err_val.strip()):
            raise ValueError(f"errno must be null or a non-empty string, got {err_val!r}")
        norm_rec = {
            "thread": bind("tid", rec["thread"]),
            "sequence": seq,
            "call": call,
            "arguments": norm_val(arguments),
            "buffers_in": norm_val(buffers_in),
            "result": norm_val(rec.get("result")),
            "errno": err_val,  # NEVER normalized away!
            "buffers_out": norm_val(buffers_out),
            "side_effects": norm_val(side_effects),
            "signals": norm_val(signals),
        }
        normalized.append(norm_rec)
    return normalized


class UnknownCaseError(ValueError):
    """Raised when CLI --case names an unrecognized LAB.13 case ID."""


class RecorderUnavailableError(RuntimeError):
    """Raised when --record-stock-linux cannot start due to host OS/ISA/tool prerequisites."""


def load_divergence_registry(
    path: Path = DIVERGENCE_REGISTRY,
    abi_path: Path | None = ABI_REGISTRY,
) -> dict[tuple[str, str], dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"missing divergence registry: {path}")
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError("unsupported graft_divergences schema_version")
    abi_by_name: dict[str, dict[str, Any]] | None = None
    if abi_path is not None:
        if not abi_path.is_file():
            raise FileNotFoundError(f"missing Linux ABI registry for cross-check: {abi_path}")
        abi_raw = tomllib.loads(abi_path.read_text(encoding="utf-8"))
        abi_by_name = {row["name"]: row for row in abi_raw.get("syscalls", []) if "name" in row}
    raw_entries = data.get("divergence")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise ValueError("graft_divergences registry must contain a non-empty [[divergence]] list")
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    seen_ids: set[str] = set()
    for entry in raw_entries:
        if not isinstance(entry, dict):
            raise ValueError("malformed [[divergence]] entry")
        row_id = entry.get("id")
        if not isinstance(row_id, str) or not row_id.strip():
            raise ValueError("[[divergence]] entry missing non-empty string 'id'")
        if row_id in seen_ids:
            raise ValueError(f"duplicate divergence id {row_id!r}")
        seen_ids.add(row_id)
        decision = entry.get("decision")
        if not isinstance(decision, str) or not decision.strip():
            raise ValueError(f"{row_id}: missing non-empty string 'decision'")
        source = entry.get("source", "")
        if not isinstance(source, str) or not any(source.startswith(p) for p in PERMITTED_PROVENANCE_PREFIXES):
            raise ValueError(f"unpermitted clean-room source in {row_id}: {source}")
        call = entry.get("syscall")
        field = entry.get("field")
        if not isinstance(call, str) or not call.strip():
            raise ValueError(f"{row_id}: missing non-empty string 'syscall'")
        if not _is_valid_divergence_field(field):
            raise ValueError(f"{row_id}: unsupported divergence field {field!r}")
        if "linux_observed" not in entry or "graft_expected" not in entry:
            raise ValueError(f"{row_id}: must declare both 'linux_observed' and 'graft_expected'")
        if abi_by_name is not None:
            if call not in abi_by_name:
                raise ValueError(f"{row_id}: syscall `{call}` not present in registries/linux_abi.toml")
            abi_row = abi_by_name[call]
            if field == "errno" and abi_row.get("status") == "refused":
                if abi_row.get("refusal_errno") != entry.get("graft_expected"):
                    raise ValueError(
                        f"{row_id}: graft_expected={entry.get('graft_expected')} "
                        f"disagrees with linux_abi.toml refusal_errno={abi_row.get('refusal_errno')}"
                    )
        key = (call, field)
        if key in rows:
            raise ValueError(f"duplicate divergence registration for {key!r}")
        rows[key] = entry
    return rows


def _strict_json_loads(raw: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON: {exc}") from exc
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded") from exc


def load_captured_linux_traces(path: Path = LINUX_TRACES) -> dict[str, Any]:
    """Load the committed dual-arch stock Linux black-box captures (`fos-h1ux`)."""
    if not path.is_file():
        raise FileNotFoundError(f"missing stock Linux trace capture fixture: {path}")
    return _strict_json_loads(path.read_text(encoding="utf-8"))


def _exact_equal(lhs: Any, rhs: Any) -> bool:
    """Type-preserving equality (distinguishes bool from int and int from float)."""
    try:
        return json.dumps(lhs, sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
            rhs, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
    except (TypeError, ValueError, RecursionError):
        return False


def compare_traces(
    reference_trace: list[dict[str, Any]],
    candidate_trace: list[dict[str, Any]],
    registry: dict[tuple[str, str], dict[str, Any]],
) -> dict[str, Any]:
    """Compare normalized reference Linux trace vs candidate trace (`fos-c7e8`, `fos-qcvc`)."""
    if not isinstance(reference_trace, list) or not isinstance(candidate_trace, list):
        return {
            "verdict": "failed",
            "reason_code": "MALFORMED_TRACE",
            "first_divergent_syscall": {"index": 0, "detail": "trace must be a list of syscall records"},
            "registered_divergences": [],
        }
    if not reference_trace or not candidate_trace:
        return {
            "verdict": "failed",
            "reason_code": "EMPTY_TRACE",
            "first_divergent_syscall": {"index": 0, "detail": "reference and candidate traces must be non-empty"},
            "registered_divergences": [],
            "syscalls_compared": 0,
        }
    try:
        norm_ref = normalize_trace(reference_trace)
        norm_cand = normalize_trace(candidate_trace)
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        return {
            "verdict": "failed",
            "reason_code": "MALFORMED_TRACE",
            "first_divergent_syscall": {"index": 0, "detail": f"malformed syscall record: {exc}"},
            "registered_divergences": [],
        }
    registered_hits: list[dict[str, Any]] = []

    if len(norm_ref) != len(norm_cand):
        return {
            "verdict": "failed",
            "reason_code": "TRACE_LENGTH_MISMATCH",
            "first_divergent_syscall": {
                "index": min(len(norm_ref), len(norm_cand)),
                "expected_len": len(norm_ref),
                "observed_len": len(norm_cand),
            },
            "registered_divergences": registered_hits,
            "retained_reference": norm_ref,
            "retained_candidate": norm_cand,
        }

    for idx, (r_rec, c_rec) in enumerate(zip(norm_ref, norm_cand)):
        if r_rec["sequence"] != c_rec["sequence"]:
            return {
                "verdict": "failed",
                "reason_code": "SEQUENCE_DIVERGENCE",
                "first_divergent_syscall": {
                    "index": idx,
                    "sequence": r_rec["sequence"],
                    "syscall": r_rec["call"],
                    "field": "sequence",
                    "expected": r_rec["sequence"],
                    "observed": c_rec["sequence"],
                    "return_values_equal": _exact_equal(r_rec["result"], c_rec["result"]),
                },
                "registered_divergences": registered_hits,
                "retained_reference": norm_ref[: idx + 1],
                "retained_candidate": norm_cand[: idx + 1],
            }
        for field, code in COMPARE_FIELDS:
            if _exact_equal(r_rec[field], c_rec[field]):
                continue
            reg = registry.get((r_rec["call"], field))
            if (
                reg is not None
                and _exact_equal(reg.get("linux_observed"), r_rec[field])
                and _exact_equal(reg.get("graft_expected"), c_rec[field])
            ):
                registered_hits.append({
                    "id": reg["id"],
                    "index": idx,
                    "sequence": r_rec["sequence"],
                    "syscall": r_rec["call"],
                    "field": field,
                    "decision": reg["decision"],
                })
                continue
            # Also support dotted subfield registrations (e.g. `buffers_out.sysname`) when every
            # differing key of a dict field is explicitly registered and keys match identically.
            if (
                field in DOTTED_SUBFIELD_ROOTS
                and isinstance(r_rec[field], dict)
                and isinstance(c_rec[field], dict)
                and set(r_rec[field].keys()) == set(c_rec[field].keys())
            ):
                sub_hits: list[dict[str, Any]] = []
                all_sub_registered = True
                for sub_k in sorted(r_rec[field].keys()):
                    if _exact_equal(r_rec[field][sub_k], c_rec[field][sub_k]):
                        continue
                    sub_field = f"{field}.{sub_k}"
                    sub_reg = registry.get((r_rec["call"], sub_field))
                    if (
                        sub_reg is not None
                        and _exact_equal(sub_reg.get("linux_observed"), r_rec[field][sub_k])
                        and _exact_equal(sub_reg.get("graft_expected"), c_rec[field][sub_k])
                    ):
                        sub_hits.append({
                            "id": sub_reg["id"],
                            "index": idx,
                            "sequence": r_rec["sequence"],
                            "syscall": r_rec["call"],
                            "field": sub_field,
                            "decision": sub_reg["decision"],
                        })
                    else:
                        all_sub_registered = False
                        break
                if all_sub_registered and sub_hits:
                    registered_hits.extend(sub_hits)
                    continue
            return {
                "verdict": "failed",
                "reason_code": code,
                "first_divergent_syscall": {
                    "index": idx,
                    "sequence": r_rec["sequence"],
                    "syscall": r_rec["call"],
                    "field": field,
                    "expected": r_rec[field],
                    "observed": c_rec[field],
                    "return_values_equal": _exact_equal(r_rec["result"], c_rec["result"]),
                },
                "registered_divergences": registered_hits,
                "retained_reference": norm_ref[: idx + 1],
                "retained_candidate": norm_cand[: idx + 1],
            }

    return {
        "verdict": "registered_divergence" if registered_hits else "passed",
        "reason_code": "REGISTERED_DIVERGENCE_ONLY" if registered_hits else "TRACES_EQUIVALENT",
        "first_divergent_syscall": None,
        "syscalls_compared": len(norm_ref),
        "registered_divergences": registered_hits,
    }


def sample_pair_all_7_classes(arch: str = "x86_64") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return the REAL stock Linux `6.12.121` two-run trace pair exercising all 7 symbol classes."""
    captured = load_captured_linux_traces()
    entry = captured[arch]
    return json.loads(json.dumps(entry["run_a"]["trace"])), json.loads(json.dumps(entry["run_b"]["trace"]))


def run_frozen_case(case_id: str) -> dict[str, Any]:
    registry = load_divergence_registry()
    captured = load_captured_linux_traces()

    if case_id == "fos-h1ux-sentinel-observations-x86_64-and-aarch64-verified":
        # Verify REAL stock Linux 6.12.121 captured dual-sentinel records (`clock_gettime` + `pipe2`)
        # on BOTH x86_64 and aarch64, AND cross-check against linux_abi_layouts.json (packed 12B x86_64
        # vs 16B aarch64 epoll_event), linux_abi_observations.json, and linux_abi_census.json!
        abi_obs = _strict_json_loads(ABI_OBSERVATIONS.read_text(encoding="utf-8"))
        abi_lay = _strict_json_loads(ABI_LAYOUTS.read_text(encoding="utf-8"))
        abi_cen = _strict_json_loads(ABI_CENSUS.read_text(encoding="utf-8"))

        required_ptrace_calls = ("openat", "write", "mmap", "clock_gettime", "getrandom", "pipe2")
        verified_by_arch: dict[str, list[dict[str, Any]]] = {}
        errors: list[str] = []
        for arch in ("x86_64", "aarch64"):
            arch_cap = captured[arch]
            sentinels = arch_cap.get("sentinels", [])
            if not isinstance(sentinels, list) or len(sentinels) != 2:
                errors.append(f"{arch}: expected 2 sentinel records, got {len(sentinels) if isinstance(sentinels, list) else type(sentinels).__name__}")
                sentinels = []
            verified_by_arch[arch] = []
            for s in sentinels:
                ok, err, meta = verify_sentinel_observation(s)
                if not ok:
                    errors.append(f"{arch}:{s.get('syscall') if isinstance(s, dict) else '?'}:{err}")
                else:
                    # Confirm syscall number matches committed census (strict int; reject bool)!
                    cen_nr = abi_cen[arch]["syscalls"].get(s["syscall"])
                    if type(s.get("syscall_nr")) is not int or type(cen_nr) is not int or s.get("syscall_nr") != cen_nr:
                        errors.append(f"{arch}:{s['syscall']}:nr {s.get('syscall_nr')!r} != census {cen_nr!r}")
                    verified_by_arch[arch].append(meta)
            # Confirm ptrace observed all probe syscalls with exact census numbers + ENOENT!
            for run_key in ("run_a", "run_b"):
                run_obj = arch_cap[run_key]
                if run_obj.get("ptrace_saw_enoent_refusal") is not True:
                    errors.append(f"{arch}:{run_key}:missing ptrace ENOENT observation")
                pv = run_obj.get("ptrace_verified_numbers")
                if not isinstance(pv, dict):
                    errors.append(f"{arch}:{run_key}:missing ptrace_verified_numbers dict")
                else:
                    for req_call in required_ptrace_calls:
                        if req_call not in pv:
                            errors.append(f"{arch}:{run_key}:missing required ptrace call {req_call}")
                    for cname, cnr in pv.items():
                        cen_nr = abi_cen[arch]["syscalls"].get(cname)
                        if type(cnr) is not int or type(cen_nr) is not int or cen_nr != cnr:
                            errors.append(f"{arch}:{run_key}:{cname} nr mismatch vs census")

        # Cross-check committed layout sentinel strides: epoll_event packed 12B x86_64 vs 16B aarch64!
        x86_epoll_size = abi_lay["x86_64"]["layouts"]["epoll_event"]["stride"]
        arm_epoll_size = abi_lay["aarch64"]["layouts"]["epoll_event"]["stride"]
        if (
            type(x86_epoll_size) is not int
            or type(arm_epoll_size) is not int
            or x86_epoll_size != 12
            or arm_epoll_size != 16
        ):
            errors.append(f"epoll_event stride check failed: x86_64={x86_epoll_size!r} aarch64={arm_epoll_size!r}")

        abi_ok = (
            len(abi_obs["x86_64"].get("events", [])) >= 20
            and len(abi_obs["aarch64"].get("events", [])) >= 20
            and len(abi_cen["x86_64"]["syscalls"]) == 379
            and len(abi_cen["aarch64"]["syscalls"]) == 322
        )
        matched = not errors and abi_ok
        return {
            "case": case_id,
            "unit": "fos-h1ux",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "expected_verdict": "verified/4-stock-linux-sentinels+epoll-12-vs-16",
            "x86_64": verified_by_arch.get("x86_64", []),
            "aarch64": verified_by_arch.get("aarch64", []),
            "epoll_event_strides": {"x86_64": x86_epoll_size, "aarch64": arm_epoll_size},
            "errors": errors,
        }

    if case_id == "fos-h1ux-unpermitted-source-and-stride-mismatch-rejected":
        bad_src = {
            "arch": "x86_64",
            "syscall": "stat",
            "source": "linux/arch/x86/include/uapi/asm/stat.h",
            "clean_room_attested": True,
            "stride_bytes": 16,
            "sentinel_before_hex": "a5" * 16,
            "observed_after_hex": "00" * 16,
        }
        bad_stride = {
            "arch": "aarch64",
            "syscall": "stat",
            "source": "probe:lab13-stock-linux-aarch64",
            "clean_room_attested": True,
            "stride_bytes": 32,  # does not match 16-byte buffer!
            "sentinel_before_hex": "a5" * 16,
            "observed_after_hex": "00" * 16,
        }
        bad_offset = dict(captured["x86_64"]["sentinels"][1])
        bad_offset["expected_changed_offsets"] = list(range(12))  # pipe2 only mutates bytes 0..8!
        ok1, err1, _ = verify_sentinel_observation(bad_src)
        ok2, err2, _ = verify_sentinel_observation(bad_stride)
        ok3, err3, _ = verify_sentinel_observation(bad_offset)
        matched = (
            not ok1
            and (err1 or "").startswith("unpermitted_clean_room_source")
            and not ok2
            and (err2 or "").startswith("stride_mismatch")
            and not ok3
            and (err3 or "").startswith("offset_mismatch")
        )
        return {
            "case": case_id,
            "unit": "fos-h1ux",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "expected_verdict": "rejected/unpermitted_source+stride+offset",
            "errors": [err1, err2, err3],
        }

    if case_id == "fos-c7e8-all-7-nondeterminism-classes-normalized-equivalently":
        # Verify BOTH x86_64 and aarch64 real two-run stock Linux 6.12.121 captures:
        # raw runs genuinely differ across all 7 symbol classes, yet normalize identically!
        arch_reports: dict[str, Any] = {}
        all_ok = True
        for arch in ("x86_64", "aarch64"):
            ref, cand = sample_pair_all_7_classes(arch)
            raw_differed = ref != cand and all(captured[arch]["raw_nondeterminism_differed"].values())
            rep = compare_traces(ref, cand, registry)
            norm_ref = normalize_trace(ref)
            serialized = json.dumps(norm_ref)
            classes_bound = {cls: f"<{cls}#1>" in serialized for cls in NORMALIZER_SYMBOL_CLASSES}
            arch_ok = raw_differed and rep["verdict"] == "passed" and all(classes_bound.values())
            if not arch_ok:
                all_ok = False
            arch_reports[arch] = {
                "raw_differed": raw_differed,
                "verdict": rep["verdict"],
                "syscalls_compared": rep.get("syscalls_compared"),
                "symbol_classes_bound": classes_bound,
            }
        return {
            "case": case_id,
            "unit": "fos-c7e8",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": all_ok,
            "expected_verdict": "passed/TRACES_EQUIVALENT(x86_64+aarch64)",
            "symbol_classes_bound": arch_reports["x86_64"]["symbol_classes_bound"],
            "report": arch_reports,
        }

    if case_id == "fos-c7e8-refusal-change-preserved-while-normalizing-nondeterminism":
        ref, cand = sample_pair_all_7_classes("x86_64")
        # Mutate ONLY the refusal errno on syscall #8 (`openat` nonexistent) from ENOENT -> EACCES!
        cand[7]["errno"] = "EACCES"
        rep = compare_traces(ref, cand, registry)
        div = rep.get("first_divergent_syscall") or {}
        matched = (
            rep["verdict"] == "failed"
            and rep["reason_code"] == "REFUSAL_DIVERGENCE"
            and div.get("sequence") == 8
            and div.get("syscall") == "openat"
            and div.get("expected") == "ENOENT"
            and div.get("observed") == "EACCES"
        )
        return {
            "case": case_id,
            "unit": "fos-c7e8",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "expected_verdict": "failed/REFUSAL_DIVERGENCE",
            "report": rep,
        }

    if case_id == "fos-qcvc-side-effect-divergence-caught-with-identical-return-value":
        ref, cand = sample_pair_all_7_classes("aarch64")
        # Keep return value `result == 5` IDENTICAL on syscall #3 (`write`),
        # but alter observable file side effect (`hello` -> `hell0`)!
        cand[2]["side_effects"] = [{"kind": "file_bytes", "path": "probe.dat", "bytes": "hell0"}]
        rep = compare_traces(ref, cand, registry)
        div = rep.get("first_divergent_syscall") or {}
        matched = (
            rep["verdict"] == "failed"
            and rep["reason_code"] == "SIDE_EFFECT_DIVERGENCE"
            and div.get("sequence") == 3
            and div.get("syscall") == "write"
            and div.get("return_values_equal") is True
            and len(rep.get("retained_candidate", [])) == 3
        )
        return {
            "case": case_id,
            "unit": "fos-qcvc",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "expected_verdict": "failed/SIDE_EFFECT_DIVERGENCE",
            "report": rep,
        }

    if case_id == "fos-qcvc-registered-divergence-distinguished-from-defect":
        ref = [{
            "thread": 1,
            "sequence": 1,
            "call": "kexec_load",
            "arguments": {},
            "buffers_in": {},
            "result": -1,
            "errno": "EPERM",
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        }]
        cand = [{
            "thread": 2,
            "sequence": 1,
            "call": "kexec_load",
            "arguments": {},
            "buffers_in": {},
            "result": -1,
            "errno": "ENOSYS",
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        }]
        rep = compare_traces(ref, cand, registry)
        hits = rep.get("registered_divergences", [])
        # Also confirm an UNREGISTERED refusal (`EINVAL`) on `kexec_load` STILL fails as defect!
        cand_unreg = [dict(cand[0], errno="EINVAL")]
        rep_unreg = compare_traces(ref, cand_unreg, registry)
        matched = (
            rep["verdict"] == "registered_divergence"
            and len(hits) == 1
            and hits[0]["id"] == "DIV-002"
            and rep_unreg["verdict"] == "failed"
            and rep_unreg["reason_code"] == "REFUSAL_DIVERGENCE"
        )
        return {
            "case": case_id,
            "unit": "fos-qcvc",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "expected_verdict": "registered_divergence/DIV-002+unregistered_rejected",
            "report": {"registered": rep, "unregistered": rep_unreg},
        }

    raise UnknownCaseError(f"unknown LAB.13 frozen case `{case_id}`")


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.13 G1 readiness trace-differential oracle")
    parser.add_argument("--case", help="Frozen LAB.13 case ID to execute")
    parser.add_argument(
        "--record-stock-linux",
        action="store_true",
        help="Capture real black-box two-run syscall + dual-sentinel trace on stock Linux via strace",
    )
    parser.add_argument("--out", type=Path, default=None, help="Output JSON path for --record-stock-linux")
    parser.add_argument("--compare", nargs=2, metavar=("REF_JSON", "CAND_JSON"), help="Compare two trace JSON files")
    parser.add_argument("--_probe-child", nargs=5, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args._probe_child:
        work_dir, census_p, probe_out, fd_s, mmap_s = args._probe_child
        census = _strict_json_loads(Path(census_p).read_text(encoding="utf-8"))
        isa = platform.machine()
        return _run_blackbox_probe_child(
            work_dir=Path(work_dir),
            census_syscalls=census[isa]["syscalls"],
            probe_out=Path(probe_out),
            extra_fd_shift=int(fd_s),
            extra_mmap_shift=int(mmap_s),
        )

    if args.record_stock_linux:
        try:
            payload = record_stock_linux_pair()
        except (RecorderUnavailableError, FileNotFoundError) as exc:
            print(json.dumps({"verdict": "did_not_run", "reason": str(exc)}, sort_keys=True))
            return 2
        except (RuntimeError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            print(
                json.dumps(
                    {"verdict": "failed", "reason_code": "RECORDER_VERIFICATION_FAILED", "reason": str(exc)},
                    sort_keys=True,
                )
            )
            return 1
        text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        if args.out is not None:
            args.out.write_text(text, encoding="utf-8")
        else:
            print(json.dumps(payload, sort_keys=True))
        return 0

    if args.compare:
        try:
            reg = load_divergence_registry()
            ref_t = _strict_json_loads(Path(args.compare[0]).read_text(encoding="utf-8"))
            cand_t = _strict_json_loads(Path(args.compare[1]).read_text(encoding="utf-8"))
        except (FileNotFoundError, OSError) as exc:
            print(json.dumps({"verdict": "did_not_run", "reason": str(exc)}, sort_keys=True))
            return 2
        except (ValueError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
            print(
                json.dumps(
                    {
                        "verdict": "failed",
                        "reason_code": "REGISTRY_OR_INPUT_INVALID",
                        "reason": str(exc),
                    },
                    sort_keys=True,
                )
            )
            return 1
        rep = compare_traces(ref_t, cand_t, reg)
        print(json.dumps(rep, sort_keys=True))
        return 0 if rep["verdict"] in ("passed", "registered_divergence") else 1

    if args.case:
        try:
            out = run_frozen_case(args.case)
        except (UnknownCaseError, FileNotFoundError, OSError) as exc:
            print(json.dumps({"verdict": "did_not_run", "reason": str(exc)}, sort_keys=True))
            return 2
        except (ValueError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
            print(
                json.dumps(
                    {
                        "verdict": "failed",
                        "reason_code": "REGISTRY_OR_INPUT_INVALID",
                        "reason": str(exc),
                    },
                    sort_keys=True,
                )
            )
            return 1
        print(json.dumps(out, sort_keys=True))
        return 0 if out["matched"] else 1

    print(
        json.dumps(
            {
                "verdict": "did_not_run",
                "reason": "specify --case <id>, --record-stock-linux, or --compare REF CAND",
            },
            sort_keys=True,
        )
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
