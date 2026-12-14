"""Observe Linux syscall numbers on this ISA without consulting an ABI table."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


# Freeze the workload independently of both the registry and the generator.
STEPS = (
    "getpid", "getppid", "getuid", "getgid", "geteuid", "getegid", "uname", "getcwd",
    "memfd_create", "write", "pwrite64", "pread64", "lseek", "read", "ftruncate",
    "fsync", "fdatasync", "openat", "read", "close", "close", "pipe2",
    "writev", "readv", "close", "close",
)
CALLS = tuple(dict.fromkeys(STEPS))
ARCHES = ("x86_64", "aarch64")
TRACE = re.compile(r"^\[\s*(\d+)\]\s+(\w+)\(.*\)\s+=\s+(\d+)$")


def exercise():
    """Run only as the isolated child. A failed assertion invalidates all events."""
    if not __debug__:
        raise RuntimeError("checks disabled")
    os.write(1, b"GFT_BEGIN")
    assert os.getpid() > 0 and os.getppid() > 0
    assert min(os.getuid(), os.getgid(), os.geteuid(), os.getegid()) >= 0
    assert os.uname().sysname == "Linux" and os.getcwd().startswith("/")
    fd = os.memfd_create("graft")
    try:
        assert os.write(fd, b"a") == 1
        assert os.pwrite(fd, b"b", 1) == 1
        assert os.pread(fd, 2, 0) == b"ab"
        assert os.lseek(fd, 0, os.SEEK_SET) == 0
        assert os.read(fd, 2) == b"ab"
        os.ftruncate(fd, 1)
        os.fsync(fd)
        os.fdatasync(fd)
        # Explicit dir_fd selects the *at interface even on legacy ABIs.
        other = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY, dir_fd=fd)
        try:
            assert os.read(other, 2) == b"a"
        finally:
            os.close(other)
    finally:
        os.close(fd)
    r, w = os.pipe2(os.O_CLOEXEC)
    try:
        assert os.writev(w, [b"x", b"y"]) == 2
        buf = bytearray(2)
        assert os.readv(r, [buf]) == 2 and buf == b"xy"
    finally:
        os.close(r)
        os.close(w)
    os.write(1, b"GFT_END")


def numbers(events):
    if not isinstance(events, list) or len(events) != len(STEPS):
        raise ValueError("incomplete_trace")
    mapping = {}
    for step, (name, event) in enumerate(zip(STEPS, events, strict=True), 1):
        if (not isinstance(event, list) or len(event) != 2 or event[0] != name
                or type(event[1]) is not int or not 0 <= event[1] < 2**64
                or mapping.setdefault(name, event[1]) != event[1]):
            raise ValueError(f"invalid_step_{step}")
    if len(set(mapping.values())) != len(CALLS):
        raise ValueError("number_collision")
    return mapping


def parse_trace(output):
    # Never print a raw line, including on a parse error.
    lines = output.splitlines()
    start, end = [], []
    for i, line in enumerate(lines):
        if 'write(1, "GFT_BEGIN", 9)' in line:
            start.append(i)
        if 'write(1, "GFT_END", 7)' in line:
            end.append(i)
    if len(start) != 1 or len(end) != 1 or start[0] >= end[0]:
        raise ValueError("invalid_markers")
    events = []
    for step, line in enumerate(lines[start[0]:end[0] + 1]):
        match = TRACE.fullmatch(line)
        if not match:
            raise ValueError(f"unsuccessful_step_{step}")
        events.append([match[2], int(match[1])])
    result = events[1:-1]
    mapping = numbers(result)
    if events[0] != events[-1] or events[0] != ["write", mapping["write"]]:
        raise ValueError("marker_number_mismatch")
    return result


def observe():
    isa = os.uname().machine
    if (sys.platform != "linux" or isa not in ARCHES or sys.maxsize != 2**63 - 1
            or not hasattr(os, "memfd_create") or not shutil.which("strace")):
        raise OSError("unsupported observer")
    script = Path(__file__).resolve()
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-s", "16", "-e", "trace=" + ",".join(CALLS),
         sys.executable, "-ISB", str(script), "--child"],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, timeout=30,
    )
    if proc.returncode and b"GFT_BEGIN" not in proc.stdout:
        raise OSError("tracing unavailable")
    if proc.returncode or proc.stdout != b"GFT_BEGINGFT_END":
        raise ValueError("workload_failed")
    events = parse_trace(proc.stderr.decode("ascii", errors="replace"))
    return dict(source=f"probe:graft-v1-{isa}", isa=isa, embedding="Hosted",
                observer_sha256=hashlib.sha256(script.read_bytes()).hexdigest(),
                events=events)


def main():
    if sys.argv[1:] == ["--child"]:
        exercise()
        return 0
    if sys.argv[1:]:
        return 2
    try:
        observation = observe()
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=len(CALLS), observed=0)))
        return 2
    except ValueError as error:
        print(json.dumps(dict(status="failed", expected=len(CALLS), reason=str(error))))
        return 1
    print(json.dumps(observation, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
