"""Observe the full per-ISA Linux syscall number census on this ISA without reading kernel sources.

Clean-room probe (AGENTS.md, plan §32.7, §14.4). Reads zero kernel source, zero UAPI headers,
and states no expected numbers. Uses `strace -n` baseline tracing plus fault-injected scanning
(`-e inject=!read,write,exit_group:error=ENOSYS`) across `0..SCAN_LIMIT` so zero kernel handlers
execute during the scan, then confirms unassigned tail numbers return `ENOSYS` directly on the
running kernel.

The output keeps only `source`, `isa`, `embedding`, `observer_sha256`, `scan_limit`, and the
ordered `{name: nr}` table — never paths, descriptors, addresses, hostnames, or process IDs.
Run as root on Linux with `strace`: `python3 -IB scripts/probe_linux_census.py`.
Exit 0 with one JSON observation, 1 when a self-check fails, and 2 when the host cannot run it.
"""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ARCHES = ("x86_64", "aarch64")
SCAN_LIMIT = 512
IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]*$")
UNASSIGNED_TAIL_PROBES = (SCAN_LIMIT - 2, SCAN_LIMIT - 1, 1 << 20)


class ProbeError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise ProbeError(reason)


def libc():
    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    return lib


def parse_scan_log(text, baseline):
    """Extract `{name: nr}` from a fault-injected strace log plus baseline `{read,write,exit_group}`."""
    require({"read", "write", "exit_group"} <= set(baseline), "missing_baseline")
    found = {}
    seen_nrs = set()
    for line in text.splitlines():
        m = re.match(r"^\[\s*(\d+)\]\s+([A-Za-z0-9_]+)\(.*\(INJECTED\)", line)
        if not m:
            continue
        nr = int(m[1])
        name = m[2]
        if name.startswith("syscall_"):
            continue
        require(0 <= nr < SCAN_LIMIT, "nr_out_of_range")
        require(IDENT_RE.fullmatch(name) is not None, f"invalid_name_{name}")
        if name in found:
            require(found[name] == nr, f"duplicate_name_{name}")
        else:
            require(nr not in seen_nrs, f"duplicate_nr_{nr}")
            found[name] = nr
            seen_nrs.add(nr)
    for name, nr in baseline.items():
        require(0 <= nr < SCAN_LIMIT, "baseline_out_of_range")
        if name in found:
            require(found[name] == nr, f"baseline_mismatch_{name}")
        else:
            require(nr not in seen_nrs, f"baseline_collision_{nr}")
            found[name] = nr
            seen_nrs.add(nr)
    require(len(found) >= 250, "census_too_small")
    # Return ordered by syscall number for deterministic, auditable JSON.
    return dict(sorted(found.items(), key=lambda kv: kv[1]))


def scan_syscall_census(lib):
    """Discover every assigned syscall number in `0..SCAN_LIMIT` on this ISA."""
    p0 = subprocess.run(
        [
            "strace", "-n", "-qq", "-e", "trace=read,write,exit_group",
            sys.executable, "-ISB", "-c",
            "import os; r, w = os.pipe(); os.write(w, b'X'); os.read(r, 1); os._exit(0)",
        ],
        cwd="/",
        env={"PATH": os.defpath, "LC_ALL": "C"},
        capture_output=True,
        text=True,
        timeout=30,
    )
    baseline = {}
    for line in p0.stderr.splitlines():
        m = re.match(r"^\[\s*(\d+)\]\s+(\w+)\(", line)
        if m:
            baseline[m[2]] = int(m[1])
    require({"read", "write", "exit_group"} <= set(baseline), "baseline_trace_failed")

    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "census.log")
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(r1)
                os.close(w2)
                os.write(w1, b"R")
                os.read(r2, 1)
                skip = {baseline["read"], baseline["write"], baseline["exit_group"]}
                for nr in range(SCAN_LIMIT):
                    if nr not in skip:
                        lib.syscall(
                            ctypes.c_long(nr),
                            ctypes.c_long(-1),
                            ctypes.c_long(-1),
                            ctypes.c_long(-1),
                            ctypes.c_long(-1),
                            ctypes.c_long(-1),
                            ctypes.c_long(-1),
                        )
                os._exit(0)
            except BaseException:  # noqa: BLE001
                os._exit(99)
        os.close(w1)
        os.close(r2)
        require(os.read(r1, 1) == b"R", "scan_sync")
        st = subprocess.Popen(
            [
                "strace", "-p", str(pid), "-n", "-o", log, "-e", "trace=all",
                "-e", "inject=!read,write,exit_group:error=ENOSYS",
            ],
            cwd="/",
            env={"PATH": os.defpath, "LC_ALL": "C"},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        attached = st.stderr.readline()
        require("attached" in attached, "scan_attach")
        os.write(w2, b"G")
        _, status = os.waitpid(pid, 0)
        st.wait(timeout=30)
        os.close(r1)
        os.close(w2)
        require(os.waitstatus_to_exitcode(status) == 0, "scan_child_failed")
        text = Path(log).read_text(encoding="ascii", errors="replace")

    table = parse_scan_log(text, baseline)
    # Behavioral tail witness: confirm unassigned numbers above the highest observed syscall
    # return ENOSYS directly on the running kernel (outside strace injection).
    max_nr = max(table.values())
    require(max_nr < SCAN_LIMIT - 2, "scan_limit_exhausted")
    for hole in UNASSIGNED_TAIL_PROBES:
        ctypes.set_errno(0)
        rc = lib.syscall(ctypes.c_long(hole))
        require(rc == -1 and ctypes.get_errno() == errno.ENOSYS, f"tail_not_enosys_{hole}")
    return table


def observe():
    isa = os.uname().machine
    if (
        sys.platform != "linux"
        or isa not in ARCHES
        or sys.maxsize != 2**63 - 1
        or os.geteuid() != 0
        or not shutil.which("strace")
    ):
        raise OSError("unsupported observer")
    lib = libc()
    syscalls = scan_syscall_census(lib)
    return dict(
        source=f"probe:census-v1-{isa}",
        isa=isa,
        embedding="Hosted",
        observer_sha256=hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest(),
        scan_limit=SCAN_LIMIT,
        syscalls=syscalls,
    )


def main():
    if sys.argv[1:]:
        return 2
    try:
        observation = observe()
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable")))
        return 2
    except ProbeError as error:
        print(json.dumps(dict(status="failed", reason=str(error))))
        return 1
    print(json.dumps(observation, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
