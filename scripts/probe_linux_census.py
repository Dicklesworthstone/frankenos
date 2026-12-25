"""Observe the full per-ISA Linux syscall number census on this ISA without reading kernel sources.

Clean-room probe (AGENTS.md, plan §32.7, §14.4). Reads zero kernel source, zero UAPI headers,
and states no expected syscall numbers. First trace synchronization and exit. Then scan
`0..SCAN_LIMIT` in a child whose seccomp filter denies every candidate, even if the tracer
misses one. Require a matching injected error for every assigned name and an independent
filter denial for every unnamed hole. Only after a full scan, check the unassigned tail
directly on the reference kernel.

The output keeps only `source`, `isa`, `embedding`, `observer_sha256`, `scan_limit`, and the
ordered `{name: nr}` table — never paths, descriptors, addresses, hostnames, or process IDs.
Run as root in a disposable Linux guest with `strace`: `python3 -IB scripts/probe_linux_census.py`.
Exit 0 with one JSON observation, 1 when a self-check fails, and 2 when the host cannot run it.
"""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys


ARCHES = ("x86_64", "aarch64")
SCAN_LIMIT = 512
EXPECTED_COUNTS = {"x86_64": 379, "aarch64": 322}
TRACE_ENV = {"PATH": os.defpath, "LC_ALL": "C"}
TIMEOUT = 30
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


def checked_baseline(baseline):
    require(set(baseline) == {"read", "write", "exit_group"}, "missing_baseline")
    skip = set(baseline.values())
    require(len(skip) == 3 and all(type(n) is int and 0 <= n < SCAN_LIMIT for n in skip),
            "invalid_baseline")
    return [i for i in range(SCAN_LIMIT) if i not in skip]


def parse_scan_log(text, baseline, replies):
    """Require the child's error and an ordered, complete trace for the same number."""
    candidates = checked_baseline(baseline)
    require(len(replies) == len(candidates), "reply_count")
    found = dict(baseline)
    seen = set()
    for line in text.splitlines():
        m = re.fullmatch(r"\[\s*(\d+)\]\s+(\w+)\(.*\)\s+=\s+(.*)", line)
        if not m:
            require(re.fullmatch(r"\[\s*\d+\]\s+\+\+\+ exited with 0 \+\+\+", line), "scan_trace")
            continue
        nr, name, outcome = int(m[1]), m[2], m[3]
        if baseline.get(name) == nr:
            continue
        require(0 <= nr < SCAN_LIMIT, "nr_out_of_range")
        require(nr not in seen, f"duplicate_nr_{nr}")
        pos = len(seen)
        require(pos < len(candidates) and nr == candidates[pos], f"scan_order_{nr}")
        seen.add(nr)
        if name.startswith("syscall_"):
            require(name == f"syscall_{nr:#x}", f"wrong_hole_{nr}")
            require(re.fullmatch(r"-1 EPERM \(Operation not permitted\)", outcome),
                    f"unguarded_hole_{nr}")
            expected = errno.EPERM
        else:
            require(re.fullmatch(r"-1 ENOSYS \(Function not implemented\) \(INJECTED\)", outcome),
                    f"not_injected_{nr}")
            require(IDENT_RE.fullmatch(name), f"invalid_name_{name}")
            require(name not in found, f"duplicate_name_{name}")
            found[name] = nr
            expected = errno.ENOSYS
        require(replies[pos] == expected, f"reply_mismatch_{nr}")
    require(len(seen) == len(candidates), "incomplete_scan")
    require(len(found) >= 250, "census_too_small")
    return dict(sorted(found.items(), key=lambda kv: kv[1]))


def trace(tracer, calls, code, *options):
    proc = subprocess.run(
        [tracer, "-n", "-qq", "-e", "trace=" + calls, *options, sys.executable, "-ISB", "-c", code],
        cwd="/", env=TRACE_ENV, capture_output=True, text=True, timeout=TIMEOUT,
    )
    require(proc.returncode == 0, "scan_baseline_failed")
    return proc.stderr.splitlines()


def synchronization_calls(tracer):
    # Reject an older decoder before forking a scanner. Ask strace to recognize
    # these names without invoking either of them in the baseline process.
    names = "removexattrat,uretprobe" if os.uname().machine == "x86_64" else "removexattrat"
    baseline = {}
    for line in trace(tracer, "read,write,exit_group",
                      "import os; r, w = os.pipe(); os.write(w, b'X'); os.read(r, 1); os._exit(0)",
                      "-e", f"inject={names}:error=ENOSYS"):
        m = re.match(r"^\[\s*(\d+)\]\s+(\w+)\(", line)
        require(m and baseline.setdefault(m[2], int(m[1])) == int(m[1]), "scan_baseline")
    checked_baseline(baseline)
    return baseline


def filter_options(tracer):
    """Learn the guard controls by symbolic decode of an injected libc prctl, never a guessed syscall."""
    def options(pairs):
        lines = trace(tracer, "prctl",
                      "import ctypes\nlib = ctypes.CDLL(None)\ninvalid = ctypes.c_long(-1)\n"
                      f"for option, arg in {pairs}:\n"
                      "    lib.prctl(option, ctypes.c_long(arg), invalid, invalid, invalid)\n",
                      "-e", "inject=prctl:error=ENOSYS")
        require(len(lines) == len(pairs)
                and all("prctl(" in line and "ENOSYS" in line and line.endswith("(INJECTED)")
                        for line in lines), "filter_options")
        return lines

    def unique(lines, pattern):
        matches = [i for i, line in enumerate(lines) if pattern in line]
        require(len(matches) == 1, "filter_option_missing")
        return matches[0]

    rows = options([(i, -1) for i in range(64)])
    nnp = unique(rows, "prctl(PR_SET_NO_NEW_PRIVS,")
    sec = unique(rows, "prctl(PR_SET_SECCOMP,")
    mode = unique(options([(sec, i) for i in range(8)]), "prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER,")
    return nnp, sec, mode


def confine(lib, baseline, controls):
    # seccomp(2). The same diagnostic cBPF encoding as observe_prctl_seccomp_audit.
    # Load the syscall number, allow only the three independently traced calls
    # skipped by the loop, deny everything else even when the tracer goes away.
    insns = [
        (0x20, 0, 0, 0),
        (0x15, 3, 0, baseline["read"]),
        (0x15, 2, 0, baseline["write"]),
        (0x15, 1, 0, baseline["exit_group"]),
        (0x06, 0, 0, 0x00050000 | errno.EPERM),
        (0x06, 0, 0, 0x7FFF0000),
    ]
    data = ctypes.create_string_buffer(b"".join(struct.pack("<HBBI", *row) for row in insns))
    prog = ctypes.create_string_buffer(struct.pack("<H6xQ", len(insns), ctypes.addressof(data)))
    nnp, sec, mode = controls
    zero = ctypes.c_long(0)
    require(lib.prctl(nnp, ctypes.c_long(1), zero, zero, zero) == 0, "scan_no_new_privs")
    require(lib.prctl(sec, ctypes.c_long(mode), ctypes.byref(prog), zero, zero) == 0, "scan_filter")
    ctypes.set_errno(0)
    # dup(-1) would give EBADF without our filter. It has no side effect in either case.
    require(lib.dup(-1) == -1 and ctypes.get_errno() == errno.EPERM, "scan_filter_ineffective")


def scan_child(fd, lib, baseline, controls, requests):
    replies = bytearray(len(requests))
    confine(lib, baseline, controls)
    require(os.write(fd, b"R") == 1 and os.read(fd, 1) == b"G", "scan_start")
    for i, (nr, args) in enumerate(requests):
        ctypes.set_errno(0)
        rc = lib.syscall(nr, *args)
        error = ctypes.get_errno()
        require(rc == -1 and error in (errno.EPERM, errno.ENOSYS), "scan_result")
        replies[i] = error
    require(os.write(fd, replies) == len(replies), "scan_replies")


def traced_scan(tracer, pid, channel):
    require(channel.recv(2) == b"R", "scan_guard")
    st = subprocess.Popen(
        [tracer, "-p", str(pid), "-n", "-e", "trace=all",
         "-e", "inject=!read,write,exit_group:error=ENOSYS"],
        cwd="/", env=TRACE_ENV, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    with st:
        try:
            require(select.select([st.stderr], [], [], TIMEOUT)[0], "scan_attach_timeout")
            # The pipe may already contain the start of the child's blocked read.
            attached, end, prefix = os.read(st.stderr.fileno(), 4096).partition(b"\n")
            require(end and attached.endswith(f": Process {pid} attached".encode()), "scan_attach")
            channel.sendall(b"G")
            _, log = st.communicate(timeout=TIMEOUT)
            require(st.returncode == 0, "scan_tracer_failed")
            return (prefix + log).decode("ascii", errors="replace"), channel.recv(SCAN_LIMIT)
        finally:
            if st.poll() is None:
                st.kill()


def guarded_trace(lib, requests=None):
    """Trace a complete census or an explicit set of options for an already named call."""
    tracer = shutil.which("strace", path=os.defpath)
    if not tracer or not hasattr(os, "pidfd_open"):
        raise OSError("missing tracer or process descriptor support")
    baseline = synchronization_calls(tracer)
    candidates = checked_baseline(baseline)
    if requests is None:
        args = (ctypes.c_long(-1),) * 6
        requests = [(nr, args) for nr in candidates]
    else:
        require(0 < len(requests) <= SCAN_LIMIT and all(
            type(nr) is int and nr in candidates for nr, _ in requests), "unguarded_request")
    controls = filter_options(tracer)
    parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with parent, child:
        parent.settimeout(TIMEOUT)
        pid = os.fork()
        if pid == 0:
            try:
                parent.close()
                scan_child(child.fileno(), lib, baseline, controls, requests)
                os._exit(0)
            finally:
                os._exit(99)
        child.close()
        try:
            process = os.pidfd_open(pid)
            try:
                log, replies = traced_scan(tracer, pid, parent)
                require(select.select([process], [], [], TIMEOUT)[0], "scan_exit_timeout")
            finally:
                os.close(process)
        except BaseException:
            # Only the disposable child we just forked. No scan on EOF or timeout.
            if os.waitpid(pid, os.WNOHANG) == (0, 0):
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            raise
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "scan_child_failed")
    require(len(replies) == len(requests), "reply_count")
    return baseline, log, replies


def scan_syscall_table(lib):
    """Observe the same guarded scan in both discovery probes, without the direct tail queries."""
    baseline, log, replies = guarded_trace(lib)
    table = parse_scan_log(log, baseline, replies)
    require(len(table) == EXPECTED_COUNTS[os.uname().machine], "scan_incomplete_census")
    return table


def scan_syscall_census(lib):
    table = scan_syscall_table(lib)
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
        or not hasattr(os, "pidfd_open")
        or not shutil.which("strace", path=os.defpath)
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
