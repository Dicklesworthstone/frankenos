"""Observe Linux layouts on this ISA with caller-owned sentinel buffers.

This black-box probe (AGENTS.md, plan §32.7) reads no layout table, header or kernel
source. The tracer discovers which call (`fstat` or `newfstatat`)
and number the host C library uses for `os.fstat`. For two controlled variants of one
private file, the probe runs:
  1. CPython's `os.fstat` plus raw `libc.syscall` into caller-owned sentinel buffers
     at four start alignments and two sentinel bytes; and
  2. `scripts/probe_linux_stat_raw.c` (which declares no composite type and includes
     only ISO C11 headers) compiled independently with both `gcc` and `clang`, calling
     that same discovered syscall into the same sentinel-buffer matrix on the same open fd.

Every compiler's raw buffers must be byte-for-byte identical to the Python raw call and
derive identical offsets, spans, stride and alignment. The output keeps offsets, spans,
stride, alignment, library/compiler identity, source digests and traced call names/numbers.
It never keeps inode, device or clock values, file data, paths, addresses or descriptors.

For waiting, process, terminal and local socket calls, vary pipe readiness, timestamps,
signal bits, counter values, console settings and address lengths.
The two compilers each supply their own aligned buffer and raw call. Check guards and
controlled results for every alignment and fill, then compare field positions and sizes.
Live timers must fall between the two clock samples bracketing the operation. Retain
the derived layout and the initial settings of the private test line. Never sample
the caller's terminal. Bind the numbers of the calls
to the existing syscall census and a fresh trace. No number is a source of layout data.

Run as root on Linux (the controls change file ownership): `python3 -IB
scripts/probe_linux_layouts.py`. Exit 0 with one JSON observation, 1 when the trace,
compiler agreement or a layout check fails, and 2 when the host cannot run the probe.
"""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


ARCHES = ("x86_64", "aarch64")
SUPPORTED_CALLS = ("fstat", "newfstatat")
REQUIRED_LIBCS = ("musl", "glibc")
REQUIRED_COMPILERS = ("gcc", "clang")
PROBE_C = Path(__file__).resolve().with_name("probe_linux_stat_raw.c")
SENTINELS = (0xA5, 0x5A)
ALIGNMENTS = (0, 1, 3, 8)
BUFFER = 512
GUARD = 64
NS = 1_000_000_000
# Every controlled value differs between the variants and spans at least two bytes.
VARIANTS = (
    dict(size=0x01_0203_0405, mode=0o640, uid=0x0A0B_0C0D, gid=0x1A1B_1C1D, links=0x0103,
         atime=(0x01_2122_2324, 0x0B1B_2B3B), mtime=(0x01_3132_3334, 0x0C1C_2C3C)),
    dict(size=0x02_0607_0809, mode=0o604, uid=0x0E0F_1011, gid=0x1E1F_2021, links=0x0205,
         atime=(0x01_4142_4344, 0x0D1D_2D3D), mtime=(0x01_5152_5354, 0x0E1E_2E3E)),
)
FIELDS = ("st_size", "st_mode", "st_nlink", "st_uid", "st_gid",
          "st_atime", "st_atime_nsec", "st_mtime", "st_mtime_nsec")
EPOLL_FIELDS = ("events", "data")
UTSNAME_FIELDS = ("sysname", "nodename", "release", "version", "machine", "domainname")
IOVEC_FIELDS = ("iov_base", "iov_len")
PIPEFD_PAIR_FIELDS = ("read_fd", "write_fd")
SHARED_FIELDS = {
    "pollfd": ("fd", "events", "revents"),
    "timespec": ("tv_sec", "tv_nsec"),
    "itimerspec": ("it_interval", "it_value"),
    "timeval": ("tv_sec", "tv_usec"),
    "itimerval": ("it_interval", "it_value"),
    "kernel_sigset": ("bits",),
    "pselect6_sigarg": ("ss", "ss_len"),
    "counter": ("value",),
    "fdset_word": ("bits",),
    "rlimit64": ("rlim_cur", "rlim_max"),
    "cap_header": ("version", "pid"),
    "cap_data_legacy": ("bytes",),
    "cap_data": ("bytes",),
    "timezone": ("bytes",),
    "robust_list_head": ("bytes",),
    "sockaddr_un": ("sun_family", "sun_path"),
    "kernel_termios": ("c_iflag", "c_oflag", "c_cflag", "c_lflag", "control_bytes"),
    "winsize": ("ws_row", "ws_col", "ws_xpixel", "ws_ypixel"),
}
FIELD_COUNT = sum(map(len, (FIELDS, EPOLL_FIELDS, UTSNAME_FIELDS, IOVEC_FIELDS, PIPEFD_PAIR_FIELDS,
                            *SHARED_FIELDS.values())))
LIBRARY_CALLS = ("ppoll", "pselect6", "epoll_pwait", "rt_sigprocmask", "utimensat", "getitimer",
                 "timerfd_settime", "timerfd_gettime", "read", "write", "bind", "getsockname", "ioctl")
PROCESS_CALLS = ("capget", "get_robust_list", "gettimeofday", "prlimit64")
UTS_BUFFER = 1024
EPOLL_VARIANTS = (
    dict(events_kind="in", data=0x0102_0304_0506_0708),
    dict(events_kind="out", data=0x1112_1314_1516_1718),
)
# One library call and one raw call per alignment and sentinel, for each variant.
RUNS_PER_VARIANT = len(ALIGNMENTS) * len(SENTINELS)
EVENTS = len(VARIANTS) * (1 + RUNS_PER_VARIANT)
COMPILED_EVENTS = len(VARIANTS) * RUNS_PER_VARIANT
TRACE = re.compile(r"^\[\s*(\d+)\]\s+(\w+)\((.*)\)\s+=\s+(\S+)(?:\s.*)?$")
VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
BEGIN, END, FAIL = b"LAYOUT_BEGIN", b"LAYOUT_END", b"LAYOUT_FAIL:"


def clean_env():
    # The observer needs privilege to set file ownership. Its children
    # must not load tools or libraries from the caller's search paths.
    return {"PATH": os.defpath, "LC_ALL": "C"}


def library_view(st):
    atime, atime_nsec = divmod(st.st_atime_ns, NS)
    mtime, mtime_nsec = divmod(st.st_mtime_ns, NS)
    return dict(st_size=st.st_size, st_mode=st.st_mode, st_nlink=st.st_nlink, st_uid=st.st_uid,
                st_gid=st.st_gid, st_atime=atime, st_atime_nsec=atime_nsec, st_mtime=mtime,
                st_mtime_nsec=mtime_nsec)


def controls_applied(view, variant):
    return (view["st_size"] == variant["size"] and view["st_mode"] & 0o7777 == variant["mode"]
            and view["st_uid"] == variant["uid"] and view["st_gid"] == variant["gid"]
            and view["st_nlink"] == variant["links"]
            and (view["st_atime"], view["st_atime_nsec"]) == variant["atime"]
            and (view["st_mtime"], view["st_mtime_nsec"]) == variant["mtime"])


def span(value):
    return max(1, (value.bit_length() + 7) // 8)


def natural(width):
    size = 1
    while size < width:
        size *= 2
    return size


def analyze(runs):
    """Derive the layout from [(library view, {(alignment, sentinel): buffer})] per variant.

    Every check is fatal: an observation is either complete and unambiguous or absent.
    """
    stride = None
    structs = []
    for view, buffers in runs:
        if set(buffers) != {(a, s) for a in ALIGNMENTS for s in SENTINELS}:
            raise ValueError("missing_run")
        content = None
        for alignment in ALIGNMENTS:
            written = set()
            for sentinel in SENTINELS:
                raw = buffers[alignment, sentinel]
                if len(raw) != BUFFER or any(b != sentinel for b in raw[:alignment]):
                    raise ValueError("prefix_overwritten")
                written |= {i - alignment for i in range(alignment, BUFFER) if raw[i] != sentinel}
            if not written:
                raise ValueError("nothing_written")
            extent = max(written) + 1
            if written != set(range(extent)):
                raise ValueError("unwritten_gap")
            if stride is None:
                stride = extent
            if extent != stride or alignment + stride + GUARD > BUFFER:
                raise ValueError("inconsistent_stride")
            # A byte written past the stride shows up above as a gap or a longer extent.
            for sentinel in SENTINELS:
                record = buffers[alignment, sentinel][alignment:alignment + stride]
                if content is None:
                    content = record
                if record != content:
                    raise ValueError("nondeterministic_record")
        structs.append((view, content))
    fields = {}
    for name in FIELDS:
        width = max(span(view[name]) for view, _ in structs)
        if len({view[name] for view, _ in structs}) != len(structs):
            raise ValueError(f"uncontrolled_{name}")
        hits = [p for p in range(stride - width + 1)
                if all(record[p:p + width] == view[name].to_bytes(width, "little") for view, record in structs)]
        if len(hits) != 1:
            raise ValueError(f"{'absent' if not hits else 'ambiguous'}_{name}")
        if hits[0] % natural(width):
            raise ValueError(f"misaligned_{name}")
        fields[name] = dict(offset=hits[0], span=width)
    align = max(natural(field["span"]) for field in fields.values())
    if stride % align:
        raise ValueError("stride_not_aligned")
    return dict(stride=stride, align=align, fields=fields)


def analyze_epoll_event(runs):
    """Derive struct epoll_event layout from sentinel-buffered epoll_pwait runs.

    Padding bytes inside an aligned record (e.g. bytes 4..8 on aarch64) may stay untouched;
    every written byte must be deterministic across sentinels and alignments, and every field
    must lie wholly inside the written byte set.
    """
    stride = None
    written_mask = None
    records = []
    for view, buffers in runs:
        if set(buffers) != {(a, s) for a in ALIGNMENTS for s in SENTINELS}:
            raise ValueError("missing_run")
        canonical = None
        for alignment in ALIGNMENTS:
            written = set()
            for sentinel in SENTINELS:
                raw = buffers[alignment, sentinel]
                if len(raw) != BUFFER or any(b != sentinel for b in raw[:alignment]):
                    raise ValueError("prefix_overwritten")
                written |= {i - alignment for i in range(alignment, BUFFER) if raw[i] != sentinel}
            if not written:
                raise ValueError("nothing_written")
            extent = max(written) + 1
            if stride is None:
                stride = extent
                written_mask = written
            if extent != stride or written != written_mask or alignment + stride + GUARD > BUFFER:
                raise ValueError("inconsistent_stride")
            for sentinel in SENTINELS:
                rec = buffers[alignment, sentinel][alignment:alignment + stride]
                for i in range(stride):
                    if i not in written and rec[i] != sentinel:
                        raise ValueError("padding_corrupted")
                masked = bytes(rec[i] if i in written else 0 for i in range(stride))
                if canonical is None:
                    canonical = masked
                if masked != canonical:
                    raise ValueError("nondeterministic_record")
        records.append((view, canonical))
    fields = {}
    for name, width in (("events", 4), ("data", 8)):
        if len({view[name] for view, _ in records}) != len(records):
            raise ValueError(f"uncontrolled_{name}")
        hits = [
            p for p in range(stride - width + 1)
            if all(i in written_mask for i in range(p, p + width))
            and all(rec[p:p + width] == view[name].to_bytes(width, "little") for view, rec in records)
        ]
        if len(hits) != 1:
            raise ValueError(f"{'absent' if not hits else 'ambiguous'}_{name}")
        fields[name] = dict(offset=hits[0], span=width)
    # Alignment is the largest power-of-two <= widest field dividing stride and all field offsets.
    widest = max(natural(field["span"]) for field in fields.values())
    align = widest
    while align > 1 and (stride % align or any(f["offset"] % align for f in fields.values())):
        align //= 2
    if stride % align:
        raise ValueError("stride_not_aligned")
    return dict(stride=stride, align=align, fields=fields)


def observe_epoll_event():
    """Observe struct epoll_event via raw epoll_ctl + epoll_pwait into sentinel buffers."""
    import select
    probe_code = (
        "import os, select\n"
        "ep = select.epoll()\n"
        "r, w = os.pipe(); os.write(w, b'x')\n"
        "ep.register(r, select.EPOLLIN)\n"
        "ep.poll(0)\n"
        "os.close(r); os.close(w); ep.close()\n"
    )
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-e", "raw=epoll_ctl",
         "-e", "trace=epoll_create1,epoll_ctl,epoll_wait,epoll_pwait",
         sys.executable, "-ISB", "-c", probe_code],
        cwd="/", env=clean_env(), capture_output=True, text=True, timeout=60,
    )
    if proc.returncode:
        raise ValueError("epoll_discover_failed")
    calls = {}
    ctl_add = None
    for line in proc.stderr.splitlines():
        m = re.match(r"^\[\s*(\d+)\]\s+(\w+)\((.*)\)\s+=\s+(\S+)", line)
        if not m:
            continue
        nr, name, args = int(m[1]), m[2], m[3]
        calls[name] = nr
        if name == "epoll_ctl" and ctl_add is None:
            ctl_add = int(args.split(",")[1].strip(), 0)
    wait_nr = calls.get("epoll_pwait") or calls.get("epoll_wait")
    ctl_nr = calls.get("epoll_ctl")
    if wait_nr is None or ctl_nr is None or ctl_add is None:
        raise ValueError("epoll_call_missing")
    is_pwait = "epoll_pwait" in calls

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    buf = (ctypes.c_ubyte * BUFFER)()
    base = ctypes.addressof(buf)

    ep0 = select.epoll()
    r0, w0 = os.pipe()
    os.write(w0, b"x")
    fd_mark = 259
    os.dup2(r0, fd_mark)
    try:
        ep0.register(fd_mark, select.EPOLLIN)
        written = set()
        recs = []
        for sent in SENTINELS:
            ctypes.memset(buf, sent, BUFFER)
            if is_pwait:
                n = libc.syscall(ctypes.c_long(wait_nr), ctypes.c_long(ep0.fileno()),
                                 ctypes.c_void_p(base), ctypes.c_long(1),
                                 ctypes.c_long(0), ctypes.c_void_p(0), ctypes.c_long(8))
            else:
                n = libc.syscall(ctypes.c_long(wait_nr), ctypes.c_long(ep0.fileno()),
                                 ctypes.c_void_p(base), ctypes.c_long(1), ctypes.c_long(0))
            if n != 1:
                raise ValueError("epoll_pwait_failed")
            written |= {i for i in range(BUFFER) if buf[i] != sent}
            recs.append(bytes(buf[:max(written) + 1]))
        needle = fd_mark.to_bytes(4, "little")
        hits = [p for p in range(len(recs[0]) - 3)
                if all(r[p:p + 4] == needle for r in recs)
                and all(i in written for i in range(p, p + 4))]
        if len(hits) != 1:
            raise ValueError("epoll_data_offset_ambiguous")
        data_off = hits[0]
        stride0 = max(written) + 1
    finally:
        os.close(fd_mark)
        os.close(r0)
        os.close(w0)
        ep0.close()

    runs = []
    for var in EPOLL_VARIANTS:
        ev_bits = select.EPOLLIN if var["events_kind"] == "in" else select.EPOLLOUT
        ep = select.epoll()
        pr, pw = os.pipe()
        try:
            if var["events_kind"] == "in":
                os.write(pw, b"x")
                target_fd = pr
            else:
                target_fd = pw
            in_ev = (ctypes.c_ubyte * stride0)()
            struct.pack_into("<I", in_ev, 0, ev_bits)
            struct.pack_into("<Q", in_ev, data_off, var["data"])
            rc = libc.syscall(ctypes.c_long(ctl_nr), ctypes.c_long(ep.fileno()),
                              ctypes.c_long(ctl_add), ctypes.c_long(target_fd),
                              ctypes.c_void_p(ctypes.addressof(in_ev)))
            if rc != 0:
                raise ValueError("epoll_ctl_add_failed")
            buffers = {}
            for alignment in ALIGNMENTS:
                for sentinel in SENTINELS:
                    ctypes.memset(buf, sentinel, BUFFER)
                    if is_pwait:
                        n = libc.syscall(ctypes.c_long(wait_nr), ctypes.c_long(ep.fileno()),
                                         ctypes.c_void_p(base + alignment), ctypes.c_long(1),
                                         ctypes.c_long(0), ctypes.c_void_p(0), ctypes.c_long(8))
                    else:
                        n = libc.syscall(ctypes.c_long(wait_nr), ctypes.c_long(ep.fileno()),
                                         ctypes.c_void_p(base + alignment), ctypes.c_long(1),
                                         ctypes.c_long(0))
                    if n != 1:
                        raise ValueError("epoll_wait_variant_failed")
                    buffers[alignment, sentinel] = bytes(buf)
            runs.append((dict(events=ev_bits, data=var["data"]), buffers))
        finally:
            os.close(pr)
            os.close(pw)
            ep.close()
    return analyze_epoll_event(runs)


def _discover_simple_syscalls(trace_spec, code):
    """Discover syscall numbers via strace on a short isolated Python snippet."""
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-e", f"trace={trace_spec}",
         sys.executable, "-ISB", "-c", code],
        cwd="/", env=clean_env(), capture_output=True, text=True, timeout=60,
    )
    if proc.returncode:
        raise ValueError(f"discover_failed_{trace_spec}")
    calls = {}
    for line in proc.stderr.splitlines():
        m = re.match(r"^\[\s*(\d+)\]\s+(\w+)\(", line)
        if m:
            calls[m[2]] = int(m[1])
    return calls


def analyze_utsname(buffers, expected_values):
    """Derive struct utsname layout from sentinel-buffered raw uname runs.

    Every byte up to stride must be written with zero gaps and match all six NUL-padded
    char-array slots without retaining any host string.
    """
    if set(buffers) != {(a, s) for a in ALIGNMENTS for s in SENTINELS}:
        raise ValueError("missing_run")
    stride = None
    content = None
    for alignment in ALIGNMENTS:
        written = set()
        for sentinel in SENTINELS:
            raw = buffers[alignment, sentinel]
            if len(raw) != UTS_BUFFER or any(b != sentinel for b in raw[:alignment]):
                raise ValueError("prefix_overwritten")
            written |= {i - alignment for i in range(alignment, UTS_BUFFER) if raw[i] != sentinel}
        if not written:
            raise ValueError("nothing_written")
        extent = max(written) + 1
        if written != set(range(extent)):
            raise ValueError("unwritten_gap")
        if stride is None:
            stride = extent
        if extent != stride or alignment + stride + GUARD > UTS_BUFFER:
            raise ValueError("inconsistent_stride")
        for sentinel in SENTINELS:
            record = buffers[alignment, sentinel][alignment:alignment + stride]
            if content is None:
                content = record
            if record != content:
                raise ValueError("nondeterministic_record")
    if stride % len(UTSNAME_FIELDS):
        raise ValueError("utsname_uneven_slots")
    slot_len = stride // len(UTSNAME_FIELDS)
    if slot_len < 2:
        raise ValueError("utsname_slot_too_small")
    fields = {}
    for idx, name in enumerate(UTSNAME_FIELDS):
        offset = idx * slot_len
        slot = content[offset:offset + slot_len]
        encoded = expected_values[name].encode("utf-8") + b"\x00"
        if len(encoded) > slot_len or not slot.startswith(encoded):
            raise ValueError(f"utsname_mismatch_{name}")
        if any(b != 0 for b in slot[len(encoded):]):
            raise ValueError(f"utsname_unpadded_{name}")
        fields[name] = dict(offset=offset, span=slot_len)
    return dict(stride=stride, align=1, fields=fields)


def observe_utsname():
    """Observe struct utsname via raw uname(2) into caller-owned sentinel buffers."""
    calls = _discover_simple_syscalls("uname", "import os; os.uname()")
    uname_nr = calls.get("uname")
    if uname_nr is None:
        raise ValueError("uname_call_missing")
    u = os.uname()
    domainname = Path("/proc/sys/kernel/domainname").read_text(encoding="utf-8").rstrip("\n")
    expected_values = dict(
        sysname=u.sysname,
        nodename=u.nodename,
        release=u.release,
        version=u.version,
        machine=u.machine,
        domainname=domainname,
    )
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    buf = (ctypes.c_ubyte * UTS_BUFFER)()
    base = ctypes.addressof(buf)
    buffers = {}
    for alignment in ALIGNMENTS:
        for sentinel in SENTINELS:
            ctypes.memset(buf, sentinel, UTS_BUFFER)
            if libc.syscall(ctypes.c_long(uname_nr), ctypes.c_void_p(base + alignment)) != 0:
                raise ValueError("raw_uname_failed")
            buffers[alignment, sentinel] = bytes(buf)
    return analyze_utsname(buffers, expected_values)


def observe_iovec():
    """Observe struct iovec stride, iov_base offset and iov_len offset via raw writev/readv."""
    calls = _discover_simple_syscalls(
        "writev,readv",
        "import os; r, w = os.pipe(); os.writev(w, [b'a', b'b']); os.readv(r, [bytearray(2)]); os.close(r); os.close(w)",
    )
    writev_nr = calls.get("writev")
    readv_nr = calls.get("readv")
    if writev_nr is None or readv_nr is None:
        raise ValueError("iovec_calls_missing")

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    p1 = (ctypes.c_ubyte * 3)(*b"FOS")
    p2 = (ctypes.c_ubyte * 6)(*b"IOVEC!")
    d1 = (ctypes.c_ubyte * 3)()
    d2 = (ctypes.c_ubyte * 6)()
    buf = (ctypes.c_ubyte * BUFFER)()
    base = ctypes.addressof(buf)

    def try_candidate(stride, width, base_off, len_off):
        fmt = "<Q" if width == 8 else "<I"
        ptrs = (ctypes.addressof(p1), ctypes.addressof(p2), ctypes.addressof(d1), ctypes.addressof(d2))
        if width == 4 and any(ptr >= 2**32 for ptr in ptrs):
            return False
        for alignment in ALIGNMENTS:
            for sentinel in SENTINELS:
                r, w = os.pipe()
                try:
                    ctypes.memset(buf, sentinel, BUFFER)
                    for idx, (ptr, length) in enumerate(((ctypes.addressof(p1), 3), (ctypes.addressof(p2), 6))):
                        off = alignment + idx * stride
                        struct.pack_into(fmt, buf, off + base_off, ptr)
                        struct.pack_into(fmt, buf, off + len_off, length)
                    snapshot = bytes(buf)
                    n = libc.syscall(ctypes.c_long(writev_nr), ctypes.c_long(w),
                                     ctypes.c_void_p(base + alignment), ctypes.c_long(2))
                    if n != 9 or bytes(buf) != snapshot:
                        return False
                    # Read back using raw readv with the exact same candidate layout.
                    ctypes.memset(d1, 0, 3)
                    ctypes.memset(d2, 0, 6)
                    ctypes.memset(buf, sentinel, BUFFER)
                    for idx, (ptr, length) in enumerate(((ctypes.addressof(d1), 3), (ctypes.addressof(d2), 6))):
                        off = alignment + idx * stride
                        struct.pack_into(fmt, buf, off + base_off, ptr)
                        struct.pack_into(fmt, buf, off + len_off, length)
                    snapshot2 = bytes(buf)
                    rn = libc.syscall(ctypes.c_long(readv_nr), ctypes.c_long(r),
                                      ctypes.c_void_p(base + alignment), ctypes.c_long(2))
                    if rn != 9 or bytes(buf) != snapshot2 or bytes(d1) != b"FOS" or bytes(d2) != b"IOVEC!":
                        return False
                finally:
                    os.close(r)
                    os.close(w)
        return True

    hits = []
    for width in (4, 8):
        for stride in (8, 12, 16, 24, 32):
            if stride < 2 * width:
                continue
            for base_off, len_off in ((0, width), (width, 0)):
                if try_candidate(stride, width, base_off, len_off):
                    hits.append((stride, width, base_off, len_off))
    if len(hits) != 1:
        raise ValueError("iovec_layout_ambiguous")
    stride, width, base_off, len_off = hits[0]
    align = natural(width)
    if stride % align or base_off % align or len_off % align:
        raise ValueError("iovec_misaligned")
    return dict(
        stride=stride,
        align=align,
        fields=dict(
            iov_base=dict(offset=base_off, span=width),
            iov_len=dict(offset=len_off, span=width),
        ),
    )


def analyze_pipefd_pair(runs):
    """Derive pipe2 descriptor-pair layout from sentinel-buffered runs across two fd-range variants."""
    stride = None
    structs = []
    for view, buffers in runs:
        if set(buffers) != {(a, s) for a in ALIGNMENTS for s in SENTINELS}:
            raise ValueError("missing_run")
        content = None
        for alignment in ALIGNMENTS:
            written = set()
            for sentinel in SENTINELS:
                raw = buffers[alignment, sentinel]
                if len(raw) != BUFFER or any(b != sentinel for b in raw[:alignment]):
                    raise ValueError("prefix_overwritten")
                written |= {i - alignment for i in range(alignment, BUFFER) if raw[i] != sentinel}
            if not written:
                raise ValueError("nothing_written")
            extent = max(written) + 1
            if written != set(range(extent)):
                raise ValueError("unwritten_gap")
            if stride is None:
                stride = extent
            if extent != stride or alignment + stride + GUARD > BUFFER:
                raise ValueError("inconsistent_stride")
            for sentinel in SENTINELS:
                record = buffers[alignment, sentinel][alignment:alignment + stride]
                if content is None:
                    content = record
                if record != content:
                    raise ValueError("nondeterministic_record")
        structs.append((view, content))
    if stride % 2:
        raise ValueError("pipefd_odd_stride")
    elem_width = stride // 2
    fields = {}
    for name in PIPEFD_PAIR_FIELDS:
        if len({view[name] for view, _ in structs}) != len(structs):
            raise ValueError(f"uncontrolled_{name}")
        hits = [
            p for p in range(stride - elem_width + 1)
            if all(record[p:p + elem_width] == view[name].to_bytes(elem_width, "little")
                   for view, record in structs)
        ]
        if len(hits) != 1:
            raise ValueError(f"{'absent' if not hits else 'ambiguous'}_{name}")
        if hits[0] % natural(elem_width):
            raise ValueError(f"misaligned_{name}")
        fields[name] = dict(offset=hits[0], span=elem_width)
    align = natural(elem_width)
    if stride % align:
        raise ValueError("stride_not_aligned")
    return dict(stride=stride, align=align, fields=fields)


def observe_pipefd_pair():
    """Observe pipe2(2) descriptor-pair layout into sentinel buffers across two distinct fd ranges."""
    calls = _discover_simple_syscalls(
        "pipe2", "import os; r, w = os.pipe2(os.O_CLOEXEC); os.close(r); os.close(w)",
    )
    pipe2_nr = calls.get("pipe2")
    if pipe2_nr is None:
        raise ValueError("pipe2_call_missing")

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    buf = (ctypes.c_ubyte * BUFFER)()
    base = ctypes.addressof(buf)
    runs = []

    for pad_count in (0, 260):
        dummies = []
        try:
            for _ in range(pad_count):
                dummies.append(os.dup(0))
            buffers = {}
            observed_pair = None
            for alignment in ALIGNMENTS:
                for sentinel in SENTINELS:
                    ctypes.memset(buf, sentinel, BUFFER)
                    if libc.syscall(ctypes.c_long(pipe2_nr),
                                    ctypes.c_void_p(base + alignment), ctypes.c_long(0)) != 0:
                        raise ValueError("raw_pipe2_failed")
                    raw = bytes(buf)
                    # Decode and verify read/write direction before closing so next iteration reuses the same fds.
                    r_fd, w_fd = struct.unpack_from("<II", raw, alignment)
                    try:
                        if r_fd == w_fd or os.write(w_fd, b"P") != 1 or os.read(r_fd, 1) != b"P":
                            raise ValueError("pipe2_direction_failed")
                    finally:
                        os.close(r_fd)
                        os.close(w_fd)
                    if observed_pair is None:
                        observed_pair = (r_fd, w_fd)
                    elif (r_fd, w_fd) != observed_pair:
                        raise ValueError("pipe2_fd_nondeterministic")
                    buffers[alignment, sentinel] = raw
            runs.append((dict(read_fd=observed_pair[0], write_fd=observed_pair[1]), buffers))
        finally:
            for d in dummies:
                os.close(d)
    return analyze_pipefd_pair(runs)


def call_from_events(events, *, expected_count=EVENTS):
    """The traced call must be one supported stat call name and number throughout the window."""
    if not isinstance(events, list) or len(events) != expected_count:
        raise ValueError("incomplete_trace")
    first = events[0]
    if (not isinstance(first, list) or len(first) != 2 or first[0] not in SUPPORTED_CALLS
            or type(first[1]) is not int or not 0 <= first[1] < 2**64):
        raise ValueError("invalid_call")
    if any(event != first for event in events):
        raise ValueError("inconsistent_call")
    return first[0], first[1]


def numbers(events, *, expected_count=EVENTS):
    """Return the single consistent traced syscall number, or raise ValueError."""
    _, nr = call_from_events(events, expected_count=expected_count)
    return nr


def parse_trace_lines(output):
    """Return [(name, number, raw_args)] for every successful call between the markers."""
    lines = output.splitlines()
    begin = [i for i, line in enumerate(lines) if f'write(1, "{BEGIN.decode()}", {len(BEGIN)})' in line]
    end = [i for i, line in enumerate(lines) if f'write(1, "{END.decode()}", {len(END)})' in line]
    if len(begin) != 1 or len(end) != 1 or begin[0] >= end[0]:
        raise ValueError("invalid_markers")
    parsed = []
    for line in lines[begin[0] + 1:end[0]]:
        match = TRACE.fullmatch(line)
        if not match:
            raise ValueError("unsuccessful_call")
        try:
            ret = int(match[4], 0)
        except ValueError as exc:
            raise ValueError("unsuccessful_call") from exc
        if ret != 0:
            raise ValueError("unsuccessful_call")
        parsed.append((match[2], int(match[1]), match[3]))
    return parsed


def parse_trace(output):
    """Keep only ordered [name, number] pairs between the markers. Never print a raw line."""
    return [[name, number] for name, number, _ in parse_trace_lines(output)]


def detect_libc():
    """Identify the host C library family (`musl` or `glibc`) and numeric version."""
    try:
        conf = os.confstr("CS_GNU_LIBC_VERSION")
    except (AttributeError, OSError, ValueError):
        conf = None
    if isinstance(conf, str):
        m = re.fullmatch(r"glibc\s+(\d+\.\d+(?:\.\d+)?)", conf.strip())
        if m:
            return "glibc", m[1]
    lib, ver = platform.libc_ver()
    if lib == "glibc" and VERSION_RE.fullmatch(ver):
        return "glibc", ver
    for loader in sorted(Path("/lib").glob("ld-musl-*.so.*")):
        proc = subprocess.run([str(loader)], cwd="/", env=clean_env(),
                              capture_output=True, text=True, timeout=10)
        text = (proc.stderr or "") + "\n" + (proc.stdout or "")
        m = re.search(r"(?m)^Version\s+(\d+\.\d+(?:\.\d+)?)\b", text)
        if m:
            return "musl", m[1]
    raise OSError("unsupported_libc")


def compiler_path(family):
    if family not in REQUIRED_COMPILERS:
        raise ValueError("unknown_compiler_family")
    exe = shutil.which(family, path=os.defpath)
    if not exe:
        raise OSError(f"missing_compiler_{family}")
    return exe


def compiler_version(family, exe):
    """Check the family from predefined macros before building either witness."""
    proc = subprocess.run(
        [exe, "-dM", "-E", "-x", "c", "/dev/null"],
        cwd="/", env=clean_env(), capture_output=True, text=True, timeout=30,
    )
    if proc.returncode != 0:
        raise OSError(f"unusable_compiler_{family}")
    macros = {}
    for line in proc.stdout.splitlines():
        m = re.match(r"^#define\s+(\w+)\s+(.*)$", line)
        if m:
            macros[m[1]] = m[2].strip()
    if family == "gcc":
        if "__GNUC__" not in macros or "__clang__" in macros:
            raise OSError("compiler_not_gcc")
        version = f"{macros['__GNUC__']}.{macros['__GNUC_MINOR__']}.{macros['__GNUC_PATCHLEVEL__']}"
    elif family == "clang":
        if "__clang__" not in macros:
            raise OSError("compiler_not_clang")
        version = f"{macros['__clang_major__']}.{macros['__clang_minor__']}.{macros['__clang_patchlevel__']}"
    else:
        raise ValueError("unknown_compiler_family")
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid_compiler_version_{family}")
    return version


def compile_probe(exe, output, *, shared):
    options = ["-shared", "-fPIC"] if shared else []
    build = subprocess.run(
        [exe, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *options, str(PROBE_C), "-o", output],
        cwd="/", env=clean_env(), capture_output=True, text=True, timeout=60,
    )
    if build.returncode != 0:
        kind = "library" if shared else "program"
        raise ValueError(f"compile_{kind}_failed_{Path(exe).name}")


def discover():
    """Run only as the traced child: one library fstat between the markers names the call."""
    fd = os.memfd_create("layout")
    try:
        os.write(1, BEGIN)
        os.fstat(fd)
        os.write(1, END)
    finally:
        os.close(fd)


def discover_stat_call():
    """Discover the exact call name, syscall number, and flags used by `os.fstat` on this libc."""
    script = Path(__file__).resolve()
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-s", "16",
         "-e", "raw=fstat,newfstatat,statx",
         "-e", "trace=write,fstat,newfstatat,statx",
         sys.executable, "-ISB", str(script), "--discover"],
        cwd="/", env=clean_env(), capture_output=True, timeout=60,
    )
    if proc.returncode or proc.stdout != BEGIN + END:
        raise OSError("tracing unavailable")
    parsed = parse_trace_lines(proc.stderr.decode("ascii", errors="replace"))
    if len(parsed) != 1:
        raise ValueError("invalid_call")
    call_name, nr, raw_args = parsed[0]
    if call_name == "fstat":
        parts = [p.strip() for p in raw_args.split(",")]
        if len(parts) != 2:
            raise ValueError("invalid_call")
        return dict(call="fstat", kind=0, number=nr, at_flags=0)
    if call_name == "newfstatat":
        parts = [p.strip() for p in raw_args.split(",")]
        if len(parts) != 4:
            raise ValueError("invalid_call")
        at_flags = int(parts[3], 0)
        if at_flags <= 0:
            raise ValueError("invalid_at_flags")
        return dict(call="newfstatat", kind=1, number=nr, at_flags=at_flags)
    raise ValueError(f"unsupported_call_{call_name}")


def python_step(call_kind, number, fd, at_flags, variant_index):
    """Run only as the traced child for one variant on an inherited open fd."""
    if not __debug__:
        raise RuntimeError("checks disabled")
    variant = VARIANTS[variant_index]
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    buf = (ctypes.c_ubyte * BUFFER)()
    base = ctypes.addressof(buf)
    empty = ctypes.c_char_p(b"")
    raw_chunks = []

    os.write(1, BEGIN)
    view = library_view(os.fstat(fd))
    if not controls_applied(view, variant):
        raise ValueError("control_not_applied")
    for alignment in ALIGNMENTS:
        for sentinel in SENTINELS:
            ctypes.memset(buf, sentinel, BUFFER)
            if call_kind == 0:
                rc = libc.syscall(ctypes.c_long(number), ctypes.c_long(fd),
                                  ctypes.c_void_p(base + alignment))
            elif call_kind == 1:
                rc = libc.syscall(ctypes.c_long(number), ctypes.c_long(fd), empty,
                                  ctypes.c_void_p(base + alignment), ctypes.c_long(at_flags))
            else:
                raise ValueError("invalid_call_kind")
            if rc != 0:
                raise OSError(ctypes.get_errno(), "raw call failed")
            raw_chunks.append(bytes(buf))
    os.write(1, END)
    payload = json.dumps(view, separators=(",", ":")).encode() + b"\n" + b"".join(raw_chunks)
    os.write(1, payload)


def unpack_buffers(blob):
    """Unpack `RUNS_PER_VARIANT * BUFFER` raw bytes into `{(alignment, sentinel): bytes}`."""
    if len(blob) != RUNS_PER_VARIANT * BUFFER:
        raise ValueError("truncated_raw_buffers")
    buffers = {}
    pos = 0
    for alignment in ALIGNMENTS:
        for sentinel in SENTINELS:
            buffers[alignment, sentinel] = blob[pos:pos + BUFFER]
            pos += BUFFER
    return buffers


def run_traced_step(cmd, call_name, fd, expected_events):
    """Execute one traced step on an inherited fd and return `(events, payload_after_end)`."""
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-s", "16", "-e", f"trace=write,{call_name}", *cmd],
        cwd="/", env=clean_env(), capture_output=True, timeout=60, pass_fds=(fd,),
    )
    reason = re.search(rb"LAYOUT_FAIL:(\w+)$", proc.stdout)
    if reason:
        raise ValueError(reason[1].decode())
    if proc.returncode or not proc.stdout.startswith(BEGIN + END):
        raise ValueError("workload_failed")
    events = parse_trace(proc.stderr.decode("ascii", errors="replace"))
    if len(events) != expected_events:
        raise ValueError("incomplete_trace")
    return events, proc.stdout[len(BEGIN + END):]


def compare_compiler_buffers(py_buffers, comp_buffers, compiler_name):
    """Require byte-for-byte identity on every `(alignment, sentinel)` buffer."""
    if set(comp_buffers) != set(py_buffers):
        raise ValueError(f"compiler_missing_run_{compiler_name}")
    for key in sorted(py_buffers):
        if comp_buffers[key] != py_buffers[key]:
            raise ValueError(f"compiler_record_mismatch_{compiler_name}")


def wait_numbers():
    """Verify every number against a trace and the independent per-ISA census."""
    calls = _discover_simple_syscalls(",".join(LIBRARY_CALLS), """
import ctypes, os, select, signal, socket, termios, time
master, slave = os.openpty()
try:
    termios.tcgetattr(slave)
    termios.tcgetwinsize(slave)
finally:
    os.close(slave)
    os.close(master)
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.bind(bytes(1) + os.urandom(16))
    sock.getsockname()
lib = ctypes.CDLL(None)
zero = ctypes.create_string_buffer(512)
lib.ppoll(None, 0, zero, None)
lib.pselect(0, None, None, None, zero, None)
with select.epoll() as ep:
    lib.epoll_pwait(ep.fileno(), zero, 1, 0, None)
signal.pthread_sigmask(signal.SIG_BLOCK, set())
signal.getitimer(signal.ITIMER_REAL)
fd = os.memfd_create("clock")
os.utime(fd, ns=(1, 2))
os.write(fd, b"X")
os.lseek(fd, 0, os.SEEK_SET)
os.read(fd, 1)
os.close(fd)
timer = lib.timerfd_create(time.CLOCK_MONOTONIC, os.O_NONBLOCK)
lib.timerfd_settime(timer, 0, zero, None)
lib.timerfd_gettime(timer, zero)
os.close(timer)
""")
    if set(calls) != set(LIBRARY_CALLS):
        raise ValueError(f"missing_wait_calls_{sorted(set(LIBRARY_CALLS) - set(calls))}")
    # gettimeofday can stay in userspace. For this and the process
    # queries use the recorded census only to name candidate calls.
    # Never enumerate unassigned numbers in the layout observer.
    tools = runpy.run_path(str(PROBE_C.with_name("gen_linux_abi.py")))
    try:
        census = tools["reference_census"](os.uname().machine)
        candidates = {key: census[key] for key in PROCESS_CALLS}
    except (tools["ValidationError"], KeyError) as error:
        raise ValueError("layout_process_census") from error
    if any(census.get(key) != nr for key, nr in calls.items()):
        raise ValueError("layout_library_trace")
    confirmed = _discover_simple_syscalls(",".join(PROCESS_CALLS), f"""
import ctypes
lib = ctypes.CDLL(None)
for nr in {list(candidates.values())}:
    lib.syscall(ctypes.c_long(nr), *(ctypes.c_long(0) for _ in range(6)))
""")
    if confirmed != candidates:
        raise ValueError("layout_process_trace")
    calls.update(confirmed)
    helper = tools["constant_probe"]
    known = helper.observe_capability(helper.libc(), calls)
    return calls, [known[name] for name in helper.CAPABILITY]


class WaitBuffer:
    """One alignment and one fill byte. Only the nominated output may change."""

    def __init__(self, numbers, compiled, alignment, sentinel):
        self.numbers = numbers
        self.at = GUARD + alignment
        self.fill = bytes([sentinel])
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long
        self.compiled = None
        if compiled:
            execute = ctypes.CDLL(str(compiled), use_errno=True).wait_buffer
            execute.argtypes = (ctypes.c_long, ctypes.POINTER(ctypes.c_long), ctypes.c_size_t,
                                ctypes.c_void_p, ctypes.c_size_t)
            execute.restype = ctypes.c_long
            self.compiled = execute

    def call(self, name, *args, start=b"", room=0, expect=0, fill=None):
        """Replace None with the test address. Compare the guards even on errors."""
        slot = args.index(None)
        words = (ctypes.c_long * 6)(*(arg or 0 for arg in args))
        page = (ctypes.c_ubyte * BUFFER)()
        page[:] = (fill or self.fill) * BUFFER
        limit = BUFFER - self.at - GUARD
        if len(start) > limit or not 0 <= room <= limit:
            raise ValueError("wait_bad_capacity")
        page[self.at:self.at + len(start)] = start
        before = bytes(page)
        number = self.numbers[name]
        if self.compiled:
            result = self.compiled(number, words, slot, page, self.at)
        else:
            words[slot] = ctypes.addressof(page) + self.at
            result = self.libc.syscall(number, *(ctypes.c_long(v) for v in words))
        if result == -1:
            result = -ctypes.get_errno()
        if expect is not None and result != expect:
            raise ValueError(f"wait_{name}_returned_{result}_expected_{expect}")
        stop = self.at + room
        after = bytes(page)
        if after[:self.at] != before[:self.at] or after[stop:] != before[stop:]:
            raise ValueError(f"wait_{name}_overwrote_guard")
        return result, after[self.at:stop]

    def extent(self, name, *args):
        """A stable result overwrites the same prefix over two distinct fills."""
        first, last = [self.call(name, *args, room=GUARD, fill=bytes([s]))[1] for s in SENTINELS]
        written = [i for i, (a, b) in enumerate(zip(first, last)) if a == b]
        size = len(written)
        if (not 0 < size < GUARD or written != list(range(size))
                or first[size:] != bytes([SENTINELS[0]]) * (GUARD - size)
                or last[size:] != bytes([SENTINELS[1]]) * (GUARD - size)):
            raise ValueError(f"wait_{name}_extent")
        return size

    def zeroed(self, name, *args):
        """A disarmed timer writes two empty times. Find the complete extent."""
        _, data = self.call(name, *args, room=GUARD)
        size = len(data) - len(data.lstrip(b"\0"))
        if not 0 < size < len(data) or data[size:] != self.fill * (len(data) - size):
            raise ValueError(f"wait_{name}_not_zero")
        return size


def wait_layout(size, **fields):
    """Natural alignment of each scalar. A nested time has the alignment of its words."""
    pairs = {k: dict(offset=v[0], span=v[1]) for k, v in fields.items()}
    return dict(stride=size, align=max(v[-1] for v in fields.values()), fields=pairs)


def poll_layout(buf):
    """Locate the repeated result with ignored descriptors, then identify both input fields."""
    short = ctypes.sizeof(ctypes.c_short)
    integer = ctypes.sizeof(ctypes.c_int)
    timeout = ctypes.create_string_buffer(GUARD)
    zero = ctypes.addressof(timeout)
    _, raw = buf.call("ppoll", None, 3, zero, 0, 0, room=GUARD, expect=None)
    changes = [i for i, byte in enumerate(raw) if byte != buf.fill[0]]
    if len(changes) != 3 * short:
        raise ValueError("wait_ppoll_output")
    result = changes[0]
    stride = changes[short] - result
    if changes != [i * stride + result + j for i in range(3) for j in range(short)]:
        raise ValueError("wait_ppoll_stride")
    # Only the writer is ready at first. Then the reader is ready too.
    r, w = os.pipe()
    try:
        hits = []
        for fd in range(0, stride - integer + 1, integer):
            for events in range(0, stride - short + 1, short):
                used = set(range(fd, fd + integer)) | set(range(events, events + short))
                if len(used) != integer + short or not used.isdisjoint(range(result, result + short)):
                    continue
                wire = bytearray(buf.fill * (2 * stride))
                for offset, file, mask in ((0, r, select.POLLIN), (stride, w, select.POLLOUT)):
                    struct.pack_into("=i", wire, offset + fd, file)
                    struct.pack_into("=h", wire, offset + events, mask)
                valid = True
                for ready in (False, True):
                    if ready:
                        os.write(w, b"x")
                    rc, after = buf.call("ppoll", None, 2, zero, 0, 0, start=wire, room=len(wire), expect=None)
                    expected = wire.copy()
                    struct.pack_into("=h", expected, result, select.POLLIN if ready else 0)
                    struct.pack_into("=h", expected, stride + result, select.POLLOUT)
                    valid &= rc == 1 + ready and after == expected
                    if ready:
                        os.read(r, 1)
                if valid:
                    hits.append((fd, events))
    finally:
        os.close(r)
        os.close(w)
    if len(hits) != 1:
        raise ValueError("wait_ppoll_ambiguous")
    fd, events = hits[0]
    return wait_layout(stride, fd=(fd, integer), events=(events, short), revents=(result, short))


def time_layouts(buf, timer, variant):
    """Check timespec against file timestamps and both timer members against an armed clock."""
    width = ctypes.sizeof(ctypes.c_long)
    size = buf.zeroed("timerfd_gettime", timer, None)
    if size != 4 * width:
        raise ValueError("wait_timer_extent")
    # Infer the two word positions from the resulting timestamps. Both
    # variants are legal in either order, so the values distinguish them.
    first = (68941, 123456789) if variant else (56781, 135792468)
    last = (78739, 376512345) if variant else (73837, 246813579)
    fd = os.memfd_create("timestamps")
    try:
        buf.call("utimensat", fd, 0, None, 0, start=struct.pack("@4l", *first, *last))
        st = os.fstat(fd)
    finally:
        os.close(fd)
    hits = [(sec, frac) for sec, frac in ((0, 1), (1, 0))
            if all(pair[sec] * NS + pair[frac] == observed
                   for pair, observed in ((first, st.st_atime_ns), (last, st.st_mtime_ns)))]
    if len(hits) != 1:
        raise ValueError("wait_timespec_ambiguous")
    sec, frac = hits[0]
    stride = size // 2
    spec = wait_layout(stride, tv_sec=(sec * width, width), tv_nsec=(frac * width, width))
    # Only the interval is unchanged. Bracket the remaining time by
    # monotonic samples so no clock reading has to go into the record.
    initial = struct.pack("@4l", *first, *last)
    before = time.monotonic_ns()
    buf.call("timerfd_settime", timer, 0, None, 0, start=initial)
    _, after = buf.call("timerfd_gettime", timer, None, room=size)
    elapsed = time.monotonic_ns() - before
    unchanged = [i for i in (0, stride) if initial[i:i + stride] == after[i:i + stride]]
    if len(unchanged) != 1:
        raise ValueError("wait_timer_interval")
    interval = unchanged[0]
    value = stride - interval

    def ns(wire):
        pair = struct.unpack_from("@2l", wire, value)
        return pair[sec] * NS + pair[frac]

    if not 0 < ns(initial) - ns(after) <= elapsed:
        raise ValueError("wait_timer_value")
    for position in (interval, value):
        invalid = bytearray(initial)
        struct.pack_into("@l", invalid, position + frac * width, NS)
        buf.call("timerfd_settime", timer, 0, None, 0, start=invalid, expect=-errno.EINVAL)
    timers = wait_layout(size, it_interval=(interval, stride, width), it_value=(value, stride, width))

    which = signal.ITIMER_REAL
    if any(signal.getitimer(which)):
        raise OSError("timer_in_use")
    total = buf.zeroed("getitimer", which, None)
    if total != 4 * width:
        raise ValueError("wait_timeval_extent")
    seconds, micros = (63, 375000) if variant else (81, 625000)
    try:
        signal.setitimer(which, 3600, seconds + micros / 1_000_000)
        _, data = buf.call("getitimer", which, None, room=total)
    finally:
        signal.setitimer(which, 0)
    extent = total // 2
    members = {at: struct.unpack_from("@2l", data, at) for at in (0, extent)}
    same = [at for at, pair in members.items() if sorted(pair) == sorted((seconds, micros))]
    if len(same) != 1:
        raise ValueError("wait_timeval_interval")
    interval = same[0]
    value = extent - interval
    s = members[interval].index(seconds)
    us = members[interval].index(micros)
    left = members[value]
    if not (0 <= left[us] < 1_000_000 and 0 < left[s] * 1_000_000 + left[us] <= 3_600_000_000):
        raise ValueError("wait_timeval_expiration")
    timeval = wait_layout(extent, tv_sec=(s * width, width), tv_usec=(us * width, width))
    alarm = wait_layout(total, it_interval=(interval, extent, width), it_value=(value, extent, width))
    return dict(timespec=spec, itimerspec=timers, timeval=timeval, itimerval=alarm)


def mask_layouts(buf, variant):
    """Find the kernel mask by size and by controlled bits at both ends."""
    chosen = {signal.SIGUSR1, signal.SIGRTMAX} if variant else {signal.SIGUSR2, signal.SIGRTMAX - 1}
    saved = signal.pthread_sigmask(signal.SIG_BLOCK, chosen)
    try:
        expected = sum(1 << (int(signum) - 1) for signum in saved | chosen)
        sizes = []
        for size in (1, 2, 4, 8, 16, 32, 64, 128):
            rc, bits = buf.call("rt_sigprocmask", signal.SIG_BLOCK, 0, None, size,
                                room=size, expect=None)
            if rc == 0 and int.from_bytes(bits, sys.byteorder) == expected:
                sizes.append(size)
            elif rc != -errno.EINVAL or bits != buf.fill * size:
                raise ValueError("wait_signal_bits")
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, saved)
    if len(sizes) != 1:
        raise ValueError("wait_signal_size")
    size = sizes[0]
    empty = ctypes.create_string_buffer(GUARD)
    zero = ctypes.addressof(empty)
    mask = expected.to_bytes(size, sys.byteorder)
    owned = ctypes.create_string_buffer(mask)
    address = ctypes.addressof(owned)
    pointer, length = ctypes.sizeof(ctypes.c_void_p), ctypes.sizeof(ctypes.c_size_t)
    with select.epoll() as ep:
        for n in (size - 1, size, size + 1):
            result = 0 if n == size else -errno.EINVAL
            buf.call("ppoll", 0, 0, zero, None, n, start=mask, expect=result)
            buf.call("epoll_pwait", ep.fileno(), zero, 1, 0, None, n, start=mask, expect=result)
            pair = struct.pack("@PN", address, n)
            buf.call("pselect6", 0, 0, 0, 0, zero, None, start=pair, expect=result)
            # The same length is ignored when the mask pointer is null.
            buf.call("pselect6", 0, 0, 0, 0, zero, None, start=struct.pack("@PN", 0, n))
    for i in range(length):
        wrong = size ^ (1 << (8 * i))
        buf.call("pselect6", 0, 0, 0, 0, zero, None,
                 start=struct.pack("@PN", address, wrong), expect=-errno.EINVAL)
    if owned.raw != mask + b"\0":
        raise ValueError("wait_pselect_changed_mask")
    return dict(kernel_sigset=wait_layout(size, bits=(0, size)),
                pselect6_sigarg=wait_layout(pointer + length, ss=(0, pointer), ss_len=(pointer, length)))


def select_word(buf):
    """Empty read sets come back cleared up to a whole word. Then ask about a real pipe."""
    timeout = ctypes.create_string_buffer(GUARD)
    zero = ctypes.addressof(timeout)
    _, raw = buf.call("pselect6", 1, None, 0, 0, zero, 0, start=b"\0", room=GUARD)
    size = len(raw) - len(raw.lstrip(b"\0"))
    if not 1 < size < GUARD or raw[size:] != buf.fill * (GUARD - size):
        raise ValueError("wait_select_extent")
    r, w = os.pipe()
    try:
        width = size * ((r // (8 * size)) + 1)
        bits = (1 << r).to_bytes(width, sys.byteorder)
        for ready in (False, True):
            if ready:
                os.write(w, b"x")
            _, seen = buf.call("pselect6", r + 1, None, 0, 0, zero, 0,
                               start=bits, room=width, expect=int(ready))
            if seen != (bits if ready else bytes(width)):
                raise ValueError("wait_select_mask")
    finally:
        os.close(r)
        os.close(w)
    return wait_layout(size, bits=(0, size))


def process_layouts(buf, versions, variant):
    """Check the process call buffers without setting any limit, capability, clock or lock list."""
    import resource

    # Find the positions of the soft and hard limits independently of their values.
    width = ctypes.sizeof(ctypes.c_ulong)
    choices = {(0, width), (width, 0)}
    for limit in (resource.RLIMIT_STACK, resource.RLIMIT_CORE, resource.RLIMIT_NOFILE):
        expected = resource.getrlimit(limit)
        _, raw = buf.call("prlimit64", 0, limit, 0, None, room=2 * width)

        def value(offset):
            return int.from_bytes(raw[offset:offset + width], sys.byteorder, signed=True)

        choices = {(a, b) for a, b in choices if (value(a), value(b)) == expected}
    if len(choices) != 1:
        raise ValueError("process_limits_ambiguous")
    soft, hard = choices.pop()
    limits = wait_layout(2 * width, rlim_cur=(soft, width), rlim_max=(hard, width))

    # Only the version is written back for an unknown header. Distinguish the
    # other word with a negative pid and a real query about the caller.
    unit = ctypes.sizeof(ctypes.c_uint)
    pid = os.getpid() if variant else 0
    _, head = buf.call("capget", None, 0, start=struct.pack("@Ii", 0, pid), room=unit)
    if int.from_bytes(head, sys.byteorder) != versions[-1]:
        raise ValueError("process_cap_version")
    space = ctypes.create_string_buffer(GUARD)
    for target, result in ((pid, 0), (-1, -errno.EINVAL)):
        buf.call("capget", None, ctypes.addressof(space),
                 start=struct.pack("@Ii", versions[-1], target), expect=result)
    header = wait_layout(2 * unit, version=(0, unit), pid=(unit, unit))
    sizes = []
    for version in versions:
        query = ctypes.create_string_buffer(struct.pack("@Ii", version, pid))
        saved = query.raw
        sizes.append(buf.extent("capget", ctypes.addressof(query), None))
        if query.raw != saved:
            raise ValueError("process_cap_header_changed")
    if len(sizes) != 3 or not sizes[0] < sizes[1] == sizes[2]:
        raise ValueError("process_cap_extent")

    # Neither opaque output has fields that a consumer needs. Keep only
    # the size, and never dereference the returned list pointer.
    pointer = ctypes.c_void_p()
    _, raw = buf.call("get_robust_list", pid, ctypes.addressof(pointer), None, room=width)
    length = int.from_bytes(raw, sys.byteorder)
    if not 0 < length < GUARD:
        raise ValueError("process_robust_extent")

    def opaque(size):
        return wait_layout(size, bytes=(0, size, 1))

    return dict(rlimit64=limits, cap_header=header, cap_data_legacy=opaque(sizes[0]),
                cap_data=opaque(sizes[1]), timezone=opaque(buf.extent("gettimeofday", 0, None)),
                robust_list_head=opaque(length))


def counter_layout(buf, timer, variant, times):
    """Measure the read width, then check direction, byte order, short reads and a real expiration."""
    fd = os.eventfd(0, os.EFD_NONBLOCK)
    value = 0x102030405060708 if variant else 0x2122232425262728
    try:
        os.eventfd_write(fd, value)
        size, data = buf.call("read", fd, None, GUARD, room=GUARD, expect=None)
        if not 0 < size < GUARD or data[size:] != buf.fill * (GUARD - size):
            raise ValueError("wait_counter_extent")
        if int.from_bytes(data[:size], sys.byteorder) != value:
            raise ValueError("wait_counter_bytes")
        buf.call("write", fd, None, size, start=data[:size], expect=size)
        if os.eventfd_read(fd) != value:
            raise ValueError("wait_counter_write")
        os.eventfd_write(fd, value)
        buf.call("read", fd, None, size - 1, expect=-errno.EINVAL)
        if os.eventfd_read(fd) != value:
            raise ValueError("wait_short_event_read")
    finally:
        os.close(fd)
    # A one-shot registration expires once. Wait for readiness before either read.
    arm = bytearray(times["itimerspec"]["stride"])
    value_at = times["itimerspec"]["fields"]["it_value"]["offset"]
    nsec_at = times["timespec"]["fields"]["tv_nsec"]["offset"]
    struct.pack_into("@l", arm, value_at + nsec_at, 1)
    buf.call("timerfd_settime", timer, 0, None, 0, start=arm)
    poll = select.poll()
    poll.register(timer, select.POLLIN)
    if poll.poll(5000) != [(timer, select.POLLIN)]:
        raise ValueError("wait_timer_not_ready")
    buf.call("read", timer, None, size - 1, expect=-errno.EINVAL)
    _, ticks = buf.call("read", timer, None, GUARD, room=size, expect=size)
    if int.from_bytes(ticks, sys.byteorder) != 1:
        raise ValueError("wait_timer_bytes")
    return wait_layout(size, value=(0, size))


def unix_address_layout(buf, variant):
    """unix(7). An unnamed address ends just before the name. Ask bind for its upper bound."""
    room = (BUFFER - GUARD - buf.at) // 2

    def read_name(sock):
        size = ctypes.c_uint(room)
        _, data = buf.call("getsockname", sock.fileno(), None, ctypes.addressof(size), room=room)
        if not 0 < size.value < room or data[size.value:] != buf.fill * (room - size.value):
            raise ValueError("unix_name_extent")
        return data[:size.value]

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        family = read_name(sock)
        if int.from_bytes(family, sys.byteorder) != socket.AF_UNIX or sock.getsockname() != "":
            raise ValueError("unix_family")
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            path = os.fsencode(root) + (b"/left" if variant == 0 else b"/right")
            sock.bind(path)
            if read_name(sock) != family + path + b"\0":
                raise ValueError("unix_path")

    # An abstract address carries every byte, even embedded zeroes. No
    # pathname is created here. Its private name dies with its descriptor.
    def fits(length):
        name = b"\0" + os.urandom(length - 1)
        address = family + name
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            result, _ = buf.call("bind", sock.fileno(), None, len(address),
                                 start=address, expect=None)
            if result == -errno.EINVAL:
                if read_name(sock) != family:
                    raise ValueError("unix_failed_bind")
                return False
            if result or read_name(sock) != address or sock.getsockname() != name:
                raise ValueError("unix_bound_name")
            return True

    small = len(path) + 1
    large = room - len(family) - 1
    if small >= large or not fits(small) or fits(large):
        raise ValueError("unix_address_limits")
    while large - small > 1:
        middle = (large + small) // 2
        if fits(middle):
            small = middle
        else:
            large = middle
    width = len(family)
    return wait_layout(width + small, sun_family=(0, width), sun_path=(width, small, 1))


def console_layouts(buf, variant):
    """TCGETS(2const) and TIOCGWINSZ(2const). Use a new private PTY for every run.

    Configure the serial profile seen on the QEMU test console. Compare four
    independent flag words to tcgetattr and locate the control characters by
    changing them. The libc's struct termios can be a different size.
    """
    import fcntl
    import termios as tty

    master, slave = os.openpty()
    try:
        def read(request):
            size = buf.extent("ioctl", slave, request, None)
            return buf.call("ioctl", slave, request, None, room=size)[1]

        # The two serial lines run at different speeds on the reference
        # guests. No setting of an inherited terminal enters the result.
        start = tty.tcgetattr(slave)
        start[2] |= tty.HUPCL | tty.CLOCAL
        start[4] = start[5] = tty.B9600 if os.uname().machine == "x86_64" else tty.B38400
        tty.tcsetattr(slave, tty.TCSANOW, start)
        flags = tty.tcgetattr(slave)[:4]
        original = read(tty.TCGETS)
        edited = tty.tcgetattr(slave)
        for i, bit in enumerate((tty.IXON, tty.OPOST, tty.CLOCAL, tty.ECHO)):
            edited[i] ^= bit
        changes = bytes(33 + i + variant * 32 for i in range(len(edited[6])))
        edited[6] = [bytes([b]) for b in changes]
        tty.tcsetattr(slave, tty.TCSANOW, edited)
        changed = read(tty.TCGETS)
        if len(changed) != len(original) or tty.tcgetattr(slave)[:4] != edited[:4]:
            raise ValueError("console_variant")
        names = ("c_iflag", "c_oflag", "c_cflag", "c_lflag")
        width = ctypes.sizeof(ctypes.c_uint)
        boundary = width * len(names)
        fields = {}
        for i, name in enumerate(names):
            offset = i * width
            field = slice(offset, offset + width)
            if (original[field] != flags[i].to_bytes(width, sys.byteorder)
                    or changed[field] != edited[i].to_bytes(width, sys.byteorder)
                    or original[field] == changed[field]):
                raise ValueError(f"console_{name}")
            fields[name] = (offset, width)
        # Keep the complete tail as one byte array. The control characters
        # follow one unchanged byte and fill the rest of the measured extent.
        tail = len(original) - boundary
        if (not 1 < tail <= len(changes) + 1 or original[boundary] != changed[boundary]
                or changed[boundary + 1:] != changes[:tail - 1]):
            raise ValueError("console_control_characters")
        terms = wait_layout(len(original), **fields, control_bytes=(boundary, tail, 1))

        dimensions = ("ws_row", "ws_col", "ws_xpixel", "ws_ypixel")
        unit = ctypes.sizeof(ctypes.c_ushort)
        size = len(dimensions) * unit
        if read(tty.TIOCGWINSZ) != bytes(size):
            raise ValueError("console_initial_size")
        values = [0x1213 + i * 0x1415 + variant * 0x0101 for i in range(len(dimensions))]
        record = b"".join(n.to_bytes(unit, sys.byteorder) for n in values)
        fcntl.ioctl(slave, tty.TIOCSWINSZ, record)
        if read(tty.TIOCGWINSZ) != record or tty.tcgetwinsize(slave) != tuple(values[:2]):
            raise ValueError("console_size")
        window = wait_layout(size, **{k: (i * unit, unit) for i, k in enumerate(dimensions)})
        return terms, window, original.hex()
    finally:
        os.close(slave)
        os.close(master)


def observe_shared(inputs, compiled=None):
    """The same controlled cases through libc from Python, GCC and Clang."""
    numbers, versions = inputs
    first = None
    for variant in range(len(VARIANTS)):
        for alignment in ALIGNMENTS:
            for sentinel in SENTINELS:
                buf = WaitBuffer(numbers, compiled, alignment, sentinel)
                timer = buf.libc.timerfd_create(time.CLOCK_MONOTONIC, os.O_NONBLOCK)
                if timer < 0:
                    raise OSError("timerfd_unavailable")
                try:
                    times = time_layouts(buf, timer, variant)
                    terms, window, console = console_layouts(buf, variant)
                    measured = dict(pollfd=poll_layout(buf), **times, **mask_layouts(buf, variant),
                                    counter=counter_layout(buf, timer, variant, times),
                                    sockaddr_un=unix_address_layout(buf, variant),
                                    kernel_termios=terms, winsize=window,
                                    fdset_word=select_word(buf), **process_layouts(buf, versions, variant))
                finally:
                    os.close(timer)
                if first is None:
                    first = measured, console
                if (measured, console) != first:
                    raise ValueError("wait_layout_changed")
    return first


def shared_record(layouts, console):
    """Keep each compiler's independent measurements in the declared field order."""
    def record(layout, fields):
        row = [layout["stride"], layout["align"]]
        for field in fields:
            row.extend((layout["fields"][field]["offset"], layout["fields"][field]["span"]))
        return row

    measured = {name: record(layouts[name], fields) for name, fields in SHARED_FIELDS.items()}
    measured["console"] = list(bytes.fromhex(console))
    return measured


def observe():
    isa = os.uname().machine
    if (sys.platform != "linux" or isa not in ARCHES or sys.maxsize != 2**63 - 1 or os.geteuid() != 0
            or not hasattr(os, "memfd_create") or not shutil.which("strace", path=os.defpath)
            or not PROBE_C.is_file()):
        raise OSError("unsupported observer")
    libc_name, libc_version = detect_libc()
    compilers = {name: compiler_path(name) for name in REQUIRED_COMPILERS}
    versions = {name: compiler_version(name, exe) for name, exe in compilers.items()}
    discovered = discover_stat_call()
    call_name = discovered["call"]
    call_kind = discovered["kind"]
    number = discovered["number"]
    at_flags = discovered["at_flags"]
    script = Path(__file__).resolve()

    py_events = []
    py_runs = []
    comp_events = {name: [] for name in REQUIRED_COMPILERS}
    comp_runs = {name: [] for name in REQUIRED_COMPILERS}
    wait_calls = wait_numbers()
    shared_layouts, console = observe_shared(wait_calls)
    compiler_layouts = {}

    with tempfile.TemporaryDirectory() as work:
        compiled_bins = {}
        for cname, exe in compilers.items():
            out_bin = os.path.join(work, f"probe_{cname}")
            compile_probe(exe, out_bin, shared=False)
            compiled_bins[cname] = out_bin
            shared = os.path.join(work, f"wait_{cname}.so")
            compile_probe(exe, shared, shared=True)
            observed = observe_shared(wait_calls, shared)
            if observed != (shared_layouts, console):
                raise ValueError(f"compiler_wait_mismatch_{cname}")
            compiler_layouts[cname] = shared_record(*observed)

        target = os.path.join(work, "f")
        fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        os.set_inheritable(fd, True)
        try:
            links = 1
            for idx, variant in enumerate(VARIANTS):
                while links < variant["links"]:
                    os.link(target, os.path.join(work, f"l{links}"))
                    links += 1
                os.ftruncate(fd, variant["size"])
                os.fchown(fd, variant["uid"], variant["gid"])
                os.fchmod(fd, variant["mode"])
                os.utime(fd, ns=tuple(sec * NS + nsec for sec, nsec in (variant["atime"], variant["mtime"])))

                p_ev, p_tail = run_traced_step(
                    [sys.executable, "-ISB", str(script), "--step",
                     str(call_kind), str(number), str(fd), str(at_flags), str(idx)],
                    call_name, fd, 1 + RUNS_PER_VARIANT,
                )
                nl = p_tail.index(b"\n")
                view = json.loads(p_tail[:nl].decode("ascii"))
                py_buffers = unpack_buffers(p_tail[nl + 1:])
                py_events.extend(p_ev)
                py_runs.append((view, py_buffers))

                for cname in REQUIRED_COMPILERS:
                    c_ev, c_tail = run_traced_step(
                        [compiled_bins[cname], str(call_kind), str(number), str(fd), str(at_flags)],
                        call_name, fd, RUNS_PER_VARIANT,
                    )
                    c_buffers = unpack_buffers(c_tail)
                    compare_compiler_buffers(py_buffers, c_buffers, cname)
                    comp_events[cname].extend(c_ev)
                    comp_runs[cname].append((view, c_buffers))
        finally:
            os.close(fd)

    if call_from_events(py_events, expected_count=EVENTS) != (call_name, number):
        raise ValueError("inconsistent_call")
    stat_layout = analyze(py_runs)
    compiler_records = {}
    for cname in REQUIRED_COMPILERS:
        if call_from_events(comp_events[cname], expected_count=COMPILED_EVENTS) != (call_name, number):
            raise ValueError(f"inconsistent_call_{cname}")
        c_layout = analyze(comp_runs[cname])
        if c_layout != stat_layout:
            raise ValueError(f"compiler_layout_mismatch_{cname}")
        compiler_records[cname] = dict(
            version=versions[cname],
            events=comp_events[cname],
            byte_identical=True,
            stat=c_layout,
            shared=compiler_layouts[cname],
        )

    epoll_layout = observe_epoll_event()
    utsname_layout = observe_utsname()
    iovec_layout = observe_iovec()
    pipefd_pair_layout = observe_pipefd_pair()
    return dict(
        source=f"probe:sentinel-v1-{isa}",
        isa=isa,
        embedding="Hosted",
        observer_sha256=hashlib.sha256(script.read_bytes()).hexdigest(),
        probe_c_sha256=hashlib.sha256(PROBE_C.read_bytes()).hexdigest(),
        alignments=list(ALIGNMENTS),
        sentinels=list(SENTINELS),
        variants=len(VARIANTS),
        libc=libc_name,
        libc_version=libc_version,
        call=call_name,
        events=py_events,
        shared_calls=wait_calls[0],
        compilers=compiler_records,
        console=console,
        layouts=dict(
            stat=stat_layout,
            epoll_event=epoll_layout,
            utsname=utsname_layout,
            iovec=iovec_layout,
            pipefd_pair=pipefd_pair_layout,
            **shared_layouts,
        ),
    )


def combine_isa_observations(observations):
    """Merge multi-libc observations for one ISA, requiring exact layout agreement across all of them."""
    by_libc = {}
    for obs in observations:
        lib = obs["libc"]
        if lib in by_libc:
            raise ValueError(f"duplicate_libc_{lib}")
        by_libc[lib] = obs
    if set(by_libc) != set(REQUIRED_LIBCS):
        raise ValueError("missing_required_libc")
    ref = by_libc[REQUIRED_LIBCS[0]]
    shared_keys = ("source", "isa", "embedding", "observer_sha256", "probe_c_sha256",
                   "alignments", "sentinels", "variants", "layouts", "console")
    for lib in REQUIRED_LIBCS[1:]:
        other = by_libc[lib]
        for key in shared_keys:
            if other[key] != ref[key]:
                raise ValueError(f"cross_libc_mismatch_{key}")
    cross_checks = {}
    for lib in REQUIRED_LIBCS:
        obs = by_libc[lib]
        cross_checks[lib] = dict(
            libc_version=obs["libc_version"],
            call=obs["call"],
            events=obs["events"],
            shared_calls=obs["shared_calls"],
            compilers=obs["compilers"],
        )
    return dict(
        source=ref["source"],
        isa=ref["isa"],
        embedding=ref["embedding"],
        observer_sha256=ref["observer_sha256"],
        probe_c_sha256=ref["probe_c_sha256"],
        alignments=ref["alignments"],
        sentinels=ref["sentinels"],
        variants=ref["variants"],
        cross_checks=cross_checks,
        console=ref["console"],
        layouts=ref["layouts"],
    )


def main():
    if sys.argv[1:] == ["--discover"]:
        discover()
        return 0
    if len(sys.argv) == 7 and sys.argv[1] == "--step" and all(a.isdigit() for a in sys.argv[2:]):
        try:
            python_step(*(int(a) for a in sys.argv[2:]))
        except ValueError as error:
            os.write(1, FAIL + str(error).encode())
            return 1
        return 0
    if sys.argv[1:]:
        return 2
    try:
        observation = observe()
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=FIELD_COUNT, observed=0)))
        return 2
    except ValueError as error:
        print(json.dumps(dict(status="failed", expected=FIELD_COUNT, reason=str(error))))
        return 1
    print(json.dumps(observation, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
