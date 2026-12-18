"""Observe the Linux `struct stat` layout on this ISA with caller-owned sentinel buffers.

Black-box probe under the clean-room rule (AGENTS.md, plan §32.7): it reads no ABI
table, header or kernel source. The tracer names the call and its number. A child
sets two controlled variants of one private file, then calls that number raw into
caller-owned buffers prefilled with two sentinel bytes at four start alignments.
Each field is located where the library's value for it appears in every raw result,
and only there. The output keeps offsets, spans, stride and counts. It never keeps
inode, device or clock values, paths, addresses or descriptors.

Run as root on Linux (the controls change file ownership): `python3 -IB
scripts/probe_linux_layouts.py`. Exit 0 with one JSON observation, 1 when the trace
or a layout check fails, and 2 when the host cannot run the probe.
"""
import ctypes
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
CALL = "fstat"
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
# One library call and one raw call per alignment and sentinel, for each variant.
EVENTS = len(VARIANTS) * (1 + len(ALIGNMENTS) * len(SENTINELS))
TRACE = re.compile(r"^\[\s*(\d+)\]\s+(\w+)\(.*\)\s+=\s+(\d+)$")
BEGIN, END, FAIL = b"LAYOUT_BEGIN", b"LAYOUT_END", b"LAYOUT_FAIL:"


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


def numbers(events):
    """The traced call must be one number named `fstat` throughout the window."""
    if not isinstance(events, list) or len(events) != EVENTS:
        raise ValueError("incomplete_trace")
    first = events[0]
    if (not isinstance(first, list) or len(first) != 2 or first[0] != CALL
            or type(first[1]) is not int or not 0 <= first[1] < 2**64):
        raise ValueError("invalid_call")
    if any(event != first for event in events):
        raise ValueError("inconsistent_call")
    return first[1]


def parse_trace(output):
    """Keep the ordered names and numbers between the markers. Never print a raw line."""
    lines = output.splitlines()
    begin = [i for i, line in enumerate(lines) if f'write(1, "{BEGIN.decode()}", {len(BEGIN)})' in line]
    end = [i for i, line in enumerate(lines) if f'write(1, "{END.decode()}", {len(END)})' in line]
    if len(begin) != 1 or len(end) != 1 or begin[0] >= end[0]:
        raise ValueError("invalid_markers")
    events = []
    for line in lines[begin[0] + 1:end[0]]:
        match = TRACE.fullmatch(line)
        if not match or match[3] != "0":
            raise ValueError("unsuccessful_call")
        events.append([match[2], int(match[1])])
    return events


def child(number):
    """Run only as the traced child. Prints markers, then the derived layout."""
    if not __debug__:
        raise RuntimeError("checks disabled")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    buffer = (ctypes.c_ubyte * BUFFER)()
    base = ctypes.addressof(buffer)
    runs = []
    with tempfile.TemporaryDirectory() as private:
        target = os.path.join(private, "f")
        fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            links = 1
            os.write(1, BEGIN)
            for variant in VARIANTS:
                while links < variant["links"]:
                    os.link(target, os.path.join(private, f"l{links}"))
                    links += 1
                os.ftruncate(fd, variant["size"])
                os.fchown(fd, variant["uid"], variant["gid"])
                os.fchmod(fd, variant["mode"])
                os.utime(fd, ns=tuple(sec * NS + nsec for sec, nsec in (variant["atime"], variant["mtime"])))
                view = library_view(os.fstat(fd))
                if not controls_applied(view, variant):
                    raise ValueError("control_not_applied")
                buffers = {}
                for alignment in ALIGNMENTS:
                    for sentinel in SENTINELS:
                        ctypes.memset(buffer, sentinel, BUFFER)
                        if libc.syscall(ctypes.c_long(number), ctypes.c_long(fd),
                                        ctypes.c_void_p(base + alignment)) != 0:
                            raise OSError(ctypes.get_errno(), "raw call failed")
                        buffers[alignment, sentinel] = bytes(buffer)
                runs.append((view, buffers))
            os.write(1, END)
        finally:
            os.close(fd)
    os.write(1, json.dumps(analyze(runs), separators=(",", ":")).encode())


def discover():
    """Run only as the traced child: one library fstat between the markers names the call."""
    fd = os.memfd_create("layout")
    try:
        os.write(1, BEGIN)
        os.fstat(fd)
        os.write(1, END)
    finally:
        os.close(fd)


def traced(*args):
    script = Path(__file__).resolve()
    return subprocess.run(
        ["strace", "-n", "-qq", "-s", "16", "-e", f"trace=write,{CALL}",
         sys.executable, "-ISB", str(script), *args],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, timeout=60,
    )


def observe():
    isa = os.uname().machine
    if (sys.platform != "linux" or isa not in ARCHES or sys.maxsize != 2**63 - 1 or os.geteuid() != 0
            or not hasattr(os, "memfd_create") or not shutil.which("strace")):
        raise OSError("unsupported observer")
    found = traced("--discover")
    if found.returncode or found.stdout != BEGIN + END:
        raise OSError("tracing unavailable")
    named = parse_trace(found.stderr.decode("ascii", errors="replace"))
    if len(named) != 1 or named[0][0] != CALL:
        raise ValueError("invalid_call")
    number = named[0][1]
    proc = traced("--child", str(number))
    reason = re.search(rb"LAYOUT_FAIL:(\w+)$", proc.stdout)
    if reason:
        raise ValueError(reason[1].decode())
    if proc.returncode or not proc.stdout.startswith(BEGIN + END):
        raise ValueError("workload_failed")
    events = parse_trace(proc.stderr.decode("ascii", errors="replace"))
    if numbers(events) != number:
        raise ValueError("inconsistent_call")
    layout = json.loads(proc.stdout[len(BEGIN + END):])
    return dict(source=f"probe:sentinel-v1-{isa}", isa=isa, embedding="Hosted",
                observer_sha256=hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest(),
                alignments=list(ALIGNMENTS), sentinels=list(SENTINELS), variants=len(VARIANTS),
                events=events, layouts=dict(stat=layout))


def main():
    if sys.argv[1:] == ["--discover"]:
        discover()
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "--child" and sys.argv[2].isdigit():
        try:
            child(int(sys.argv[2]))
        except ValueError as error:
            os.write(1, FAIL + str(error).encode())
            return 1
        return 0
    if sys.argv[1:]:
        return 2
    try:
        observation = observe()
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=len(FIELDS), observed=0)))
        return 2
    except ValueError as error:
        print(json.dumps(dict(status="failed", expected=len(FIELDS), reason=str(error))))
        return 1
    print(json.dumps(observation, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
