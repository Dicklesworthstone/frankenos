"""Observe the Linux constants Graft Tier 0 consumes on this ISA, each by behaviour and a second witness.

Clean-room probe (AGENTS.md, plan §32.7). It reads no kernel source, UAPI header or ABI table, and
it states no expected value. Each fact is learned from the outside, and it is kept only when an
independent witness agrees:

- errno: provoke the condition a manual page names for each error and keep the raw value. The C
  library's own name for that value must be the documented name.
- open flags: scan single flag bits through the C library's open(), which adds no flag of its own,
  for the one bit that creates a file, the one that truncates and the one that closes on exec.
  The C library's constant must name the same bit.
- lseek whence: identify each value by where it moves a descriptor at offset 2 by 20 bytes in a
  10-byte file (lseek(2), DESCRIPTION). The C library's constant must name it.
- poll: POLLHUP and POLLERR are the bits reported, with no events requested, once the writer or the
  reader of a pipe has gone (poll(2)). POLLIN and POLLOUT are the C library's bits. Each must be
  reported exactly when its pipe end is ready, and never be HUP or ERR.
- tty ioctl requests and the exit numbers: the trace recorder names the request the C library issues
  for tcgetattr() and for the window-size query, and the numbers of a thread exit and a process exit.
  The raw requests must then behave as ioctl_tty(2) says on a pseudo-terminal and fail with ENOTTY on
  a regular file. The exit status must carry the exit_group argument.

The output keeps names and numbers only, never paths, descriptors, addresses or process IDs.
Run as root on Linux with strace and devpts mounted: `python3 -IB scripts/probe_linux_constants.py`.
Exit 0 with one JSON observation, 1 when a witness disagrees or a check fails, and 2 when the host
cannot run the probe.
"""
import ctypes
import errno
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import resource
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time


ARCHES = ("x86_64", "aarch64")
NOBODY = 65534
EXIT_STATUS = 23
WINDOW = (37, 91)
# The documented condition behind each name: manual page and section.
ERRNO = (
    ("EPERM", "setuid.2#ERRORS"),
    ("ENOENT", "open.2#ERRORS"),
    ("EINTR", "read.2#ERRORS"),
    ("EBADF", "close.2#ERRORS"),
    ("ECHILD", "wait.2#ERRORS"),
    ("EAGAIN", "read.2#ERRORS"),
    ("ENOMEM", "getrlimit.2#DESCRIPTION"),
    ("EACCES", "open.2#ERRORS"),
    ("EFAULT", "write.2#ERRORS"),
    ("EEXIST", "open.2#ERRORS"),
    ("EINVAL", "lseek.2#ERRORS"),
    ("ENOTTY", "ioctl.2#ERRORS"),
    ("ESPIPE", "lseek.2#ERRORS"),
    ("ERANGE", "getcwd.3#ERRORS"),
    ("ENOSYS", "syscall.2#DESCRIPTION"),
)
OPEN = ("O_CREAT", "O_TRUNC", "O_CLOEXEC")
SEEK = ("SEEK_SET", "SEEK_CUR", "SEEK_END")
POLL = ("POLLIN", "POLLOUT", "POLLERR", "POLLHUP")
IOCTL = ("TCGETS", "TIOCGWINSZ")
SYSCALLS = ("exit", "exit_group")
# Markers the traced child writes around each library call whose request or number is named.
MARKS = (b"K_BEGIN", b"K_GET", b"K_SIZE", b"K_THREAD", b"K_END")
TRACE = re.compile(r"^(?:\[pid\s+\d+\]\s+)?\[\s*(\d+)\]\s+(\w+)\((.*)\)\s+=\s+(\S+)(?:\s.*)?$")
UNASSIGNED = 1 << 20


class ProbeError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise ProbeError(reason)


def libc():
    lib = ctypes.CDLL(None, use_errno=True)
    lib.read.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
    lib.read.restype = ctypes.c_ssize_t
    lib.write.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
    lib.write.restype = ctypes.c_ssize_t
    lib.getcwd.argtypes = (ctypes.c_char_p, ctypes.c_size_t)
    lib.getcwd.restype = ctypes.c_void_p
    lib.syscall.restype = ctypes.c_long
    lib.open.restype = ctypes.c_int
    return lib


def failure(call):
    """The raw errno of a call that must fail."""
    try:
        call()
    except termios.error as error:
        return error.args[0]
    except OSError as error:
        return error.errno
    raise ProbeError("no_error")


def raw_failure(result):
    require(result in (-1, None), "no_error")
    return ctypes.get_errno()


def drop_privileges():
    os.setgroups([])
    os.setgid(NOBODY)
    os.setuid(NOBODY)


def provoke(name, tmp, lib):
    """Run one documented error condition. Called only in a private child process."""
    os.chdir(tmp)
    path = os.path.join(tmp, "file")
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
    if name == "EPERM":
        drop_privileges()
        return failure(lambda: os.setuid(0))
    if name == "ENOENT":
        return failure(lambda: os.open(os.path.join(tmp, "absent", "file"), os.O_RDONLY))
    if name == "EINTR":
        r, _w = os.pipe()
        signal.signal(signal.SIGALRM, lambda *_: None)
        signal.setitimer(signal.ITIMER_REAL, 0.2, 0.2)
        value = raw_failure(lib.read(r, ctypes.create_string_buffer(1), 1))
        signal.setitimer(signal.ITIMER_REAL, 0)
        return value
    if name == "EBADF":
        r, _w = os.pipe()
        os.close(r)
        return failure(lambda: os.close(r))
    if name == "ECHILD":
        return failure(lambda: os.waitpid(-1, 0))
    if name == "EAGAIN":
        r, _w = os.pipe()
        os.set_blocking(r, False)
        return failure(lambda: os.read(r, 1))
    if name == "ENOMEM":
        with open("/proc/self/statm", encoding="ascii") as statm:
            used = int(statm.read().split()[0]) * mmap.PAGESIZE
        limit = used + (64 << 20)
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        return failure(lambda: mmap.mmap(-1, 1 << 30))
    if name == "EACCES":
        os.chmod(tmp, 0o755)
        drop_privileges()
        return failure(lambda: os.open(path, os.O_RDONLY))
    if name == "EFAULT":
        _r, w = os.pipe()
        return raw_failure(lib.write(w, ctypes.c_void_p(16), 1))
    if name == "EEXIST":
        return failure(lambda: os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    if name == "EINVAL":
        fd = os.open(path, os.O_RDONLY)
        return failure(lambda: os.lseek(fd, 0, 1000))
    if name == "ENOTTY":
        fd = os.open(path, os.O_RDONLY)
        return failure(lambda: termios.tcgetattr(fd))
    if name == "ESPIPE":
        r, _w = os.pipe()
        return failure(lambda: os.lseek(r, 0, os.SEEK_CUR))
    if name == "ERANGE":
        return raw_failure(lib.getcwd(ctypes.create_string_buffer(1), 1))
    if name == "ENOSYS":
        return raw_failure(None if lib.syscall(ctypes.c_long(UNASSIGNED)) == -1 else 0)
    raise ProbeError("unknown_case")


def isolated(work):
    """Run work() in a forked child; return its integer result or raise with its reason."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            reply = b"ok:%d" % work()
        except ProbeError as error:
            reply = b"fail:" + str(error).encode()
        except BaseException as error:  # noqa: BLE001 - the child reports, never raises
            reply = b"fail:" + type(error).__name__.encode()
        os.write(w, reply)
        os._exit(0)
    os.close(w)
    signal.signal(signal.SIGALRM, lambda *_: os.kill(pid, signal.SIGKILL))
    signal.alarm(20)
    try:
        data = b""
        while chunk := os.read(r, 256):
            data += chunk
        _, status = os.waitpid(pid, 0)
    finally:
        signal.alarm(0)
        os.close(r)
    require(os.waitstatus_to_exitcode(status) == 0, "child_died")
    kind, _, value = data.partition(b":")
    if kind != b"ok":
        raise ProbeError(value.decode("ascii", "replace") or "child_silent")
    return int(value)


def observe_errno(lib):
    found = {}
    for name, _condition in ERRNO:
        with tempfile.TemporaryDirectory() as tmp:
            value = isolated(lambda: provoke(name, tmp, lib))
        require(errno.errorcode.get(value) == name, f"errno_witness_{name}")
        found[name] = value
    require(len(set(found.values())) == len(found), "errno_collision")
    return found


def inherits(fd):
    """Whether fd survives execve into a fresh shell."""
    pid = os.fork()
    if pid == 0:
        try:
            os.execv("/bin/sh", ["sh", "-c", f"[ -e /proc/self/fd/{fd} ]"])
        finally:
            os._exit(127)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    require(code in (0, 1), "exec_failed")
    return code == 0


def observe_open(lib):
    bits = [1 << b for b in range(2, 31)]
    creates, truncates, closes = [], [], []
    with tempfile.TemporaryDirectory() as tmp:
        def raw_open(path, flags):
            return lib.open(path.encode(), ctypes.c_int(flags), ctypes.c_uint(0o600))
        existing = os.path.join(tmp, "existing")
        with open(existing, "wb") as handle:
            handle.write(b"abc")
        plain = raw_open(existing, os.O_RDONLY)
        require(plain >= 0 and inherits(plain), "control_not_inherited")
        os.close(plain)
        for i, bit in enumerate(bits):
            fresh = os.path.join(tmp, f"new{i}")
            fd = raw_open(fresh, os.O_WRONLY | bit)
            if fd >= 0:
                os.close(fd)
            if os.path.exists(fresh):
                creates.append(bit)
            full = os.path.join(tmp, f"full{i}")
            with open(full, "wb") as handle:
                handle.write(b"abc")
            fd = raw_open(full, os.O_WRONLY | bit)
            if fd >= 0:
                os.close(fd)
                if os.stat(full).st_size == 0:
                    truncates.append(bit)
            fd = raw_open(existing, os.O_RDONLY | bit)
            if fd >= 0:
                if not inherits(fd):
                    closes.append(bit)
                os.close(fd)
    found = {}
    for name, seen in zip(OPEN, (creates, truncates, closes), strict=True):
        require(len(seen) == 1, f"ambiguous_{name}")
        require(getattr(os, name) == seen[0], f"open_witness_{name}")
        found[name] = seen[0]
    return found


def observe_seek():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "seek")
        with open(path, "wb") as handle:
            handle.write(bytes(10))
        landed = {}
        for whence in range(8):
            fd = os.open(path, os.O_RDONLY)
            try:
                require(os.read(fd, 2) == bytes(2), "short_read")
                landed[whence] = os.lseek(fd, 20, whence)
            except OSError:
                landed[whence] = None
            finally:
                os.close(fd)
    found = {}
    for name, target in zip(SEEK, (20, 22, 30), strict=True):
        seen = [whence for whence, offset in landed.items() if offset == target]
        require(len(seen) == 1, f"ambiguous_{name}")
        require(getattr(os, name) == seen[0], f"seek_witness_{name}")
        found[name] = seen[0]
    return found


def revents(fd, events):
    poller = select.poll()
    poller.register(fd, events)
    ready = poller.poll(0)
    return ready[0][1] if ready else 0


def single_bit(value):
    return value > 0 and value & (value - 1) == 0


def observe_poll():
    r, w = os.pipe()
    os.close(w)
    hup = revents(r, 0)
    os.close(r)
    r, w = os.pipe()
    os.close(r)
    err = revents(w, 0)
    os.close(w)
    require(single_bit(hup) and single_bit(err) and hup != err, "hangup_or_error_not_one_bit")
    require(select.POLLHUP == hup and select.POLLERR == err, "poll_witness_hangup_error")
    r, w = os.pipe()
    idle = revents(r, select.POLLIN)
    os.write(w, b"x")
    readable = revents(r, select.POLLIN)
    writable = revents(w, select.POLLOUT)
    os.set_blocking(w, False)
    try:
        while True:
            os.write(w, bytes(4096))
    except BlockingIOError:
        pass
    full = revents(w, select.POLLOUT)
    os.close(r)
    os.close(w)
    require(idle == 0 and readable == select.POLLIN, "poll_witness_POLLIN")
    require(writable == select.POLLOUT and full == 0, "poll_witness_POLLOUT")
    found = dict(POLLIN=select.POLLIN, POLLOUT=select.POLLOUT, POLLERR=err, POLLHUP=hup)
    require(all(single_bit(v) for v in found.values()) and len(set(found.values())) == 4, "poll_bits")
    return found


def traced_child():
    """The traced workload. Only library calls run between the markers."""
    os.write(1, MARKS[0])
    master, slave = os.openpty()
    os.write(1, MARKS[1])
    termios.tcgetattr(slave)
    os.write(1, MARKS[2])
    os.get_terminal_size(slave)
    os.write(1, MARKS[3])
    worker = threading.Thread(target=int)
    worker.start()
    worker.join()
    # join() returns before the detached thread's own exit call; wait for the kernel to drop it.
    for _ in range(1000):
        if len(os.listdir("/proc/self/task")) == 1:
            break
        time.sleep(0.01)
    os.write(1, MARKS[4])
    os._exit(EXIT_STATUS)


def integer(text):
    try:
        return int(text.strip(), 0)
    except ValueError:
        raise ProbeError("not_an_integer") from None


def parse_trace(output):
    """Return (ioctl requests by marker, exit numbers). Never echo a raw line."""
    sections, current = {}, None
    for line in output.splitlines():
        if line.startswith("+++") or line.startswith("---"):
            continue
        match = TRACE.fullmatch(line)
        if not match:
            continue
        number, name, args, result = int(match[1]), match[2], match[3], match[4]
        if name == "write":
            marks = [m for m in MARKS if f'"{m.decode()}"' in args]
            if len(marks) == 1:
                current = marks[0]
                sections[current] = []
                continue
        if current is not None:
            sections[current].append((name, number, args, result))
    require(list(sections) == list(MARKS), "invalid_markers")
    get, size = sections[MARKS[1]], sections[MARKS[2]]
    require(len(get) == 1 and len(size) == 1 and get[0][0] == size[0][0] == "ioctl", "ioctl_count")
    fds, requests = [], []
    for _name, _number, args, result in (get[0], size[0]):
        fields = [part.strip() for part in args.split(",")]
        require(len(fields) == 3 and integer(result) == 0, "ioctl_shape")
        fds.append(integer(fields[0]))
        requests.append(integer(fields[1]))
    require(fds[0] == fds[1], "ioctl_fd")
    thread = [e for e in sections[MARKS[3]] if e[0] in SYSCALLS]
    final = [e for e in sections[MARKS[4]] if e[0] in SYSCALLS]
    require(len(thread) == 1 and thread[0][0] == "exit" and integer(thread[0][2]) == 0, "thread_exit")
    require(len(final) == 1 and final[0][0] == "exit_group" and integer(final[0][2]) == EXIT_STATUS,
            "process_exit")
    numbers = dict(exit=thread[0][1], exit_group=final[0][1])
    require(numbers["exit"] != numbers["exit_group"], "exit_collision")
    return dict(zip(IOCTL, requests, strict=True)), numbers


def observe_traced():
    script = Path(__file__).resolve()
    proc = subprocess.run(
        ["strace", "-f", "-n", "-qq", "-s", "16", "-e", "raw=ioctl", "-e", "trace=write,ioctl,exit,exit_group",
         sys.executable, "-ISB", str(script), "--child"],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, timeout=60,
    )
    require(proc.stdout == b"".join(MARKS), "workload_failed")
    require(proc.returncode == EXIT_STATUS, "exit_status")
    return parse_trace(proc.stderr.decode("ascii", errors="replace"))


def confirm_ioctl(requests, enotty):
    master, slave = os.openpty()
    try:
        termios.tcsetwinsize(slave, WINDOW)
        rows, cols = struct.unpack("HHHH", fcntl.ioctl(slave, requests["TIOCGWINSZ"], bytes(8)))[:2]
        require((rows, cols) == WINDOW, "winsize_mismatch")
        flags = termios.tcgetattr(slave)[:4]
        raw = fcntl.ioctl(slave, requests["TCGETS"], bytes(256))
        require(list(struct.unpack_from("IIII", raw)) == flags, "termios_mismatch")
    finally:
        os.close(master)
        os.close(slave)
    with tempfile.TemporaryFile() as regular:
        for request in requests.values():
            require(failure(lambda: fcntl.ioctl(regular.fileno(), request, bytes(256))) == enotty,
                    "ioctl_on_regular_file")
    for name, value in requests.items():
        require(getattr(termios, name) == value, f"ioctl_witness_{name}")


def observe():
    isa = os.uname().machine
    if (sys.platform != "linux" or isa not in ARCHES or sys.maxsize != 2**63 - 1 or os.geteuid() != 0
            or not shutil.which("strace") or not os.path.exists("/bin/sh")):
        raise OSError("unsupported observer")
    try:
        for fd in os.openpty():
            os.close(fd)
    except OSError as error:
        raise OSError("no pseudo-terminal") from error
    lib = libc()
    errnos = observe_errno(lib)
    requests, numbers = observe_traced()
    confirm_ioctl(requests, errnos["ENOTTY"])
    return dict(source=f"probe:constants-v1-{isa}", isa=isa, embedding="Hosted",
                observer_sha256=hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest(),
                syscalls=numbers, errno=errnos, open=observe_open(lib), seek=observe_seek(),
                poll=observe_poll(), ioctl=requests)


def main():
    if sys.argv[1:] == ["--child"]:
        traced_child()
        return 0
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
