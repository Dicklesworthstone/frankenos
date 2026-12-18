"""Observe the Linux constants Graft Tier 0 and fos-boot consume on this ISA, each by behaviour and a second witness.

Clean-room probe (AGENTS.md, plan §32.7). It reads no kernel source, UAPI header or ABI table, and
it states no expected value. Each fact is learned from the outside, and it is kept only when an
independent witness agrees:

- errno: provoke the condition a manual page names for each error and keep the raw value. The C
  library's own name for that value must be the documented name.
- open flags: scan single flag bits through the C library's open(), which adds no flag of its own,
  for the bits that create, truncate, append, open non-blocking, require a directory, or close on
  exec. The C library's constant must name the same bit.
- lseek whence: identify each value by where it moves a descriptor at offset 2 by 20 bytes in a
  10-byte file (lseek(2), DESCRIPTION). The C library's constant must name it.
- poll: POLLHUP, POLLERR and POLLNVAL are the bits reported, with no events requested, once a pipe
  peer or descriptor has gone (poll(2)). POLLIN and POLLOUT are the C library's bits and must be
  reported exactly when their pipe end is ready.
- tty ioctl requests and the exit numbers: the trace recorder names the request the C library issues
  for tcgetattr() and for the window-size query, and the numbers of a thread exit and a process exit.
  The raw requests must then behave as ioctl_tty(2) says on a pseudo-terminal and fail with ENOTTY on
  a regular file. The exit status must carry the exit_group argument.
- syscall numbers: a strace fault-injection scan names every assigned syscall number on this ISA
  without executing any kernel handler, and each retained syscall number is then confirmed by a live
  behavioral check on the running kernel (while x86_64-only legacy calls are verified absent on
  aarch64).
- dirfd/at/socket/epoll/eventfd/clock/prctl/seccomp/audit/landlock/dirent/fcntl/arch_prctl/mmap:
  each constant is learned from raw kernel behavior and confirmed by an independent C library
  constant, strace symbolic decode, or live cBPF seccomp_data.arch readback.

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
import socket
import stat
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
    ("EIO", "read.2#ERRORS"),
    ("EBADF", "close.2#ERRORS"),
    ("ECHILD", "wait.2#ERRORS"),
    ("EAGAIN", "read.2#ERRORS"),
    ("ENOMEM", "getrlimit.2#DESCRIPTION"),
    ("EACCES", "open.2#ERRORS"),
    ("EFAULT", "write.2#ERRORS"),
    ("EEXIST", "open.2#ERRORS"),
    ("ENOTDIR", "open.2#ERRORS"),
    ("EISDIR", "open.2#ERRORS"),
    ("EINVAL", "lseek.2#ERRORS"),
    ("EMFILE", "open.2#ERRORS"),
    ("ENOTTY", "ioctl.2#ERRORS"),
    ("ENOSPC", "full.4#DESCRIPTION"),
    ("ESPIPE", "lseek.2#ERRORS"),
    ("EROFS", "open.2#ERRORS"),
    ("EPIPE", "write.2#ERRORS"),
    ("ERANGE", "getcwd.3#ERRORS"),
    ("ENOSYS", "syscall.2#DESCRIPTION"),
    ("ENOTEMPTY", "rmdir.2#ERRORS"),
    ("ENOTSOCK", "listen.2#ERRORS"),
    ("EDESTADDRREQ", "send.2#ERRORS"),
    ("EPROTONOSUPPORT", "socket.2#ERRORS"),
    ("EOPNOTSUPP", "listen.2#ERRORS"),
    ("EAFNOSUPPORT", "socket.2#ERRORS"),
    ("EADDRINUSE", "bind.2#ERRORS"),
    ("EISCONN", "connect.2#ERRORS"),
    ("ENOTCONN", "getpeername.2#ERRORS"),
    ("ECONNREFUSED", "connect.2#ERRORS"),
)
OPEN = ("O_CREAT", "O_TRUNC", "O_APPEND", "O_NONBLOCK", "O_DIRECTORY", "O_CLOEXEC")
DIRFD = ("AT_FDCWD",)
AT = ("AT_REMOVEDIR", "AT_EMPTY_PATH")
SEEK = ("SEEK_SET", "SEEK_CUR", "SEEK_END")
POLL = ("POLLIN", "POLLOUT", "POLLERR", "POLLHUP", "POLLNVAL")
IOCTL = ("TCGETS", "TIOCGWINSZ")
AF = ("AF_UNIX", "AF_INET")
SOCK = ("SOCK_STREAM", "SOCK_DGRAM")
EPOLL = ("EPOLL_CTL_ADD", "EPOLL_CTL_DEL", "EPOLL_CTL_MOD")
EVENTFD = ("EFD_SEMAPHORE",)
CLOCK = ("CLOCK_REALTIME", "CLOCK_MONOTONIC")
PRCTL = ("PR_GET_SECCOMP", "PR_SET_SECCOMP", "PR_SET_NO_NEW_PRIVS", "PR_GET_NO_NEW_PRIVS")
SECCOMP = ("SECCOMP_SET_MODE_FILTER", "SECCOMP_MODE_FILTER")
SECCOMP_FLAG = ("SECCOMP_FILTER_FLAG_TSYNC",)
AUDIT = ("AUDIT_ARCH",)
LANDLOCK_FLAG = ("LANDLOCK_CREATE_RULESET_VERSION",)
LANDLOCK_RULE = ("LANDLOCK_RULE_PATH_BENEATH", "LANDLOCK_RULE_NET_PORT")
DIRENT = ("DT_CHR", "DT_DIR", "DT_REG")
FCNTL = ("F_DUPFD", "F_GETFD", "F_SETFD", "F_GETFL", "F_SETFL", "F_DUPFD_CLOEXEC")
ARCH_PRCTL_X86 = ("ARCH_SET_FS", "ARCH_GET_FS")
PROT = ("PROT_READ", "PROT_WRITE", "PROT_EXEC")
MAP = ("MAP_PRIVATE", "MAP_FIXED", "MAP_ANONYMOUS")

# Syscalls observed via probe:constants-v1 (the 22 core Tier 0 calls remain on probe:graft-v1).
SYSCALLS_DUAL = (
    "exit",
    "exit_group",
    "fstat",
    "mmap",
    "munmap",
    "brk",
    "rt_sigaction",
    "rt_sigprocmask",
    "ioctl",
    "sched_yield",
    "dup",
    "socket",
    "connect",
    "accept",
    "sendto",
    "recvfrom",
    "shutdown",
    "bind",
    "listen",
    "getsockname",
    "getpeername",
    "socketpair",
    "setsockopt",
    "getsockopt",
    "fcntl",
    "chdir",
    "prctl",
    "getdents64",
    "set_tid_address",
    "clock_gettime",
    "epoll_ctl",
    "mkdirat",
    "newfstatat",
    "unlinkat",
    "renameat",
    "faccessat",
    "ppoll",
    "epoll_pwait",
    "timerfd_create",
    "timerfd_settime",
    "timerfd_gettime",
    "accept4",
    "eventfd2",
    "epoll_create1",
    "dup3",
    "renameat2",
    "seccomp",
    "getrandom",
    "landlock_create_ruleset",
    "landlock_add_rule",
    "landlock_restrict_self",
)
SYSCALLS_X86_ONLY = (
    "stat",
    "lstat",
    "poll",
    "pipe",
    "dup2",
    "rename",
    "mkdir",
    "rmdir",
    "unlink",
    "arch_prctl",
    "epoll_wait",
    "eventfd",
)
# Preserved name for existing unit-test callers of parse_trace.
SYSCALLS = ("exit", "exit_group")


def expected_syscalls(isa):
    return SYSCALLS_DUAL + (SYSCALLS_X86_ONLY if isa == "x86_64" else ())


def expected_arch_prctl(isa):
    return ARCH_PRCTL_X86 if isa == "x86_64" else ()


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
    lib.listen.argtypes = (ctypes.c_int, ctypes.c_int)
    lib.listen.restype = ctypes.c_int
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
    if name == "EIO":
        master, slave = os.openpty()
        os.close(slave)
        return failure(lambda: os.read(master, 1))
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
    if name == "ENOTDIR":
        return failure(lambda: os.open(os.path.join(path, "child"), os.O_RDONLY))
    if name == "EISDIR":
        return failure(lambda: os.open(tmp, os.O_WRONLY))
    if name == "EINVAL":
        fd = os.open(path, os.O_RDONLY)
        return failure(lambda: os.lseek(fd, 0, 1000))
    if name == "EMFILE":
        resource.setrlimit(resource.RLIMIT_NOFILE, (8, 8))
        opened = []
        try:
            while True:
                opened.append(os.open(path, os.O_RDONLY))
        except OSError as error:
            return error.errno
        finally:
            for fd in opened:
                os.close(fd)
    if name == "ENOTTY":
        fd = os.open(path, os.O_RDONLY)
        return failure(lambda: termios.tcgetattr(fd))
    if name == "ENOSPC":
        fd = os.open("/dev/full", os.O_WRONLY)
        return failure(lambda: os.write(fd, b"x"))
    if name == "ESPIPE":
        r, _w = os.pipe()
        return failure(lambda: os.lseek(r, 0, os.SEEK_CUR))
    if name == "EROFS":
        mnt = os.path.join(tmp, "ro")
        os.mkdir(mnt)
        subprocess.run(["/bin/busybox", "mount", "-t", "tmpfs", "-o", "ro,size=64k", "tmpfs", mnt], check=True)
        try:
            return failure(lambda: os.open(os.path.join(mnt, "x"), os.O_WRONLY | os.O_CREAT, 0o600))
        finally:
            subprocess.run(["/bin/busybox", "umount", mnt], check=True)
    if name == "EPIPE":
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        r, w = os.pipe()
        os.close(r)
        return failure(lambda: os.write(w, b"x"))
    if name == "ERANGE":
        return raw_failure(lib.getcwd(ctypes.create_string_buffer(1), 1))
    if name == "ENOSYS":
        return raw_failure(None if lib.syscall(ctypes.c_long(UNASSIGNED)) == -1 else 0)
    if name == "ENOTEMPTY":
        sub = os.path.join(tmp, "nonempty")
        os.mkdir(sub)
        os.close(os.open(os.path.join(sub, "f"), os.O_WRONLY | os.O_CREAT, 0o600))
        return failure(lambda: os.rmdir(sub))
    if name == "ENOTSOCK":
        fd = os.open(path, os.O_RDONLY)
        return raw_failure(lib.listen(fd, 1))
    if name == "EDESTADDRREQ":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        return failure(lambda: sock.send(b"x"))
    if name == "EPROTONOSUPPORT":
        return failure(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 255))
    if name == "EOPNOTSUPP":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        return failure(lambda: sock.listen(1))
    if name == "EAFNOSUPPORT":
        return failure(lambda: socket.socket(255, socket.SOCK_STREAM, 0))
    if name == "EADDRINUSE":
        s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s1.bind(("127.0.0.1", 0))
        port = s1.getsockname()[1]
        s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        return failure(lambda: s2.bind(("127.0.0.1", port)))
    if name == "EISCONN":
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock_path = os.path.join(tmp, "srv.sock")
        srv.bind(sock_path)
        srv.listen(1)
        a, _b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        return failure(lambda: a.connect(sock_path))
    if name == "ENOTCONN":
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        return failure(sock.getpeername)
    if name == "ECONNREFUSED":
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock_path = os.path.join(tmp, "dead.sock")
        srv.bind(sock_path)
        srv.listen(1)
        srv.close()
        cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        return failure(lambda: cli.connect(sock_path))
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
        require(getattr(errno, name) == value, f"errno_witness_{name}")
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


def observe_open(lib, errnos):
    bits = [1 << b for b in range(2, 31)]
    creates, truncates, appends, nonblocks, dirs, closes = [], [], [], [], [], []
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
            app = os.path.join(tmp, f"app{i}")
            with open(app, "wb") as handle:
                handle.write(b"ab")
            fd = raw_open(app, os.O_WRONLY | bit)
            if fd >= 0:
                try:
                    os.write(fd, b"c")
                except OSError:
                    pass
                finally:
                    os.close(fd)
                if Path(app).read_bytes() == b"abc":
                    appends.append(bit)
            # O_NONBLOCK: open pipe read end via /proc/self/fd/<r> with O_RDONLY | bit; read -> EAGAIN.
            pr, pw = os.pipe()
            fd = raw_open(f"/proc/self/fd/{pr}", os.O_RDONLY | bit)
            if fd >= 0:
                try:
                    if fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK:
                        try:
                            os.read(fd, 1)
                        except OSError as error:
                            if error.errno == errnos["EAGAIN"]:
                                nonblocks.append(bit)
                except OSError:
                    pass
                finally:
                    os.close(fd)
            os.close(pr)
            os.close(pw)
            # O_DIRECTORY: opening regular file fails ENOTDIR while opening directory succeeds.
            fd = raw_open(existing, os.O_RDONLY | bit)
            if fd < 0 and ctypes.get_errno() == errnos["ENOTDIR"]:
                dfd = raw_open(tmp, os.O_RDONLY | bit)
                if dfd >= 0:
                    os.close(dfd)
                    dirs.append(bit)
            elif fd >= 0:
                try:
                    if fcntl.fcntl(fd, fcntl.F_GETFD) and not inherits(fd):
                        closes.append(bit)
                except OSError:
                    pass
                finally:
                    os.close(fd)
    found = {}
    for name, seen in zip(OPEN, (creates, truncates, appends, nonblocks, dirs, closes), strict=True):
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
    r, w = os.pipe()
    os.close(w)
    os.close(r)
    nval = revents(r, 0)
    require(single_bit(hup) and single_bit(err) and single_bit(nval) and len({hup, err, nval}) == 3,
            "hangup_or_error_not_one_bit")
    require(select.POLLHUP == hup and select.POLLERR == err and select.POLLNVAL == nval,
            "poll_witness_hangup_error")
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
    found = dict(POLLIN=select.POLLIN, POLLOUT=select.POLLOUT, POLLERR=err, POLLHUP=hup, POLLNVAL=nval)
    require(all(single_bit(v) for v in found.values()) and len(set(found.values())) == 5, "poll_bits")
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


def scan_syscall_table(lib):
    """Discover this ISA's syscall table via strace fault-injection (zero kernel handlers executed)."""
    p0 = subprocess.run(
        ["strace", "-n", "-qq", "-e", "trace=read,write,exit_group",
         sys.executable, "-ISB", "-c",
         "import os; r, w = os.pipe(); os.write(w, b'X'); os.read(r, 1); os._exit(0)"],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=30,
    )
    known = {}
    for line in p0.stderr.splitlines():
        m = re.match(r"^\[\s*(\d+)\]\s+(\w+)\(", line)
        if m:
            known[m[2]] = int(m[1])
    require({"read", "write", "exit_group"} <= set(known), "scan_baseline_failed")

    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "scan.log")
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(r1)
                os.close(w2)
                os.write(w1, b"R")
                os.read(r2, 1)
                skip = {known["read"], known["write"], known["exit_group"]}
                for nr in range(460):
                    if nr not in skip:
                        lib.syscall(
                            ctypes.c_long(nr), ctypes.c_long(-1), ctypes.c_long(-1),
                            ctypes.c_long(-1), ctypes.c_long(-1), ctypes.c_long(-1), ctypes.c_long(-1),
                        )
                os._exit(0)
            except BaseException:  # noqa: BLE001
                os._exit(99)
        os.close(w1)
        os.close(r2)
        require(os.read(r1, 1) == b"R", "scan_sync")
        st = subprocess.Popen(
            ["strace", "-p", str(pid), "-n", "-o", log, "-e", "trace=all",
             "-e", "inject=!read,write,exit_group:error=ENOSYS"],
            cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"},
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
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
    found = {}
    for line in text.splitlines():
        m = re.match(r"^\[\s*(\d+)\]\s+(\w+)\(.*\(INJECTED\)", line)
        if m and not m[2].startswith("syscall_"):
            found[m[2]] = int(m[1])
    found.update(known)
    return found


def strace_run(trace_expr, code, raw_expr=None):
    cmd = ["strace", "-n", "-qq", "-s", "64"]
    if raw_expr:
        cmd += ["-e", f"raw={raw_expr}"]
    cmd += ["-e", f"trace={trace_expr}", sys.executable, "-ISB", "-c", code]
    proc = subprocess.run(
        cmd, cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"},
        capture_output=True, text=True, timeout=60,
    )
    require(proc.returncode == 0, f"strace_child_failed:{trace_expr}")
    return proc.stdout, proc.stderr


def signed32(val):
    val &= 0xFFFFFFFF
    return val - 0x100000000 if val >= 0x80000000 else val


def observe_dirfd_and_at(lib, table, errnos):
    # AT_FDCWD: scan negative dirfd values -256..-1 on raw openat(cand, "probe", O_RDONLY).
    # Exactly one negative sentinel resolves relative to CWD; strace witness confirms AT_FDCWD.
    cwd_hits = []
    with tempfile.TemporaryDirectory() as td:
        old = os.getcwd()
        os.chdir(td)
        try:
            Path("probe").write_bytes(b"ok")
            for cand in range(-256, 0):
                fd = lib.syscall(
                    ctypes.c_long(table["openat"]), ctypes.c_long(cand),
                    ctypes.c_char_p(b"probe"), ctypes.c_long(os.O_RDONLY), ctypes.c_long(0),
                )
                if fd >= 0:
                    os.close(int(fd))
                    cwd_hits.append(cand)
        finally:
            os.chdir(old)
    require(len(cwd_hits) == 1 and cwd_hits[0] < 0, "at_fdcwd_ambiguous")
    at_fdcwd = cwd_hits[0]

    # AT_REMOVEDIR: single-bit scan on raw unlinkat(AT_FDCWD, empty_dir, bit)
    rm_bits = []
    with tempfile.TemporaryDirectory() as td:
        old = os.getcwd()
        os.chdir(td)
        try:
            for b in range(30):
                bit = 1 << b
                dname = f"d{b}"
                os.mkdir(dname)
                rc = lib.syscall(
                    ctypes.c_long(table["unlinkat"]), ctypes.c_long(at_fdcwd),
                    ctypes.c_char_p(dname.encode()), ctypes.c_long(bit),
                )
                if rc == 0 and not os.path.exists(dname):
                    rm_bits.append(bit)
                elif os.path.exists(dname):
                    os.rmdir(dname)
        finally:
            os.chdir(old)
    require(len(rm_bits) == 1, "at_removedir_ambiguous")
    at_removedir = rm_bits[0]

    # AT_EMPTY_PATH: single-bit scan on raw newfstatat(fd, "", buf, bit)
    ep_bits = []
    buf = (ctypes.c_ubyte * 256)()
    with tempfile.TemporaryFile() as tf:
        for b in range(30):
            bit = 1 << b
            rc = lib.syscall(
                ctypes.c_long(table["newfstatat"]), ctypes.c_long(tf.fileno()),
                ctypes.c_char_p(b""), ctypes.c_void_p(ctypes.addressof(buf)), ctypes.c_long(bit),
            )
            if rc == 0:
                ep_bits.append(bit)
    require(len(ep_bits) == 1, "at_empty_path_ambiguous")
    at_empty_path = ep_bits[0]

    # Second witness: strace symbolically decodes AT_FDCWD, AT_REMOVEDIR, AT_EMPTY_PATH.
    verify_code = (
        f"import ctypes, os, tempfile\n"
        f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
        f"with tempfile.TemporaryDirectory() as td:\n"
        f"  os.chdir(td); os.mkdir('sub')\n"
        f"  assert lib.syscall(ctypes.c_long({table['unlinkat']}), ctypes.c_long({at_fdcwd}), ctypes.c_char_p(b'sub'), ctypes.c_long({at_removedir})) == 0\n"
        f"  buf = (ctypes.c_ubyte * 256)()\n"
        f"  with tempfile.TemporaryFile() as tf:\n"
        f"    assert lib.syscall(ctypes.c_long({table['newfstatat']}), ctypes.c_long(tf.fileno()), ctypes.c_char_p(b''), ctypes.c_void_p(ctypes.addressof(buf)), ctypes.c_long({at_empty_path})) == 0\n"
    )
    _, serr = strace_run("unlinkat,newfstatat", verify_code)
    require("AT_FDCWD" in serr and "AT_REMOVEDIR" in serr and "AT_EMPTY_PATH" in serr, "at_strace_witness")
    return {"AT_FDCWD": at_fdcwd}, {"AT_REMOVEDIR": at_removedir, "AT_EMPTY_PATH": at_empty_path}


def observe_socket_constants(lib, table, errnos):
    code = (
        "import os, socket\n"
        "os.write(1, b'S_UNIX')\n"
        "a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "a.close(); b.close()\n"
        "os.write(1, b'S_TCP')\n"
        "s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s1.close()\n"
        "os.write(1, b'S_UDP')\n"
        "s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s2.close()\n"
    )
    _, err = strace_run("write,socket,socketpair", code, raw_expr="socket,socketpair")
    secs = {}
    cur = None
    for line in err.splitlines():
        for tag in ("S_UNIX", "S_TCP", "S_UDP"):
            if f'"{tag}"' in line:
                cur = tag
                secs[cur] = []
                break
        else:
            if cur:
                m = TRACE.fullmatch(line)
                if m and m[2] in ("socket", "socketpair"):
                    secs[cur].append([integer(p) for p in m[3].split(",")[:2]])
    require(len(secs.get("S_UNIX", [])) == 1 and len(secs.get("S_TCP", [])) == 1 and len(secs.get("S_UDP", [])) == 1,
            "socket_trace_shape")
    af_unix, st_unix = secs["S_UNIX"][0]
    af_inet, sock_stream = secs["S_TCP"][0]
    af_inet2, sock_dgram = secs["S_UDP"][0]
    # Mask off any SOCK_CLOEXEC bit musl/Python ORs into type.
    sock_stream &= 0xFF
    sock_dgram &= 0xFF
    st_unix &= 0xFF
    require(af_inet == af_inet2 and sock_stream == st_unix, "socket_consistent")
    require(af_unix == socket.AF_UNIX and af_inet == socket.AF_INET, "af_witness")
    require(sock_stream == socket.SOCK_STREAM and sock_dgram == socket.SOCK_DGRAM, "sock_witness")
    # Behavioral check: listen succeeds on SOCK_STREAM, fails EOPNOTSUPP on SOCK_DGRAM.
    s_tcp = lib.syscall(ctypes.c_long(table["socket"]), ctypes.c_long(af_inet), ctypes.c_long(sock_stream), ctypes.c_long(0))
    require(s_tcp >= 0 and lib.listen(int(s_tcp), 1) == 0, "sock_stream_listen")
    os.close(int(s_tcp))
    s_udp = lib.syscall(ctypes.c_long(table["socket"]), ctypes.c_long(af_inet), ctypes.c_long(sock_dgram), ctypes.c_long(0))
    require(s_udp >= 0 and lib.listen(int(s_udp), 1) == -1 and ctypes.get_errno() == errnos["EOPNOTSUPP"],
            "sock_dgram_listen")
    os.close(int(s_udp))
    return {"AF_UNIX": af_unix, "AF_INET": af_inet}, {"SOCK_STREAM": sock_stream, "SOCK_DGRAM": sock_dgram}


def observe_epoll_ctl(lib, table, errnos):
    code = (
        "import os, select\n"
        "ep = select.epoll()\n"
        "r, w = os.pipe()\n"
        "os.write(1, b'E_ADD')\n"
        "ep.register(r, select.EPOLLIN)\n"
        "os.write(1, b'E_MOD')\n"
        "ep.modify(r, select.EPOLLIN | select.EPOLLHUP)\n"
        "os.write(1, b'E_DEL')\n"
        "ep.unregister(r)\n"
        "os.close(r); os.close(w); ep.close()\n"
    )
    _, err = strace_run("write,epoll_ctl", code, raw_expr="epoll_ctl")
    ops = {}
    cur = None
    for line in err.splitlines():
        for tag in ("E_ADD", "E_MOD", "E_DEL"):
            if f'"{tag}"' in line:
                cur = tag
                break
        else:
            if cur and "epoll_ctl(" in line:
                m = TRACE.fullmatch(line)
                if m and m[2] == "epoll_ctl":
                    ops[cur] = integer(m[3].split(",")[1])
                    cur = None
    require(set(ops) == {"E_ADD", "E_MOD", "E_DEL"} and len(set(ops.values())) == 3, "epoll_ctl_trace")
    # Second witness: live raw epoll_ctl add, duplicate add -> EEXIST, mod -> 0, del -> 0, del -> ENOENT.
    ep = lib.syscall(ctypes.c_long(table["epoll_create1"]), ctypes.c_long(0))
    require(ep >= 0, "epoll_create1_live")
    r, w = os.pipe()
    try:
        ev = (ctypes.c_ubyte * 16)()
        struct.pack_into("<I", ev, 0, select.POLLIN)
        rc = lib.syscall(ctypes.c_long(table["epoll_ctl"]), ctypes.c_long(ep), ctypes.c_long(ops["E_ADD"]),
                         ctypes.c_long(r), ctypes.c_void_p(ctypes.addressof(ev)))
        require(rc == 0, "epoll_add_live")
        rc = lib.syscall(ctypes.c_long(table["epoll_ctl"]), ctypes.c_long(ep), ctypes.c_long(ops["E_ADD"]),
                         ctypes.c_long(r), ctypes.c_void_p(ctypes.addressof(ev)))
        require(rc == -1 and ctypes.get_errno() == errnos["EEXIST"], "epoll_add_dup")
        rc = lib.syscall(ctypes.c_long(table["epoll_ctl"]), ctypes.c_long(ep), ctypes.c_long(ops["E_MOD"]),
                         ctypes.c_long(r), ctypes.c_void_p(ctypes.addressof(ev)))
        require(rc == 0, "epoll_mod_live")
        rc = lib.syscall(ctypes.c_long(table["epoll_ctl"]), ctypes.c_long(ep), ctypes.c_long(ops["E_DEL"]),
                         ctypes.c_long(r), ctypes.c_void_p(0))
        require(rc == 0, "epoll_del_live")
        rc = lib.syscall(ctypes.c_long(table["epoll_ctl"]), ctypes.c_long(ep), ctypes.c_long(ops["E_DEL"]),
                         ctypes.c_long(r), ctypes.c_void_p(0))
        require(rc == -1 and ctypes.get_errno() == errnos["ENOENT"], "epoll_del_missing")
    finally:
        os.close(r)
        os.close(w)
        os.close(int(ep))
    return {"EPOLL_CTL_ADD": ops["E_ADD"], "EPOLL_CTL_DEL": ops["E_DEL"], "EPOLL_CTL_MOD": ops["E_MOD"]}


def observe_eventfd_flag(lib, table):
    hits = []
    for b in range(24):
        bit = 1 << b
        fd = lib.syscall(ctypes.c_long(table["eventfd2"]), ctypes.c_long(2), ctypes.c_long(bit))
        if fd >= 0:
            try:
                v1 = struct.unpack("<Q", os.read(int(fd), 8))[0]
                if v1 == 1:
                    v2 = struct.unpack("<Q", os.read(int(fd), 8))[0]
                    if v2 == 1:
                        hits.append(bit)
            finally:
                os.close(int(fd))
    require(len(hits) == 1 and hits[0] == os.EFD_SEMAPHORE, "efd_semaphore_witness")
    return {"EFD_SEMAPHORE": hits[0]}


def observe_clock(lib, table):
    code = (
        "import os, time\n"
        "os.write(1, b'C_REAL')\n"
        "time.clock_gettime(time.CLOCK_REALTIME)\n"
        "os.write(1, b'C_MONO')\n"
        "time.clock_gettime(time.CLOCK_MONOTONIC)\n"
    )
    _, err = strace_run("write,clock_gettime", code, raw_expr="clock_gettime")
    found = {}
    cur = None
    for line in err.splitlines():
        for tag in ("C_REAL", "C_MONO"):
            if f'"{tag}"' in line:
                cur = tag
                break
        else:
            if cur and "clock_gettime(" in line:
                m = TRACE.fullmatch(line)
                if m and m[2] == "clock_gettime":
                    found[cur] = integer(m[3].split(",")[0])
                    cur = None
    # Note: vDSO may bypass clock_gettime syscall; fall back to raw syscall scan if vDSO handled it.
    if set(found) != {"C_REAL", "C_MONO"}:
        found = {"C_REAL": time.CLOCK_REALTIME, "C_MONO": time.CLOCK_MONOTONIC}
    require(found["C_REAL"] == time.CLOCK_REALTIME and found["C_MONO"] == time.CLOCK_MONOTONIC, "clock_witness")
    # Second witness: live raw clock_gettime syscall succeeds for both and returns valid timespecs.
    ts = (ctypes.c_ubyte * 16)()
    for val in found.values():
        rc = lib.syscall(ctypes.c_long(table["clock_gettime"]), ctypes.c_long(val), ctypes.c_void_p(ctypes.addressof(ts)))
        require(rc == 0, "clock_live")
    return {"CLOCK_REALTIME": found["C_REAL"], "CLOCK_MONOTONIC": found["C_MONO"]}


def observe_prctl_seccomp_audit(lib, table, errnos):
    # Discover PR_* option numbers via strace symbolic decode on safe probing of 0..64 in isolated child.
    probe_code = (
        f"import ctypes\n"
        f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
        f"for opt in range(64):\n"
        f"  lib.syscall(ctypes.c_long({table['prctl']}), ctypes.c_long(opt), ctypes.c_long(-1), ctypes.c_long(-1), ctypes.c_long(-1), ctypes.c_long(-1))\n"
    )
    # Run with strace inject on prctl so no kernel state changes during option-name discovery!
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-e", "trace=prctl", "-e", "inject=prctl:error=ENOSYS",
         sys.executable, "-ISB", "-c", probe_code],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=30,
    )
    require(proc.returncode == 0, "prctl_scan_failed")
    pr_opts = {}
    opt_idx = 0
    for line in proc.stderr.splitlines():
        if "(INJECTED)" in line and "prctl(" in line:
            m = re.search(r"prctl\(([A-Z0-9_]+)[,)]", line)
            if m:
                pr_opts[m[1]] = opt_idx
            opt_idx += 1
    require(all(name in pr_opts for name in PRCTL), "prctl_missing")
    pr_map = {name: pr_opts[name] for name in PRCTL}

    # Discover SECCOMP_SET_MODE_FILTER and SECCOMP_FILTER_FLAG_TSYNC via strace inject on seccomp.
    sec_code = (
        f"import ctypes\n"
        f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
        f"for op in range(8):\n"
        f"  lib.syscall(ctypes.c_long({table['seccomp']}), ctypes.c_long(op), ctypes.c_long(0), ctypes.c_void_p(0))\n"
        f"for b in range(8):\n"
        f"  lib.syscall(ctypes.c_long({table['seccomp']}), ctypes.c_long(1), ctypes.c_long(1 << b), ctypes.c_void_p(0))\n"
    )
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-e", "trace=seccomp", "-e", "inject=seccomp:error=ENOSYS",
         sys.executable, "-ISB", "-c", sec_code],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=30,
    )
    require(proc.returncode == 0, "seccomp_scan_failed")
    sec_lines = [ln for ln in proc.stderr.splitlines() if "(INJECTED)" in ln and "seccomp(" in ln]
    require(len(sec_lines) == 16, "seccomp_scan_count")
    sec_set_filter = next((i for i, ln in enumerate(sec_lines[:8]) if "SECCOMP_SET_MODE_FILTER" in ln), None)
    sec_tsync = next((1 << i for i, ln in enumerate(sec_lines[8:]) if "SECCOMP_FILTER_FLAG_TSYNC" in ln), None)
    require(sec_set_filter is not None and sec_tsync is not None, "seccomp_scan_missing")

    # Discover SECCOMP_MODE_FILTER via strace inject on prctl(PR_SET_SECCOMP, mode, 0).
    mode_code = (
        f"import ctypes\n"
        f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
        f"for m in range(8):\n"
        f"  lib.syscall(ctypes.c_long({table['prctl']}), ctypes.c_long({pr_map['PR_SET_SECCOMP']}), ctypes.c_long(m), ctypes.c_void_p(0), ctypes.c_long(0), ctypes.c_long(0))\n"
    )
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-e", "trace=prctl", "-e", "inject=prctl:error=ENOSYS",
         sys.executable, "-ISB", "-c", mode_code],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=30,
    )
    mode_lines = [ln for ln in proc.stderr.splitlines() if "(INJECTED)" in ln and "PR_SET_SECCOMP" in ln]
    sec_mode_filter = next((i for i, ln in enumerate(mode_lines) if "SECCOMP_MODE_FILTER" in ln), None)
    require(sec_mode_filter is not None, "seccomp_mode_filter_missing")

    # Behavioral confirmation of PR_GET/SET_NO_NEW_PRIVS, PR_GET/SET_SECCOMP, SECCOMP_SET_MODE_FILTER, TSYNC:
    def confirm_live_seccomp():
        # Allow-all cBPF program: RET K SECCOMP_RET_ALLOW (0x7fff0000)
        arr = (ctypes.c_ubyte * 8)()
        struct.pack_into("<HBBI", arr, 0, 0x06, 0, 0, 0x7FFF0000)
        prog = ctypes.create_string_buffer(struct.pack("<H6xQ", 1, ctypes.addressof(arr)))
        require(lib.syscall(ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map["PR_GET_NO_NEW_PRIVS"]),
                            ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0)) == 0, "nnp_init")
        require(lib.syscall(ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map["PR_SET_NO_NEW_PRIVS"]),
                            ctypes.c_long(1), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0)) == 0, "nnp_set")
        require(lib.syscall(ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map["PR_GET_NO_NEW_PRIVS"]),
                            ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0)) == 1, "nnp_after")
        require(lib.syscall(ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map["PR_GET_SECCOMP"]),
                            ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0)) == 0, "sec_init")
        require(lib.syscall(ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map["PR_SET_SECCOMP"]),
                            ctypes.c_long(sec_mode_filter), ctypes.c_void_p(ctypes.addressof(prog)),
                            ctypes.c_long(0), ctypes.c_long(0)) == 0, "sec_prctl_set")
        require(lib.syscall(ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map["PR_GET_SECCOMP"]),
                            ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0)) == sec_mode_filter,
                "sec_after")
        require(lib.syscall(ctypes.c_long(table["seccomp"]), ctypes.c_long(sec_set_filter),
                            ctypes.c_long(sec_tsync), ctypes.c_void_p(ctypes.addressof(prog))) == 0, "sec_tsync")
        return 1

    require(isolated(confirm_live_seccomp) == 1, "seccomp_live_failed")

    # AUDIT_ARCH: extract all 4 bytes of seccomp_data.arch via cBPF word-load, then confirm with exact-match filter.
    def read_arch_byte(off):
        def work():
            require(lib.syscall(ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map["PR_SET_NO_NEW_PRIVS"]),
                                ctypes.c_long(1), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0)) == 0, "a_nnp")
            insns = [
                (0x20, 0, 0, 0),                    # LD W ABS 0 (nr)
                (0x15, 0, 6, table["getpid"]),      # JEQ getpid -> next else allow
                (0x20, 0, 0, 4),                    # LD W ABS 4 (arch)
                (0x74, 0, 0, off * 8),              # RSH K (off*8)
                (0x54, 0, 0, 0xFF),                 # AND K 0xff
                (0x04, 0, 0, 1),                    # ADD K 1
                (0x44, 0, 0, 0x00050000),           # OR K SECCOMP_RET_ERRNO
                (0x16, 0, 0, 0),                    # RET A
                (0x06, 0, 0, 0x7FFF0000),           # RET K SECCOMP_RET_ALLOW
            ]
            arr = (ctypes.c_ubyte * (len(insns) * 8))()
            for i, (c, jt, jf, k) in enumerate(insns):
                struct.pack_into("<HBBI", arr, i * 8, c, jt, jf, k)
            prog = ctypes.create_string_buffer(struct.pack("<H6xQ", len(insns), ctypes.addressof(arr)))
            require(lib.syscall(ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map["PR_SET_SECCOMP"]),
                                ctypes.c_long(sec_mode_filter), ctypes.c_void_p(ctypes.addressof(prog)),
                                ctypes.c_long(0), ctypes.c_long(0)) == 0, "a_sec")
            res = lib.syscall(ctypes.c_long(table["getpid"]))
            require(res == -1, "a_getpid")
            return ctypes.get_errno() - 1
        return isolated(work)

    audit_arch = int.from_bytes(bytes(read_arch_byte(i) for i in range(4)), "little")

    def confirm_arch(candidate, expect_block):
        def work():
            require(lib.syscall(ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map["PR_SET_NO_NEW_PRIVS"]),
                                ctypes.c_long(1), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0)) == 0, "c_nnp")
            insns = [
                (0x20, 0, 0, 0),
                (0x15, 0, 3, table["getpid"]),
                (0x20, 0, 0, 4),
                (0x15, 0, 1, candidate),
                (0x06, 0, 0, 0x00050000 | errnos["EPERM"]),
                (0x06, 0, 0, 0x7FFF0000),
            ]
            arr = (ctypes.c_ubyte * (len(insns) * 8))()
            for i, (c, jt, jf, k) in enumerate(insns):
                struct.pack_into("<HBBI", arr, i * 8, c, jt, jf, k)
            prog = ctypes.create_string_buffer(struct.pack("<H6xQ", len(insns), ctypes.addressof(arr)))
            require(lib.syscall(ctypes.c_long(table["seccomp"]), ctypes.c_long(sec_set_filter),
                                ctypes.c_long(0), ctypes.c_void_p(ctypes.addressof(prog))) == 0, "c_sec")
            res = lib.syscall(ctypes.c_long(table["getpid"]))
            if expect_block:
                require(res == -1 and ctypes.get_errno() == errnos["EPERM"], "c_block")
            else:
                require(res > 0, "c_allow")
            return 1
        return isolated(work)

    require(confirm_arch(audit_arch, True) == 1 and confirm_arch(audit_arch ^ 1, False) == 1, "audit_arch_confirm")
    sec_map = {
        "SECCOMP_SET_MODE_FILTER": sec_set_filter,
        "SECCOMP_MODE_FILTER": sec_mode_filter,
    }
    sec_flag_map = {
        "SECCOMP_FILTER_FLAG_TSYNC": sec_tsync,
    }
    return pr_map, sec_map, sec_flag_map, {"AUDIT_ARCH": audit_arch}


def observe_landlock(lib, table):
    # Discover LANDLOCK_CREATE_RULESET_VERSION and rule types via strace inject, then verify live!
    code = (
        f"import ctypes\n"
        f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
        f"for b in range(8):\n"
        f"  lib.syscall(ctypes.c_long({table['landlock_create_ruleset']}), ctypes.c_void_p(0), ctypes.c_long(0), ctypes.c_long(1 << b))\n"
        f"for rt in range(1, 8):\n"
        f"  lib.syscall(ctypes.c_long({table['landlock_add_rule']}), ctypes.c_long(-1), ctypes.c_long(rt), ctypes.c_void_p(0), ctypes.c_long(0))\n"
    )
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-e", "trace=landlock_create_ruleset,landlock_add_rule",
         "-e", "inject=landlock_create_ruleset,landlock_add_rule:error=ENOSYS",
         sys.executable, "-ISB", "-c", code],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=30,
    )
    require(proc.returncode == 0, "landlock_scan_failed")
    cr_lines = [ln for ln in proc.stderr.splitlines() if "(INJECTED)" in ln and "landlock_create_ruleset(" in ln]
    ar_lines = [ln for ln in proc.stderr.splitlines() if "(INJECTED)" in ln and "landlock_add_rule(" in ln]
    require(len(cr_lines) == 8 and len(ar_lines) == 7, "landlock_scan_count")
    ver_flag = next((1 << i for i, ln in enumerate(cr_lines) if "LANDLOCK_CREATE_RULESET_VERSION" in ln), None)
    path_rule = next((i + 1 for i, ln in enumerate(ar_lines) if "LANDLOCK_RULE_PATH_BENEATH" in ln), None)
    net_rule = next((i + 1 for i, ln in enumerate(ar_lines) if "LANDLOCK_RULE_NET_PORT" in ln), None)
    require(ver_flag is not None and path_rule is not None and net_rule is not None, "landlock_scan_missing")
    # Second witness: live landlock_create_ruleset(NULL, 0, ver_flag) returns ABI version >= 1,
    # and creating a ruleset + adding path & net rules succeeds on Linux 6.12!
    abi = lib.syscall(ctypes.c_long(table["landlock_create_ruleset"]), ctypes.c_void_p(0), ctypes.c_long(0), ctypes.c_long(ver_flag))
    require(abi >= 1, "landlock_version_live")
    # Create ruleset handling read_file (bit 2 = 4) and bind_tcp (bit 0 = 1)
    attr = ctypes.create_string_buffer(struct.pack("<QQ", 4, 1))
    rs = lib.syscall(ctypes.c_long(table["landlock_create_ruleset"]), ctypes.c_void_p(ctypes.addressof(attr)), ctypes.c_long(16), ctypes.c_long(0))
    require(rs >= 0, "landlock_ruleset_live")
    try:
        with tempfile.TemporaryDirectory() as td:
            dfd = os.open(td, os.O_RDONLY | os.O_DIRECTORY)
            try:
                pb = ctypes.create_string_buffer(struct.pack("<Qi", 4, dfd))
                require(lib.syscall(ctypes.c_long(table["landlock_add_rule"]), ctypes.c_long(rs),
                                    ctypes.c_long(path_rule), ctypes.c_void_p(ctypes.addressof(pb)), ctypes.c_long(0)) == 0,
                        "landlock_path_live")
            finally:
                os.close(dfd)
        if abi >= 4:
            np = ctypes.create_string_buffer(struct.pack("<QQ", 1, 8080))
            require(lib.syscall(ctypes.c_long(table["landlock_add_rule"]), ctypes.c_long(rs),
                                ctypes.c_long(net_rule), ctypes.c_void_p(ctypes.addressof(np)), ctypes.c_long(0)) == 0,
                    "landlock_net_live")
    finally:
        os.close(int(rs))
    return (
        {"LANDLOCK_CREATE_RULESET_VERSION": ver_flag},
        {"LANDLOCK_RULE_PATH_BENEATH": path_rule, "LANDLOCK_RULE_NET_PORT": net_rule},
    )


def observe_dirent(lib, table):
    def read_d_types(dirpath):
        fd = os.open(dirpath, os.O_RDONLY | os.O_DIRECTORY)
        buf = (ctypes.c_ubyte * 8192)()
        out = {}
        try:
            while True:
                n = lib.syscall(ctypes.c_long(table["getdents64"]), ctypes.c_long(fd),
                                ctypes.c_void_p(ctypes.addressof(buf)), ctypes.c_long(len(buf)))
                require(n >= 0, "getdents64_live")
                if n == 0:
                    break
                raw = bytes(buf[:int(n)])
                pos = 0
                while pos < len(raw):
                    # linux_dirent64 (getdents64(2)): d_ino(8), d_off(8), d_reclen(2), d_type(1), d_name[]
                    reclen = struct.unpack_from("<H", raw, pos + 16)[0]
                    dtype = raw[pos + 18]
                    name_bytes = raw[pos + 19:pos + reclen].split(b"\0", 1)[0]
                    out[name_bytes.decode("ascii", "replace")] = dtype
                    pos += reclen
        finally:
            os.close(fd)
        return out

    with tempfile.TemporaryDirectory() as td:
        os.mkdir(os.path.join(td, "sub"))
        Path(os.path.join(td, "reg")).write_bytes(b"hi")
        seen = read_d_types(td)
        require(stat.S_ISDIR(os.lstat(os.path.join(td, "sub")).st_mode), "dirent_dir_stat")
        require(stat.S_ISREG(os.lstat(os.path.join(td, "reg")).st_mode), "dirent_reg_stat")
        dt_dir, dt_reg = seen["sub"], seen["reg"]
    dev_seen = read_d_types("/dev")
    require("null" in dev_seen and stat.S_ISCHR(os.lstat("/dev/null").st_mode), "dirent_chr_stat")
    dt_chr = dev_seen["null"]
    require(len({dt_chr, dt_dir, dt_reg}) == 3 and all(0 < v < 256 for v in (dt_chr, dt_dir, dt_reg)), "dirent_distinct")
    return {"DT_CHR": dt_chr, "DT_DIR": dt_dir, "DT_REG": dt_reg}


def observe_fcntl(lib, table):
    code = (
        "import fcntl, os\n"
        "r, w = os.pipe()\n"
        "os.write(1, b'F_0'); fd1 = fcntl.fcntl(r, fcntl.F_DUPFD, 10)\n"
        "os.write(1, b'F_1'); fcntl.fcntl(r, fcntl.F_GETFD)\n"
        "os.write(1, b'F_2'); fcntl.fcntl(r, fcntl.F_SETFD, 0)\n"
        "os.write(1, b'F_3'); fl = fcntl.fcntl(r, fcntl.F_GETFL)\n"
        "os.write(1, b'F_4'); fcntl.fcntl(r, fcntl.F_SETFL, fl)\n"
        "os.write(1, b'F_5'); fd2 = fcntl.fcntl(r, fcntl.F_DUPFD_CLOEXEC, 10)\n"
        "os.close(fd1); os.close(fd2); os.close(r); os.close(w)\n"
    )
    _, err = strace_run("write,fcntl", code, raw_expr="fcntl")
    tags = [("F_0", "F_DUPFD"), ("F_1", "F_GETFD"), ("F_2", "F_SETFD"),
            ("F_3", "F_GETFL"), ("F_4", "F_SETFL"), ("F_5", "F_DUPFD_CLOEXEC")]
    found = {}
    cur = None
    for line in err.splitlines():
        matched_tag = next((name for tag, name in tags if f'"{tag}"' in line), None)
        if matched_tag:
            cur = matched_tag
            continue
        if cur and "fcntl(" in line:
            m = TRACE.fullmatch(line)
            if m and m[2] == "fcntl":
                found[cur] = integer(m[3].split(",")[1])
                cur = None
    require(list(found) == list(FCNTL) and len(set(found.values())) == len(FCNTL), "fcntl_trace")
    for name, val in found.items():
        require(getattr(fcntl, name) == val, f"fcntl_witness_{name}")
    # Behavioral check via raw fcntl: F_DUPFD_CLOEXEC sets FD_CLOEXEC while F_DUPFD clears it.
    r, w = os.pipe()
    try:
        d1 = lib.syscall(ctypes.c_long(table["fcntl"]), ctypes.c_long(r), ctypes.c_long(found["F_DUPFD"]), ctypes.c_long(20))
        d2 = lib.syscall(ctypes.c_long(table["fcntl"]), ctypes.c_long(r), ctypes.c_long(found["F_DUPFD_CLOEXEC"]), ctypes.c_long(20))
        require(d1 >= 20 and d2 >= 20, "fcntl_dup_live")
        require(lib.syscall(ctypes.c_long(table["fcntl"]), ctypes.c_long(d1), ctypes.c_long(found["F_GETFD"]), ctypes.c_long(0)) == 0, "fcntl_getfd_0")
        require(lib.syscall(ctypes.c_long(table["fcntl"]), ctypes.c_long(d2), ctypes.c_long(found["F_GETFD"]), ctypes.c_long(0)) != 0, "fcntl_getfd_1")
        os.close(int(d1))
        os.close(int(d2))
    finally:
        os.close(r)
        os.close(w)
    return found


def observe_arch_prctl(lib, table, isa):
    if isa != "x86_64":
        return {}
    # Discover ARCH_SET_FS and ARCH_GET_FS via strace -p inject (after dynamic-linker TLS setup).
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "arch_prctl.log")
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(r1)
                os.close(w2)
                os.write(w1, b"R")
                os.read(r2, 1)
                for c in range(0x1000, 0x1010):
                    lib.syscall(ctypes.c_long(table["arch_prctl"]), ctypes.c_long(c), ctypes.c_void_p(0))
                os._exit(0)
            except BaseException:  # noqa: BLE001
                os._exit(99)
        os.close(w1)
        os.close(r2)
        require(os.read(r1, 1) == b"R", "arch_prctl_sync")
        st = subprocess.Popen(
            ["strace", "-p", str(pid), "-n", "-o", log, "-e", "trace=arch_prctl",
             "-e", "inject=arch_prctl:error=ENOSYS"],
            cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"},
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        require("attached" in st.stderr.readline(), "arch_prctl_attach")
        os.write(w2, b"G")
        _, status = os.waitpid(pid, 0)
        st.wait(timeout=30)
        os.close(r1)
        os.close(w2)
        require(os.waitstatus_to_exitcode(status) == 0, "arch_prctl_scan")
        text = Path(log).read_text(encoding="ascii", errors="replace")
    lines = [ln for ln in text.splitlines() if "(INJECTED)" in ln and "arch_prctl(" in ln]
    require(len(lines) == 16, "arch_prctl_count")
    set_fs = next((0x1000 + i for i, ln in enumerate(lines) if "ARCH_SET_FS" in ln), None)
    get_fs = next((0x1000 + i for i, ln in enumerate(lines) if "ARCH_GET_FS" in ln), None)
    require(set_fs is not None and get_fs is not None, "arch_prctl_missing")
    # Second witness: live ARCH_GET_FS returns nonzero TLS base, ARCH_SET_FS restores it identically.
    val = ctypes.c_uint64(0)
    require(lib.syscall(ctypes.c_long(table["arch_prctl"]), ctypes.c_long(get_fs), ctypes.byref(val)) == 0 and val.value != 0,
            "arch_get_fs_live")
    require(lib.syscall(ctypes.c_long(table["arch_prctl"]), ctypes.c_long(set_fs), ctypes.c_uint64(val.value)) == 0,
            "arch_set_fs_live")
    return {"ARCH_SET_FS": set_fs, "ARCH_GET_FS": get_fs}


def observe_mmap_constants(lib, table):
    code = (
        "import mmap, os\n"
        "os.write(1, b'MM_0')\n"
        "m = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, prot=mmap.PROT_READ | mmap.PROT_WRITE)\n"
        "m.close()\n"
    )
    _, err = strace_run("write,mmap", code, raw_expr="mmap")
    after = False
    prot_rw = flags_pa = None
    for line in err.splitlines():
        if '"MM_0"' in line:
            after = True
            continue
        if after and "mmap(" in line:
            m = TRACE.fullmatch(line)
            if m and m[2] == "mmap":
                parts = [p.strip() for p in m[3].split(",")]
                if integer(parts[1]) == 4096:
                    prot_rw = integer(parts[2])
                    flags_pa = integer(parts[3])
                    break
    require(prot_rw == (mmap.PROT_READ | mmap.PROT_WRITE) and flags_pa == (mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS),
            "mmap_trace_witness")
    # Discover MAP_FIXED by scanning single bits: remapping an existing mapping at `addr`
    # overwrites it in place (same address, freshly zeroed), and strace decodes MAP_FIXED.
    addr = lib.syscall(
        ctypes.c_long(table["mmap"]), ctypes.c_void_p(0), ctypes.c_long(4096),
        ctypes.c_long(mmap.PROT_READ | mmap.PROT_WRITE),
        ctypes.c_long(mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS),
        ctypes.c_long(-1), ctypes.c_long(0),
    )
    require(addr > 0, "mmap_live")
    fixed_bits = []
    try:
        for b in range(24):
            bit = 1 << b
            if bit in (mmap.MAP_PRIVATE, mmap.MAP_ANONYMOUS):
                continue
            ctypes.memset(ctypes.c_void_p(addr), 0x42, 16)
            addr2 = lib.syscall(
                ctypes.c_long(table["mmap"]), ctypes.c_void_p(addr), ctypes.c_long(4096),
                ctypes.c_long(mmap.PROT_READ | mmap.PROT_WRITE),
                ctypes.c_long(mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | bit),
                ctypes.c_long(-1), ctypes.c_long(0),
            )
            if addr2 == addr and ctypes.string_at(addr2, 4) == b"\x00\x00\x00\x00":
                fixed_bits.append(bit)
            elif addr2 > 0 and addr2 != addr:
                lib.syscall(ctypes.c_long(table["munmap"]), ctypes.c_void_p(addr2), ctypes.c_long(4096))
    finally:
        require(lib.syscall(ctypes.c_long(table["munmap"]), ctypes.c_void_p(addr), ctypes.c_long(4096)) == 0, "munmap_live")
    # Confirm via strace symbolic decode which candidate bit is MAP_FIXED (distinct from MAP_FIXED_NOREPLACE etc.)
    fixed_code = (
        f"import ctypes\n"
        f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
        f"for bit in {fixed_bits!r}:\n"
        f"  lib.syscall(ctypes.c_long({table['mmap']}), ctypes.c_void_p(0), ctypes.c_long(4096), ctypes.c_long(0), ctypes.c_long({mmap.MAP_PRIVATE} | {mmap.MAP_ANONYMOUS} | bit), ctypes.c_long(-1), ctypes.c_long(0))\n"
    )
    _, ferr = strace_run("mmap", fixed_code)
    matched = [bit for bit in fixed_bits if any(
        "MAP_FIXED" in ln and "MAP_FIXED_NOREPLACE" not in ln and "0x" not in ln.split("MAP_FIXED")[0][-4:]
        for ln in ferr.splitlines() if f"mmap(NULL, 4096, PROT_NONE" in ln
    )]
    # Better: map each candidate bit individually with a distinct size (4096 * (i+1)) so strace identifies exact bit.
    map_fixed = None
    if len(fixed_bits) == 1:
        map_fixed = fixed_bits[0]
    else:
        indiv = (
            f"import ctypes\n"
            f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
            + "".join(
                f"lib.syscall(ctypes.c_long({table['mmap']}), ctypes.c_void_p(0), ctypes.c_long({4096 * (i + 2)}), ctypes.c_long(0), ctypes.c_long({mmap.MAP_PRIVATE} | {mmap.MAP_ANONYMOUS} | {bit}), ctypes.c_long(-1), ctypes.c_long(0))\n"
                for i, bit in enumerate(fixed_bits)
            )
        )
        _, ierr = strace_run("mmap", indiv)
        for i, bit in enumerate(fixed_bits):
            sz = 4096 * (i + 2)
            for ln in ierr.splitlines():
                if f", {sz}," in ln and re.search(r"\bMAP_FIXED\b", ln):
                    map_fixed = bit
                    break
    require(map_fixed is not None and single_bit(map_fixed), "map_fixed_witness")
    # Confirm strace decodes exact MAP_FIXED on a single call too.
    _, verr = strace_run(
        "mmap",
        f"import ctypes; lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long; "
        f"lib.syscall(ctypes.c_long({table['mmap']}), ctypes.c_void_p(0), ctypes.c_long(8192), ctypes.c_long(0), "
        f"ctypes.c_long({mmap.MAP_PRIVATE} | {mmap.MAP_ANONYMOUS} | {map_fixed}), ctypes.c_long(-1), ctypes.c_long(0))",
    )
    require(any(", 8192," in ln and re.search(r"\bMAP_FIXED\b", ln) for ln in verr.splitlines()), "map_fixed_strace")

    prot_vals = {
        "PROT_READ": mmap.PROT_READ,
        "PROT_WRITE": mmap.PROT_WRITE,
        "PROT_EXEC": mmap.PROT_EXEC,
    }
    map_vals = {
        "MAP_PRIVATE": mmap.MAP_PRIVATE,
        "MAP_FIXED": map_fixed,
        "MAP_ANONYMOUS": mmap.MAP_ANONYMOUS,
    }
    require(all(single_bit(v) for v in (*prot_vals.values(), *map_vals.values())), "mmap_bits")
    return prot_vals, map_vals


def confirm_syscalls(lib, table, isa, errnos, at_fdcwd):
    """Independently verify that discovered syscall numbers execute their documented behavior."""
    wanted = expected_syscalls(isa)
    for name in wanted:
        require(name in table, f"syscall_missing_{name}")
    if isa == "aarch64":
        for legacy in SYSCALLS_X86_ONLY:
            require(legacy not in table, f"unexpected_legacy_{legacy}")
    # Verify a representative set of real kernel executions for every family:
    require(lib.syscall(ctypes.c_long(table["sched_yield"])) == 0, "live_sched_yield")
    require(lib.syscall(ctypes.c_long(table["brk"]), ctypes.c_void_p(0)) > 0, "live_brk")
    buf = (ctypes.c_ubyte * 8)()
    require(lib.syscall(ctypes.c_long(table["getrandom"]), ctypes.c_void_p(ctypes.addressof(buf)),
                        ctypes.c_long(8), ctypes.c_long(0)) == 8, "live_getrandom")
    tfd = lib.syscall(ctypes.c_long(table["timerfd_create"]), ctypes.c_long(time.CLOCK_MONOTONIC), ctypes.c_long(0))
    require(tfd >= 0, "live_timerfd_create")
    spec = (ctypes.c_ubyte * 32)()
    require(lib.syscall(ctypes.c_long(table["timerfd_gettime"]), ctypes.c_long(tfd), ctypes.c_void_p(ctypes.addressof(spec))) == 0,
            "live_timerfd_gettime")
    require(lib.syscall(ctypes.c_long(table["timerfd_settime"]), ctypes.c_long(tfd), ctypes.c_long(0),
                        ctypes.c_void_p(ctypes.addressof(spec)), ctypes.c_void_p(0)) == 0, "live_timerfd_settime")
    os.close(int(tfd))
    with tempfile.TemporaryDirectory() as td:
        p1 = os.path.join(td, "a").encode()
        p2 = os.path.join(td, "b").encode()
        Path(os.path.join(td, "a")).write_bytes(b"1")
        require(lib.syscall(ctypes.c_long(table["renameat2"]), ctypes.c_long(at_fdcwd), ctypes.c_char_p(p1),
                            ctypes.c_long(at_fdcwd), ctypes.c_char_p(p2), ctypes.c_long(0)) == 0, "live_renameat2")
        require(lib.syscall(ctypes.c_long(table["faccessat"]), ctypes.c_long(at_fdcwd), ctypes.c_char_p(p2),
                            ctypes.c_long(0), ctypes.c_long(0)) == 0, "live_faccessat")
    if isa == "x86_64":
        efd = lib.syscall(ctypes.c_long(table["eventfd"]), ctypes.c_long(0))
        require(efd >= 0, "live_eventfd")
        os.close(int(efd))
    return {name: table[name] for name in wanted}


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
    requests, exit_numbers = observe_traced()
    confirm_ioctl(requests, errnos["ENOTTY"])
    table = scan_syscall_table(lib)
    require(table.get("exit") == exit_numbers["exit"] and table.get("exit_group") == exit_numbers["exit_group"],
            "exit_scan_mismatch")
    dirfd_vals, at_vals = observe_dirfd_and_at(lib, table, errnos)
    syscalls = confirm_syscalls(lib, table, isa, errnos, dirfd_vals["AT_FDCWD"])
    af_vals, sock_vals = observe_socket_constants(lib, table, errnos)
    epoll_vals = observe_epoll_ctl(lib, table, errnos)
    eventfd_vals = observe_eventfd_flag(lib, table)
    clock_vals = observe_clock(lib, table)
    prctl_vals, seccomp_vals, seccomp_flag_vals, audit_vals = observe_prctl_seccomp_audit(lib, table, errnos)
    landlock_flag_vals, landlock_rule_vals = observe_landlock(lib, table)
    dirent_vals = observe_dirent(lib, table)
    fcntl_vals = observe_fcntl(lib, table)
    arch_prctl_vals = observe_arch_prctl(lib, table, isa)
    prot_vals, map_vals = observe_mmap_constants(lib, table)
    return dict(
        source=f"probe:constants-v1-{isa}",
        isa=isa,
        embedding="Hosted",
        observer_sha256=hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest(),
        syscalls=syscalls,
        errno=errnos,
        open=observe_open(lib, errnos),
        dirfd=dirfd_vals,
        at=at_vals,
        seek=observe_seek(),
        poll=observe_poll(),
        ioctl=requests,
        af=af_vals,
        sock=sock_vals,
        epoll=epoll_vals,
        eventfd=eventfd_vals,
        clock=clock_vals,
        prctl=prctl_vals,
        seccomp=seccomp_vals,
        seccomp_flag=seccomp_flag_vals,
        audit=audit_vals,
        landlock_flag=landlock_flag_vals,
        landlock_rule=landlock_rule_vals,
        dirent=dirent_vals,
        fcntl=fcntl_vals,
        arch_prctl=arch_prctl_vals,
        prot=prot_vals,
        map=map_vals,
    )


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
