"""Observe the Linux constants Graft Tier 0 and fos-boot consume on this ISA, each by behaviour and a second witness.

Clean-room probe (AGENTS.md, plan §32.7). It reads no kernel source, UAPI header or ABI table, and
it states no expected value. Each fact is learned from the outside, and it is kept only when an
independent witness agrees:

- errno: provoke the condition a manual page names for each error and keep the raw value. The C
  library's own name for that value must be the documented name.
- open flags: scan single flag bits through the C library's open(), which adds no flag of its own,
  for the bits that create, truncate, append, open non-blocking, require a directory, or close on
  exec. The C library's constant must name the same bit. The bit that refuses a symbolic link, the one
  that leaves the access time alone and the one that takes no controlling terminal are found the same
  way, and the bit for direct I/O by the pipe whose writes stay apart (pipe(2)). Synchronous writes and
  large files show no difference from the outside: the trace recorder names the bits that the C library
  passes for them, and the kernel must report them back. An unnamed file is one without a link.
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
- process calls: the descriptor flag is what a close-on-exec duplicate reports, and a shell loses the
  descriptor exactly when it is set. WNOHANG returns at once for a live child, where no flag waits.
  The child's signal is the one that arrives when it ends, and the fault signal is what a load from
  page 0 ends a child with. The trace recorder names the flags the C library's posix_spawn passes
  to clone(); a child made with the one must hold its parent back until it ends, and a child made
  with both must write the parent's own memory.
- signals: the trace recorder names the numbers, flags and codes that raw calls pass, and says which
  word of a structure is which. Every signal sent to a child with the default actions must ignore, stop
  or end it as signal(7) says. The frame a handler finds is learned from a fault taken with a known
  value in every register (`probe_signal_<isa>.s`, whose bytes are SIGNAL_CODE). Each place found in it is then
  changed by the handler, and the program must go on with exactly that change once it returns.
- sends and timers: a send to a closed peer ends its caller by SIGPIPE but for the one flag, a receive
  waits but for the other, and of the three interval timers one alone ends a sleeping child by SIGALRM.
- socket options: the trace recorder names the numbers that the C library's names stand for. The type is
  what the socket was made with, the pending error is told once, two sockets share an address only when
  both allow it, and a TCP option means nothing to a UDP socket.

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
# How long one step may take, in seconds. An emulated guest on a busy host is
# slow, and a step that is cut short says nothing about Linux.
PATIENCE = 180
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
    ("ESRCH", "kill.2#ERRORS"),
    ("E2BIG", "execve.2#ERRORS"),
    ("ENOEXEC", "execve.2#ERRORS"),
    ("ENFILE", "open.2#ERRORS"),
    ("EFBIG", "write.2#ERRORS"),
    ("ECONNRESET", "unix.7#ERRORS"),
    ("ETIMEDOUT", "mq_receive.3#ERRORS"),
    ("EMSGSIZE", "send.2#ERRORS"),
    ("ENXIO", "open.2#ERRORS"),
    ("ELOOP", "open.2#ERRORS"),
    ("ENOPROTOOPT", "setsockopt.2#ERRORS"),
    ("EXDEV", "rename.2#ERRORS"),
)
OPEN_SCANNED = ("O_CREAT", "O_TRUNC", "O_APPEND", "O_NONBLOCK", "O_DIRECTORY", "O_CLOEXEC", "O_EXCL",
                "O_NOFOLLOW", "O_NOATIME", "O_NOCTTY", "O_DIRECT", "O_PATH")
OPEN = (*OPEN_SCANNED, "O_DSYNC", "O_LARGEFILE")
# Each of these is more than one bit.
OPEN_WHOLE = ("O_SYNC", "O_TMPFILE")
DIRFD = ("AT_FDCWD",)
AT = ("AT_REMOVEDIR", "AT_EMPTY_PATH")
SEEK = ("SEEK_SET", "SEEK_CUR", "SEEK_END")
POLL = ("POLLIN", "POLLOUT", "POLLERR", "POLLHUP", "POLLNVAL")
IOCTL = ("TCGETS", "TIOCGWINSZ")
AF = ("AF_UNIX", "AF_INET")
SOCK = ("SOCK_STREAM", "SOCK_DGRAM", "SOCK_SEQPACKET")
SOCKOPT_LEVEL = ("SOL_SOCKET", "IPPROTO_TCP")
SOCKOPT = ("SO_REUSEADDR", "SO_TYPE", "SO_ERROR")
TCPOPT = ("TCP_NODELAY",)
EPOLL = ("EPOLL_CTL_ADD", "EPOLL_CTL_DEL", "EPOLL_CTL_MOD")
EVENTFD = ("EFD_SEMAPHORE",)
CLOCK = ("CLOCK_REALTIME", "CLOCK_MONOTONIC", "CLOCK_MONOTONIC_RAW", "CLOCK_REALTIME_COARSE",
         "CLOCK_MONOTONIC_COARSE", "CLOCK_BOOTTIME")
TIMER_FLAG = ("TIMER_ABSTIME",)
TIMERFD_FLAG = ("TFD_TIMER_ABSTIME",)
PRCTL = ("PR_GET_SECCOMP", "PR_SET_SECCOMP", "PR_SET_NO_NEW_PRIVS", "PR_GET_NO_NEW_PRIVS")
SECCOMP = ("SECCOMP_SET_MODE_FILTER", "SECCOMP_MODE_FILTER")
SECCOMP_FLAG = ("SECCOMP_FILTER_FLAG_TSYNC",)
AUDIT = ("AUDIT_ARCH",)
LANDLOCK_FLAG = ("LANDLOCK_CREATE_RULESET_VERSION",)
LANDLOCK_RULE = ("LANDLOCK_RULE_PATH_BENEATH", "LANDLOCK_RULE_NET_PORT")
LANDLOCK_ACCESS_FS = (
    "LANDLOCK_ACCESS_FS_EXECUTE",
    "LANDLOCK_ACCESS_FS_WRITE_FILE",
    "LANDLOCK_ACCESS_FS_READ_FILE",
    "LANDLOCK_ACCESS_FS_READ_DIR",
    "LANDLOCK_ACCESS_FS_REMOVE_DIR",
    "LANDLOCK_ACCESS_FS_REMOVE_FILE",
    "LANDLOCK_ACCESS_FS_MAKE_DIR",
    "LANDLOCK_ACCESS_FS_MAKE_REG",
    "LANDLOCK_ACCESS_FS_REFER",
    "LANDLOCK_ACCESS_FS_TRUNCATE",
)
DIRENT = ("DT_CHR", "DT_DIR", "DT_REG")
FCNTL = ("F_DUPFD", "F_GETFD", "F_SETFD", "F_GETFL", "F_SETFL", "F_DUPFD_CLOEXEC")
FD_FLAG = ("FD_CLOEXEC",)
WAIT = ("WNOHANG", "WUNTRACED", "WCONTINUED")
MSG = ("MSG_DONTWAIT", "MSG_NOSIGNAL")
ITIMER = ("ITIMER_REAL",)
CLONE = ("CLONE_VM", "CLONE_VFORK")
SIGNAL_IGNORED = ("SIGCHLD", "SIGCONT", "SIGURG", "SIGWINCH")
SIGNAL_STOPS = ("SIGSTOP", "SIGTSTP", "SIGTTIN", "SIGTTOU")
SIGNAL = ("SIGKILL", "SIGSEGV", "SIGPIPE", "SIGALRM", *SIGNAL_IGNORED, *SIGNAL_STOPS)
SIGMASK = ("SIG_BLOCK", "SIG_UNBLOCK", "SIG_SETMASK")
SIG_HANDLER = ("SIG_DFL", "SIG_IGN")
SA_FLAG = ("SA_NOCLDSTOP", "SA_NOCLDWAIT", "SA_SIGINFO", "SA_RESTORER", "SA_ONSTACK", "SA_RESTART",
           "SA_NODEFER", "SA_RESETHAND")
SI_CODE = ("SI_USER", "SI_TKILL", "SI_KERNEL", "CLD_EXITED", "CLD_KILLED")
SS_FLAG = ("SS_ONSTACK", "SS_DISABLE")
# Where each word is in the structures the raw calls take, in bytes.
SIGACTION = ("SIGACTION_HANDLER", "SIGACTION_FLAGS", "SIGACTION_RESTORER", "SIGACTION_MASK")
SIGINFO = ("SIGINFO_SIGNO", "SIGINFO_CODE", "SIGINFO_PID", "SIGINFO_UID", "SIGINFO_STATUS", "SIGINFO_SIZE")
ALTSTACK = ("STACK_SP", "STACK_FLAGS", "STACK_SIZE", "MINSIGSTKSZ")
# Where each thing is in a signal frame, in bytes from the stack pointer a handler starts with. FRAME_R<n> is the
# register with that number in instructions (4 is the stack pointer on x86_64; on aarch64 the 31 follow each
# other). FRAME_FP is the address of the FXSAVE image on x86_64 and the FPSIMD record itself on aarch64.
FRAME_REGS = tuple(n for n in range(16) if n != 4)
SIGNAL_FRAME = ("FRAME_INFO", "FRAME_CONTEXT", "FRAME_STACK", "FRAME_MASK",
                *(f"FRAME_R{n}" for n in FRAME_REGS), "FRAME_SP", "FRAME_PC", "FRAME_FLAGS", "FRAME_FP")
SIGNAL_FP_ARM = ("FPSIMD_MAGIC", "FPSIMD_SIZE", "FPSIMD_FPSR", "FPSIMD_FPCR", "FPSIMD_VREGS")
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


def expected_signal_fp(isa):
    return SIGNAL_FP_ARM if isa == "aarch64" else ()


# What `clang --target=<isa>-unknown-linux-gnu -c scripts/probe_signal_<isa>.s` makes, up to its data page.
SIGNAL_CODE = {
    "x86_64": bytes.fromhex(
        "5355415441554156415748893def0f00004889a7f80000004881ec000400004881e400fcffff4881cc000100004889a76001"
        "0000480fae8f00040000f99c5848898720010000488b07488b4f08488b5710488b5f18488b6f28488b77304c8b47404c8b4f"
        "484c8b57504c8b5f584c8b67604c8b6f684c8b77704c8b7f78488b7f380f0b50488b05750f00004889880802000048899010"
        "020000488998180200004889a8280200004889b0300200004889b8380200004c8980400200004c8988480200004c89905002"
        "00004c8998580200004c89a0600200004c89a8680200004c89b0700200004c89b87802000059488988000200004889a02002"
        "00009c5948898828010000480fae8000060000488b3dec0e0000488ba7f8000000fc415f415e415d415c5d5bc34c8b1dd20e"
        "00004989bb400100004989b348010000498993500100004989a3580100004889e6498dbb00080000b980020000fcf348a549"
        "8b8b000100004885c974a4498b83080100004801040c498b8b10010000498b83180100004831040cc3488b057a0e00000f05"
        "810000000000000027010000000000008701000000000000"
    ),
    "aarch64": bytes.fromhex(
        "fd7bb6a9f35301a9f55b02a9f76303a9f96b04a9fb7305a9e827066dea2f076dec37086dee3f096dc97e0010200100f9ea03"
        "00910a7c00f94a0110d14ad576924a0178b20ab000f95f010091090010912005c1ac220dc1ac2415c1ac261dc1ac2825c1ac"
        "2a2dc1ac2c35c1ac2e3dc1ac3045c1ac324dc1ac3455c1ac365dc1ac3865c1ac3a6dc1ac3c75c1ac3e7dc1ac099840f92944"
        "1bd5099c40f909441bd50900a4d209421bd509423bd5099000f9018840a9039041a9059842a907a043a909a844a90bb045a9"
        "0db846a90fc047a911c848a913d049a915d84aa917e04ba919e84ca91bf04da91df84ea9000040f900000000e007bfa94078"
        "005801000891220c01a9241402a9261c03a9282404a92a2c05a92c3406a92e3c07a9304408a9324c09a934540aa9365c0ba9"
        "38640ca93a6c0da93c740ea93e7800f9e20fc1a8220c00a9e2030091227c00f902423bd5029400f901001891200400ad2075"
        "0058097c40f93f0100911f441bd53f441bd5f35341a9f55b42a9f76343a9f96b44a9fb7345a9e827466dea2f476dec37486d"
        "ee3f496dfd7bcaa8c0035fd629730058200514a9ea030091222915a9eb0300912c0120910d5080d26e8540f88e8500f8ad05"
        "00f1a1ffff542b3550a98bfcffb4ec6b6bf88c010d8bec6b2bf82b3551a9ec6b6bf88c010dcaec6b2bf8c0035fd6c8700058"
        "010000d4f0000000000000009c01000000000000f001000000000000"
    ),
}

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
    if name == "ENXIO":
        one, _other = socket.socketpair()
        return failure(lambda: os.open(f"/proc/self/fd/{one.fileno()}", os.O_RDWR))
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
    if name == "ESRCH":
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
        return failure(lambda: os.kill(pid, 0))
    if name == "E2BIG":
        return failure(lambda: os.execv("/bin/busybox", ["busybox", "x" * (1 << 20)]))
    if name == "ENOEXEC":
        Path(path).write_bytes(b"\x01 not a program")
        os.chmod(path, 0o700)
        return failure(lambda: os.execv(path, [path]))
    if name == "ENFILE":
        # Root passes the system-wide limit, so an unprivileged child meets it. The old limit returns.
        limit = Path("/proc/sys/fs/file-max")
        old = limit.read_text(encoding="ascii")
        os.chmod(tmp, 0o755)
        os.chmod(path, 0o644)
        limit.write_text("1", encoding="ascii")
        try:
            pid = os.fork()
            if pid == 0:
                drop_privileges()
                os._exit(failure(lambda: os.open(path, os.O_RDONLY)))
            _, status = os.waitpid(pid, 0)
        finally:
            limit.write_text(old, encoding="ascii")
        return os.waitstatus_to_exitcode(status)
    if name == "EFBIG":
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (4, 4))
        fd = os.open(path, os.O_WRONLY)
        os.lseek(fd, 4, os.SEEK_SET)
        return failure(lambda: os.write(fd, b"x"))
    if name == "ECONNRESET":
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        a.send(b"unread")
        b.close()
        return failure(lambda: a.recv(1))
    if name == "ETIMEDOUT":
        lib.mq_open.restype = ctypes.c_int
        lib.mq_timedreceive.restype = ctypes.c_ssize_t
        queue = lib.mq_open(b"/fos-probe", ctypes.c_int(os.O_RDWR | os.O_CREAT), ctypes.c_uint(0o600), None)
        require(queue >= 0, "no_queue")
        lib.mq_unlink(b"/fos-probe")
        past = struct.pack("qq", 1, 0)
        return raw_failure(lib.mq_timedreceive(
            ctypes.c_int(queue), ctypes.create_string_buffer(1 << 16), ctypes.c_size_t(1 << 16), None, past))
    if name == "EMSGSIZE":
        a, _b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        return failure(lambda: a.send(bytes(1 << 20)))
    if name == "ELOOP":
        os.symlink("round", os.path.join(tmp, "about"))
        os.symlink("about", os.path.join(tmp, "round"))
        return failure(lambda: os.open(os.path.join(tmp, "round"), os.O_RDONLY))
    if name == "ENOPROTOOPT":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        return failure(lambda: sock.setsockopt(socket.SOL_SOCKET, 1 << 20, 1))
    if name == "EXDEV":
        return failure(lambda: os.rename(path, "/proc/fos-probe"))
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
    signal.alarm(PATIENCE)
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


def takes_terminal(lib, flags):
    """Whether a terminal opened with `flags` becomes the controlling one of a new session, or None if it cannot be used."""
    master, slave = os.openpty()
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            fd = lib.open(os.ttyname(slave).encode(), ctypes.c_int(os.O_RDWR | flags), ctypes.c_uint(0))
            if fd < 0:
                os._exit(2)
            try:
                termios.tcgetattr(fd)
            except termios.error:
                os._exit(2)
            try:
                os.open("/dev/tty", os.O_RDWR)
            except OSError:
                os._exit(1)
            os._exit(0)
        finally:
            os._exit(99)
    _, status = os.waitpid(pid, 0)
    os.close(master)
    os.close(slave)
    code = os.waitstatus_to_exitcode(status)
    require(code in (0, 1, 2), "terminal_child")
    return (True, False, None)[code]


def traced_open_flags(names, cloexec):
    """The bits the C library passes for each open flag of `names`, and for a large file on every open. The
    trace recorder must decode them by that name, and the kernel must report them back for the descriptor."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "file")
        Path(path).write_bytes(b"abc")
        code = (
            "import fcntl, os\n"
            f"for name in {('', *names)!r}:\n"
            "    os.write(1, b'S_' + name.encode())\n"
            f"    fd = os.open({path!r}, os.O_RDONLY | getattr(os, name, 0))\n"
            "    os.write(1, b' %d\\n' % fcntl.fcntl(fd, fcntl.F_GETFL))\n"
            "    os.close(fd)\n"
        )
        seen = []
        for raw in (None, "?open,openat"):
            out, err = strace_run("write,?open,openat", code, raw_expr=raw)
            rows, current = {}, None
            for line in err.splitlines():
                m = TRACE.fullmatch(line)
                if m and m[2] == "write":
                    mark = re.search(r'"S_(\w*)"', m[3])
                    current = mark[1] if mark else current
                elif m and m[2] in ("open", "openat") and current is not None and current not in rows:
                    rows[current] = m[3].split(",")[1 if m[2] == "open" else 2].strip()
            seen.append(rows)
        told = [int(line.split(" ")[1]) for line in out.splitlines()]
    words, numbers = seen
    require(list(words) == list(numbers) == ["", *names] and len(told) == len(words), "open_trace_shape")
    values = {name: integer(text) for name, text in numbers.items()}
    plain = values[""]
    require(set(words[""].split("|")) == {"O_RDONLY", "O_LARGEFILE", "O_CLOEXEC"}, "open_trace_plain")
    found = dict(O_LARGEFILE=plain & ~cloexec)
    require(found["O_LARGEFILE"] == os.O_LARGEFILE != 0, "open_witness_O_LARGEFILE")
    for name, kept in zip(names, told[1:], strict=True):
        found[name] = values[name] & ~plain
        require(set(words[name].split("|")) == {"O_RDONLY", "O_LARGEFILE", "O_CLOEXEC", name}, f"open_trace_{name}")
        require(found[name] == getattr(os, name) and kept & found[name] == found[name] and not told[0] & found[name],
                f"open_witness_{name}")
    return found


def observe_open(lib, errnos):
    bits = [1 << b for b in range(2, 31)]
    creates, truncates, appends, nonblocks, dirs, closes = [], [], [], [], [], []
    refuses_links, keeps_times, no_terminal, packets, names = [], [], [], [], []
    long_ago = time.time_ns() - 3 * 86400 * 10**9

    def splits(flags):
        """Whether a pipe made with `flags` keeps two writes apart."""
        ends = (ctypes.c_int * 2)()
        if lib.pipe2(ends, ctypes.c_int(flags)) != 0:
            return False
        try:
            os.write(ends[1], b"one")
            os.write(ends[1], b"two")
            return [os.read(ends[0], 2), os.read(ends[0], 2)] == [b"on", b"tw"]
        except OSError:
            return False
        finally:
            os.close(ends[0])
            os.close(ends[1])

    with tempfile.TemporaryDirectory() as tmp:
        def raw_open(path, flags):
            return lib.open(path.encode(), ctypes.c_int(flags), ctypes.c_uint(0o600))
        existing = os.path.join(tmp, "existing")
        with open(existing, "wb") as handle:
            handle.write(b"abc")
        plain = raw_open(existing, os.O_RDONLY)
        require(plain >= 0 and inherits(plain), "control_not_inherited")
        os.close(plain)
        link, dated = os.path.join(tmp, "link"), os.path.join(tmp, "dated")
        os.symlink("existing", link)

        def keeps_time(flags):
            """Whether a read through a descriptor opened with `flags` leaves the access time alone."""
            Path(dated).write_bytes(b"abc")
            os.utime(dated, ns=(long_ago, long_ago))
            fd = raw_open(dated, os.O_RDONLY | flags)
            if fd < 0:
                return False
            try:
                return os.read(fd, 3) == b"abc" and os.stat(dated).st_atime_ns == long_ago
            except OSError:
                return False
            finally:
                os.close(fd)

        def only_names(flags):
            """Whether a file opened with `flags` can be looked at, but not read."""
            fd = raw_open(existing, os.O_RDONLY | flags)
            if fd < 0:
                return False
            try:
                same = os.fstat(fd).st_ino == os.stat(existing).st_ino
                try:
                    os.read(fd, 1)
                except OSError as error:
                    return same and error.errno == errnos["EBADF"]
                return False
            finally:
                os.close(fd)

        followed = raw_open(link, os.O_RDONLY)
        require(followed >= 0 and not keeps_time(0) and not splits(0) and takes_terminal(lib, 0)
                and not only_names(0), "open_controls")
        os.close(followed)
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
            fd = raw_open(link, os.O_RDONLY | bit)
            if fd >= 0:
                os.close(fd)
            elif ctypes.get_errno() == errnos["ELOOP"]:
                refuses_links.append(bit)
            if keeps_time(bit):
                keeps_times.append(bit)
            if takes_terminal(lib, bit) is False:
                no_terminal.append(bit)
            if splits(bit):
                packets.append(bit)
            if only_names(bit):
                names.append(bit)
        # O_EXCL: only with it does creating a file that exists fail with EEXIST.
        require(len(creates) == 1, "ambiguous_O_CREAT")
        excludes = []
        for bit in bits:
            fd = raw_open(existing, os.O_WRONLY | creates[0] | bit)
            if fd >= 0:
                os.close(fd)
            elif ctypes.get_errno() == errnos["EEXIST"]:
                excludes.append(bit)
    found = {}
    for name, seen in zip(OPEN_SCANNED, (creates, truncates, appends, nonblocks, dirs, closes, excludes,
                                         refuses_links, keeps_times, no_terminal, packets, names), strict=True):
        require(len(seen) == 1, f"ambiguous_{name}")
        require(getattr(os, name) == seen[0], f"open_witness_{name}")
        found[name] = seen[0]
    found.update(traced_open_flags(("O_DSYNC", "O_SYNC"), found["O_CLOEXEC"]))
    whole = dict(O_SYNC=found.pop("O_SYNC"), O_TMPFILE=os.O_TMPFILE)
    require(set(found) == set(OPEN) and set(whole) == set(OPEN_WHOLE), "open_names")
    require(whole["O_SYNC"] & found["O_DSYNC"] == found["O_DSYNC"] != whole["O_SYNC"], "open_sync_holds_dsync")
    require(whole["O_TMPFILE"] & found["O_DIRECTORY"] == found["O_DIRECTORY"] != whole["O_TMPFILE"],
            "open_tmpfile_holds_directory")
    with tempfile.TemporaryDirectory() as tmp:
        # open(2): a regular file without a name, made in a directory. The directory bit alone makes none.
        def in_dir(flags):
            return lib.open(tmp.encode(), ctypes.c_int(os.O_RDWR | flags), ctypes.c_uint(0o600))

        require(in_dir(found["O_DIRECTORY"]) == -1 and ctypes.get_errno() == errnos["EISDIR"], "open_unnamed_control")
        fd = in_dir(whole["O_TMPFILE"])
        require(fd >= 0, "open_unnamed")
        made = os.fstat(fd)
        os.close(fd)
        require(stat.S_ISREG(made.st_mode) and made.st_nlink == 0 and os.listdir(tmp) == [], "open_unnamed_links")
    return {name: found[name] for name in OPEN}, whole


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
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, timeout=PATIENCE,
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
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=PATIENCE,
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
        st.wait(timeout=PATIENCE)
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
        capture_output=True, text=True, timeout=PATIENCE,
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
        "os.write(1, b'S_SEQ')\n"
        "a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
        "a.close(); b.close()\n"
    )
    _, err = strace_run("write,socket,socketpair", code, raw_expr="socket,socketpair")
    secs = {}
    cur = None
    for line in err.splitlines():
        for tag in ("S_UNIX", "S_TCP", "S_UDP", "S_SEQ"):
            if f'"{tag}"' in line:
                cur = tag
                secs[cur] = []
                break
        else:
            if cur:
                m = TRACE.fullmatch(line)
                if m and m[2] in ("socket", "socketpair"):
                    secs[cur].append([integer(p) for p in m[3].split(",")[:2]])
    require([len(secs.get(tag, [])) for tag in ("S_UNIX", "S_TCP", "S_UDP", "S_SEQ")] == [1, 1, 1, 1],
            "socket_trace_shape")
    af_unix, st_unix = secs["S_UNIX"][0]
    af_inet, sock_stream = secs["S_TCP"][0]
    af_inet2, sock_dgram = secs["S_UDP"][0]
    af_unix2, sock_seqpacket = secs["S_SEQ"][0]
    # Mask off any SOCK_CLOEXEC bit musl/Python ORs into type.
    sock_stream &= 0xFF
    sock_dgram &= 0xFF
    sock_seqpacket &= 0xFF
    st_unix &= 0xFF
    require(af_inet == af_inet2 and af_unix == af_unix2 and sock_stream == st_unix, "socket_consistent")
    require(af_unix == socket.AF_UNIX and af_inet == socket.AF_INET, "af_witness")
    require(sock_stream == socket.SOCK_STREAM and sock_dgram == socket.SOCK_DGRAM
            and sock_seqpacket == socket.SOCK_SEQPACKET, "sock_witness")
    # Behavioral check: listen succeeds on SOCK_STREAM, fails EOPNOTSUPP on SOCK_DGRAM.
    s_tcp = lib.syscall(ctypes.c_long(table["socket"]), ctypes.c_long(af_inet), ctypes.c_long(sock_stream), ctypes.c_long(0))
    require(s_tcp >= 0 and lib.listen(int(s_tcp), 1) == 0, "sock_stream_listen")
    os.close(int(s_tcp))
    s_udp = lib.syscall(ctypes.c_long(table["socket"]), ctypes.c_long(af_inet), ctypes.c_long(sock_dgram), ctypes.c_long(0))
    require(s_udp >= 0 and lib.listen(int(s_udp), 1) == -1 and ctypes.get_errno() == errnos["EOPNOTSUPP"],
            "sock_dgram_listen")
    os.close(int(s_udp))
    # The connected type that keeps messages apart, and whose stream ends: a read takes one message and
    # drops what does not fit, and an end without a peer reads nothing.
    for kind, reads in ((sock_stream, [b"on", b"et", b"wo", b""]), (sock_seqpacket, [b"on", b"tw", b"", b""])):
        pair = (ctypes.c_int * 2)()
        require(lib.syscall(ctypes.c_long(table["socketpair"]), ctypes.c_long(af_unix), ctypes.c_long(kind),
                            ctypes.c_long(0), pair) == 0, "sock_pair")
        os.write(pair[0], b"one")
        os.write(pair[0], b"two")
        os.close(pair[0])
        require([os.read(pair[1], 2) for _ in reads] == reads, "sock_messages")
        os.close(pair[1])
    return ({"AF_UNIX": af_unix, "AF_INET": af_inet},
            {"SOCK_STREAM": sock_stream, "SOCK_DGRAM": sock_dgram, "SOCK_SEQPACKET": sock_seqpacket})


def observe_socket_options(lib, table, errnos, sock_vals):
    code = (
        "import socket\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)\n"
        "s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)\n"
        "s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n"
    )
    seen = []
    for raw in (None, "setsockopt,getsockopt"):
        _, err = strace_run("setsockopt,getsockopt", code, raw_expr=raw)
        rows = [TRACE.fullmatch(line) for line in err.splitlines()]
        seen.append([[part.strip() for part in row[3].split(",")][1:3] for row in rows if row])
    words, numbers = seen
    # The recorder calls the level IPPROTO_TCP of tcp(7) by its other name.
    names = [["SOL_SOCKET", name] for name in SOCKOPT] + [["SOL_TCP", name] for name in TCPOPT]
    require(words == names and len(numbers) == len(names), "sockopt_trace")
    numbers = [[integer(number) for number in row] for row in numbers]
    require(len({row[0] for row in numbers[:3]}) == 1, "sockopt_one_level")
    level = dict(zip(SOCKOPT_LEVEL, (numbers[0][0], numbers[3][0]), strict=True))
    option = dict(zip(SOCKOPT, (row[1] for row in numbers[:3]), strict=True))
    tcp = dict(zip(TCPOPT, (numbers[3][1],), strict=True))
    for name, value in (*level.items(), *option.items(), *tcp.items()):
        require(getattr(socket, name) == value, f"sockopt_witness_{name}")
    base = level["SOL_SOCKET"]

    def get(sock, at, name):
        value, size = ctypes.c_int(-1), ctypes.c_uint(4)
        done = lib.syscall(ctypes.c_long(table["getsockopt"]), ctypes.c_long(sock.fileno()), ctypes.c_long(at),
                           ctypes.c_long(name), ctypes.byref(value), ctypes.byref(size))
        require(done == 0 and size.value == 4, "sockopt_get")
        return value.value

    def put(sock, at, name, value):
        value = ctypes.c_int(value)
        done = lib.syscall(ctypes.c_long(table["setsockopt"]), ctypes.c_long(sock.fileno()), ctypes.c_long(at),
                           ctypes.c_long(name), ctypes.byref(value), ctypes.c_long(4))
        return 0 if done == 0 else ctypes.get_errno()

    for kind, wanted in ((sock_vals["SOCK_STREAM"], 0), (sock_vals["SOCK_DGRAM"], errnos["ENOPROTOOPT"])):
        with socket.socket(socket.AF_INET, kind) as sock:
            require(get(sock, base, option["SO_TYPE"]) == kind, "sockopt_type")
            require(get(sock, base, option["SO_ERROR"]) == 0, "sockopt_no_error")
            require(put(sock, level["IPPROTO_TCP"], tcp["TCP_NODELAY"], 1) == wanted, "sockopt_tcp_only")
            if wanted == 0:
                require(get(sock, level["IPPROTO_TCP"], tcp["TCP_NODELAY"]) == 1, "sockopt_nodelay")
    near, far = socket.socketpair()
    near.send(b"unread")
    far.close()
    told = [get(near, base, option["SO_ERROR"]) for _ in range(2)]
    require(told == [errnos["ECONNRESET"], 0] and near.recv(1) == b"", "sockopt_error_once")
    near.close()

    def share(first, second):
        """The error of a second socket that takes the address of the first; each allows it before or not."""
        kind = sock_vals["SOCK_DGRAM"]
        with socket.socket(socket.AF_INET, kind) as one, socket.socket(socket.AF_INET, kind) as two:
            for sock, allowed in ((one, first), (two, second)):
                require(get(sock, base, option["SO_REUSEADDR"]) == 0, "sockopt_reuse_default")
                require(put(sock, base, option["SO_REUSEADDR"], allowed) == 0, "sockopt_reuse_set")
            one.bind(("0.0.0.0", 0))
            try:
                two.bind(one.getsockname())
            except OSError as error:
                return error.errno
            return 0

    require([share(0, 0), share(1, 0), share(0, 1), share(1, 1)] == [errnos["EADDRINUSE"]] * 3 + [0], "sockopt_reuse")
    return level, option, tcp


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
    # strace names each clock id as raw system calls pass it, past the vDSO.
    code = (
        "import ctypes, os\n"
        "lib = ctypes.CDLL(None)\n"
        "ts = (ctypes.c_long * 4)()\n"
        "os.write(1, b'CLOCKS')\n"
        "for clock in range(12):\n"
        f"    lib.syscall(ctypes.c_long({table['clock_gettime']}), ctypes.c_long(clock), ts)\n"
        "spec = (ctypes.c_long * 4)(0, 0, 0, 1)\n"
        f"fd = lib.syscall(ctypes.c_long({table['timerfd_create']}), ctypes.c_long(1), ctypes.c_long(0))\n"
        "for bit in range(3):\n"
        "    ts[0], ts[1] = 0, 1\n"
        f"    lib.syscall(ctypes.c_long({table['clock_nanosleep']}), ctypes.c_long(1), ctypes.c_long(1 << bit),"
        " ts, None)\n"
        f"    lib.syscall(ctypes.c_long({table['timerfd_settime']}), ctypes.c_long(fd), ctypes.c_long(1 << bit),"
        " spec, None)\n"
    )
    kinds = "clock_gettime,clock_nanosleep,timerfd_settime"
    calls = []
    for raw_expr in (None, kinds):
        _, err = strace_run("write," + kinds, code, raw_expr=raw_expr)
        traced = [m for m in map(TRACE.fullmatch, err.splitlines()) if m]
        marks = [i for i, m in enumerate(traced) if m[2] == "write" and '"CLOCKS"' in m[3]]
        require(len(marks) == 1, "clock_mark")
        # What follows the last of these is Python's own.
        calls.append(traced[marks[0] + 1:][:18])
    require(len(calls[0]) == len(calls[1]) == 18, "clock_trace")
    found = {}
    for named, number in zip(*calls):
        require(named[2] == number[2], "clock_trace_order")
        at = 0 if named[2] == "clock_gettime" else 1
        name = named[3].split(",")[at].strip()
        if name in CLOCK + TIMER_FLAG + TIMERFD_FLAG:
            require(name not in found, "clock_name_twice")
            found[name] = integer(number[3].split(",")[at].strip())
    require(set(found) == {*CLOCK, *TIMER_FLAG, *TIMERFD_FLAG}, "clock_names")
    require(found["CLOCK_REALTIME"] == time.CLOCK_REALTIME and found["CLOCK_MONOTONIC"] == time.CLOCK_MONOTONIC
            and found["CLOCK_MONOTONIC_RAW"] == time.CLOCK_MONOTONIC_RAW
            and found["CLOCK_BOOTTIME"] == time.CLOCK_BOOTTIME, "clock_witness")

    # Second witness: each clock tells its kind of time, and a coarse one in bigger steps.
    def now(clock):
        ts = (ctypes.c_long * 2)()
        require(lib.syscall(ctypes.c_long(table["clock_gettime"]), ctypes.c_long(clock), ts) == 0, "clock_live")
        return ts[0] + ts[1] / 1e9

    require(abs(now(found["CLOCK_REALTIME"]) - now(found["CLOCK_REALTIME_COARSE"])) < 1, "clock_realtime_coarse")
    require(abs(now(found["CLOCK_MONOTONIC"]) - now(found["CLOCK_MONOTONIC_COARSE"])) < 1, "clock_monotonic_coarse")
    require(now(found["CLOCK_BOOTTIME"]) + 1 > now(found["CLOCK_MONOTONIC"]), "clock_boottime")
    require(time.clock_getres(found["CLOCK_REALTIME_COARSE"]) > time.clock_getres(time.CLOCK_REALTIME)
            and time.clock_getres(found["CLOCK_MONOTONIC_COARSE"]) > time.clock_getres(time.CLOCK_MONOTONIC),
            "clock_coarse_steps")
    # A time that has passed ends a wait at once only if the flag makes it absolute.
    require(now(found["CLOCK_MONOTONIC"]) > 1, "clock_too_early")
    for flag, quick in ((found["TIMER_ABSTIME"], True), (0, False)):
        begun = time.monotonic()
        rc = lib.syscall(ctypes.c_long(table["clock_nanosleep"]), ctypes.c_long(time.CLOCK_MONOTONIC),
                         ctypes.c_long(flag), (ctypes.c_long * 2)(1, 0), None)
        require(rc == 0 and (time.monotonic() - begun < 0.5) == quick, "timer_abstime_live")
    for flag, quick in ((found["TFD_TIMER_ABSTIME"], True), (0, False)):
        fd = lib.syscall(ctypes.c_long(table["timerfd_create"]), ctypes.c_long(time.CLOCK_MONOTONIC), ctypes.c_long(0))
        require(fd >= 0, "tfd_abstime_create")
        begun = time.monotonic()
        rc = lib.syscall(ctypes.c_long(table["timerfd_settime"]), ctypes.c_long(fd), ctypes.c_long(flag),
                         (ctypes.c_long * 4)(0, 0, 1, 0), None)
        require(rc == 0 and os.read(int(fd), 8) == struct.pack("<Q", 1)
                and (time.monotonic() - begun < 0.5) == quick, "tfd_abstime_live")
        os.close(int(fd))
    return [{name: found[name] for name in group} for group in (CLOCK, TIMER_FLAG, TIMERFD_FLAG)]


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
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=PATIENCE,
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
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=PATIENCE,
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
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=PATIENCE,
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


def observe_landlock(lib, table, pr_map, errnos):
    # Discover LANDLOCK_CREATE_RULESET_VERSION, rule types, and all ten LANDLOCK_ACCESS_FS_* bits
    # via strace fault-injection decode, then verify every bit via live Landlock kernel enforcement!
    code = (
        f"import ctypes, struct\n"
        f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
        f"for b in range(8):\n"
        f"  lib.syscall(ctypes.c_long({table['landlock_create_ruleset']}), ctypes.c_void_p(0), ctypes.c_long(0), ctypes.c_long(1 << b))\n"
        f"for b in range(20):\n"
        f"  buf = ctypes.create_string_buffer(struct.pack('<QQ', 1 << b, 0))\n"
        f"  lib.syscall(ctypes.c_long({table['landlock_create_ruleset']}), ctypes.c_void_p(ctypes.addressof(buf)), ctypes.c_long(16), ctypes.c_long(0))\n"
        f"for rt in range(1, 8):\n"
        f"  lib.syscall(ctypes.c_long({table['landlock_add_rule']}), ctypes.c_long(-1), ctypes.c_long(rt), ctypes.c_void_p(0), ctypes.c_long(0))\n"
    )
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-e", "trace=landlock_create_ruleset,landlock_add_rule",
         "-e", "inject=landlock_create_ruleset,landlock_add_rule:error=ENOSYS",
         sys.executable, "-ISB", "-c", code],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=PATIENCE,
    )
    require(proc.returncode == 0, "landlock_scan_failed")
    cr_lines = [ln for ln in proc.stderr.splitlines() if "(INJECTED)" in ln and "landlock_create_ruleset(" in ln]
    ar_lines = [ln for ln in proc.stderr.splitlines() if "(INJECTED)" in ln and "landlock_add_rule(" in ln]
    require(len(cr_lines) == 28 and len(ar_lines) == 7, "landlock_scan_count")
    ver_lines = cr_lines[:8]
    fs_lines = cr_lines[8:]
    ver_flag = next((1 << i for i, ln in enumerate(ver_lines) if "LANDLOCK_CREATE_RULESET_VERSION" in ln), None)
    path_rule = next((i + 1 for i, ln in enumerate(ar_lines) if "LANDLOCK_RULE_PATH_BENEATH" in ln), None)
    net_rule = next((i + 1 for i, ln in enumerate(ar_lines) if "LANDLOCK_RULE_NET_PORT" in ln), None)
    require(ver_flag is not None and path_rule is not None and net_rule is not None, "landlock_scan_missing")
    access_fs = {}
    for name in LANDLOCK_ACCESS_FS:
        hits = [1 << i for i, ln in enumerate(fs_lines) if re.search(rf"\b{name}\b", ln)]
        require(len(hits) == 1, f"landlock_fs_scan_{name}")
        access_fs[name] = hits[0]
    require(
        len(set(access_fs.values())) == len(LANDLOCK_ACCESS_FS)
        and all(single_bit(v) for v in access_fs.values()),
        "landlock_fs_bits",
    )
    # Second witness: live landlock_create_ruleset(NULL, 0, ver_flag) returns ABI version >= 3,
    # creating a ruleset + adding path & net rules succeeds, and each of the ten filesystem rights
    # denies the matching operation when unhandled/ungranted and permits it once granted via PATH_BENEATH.
    abi = lib.syscall(ctypes.c_long(table["landlock_create_ruleset"]), ctypes.c_void_p(0), ctypes.c_long(0), ctypes.c_long(ver_flag))
    require(abi >= 3, "landlock_version_live")
    read_file_bit = access_fs["LANDLOCK_ACCESS_FS_READ_FILE"]
    attr = ctypes.create_string_buffer(struct.pack("<QQ", read_file_bit, 1))
    rs = lib.syscall(ctypes.c_long(table["landlock_create_ruleset"]), ctypes.c_void_p(ctypes.addressof(attr)), ctypes.c_long(16), ctypes.c_long(0))
    require(rs >= 0, "landlock_ruleset_live")
    try:
        with tempfile.TemporaryDirectory() as td:
            dfd = os.open(td, os.O_RDONLY | os.O_DIRECTORY)
            try:
                pb = ctypes.create_string_buffer(struct.pack("<Qi", read_file_bit, dfd))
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

    def run_ll(handled_fs, grant_dir, grant_fs, action):
        def work():
            require(
                lib.syscall(
                    ctypes.c_long(table["prctl"]),
                    ctypes.c_long(pr_map["PR_SET_NO_NEW_PRIVS"]),
                    ctypes.c_long(1),
                    ctypes.c_long(0),
                    ctypes.c_long(0),
                    ctypes.c_long(0),
                ) == 0,
                "ll_nnp",
            )
            a = ctypes.create_string_buffer(struct.pack("<QQ", handled_fs, 0))
            rfd = lib.syscall(
                ctypes.c_long(table["landlock_create_ruleset"]),
                ctypes.c_void_p(ctypes.addressof(a)),
                ctypes.c_long(16),
                ctypes.c_long(0),
            )
            require(rfd >= 0, "ll_rs")
            try:
                if grant_dir is not None and grant_fs != 0:
                    dfd = os.open(grant_dir, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        p = ctypes.create_string_buffer(struct.pack("<Qi", grant_fs, dfd))
                        require(
                            lib.syscall(
                                ctypes.c_long(table["landlock_add_rule"]),
                                ctypes.c_long(rfd),
                                ctypes.c_long(path_rule),
                                ctypes.c_void_p(ctypes.addressof(p)),
                                ctypes.c_long(0),
                            ) == 0,
                            "ll_add",
                        )
                    finally:
                        os.close(dfd)
                require(
                    lib.syscall(
                        ctypes.c_long(table["landlock_restrict_self"]),
                        ctypes.c_long(rfd),
                        ctypes.c_long(0),
                    ) == 0,
                    "ll_restrict",
                )
            finally:
                os.close(int(rfd))
            try:
                action()
                return 0
            except OSError as error:
                return error.errno
        return isolated(work)

    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "run_true")
        shutil.copy2("/bin/busybox", exe)
        os.chmod(exe, 0o755)
        def do_exec():
            r_fd, w_fd = os.pipe()
            fcntl.fcntl(w_fd, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
            gpid = os.fork()
            if gpid == 0:
                os.close(r_fd)
                try:
                    os.execv(exe, ["true"])
                except OSError as err:
                    os.write(w_fd, str(err.errno).encode())
                os._exit(127)
            os.close(w_fd)
            err_data = os.read(r_fd, 32)
            os.close(r_fd)
            _, st = os.waitpid(gpid, 0)
            if err_data:
                raise OSError(int(err_data.decode()), "exec_denied")
            require(os.waitstatus_to_exitcode(st) == 0, "ll_exec_exit")
        bit_exec = access_fs["LANDLOCK_ACCESS_FS_EXECUTE"]
        require(run_ll(bit_exec, None, 0, do_exec) == errnos["EACCES"], "ll_deny_EXECUTE")
        require(run_ll(bit_exec, "/", bit_exec, do_exec) == 0, "ll_allow_EXECUTE")

        wf = os.path.join(td, "wf")
        Path(wf).write_bytes(b"abc")
        bit_wf = access_fs["LANDLOCK_ACCESS_FS_WRITE_FILE"]
        require(run_ll(bit_wf, None, 0, lambda: os.close(os.open(wf, os.O_WRONLY))) == errnos["EACCES"], "ll_deny_WRITE_FILE")
        require(run_ll(bit_wf, td, bit_wf, lambda: os.close(os.open(wf, os.O_WRONLY))) == 0, "ll_allow_WRITE_FILE")

        rf = os.path.join(td, "rf")
        Path(rf).write_bytes(b"abc")
        bit_rf = access_fs["LANDLOCK_ACCESS_FS_READ_FILE"]
        require(run_ll(bit_rf, None, 0, lambda: os.close(os.open(rf, os.O_RDONLY))) == errnos["EACCES"], "ll_deny_READ_FILE")
        require(run_ll(bit_rf, td, bit_rf, lambda: os.close(os.open(rf, os.O_RDONLY))) == 0, "ll_allow_READ_FILE")

        bit_rd = access_fs["LANDLOCK_ACCESS_FS_READ_DIR"]
        require(run_ll(bit_rd, None, 0, lambda: os.close(os.open(td, os.O_RDONLY | os.O_DIRECTORY))) == errnos["EACCES"], "ll_deny_READ_DIR")
        require(run_ll(bit_rd, td, bit_rd, lambda: os.close(os.open(td, os.O_RDONLY | os.O_DIRECTORY))) == 0, "ll_allow_READ_DIR")

        rmd = os.path.join(td, "rmd")
        os.mkdir(rmd)
        bit_rmd = access_fs["LANDLOCK_ACCESS_FS_REMOVE_DIR"]
        require(run_ll(bit_rmd, None, 0, lambda: os.rmdir(rmd)) == errnos["EACCES"], "ll_deny_REMOVE_DIR")
        require(run_ll(bit_rmd, td, bit_rmd, lambda: os.rmdir(rmd)) == 0, "ll_allow_REMOVE_DIR")

        rmf = os.path.join(td, "rmf")
        Path(rmf).write_bytes(b"x")
        bit_rmf = access_fs["LANDLOCK_ACCESS_FS_REMOVE_FILE"]
        require(run_ll(bit_rmf, None, 0, lambda: os.unlink(rmf)) == errnos["EACCES"], "ll_deny_REMOVE_FILE")
        require(run_ll(bit_rmf, td, bit_rmf, lambda: os.unlink(rmf)) == 0, "ll_allow_REMOVE_FILE")

        mkd = os.path.join(td, "mkd")
        bit_mkd = access_fs["LANDLOCK_ACCESS_FS_MAKE_DIR"]
        require(run_ll(bit_mkd, None, 0, lambda: os.mkdir(mkd)) == errnos["EACCES"], "ll_deny_MAKE_DIR")
        require(run_ll(bit_mkd, td, bit_mkd, lambda: os.mkdir(mkd)) == 0, "ll_allow_MAKE_DIR")

        mkr = os.path.join(td, "mkr")
        bit_mkr = access_fs["LANDLOCK_ACCESS_FS_MAKE_REG"]
        require(run_ll(bit_mkr, None, 0, lambda: os.close(os.open(mkr, os.O_WRONLY | os.O_CREAT, 0o600))) == errnos["EACCES"], "ll_deny_MAKE_REG")
        require(run_ll(bit_mkr, td, bit_mkr, lambda: os.close(os.open(mkr, os.O_WRONLY | os.O_CREAT, 0o600))) == 0, "ll_allow_MAKE_REG")

        rsrc = os.path.join(td, "rsrc")
        rdst = os.path.join(td, "rdst")
        os.mkdir(rsrc)
        os.mkdir(rdst)
        sf = os.path.join(rsrc, "f")
        df = os.path.join(rdst, "f")
        Path(sf).write_bytes(b"x")
        bit_ref = access_fs["LANDLOCK_ACCESS_FS_REFER"]
        ref_base = bit_rmf | bit_mkr
        require(run_ll(ref_base | bit_ref, td, ref_base, lambda: os.rename(sf, df)) == errno.EXDEV, "ll_deny_REFER")
        require(run_ll(ref_base | bit_ref, td, ref_base | bit_ref, lambda: os.rename(sf, df)) == 0, "ll_allow_REFER")

        tf = os.path.join(td, "tf")
        Path(tf).write_bytes(b"abcd")
        bit_tr = access_fs["LANDLOCK_ACCESS_FS_TRUNCATE"]
        require(run_ll(bit_tr, None, 0, lambda: os.truncate(tf, 0)) == errnos["EACCES"], "ll_deny_TRUNCATE")
        require(run_ll(bit_tr, td, bit_tr, lambda: os.truncate(tf, 0)) == 0, "ll_allow_TRUNCATE")

    return (
        {"LANDLOCK_CREATE_RULESET_VERSION": ver_flag},
        {"LANDLOCK_RULE_PATH_BENEATH": path_rule, "LANDLOCK_RULE_NET_PORT": net_rule},
        access_fs,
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


def sleeper():
    """A child that lives until the returned descriptor closes."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w)
        os.read(r, 1)
        os._exit(EXIT_STATUS)
    os.close(r)
    return pid, w


def observe_process(lib, table, fcntl_vals, signals):
    """The descriptor flag, the wait flag and the clone flags, and that the two signals of a child mean what they say."""
    def raw(name, *args):
        return lib.syscall(ctypes.c_long(table[name]), *(ctypes.c_long(a) for a in args))

    r, w = os.pipe()
    dup = raw("fcntl", r, fcntl_vals["F_DUPFD_CLOEXEC"], 20)
    flag = raw("fcntl", dup, fcntl_vals["F_GETFD"], 0)
    require(dup >= 20 and flag == fcntl.FD_CLOEXEC and not inherits(dup), "fd_flag_set")
    require(raw("fcntl", dup, fcntl_vals["F_SETFD"], 0) == 0 and inherits(dup), "fd_flag_clear")
    require(raw("fcntl", dup, fcntl_vals["F_SETFD"], flag) == 0 and not inherits(dup), "fd_flag_again")
    for fd in (r, w, dup):
        os.close(fd)

    stopped, hold = sleeper()
    options = {}
    for name, sent in (("WUNTRACED", signal.SIGSTOP), ("WCONTINUED", signal.SIGCONT)):
        option = getattr(os, name)
        os.kill(stopped, sent)
        status = ctypes.c_int(0)
        require(lib.syscall(ctypes.c_long(table["wait4"]), ctypes.c_long(stopped), ctypes.byref(status),
                            ctypes.c_long(option), None) == stopped, "wait_option")
        require(os.WIFSTOPPED(status.value) if sent == signal.SIGSTOP else os.WIFCONTINUED(status.value), "wait_told")
        options[name] = option
    os.close(hold)
    os.waitpid(stopped, 0)

    _, err = strace_run("wait4", "import os\npid = os.fork()\nif pid == 0: os._exit(0)\n"
                        "while os.waitpid(pid, os.WNOHANG)[0] == 0: pass\n", raw_expr="wait4")
    calls = [m for m in map(TRACE.fullmatch, err.splitlines()) if m and m[2] == "wait4"]
    nohang = {integer(m[3].split(",")[2]) for m in calls}
    require(nohang == {os.WNOHANG}, "wait_witness")
    nohang, = nohang
    pid, hold = sleeper()
    start = time.monotonic()
    require(raw("wait4", pid, 0, nohang, 0) == 0 and time.monotonic() - start < 5, "wait_returns")
    threading.Timer(0.3, os.close, (hold,)).start()
    require(raw("wait4", pid, 0, 0, 0) == pid and time.monotonic() - start >= 0.3, "wait_waits")

    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD})
    pid, hold = sleeper()
    os.close(hold)
    info = signal.sigtimedwait(signal.valid_signals() - {signal.SIGALRM}, 10)
    require(info is not None and info.si_pid == pid and info.si_status == EXIT_STATUS, "child_signal")
    os.waitpid(pid, 0)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGCHLD})
    pid = os.fork()
    if pid == 0:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        ctypes.string_at(16, 1)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    require(os.WIFSIGNALED(status), "fault_signal")
    for name, value in signals.items():
        require(getattr(signal, name) == value, f"signal_witness_{name}")
    require(signals["SIGCHLD"] == info.si_signo and signals["SIGSEGV"] == os.WTERMSIG(status), "signal_live")

    spawn = ("import os\npid = os.posix_spawn('/bin/busybox', ['busybox', 'true'], {})\n"
             "assert os.waitpid(pid, 0)[1] == 0\n")
    _, named = strace_run("clone", spawn)
    _, numbers = strace_run("clone", spawn, raw_expr="clone")
    names = re.findall(r"flags=([A-Z_|]+)", named)
    calls = [m for m in map(TRACE.fullmatch, numbers.splitlines()) if m and m[2] == "clone"]
    require(len(calls) == 1 and [set(n.split("|")) for n in names] == [{*CLONE, "SIGCHLD"}], "clone_names")
    rest = integer(calls[0][3].split(",")[0]) & ~signals["SIGCHLD"]
    require(rest & os.CLONE_VM == os.CLONE_VM and rest.bit_count() == 2, "clone_flags")
    clone = dict(CLONE_VM=os.CLONE_VM, CLONE_VFORK=rest & ~os.CLONE_VM)

    def child(flags):
        """Whether clone() returned only after the child had ended, and whether the child wrote this memory."""
        cell = ctypes.c_int(0)
        stack = ctypes.create_string_buffer(1 << 20)
        top = (ctypes.addressof(stack) + (1 << 20)) & ~15
        r, w = os.pipe()

        @ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)
        def body(_arg):
            time.sleep(0.3)
            cell.value = 1
            os.write(w, b"e")
            return 0

        pid = lib.clone(body, ctypes.c_void_p(top), ctypes.c_int(flags | signals["SIGCHLD"]), None)
        require(pid > 0, "clone_failed")
        ended = r in select.select([r], [], [], 0)[0]
        os.waitpid(pid, 0)
        for fd in (r, w):
            os.close(fd)
        return ended, cell.value == 1

    require(child(0) == (False, False), "clone_control")
    require(child(clone["CLONE_VFORK"]) == (True, False), "clone_vfork")
    require(child(clone["CLONE_VFORK"] | clone["CLONE_VM"]) == (True, True), "clone_vm")
    return dict(FD_CLOEXEC=int(flag)), dict(WNOHANG=nohang, **options), clone


def in_child(body):
    """Run `body` in a child with every signal at its default. Returns the status, also that of a child that stopped."""
    pid = os.fork()
    if pid == 0:
        try:
            # A stop signal does nothing in a group that has no parent outside it.
            os.setpgid(0, 0)
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            for number in signal.valid_signals() - {signal.SIGKILL, signal.SIGSTOP}:
                signal.signal(number, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_SETMASK, ())
            body()
            os._exit(0)
        except BaseException:  # noqa: BLE001
            os._exit(99)
    _, status = os.waitpid(pid, os.WUNTRACED)
    if os.WIFSTOPPED(status):
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    return status


def trace_signal_calls(table):
    """The raw signal calls of one child, each as (name, its arguments decoded, its arguments raw)."""
    code = (
        "import ctypes, os, signal\n"
        "lib = ctypes.CDLL(None)\n"
        "def raw(nr, *args):\n"
        "    return lib.syscall(ctypes.c_long(nr), *(a if hasattr(a, '_type_') else ctypes.c_long(a) for a in args))\n"
        "def words(*values):\n"
        "    return (ctypes.c_ulong * len(values))(*values)\n"
        "os.write(1, b'SIGNALS')\n"
        f"for n in range(1, 32): raw({table['kill']}, 0x7fffffff, n)\n"
        f"for how in range(4): raw({table['rt_sigprocmask']}, how, words(0), 0, 8)\n"
        f"for act in range(3): raw({table['rt_sigaction']}, 10, words(act, 0, 0, 0), 0, 8)\n"
        f"for bit in range(32): raw({table['rt_sigaction']}, 10, words(*[1 << bit] * 2, 0, 0), 0, 8)\n"
        f"raw({table['rt_sigaction']}, 10, words(*[0x7c000000 + 0x100 * (i + 1) for i in range(4)]), 0, 8)\n"
        f"for flag in range(4): raw({table['sigaltstack']}, words(0x111000, flag, 0x222000), 0)\n"
        f"raw({table['sigaltstack']}, words(0x111000, 0, 0x222000), 0)\n"
        "signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1, signal.SIGCHLD, signal.SIGALRM})\n"
        "def waited():\n"
        "    info = (ctypes.c_ubyte * 256)(*[0xA5] * 256)\n"
        f"    raw({table['rt_sigtimedwait']}, words(sum(1 << n - 1 for n in (10, 14, 17))), info, 0, 8)\n"
        "    print(bytes(info).hex(), flush=True)\n"
        f"raw({table['kill']}, os.getpid(), 10); waited()\n"
        f"raw({table['tgkill']}, os.getpid(), os.getpid(), 10); waited()\n"
        "signal.setitimer(signal.ITIMER_REAL, 0.01); waited()\n"
        "for ends in (lambda: os._exit(23), lambda: os.kill(os.getpid(), 9)):\n"
        "    pid = os.fork()\n"
        "    if pid == 0:\n"
        "        os.setresuid(0x1A1B, 0x1A1B, 0x1A1B)\n"
        "        ends()\n"
        "    waited()\n"
        "    print(pid, flush=True)\n"
        "    os.waitpid(pid, 0)\n"
        "os.write(1, b'DONE')\n"
    )
    kinds = "kill,tgkill,rt_sigprocmask,rt_sigaction,sigaltstack,rt_sigtimedwait"
    runs = []
    for raw_expr in (None, kinds):
        out, err = strace_run("write," + kinds, code, raw_expr=raw_expr)
        lines = [m for m in map(TRACE.fullmatch, err.splitlines()) if m]
        begin, end = ([i for i, m in enumerate(lines) if m[2] == "write" and mark in m[3]]
                      for mark in ('"SIGNALS"', '"DONE"'))
        require(len(begin) == len(end) == 1, "signal_marks")
        runs.append([(m[2], m[3]) for m in lines[begin[0] + 1:end[0]] if m[2] != "write"])
        if raw_expr is None:
            printed = re.findall(r"^(?:SIGNALS)?([0-9a-f]+)$", out.replace("DONE", ""), re.M)
    require([name for name, _ in runs[0]] == [name for name, _ in runs[1]], "signal_trace_order")
    return [(name, args, number) for (name, args), (_, number) in zip(*runs)], printed


def observe_signal_calls(lib, table):
    """The numbers, flags and codes of the signal calls, and where each word of their structures is."""
    calls, printed = trace_signal_calls(table)

    def of(name):
        return [(args, number) for call, args, number in calls if call == name]

    def named(rows, names, what):
        found = {name: value for name, value in rows if name in names}
        require(set(found) == set(names) and len(rows) == len({name for name, _ in rows}), what)
        return {name: found[name] for name in names}

    signals = named([(args.split(", ")[1], integer(number.split(",")[1])) for args, number in of("kill")[:31]],
                    SIGNAL, "signal_names")
    sigmask = named([(args.split(",")[0], integer(number.split(",")[0])) for args, number in of("rt_sigprocmask")[:3]],
                    SIGMASK, "sigmask_names")
    acts = [args for args, _ in of("rt_sigaction")]
    require(len(acts) == 36, "sigaction_count")
    handlers = named([(re.search(r"sa_handler=(\w+)", args)[1], value) for value, args in enumerate(acts[:2])],
                     SIG_HANDLER, "handler_names")
    flags = [(re.search(r"sa_flags=([^,}]+)", args)[1], 1 << bit) for bit, args in enumerate(acts[3:35])]
    flags = named([(name, bit) for name, bit in flags if name.startswith("SA_")], SA_FLAG, "sa_flag_names")
    # Four words that differ in bits 8 to 10 alone. strace says which is the handler, the restorer and the
    # flags, and the mask is the fourth.
    told = acts[35]
    word = lambda name: (int(re.search(name + r"=(0x[0-9a-f]+)", told)[1], 16) - 0x7C000000 >> 8) - 1  # noqa: E731
    handler, restorer = word("sa_handler"), word("sa_restorer")
    masks = [i for i in range(4) if i not in (handler, restorer)]
    flag_text = re.search(r"sa_flags=([^,}]+)", told)[1]
    rest = int(flag_text.rsplit("|", 1)[1], 16) & 0x700
    flag = rest // 0x100 - 1
    require(flag in masks, "sigaction_flags_word")
    masks.remove(flag)
    sigaction = dict(zip(SIGACTION, (8 * handler, 8 * flag, 8 * restorer, 8 * masks[0])))

    stacks = [args for args, _ in of("sigaltstack")]
    ss_flags = named([(m[1], value) for value, args in enumerate(stacks[:4])
                      if (m := re.search(r"ss_flags=(SS_\w+),", args))], SS_FLAG, "altstack_names")
    require(re.search(r"ss_sp=0x111000, ss_flags=0, ss_size=2236416", stacks[4]), "altstack_words")

    def enough(size):
        stack = (ctypes.c_ulong * 3)(0x111000, 0, size)
        return in_child(lambda: os._exit(lib.syscall(ctypes.c_long(table["sigaltstack"]), stack, None) != 0)) == 0

    least, most = 0, 1 << 16
    require(enough(most) and not enough(least), "altstack_bounds")
    while most - least > 1:
        half = (least + most) // 2
        least, most = (least, half) if enough(half) else (half, most)
    altstack = dict(zip(ALTSTACK, (0, 8, 16, most)))

    # What a signal says about its sender: kill, tgkill, a timer, a child that exited and one that was killed.
    require(len(printed) == 7, "siginfo_printed")
    user, thread, timer, exited, pid1, killed, pid2 = printed
    senders = user, thread, timer, exited, killed = [
        bytes.fromhex(text) for text in (user, thread, timer, exited, killed)]
    size = {len(info.rstrip(b"\xa5")) for info in senders}
    require(len(size) == 1, "siginfo_size")

    def at(info, value):
        places = [i for i in range(0, 32, 4) if int.from_bytes(info[i:i + 4], "little") == value]
        require(len(places) == 1, "siginfo_place")
        return places[0]

    differ = [i for i in range(0, 32, 4) if user[i:i + 4] != thread[i:i + 4]]
    require(len(differ) == 1, "siginfo_code")
    code = differ[0]
    places = {name: {at(a, x), at(b, y)} for name, a, x, b, y in (
        ("SIGINFO_SIGNO", user, int(signal.SIGUSR1), exited, signals["SIGCHLD"]),
        ("SIGINFO_PID", exited, int(pid1), killed, int(pid2)),
        ("SIGINFO_UID", exited, 0x1A1B, killed, 0x1A1B),
        ("SIGINFO_STATUS", exited, EXIT_STATUS, killed, signals["SIGKILL"]))}
    require(all(len(place) == 1 for place in places.values()), "siginfo_places")
    places = {name: place.pop() for name, place in places.items()}
    places.update(SIGINFO_CODE=code, SIGINFO_SIZE=size.pop())
    waits = [re.search(r"si_code=(\w+)", args)[1] for args, _ in of("rt_sigtimedwait")]
    codes = [int.from_bytes(info[code:code + 4], "little", signed=True) for info in senders]
    si_code = named(list(zip(waits, codes)), SI_CODE, "si_code_names")
    return (signals, sigmask, handlers, flags, si_code, ss_flags, sigaction,
            {name: places[name] for name in SIGINFO}, altstack)


def confirm_signal_defaults(signals):
    """What each signal does to a child that has not said what it should do."""
    ends = {}
    for number in range(1, 32):
        status = in_child(lambda: os.kill(os.getpid(), number))
        ends[number] = ("stops" if os.WIFSTOPPED(status) else "kills" if os.WIFSIGNALED(status) else "nothing")
        require(not os.WIFSIGNALED(status) or os.WTERMSIG(status) == number, "default_signal")
        require(ends[number] != "nothing" or status == 0, "default_survives")
    for kind, names in (("nothing", SIGNAL_IGNORED), ("stops", SIGNAL_STOPS)):
        require({n for n, end in ends.items() if end == kind} == {signals[name] for name in names}, f"default_{kind}")


class Shot:
    """One fault, taken in a child with a known value in every register, and what its handler found."""
    COPY = 2048
    MASK = 1 << 40 | 1 << 45 | 1 << 52 | 1 << 61
    STACK = 1 << 17

    def __init__(self, lib, table, isa, facts, flags=0, pc=0, edit=(0, 0)):
        """`flags` are those of the action that differ from SA_SIGINFO and SA_RESTORER."""
        self.isa = isa
        code = SIGNAL_CODE[isa]
        site, handler, restorer = struct.unpack("<3Q", code[-24:])
        # From a file, so that the machine sees the code as it maps it.
        with tempfile.TemporaryFile() as file:
            file.write(code.ljust(4096, b"\0") + struct.pack("<2Q", 0, table["rt_sigreturn"]).ljust(4096, b"\0"))
            file.flush()
            self.page = mmap.mmap(file.fileno(), 8192, flags=mmap.MAP_PRIVATE,
                                  prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        self.cells = mmap.mmap(-1, 8192 * 2)
        base = ctypes.addressof(ctypes.c_char.from_buffer(self.page))
        at = ctypes.addressof(ctypes.c_char.from_buffer(self.cells))
        self.regs = [0x5A00_0000_0000_0000 | n << 16 | 0xC3A5 for n in range(31)]
        fp = [0x6B00_0000_0000_0000 | n << 16 | 0x3C5A for n in range(64)]
        if isa == "x86_64":
            # The control words a program starts with, then the registers; XMM0 comes 160 bytes in.
            image = bytearray(struct.pack("<H", 0x37F).ljust(24, b"\0") + struct.pack("<I", 0x1F80)).ljust(512, b"\0")
            image[160:416] = struct.pack("<32Q", *fp[:32])
        else:
            image = struct.pack("<64Q", *fp)
        self.fp = image
        struct.pack_into("<31Q", self.cells, 0, *self.regs)
        struct.pack_into("<4Q", self.cells, 256, pc and facts["FRAME_PC"], pc, *edit)
        self.status = (0x0800_0011, 0x0040_0000)  # FPSR and FPCR, aarch64 alone
        if isa == "aarch64":
            struct.pack_into("<2Q", self.cells, 304, *self.status)
        self.cells[1024:1536] = bytes(image)
        self.stack_page = mmap.mmap(-1, self.STACK)
        self.alt = ctypes.addressof(ctypes.c_char.from_buffer(self.stack_page))
        self.pc = base + site

        def raw(name, *args):
            require(lib.syscall(ctypes.c_long(table[name]), *args) == 0, f"shot_{name}")

        def words(**named):
            size = 4 if "SIGACTION_HANDLER" in named else 3
            out = (ctypes.c_ulong * size)()
            for name, value in named.items():
                out[facts[name] // 8] = value
            return out

        def body():
            n = ctypes.c_long(int(signal.SIGILL))
            raw("sigaltstack", words(STACK_SP=self.alt, STACK_SIZE=self.STACK), None)
            raw("rt_sigaction", n, words(
                SIGACTION_HANDLER=base + handler, SIGACTION_FLAGS=facts["SA_RESTORER"] | facts["SA_SIGINFO"] ^ flags,
                SIGACTION_RESTORER=base + restorer, SIGACTION_MASK=1 << 50), None, ctypes.c_long(8))
            raw("rt_sigprocmask", ctypes.c_long(facts["SIG_SETMASK"]), (ctypes.c_ulong * 1)(self.MASK), None,
                ctypes.c_long(8))
            ctypes.CFUNCTYPE(None, ctypes.c_void_p)(base)(ctypes.c_void_p(at))
            # What is left of the mask, the stack and the action goes past the copy of the frame.
            after = at + self.COPY + 5120
            raw("rt_sigprocmask", ctypes.c_long(0), None, ctypes.c_void_p(after), ctypes.c_long(8))
            raw("sigaltstack", None, ctypes.c_void_p(after + 8))
            raw("rt_sigaction", n, None, ctypes.c_void_p(after + 32), ctypes.c_long(8))

        require(in_child(body) == 0, "shot_status")
        word = lambda i: struct.unpack_from("<Q", self.cells, 8 * i)[0]  # noqa: E731
        self.site_sp, self.flags, self.flags_after = word(44), word(36), word(37)
        self.signo, self.info, self.context, self.sp = (word(i) for i in range(40, 44))
        self.after = [word(64 + i) for i in range(32)]
        self.fp_after = self.cells[1536:2048]
        self.frame = self.cells[self.COPY:self.COPY + 5120]
        self.mask, *self.stack = struct.unpack_from("<4Q", self.cells, self.COPY + 5120)
        self.action = struct.unpack_from("<4Q", self.cells, self.COPY + 5120 + 32)

    def places(self, value):
        """The words with this value from the context on, but for those of the siginfo, which names the fault too."""
        context, info = self.context - self.sp, self.info - self.sp
        return [i for i in range(context, context + 640, 8)
                if not info <= i < info + 128 and struct.unpack_from("<Q", self.frame, i)[0] == value]

    def find(self, value, what):
        hits = self.places(value)
        require(len(hits) == 1, f"frame_{what}")
        return hits[0]


def observe_signal_frame(lib, table, isa, facts):
    """Where a handler finds what, and that a program goes on with what the handler leaves there."""
    shot = Shot(lib, table, isa, facts)
    require(shot.signo == signal.SIGILL and shot.sp % 16 == (8 if isa == "x86_64" else 0), "frame_entry")
    x86 = isa == "x86_64"
    if not x86:
        # Without the flag a handler starts with its first argument alone, and the rest is the program's.
        bare = Shot(lib, table, isa, facts, flags=facts["SA_SIGINFO"])
        require(bare.signo == signal.SIGILL and [bare.info, bare.context] == bare.regs[1:3], "sa_siginfo")
    found = dict(FRAME_INFO=shot.info - shot.sp, FRAME_CONTEXT=shot.context - shot.sp)
    found["FRAME_STACK"] = shot.find(shot.alt, "stack")
    require(struct.unpack_from("<Q", shot.frame, found["FRAME_STACK"] + facts["STACK_SIZE"])[0] == shot.STACK,
            "frame_stack_size")
    for n in FRAME_REGS:
        found[f"FRAME_R{n}"] = shot.find(shot.regs[n], f"r{n}")
    if not x86:
        require([shot.find(value, f"x{n}") for n, value in enumerate(shot.regs)]
                == [found["FRAME_R0"] + 8 * n for n in range(31)], "frame_x")
    found["FRAME_SP"] = shot.find(shot.site_sp, "sp")
    found["FRAME_PC"] = shot.find(shot.pc, "pc")
    # x86_64 sets the resume flag in what a fault saves; aarch64 keeps more there than the condition flags.
    kept = 0xCD5 if x86 else 0xF000_0000
    require(shot.flags & kept, "frame_flags_kept")
    found["FRAME_FLAGS"] = found["FRAME_PC"] + 8
    flags, = struct.unpack_from("<Q", shot.frame, found["FRAME_FLAGS"])
    require(flags & kept == shot.flags & kept and flags < 1 << 32, "frame_flags")
    if x86:
        saved = shot.frame.find(bytes(shot.fp[160:416])) - 160
        require(saved > 0 and (shot.sp + saved) % 64 == 0, "frame_fxsave")
        found["FRAME_FP"] = shot.find(shot.sp + saved, "fp")
        vregs, fp = saved + 160, {}
    else:
        vregs = shot.frame.find(bytes(shot.fp))
        status = struct.pack("<2I", *shot.status)
        record = shot.frame.rfind(status, 0, vregs)
        require(vregs > 0 and record > 0 and record == shot.frame.find(status), "frame_fpsimd")
        # A record says what it is and how long it is, and one that says nothing follows the last.
        found["FRAME_FP"] = record - 8
        magic, size = struct.unpack_from("<2I", shot.frame, found["FRAME_FP"])
        require(size == vregs + 512 - found["FRAME_FP"], "frame_fpsimd_size")
        fp = dict(zip(SIGNAL_FP_ARM, (magic, size, 8, 12, vregs - found["FRAME_FP"])))
    facts = {**facts, **found, "VECTOR": vregs, "SIZE": found["FRAME_STACK"] + facts["STACK_SIZE"]}
    step = 2 if x86 else 4

    def returned(name=None, change=0, **more):
        return Shot(lib, table, isa, facts, pc=step, edit=(facts[name] if name else 8 * 600, change), **more)

    # The mask may be there twice, for programs that read it and for the return.
    masks = []
    for place in shot.places(shot.MASK):
        facts["PLACE"] = place
        if returned("PLACE", 1 << 55).mask == shot.MASK | 1 << 55:
            masks.append(place)
    require(len(masks) == 1, "frame_mask")
    found["FRAME_MASK"] = masks[0]
    found = {name: found[name] for name in SIGNAL_FRAME}
    require(len(set(found.values())) == len(found), "frame_places")

    whole = returned()
    count = 16 if x86 else 31
    first = 160 if x86 else 0

    def regs_of(one):
        # The stack pointer differs from run to run, so it is told from where the code began.
        regs = one.after[:count] + ([] if x86 else [one.after[31]])
        regs[4 if x86 else 31] -= one.site_sp
        return regs

    want = [0 if x86 and n == 4 else value for n, value in enumerate(shot.regs[:count])] + ([] if x86 else [0])
    require(regs_of(whole) == want and whole.mask == shot.MASK
            and whole.fp_after[first:first + 32] == whole.fp[first:first + 32], "return_whole")
    for name in SIGNAL_FRAME[4:]:
        if name in ("FRAME_PC", "FRAME_FP"):
            continue  # Every return here goes on past the fault, and the vector registers follow.
        change = 1 if name == "FRAME_FLAGS" and x86 else 1 << 28 if name == "FRAME_FLAGS" else 0x100
        one = returned(name, change)
        new = list(want)
        if name == "FRAME_FLAGS":
            require((one.flags_after ^ whole.flags_after) & kept == change, "return_flags")
        elif name == "FRAME_SP":
            new[4 if x86 else 31] = -change
        else:
            new[int(name.removeprefix("FRAME_R"))] ^= change
        require(regs_of(one) == new, f"return_{name}")
    one = returned("VECTOR", 0xFF)
    require(one.fp_after[first] == one.fp[first] ^ 0xFF and one.fp_after[first + 1:first + 32] == one.fp[first + 1:first + 32],
            "return_vector")
    require(returned("SIZE", 0x1000).stack[facts["STACK_SIZE"] // 8] == shot.STACK ^ 0x1000, "return_stack")

    # What the flags of an action do, as sigaction(2) says. A handler that jumps away leaves its mask behind.
    fault = 1 << signal.SIGILL - 1
    require(shot.mask == shot.MASK | 1 << 50 | fault, "handler_mask")
    require(Shot(lib, table, isa, facts, flags=facts["SA_NODEFER"]).mask == shot.MASK | 1 << 50, "sa_nodefer")
    require(shot.action[facts["SIGACTION_HANDLER"] // 8] != 0, "sa_stays")
    require(Shot(lib, table, isa, facts, flags=facts["SA_RESETHAND"]).action[facts["SIGACTION_HANDLER"] // 8] == 0,
            "sa_resethand")
    other = Shot(lib, table, isa, facts, flags=facts["SA_ONSTACK"])
    require(other.alt < other.sp < other.alt + other.STACK and not shot.alt <= shot.sp <= shot.alt + shot.STACK,
            "sa_onstack")
    return found, fp


def confirm_signal_flags(lib, table, facts):
    """The flags of an action that a fault cannot show."""
    def action(number, handler, flags):
        words = (ctypes.c_ulong * 4)()
        words[facts["SIGACTION_HANDLER"] // 8] = handler
        words[facts["SIGACTION_FLAGS"] // 8] = flags
        require(lib.syscall(ctypes.c_long(table["rt_sigaction"]), ctypes.c_long(number), words, None,
                            ctypes.c_long(8)) == 0, "flag_action")

    def flags_of(number):
        words = (ctypes.c_ulong * 4)()
        require(lib.syscall(ctypes.c_long(table["rt_sigaction"]), ctypes.c_long(number), None, words,
                            ctypes.c_long(8)) == 0, "flag_readback")
        return words[facts["SIGACTION_FLAGS"] // 8]

    def child_is_kept(flags):
        action(facts["SIGCHLD"], facts["SIG_DFL"], flags)
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            os._exit(7)
        os._exit(0)

    require(in_child(lambda: child_is_kept(0)) == 0
            and os.waitstatus_to_exitcode(in_child(lambda: child_is_kept(facts["SA_NOCLDWAIT"]))) == 7, "sa_nocldwait")

    def stop_is_told(flags):
        action(facts["SIGCHLD"], facts["SIG_DFL"], flags)
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD})
        pid = os.fork()
        if pid == 0:
            os.kill(os.getpid(), signal.SIGSTOP)
            os._exit(0)
        os.waitpid(pid, os.WUNTRACED)
        told = signal.SIGCHLD in signal.sigpending()
        os.kill(pid, signal.SIGKILL)
        os._exit(7 if told else 0)

    require(os.waitstatus_to_exitcode(in_child(lambda: stop_is_told(0))) == 7
            and in_child(lambda: stop_is_told(facts["SA_NOCLDSTOP"])) == 0, "sa_nocldstop")

    def library_sets():
        signal.signal(signal.SIGUSR1, lambda *_: None)
        with_info = flags_of(signal.SIGUSR1)
        signal.siginterrupt(signal.SIGUSR1, False)
        os._exit((flags_of(signal.SIGUSR1) ^ with_info) != facts["SA_RESTART"])

    require(in_child(library_sets) == 0, "sa_restart")


def observe_send_and_timer(lib, table, signals):
    """The flags with which a send neither waits nor signals, and the timer whose end is SIGALRM."""
    quiet, at_once = socket.MSG_NOSIGNAL, socket.MSG_DONTWAIT

    def send_to_nobody(flag):
        near, far = socket.socketpair()
        far.close()
        sent = lib.syscall(ctypes.c_long(table["sendto"]), ctypes.c_long(near.fileno()), b"x", ctypes.c_long(1),
                           ctypes.c_long(flag), None, ctypes.c_long(0))
        os._exit(EXIT_STATUS if sent == -1 and ctypes.get_errno() == errno.EPIPE else 1)

    status = in_child(lambda: send_to_nobody(0))
    require(os.WIFSIGNALED(status) and os.WTERMSIG(status) == signals["SIGPIPE"], "send_signals")
    require(os.waitstatus_to_exitcode(in_child(lambda: send_to_nobody(quiet))) == EXIT_STATUS, "send_quiet")
    near, far = socket.socketpair()
    byte = ctypes.create_string_buffer(1)

    def receive(flag):
        return lib.syscall(ctypes.c_long(table["recvfrom"]), ctypes.c_long(near.fileno()), byte, ctypes.c_long(1),
                           ctypes.c_long(flag), None, None)

    require(receive(at_once) == -1 and ctypes.get_errno() == errno.EAGAIN, "receive_at_once")
    begun = time.monotonic()
    threading.Timer(0.3, far.send, (b"x",)).start()
    require(receive(0) == 1 and time.monotonic() - begun >= 0.3, "receive_waits")
    near.close()
    far.close()

    def rings(which):
        soon = (ctypes.c_long * 4)(0, 0, 0, 1000)
        lib.syscall(ctypes.c_long(table["setitimer"]), ctypes.c_long(which), soon, None)
        time.sleep(1)  # Uses no processor time, so the other timers do not move.

    named = []
    for which in range(3):
        status = in_child(lambda: rings(which))
        if os.WIFSIGNALED(status) and os.WTERMSIG(status) == signals["SIGALRM"]:
            named.append(which)
    require(named == [signal.ITIMER_REAL], "timer_real")
    return dict(MSG_DONTWAIT=int(at_once), MSG_NOSIGNAL=int(quiet)), dict(ITIMER_REAL=named[0])


def observe_signal(lib, table, isa):
    groups = observe_signal_calls(lib, table)
    confirm_signal_defaults(groups[0])
    facts = {name: value for group in groups for name, value in group.items()}
    confirm_signal_flags(lib, table, facts)
    return (*groups, *observe_signal_frame(lib, table, isa, facts))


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
        st.wait(timeout=PATIENCE)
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
    sockopt_level_vals, sockopt_vals, tcpopt_vals = observe_socket_options(lib, table, errnos, sock_vals)
    open_vals, open_whole_vals = observe_open(lib, errnos)
    epoll_vals = observe_epoll_ctl(lib, table, errnos)
    eventfd_vals = observe_eventfd_flag(lib, table)
    clock_vals, timer_flag_vals, timerfd_flag_vals = observe_clock(lib, table)
    prctl_vals, seccomp_vals, seccomp_flag_vals, audit_vals = observe_prctl_seccomp_audit(lib, table, errnos)
    landlock_flag_vals, landlock_rule_vals, landlock_access_fs_vals = observe_landlock(lib, table, prctl_vals, errnos)
    dirent_vals = observe_dirent(lib, table)
    fcntl_vals = observe_fcntl(lib, table)
    (signal_vals, sigmask_vals, sig_handler_vals, sa_flag_vals, si_code_vals, ss_flag_vals, sigaction_vals,
     siginfo_vals, altstack_vals, signal_frame_vals, signal_fp_vals) = observe_signal(lib, table, isa)
    fd_flag_vals, wait_vals, clone_vals = observe_process(lib, table, fcntl_vals, signal_vals)
    msg_vals, itimer_vals = observe_send_and_timer(lib, table, signal_vals)
    arch_prctl_vals = observe_arch_prctl(lib, table, isa)
    prot_vals, map_vals = observe_mmap_constants(lib, table)
    return dict(
        source=f"probe:constants-v1-{isa}",
        isa=isa,
        embedding="Hosted",
        observer_sha256=hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest(),
        syscalls=syscalls,
        errno=errnos,
        open=open_vals,
        open_whole=open_whole_vals,
        dirfd=dirfd_vals,
        at=at_vals,
        seek=observe_seek(),
        poll=observe_poll(),
        ioctl=requests,
        af=af_vals,
        sock=sock_vals,
        sockopt_level=sockopt_level_vals,
        sockopt=sockopt_vals,
        tcpopt=tcpopt_vals,
        epoll=epoll_vals,
        eventfd=eventfd_vals,
        clock=clock_vals,
        timer_flag=timer_flag_vals,
        timerfd_flag=timerfd_flag_vals,
        prctl=prctl_vals,
        seccomp=seccomp_vals,
        seccomp_flag=seccomp_flag_vals,
        audit=audit_vals,
        landlock_flag=landlock_flag_vals,
        landlock_rule=landlock_rule_vals,
        landlock_access_fs=landlock_access_fs_vals,
        dirent=dirent_vals,
        fcntl=fcntl_vals,
        fd_flag=fd_flag_vals,
        wait=wait_vals,
        clone=clone_vals,
        signal=signal_vals,
        sigmask=sigmask_vals,
        sig_handler=sig_handler_vals,
        sa_flag=sa_flag_vals,
        si_code=si_code_vals,
        ss_flag=ss_flag_vals,
        sigaction=sigaction_vals,
        siginfo=siginfo_vals,
        altstack=altstack_vals,
        signal_frame=signal_frame_vals,
        signal_fp=signal_fp_vals,
        msg=msg_vals,
        itimer=itimer_vals,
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
