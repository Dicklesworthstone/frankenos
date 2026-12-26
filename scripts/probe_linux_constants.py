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
  reported exactly when their pipe end is ready, and POLLRDHUP, if it is asked for, once the other
  one of two sockets writes no more. The names for ordinary data and for a band come with them, the last
  one from a socket alone.
- flags of an epoll entry: the trace recorder names each bit above those of poll. Beside data that waits, one kind of
  entry is given again only after more has come, one never again, and one cannot be changed any more.
- flags of a timer descriptor: the trace recorder names them, and its line in /proc/self/fdinfo shows what it was set with.
- tty ioctl requests and the exit numbers: the trace recorder names the request the C library issues
  for tcgetattr() and for the window-size query, and the numbers of a thread exit and a process exit.
  The raw requests must then behave as ioctl_tty(2) says on a pseudo-terminal and fail with ENOTTY on
  a regular file. The exit status must carry the exit_group argument.
- requests for any descriptor: the trace recorder names them in a scan that no kernel handler sees.
  Two must then change exactly the close-on-exec flag that fcntl() reports, one the non-blocking flag,
  and one must count the bytes that wait in a pipe.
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
  THREAD needs both VM and SIGHAND. Trace it with one other bit at a time, then observe the
  flags of a real thread, the two stores of a TID in shared memory, and the namespace names
  Python gives those bits.
- signals: the trace recorder names the numbers, flags and codes that raw calls pass, and says which
  word of a structure is which. Every signal sent to a child with the default actions must ignore, stop
  or end it as signal(7) says. The frame a handler finds is learned from a fault taken with a known
  value in every register (`probe_signal_<isa>.s`, whose bytes are SIGNAL_CODE). Each place found in it is then
  changed by the handler, and the program must go on with exactly that change once it returns.
- sends and timers: a send to a closed peer ends its caller by SIGPIPE but for the one flag, a receive
  waits but for the other, and of the three interval timers one alone ends a sleeping child by SIGALRM.
- limits, file times, locks and file types: a limit is the one whose line changes in a child's /proc/<pid>/limits, and
  only one value reads there as none. Of all counts of nanoseconds near a power of two outside a second, utimensat()
  takes two. What one open file locks decides what another gets. A second thread closes its own copy of a descriptor
  with one flag of close_range(), and openat2() refuses four paths differently for each of its flags. The versions of
  capget() read like dates, and it takes three of all dates. The trace recorder names every one of these numbers.
- files in memory and their seals: the trace recorder names the flags of memfd_create(), the two commands of fcntl() and
  the seals. Each flag then shows in the file it makes, and each seal stops exactly one of six things done to a file.
- record locks: two processes and two openings of one file tell the commands and the kinds of lock apart. The trace recorder
  shows which word of the structure is which, and the process that holds a lock reads where the answer names it. No test
  can fill the lock table, so the recorder puts that one error in place of an answer.
- memory advice, futexes, shared maps and received messages: a second thread that waits tells the futex operations apart,
  and a write through the map tells whether a file is shared. One kind of advice empties a page at once and two show in
  /proc/self/smaps. Each flag of a receive changes what is left, how much is counted or what comes with it.
- places in statx, statfs, rusage and msghdr: a field is where the bytes read, for several files, mounts or children, as
  what the C library tells of each. The trace recorder shows which word of a message header a changed byte is in. A length
  is how far the kernel writes over two different fills, or how much it has to be able to read.
- CPU time: the trace recorder names each getrusage selector. Compare the four fields of times and its return with
  the C library's readings on either side, in the ticks that sysconf names, as the caller and its children work.
- shutdown modes are identified by EOF after draining queued bytes and by EPIPE on send. Check the
  descriptor and mode widths, poll readiness, unaffected direction and the C library names.
- socket options: the trace recorder names the numbers that the C library's names stand for. The type is
  what the socket was made with, the pending error is told once, two sockets share an address only when
  both allow it, and a TCP option means nothing to a UDP socket.

The output keeps names and numbers only, never paths, descriptors, addresses or process IDs.
Run as root in a disposable Linux guest with strace and devpts mounted:
`python3 -IB scripts/probe_linux_constants.py`.
Exit 0 with one JSON observation, 1 when a witness disagrees or a check fails, and 2 when the host
cannot run the probe.
"""
import array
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
import runpy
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
SCANNER = Path(__file__).resolve().with_name("probe_linux_census.py")
NOBODY = 65534
EXIT_STATUS = 23
WINDOW = (37, 91)
# How long one step may take, in seconds. An emulated guest on a busy host is
# slow, and a step that is cut short says nothing about Linux.
PATIENCE = 1200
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
    ("ESOCKTNOSUPPORT", "errno.3#DESCRIPTION"),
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
    ("ENODEV", "mmap.2#ERRORS"),
    ("EOVERFLOW", "mmap.2#ERRORS"),
    ("EADDRNOTAVAIL", "bind.2#ERRORS"),
    ("EDEADLK", "fcntl.2#ERRORS"),
    ("ENOLCK", "flock.2#ERRORS"),
    ("EINPROGRESS", "connect.2#ERRORS"),
    ("EBUSY", "rmdir.2#ERRORS"),
    ("ENETUNREACH", "connect.2#ERRORS"),
    ("EALREADY", "connect.2#ERRORS"),
    ("ECONNABORTED", "errno.3#DESCRIPTION"),
    ("ENAMETOOLONG", "open.2#ERRORS"),
    ("EMLINK", "link.2#ERRORS"),
)
OPEN_SCANNED = ("O_CREAT", "O_TRUNC", "O_APPEND", "O_NONBLOCK", "O_DIRECTORY", "O_CLOEXEC", "O_EXCL",
                "O_NOFOLLOW", "O_NOATIME", "O_NOCTTY", "O_DIRECT", "O_PATH")
OPEN = (*OPEN_SCANNED, "O_DSYNC", "O_LARGEFILE")
# Each of these is more than one bit.
OPEN_WHOLE = ("O_SYNC", "O_TMPFILE")
DIRFD = ("AT_FDCWD",)
AT = ("AT_SYMLINK_NOFOLLOW", "AT_REMOVEDIR", "AT_EMPTY_PATH", "AT_SYMLINK_FOLLOW", "AT_NO_AUTOMOUNT")
# Only faccessat2 knows this one. Its number means something else to other calls.
AT_ACCESS = ("AT_EACCESS",)
ACCESS_MODE = ("R_OK", "W_OK", "X_OK")
RENAME_FLAG = ("RENAME_NOREPLACE", "RENAME_EXCHANGE", "RENAME_WHITEOUT")
AT_STATX = ("AT_STATX_FORCE_SYNC", "AT_STATX_DONT_SYNC")
# The last one is our name for the bit that statx(2) calls reserved (ERRORS).
STATX = ("STATX_BASIC_STATS", "STATX_BTIME", "STATX_MNT_ID", "STATX_RESERVED")
GRND = ("GRND_NONBLOCK", "GRND_RANDOM", "GRND_INSECURE")
SEEK = ("SEEK_SET", "SEEK_CUR", "SEEK_END")
POLL = ("POLLIN", "POLLOUT", "POLLERR", "POLLHUP", "POLLNVAL", "POLLRDHUP", "POLLRDNORM", "POLLWRNORM", "POLLWRBAND")
IOCTL_TTY = ("TCGETS", "TIOCGWINSZ")
IOCTL_ANY = ("FIONREAD", "FIONBIO", "FIONCLEX", "FIOCLEX")
IOCTL = (*IOCTL_TTY, *IOCTL_ANY)
AF = ("AF_UNSPEC", "AF_UNIX", "AF_INET")
SOCK = ("SOCK_STREAM", "SOCK_DGRAM", "SOCK_SEQPACKET", "SOCK_RAW", "SOCK_PACKET", "SOCK_TYPE_MASK")
SHUTDOWN = ("SHUT_RD", "SHUT_WR", "SHUT_RDWR")
SOCKOPT_LEVEL = ("SOL_SOCKET", "IPPROTO_TCP")
SOCKOPT = ("SO_REUSEADDR", "SO_TYPE", "SO_ERROR")
TCPOPT = ("TCP_NODELAY",)
EPOLL = ("EPOLL_CTL_ADD", "EPOLL_CTL_DEL", "EPOLL_CTL_MOD")
EPOLL_FLAG = ("EPOLLET", "EPOLLONESHOT", "EPOLLWAKEUP", "EPOLLEXCLUSIVE")
EVENTFD = ("EFD_SEMAPHORE",)
CLOCK = ("CLOCK_REALTIME", "CLOCK_MONOTONIC", "CLOCK_MONOTONIC_RAW", "CLOCK_REALTIME_COARSE",
         "CLOCK_MONOTONIC_COARSE", "CLOCK_BOOTTIME")
TIMER_FLAG = ("TIMER_ABSTIME",)
TIMERFD_FLAG = ("TFD_TIMER_ABSTIME", "TFD_TIMER_CANCEL_ON_SET")
PRCTL = ("PR_SET_NAME", "PR_GET_NAME", "PR_GET_SECCOMP", "PR_SET_SECCOMP", "PR_SET_NO_NEW_PRIVS",
         "PR_GET_NO_NEW_PRIVS")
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
    "LANDLOCK_ACCESS_FS_MAKE_SOCK",
    "LANDLOCK_ACCESS_FS_MAKE_FIFO",
    "LANDLOCK_ACCESS_FS_MAKE_SYM",
    "LANDLOCK_ACCESS_FS_REFER",
    "LANDLOCK_ACCESS_FS_TRUNCATE",
)
DIRENT = ("DT_CHR", "DT_DIR", "DT_REG", "DT_LNK", "DT_SOCK", "DT_FIFO")
FCNTL = ("F_DUPFD", "F_GETFD", "F_SETFD", "F_GETFL", "F_SETFL", "F_DUPFD_CLOEXEC")
FD_FLAG = ("FD_CLOEXEC",)
WAIT_KINDS = ("__WNOTHREAD", "__WALL", "__WCLONE")
WAIT = ("WNOHANG", "WUNTRACED", "WCONTINUED", *WAIT_KINDS)
MSG_RECEIVE = ("MSG_OOB", "MSG_PEEK", "MSG_TRUNC", "MSG_WAITALL", "MSG_CMSG_CLOEXEC", "MSG_ERRQUEUE", "MSG_MORE")
MSG = ("MSG_DONTWAIT", "MSG_NOSIGNAL", *MSG_RECEIVE)
ITIMER = ("ITIMER_REAL", "ITIMER_VIRTUAL", "ITIMER_PROF")
CLONE_PROCESS = ("CLONE_VM", "CLONE_VFORK")
CLONE_NAMESPACES = ("CLONE_NEWNS", "CLONE_NEWCGROUP", "CLONE_NEWUTS", "CLONE_NEWIPC",
                    "CLONE_NEWUSER", "CLONE_NEWPID", "CLONE_NEWNET")
CLONE_THREAD_FLAGS = ("CLONE_FS", "CLONE_FILES", "CLONE_SIGHAND", "CLONE_THREAD", "CLONE_SYSVSEM",
                      "CLONE_SETTLS", "CLONE_PARENT_SETTID", "CLONE_CHILD_CLEARTID", "CLONE_CHILD_SETTID",
                      "CLONE_LIBC_EXTRA", *CLONE_NAMESPACES)
CLONE = (*CLONE_PROCESS, *CLONE_THREAD_FLAGS)
# Each limit and its line in /proc/<pid>/limits (getrlimit(2), proc(5)).
RLIMIT_LINES = {
    "RLIMIT_CPU": "Max cpu time", "RLIMIT_FSIZE": "Max file size", "RLIMIT_DATA": "Max data size",
    "RLIMIT_STACK": "Max stack size", "RLIMIT_CORE": "Max core file size", "RLIMIT_RSS": "Max resident set",
    "RLIMIT_NPROC": "Max processes", "RLIMIT_NOFILE": "Max open files", "RLIMIT_MEMLOCK": "Max locked memory",
    "RLIMIT_AS": "Max address space", "RLIMIT_LOCKS": "Max file locks", "RLIMIT_SIGPENDING": "Max pending signals",
    "RLIMIT_MSGQUEUE": "Max msgqueue size", "RLIMIT_NICE": "Max nice priority",
    "RLIMIT_RTPRIO": "Max realtime priority", "RLIMIT_RTTIME": "Max realtime timeout",
}
RLIMIT = tuple(RLIMIT_LINES)
RLIM = ("RLIM_INFINITY",)
UTIME = ("UTIME_NOW", "UTIME_OMIT")
SYNC_RANGE = ("SYNC_FILE_RANGE_WAIT_BEFORE", "SYNC_FILE_RANGE_WRITE", "SYNC_FILE_RANGE_WAIT_AFTER")
FLOCK = ("LOCK_SH", "LOCK_EX", "LOCK_NB", "LOCK_UN")
RECORD_LOCK = ("F_GETLK", "F_SETLK", "F_SETLKW", "F_OFD_GETLK", "F_OFD_SETLK", "F_OFD_SETLKW")
LOCK_TYPE = ("F_RDLCK", "F_WRLCK", "F_UNLCK")
LOCK_PLACE = ("L_TYPE", "L_WHENCE", "L_START", "L_LEN", "L_PID", "FLOCK_BYTES")
CLOSE_RANGE = ("CLOSE_RANGE_UNSHARE", "CLOSE_RANGE_CLOEXEC")
MEMFD_FLAG = ("MFD_CLOEXEC", "MFD_ALLOW_SEALING", "MFD_HUGETLB", "MFD_NOEXEC_SEAL", "MFD_EXEC")
SEALS = ("F_ADD_SEALS", "F_GET_SEALS")
SEAL = ("F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE", "F_SEAL_FUTURE_WRITE", "F_SEAL_EXEC")
RESOLVE =("RESOLVE_NO_XDEV", "RESOLVE_NO_MAGICLINKS", "RESOLVE_NO_SYMLINKS", "RESOLVE_BENEATH", "RESOLVE_IN_ROOT",
           "RESOLVE_CACHED")
CAPABILITY = ("_LINUX_CAPABILITY_VERSION_1", "_LINUX_CAPABILITY_VERSION_2", "_LINUX_CAPABILITY_VERSION_3")
FILE_TYPE = ("S_IFSOCK", "S_IFLNK", "S_IFREG", "S_IFBLK", "S_IFDIR", "S_IFCHR", "S_IFIFO")
FILE_TYPE_MASK = ("S_IFMT",)
FS_MAGIC = ("PROC_SUPER_MAGIC", "SYSFS_MAGIC", "TMPFS_MAGIC", "PIPEFS_MAGIC", "SOCKFS_MAGIC", "ANON_INODE_FS_MAGIC")
# Each flag of statfs(2) and the mount option that sets it. The first is there without any.
ST_ATIMES = {"ST_NOATIME": "noatime", "ST_RELATIME": "relatime"}
ST_OPTIONS = {"ST_RDONLY": "ro", "ST_NOSUID": "nosuid", "ST_NODEV": "nodev", "ST_NOEXEC": "noexec", **ST_ATIMES}
ST_FLAG = ("ST_VALID", *ST_OPTIONS)
ADVICE = ("MADV_NORMAL", "MADV_RANDOM", "MADV_SEQUENTIAL", "MADV_WILLNEED", "MADV_DONTNEED", "MADV_FREE")
FUTEX = ("FUTEX_WAIT", "FUTEX_WAKE", "FUTEX_REQUEUE", "FUTEX_CMP_REQUEUE", "FUTEX_WAIT_BITSET", "FUTEX_WAKE_BITSET")
FUTEX_FLAG = ("FUTEX_PRIVATE_FLAG", "FUTEX_CLOCK_REALTIME")
# Where stat(2) puts the words that the probe of layouts leaves out, and how wide each is.
STAT_WIDTHS = {"STAT_DEV": 8, "STAT_INO": 8, "STAT_RDEV": 8, "STAT_BLKSIZE": 4, "STAT_BLOCKS": 8, "STAT_CTIME": 8, "STAT_CTIME_NSEC": 8}
STAT = tuple(STAT_WIDTHS)
# Where the words of four structures are, and how long each is. For statx also how wide each word is.
STX_WIDTHS = {
    "STX_BLKSIZE": 4, "STX_NLINK": 4, "STX_UID": 4, "STX_GID": 4, "STX_MODE": 2, "STX_INO": 8, "STX_SIZE": 8, "STX_BLOCKS": 8,
    "STX_ATIME": 8, "STX_ATIME_NSEC": 4, "STX_MTIME": 8, "STX_MTIME_NSEC": 4, "STX_CTIME": 8, "STX_CTIME_NSEC": 4,
    "STX_RDEV_MAJOR": 4, "STX_RDEV_MINOR": 4, "STX_DEV_MINOR": 4, "STX_MNT_ID": 8,
}
STX = ("STX_MASK", *STX_WIDTHS, "STX_BTIME", "STX_BTIME_NSEC", "STX_BYTES")
STATFS = ("STATFS_TYPE", "STATFS_BSIZE", "STATFS_BLOCKS", "STATFS_BFREE", "STATFS_BAVAIL", "STATFS_FILES", "STATFS_FFREE",
          "STATFS_FSID", "STATFS_NAMELEN", "STATFS_FRSIZE", "STATFS_FLAGS", "STATFS_BYTES")
RU = ("RU_UTIME", "RU_STIME", "RU_MAXRSS", "RU_BYTES")
RU_WHO = ("RUSAGE_SELF", "RUSAGE_CHILDREN", "RUSAGE_THREAD")
TMS = ("TMS_UTIME", "TMS_STIME", "TMS_CUTIME", "TMS_CSTIME", "TMS_BYTES", "CLK_TCK")
MSGHDR = ("MSGHDR_NAME", "MSGHDR_NAMELEN", "MSGHDR_IOV", "MSGHDR_IOVLEN", "MSGHDR_CONTROL", "MSGHDR_CONTROLLEN",
          "MSGHDR_FLAGS", "MSGHDR_BYTES")
SENTINELS = (0xA5, 0x5A)
SIGNAL_IGNORED = ("SIGCHLD", "SIGCONT", "SIGURG", "SIGWINCH")
SIGNAL_STOPS = ("SIGSTOP", "SIGTSTP", "SIGTTIN", "SIGTTOU")
SIGNAL_FAULTS = ("SIGILL", "SIGTRAP", "SIGBUS", "SIGFPE", "SIGSYS")
SIGNAL_TIMERS = ("SIGALRM", "SIGVTALRM", "SIGPROF")
SIGNAL = ("SIGKILL", "SIGSEGV", "SIGPIPE", *SIGNAL_TIMERS, *SIGNAL_FAULTS, *SIGNAL_IGNORED, *SIGNAL_STOPS, "SIGRTMIN")
SIGMASK = ("SIG_BLOCK", "SIG_UNBLOCK", "SIG_SETMASK")
SIG_HANDLER = ("SIG_DFL", "SIG_IGN")
SA_FLAG = ("SA_NOCLDSTOP", "SA_NOCLDWAIT", "SA_SIGINFO", "SA_RESTORER", "SA_ONSTACK", "SA_RESTART",
           "SA_NODEFER", "SA_RESETHAND", "SA_EXPOSE_TAGBITS")
SI_CODE = ("SI_USER", "SI_TKILL", "SI_KERNEL", "CLD_EXITED", "CLD_KILLED")
SS_FLAG = ("SS_ONSTACK", "SS_DISABLE", "SS_AUTODISARM")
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
ARCH_PRCTL_X86 = ("ARCH_SET_GS", "ARCH_SET_FS", "ARCH_GET_FS", "ARCH_GET_GS")
PROT = ("PROT_READ", "PROT_WRITE", "PROT_EXEC")
MAP = ("MAP_PRIVATE", "MAP_FIXED", "MAP_ANONYMOUS", "MAP_SHARED", "MAP_FIXED_NOREPLACE")
# This one is more than one bit.
MAP_WHOLE = ("MAP_SHARED_VALIDATE",)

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
    if name == "ESOCKTNOSUPPORT":
        return failure(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_RDM))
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
        # Root passes the system-wide limit, so an unprivileged child meets it. The old limit returns. Just after a boot
        # the kernel counts no open file at all, and one more than the limit then opens. So this process holds many.
        for _ in range(512):
            os.open(path, os.O_RDONLY)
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
    if name == "EBUSY":
        # A file system is mounted there, so no directory goes, whoever asks.
        return failure(lambda: os.rmdir("/proc"))
    if name in ("ENODEV", "EOVERFLOW"):
        # A pipe cannot be mapped, and no file reaches as far as the last page of all offsets.
        lib.mmap.restype = ctypes.c_long
        fd, offset = (os.pipe()[0], 0) if name == "ENODEV" else (os.open(path, os.O_RDONLY), -mmap.PAGESIZE)
        return raw_failure(lib.mmap(None, ctypes.c_size_t(mmap.PAGESIZE), ctypes.c_int(mmap.PROT_READ),
                                    ctypes.c_int(mmap.MAP_PRIVATE), ctypes.c_int(fd), ctypes.c_long(offset)))
    if name == "EADDRNOTAVAIL":
        # 192.0.2.0/24 is kept for documentation (RFC 5737), so no machine has it.
        return failure(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).bind(("192.0.2.1", 0)))
    if name == "ENETUNREACH":
        # Nor does a way lead to that network from a machine without a card.
        return failure(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(("192.0.2.1", 9)))
    if name == "EINPROGRESS":
        listener = socket.create_server(("127.0.0.1", 0))
        caller = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
        return failure(lambda: caller.connect(listener.getsockname()))
    if name == "EALREADY":
        # Once the queue of a listening socket is full, whoever connects has no answer.
        listener = socket.create_server(("127.0.0.1", 0), backlog=0)
        callers = []
        while len(callers) < 16:
            caller = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
            callers.append(caller)
            require(caller.connect_ex(listener.getsockname()) == errno.EINPROGRESS, "connect_did_not_wait")
            waiting = select.poll()
            waiting.register(caller, select.POLLOUT)
            if not waiting.poll(500):
                return failure(lambda: caller.connect(listener.getsockname()))
        raise ProbeError("queue_never_full")
    if name == "ECONNABORTED":
        # The error of a refusal is told once. A program that has it from the socket hears this from its next connect.
        with socket.create_server(("127.0.0.1", 0)) as listener:
            nobody = listener.getsockname()
        caller = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
        require(caller.connect_ex(nobody) == errno.EINPROGRESS, "connect_did_not_wait")
        waiting = select.poll()
        waiting.register(caller, 0)
        require(waiting.poll(PATIENCE * 1000), "nobody_refused")
        require(caller.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.ECONNREFUSED, "not_refused")
        return failure(lambda: caller.connect(nobody))
    if name == "EDEADLK":
        # Each of two processes holds a byte and waits for the other's.
        with open(path, "r+b") as file:
            fcntl.lockf(file, fcntl.LOCK_EX, 1, 0)
            pid = os.fork()
            if pid == 0:
                fcntl.lockf(file, fcntl.LOCK_EX, 1, 1)
                fcntl.lockf(file, fcntl.LOCK_EX, 1, 0)
                os._exit(0)
            while not re.search(rf"-> POSIX +\w+ +\w+ {pid} ", Path("/proc/locks").read_text(encoding="ascii")):
                time.sleep(0.01)
            value = failure(lambda: fcntl.lockf(file, fcntl.LOCK_EX, 1, 1))
        os.waitpid(pid, 0)
        return value
    if name == "ENAMETOOLONG":
        return failure(lambda: os.open(os.path.join(tmp, "x" * 256), os.O_RDONLY))
    if name in ("ENOLCK", "EMLINK"):
        # The trace recorder answers in the kernel's place, and only this call: Python itself calls fcntl(), and
        # no file in the memory of this machine ever has too many names.
        call, asks = {"ENOLCK": ("flock", "fcntl.flock(0, fcntl.LOCK_SH)"),
                      "EMLINK": ("linkat", "os.link('/a', '/b', follow_symlinks=False)")}[name]
        code = f"import fcntl, os\ntry: {asks}\nexcept OSError as error: os.write(1, b'%d' % error.errno)\n"
        told = subprocess.run(
            ["strace", "-qq", "-o", "/dev/null", "-e", f"inject={call}:error={name}",
             sys.executable, "-ISB", "-c", code],
            cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=PATIENCE,
        )
        require(told.returncode == 0, f"errno_trace_{name}")
        return integer(told.stdout)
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
    """Whether fd survives execve into a new program."""
    pid = os.fork()
    if pid == 0:
        try:
            os.execv("/bin/busybox", ["busybox", "test", "-e", f"/proc/self/fd/{fd}"])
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
    near, far = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    before = revents(near, 0xffff)
    far.shutdown(socket.SHUT_WR)
    after = revents(near, 0xffff)
    require(before & select.POLLRDHUP == 0 and after & select.POLLRDHUP == select.POLLRDHUP, "poll_witness_POLLRDHUP")
    require(revents(near, 0) == 0 and revents(near, select.POLLRDHUP) == select.POLLRDHUP, "poll_RDHUP_unasked")
    # The other names of being ready to read and to write come with POLLIN and POLLOUT, if they are asked for.
    # Only a socket has the one for a band.
    named = {name: getattr(select, name) for name in ("POLLRDNORM", "POLLWRNORM", "POLLWRBAND")}
    r, w = os.pipe()
    require(not any(revents(r, bit) for bit in named.values()), "poll_names_of_an_empty_pipe")
    os.write(w, b"x")
    reads, writes = ({name for name, bit in named.items() if revents(fd, bit) == bit} for fd in (r, w))
    require(reads == {"POLLRDNORM"} and writes == {"POLLWRNORM"}, "poll_names_of_a_pipe")
    os.close(r)
    os.close(w)
    writes = {name for name, bit in named.items() if revents(far, bit) == bit}
    # Its peer has said nothing, and it can still be written to by the end that shut nothing.
    require(writes >= {"POLLWRNORM", "POLLWRBAND"} and "POLLRDNORM" not in writes, "poll_names_of_a_socket")
    near.close()
    far.close()
    found = dict(POLLIN=select.POLLIN, POLLOUT=select.POLLOUT, POLLERR=err, POLLHUP=hup, POLLNVAL=nval,
                 POLLRDHUP=select.POLLRDHUP, **named)
    require(all(single_bit(v) for v in found.values()) and len(set(found.values())) == len(POLL), "poll_bits")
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
    return dict(zip(IOCTL_TTY, requests, strict=True)), numbers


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
    """Use the census probe's confined child. Do not repeat its direct tail checks."""
    scanner = runpy.run_path(str(SCANNER))
    try:
        return scanner["scan_syscall_table"](lib)
    except scanner["ProbeError"] as error:
        raise ProbeError(str(error)) from error


def strace_run(trace_expr, code, raw_expr=None):
    raw = ["-e", f"raw={raw_expr}"] if raw_expr else []
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-s", "64", *raw, "-e", f"trace={trace_expr}",
         sys.executable, "-ISB", "-c", code],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"},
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

    # AT_SYMLINK_NOFOLLOW: only a call that asks about the link itself finds one that leads nowhere.
    nf_bits = []
    with tempfile.TemporaryDirectory() as td:
        link = os.path.join(td, "nowhere")
        os.symlink("missing", link)
        for b in range(30):
            bit = 1 << b
            rc = lib.syscall(
                ctypes.c_long(table["newfstatat"]), ctypes.c_long(at_fdcwd), ctypes.c_char_p(link.encode()),
                ctypes.c_void_p(ctypes.addressof(buf)), ctypes.c_long(bit),
            )
            if rc == 0:
                nf_bits.append(bit)
    require(len(nf_bits) == 1, "at_symlink_nofollow_ambiguous")
    at_symlink_nofollow = nf_bits[0]

    # AT_SYMLINK_FOLLOW: linkat gives the link another name, or with one flag the file that it leads to.
    sf_bits = []
    with tempfile.TemporaryDirectory() as td:
        target, link = os.path.join(td, "target"), os.path.join(td, "link")
        Path(target).write_bytes(b"ok")
        os.symlink("target", link)
        for b in range(30):
            new = os.path.join(td, f"new{b}")
            rc = lib.syscall(
                ctypes.c_long(table["linkat"]), ctypes.c_long(at_fdcwd), ctypes.c_char_p(link.encode()),
                ctypes.c_long(at_fdcwd), ctypes.c_char_p(new.encode()), ctypes.c_long(1 << b),
            )
            if rc == 0 and os.path.samestat(os.lstat(new), os.lstat(target)):
                sf_bits.append(1 << b)
    require(len(sf_bits) == 1, "at_symlink_follow_ambiguous")
    at_symlink_follow = sf_bits[0]

    # Second witness: strace symbolically decodes AT_FDCWD and these flags.
    verify_code = (
        f"import ctypes, os, tempfile\n"
        f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
        f"with tempfile.TemporaryDirectory() as td:\n"
        f"  os.chdir(td); os.mkdir('sub')\n"
        f"  assert lib.syscall(ctypes.c_long({table['unlinkat']}), ctypes.c_long({at_fdcwd}), ctypes.c_char_p(b'sub'), ctypes.c_long({at_removedir})) == 0\n"
        f"  buf = (ctypes.c_ubyte * 256)()\n"
        f"  with tempfile.TemporaryFile() as tf:\n"
        f"    assert lib.syscall(ctypes.c_long({table['newfstatat']}), ctypes.c_long(tf.fileno()), ctypes.c_char_p(b''), ctypes.c_void_p(ctypes.addressof(buf)), ctypes.c_long({at_empty_path})) == 0\n"
        f"  assert lib.syscall(ctypes.c_long({table['newfstatat']}), ctypes.c_long({at_fdcwd}), ctypes.c_char_p(b'.'), ctypes.c_void_p(ctypes.addressof(buf)), ctypes.c_long({at_symlink_nofollow})) == 0\n"
        f"  open('one', 'w').close()\n"
        f"  assert lib.syscall(ctypes.c_long({table['linkat']}), ctypes.c_long({at_fdcwd}), ctypes.c_char_p(b'one'), ctypes.c_long({at_fdcwd}), ctypes.c_char_p(b'two'), ctypes.c_long({at_symlink_follow})) == 0\n"
    )
    _, serr = strace_run("unlinkat,newfstatat,linkat", verify_code)
    found = {"AT_SYMLINK_NOFOLLOW": at_symlink_nofollow, "AT_REMOVEDIR": at_removedir, "AT_EMPTY_PATH": at_empty_path,
             "AT_SYMLINK_FOLLOW": at_symlink_follow}
    require("AT_FDCWD" in serr and all(re.search(rf"\b{name}\b", serr) for name in found), "at_strace_witness")
    require(len(set(found.values())) == len(found), "at_distinct")
    return {"AT_FDCWD": at_fdcwd}, found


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
    # Derive both boundaries independently. The recorder names the last
    # socket type. socketpair checks stray flag bits before touching the
    # output array, but checks the type after trying to write the numbers.
    kinds = named("socket", r"AF_UNIX, ([^,]+), 0\)",
                  f"for k in range(32): call({table['socket']}, {af_unix}, k, 0)\n")
    require(len(kinds) == 32 and kinds.count("SOCK_RAW") == kinds.count("SOCK_PACKET") == 1,
            "socket_type_trace")
    raw, packet = kinds.index("SOCK_RAW"), kinds.index("SOCK_PACKET")
    require(raw == socket.SOCK_RAW, "raw_witness")
    with socket.socket(af_unix, raw) as local:
        require(local.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == sock_dgram, "unix_raw_datagram")
    supported = {sock_stream, sock_dgram, raw, sock_seqpacket}
    require(len(supported) == 4 and max(supported) < packet, "socket_types")
    for k in set(range(len(kinds))) - supported:
        wanted = "ESOCKTNOSUPPORT" if k <= packet else "EINVAL"
        require(raw_failure(lib.socket(af_unix, k, 0)) == errnos[wanted], "socket_type_limit")
    faults = [raw_failure(lib.socketpair(af_unix, k, 0, None)) for k in range(len(kinds))]
    width = faults.count(errnos["EFAULT"])
    require(packet < width < len(kinds) and width & (width - 1) == 0
            and faults == [errnos["EFAULT"]] * width + [errnos["EINVAL"]] * (len(kinds) - width),
            "socket_type_mask")
    # The family that takes a datagram socket's peer away.
    told = named("connect", r"-1, \{sa_family=(\w+)",
                 f"for family in range(3): call({table['connect']}, -1, bytes([family]) + bytes(15), 16)\n")
    require(told == ["AF_UNSPEC", "AF_UNIX", "AF_INET"], "af_names")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", 9))
        sock.getpeername()
        require(lib.syscall(ctypes.c_long(table["connect"]), ctypes.c_long(sock.fileno()), bytes(16), ctypes.c_long(16)) == 0
                and failure(sock.getpeername) == errnos["ENOTCONN"], "af_unspec")
    return ({"AF_UNSPEC": told.index("AF_UNSPEC"), "AF_UNIX": af_unix, "AF_INET": af_inet},
            {"SOCK_STREAM": sock_stream, "SOCK_DGRAM": sock_dgram, "SOCK_SEQPACKET": sock_seqpacket,
             "SOCK_RAW": raw, "SOCK_PACKET": packet, "SOCK_TYPE_MASK": width - 1})


def shutdown_effect(lib, number, errnos, how, upper):
    """End each direction with data already in flight. Invalid requests leave both open."""
    near, far = socket.socketpair()
    with near, far:
        near.setblocking(False)
        far.setblocking(False)
        far.sendall(b"queued")
        word = ctypes.c_long
        rc = lib.syscall(word(number), word(near.fileno() | upper), word(how | upper))
        if rc:
            require(raw_failure(rc) == errnos["EINVAL"], "shutdown_error")
        flags = select.POLLIN | select.POLLOUT | select.POLLRDHUP
        ready = revents(near, flags)
        require(near.recv(2) == b"qu" and near.recv(8) == b"eued", "shutdown_drain")
        try:
            require(near.recv(1) == b"", "shutdown_eof")
            reads = True
        except BlockingIOError as error:
            require(error.errno == errnos["EAGAIN"], "shutdown_read")
            reads = False
        try:
            require(near.send(b"w", socket.MSG_NOSIGNAL) == 1 and far.recv(1) == b"w", "shutdown_send")
            writes = False
        except BrokenPipeError as error:
            require(error.errno == errnos["EPIPE"] and far.recv(1) == b"", "shutdown_write")
            writes = True
        expected = select.POLLOUT
        if reads:
            expected |= select.POLLRDHUP | select.POLLIN
        if reads and writes:
            expected |= select.POLLHUP
        require(ready == (expected | select.POLLIN) and revents(near, flags) == expected, "shutdown_poll")
        require((reads or writes) == (rc == 0), "shutdown_effect")
        return reads, writes


def observe_shutdown(lib, table, errnos):
    names = {(True, False): "SHUT_RD", (False, True): "SHUT_WR", (True, True): "SHUT_RDWR"}
    found = {}
    for how in (*range(8), 1 << 31, (1 << 32) - 1):
        effect = shutdown_effect(lib, table["shutdown"], errnos, how, 0)
        require(effect == shutdown_effect(lib, table["shutdown"], errnos, how, 1 << 32), "shutdown_width")
        if effect != (False, False):
            name = names[effect]
            require(name not in found and how == getattr(socket, name), "shutdown_witness")
            found[name] = how
    require(set(found) == set(SHUTDOWN), "shutdown_missing")
    return {name: found[name] for name in SHUTDOWN}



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


def observe_epoll_flag(lib, table, ops, errnos):
    """The flags of an entry, which are above all bits of poll: by name, and by what each one does."""
    low, high = 16, 32
    entry = struct.Struct("<IQ" if os.uname().machine == "x86_64" else "<I4xQ")

    def control(ep, op, fd, events):
        raw = ctypes.create_string_buffer(entry.pack(events, 1), 16)
        done = lib.syscall(ctypes.c_long(table["epoll_ctl"]), ctypes.c_long(ep), ctypes.c_long(ops[op]), ctypes.c_long(fd), raw)
        return done if done >= 0 else ctypes.get_errno()

    def given(ep):
        raw = ctypes.create_string_buffer(16)
        got = lib.syscall(ctypes.c_long(table["epoll_pwait"]), ctypes.c_long(ep), raw, ctypes.c_long(1), ctypes.c_long(0),
                          ctypes.c_void_p(0), ctypes.c_long(8))
        require(got in (0, 1), "epoll_flag_wait")
        return got

    # The trace recorder names each bit that is set beside the one for data.
    code = (
        "import ctypes, os, struct\n"
        "lib = ctypes.CDLL(None)\n"
        f"entry = struct.Struct({entry.format!r})\n"
        f"ep = lib.syscall(ctypes.c_long({table['epoll_create1']}), ctypes.c_long(0))\n"
        "r, w = os.pipe()\n"
        f"for bit in range({low}, {high}):\n"
        f"    raw = ctypes.create_string_buffer(entry.pack({select.POLLIN} | 1 << bit, 1), 16)\n"
        f"    lib.syscall(ctypes.c_long({table['epoll_ctl']}), ctypes.c_long(ep), ctypes.c_long({ops['EPOLL_CTL_ADD']}),"
        " ctypes.c_long(r), raw)\n"
        f"    lib.syscall(ctypes.c_long({table['epoll_ctl']}), ctypes.c_long(ep), ctypes.c_long({ops['EPOLL_CTL_DEL']}),"
        " ctypes.c_long(r), raw)\n"
    )
    _, err = strace_run("epoll_ctl", code)
    adds = [line for line in err.splitlines() if "EPOLL_CTL_ADD" in line]
    require(len(adds) == high - low, "epoll_flag_trace")
    named = {}
    for bit, line in zip(range(low, high), adds):
        for name in re.findall(r"\bEPOLL[A-Z]+\b", line.split("events=")[1].split(",")[0]):
            if name != "EPOLLIN":
                require(name not in named, "epoll_flag_name_twice")
                named[name] = 1 << bit
    require(set(EPOLL_FLAG) <= set(named), "epoll_flag_names")
    found = {name: named[name] for name in EPOLL_FLAG}
    for name in ("EPOLLET", "EPOLLONESHOT", "EPOLLEXCLUSIVE"):
        require(getattr(select, name) & 0xFFFFFFFF == found[name], f"epoll_flag_witness_{name}")

    # Data waits: an entry is given again, or not until more comes, or not at all. One kind can never be changed.
    seen = {}
    for bit in range(low, high):
        ep = lib.syscall(ctypes.c_long(table["epoll_create1"]), ctypes.c_long(0))
        r, w = os.pipe()
        os.write(w, b"x")
        require(control(ep, "EPOLL_CTL_ADD", r, select.POLLIN | 1 << bit) == 0, "epoll_flag_add")
        first, again = given(ep), given(ep)
        os.write(w, b"x")
        seen[1 << bit] = (first, again, given(ep), control(ep, "EPOLL_CTL_MOD", r, select.POLLIN))
        for fd in (r, w, ep):
            os.close(int(fd))
    require(seen.pop(found["EPOLLET"]) == (1, 0, 1, 0), "epoll_flag_edge")
    require(seen.pop(found["EPOLLONESHOT"]) == (1, 0, 0, 0), "epoll_flag_one_shot")
    require(seen.pop(found["EPOLLEXCLUSIVE"]) == (1, 1, 1, errnos["EINVAL"]), "epoll_flag_exclusive")
    # The last one keeps a machine awake, which shows nowhere here, and neither do bits without a name.
    require(set(seen.values()) == {(1, 1, 1, 0)}, "epoll_flag_others")
    return found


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
    # Nothing here sets the date to see a timer cancelled. proc(5): `settime flags` shows in octal what a timer was set with.
    for flags in (0, *(found[name] for name in TIMERFD_FLAG), found["TFD_TIMER_ABSTIME"] | found["TFD_TIMER_CANCEL_ON_SET"]):
        fd = lib.syscall(ctypes.c_long(table["timerfd_create"]), ctypes.c_long(time.CLOCK_REALTIME), ctypes.c_long(0))
        rc = lib.syscall(ctypes.c_long(table["timerfd_settime"]), ctypes.c_long(fd), ctypes.c_long(flags),
                         (ctypes.c_long * 4)(0, 0, 1 << 32, 0), None)
        require(fd >= 0 and rc == 0, "tfd_flags_live")
        shown = re.search(r"(?m)^settime flags:\s+([0-7]+)$", Path(f"/proc/self/fdinfo/{fd}").read_text(encoding="ascii"))
        require(shown and int(shown[1], 8) == flags, "tfd_flags_shown")
        os.close(int(fd))
    return [{name: found[name] for name in group} for group in (CLOCK, TIMER_FLAG, TIMERFD_FLAG)]


def observe_ioctl_any(lib, table, enotty):
    """The requests that any descriptor takes, by name and by what each one does."""
    first, count = 0x5400, 0x100
    code = (
        f"import ctypes\n"
        f"lib = ctypes.CDLL(None, use_errno=True); lib.syscall.restype = ctypes.c_long\n"
        f"for request in range({first}, {first + count}):\n"
        f"  lib.syscall(ctypes.c_long({table['ioctl']}), ctypes.c_long(-1), ctypes.c_long(request), ctypes.c_void_p(0))\n"
    )
    proc = subprocess.run(
        ["strace", "-n", "-qq", "-e", "trace=ioctl", "-e", "inject=ioctl:error=ENOSYS",
         sys.executable, "-ISB", "-c", code],
        cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True, text=True, timeout=PATIENCE,
    )
    require(proc.returncode == 0, "ioctl_scan_failed")
    lines = [ln for ln in proc.stderr.splitlines() if "(INJECTED)" in ln and "ioctl(-1," in ln]
    require(len(lines) == count, "ioctl_scan_count")
    found = {}
    for name in IOCTL_ANY:
        at = [first + i for i, ln in enumerate(lines) if re.search(rf"ioctl\(-1, (?:[A-Z]+ or )?{name}\b", ln)]
        require(len(at) == 1, f"ioctl_scan_{name}")
        found[name] = at[0]
    r, w = os.pipe()
    try:
        state = lambda: (fcntl.fcntl(r, fcntl.F_GETFD), os.get_blocking(r))  # noqa: E731
        require(state() == (fcntl.FD_CLOEXEC, True), "ioctl_pipe_state")
        # The two flags, each changed alone and changed back. FIONBIO reads an int.
        for name, arg, after in (("FIONCLEX", 0, (0, True)), ("FIOCLEX", 0, (fcntl.FD_CLOEXEC, True)),
                                 ("FIONBIO", struct.pack("i", 1), (fcntl.FD_CLOEXEC, False)),
                                 ("FIONBIO", struct.pack("i", 0), (fcntl.FD_CLOEXEC, True))):
            fcntl.ioctl(r, found[name], arg)
            require(state() == after, f"ioctl_effect_{name}")
        for waiting in (0, 7, 300):
            os.write(w, bytes(waiting - struct.unpack("i", fcntl.ioctl(r, found["FIONREAD"], bytes(4)))[0]))
            require(struct.unpack("i", fcntl.ioctl(r, found["FIONREAD"], bytes(4)))[0] == waiting, "ioctl_effect_FIONREAD")
        require(failure(lambda: fcntl.ioctl(r, found["FIONREAD"] ^ 0x8000, bytes(4))) == enotty, "ioctl_unknown")
    finally:
        os.close(r)
        os.close(w)
    for name, value in found.items():
        require(getattr(termios, name) == value, f"ioctl_witness_{name}")
    return found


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

    # The name of a thread is what `/proc` calls it, and the 16 bytes that hold it end in a zero (prctl(2)).
    def confirm_name():
        call = lambda option, at: lib.syscall(  # noqa: E731
            ctypes.c_long(table["prctl"]), ctypes.c_long(pr_map[option]), at, ctypes.c_long(0), ctypes.c_long(0),
            ctypes.c_long(0))
        for given, kept in ((b"fos", b"fos"), (b"0123456789abcdefgh", b"0123456789abcde"), (b"", b"")):
            require(call("PR_SET_NAME", ctypes.c_char_p(given)) == 0, "name_set")
            got = ctypes.create_string_buffer(b"\xff" * 24, 24)
            require(call("PR_GET_NAME", got) == 0 and got.raw == kept.ljust(16, b"\0") + b"\xff" * 8, "name_get")
            require(Path("/proc/thread-self/comm").read_bytes() == kept + b"\n", "name_comm")
        return 1

    require(isolated(confirm_name) == 1, "name_live_failed")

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
    # Discover LANDLOCK_CREATE_RULESET_VERSION, rule types, and the selected LANDLOCK_ACCESS_FS_* bits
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
    # creating a ruleset + adding path & net rules succeeds, and each handled filesystem right
    # denies the matching operation until granted via PATH_BENEATH.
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

        mks = os.path.join(td, "mks")
        bit_mks = access_fs["LANDLOCK_ACCESS_FS_MAKE_SYM"]
        require(run_ll(bit_mks, None, 0, lambda: os.symlink("to", mks)) == errnos["EACCES"], "ll_deny_MAKE_SYM")
        require(run_ll(bit_mks, td, bit_mks, lambda: os.symlink("to", mks)) == 0, "ll_allow_MAKE_SYM")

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

    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        pathname = os.path.join(td, "socket")

        def bind_socket():
            with socket.socket(socket.AF_UNIX) as local:
                local.bind(pathname)

        bit_sock = access_fs["LANDLOCK_ACCESS_FS_MAKE_SOCK"]
        both = bit_sock | bit_mkr
        require(run_ll(bit_sock, None, 0, bind_socket) == errnos["EACCES"], "ll_deny_MAKE_SOCK")
        require(run_ll(both, td, bit_mkr, bind_socket) == errnos["EACCES"], "ll_sock_is_not_reg")
        require(not os.path.lexists(pathname), "ll_refused_socket_created")
        require(run_ll(both, td, bit_sock, bind_socket) == 0, "ll_allow_MAKE_SOCK")
        require(stat.S_ISSOCK(os.lstat(pathname).st_mode), "ll_socket_type")

        fifo = os.path.join(td, "pipe")

        def make_fifo():
            os.mkfifo(fifo)

        bit_fifo = access_fs["LANDLOCK_ACCESS_FS_MAKE_FIFO"]
        three = both | bit_fifo
        require(run_ll(bit_fifo, None, 0, make_fifo) == errnos["EACCES"], "ll_deny_MAKE_FIFO")
        require(run_ll(three, td, both, make_fifo) == errnos["EACCES"], "ll_fifo_is_not_sock_or_reg")
        require(not os.path.lexists(fifo), "ll_refused_fifo_created")
        require(run_ll(three, td, bit_fifo, make_fifo) == 0, "ll_allow_MAKE_FIFO")
        require(stat.S_ISFIFO(os.lstat(fifo).st_mode), "ll_fifo_type")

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

    # Keep the private prefix short enough for a pathname socket, even on
    # a worker whose default scratch path alone fills the address.
    with tempfile.TemporaryDirectory(dir="/tmp") as td, socket.socket(socket.AF_UNIX) as local:
        os.mkdir(os.path.join(td, "sub"))
        Path(os.path.join(td, "reg")).write_bytes(b"hi")
        os.symlink("reg", os.path.join(td, "lnk"))
        local.bind(os.path.join(td, "sock"))
        os.mkfifo(os.path.join(td, "pipe"))
        seen = read_d_types(td)
        require(stat.S_ISDIR(os.lstat(os.path.join(td, "sub")).st_mode), "dirent_dir_stat")
        require(stat.S_ISREG(os.lstat(os.path.join(td, "reg")).st_mode), "dirent_reg_stat")
        require(stat.S_ISLNK(os.lstat(os.path.join(td, "lnk")).st_mode), "dirent_lnk_stat")
        require(stat.S_ISSOCK(os.lstat(os.path.join(td, "sock")).st_mode), "dirent_sock_stat")
        require(stat.S_ISFIFO(os.lstat(os.path.join(td, "pipe")).st_mode), "dirent_fifo_stat")
        dt_dir, dt_reg, dt_lnk = seen["sub"], seen["reg"], seen["lnk"]
    dev_seen = read_d_types("/dev")
    require("null" in dev_seen and stat.S_ISCHR(os.lstat("/dev/null").st_mode), "dirent_chr_stat")
    dt_chr = dev_seen["null"]
    found = {"DT_CHR": dt_chr, "DT_DIR": dt_dir, "DT_REG": dt_reg, "DT_LNK": dt_lnk,
             "DT_SOCK": seen["sock"], "DT_FIFO": seen["pipe"]}
    require(len(set(found.values())) == len(found) and all(0 < v < 256 for v in found.values()), "dirent_distinct")
    return found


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
        # The C library keeps the first of the signals that queue, so its SIGRTMIN is a later one. The second
        # witness for that of Linux is `confirm_signal_queue`.
        require(name == "SIGRTMIN" or getattr(signal, name) == value, f"signal_witness_{name}")
    require(signals["SIGCHLD"] == info.si_signo and signals["SIGSEGV"] == os.WTERMSIG(status), "signal_live")

    spawn = ("import os\npid = os.posix_spawn('/bin/busybox', ['busybox', 'true'], {})\n"
             "assert os.waitpid(pid, 0)[1] == 0\n")
    _, named = strace_run("clone", spawn)
    _, numbers = strace_run("clone", spawn, raw_expr="clone")
    names = re.findall(r"flags=([A-Z_|]+)", named)
    calls = [m for m in map(TRACE.fullmatch, numbers.splitlines()) if m and m[2] == "clone"]
    require(len(calls) == 1 and [set(n.split("|")) for n in names] == [{*CLONE_PROCESS, "SIGCHLD"}], "clone_names")
    rest = integer(calls[0][3].split(",")[0]) & ~signals["SIGCHLD"]
    require(rest & os.CLONE_VM == os.CLONE_VM and rest.bit_count() == 2, "clone_flags")
    clone = dict(CLONE_VM=os.CLONE_VM, CLONE_VFORK=rest & ~os.CLONE_VM)

    def child(flags, patience):
        """Whether clone() returned only after the child had ended, and whether the child wrote this memory. The child
        ends at the word of its parent, or after `patience` seconds without one."""
        cell = ctypes.c_int(0)
        stack = ctypes.create_string_buffer(1 << 20)
        top = (ctypes.addressof(stack) + (1 << 20)) & ~15
        r, w = os.pipe()
        heard, word = os.pipe()

        @ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)
        def body(_arg):
            select.select([heard], [], [], patience)
            cell.value = 1
            os.write(w, b"e")
            return 0

        pid = lib.clone(body, ctypes.c_void_p(top), ctypes.c_int(flags | signals["SIGCHLD"]), None)
        require(pid > 0, "clone_failed")
        ended = r in select.select([r], [], [], 0)[0]
        os.write(word, b"g")
        os.waitpid(pid, 0)
        for fd in (r, w, heard, word):
            os.close(fd)
        return ended, cell.value == 1

    require(child(0, 120) == (False, False), "clone_control")
    require(child(clone["CLONE_VFORK"], 0.3) == (True, False), "clone_vfork")
    require(child(clone["CLONE_VFORK"] | clone["CLONE_VM"], 0.3) == (True, True), "clone_vm")
    clone.update(observe_thread_flags(lib, table, signals["SIGCHLD"]))
    return dict(FD_CLOEXEC=int(flag)), dict(WNOHANG=nohang, **options), clone


def observe_thread_flags(lib, table, sigchld):
    """Learn the bits without starting any child on an unknown combination.
    THREAD without both SIGHAND and VM is invalid (clone(2)). Adding one bit
    cannot supply both. The C library's real thread is a separate witness.
    """
    python = ("CLONE_VM", "CLONE_FS", "CLONE_FILES", "CLONE_SIGHAND", "CLONE_THREAD", "CLONE_SYSVSEM")
    bits = [1 << i for i in range(8, 32)]
    code = f"""
import ctypes, os
call = ctypes.CDLL(None).syscall
for bit in {bits}:
    flags = ctypes.c_long(os.CLONE_THREAD | bit)
    if call({table["clone"]}, flags, None, None, None, None) != -1:
        os._exit(1)
"""
    _, trace = strace_run("clone", code)
    calls = [m for m in map(TRACE.fullmatch, trace.splitlines()) if m and m[2] == "clone"]
    require(len(calls) == len(bits), "clone_bit_count")
    seen = {}
    for bit, call in zip(bits, calls):
        require(integer(call[1]) == table["clone"] and call[4] == "-1", "clone_bit_call")
        names = re.search(r"\bflags=([^,) ]+)", call[3])
        require(names is not None, "clone_bit_name")
        flags = set(names[1].split("|"))
        require("CLONE_THREAD" in flags, "clone_bit_thread")
        if bit != os.CLONE_THREAD:
            flags.remove("CLONE_THREAD")
        require(len(flags) == 1, "clone_bit_alias")
        seen[bit] = flags.pop()
    for name in (*python, *CLONE_NAMESPACES):
        require(seen.get(getattr(os, name)) == name, f"clone_witness_{name}")

    thread = """
import os, threading
ids = []
t = threading.Thread(target=lambda: ids.append((os.getpid(), threading.get_native_id())))
t.start()
t.join()
assert len(ids) == 1 and ids[0][0] == os.getpid() and ids[0][1] != threading.get_native_id()
print(ids[0][1])
"""
    def created(raw):
        tid, trace = strace_run("clone", thread, raw_expr="clone" if raw else None)
        calls = [m for m in map(TRACE.fullmatch, trace.splitlines()) if m and m[2] == "clone"]
        require(len(calls) == 1 and integer(calls[0][1]) == table["clone"]
                and integer(calls[0][4]) == integer(tid), "clone_thread_child")
        return calls[0][3]

    mask = integer(created(True).split(",")[0])
    named = created(False)
    names = re.search(r"\bflags=([^,) ]+)", named)
    used = {seen[bit] for bit in bits if mask & bit}
    require(names is not None and set(names[1].split("|")) == used and mask == sum(
        bit for bit in bits if mask & bit), "clone_thread_mask")
    # This C library also supplies an unnamed historical bit. Keep only the
    # exact bit it sets on a successful thread, and test it separately below.
    known = set(python) | {"CLONE_SETTLS", "CLONE_PARENT_SETTID", "CLONE_CHILD_CLEARTID"}
    extra = used - known
    require(known <= used and len(extra) == 1, "clone_thread_missing")
    spare = extra.pop()
    require(spare.startswith("0x") and seen.get(integer(spare)) == spare, "clone_thread_extra")
    require(all(re.search(rf"\b{field}=0x[1-9a-f]", named) for field in ("child_tidptr", "tls")),
            "clone_thread_addresses")
    values = {name: bit for bit, name in seen.items() if name in CLONE_THREAD_FLAGS}
    values["CLONE_LIBC_EXTRA"] = integer(spare)
    require(set(values) == set(CLONE_THREAD_FLAGS), "clone_incomplete")

    # Give children of the libc wrapper a private stack but our memory.
    # sched_yield runs directly in the child; no Python callback shares TLS.
    def stores(*options):
        parent, child = ctypes.c_int(-1), ctypes.c_int(-1)
        stack = ctypes.create_string_buffer(1 << 20)
        top = ctypes.c_void_p((ctypes.addressof(stack) + len(stack)) & ~15)
        mask = os.CLONE_VM | sigchld | sum(values[name] for name in options)
        pid = lib.clone(lib.sched_yield, top, ctypes.c_int(mask), None,
                        ctypes.byref(parent), None, ctypes.byref(child))
        require(pid > 0 and os.waitpid(pid, 0) == (pid, 0), "clone_tid_child")
        return tuple("tid" if n == pid else n for n in (parent.value, child.value))

    require(stores() == (-1, -1), "clone_tid_control")
    require(stores("CLONE_PARENT_SETTID") == ("tid", -1), "clone_parent_tid")
    require(stores("CLONE_CHILD_SETTID") == (-1, "tid"), "clone_child_tid")
    require(stores("CLONE_LIBC_EXTRA") == (-1, -1), "clone_extra_control")
    return {name: values[name] for name in CLONE_THREAD_FLAGS}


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


STACK_FLAGS = (0, *(1 << bit for bit in range(32)))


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
        f"for n in range(1, 33): raw({table['kill']}, 0x7fffffff, n)\n"
        f"for how in range(4): raw({table['rt_sigprocmask']}, how, words(0), 0, 8)\n"
        f"for act in range(3): raw({table['rt_sigaction']}, 10, words(act, 0, 0, 0), 0, 8)\n"
        f"for bit in range(32): raw({table['rt_sigaction']}, 10, words(*[1 << bit] * 2, 0, 0), 0, 8)\n"
        f"raw({table['rt_sigaction']}, 10, words(*[0x7c000000 + 0x100 * (i + 1) for i in range(4)]), 0, 8)\n"
        f"for flag in {STACK_FLAGS}: raw({table['sigaltstack']}, words(0x111000, flag, 0x222000), 0)\n"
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

    signals = named([(args.split(", ")[1], integer(number.split(",")[1])) for args, number in of("kill")[:32]],
                    SIGNAL, "signal_names")
    sigmask = named([(args.split(",")[0], integer(number.split(",")[0])) for args, number in of("rt_sigprocmask")[:3]],
                    SIGMASK, "sigmask_names")
    acts = [args for args, _ in of("rt_sigaction")]
    require(len(acts) == 36, "sigaction_count")
    handlers = named([(re.search(r"sa_handler=(\w+)", args)[1], value) for value, args in enumerate(acts[:2])],
                     SIG_HANDLER, "handler_names")
    flags = [(re.search(r"sa_flags=([^,}]+)", args)[1], 1 << bit) for bit, args in enumerate(acts[3:35])]
    flags = named([(name, bit) for name, bit in flags if name.startswith("SA_")],
                  [name for name in SA_FLAG if name != "SA_EXPOSE_TAGBITS"], "sa_flag_names")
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
    # Linux leaves out each flag that it does not know, so that a program can find out (sigaction(2)). That page
    # tells of one more than strace has a name for.
    old, all_flags, known = ((ctypes.c_ulong * 4)() for _ in range(3))
    all_flags[handler], all_flags[flag] = handlers["SIG_IGN"], 0xFFFFFFFF
    for new, before in ((all_flags, old), (None, known), (old, None)):
        require(lib.syscall(ctypes.c_long(table["rt_sigaction"]), ctypes.c_long(signal.SIGUSR1), new, before,
                            ctypes.c_long(8)) == 0, "sa_known")
    flags["SA_EXPOSE_TAGBITS"] = known[flag] ^ sum(flags.values())
    require(flags["SA_EXPOSE_TAGBITS"].bit_count() == 1 and known[flag] & flags["SA_EXPOSE_TAGBITS"], "sa_unnamed")

    stacks = [args for args, _ in of("sigaltstack")]
    require(len(stacks) == len(STACK_FLAGS) + 1, "altstack_count")
    ss_flags = named([(m[1], value) for value, args in zip(STACK_FLAGS, stacks)
                      if (m := re.search(r"ss_flags=(SS_\w+),", args))], SS_FLAG, "altstack_names")
    require(re.search(r"ss_sp=0x111000, ss_flags=0, ss_size=2236416", stacks[-1]), "altstack_words")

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


def confirm_signal_queue(lib, table, facts):
    """A signal below SIGRTMIN waits once however often it is sent, and one from there on each time."""
    def taken(number):
        waits = (ctypes.c_ulong * 1)(1 << number - 1)
        lib.syscall(ctypes.c_long(table["rt_sigprocmask"]), ctypes.c_long(facts["SIG_BLOCK"]), waits, None, ctypes.c_long(8))
        for _ in range(2):
            os.kill(os.getpid(), number)
        count = 0
        while lib.syscall(ctypes.c_long(table["rt_sigtimedwait"]), waits, None, (ctypes.c_long * 2)(), ctypes.c_long(8)) == number:
            count += 1
        os._exit(count)

    for number in sorted(set(range(1, 65)) - {signal.SIGKILL, signal.SIGSTOP}):
        count = os.waitstatus_to_exitcode(in_child(lambda: taken(number)))
        require(count == (2 if number >= facts["SIGRTMIN"] else 1), "signal_queue")


def confirm_stack_flags(lib, table, facts):
    """The flags of another stack that Linux takes one by one, and what it then says of the stack."""
    def shown(flag):
        stack = (ctypes.c_ulong * 3)(0x111000, flag, 0x222000)
        if lib.syscall(ctypes.c_long(table["sigaltstack"]), stack, None) != 0:
            os._exit(ctypes.get_errno())
        lib.syscall(ctypes.c_long(table["sigaltstack"]), None, stack)
        os._exit(100 if stack[1] & 0xFFFFFFFF == flag else 101)

    ends = {flag: os.waitstatus_to_exitcode(in_child(lambda: shown(flag))) for flag in STACK_FLAGS[1:]}
    require({flag for flag, end in ends.items() if end == 100} == {facts["SS_DISABLE"], facts["SS_AUTODISARM"]}
            and [flag for flag, end in ends.items() if end == 101] == [facts["SS_ONSTACK"]]
            and set(ends.values()) == {100, 101, errno.EINVAL}, "altstack_flags")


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


def confirm_signal_flags(lib, table, isa, facts):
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

    def tag_is_told(flags):
        # The machine does not look at the highest byte of an address. The handler learns of it only if it asks.
        plain, tagged = 0x1000, 0x5A00_0000_0000_1000

        @ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        def handler(_number, info, _context):
            words = (ctypes.c_ulong * (facts["SIGINFO_SIZE"] // 8)).from_address(info)
            os._exit(7 if tagged in words else 0 if plain in words else 1)

        action(signal.SIGSEGV, ctypes.cast(handler, ctypes.c_void_p).value, facts["SA_SIGINFO"] | flags)
        lib.strlen(ctypes.c_void_p(tagged))

    if isa == "aarch64":  # x86_64 has no such addresses, and takes the flag all the same.
        require(in_child(lambda: tag_is_told(0)) == 0
                and os.waitstatus_to_exitcode(in_child(lambda: tag_is_told(facts["SA_EXPOSE_TAGBITS"]))) == 7, "sa_expose_tagbits")


def observe_send_and_timer(lib, table, signals):
    """The flags with which a send neither waits nor signals, and the timers by the signal at their end."""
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

    def rings(which, busy):
        soon = (ctypes.c_long * 4)(0, 0, 0, 1000)
        lib.syscall(ctypes.c_long(table["setitimer"]), ctypes.c_long(which), soon, None)
        if not busy:
            time.sleep(1)  # Uses no processor time, so the other timers do not move.
            return
        until = time.monotonic() + 30
        while time.monotonic() < until:
            pass

    def ends(which, busy):
        status = in_child(lambda: rings(which, busy))
        return os.WTERMSIG(status) if os.WIFSIGNALED(status) else None

    require([which for which in range(3) if ends(which, False) == signals["SIGALRM"]] == [signal.ITIMER_REAL], "timer_real")
    by_signal = {ends(which, True): which for which in range(3)}
    require(set(by_signal) == {signals[name] for name in SIGNAL_TIMERS}, "timer_signals")
    timers = {name: by_signal[signals[at_end]] for name, at_end in zip(ITIMER, SIGNAL_TIMERS)}
    require(list(timers.values()) == [signal.ITIMER_REAL, signal.ITIMER_VIRTUAL, signal.ITIMER_PROF], "timer_names")
    return dict(MSG_DONTWAIT=int(at_once), MSG_NOSIGNAL=int(quiet)), timers


def observe_signal(lib, table, isa):
    groups = observe_signal_calls(lib, table)
    confirm_signal_defaults(groups[0])
    facts = {name: value for group in groups for name, value in group.items()}
    confirm_signal_flags(lib, table, isa, facts)
    confirm_signal_queue(lib, table, facts)
    confirm_stack_flags(lib, table, facts)
    return (*groups, *observe_signal_frame(lib, table, isa, facts))


def observe_arch_prctl(lib, table, isa):
    if isa != "x86_64":
        return {}
    # The dynamic linker has already set the thread pointer. Do not let a
    # missed injection change it while decoding the names of the operations.
    nr = table["arch_prctl"]
    requests = [(nr, (ctypes.c_long(c), ctypes.c_void_p(0))) for c in range(0x1000, 0x1010)]
    scanner = runpy.run_path(str(SCANNER))
    try:
        _, text, replies = scanner["guarded_trace"](lib, requests)
    except scanner["ProbeError"] as error:
        raise ProbeError(str(error)) from error
    lines = [ln for ln in text.splitlines() if "arch_prctl(" in ln]
    require(len(lines) == len(requests) and replies == bytes([errno.ENOSYS] * len(requests)),
            "arch_prctl_count")
    require(all(re.fullmatch(rf"\[\s*{nr}\]\s+arch_prctl\(.*\)\s+= -1 ENOSYS .* \(INJECTED\)", line)
                for line in lines), "arch_prctl_injection")
    set_fs = next((0x1000 + i for i, ln in enumerate(lines) if "ARCH_SET_FS" in ln), None)
    get_fs = next((0x1000 + i for i, ln in enumerate(lines) if "ARCH_GET_FS" in ln), None)
    set_gs = next((0x1000 + i for i, ln in enumerate(lines) if "ARCH_SET_GS" in ln), None)
    get_gs = next((0x1000 + i for i, ln in enumerate(lines) if "ARCH_GET_GS" in ln), None)
    require(None not in (set_fs, get_fs, set_gs, get_gs), "arch_prctl_missing")
    # Second witness: live ARCH_GET_FS returns nonzero TLS base, ARCH_SET_FS restores it identically.
    val = ctypes.c_uint64(0)
    require(lib.syscall(ctypes.c_long(table["arch_prctl"]), ctypes.c_long(get_fs), ctypes.byref(val)) == 0 and val.value != 0,
            "arch_get_fs_live")
    require(lib.syscall(ctypes.c_long(table["arch_prctl"]), ctypes.c_long(set_fs), ctypes.c_uint64(val.value)) == 0,
            "arch_set_fs_live")

    # GS starts at zero, takes any address below the canonical hole, and leaves FS alone.
    def confirm_gs():
        def get(option):
            at = ctypes.c_uint64(1)
            require(lib.syscall(ctypes.c_long(table["arch_prctl"]), ctypes.c_long(option), ctypes.byref(at)) == 0,
                    "arch_get_live")
            return at.value

        fs = get(get_fs)
        require(get(get_gs) == 0, "arch_gs_start")
        for base in (0x1234_5678_9000, 1, 0):
            require(lib.syscall(ctypes.c_long(table["arch_prctl"]), ctypes.c_long(set_gs), ctypes.c_uint64(base)) == 0,
                    "arch_set_gs_live")
            require((get(get_gs), get(get_fs)) == (base, fs), "arch_get_gs_live")
        return 1

    require(isolated(confirm_gs) == 1, "arch_gs_failed")
    return {"ARCH_SET_GS": set_gs, "ARCH_SET_FS": set_fs, "ARCH_GET_FS": get_fs, "ARCH_GET_GS": get_gs}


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


def named(call, pattern, code):
    """What the trace recorder prints for the arguments of each `call` that `code` makes, in order."""
    start = ("import ctypes, os\n"
             "lib = ctypes.CDLL(None)\n"
             "def call(number, *args):\n"
             "  lib.syscall(ctypes.c_long(number), *(ctypes.c_long(a) if isinstance(a, int) else a for a in args))\n")
    return re.findall(rf"\b{call}\({pattern}", strace_run(call, start + code)[1])


def places(samples, width):
    """Where a number of `width` bytes reads as told in every one of the (answer, told) pairs."""
    step = min(width, 8)
    return [at for at in range(0, len(samples[0][0]) - width + 1, step)
            if all(int.from_bytes(answer[at:at + width], "little") == told for answer, told in samples)]


def place(samples, width, what):
    found = places(samples, width)
    require(len(found) == 1, f"place_{what}_{len(found)}")
    return found[0]


def filled(ask):
    """The answer of `ask(buffer)` over two different fills, and how many bytes it is long."""
    answers = []
    for fill in SENTINELS:
        buffer = (ctypes.c_ubyte * 512)(*[fill] * 512)
        ask(buffer)
        answers.append(bytes(buffer))
    changed = [at for answer, fill in zip(answers, SENTINELS) for at, byte in enumerate(answer) if byte != fill]
    require(changed and changed[-1] < 511, "answer_length")
    return answers[0], max(changed) + 1


def observe_wait_kinds(lib, table):
    """Three more options of wait4(2) say which children count: a clone that ends without a signal, all, or only one's own."""
    def wait(pid, options):
        status = ctypes.c_int(0)
        done = lib.syscall(ctypes.c_long(table["wait4"]), ctypes.c_long(pid), ctypes.byref(status), ctypes.c_long(options), None)
        return done if done >= 0 else -ctypes.get_errno()

    def child(sent):
        pid = lib.syscall(ctypes.c_long(table["clone"]), *(ctypes.c_long(a) for a in (sent, 0, 0, 0, 0)))
        if pid == 0:
            os._exit(0)
        return pid

    options = [1 << b for b in range(32)]
    taken = [bit for bit in options if wait(os.getpid(), bit) != -errno.EINVAL]
    told = named("wait4", r"\d+, NULL, (\w+), NULL\)", f"for bit in {taken}: call({table['wait4']}, os.getpid(), 0, bit, 0)\n")
    require(len(told) == len(taken), "wait_kinds")
    found = dict(zip(told, taken))
    # The trace recorder calls WUNTRACED by its name in waitid(2).
    require(set(found) == {"WNOHANG", "WSTOPPED", "WCONTINUED", *WAIT_KINDS}, "wait_kind_names")
    own, every, clone = (found[name] for name in WAIT_KINDS)
    for option, counts in ((0, (True, False)), (clone, (False, True)), (every, (True, True))):
        for sent, expected in zip((signal.SIGCHLD, 0), counts):
            pid = child(sent)
            require(wait(pid, option) == (pid if expected else -errno.ECHILD), "wait_kind")
            require(expected or wait(pid, every) == pid, "wait_all")
    pid = child(signal.SIGCHLD)
    answers = None

    def wait_from_sibling():
        nonlocal answers
        answers = wait(pid, own), wait(pid, 0)

    thread = threading.Thread(target=wait_from_sibling)
    thread.start()
    thread.join()
    require(answers == (-errno.ECHILD, pid), "wait_own")
    return {name: found[name] for name in WAIT_KINDS}


def observe_map_kinds(lib, table, fixed):
    """Two ways to share a file and the flag that takes no place away: what the file holds after a write, and EEXIST."""
    def ask(at, flags, fd=-1):
        return lib.syscall(ctypes.c_long(table["mmap"]), ctypes.c_long(at), ctypes.c_long(mmap.PAGESIZE),
                           ctypes.c_long(mmap.PROT_READ | mmap.PROT_WRITE), ctypes.c_long(flags), ctypes.c_long(fd), ctypes.c_long(0))

    def drop(at):
        require(lib.syscall(ctypes.c_long(table["munmap"]), ctypes.c_long(at), ctypes.c_long(mmap.PAGESIZE)) == 0, "map_drop")

    shares, unknown = {}, 1 << 25  # Means nothing. The strict way refuses it, the others ignore it.
    with tempfile.TemporaryFile() as file:
        for how in range(1, 16):
            file.truncate(0)
            file.truncate(mmap.PAGESIZE)
            at = ask(0, how, file.fileno())
            if at > 0:
                ctypes.memset(at, 0x5A, 1)
                strict = ask(0, how | unknown, file.fileno())
                shares[how] = (os.pread(file.fileno(), 1, 0) == b"\x5a", strict == -1 and ctypes.get_errno() == errno.EOPNOTSUPP)
                drop(at)
                if strict > 0:
                    drop(strict)
    told = named("mmap", r"NULL, 4096, PROT_NONE, (\w+), -1, 0\)",
                 f"for how in {list(shares)}: call({table['mmap']}, 0, 4096, 0, how, -1, 0)\n")
    found = dict(zip(told, shares.items()))
    require({name: does for name, (_, does) in found.items()} == {
        "MAP_SHARED": (True, False), "MAP_PRIVATE": (False, False), "MAP_SHARED_VALIDATE": (True, True)}, "map_share")
    anon = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS
    taken = ask(0, anon)
    keeps = []
    for bit in (1 << b for b in range(4, 31)):
        if not bit & (anon | fixed):
            at = ask(taken, anon | bit)
            if at > 0:
                drop(at)
            elif ctypes.get_errno() == errno.EEXIST:
                keeps.append(bit)
    require(len(keeps) == 1, "map_keeps")
    drop(taken)
    require(ask(taken, anon | keeps[0]) == taken, "map_free_place")
    drop(taken)
    told = named("mmap", r"NULL, 4096, PROT_NONE, MAP_PRIVATE\|MAP_ANONYMOUS\|(\w+), -1, 0\)",
                 f"call({table['mmap']}, 0, 4096, 0, {anon | keeps[0]}, -1, 0)\n")
    require(told == ["MAP_FIXED_NOREPLACE"], "map_keeps_witness")
    return (dict(MAP_SHARED=found["MAP_SHARED"][0], MAP_FIXED_NOREPLACE=keeps[0]),
            dict(MAP_SHARED_VALIDATE=found["MAP_SHARED_VALIDATE"][0]))


def observe_advice(lib, table):
    """madvise(2): two kinds of advice show in /proc/self/smaps, one empties a page, and one is only for private memory."""
    page = mmap.PAGESIZE

    def ask(at, advice):
        return lib.syscall(ctypes.c_long(table["madvise"]), ctypes.c_long(at), ctypes.c_long(page), ctypes.c_long(advice)) == 0

    def flags(at):
        inside = False
        for line in Path("/proc/self/smaps").read_text(encoding="utf-8").splitlines():
            if m := re.match(r"([0-9a-f]+)-([0-9a-f]+) ", line):
                inside = int(m[1], 16) <= at < int(m[2], 16)
            elif inside and line.startswith("VmFlags:"):
                return line.split()[1:]
        raise ProbeError("advice_flags")

    memory = mmap.mmap(-1, 4 * page, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    with tempfile.TemporaryFile() as file:
        file.truncate(page)
        shared = mmap.mmap(file.fileno(), page)
        at, of_file = (ctypes.addressof(ctypes.c_char.from_buffer(m)) for m in (memory, shared))
        taken = [advice for advice in range(9) if ask(at, advice)]
        told = named("madvise", r"NULL, 0, (\w+)\)", f"for advice in {taken}: call({table['madvise']}, 0, 0, advice)\n")
        require(len(told) == len(taken), "advice")
        found = dict(zip(told, taken))
        require(set(found) == set(ADVICE), "advice_names")
        shows = {}
        for name, advice in found.items():
            require(ask(at, found["MADV_NORMAL"]), "advice_normal")
            ctypes.memset(at, 0x55, page)
            require(ask(at, advice), "advice_again")
            now = flags(at)
            shows[name] = ("rr" in now, "sr" in now, ctypes.string_at(at, 1) == b"\0", ask(of_file, advice))
    require(shows == {
        "MADV_NORMAL": (False, False, False, True), "MADV_RANDOM": (True, False, False, True),
        "MADV_SEQUENTIAL": (False, True, False, True), "MADV_WILLNEED": (False, False, False, True),
        "MADV_DONTNEED": (False, False, True, True), "MADV_FREE": (False, False, False, False)}, "advice_shows")
    return {name: found[name] for name in ADVICE}


def observe_futex(lib, table):
    """futex(2) with a second thread that waits: who is woken, who is moved to another word, and by which clock."""
    names = (*FUTEX, "FUTEX_WAIT_PRIVATE", "FUTEX_WAIT_BITSET|FUTEX_CLOCK_REALTIME")
    tries = [*range(16), *(1 << b for b in range(4, 31)), *(9 | 1 << b for b in range(4, 31))]
    told = named("futex", r"0x[0-9a-f]+, ([\w|]+)", f"for op in {tries}:\n"
                 f"  call({table['futex']}, ctypes.byref(ctypes.c_uint32(0)), op, 1, 0, ctypes.byref(ctypes.c_uint32(0)), 5)\n")
    require(len(told) == len(tries), "futex_calls")
    found = {name: op for name, op in zip(told, tries) if name in names}
    require(set(found) == set(names), "futex_names")
    wait, wake, requeue, compare, wait_bits, wake_bits = (found[name] for name in FUTEX)
    private = found["FUTEX_WAIT_PRIVATE"] ^ wait
    realtime = found["FUTEX_WAIT_BITSET|FUTEX_CLOCK_REALTIME"] ^ wait_bits
    words = (ctypes.c_uint32 * 2)(7, 7)
    first, second = (ctypes.byref(words, at) for at in (0, 4))
    past = (ctypes.c_long * 2)(int(time.time()) - 5, 0)

    def ask(word, op, value, extra=None, other=None, last=0):
        done = lib.syscall(ctypes.c_long(table["futex"]), word, ctypes.c_long(op), ctypes.c_long(value),
                           ctypes.c_long(extra) if isinstance(extra, int) else extra, other, ctypes.c_long(last))
        return done if done >= 0 else -ctypes.get_errno()

    def with_waiter(op, bits, *steps):
        """The answers of `steps` while another thread waits. The last step has to wake it."""
        answers = []
        thread = threading.Thread(target=lambda: answers.append(ask(first, op, 7, None, None, bits)))
        thread.start()
        time.sleep(0.3)
        require(thread.is_alive(), "futex_waits")
        given = [ask(*step) for step in steps]
        thread.join(5)
        require(not thread.is_alive() and answers == [0], "futex_woken")
        return given

    require(ask(first, wait, 8) == -errno.EAGAIN, "futex_other_value")
    require(ask(first, wait, 7, (ctypes.c_long * 2)(0, 1000)) == -errno.ETIMEDOUT, "futex_time")
    require(with_waiter(wait, 0, (second, wake, 1), (first, wake, 1)) == [0, 1], "futex_wake")
    require(with_waiter(wait_bits, 4, (first, wake_bits, 1, None, None, 3), (first, wake_bits, 1, None, None, 6)) == [0, 1], "futex_bits")
    # A waiter that was moved counts too.
    require(with_waiter(wait, 0, (first, requeue, 0, 1, second), (first, wake, 1), (second, wake, 1)) == [1, 0, 1], "futex_requeue")
    require(with_waiter(wait, 0, (first, compare, 0, 1, second, 8), (first, compare, 0, 1, second, 7), (first, wake, 1),
                        (second, wake, 1)) == [-errno.EAGAIN, 1, 0, 1], "futex_compare")
    require(with_waiter(wait | private, 0, (first, wake, 1), (first, wake | private, 1)) == [0, 1], "futex_private")
    require(ask(first, wait_bits | realtime, 7, past, None, 1) == -errno.ETIMEDOUT, "futex_realtime")
    ends = threading.Timer(0.3, ask, (first, wake, 1))
    ends.start()
    require(ask(first, wait_bits, 7, past, None, 1) == 0, "futex_monotonic")
    return dict(zip(FUTEX, (wait, wake, requeue, compare, wait_bits, wake_bits))), dict(
        FUTEX_PRIVATE_FLAG=private, FUTEX_CLOCK_REALTIME=realtime)


def observe_receive_flags(table):
    """What each flag of recvmsg(2) changes: bytes that stay, the whole length, a wait for all, the flag of a descriptor, another
    queue. And the flag of send(2) that makes one datagram of two calls."""
    bits = [1 << b for b in range(32)]
    told = named("recvfrom", r"-1, NULL, 0, (\w+)[^,]*, NULL, NULL\)", f"for bit in {bits}: call({table['recvfrom']}, -1, 0, 0, bit, 0, 0)\n")
    require(len(told) == len(bits), "receive_flags")
    found = {name: bit for name, bit in zip(told, bits) if name in MSG_RECEIVE}
    require(set(found) == set(MSG_RECEIVE), "receive_names")
    urgent, peek, cut, every, closes, errors, more = (found[name] for name in MSG_RECEIVE)
    room = bytearray(2)
    near, far = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    for flag, taken in ((peek, [2, 2]), (cut, [5]), (0, [])):
        far.send(b"hello")
        for count in taken:
            require(near.recv_into(room, 2, flag) == count, "receive_datagram")
        require(flag == cut or near.recv_into(room, 2) == 2, "receive_left")
    require(failure(lambda: near.recv(1, urgent)) == errno.EOPNOTSUPP, "receive_urgent_datagram")
    near.close()
    far.close()
    near, far = socket.socketpair()
    for flag, count in ((0, 2), (every, 4)):
        far.send(b"he")
        later = threading.Timer(0.3, far.send, (b"ll",))
        later.start()
        require(len(near.recv(4, flag)) == count, "receive_all")
        later.join()
        require(count == 4 or near.recv(4) == b"ll", "receive_rest")
    far.send(b"u", urgent)
    require(near.recv(1, urgent) == b"u", "receive_urgent")
    for flag in (0, closes):
        socket.send_fds(far, [b"x"], [0])
        fds = array.array("i")
        _, control, _, _ = near.recvmsg(1, socket.CMSG_SPACE(4), flag)
        fds.frombytes(control[0][2][:4])
        require(os.get_inheritable(fds[0]) == (flag == 0), "receive_closes")
        os.close(fds[0])
    near.close()
    far.close()
    near, far = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    near.bind(("127.0.0.1", 0))
    far.connect(near.getsockname())
    far.send(b"on", more)
    far.send(b"e")
    far.send(b"two")
    require(failure(lambda: near.recv(4, errors)) == errno.EAGAIN, "receive_errors")
    require([near.recv(4), near.recv(4)] == [b"one", b"two"], "send_more")
    near.close()
    far.close()
    return {name: found[name] for name in MSG_RECEIVE}


def observe_message_header(lib, table):
    """Which word of a msghdr the trace recorder shows changed, and how much of one the call has to be able to read."""
    def shown(tries):
        code = f"for words in {tries}: call({table['sendmsg']}, -1, (ctypes.c_uint32 * 32)(*words), 0)\n"
        return [dict(re.findall(r"(msg_\w+)=([^,}]+)", line)) for line in named("sendmsg", r"-1, (\{[^}]*\})", code)]

    def words(*set_to_one):
        return [int(at in set_to_one) for at in range(32)]

    def changes(*always):
        plain, *others = shown([words(*always), *(words(*always, at) for at in range(32))])
        first = {}
        for at, line in enumerate(others):
            for name, value in line.items():
                if value != plain.get(name):
                    first.setdefault(name, 4 * at)
        return first

    # The control bytes are shown only when there are some.
    found = changes()
    found |= changes(found["msg_controllen"] // 4)
    spots = {name: found.get(name.replace("MSGHDR_", "msg_").lower()) for name in MSGHDR[:-1]}
    require(None not in spots.values() and len(set(spots.values())) == len(spots), "message_words")
    memory = mmap.mmap(-1, 2 * mmap.PAGESIZE)
    end = ctypes.addressof(ctypes.c_char.from_buffer(memory)) + mmap.PAGESIZE
    require(lib.mprotect(ctypes.c_void_p(end), ctypes.c_size_t(mmap.PAGESIZE), ctypes.c_int(0)) == 0, "message_guard")
    near, far = socket.socketpair()
    sizes = [size for size in range(4, 132, 4)
             if lib.syscall(ctypes.c_long(table["sendmsg"]), ctypes.c_long(near.fileno()), ctypes.c_long(end - size), ctypes.c_long(0)) == 0]
    near.close()
    far.close()
    require(sizes and sizes == list(range(sizes[0], 132, 4)), "message_length")
    return dict(spots, MSGHDR_BYTES=sizes[0])


def observe_stat_places(lib, table, at_fdcwd, known):
    """Where stat(2) and statx(2) put each fact that stat() has too, for four files that differ in all of them, and where
    statx(2) puts the time of birth: the moment between two looks at the clock while the file was made."""
    samples, masks, lengths = {name: [] for name in (*STAT_WIDTHS, *STX_WIDTHS)}, [], set()
    every = sum(value for name, value in known.items() if name != "STATX_RESERVED")
    made, births = {}, []

    def make(path, how):
        before = time.time_ns()
        how()
        made[path] = (before - 20_000_000, time.time_ns())  # Files are dated by a clock that is up to a tick behind.

    with tempfile.TemporaryDirectory() as folder:
        file, node = os.path.join(folder, "file"), os.path.join(folder, "node")
        time.sleep((0.5 - time.time()) % 1)  # Far from the parts of a second that the file is given below.
        make(file, lambda: Path(file).touch(exist_ok=False))
        Path(file).write_bytes(bytes(70001))
        time.sleep(1.1)  # The time of its birth is not that of its last change.
        os.link(file, os.path.join(folder, "other"))
        os.chmod(file, 0o741)
        os.chown(file, 0x1A1B, 0x2C2D)
        os.utime(file, ns=(1_111_111_111_222_222_222, 1_333_333_333_444_444_444))
        make(node, lambda: os.mknod(node, stat.S_IFCHR | 0o620, os.makedev(0x35, 0x47)))
        for path in (file, node, "/proc/version", "/sys"):
            def ask(buffer):
                done = lib.syscall(ctypes.c_long(table["statx"]), ctypes.c_long(at_fdcwd), path.encode(), ctypes.c_long(0),
                                   ctypes.c_long(every), buffer)
                require(done == 0, "statx_place")

            def ask_old(buffer):
                done = lib.syscall(ctypes.c_long(table["newfstatat"]), ctypes.c_long(at_fdcwd), path.encode(), buffer, ctypes.c_long(0))
                require(done == 0, "stat_place")

            answer, length = filled(ask)
            old, _ = filled(ask_old)
            births += [(answer, *made[path])] if path in made else []
            lengths.add(length)
            masks.append(answer)
            fd = os.open(path, os.O_PATH)
            mount = int(re.search(r"(?m)^mnt_id:\s+(\d+)$", Path(f"/proc/self/fdinfo/{fd}").read_text(encoding="ascii"))[1])
            os.close(fd)
            st = os.stat(path)
            times = [part for ns in (st.st_atime_ns, st.st_mtime_ns, st.st_ctime_ns) for part in divmod(ns, 1_000_000_000)]
            told = (st.st_blksize, st.st_nlink, st.st_uid, st.st_gid, st.st_mode, st.st_ino, st.st_size, st.st_blocks, *times,
                    os.major(st.st_rdev), os.minor(st.st_rdev), os.minor(st.st_dev), mount)
            for name, value in zip(STX_WIDTHS, told, strict=True):
                samples[name].append((answer, value))
            told = (st.st_dev, st.st_ino, st.st_rdev, st.st_blksize, st.st_blocks, *times[4:])
            for name, value in zip(STAT_WIDTHS, told, strict=True):
                samples[name].append((old, value))
    basic = known["STATX_BASIC_STATS"]

    def is_mask(at):
        for answer in masks:
            value = int.from_bytes(answer[at:at + 4], "little")
            if value & basic != basic or value & ~every:
                return False
        return True

    mask = [at for at in range(0, 256, 4) if is_mask(at)]
    require(len(mask) == 1 and len(lengths) == 1, "statx_mask")
    length = lengths.pop()

    def moment(answer, seconds, nanos):
        return int.from_bytes(answer[seconds:seconds + 8], "little") * 1_000_000_000 + int.from_bytes(answer[nanos:nanos + 4], "little")

    def is_birth_time(at, nanos):
        for answer, before, after in births:
            if not before <= moment(answer, at, nanos) <= after:
                return False
        return True

    born = [(at, nanos) for at in range(0, length - 7, 8) for nanos in range(0, length - 3, 4)
            if is_birth_time(at, nanos)]
    require(len(births) == 2 and len(born) == 1, f"statx_birth_place_{len(born)}")
    found = {name: place(samples[name], width, name) for name, width in (STAT_WIDTHS | STX_WIDTHS).items()}
    return ({name: found[name] for name in STAT},
            dict(STX_MASK=mask[0], **{name: found[name] for name in STX_WIDTHS}, STX_BTIME=born[0][0], STX_BTIME_NSEC=born[0][1],
                 STX_BYTES=length))


def observe_statfs_places(lib, table, magic):
    """Where statfs(2) puts what statvfs() tells of three file systems, and the flag that each mount option sets."""
    def ask(path):
        def one(buffer):
            require(lib.syscall(ctypes.c_long(table["statfs"]), path.encode(), buffer) == 0, "statfs")
        return (*filled(one), os.statvfs(path))

    def mounted(options, size=0):
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(["/bin/busybox", "mount", "-t", "tmpfs", "-o", options, "tmpfs", folder], check=True)
            try:
                if size:
                    Path(folder, "file").write_bytes(bytes(size))
                shown = named("statfs", r'"[^"]+", \{.*f_flags=([\w|]+)\}',
                              f"call({table['statfs']}, {folder.encode()}, (ctypes.c_uint64 * 32)())\n")
                return (*ask(folder), shown[0].split("|"))
            finally:
                subprocess.run(["/bin/busybox", "umount", folder], check=True)

    small = mounted("size=400k,nr_inodes=55", 3 * mmap.PAGESIZE)
    large = mounted("size=800k,nr_inodes=77", 9 * mmap.PAGESIZE)
    proc = ask("/proc")
    require(small[1] == large[1] == proc[1], "statfs_length")

    def spots(told, count, what):
        found = places([(one[0], told(one[2])) for one in (small, large, proc)], 8)
        require(len(found) == count, f"statfs_{what}")
        return found

    blocks, = spots(lambda v: v.f_blocks, 1, "blocks")
    files, = spots(lambda v: v.f_files, 1, "files")
    files_free, = spots(lambda v: v.f_ffree, 1, "ffree")
    name, = spots(lambda v: v.f_namemax, 1, "namelen")
    # Free and available, and block and fragment, are the same numbers here. Their order is that of statfs(2), DESCRIPTION.
    free, available = spots(lambda v: v.f_bfree, 2, "bfree")
    block, fragment = spots(lambda v: v.f_bsize, 2, "bsize")
    kind = place([(small[0], magic["TMPFS_MAGIC"]), (large[0], magic["TMPFS_MAGIC"]), (proc[0], magic["PROC_SUPER_MAGIC"])], 8, "statfs")
    base = mounted("strictatime")
    again = mounted("strictatime")
    differs = [at for at in range(0, base[1], 8) if base[0][at:at + 8] != again[0][at:at + 8]]
    require(len(differs) == 1, "statfs_fsid")

    def flags(one, at):
        return int.from_bytes(one[0][at:at + 8], "little")

    marks, spot = {}, set()
    for flag, option in ST_OPTIONS.items():
        one = mounted(option if flag in ST_ATIMES else f"strictatime,{option}")
        changed = [at for at in range(0, base[1], 8) if at not in differs and base[0][at:at + 8] != one[0][at:at + 8]]
        require(len(changed) == 1 and set(one[3]) == {*base[3], flag}, f"statfs_{option}")
        spot.add(changed[0])
        marks[flag] = flags(one, changed[0]) ^ flags(base, changed[0])
    require(len(spot) == 1 and base[3] == ["ST_VALID"], "statfs_flags")
    marks = dict(ST_VALID=flags(base, *spot), **marks)
    return marks, dict(STATFS_TYPE=kind, STATFS_BSIZE=block, STATFS_BLOCKS=blocks, STATFS_BFREE=free, STATFS_BAVAIL=available,
                       STATFS_FILES=files, STATFS_FFREE=files_free, STATFS_FSID=differs[0], STATFS_NAMELEN=name,
                       STATFS_FRSIZE=fragment, STATFS_FLAGS=spot.pop(), STATFS_BYTES=small[1])


def observe_rusage(lib, table):
    """Locate the time and memory fields with independent readings as each clock advances."""
    def spend(user, child):
        """Run in user code, or in the kernel with more memory."""
        if child:
            pid = os.fork()
            if pid:
                require(os.waitpid(pid, 0) == (pid, 0), "rusage_child")
                return
        kept = None if user or not child else bytearray(os.urandom(64 << 20))
        begun = time.process_time()
        while time.process_time() - begun < (0.5 if user else 0.2):
            sum(range(10000)) if user else os.pread(zero, 1 << 20, 0)
        if child:
            os._exit(len(kept or b"") & 1)

    def ask(call, *args):
        return filled(lambda buffer: require(lib.syscall(ctypes.c_long(table[call]), *(
            buffer if a is None else ctypes.c_long(a) for a in args)) >= 0, call))

    who = {name: getattr(resource, name) for name in RU_WHO}
    told = named("getrusage", r"(\w+), ", f"for value in {list(who.values())}: call({table['getrusage']}, value, (ctypes.c_byte * 512)())\n")
    require(told == list(RU_WHO), "rusage_who")
    ticks = os.sysconf("SC_CLK_TCK")
    require(ticks > 0, "times_frequency")
    readings = []

    def record_times():
        def sample(buffer):
            before = os.times()
            result = lib.syscall(ctypes.c_long(table["times"]), buffer)
            after = os.times()
            require(round(before.elapsed * ticks) <= result <= round(after.elapsed * ticks), "times_elapsed")
            readings.append((before, after, bytes(buffer)))
        return filled(sample)[1]

    zero = os.open("/dev/zero", os.O_RDONLY)
    samples = {name: [] for name in RU[:-1]}
    size = record_times()
    for user in (True, False):
        spend(user, True)
        require(record_times() == size, "times_length")
        answer, length = ask("getrusage", who["RUSAGE_CHILDREN"], None)
        told = resource.getrusage(resource.RUSAGE_CHILDREN)
        for name, value in zip(samples, (told.ru_utime, told.ru_stime)):
            samples[name].append((answer, int(value) | round(value % 1 * 1_000_000) << 64))
        samples["RU_MAXRSS"].append((answer, told.ru_maxrss))
    for user in (True, False):
        spend(user, False)
        require(record_times() == size, "times_length")
    os.close(zero)
    tms = {}
    for i, name in enumerate(TMS[:-2]):
        places = [at for at in range(size - 7) if all(
            round(before[i] * ticks) <= int.from_bytes(data[at:at + 8], "little") <= round(after[i] * ticks)
            for before, after, data in readings)]
        require(len(places) == 1, f"place_{name}")
        tms[name] = places[0]
    for value in who.values():
        require(ask("getrusage", value, None)[1] == length, "rusage_who_length")
    found = {name: place(samples[name], 8 if name == "RU_MAXRSS" else 16, name) for name in samples}
    one, hold = sleeper()
    other, hold_other = sleeper()
    os.close(hold)
    os.close(hold_other)
    ended = iter((one, other))
    _, waited = filled(lambda buffer: require(lib.syscall(ctypes.c_long(table["wait4"]), ctypes.c_long(next(ended)), None, ctypes.c_long(0),
                                                          buffer) > 0, "rusage_wait"))
    require(waited == length, "rusage_length")
    return dict(found, RU_BYTES=length), who, dict(tms, TMS_BYTES=size, CLK_TCK=ticks)


def observe_limits(lib, table):
    """prlimit64(2) sets each limit of a waiting child. The line of /proc/<pid>/limits that changes says which it is."""
    pid, hold = sleeper()

    def put(which, value):
        return lib.syscall(ctypes.c_long(table["prlimit64"]), ctypes.c_long(pid), ctypes.c_long(which),
                           (ctypes.c_uint64 * 2)(value, value), None)

    def soft():
        text = Path(f"/proc/{pid}/limits").read_text(encoding="ascii")
        return dict(re.findall(r"(?m)^(Max [a-z ]+?) {2,}(\S+)", text))

    found, endless = {}, []
    try:
        for which in range(64):
            before = soft()
            if put(which, 4321) == 0:
                after = soft()
                changed = [line for line in after if after[line] != before[line]]
                require(len(changed) == 1 and after[changed[0]] == "4321", f"limit_{which}")
                found[changed[0]] = which
        require(sorted(found) == sorted(RLIMIT_LINES.values()), "limit_lines")
        for value in sorted({(1 << n) + d for n in range(31, 65) for d in (-2, -1, 0)} - {1 << 64}):
            require(put(found[RLIMIT_LINES["RLIMIT_CORE"]], value) == 0, "limit_value")
            if soft()[RLIMIT_LINES["RLIMIT_CORE"]] == "unlimited":
                endless.append(value)
    finally:
        os.close(hold)
        os.waitpid(pid, 0)
    limits = {name: found[line] for name, line in RLIMIT_LINES.items()}
    told = named("prlimit64", r"0, (RLIMIT_\w+), NULL, NULL\)",
                 f"for which in {list(limits.values())}: call({table['prlimit64']}, 0, which, 0, 0)\n")
    require(told == list(limits), "limit_witness")
    # The C library's number for "no limit" is the same 64 bits, with a sign.
    require(len(endless) == 1 and endless[0] - (1 << 64) == resource.RLIM_INFINITY, "limit_none")
    return limits, dict(RLIM_INFINITY=resource.RLIM_INFINITY)


def observe_utime(lib, table, at_fdcwd):
    """utimensat(2) takes two counts of nanoseconds that no time has: one stands for now, one leaves the time alone."""
    old, found = 1_000_000_000, {}
    with tempfile.NamedTemporaryFile() as file:
        path = file.name.encode()
        for count in sorted({(1 << n) + d for n in range(30, 63) for d in range(-2, 3)}):
            os.utime(path, (old, old))
            both = (ctypes.c_long * 4)(5, count, 5, count)
            if lib.syscall(ctypes.c_long(table["utimensat"]), ctypes.c_long(at_fdcwd), path, both, ctypes.c_long(0)) == 0:
                after = os.stat(path)
                name = "UTIME_OMIT" if after.st_mtime == old else "UTIME_NOW"
                require(name not in found and after.st_atime_ns == after.st_mtime_ns, "utime_ambiguous")
                require(name == "UTIME_OMIT" or abs(after.st_mtime - time.time()) < PATIENCE, "utime_now")
                found[name] = count
    require(set(found) == set(UTIME), "utime_missing")
    told = named("utimensat", r'AT_FDCWD, "\.", \[(\w+), \{', "".join(
        f"call({table['utimensat']}, {at_fdcwd}, b'.', (ctypes.c_long * 4)(5, {found[name]}, 5, 6), 0)\n" for name in UTIME))
    require(told == list(UTIME), "utime_witness")
    return {name: found[name] for name in UTIME}


def observe_sync_range(lib, table):
    """No flag of sync_file_range(2) shows from the outside. The call takes three bits, and the trace recorder names them."""
    with tempfile.TemporaryFile() as file:
        bits = [1 << b for b in range(32)
                if lib.syscall(ctypes.c_long(table["sync_file_range"]), ctypes.c_long(file.fileno()), ctypes.c_long(0),
                               ctypes.c_long(0), ctypes.c_long(1 << b)) == 0]
    told = named("sync_file_range", r"-1, 0, 0, (\w+)\)",
                 f"for bit in {bits}: call({table['sync_file_range']}, -1, 0, 0, bit)\n")
    require(sorted(told) == sorted(SYNC_RANGE), "sync_range")
    return {name: bits[told.index(name)] for name in SYNC_RANGE}


def observe_flock(lib, table):
    """flock(2) from two open files: what one holds decides what the other gets."""
    share, alone, at_once, undo = (int(getattr(fcntl, name)) for name in FLOCK)
    with tempfile.NamedTemporaryFile() as first, open(first.name, "rb") as second:
        def ask(file, how):
            done = lib.syscall(ctypes.c_long(table["flock"]), ctypes.c_long(file.fileno()), ctypes.c_long(how))
            return 0 if done == 0 else ctypes.get_errno()

        for file, how, want in ((first, share, 0), (second, share | at_once, 0), (second, alone | at_once, errno.EAGAIN),
                                (first, undo, 0), (second, alone | at_once, 0), (first, share | at_once, errno.EAGAIN),
                                (first, alone | at_once, errno.EAGAIN)):
            require(ask(file, how) == want, "flock_holds")
        begun = time.monotonic()
        threading.Timer(0.3, ask, (second, undo)).start()
        require(ask(first, alone) == 0 and time.monotonic() - begun >= 0.3, "flock_waits")
    told = named("flock", r"-1, ([\w|]+)\)",
                 f"for how in {[share, alone, undo, share | at_once]}: call({table['flock']}, -1, how)\n")
    require(told == ["LOCK_SH", "LOCK_EX", "LOCK_UN", "LOCK_SH|LOCK_NB"], "flock_witness")
    return dict(zip(FLOCK, (share, alone, at_once, undo)))


def observe_record_lock(lib, table):
    """fcntl(2)'s locks. The structure first: which word the trace recorder shows changed, where an answer names the
    holder, and how much of one the call has to be able to read. Then what each command and each kind of lock does."""
    get, put, wait, open_get, open_put, open_wait = commands = [int(getattr(fcntl, name)) for name in RECORD_LOCK]
    share, alone, undo = kinds = [int(getattr(fcntl, name)) for name in LOCK_TYPE]
    tries = [[0] * 32, *([int(at == one) for at in range(32)] for one in range(32))]
    plain, *others = [dict(re.findall(r"(l_\w+)=([^,}]+)", line)) for line in named(
        "fcntl", r"-1, \w+, (\{[^}]*\})", f"for words in {tries}: call({table['fcntl']}, -1, {put}, (ctypes.c_uint16 * 32)(*words))\n")]
    found = {}
    for at, line in enumerate(others):
        for name, value in line.items():
            if value != plain[name]:
                found.setdefault(name.upper(), 2 * at)
    require(set(found) == {"L_TYPE", "L_WHENCE", "L_START", "L_LEN"} and len(set(found.values())) == 4, "lock_words")

    def raw(file, command, at):
        done = lib.syscall(ctypes.c_long(table["fcntl"]), ctypes.c_long(file.fileno()), ctypes.c_long(command), at)
        return 0 if done == 0 else ctypes.get_errno()

    def ask(file, command, kind, start=0, length=0, fill=0):
        """The error or 0, and the structure afterwards."""
        words = bytearray([fill] * 64)
        for name, value, width in (("L_TYPE", kind, 2), ("L_WHENCE", os.SEEK_SET, 2), ("L_START", start, 8), ("L_LEN", length, 8)):
            words[found[name]:found[name] + width] = value.to_bytes(width, "little")
        buffer = (ctypes.c_ubyte * 64)(*words)
        return raw(file, command, buffer), bytes(buffer)

    def told(answer, name, width):
        return int.from_bytes(answer[found[name]:found[name] + width], "little", signed=True)

    with tempfile.NamedTemporaryFile() as first, open(first.name, "r+b") as second:
        near, far = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        pid = os.fork()
        if pid == 0:
            # The other process: it asks what it is told to, and says when it is about to and when it has the answer.
            near.close()
            with open(first.name, "r+b") as mine:
                while request := far.recv(64):
                    far.send(b"now")
                    wrong, _ = ask(mine, *struct.unpack("4q", request))
                    far.send(struct.pack("qd", wrong, time.monotonic()))
            os._exit(0)
        far.close()

        def other(command, kind, start=0, length=0, meanwhile=None):
            """Its error or 0, and whether it had that only after what went on here meanwhile."""
            near.send(struct.pack("4q", command, kind, start, length))
            near.recv(64)
            began = 0.0
            if meanwhile:
                time.sleep(0.3)
                began = time.monotonic()
                meanwhile()
            wrong, done = struct.unpack("qd", near.recv(64))
            return wrong, done >= began

        # Who holds a lock, told by two holders in turn over two fills.
        samples = []
        require(other(put, alone, 5, 7)[0] == 0, "lock_other")
        for fill in SENTINELS:
            wrong, answer = ask(first, get, alone, fill=fill)
            require(wrong == 0 and told(answer, "L_TYPE", 2) == alone and told(answer, "L_START", 8) == 5
                    and told(answer, "L_LEN", 8) == 7, "lock_told")
            samples.append((answer, pid))
        found["L_PID"] = place(samples, 4, "l_pid")
        require(other(put, undo)[0] == 0, "lock_undo")
        # Two processes. What one may hold beside the other tells the kinds apart.
        require(other(put, share)[0] == 0 and ask(first, put, share)[0] == 0, "lock_shared")
        require(ask(first, put, alone)[0] == errno.EAGAIN and told(ask(first, get, alone)[1], "L_TYPE", 2) == share, "lock_refused")
        require(ask(first, put, undo)[0] == 0 and other(put, alone)[0] == 0, "lock_alone")
        require(ask(first, put, share)[0] == errno.EAGAIN and told(ask(first, get, share)[1], "L_TYPE", 2) == alone, "lock_kept_out")
        require(other(put, undo)[0] == 0 and told(ask(first, get, alone)[1], "L_TYPE", 2) == undo, "lock_none")
        require(ask(first, put, alone)[0] == 0, "lock_mine")
        require(other(wait, alone, meanwhile=lambda: ask(first, put, undo)) == (0, True), "lock_waits")
        require(other(put, undo)[0] == 0, "lock_undone")
        # Two openings in one process: a record lock does not mind the other one, a lock of the opening does.
        require(ask(first, put, alone)[0] == ask(second, put, alone)[0] == ask(second, put, undo)[0] == 0, "lock_one_process")
        require(ask(first, open_put, alone)[0] == 0 and ask(second, open_put, alone)[0] == errno.EAGAIN, "lock_two_openings")
        wrong, answer = ask(second, open_get, share)
        require(wrong == 0 and told(answer, "L_TYPE", 2) == alone and told(answer, "L_PID", 4) == -1, "lock_opening_told")
        begun = time.monotonic()
        threading.Timer(0.3, ask, (first, open_put, undo)).start()
        require(ask(second, open_wait, alone)[0] == 0 and time.monotonic() - begun >= 0.3, "lock_opening_waits")
        near.close()
        os.waitpid(pid, 0)
        memory = mmap.mmap(-1, 2 * mmap.PAGESIZE)
        end = ctypes.addressof(ctypes.c_char.from_buffer(memory)) + mmap.PAGESIZE
        require(lib.mprotect(ctypes.c_void_p(end), ctypes.c_size_t(mmap.PAGESIZE), ctypes.c_int(0)) == 0, "lock_guard")
        sizes = [size for size in range(2, 66, 2) if raw(second, get, ctypes.c_long(end - size)) == 0]
        require(sizes and sizes == list(range(sizes[0], 66, 2)), "lock_length")
        found["FLOCK_BYTES"] = sizes[0]
    code = f"for command in {commands}: call({table['fcntl']}, -1, command, (ctypes.c_uint16 * 32)())\n"
    require(named("fcntl", r"-1, (\w+), ", code) == list(RECORD_LOCK), "lock_command_witness")
    at = found["L_TYPE"] // 2
    code = f"for kind in {kinds}: call({table['fcntl']}, -1, {put}, (ctypes.c_uint16 * 32)(*[0] * {at}, kind))\n"
    require(named("fcntl", r"-1, \w+, \{l_type=(\w+)", code) == list(LOCK_TYPE), "lock_kind_witness")
    return dict(zip(RECORD_LOCK, commands)), dict(zip(LOCK_TYPE, kinds)), {name: found[name] for name in LOCK_PLACE}


def observe_close_range(lib, table):
    """close_range(2) from a second thread: one flag closes only that thread's copy, the other closes at the next exec."""
    found = {}
    for bit in (1 << b for b in range(32)):
        fd = os.open("/dev/null", os.O_RDONLY)
        os.set_inheritable(fd, True)
        answer = []
        thread = threading.Thread(target=lambda: answer.append(lib.syscall(
            ctypes.c_long(table["close_range"]), ctypes.c_long(fd), ctypes.c_long(fd), ctypes.c_long(bit))))
        thread.start()
        thread.join()
        after = fcntl.fcntl(fd, fcntl.F_GETFD)
        os.close(fd)
        if answer == [0]:
            name = "CLOSE_RANGE_CLOEXEC" if after == fcntl.FD_CLOEXEC else "CLOSE_RANGE_UNSHARE"
            require(name not in found, "close_range_ambiguous")
            found[name] = bit
    require(set(found) == set(CLOSE_RANGE), "close_range_missing")
    told = named("close_range", r"900, 900, (\w+)\)",
                 f"for bit in {[found[name] for name in CLOSE_RANGE]}: call({table['close_range']}, 900, 900, bit)\n")
    require(told == list(CLOSE_RANGE), "close_range_witness")
    return {name: found[name] for name in CLOSE_RANGE}


def observe_access(lib, table, at_fdcwd):
    """access(2): what the owner of a file is told decides each mode. One flag asks for the effective user instead."""
    def ask(path, mode, flags=0):
        done = lib.syscall(ctypes.c_long(table["faccessat2"]), ctypes.c_long(at_fdcwd), ctypes.c_char_p(path.encode()),
                           ctypes.c_long(mode), ctypes.c_long(flags))
        return 0 if done == 0 else ctypes.get_errno()

    bits = [1 << b for b in range(31)]
    with tempfile.TemporaryDirectory() as folder:
        os.chmod(folder, 0o755)
        files = {name: os.path.join(folder, name) for name in ACCESS_MODE}
        for path, mode in zip(files.values(), (0o400, 0o200, 0o100)):
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
            os.chown(path, NOBODY, NOBODY)
            os.chmod(path, mode)
        mine = os.path.join(folder, "mine")
        os.close(os.open(mine, os.O_WRONLY | os.O_CREAT, 0o600))

        def modes():
            drop_privileges()
            known = [bit for bit in bits if ask(files["R_OK"], bit) != errno.EINVAL]
            require(len(known) == len(ACCESS_MODE), "access_modes")
            allowed = [[bit for bit in known if ask(path, bit) == 0] for path in files.values()]
            require(all(len(one) == 1 for one in allowed), "access_ambiguous")
            return sum(bit << 8 * at for at, (bit,) in enumerate(allowed))

        def effective():
            # The file is root's alone, and only the effective user is root.
            os.setresuid(NOBODY, 0, 0)
            told = [bit for bit in bits if ask(mine, read, bit) == 0]
            require(ask(mine, read) == errno.EACCES and len(told) == 1, "access_effective")
            return told[0]

        packed = isolated(modes)
        read, write, run = (packed >> 8 * at & 0xFF for at in range(len(ACCESS_MODE)))
        as_effective = isolated(effective)
    told = named("faccessat2", r'AT_FDCWD, "\.", (\w+), (\w+)\)',
                 f"for mode in {[read, write, run]}: call({table['faccessat2']}, {at_fdcwd}, b'.', mode, {as_effective})\n")
    require(told == [(name, AT_ACCESS[0]) for name in ACCESS_MODE], "access_witness")
    return dict(zip(ACCESS_MODE, (read, write, run))), {AT_ACCESS[0]: as_effective}


def observe_rename_flags(lib, table, at_fdcwd):
    """renameat2(2) with each flag from one file to another: what both names are afterwards tells the flags apart."""
    found = {}
    for bit in (1 << b for b in range(31)):
        with tempfile.TemporaryDirectory() as folder:
            old, new = (Path(folder, name) for name in ("old", "new"))
            old.write_bytes(b"old")
            new.write_bytes(b"new")
            done = lib.syscall(ctypes.c_long(table["renameat2"]), ctypes.c_long(at_fdcwd), ctypes.c_char_p(bytes(old)),
                               ctypes.c_long(at_fdcwd), ctypes.c_char_p(bytes(new)), ctypes.c_long(bit))
            told = 0 if done == 0 else ctypes.get_errno()
            if told == errno.EINVAL:
                continue
            if told == errno.EEXIST:
                name = "RENAME_NOREPLACE"
                require((old.read_bytes(), new.read_bytes()) == (b"old", b"new"), "rename_changed")
            else:
                require(told == 0 and new.read_bytes() == b"old", "rename_flag")
                left = old.lstat()
                hidden = stat.S_ISCHR(left.st_mode) and left.st_rdev == 0
                require(hidden or old.read_bytes() == b"new", "rename_left")
                name = "RENAME_WHITEOUT" if hidden else "RENAME_EXCHANGE"
            require(name not in found, "rename_ambiguous")
            found[name] = bit
    require(set(found) == set(RENAME_FLAG), "rename_missing")
    told = named("renameat2", r'-1, "old", -1, "new", (\w+)\)',
                 f"for bit in {[found[name] for name in RENAME_FLAG]}: call({table['renameat2']}, -1, b'old', -1, b'new', bit)\n")
    require(told == list(RENAME_FLAG), "rename_witness")
    return {name: found[name] for name in RENAME_FLAG}


def observe_resolve(lib, table, at_fdcwd):
    """What openat2(2) says to four paths tells its flags apart: a link, the parent, a link of /proc and a file to make."""
    found = {}
    with tempfile.TemporaryDirectory() as folder:
        inner = os.path.join(folder, "in")
        os.mkdir(inner)
        Path(inner, "file").write_bytes(b"x")
        os.symlink("file", os.path.join(inner, "link"))
        base = os.open(inner, os.O_RDONLY | os.O_DIRECTORY)
        file = os.open(os.path.join(inner, "file"), os.O_RDONLY)
        proc = os.open("/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY)
        paths = ((base, "link", os.O_RDONLY), (base, "..", os.O_RDONLY), (proc, str(file), os.O_RDONLY),
                 (base, "file", os.O_RDONLY | os.O_CREAT))

        def ask(where, path, flags, resolve):
            how = (ctypes.c_uint64 * 3)(flags, 0, resolve)
            fd = lib.syscall(ctypes.c_long(table["openat2"]), ctypes.c_long(where), path.encode(), how, ctypes.c_long(24))
            if fd < 0:
                return errno.errorcode[ctypes.get_errno()]
            same = os.path.samestat(os.fstat(fd), os.fstat(base))
            os.close(fd)
            return "itself" if same else "other"

        require([ask(*path, 0) for path in paths] == ["other"] * 4, "resolve_plain")
        for bit in (1 << b for b in range(64)):
            if ask(base, ".", os.O_RDONLY, bit) == "EINVAL":
                continue
            link, parent, magic, make = (ask(*path, bit) for path in paths)
            name = ("RESOLVE_CACHED" if make == "EAGAIN" else "RESOLVE_BENEATH" if parent == "EXDEV"
                    else "RESOLVE_IN_ROOT" if parent == "itself" else "RESOLVE_NO_SYMLINKS" if link == "ELOOP"
                    else "RESOLVE_NO_MAGICLINKS" if magic == "ELOOP" else "RESOLVE_NO_XDEV" if magic == "EXDEV" else None)
            require(name and name not in found, f"resolve_{bit:#x}")
            found[name] = bit
        for fd in (base, file, proc):
            os.close(fd)
    require(set(found) == set(RESOLVE), "resolve_missing")
    told = named("openat2", r'AT_FDCWD, "\.", \{flags=[\w|]+, resolve=(\w+)\}', "".join(
        f"call({table['openat2']}, {at_fdcwd}, b'.', (ctypes.c_uint64 * 3)(0, 0, {found[name]}), 24)\n" for name in RESOLVE))
    require(told == list(RESOLVE), "resolve_witness")
    return {name: found[name] for name in RESOLVE}


def observe_statx(lib, table, at_fdcwd):
    """statx(2): the trace recorder names each flag and the set of fields that every stat has. The answer holds that set."""
    answer = (ctypes.c_uint32 * 64)()

    def ask(flags, mask):
        return lib.syscall(ctypes.c_long(table["statx"]), ctypes.c_long(at_fdcwd), b".", ctypes.c_long(flags),
                           ctypes.c_long(mask), answer)

    flags = [1 << b for b in range(32) if ask(1 << b, 0) == 0]
    told = named("statx", r'AT_FDCWD, "\.", (?:AT_STATX_SYNC_AS_STAT\|)?(\w+), 0,', f"for bit in {flags}: "
                 f"call({table['statx']}, {at_fdcwd}, b'.', bit, 0, (ctypes.c_uint32 * 64)())\n")
    taken = dict(zip(told, flags))
    require(len(told) == len(flags) == len(taken), "statx_flags")
    require(all(name in taken for name in (*AT_STATX, "AT_NO_AUTOMOUNT")), "statx_flag_names")
    require(ask(sum(taken[name] for name in AT_STATX), 0) == -1 and ctypes.get_errno() == errno.EINVAL, "statx_two_syncs")
    masks = [(1 << n) - 1 for n in range(1, 31)]
    told = named("statx", r'AT_FDCWD, "\.", AT_STATX_SYNC_AS_STAT, ([\w|]+), \{', f"for mask in {masks}: "
                 f"call({table['statx']}, {at_fdcwd}, b'.', 0, mask, (ctypes.c_uint32 * 64)())\n")
    require(len(told) == len(masks) and told.count("STATX_BASIC_STATS") == 1, "statx_basic_witness")
    basic = masks[told.index("STATX_BASIC_STATS")]
    require(ask(0, basic) == 0 and answer[0] & basic == basic, "statx_basic")
    # The time of birth comes only when it is asked for, the number of the mount always.
    bits = [1 << b for b in range(31)]
    told = named("statx", r'AT_FDCWD, "\.", AT_STATX_SYNC_AS_STAT, (\w+)[^,]*, \{', f"for mask in {bits}: "
                 f"call({table['statx']}, {at_fdcwd}, b'.', 0, mask, (ctypes.c_uint32 * 64)())\n")
    single = dict(zip(told, bits))
    require(len(told) == len(bits), "statx_bits")
    birth, mount = single["STATX_BTIME"], single["STATX_MNT_ID"]
    require(ask(0, basic) == 0 and answer[0] == basic | mount, "statx_mount")
    require(ask(0, basic | birth) == 0 and answer[0] == basic | mount | birth, "statx_birth")
    # One bit is refused, whatever the kernel knows of the others. The trace recorder has no name for it and shows the refusal.
    flags = [1 << b for b in range(32)]
    refused = [bit for bit in flags if ask(0, bit) == -1 and ctypes.get_errno() == errno.EINVAL]
    told = named("statx", r'AT_FDCWD, "\.", AT_STATX_SYNC_AS_STAT, (0x\w+)[^,]*, 0x\w+\) += -1 EINVAL', "for bit in range(32): "
                 f"call({table['statx']}, {at_fdcwd}, b'.', 0, 1 << bit, (ctypes.c_uint32 * 64)())\n")
    require(len(refused) == 1 and [int(mask, 16) for mask in told] == refused, "statx_reserved")
    return ({name: taken[name] for name in AT_STATX},
            dict(STATX_BASIC_STATS=basic, STATX_BTIME=birth, STATX_MNT_ID=mount, STATX_RESERVED=refused[0]), taken["AT_NO_AUTOMOUNT"])


def observe_getrandom(lib, table):
    """getrandom(2) takes three flags, asked for no bytes at all. The trace recorder names them. Two of them exclude each other."""
    def ask(flags):
        return lib.syscall(ctypes.c_long(table["getrandom"]), ctypes.create_string_buffer(8), ctypes.c_long(0), ctypes.c_long(flags))

    flags = [1 << b for b in range(32)]
    bits = [bit for bit in flags if ask(bit) == 0]
    told = named("getrandom", r'[^,]+, 0, (\w+)\)', f"for bit in {bits}: call({table['getrandom']}, b'', 0, bit)\n")
    found = dict(zip(told, bits))
    require(len(told) == len(bits) and set(found) == set(GRND), "getrandom_flags")
    require([bit for bit in bits if ask(bit | found["GRND_RANDOM"]) == -1] == [found["GRND_INSECURE"]], "getrandom_pair")
    return {name: found[name] for name in GRND}


def observe_memfd(lib, table):
    """memfd_create(2)'s flags, and the seals that fcntl(2) puts on such a file: by name, and by what each one does."""
    def ask(call, *args):
        done = lib.syscall(ctypes.c_long(table[call]),
                           *(arg if isinstance(arg, bytes) else ctypes.c_long(arg) for arg in args))
        return done if done >= 0 else -ctypes.get_errno()

    def refused(step, *args):
        try:
            step(*args)
        except OSError as error:
            return error.errno
        return 0

    bits = [1 << b for b in range(32)]
    told = named("memfd_create", r'"probe", (.+?)\)\s+=', f"for bit in {bits}: call({table['memfd_create']}, b'probe', bit)\n")
    flags = {name: bit for bit, name in zip(bits, told, strict=True) if name in MEMFD_FLAG}
    scan = range(1024, 1056)
    told = named("fcntl", r"-1, (\w+)", f"for command in {list(scan)}: call({table['fcntl']}, -1, command, 0)\n")
    commands = {name: number for number, name in zip(scan, told, strict=True) if name in SEALS}
    require(set(flags) == set(MEMFD_FLAG) and set(commands) == set(SEALS), "memfd_names")
    told = named("fcntl", r"-1, F_ADD_SEALS, (.+?)\)\s+=",
                 f"for bit in {bits}: call({table['fcntl']}, -1, {commands['F_ADD_SEALS']}, bit)\n")
    seals = {name: bit for bit, name in zip(bits, told, strict=True) if name in SEAL}
    require(set(seals) == set(SEAL), "seal_names")
    for library, values in ((os, flags), (fcntl, commands), (fcntl, seals)):
        for name, value in values.items():
            require(getattr(library, name, value) == value, f"memfd_witness_{name}")

    # One bit says each: gone in a new program, open to seals, of large pages, not to be run. The last one says what holds
    # without it, and shows by the only pair that is refused.
    def made(flag):
        fd = ask("memfd_create", b"probe", flag)
        require(fd >= 0, "memfd_made")
        seen = (inherits(fd), ask("fcntl", fd, commands["F_GET_SEALS"], 0), os.fstatvfs(fd).f_bsize > mmap.PAGESIZE,
                bool(os.fstat(fd).st_mode & 0o111))
        os.close(fd)
        return seen

    closed, runs = seals["F_SEAL_SEAL"], seals["F_SEAL_EXEC"]
    require({name: made(bit) for name, bit in flags.items()} == {
        "MFD_CLOEXEC": (False, closed, False, True), "MFD_ALLOW_SEALING": (True, 0, False, True),
        "MFD_HUGETLB": (True, closed, True, True), "MFD_NOEXEC_SEAL": (True, runs, False, False),
        "MFD_EXEC": (True, closed, False, True)}, "memfd_flags")
    require(all(ask("memfd_create", b"probe", bit) == -errno.EINVAL for bit in bits if bit not in flags.values()),
            "memfd_unknown_flag")
    pairs = {}
    for one, other in ((a, b) for a in MEMFD_FLAG for b in MEMFD_FLAG if a < b):
        pairs[one, other] = ask("memfd_create", b"probe", flags[one] | flags[other])
        if pairs[one, other] >= 0:
            os.close(pairs[one, other])
    require([pair for pair, answer in pairs.items() if answer == -errno.EINVAL] == [("MFD_EXEC", "MFD_NOEXEC_SEAL")],
            "memfd_pair")

    # A seal stops one thing alone, and the two that stop writes differ in what they say to a map that can write.
    def sealed(seal):
        fd = ask("memfd_create", b"probe", flags["MFD_ALLOW_SEALING"])
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, mmap.PAGESIZE)
        with mmap.mmap(fd, mmap.PAGESIZE):
            mapped = ask("fcntl", fd, commands["F_ADD_SEALS"], seal)
        first = ask("fcntl", fd, commands["F_ADD_SEALS"], seal)
        told = ask("fcntl", fd, commands["F_GET_SEALS"], 0)
        seen = (-mapped, -ask("fcntl", fd, commands["F_ADD_SEALS"], seal), refused(os.ftruncate, fd, 1),
                refused(os.ftruncate, fd, 2 * mmap.PAGESIZE), refused(os.pwrite, fd, b"x", 0), refused(os.fchmod, fd, 0o700))
        os.close(fd)
        require(told == seal and first in (0, -errno.EPERM), "seal_told")
        return seen

    no, busy = errno.EPERM, errno.EBUSY
    require({name: sealed(bit) for name, bit in seals.items()} == {
        "F_SEAL_SEAL": (0, no, 0, 0, 0, 0), "F_SEAL_SHRINK": (0, 0, no, 0, 0, 0), "F_SEAL_GROW": (0, 0, 0, no, 0, 0),
        "F_SEAL_WRITE": (busy, 0, 0, 0, no, 0), "F_SEAL_FUTURE_WRITE": (0, 0, 0, 0, no, 0),
        "F_SEAL_EXEC": (0, 0, 0, 0, 0, no)}, "seal_effects")
    fd = ask("memfd_create", b"probe", flags["MFD_ALLOW_SEALING"])
    require(all(ask("fcntl", fd, commands["F_ADD_SEALS"], bit) == -errno.EINVAL for bit in bits if bit not in seals.values()),
            "seal_unknown")
    os.close(fd)
    return ({name: flags[name] for name in MEMFD_FLAG}, {name: commands[name] for name in SEALS},
            {name: seals[name] for name in SEAL})


def observe_capability(lib, table):
    """The versions of capget(2) read like dates, and the call takes three of all dates. An unknown one gets the newest."""
    found, data = [], (ctypes.c_uint32 * 6)()
    for day in (f"{y}{m:02}{d:02}" for y in range(1990, 2030) for m in range(1, 13) for d in range(1, 32)):
        head = (ctypes.c_uint32 * 2)(int(day, 16), 0)
        if lib.syscall(ctypes.c_long(table["capget"]), head, data) == 0:
            found.append(int(day, 16))
    head = (ctypes.c_uint32 * 2)(0, 0)
    require(lib.syscall(ctypes.c_long(table["capget"]), head, None) == 0 and [head[0]] == found[-1:], "capability_newest")
    told = named("capget", r"\{version=(\w+), pid=0\}", f"for version in {found}: "
                 f"call({table['capget']}, (ctypes.c_uint32 * 2)(version, 0), (ctypes.c_uint32 * 6)())\n")
    require(told == list(CAPABILITY), "capability_witness")
    return dict(zip(CAPABILITY, found))


def observe_file_type():
    """The bits of st_mode above the permissions, for one file of each kind (inode(7)), and all of them together."""
    with tempfile.TemporaryDirectory() as folder:
        at = {name: os.path.join(folder, name) for name in FILE_TYPE}
        Path(at["S_IFREG"]).write_bytes(b"")
        os.mkdir(at["S_IFDIR"])
        os.symlink("nowhere", at["S_IFLNK"])
        os.mkfifo(at["S_IFIFO"])
        os.mknod(at["S_IFCHR"], stat.S_IFCHR | 0o600, os.stat("/dev/null").st_rdev)
        os.mknod(at["S_IFBLK"], stat.S_IFBLK | 0o600, os.makedev(7, 0))
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(at["S_IFSOCK"])
        found = {name: os.lstat(path).st_mode & ~0o7777 for name, path in at.items()}
        _, trace = strace_run("?newfstatat,?lstat", "import os\n" + "".join(f"os.lstat({path!r})\n" for path in at.values()))
    told = [re.search(r"st_mode=(\w+)", line)[1] for line in trace.splitlines() if folder in line]
    require(told == list(FILE_TYPE) and len(set(found.values())) == len(found), "file_type_witness")
    whole = 0
    for value in found.values():
        whole |= value
    require(whole == stat.S_IFMT(0xFFFF), "file_type_mask")
    return found, dict(S_IFMT=whole)


def observe_fs_magic(lib, table):
    """The number that statfs(2) gives for the file system of a path."""
    found = {}
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["/bin/busybox", "mount", "-t", "tmpfs", "tmpfs", folder], check=True)
        try:
            for name, path in zip(FS_MAGIC[:3], ("/proc", "/sys", folder)):
                answer = (ctypes.c_uint64 * 32)()
                require(lib.syscall(ctypes.c_long(table["statfs"]), path.encode(), answer) == 0, "fs_magic")
                found[name] = answer[0]
            told = named("statfs", r'"[^"]+", \{f_type=(\w+)', f"for path in {[b'/proc', b'/sys', folder.encode()]}: "
                         f"call({table['statfs']}, path, (ctypes.c_uint64 * 32)())\n")
        finally:
            subprocess.run(["/bin/busybox", "umount", folder], check=True)
    require(told == list(FS_MAGIC[:3]), "fs_magic_witness")
    pipe, link, waits = os.pipe(), socket.socket(), select.epoll()
    for name, fd in zip(FS_MAGIC[3:], (pipe[0], link.fileno(), waits.fileno())):
        answer = (ctypes.c_uint64 * 32)()
        require(lib.syscall(ctypes.c_long(table["fstatfs"]), ctypes.c_long(fd), answer) == 0, "fs_magic_fd")
        found[name] = answer[0]
    for fd in pipe:
        os.close(fd)
    link.close()
    waits.close()
    told = named("fstatfs", r"\d+, \{f_type=(\w+)", "import select, socket\nlink, waits = socket.socket(), select.epoll()\n"
                 f"for fd in (os.pipe()[0], link.fileno(), waits.fileno()): call({table['fstatfs']}, fd, (ctypes.c_uint64 * 32)())\n")
    require(told == list(FS_MAGIC[3:]), "fs_magic_fd_witness")
    return found


def observe():
    isa = os.uname().machine
    if (sys.platform != "linux" or isa not in ARCHES or sys.maxsize != 2**63 - 1 or os.geteuid() != 0
            or not shutil.which("strace", path=os.defpath) or not os.path.exists("/bin/busybox")
            or not SCANNER.is_file() or not hasattr(os, "pidfd_open")):
        raise OSError("unsupported observer")
    try:
        for fd in os.openpty():
            os.close(fd)
    except OSError as error:
        raise OSError("no pseudo-terminal") from error
    lib = libc()
    table = scan_syscall_table(lib)
    errnos = observe_errno(lib)
    requests, exit_numbers = observe_traced()
    confirm_ioctl(requests, errnos["ENOTTY"])
    require(table.get("exit") == exit_numbers["exit"] and table.get("exit_group") == exit_numbers["exit_group"],
            "exit_scan_mismatch")
    requests |= observe_ioctl_any(lib, table, errnos["ENOTTY"])
    dirfd_vals, at_vals = observe_dirfd_and_at(lib, table, errnos)
    at_statx_vals, statx_vals, at_vals["AT_NO_AUTOMOUNT"] = observe_statx(lib, table, dirfd_vals["AT_FDCWD"])
    require(len(set(at_vals.values())) == len(AT), "at_distinct")
    syscalls = confirm_syscalls(lib, table, isa, errnos, dirfd_vals["AT_FDCWD"])
    af_vals, sock_vals = observe_socket_constants(lib, table, errnos)
    sockopt_level_vals, sockopt_vals, tcpopt_vals = observe_socket_options(lib, table, errnos, sock_vals)
    open_vals, open_whole_vals = observe_open(lib, errnos)
    epoll_vals = observe_epoll_ctl(lib, table, errnos)
    epoll_flag_vals = observe_epoll_flag(lib, table, epoll_vals, errnos)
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
    map_more, map_whole_vals = observe_map_kinds(lib, table, map_vals["MAP_FIXED"])
    futex_vals, futex_flag_vals = observe_futex(lib, table)
    fs_magic_vals = observe_fs_magic(lib, table)
    st_flag_vals, statfs_vals = observe_statfs_places(lib, table, fs_magic_vals)
    stat_vals, stx_vals = observe_stat_places(lib, table, dirfd_vals["AT_FDCWD"], statx_vals)
    rlimit_vals, rlim_vals = observe_limits(lib, table)
    file_type_vals, file_type_mask_vals = observe_file_type()
    record_lock_vals, lock_type_vals, lock_place_vals = observe_record_lock(lib, table)
    access_mode_vals, at_access_vals = observe_access(lib, table, dirfd_vals["AT_FDCWD"])
    rusage_vals, who_vals, tms_vals = observe_rusage(lib, table)
    memfd_flag_vals, seals_vals, seal_vals = observe_memfd(lib, table)
    return dict(
        source=f"probe:constants-v1-{isa}",
        isa=isa,
        embedding="Hosted",
        observer_sha256=hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest(),
        scanner_sha256=hashlib.sha256(SCANNER.read_bytes()).hexdigest(),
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
        shutdown=observe_shutdown(lib, table, errnos),
        sockopt_level=sockopt_level_vals,
        sockopt=sockopt_vals,
        tcpopt=tcpopt_vals,
        epoll=epoll_vals,
        epoll_flag=epoll_flag_vals,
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
        wait=wait_vals | observe_wait_kinds(lib, table),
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
        msg=msg_vals | observe_receive_flags(table),
        itimer=itimer_vals,
        arch_prctl=arch_prctl_vals,
        prot=prot_vals,
        map=map_vals | map_more,
        at_statx=at_statx_vals,
        statx=statx_vals,
        rlimit=rlimit_vals,
        rlim=rlim_vals,
        utime=observe_utime(lib, table, dirfd_vals["AT_FDCWD"]),
        sync_range=observe_sync_range(lib, table),
        flock=observe_flock(lib, table),
        record_lock=record_lock_vals,
        lock_type=lock_type_vals,
        lock_place=lock_place_vals,
        close_range=observe_close_range(lib, table),
        memfd_flag=memfd_flag_vals,
        seals=seals_vals,
        seal=seal_vals,
        resolve=observe_resolve(lib, table, dirfd_vals["AT_FDCWD"]),
        capability=observe_capability(lib, table),
        file_type=file_type_vals,
        file_type_mask=file_type_mask_vals,
        fs_magic=fs_magic_vals,
        map_whole=map_whole_vals,
        advice=observe_advice(lib, table),
        futex=futex_vals,
        futex_flag=futex_flag_vals,
        st_flag=st_flag_vals,
        stx=stx_vals,
        statfs=statfs_vals,
        rusage=rusage_vals,
        rusage_who=who_vals,
        tms=tms_vals,
        msghdr=observe_message_header(lib, table),
        access_mode=access_mode_vals,
        at_access=at_access_vals,
        rename_flag=observe_rename_flags(lib, table, dirfd_vals["AT_FDCWD"]),
        stat=stat_vals,
        grnd=observe_getrandom(lib, table),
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
