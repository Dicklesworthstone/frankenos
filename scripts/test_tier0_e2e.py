"""GFT.03 G1 (`fos-pi7oj`): count the frozen Tier 0 list in the guest, call by call.

The Tier 0 rows of `registries/linux_abi.toml` are the denominator. Each has a probe below. All probes
of an architecture make one static ELF file: a small loop that makes the calls of a table in order, keeps
each result in the table, and at the end writes the table and every buffer to a file. The same bytes run
on stock Linux and in the FrankenOS guest, each time on the same ext4 volume. So the expected answers are
a recorded Linux run, never a guess, and a changed or missing probe no longer fits the record.

A row passes if each result and each buffer of its probe is what Linux gave. The rules in the probe name
what may differ (a process number, a time, an inode number) and what still has to hold for it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import uuid
from collections import Counter
from collections.abc import Callable, Collection
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
ARCHES = ("x86_64", "aarch64")
# SHA-256 of the sorted names, separated by LF. A same-size substitution
# in target_tier must also require review of the denominator.
TIER0_NAMES = {
    "x86_64": "c48d91244597a3174c6c9d4bfe1e2f7c3121ecbf76b86f6f63d163e62bec82bb",
    "aarch64": "12d813f016b26a9a0030469c0e2bb5300b6d8ca78eb2bac4a46fa3976d325b45",
}
PROGRAM_PATH = "bin/tier0"
WORK, OUTPUT = "/data/t0", "/data/t0.out"
DONE = b"t0 done\n"
# The official busybox:1.37.0-musl image. Materialize only the pinned executable
# as data for the signed guest. Its host filename and executable bits grant nothing.
BUSYBOX = {
    "x86_64": (1214736, "a8f8e4d190ee9a769d8e9487c3fd4b7031c7f3c3163bd20ab8a86d309c0a28eb"),
    "aarch64": (1313000, "4153c38e5fae82970d47f082bd2de92cc52339220a601290b415de70e3990db0"),
}
BUSYBOX_PATH = "bin/busybox"
BUSYBOX_ARGS = ("sh", "-ec", "cd /data;b=bin/busybox;p=/dev/shm/rows;"
                "printf 'pear\\nlime\\npear\\n'|$b sort|$b uniq -c >$p;"
                "$b tr a-z A-Z <$p >t0.out;$b stat -c %s $p >>t0.out;$b cat t0.out;echo t0 done")
# Single-vCPU TCG advances the guest clock by four nanoseconds per
# instruction. A host scheduling pause must not spend the child's timer.
CHILD_CLOCK = "shift=2"
REFERENCE = "registries/linux_tier0.json"
# These end the caller, or cannot return anything but an error.
NEVER_WORK = {"exit", "exit_group", "execve", "ioctl", "restart_syscall", "rt_sigreturn", "getppid"}

CODE_AT, DATA_AT, TABLE_AT = 0x400000, 0x40F000, 0x410000
# The signal handler counts here. Another one sets the first `stack_t` as the other stack, and leaves
# behind the one before and the answer. The page before the table holds nothing else.
COUNT_AT = TABLE_AT - 8
SETS_AT, SEEN_AT = TABLE_AT - 256, TABLE_AT - 224
RECORD = 80  # the call's number, six arguments, the result, which arguments to load, where a 0 goes on
RESULT, LOADS, ON_ZERO = 56, 64, 72

# The loop, as `llvm-mc` made it from the assembly in the comments. It uses no stack.
CODE = {
    "x86_64": bytes.fromhex(
        "48833c2401" "7777"              # cmp qword [rsp], 1 ; ja execed: with an argument, only exit 7
        "bb00004100"                     # mov ebx, 0x410000
        "8b6b40"                         # next: mov ebp, [rbx+64]
        "488b7b08" "40f6c501" "7403" "488b3f"   # rdi = argument 0; bit 0 set: load it from there
        "488b7310" "40f6c502" "7403" "488b36"   # rsi
        "488b5318" "40f6c504" "7403" "488b12"   # rdx
        "4c8b5320" "40f6c508" "7403" "4d8b12"   # r10
        "4c8b4328" "40f6c510" "7403" "4d8b00"   # r8
        "4c8b4b30" "40f6c520" "7403" "4d8b09"   # r9
        "8b03" "0f05"                    # mov eax, [rbx] ; syscall
        "488b5348" "4885d2" "740a"       # rdx = [rbx+72]; none: keep
        "4885c0" "7505"                  # the result is not 0: keep
        "4889d3" "eb98"                  # rbx = rdx ; jmp next
        "48894338" "4883c350" "eb8e"     # keep: [rbx+56] = rax ; rbx += 80 ; jmp next
        "bf07000000" "b8e7000000" "0f05"  # execed: exit_group(7)
        "830425f8ff400001" "c3"          # handler: add dword [0x40fff8], 1 ; ret
        "b80f000000" "0f05"              # restorer: rt_sigreturn
        "bf00ff4000" "be20ff4000"        # stacks: edi = 0x40ff00 ; esi = 0x40ff20
        "b883000000" "0f05"              # sigaltstack
        "4889042538ff4000" "c3"),        # mov [0x40ff38], rax ; ret
    "aarch64": struct.pack(
        "<49I",
        0xF94003E0, 0xF100041F, 0x54000388, 0xD2A00833,  # ldr x0, [sp] ; cmp x0, #1 ; b.hi execed ; x19 = table
        0xF9402274, 0xA9408660, 0xA9418E62, 0xA9429664,  # next: ldr x20, [x19, #64] ; ldp x0..x5
        0x36000054, 0xF9400000, 0x36080054, 0xF9400021,  # tbz x20, #0, +8 ; ldr x0, [x0] ; and so on
        0x36100054, 0xF9400042, 0x36180054, 0xF9400063,
        0x36200054, 0xF9400084, 0x36280054, 0xF94000A5,
        0xF9400268, 0xD4000001, 0xF9402669, 0xB4000089,  # ldr x8, [x19] ; svc ; ldr x9, [x19, #72] ; cbz x9, keep
        0xB5000060, 0xAA0903F3, 0x17FFFFEA,              # cbnz x0, keep ; mov x19, x9 ; b next
        0xF9001E60, 0x91014273, 0x17FFFFE7,              # keep: str x0, [x19, #56] ; add x19, x19, #80 ; b next
        0xD28000E0, 0xD2800BC8, 0xD4000001,              # execed: exit_group(7)
        0xD2A00829, 0xB85F812A, 0x1100054A, 0xB81F812A, 0xD65F03C0,  # handler: count one ; ret
        0xD2801168, 0xD4000001,                          # restorer: rt_sigreturn
        0xD2A00801, 0xF29FE401, 0xD1008020,              # stacks: x1 = 0x40ff20 ; x0 = x1 - 32
        0xD2801088, 0xD4000001,                          # sigaltstack
        0xD2A00801, 0xF29FE701, 0xF9000020, 0xD65F03C0),  # x1 = 0x40ff38 ; str x0, [x1] ; ret
}
# The program starts in its first page and goes to the loop in the second, so that it can take away the
# one without the other.
ENTRY, LOOP = 0xF0, 0x1000
START = {"x86_64": bytes.fromhex("e90b0f0000"), "aarch64": struct.pack("<I", 0x140003C4)}  # jmp LOOP ; b LOOP
HANDLER = {"x86_64": 0x8A, "aarch64": 0x84}
RESTORER = {"x86_64": 0x93, "aarch64": 0x98}
STACKS = {"x86_64": 0x9A, "aarch64": 0xA0}

# What the registry has no row for. The recorder checks each on stock Linux: against the module that
# Python has for it, or against the name that strace prints for the value.
EXTRA = {
    "SIGUSR1": (10, "signal"),
}


class Rec:
    """One call of the table. As an argument of another call it stands for its result."""

    def __init__(self, number: int, name: str, args: tuple[Any, ...], rule: Any):
        self.number, self.name, self.args, self.rule = number, name, args, rule
        self.on_zero: list[Rec] | None = None
        self.at = 0


class Blob:
    """Bytes in the data segment, zero where not given. `rules` says what may differ from Linux:
    (offset, length, "any" | "set" | Rec), the last for a number that is that call's result."""

    def __init__(self, parts: tuple[Any, ...], size: int, rules: tuple[tuple[int, int, Any], ...] | None):
        self.parts, self.size, self.rules, self.at = parts, size, rules, 0


class At(NamedTuple):
    """An address: in a blob, or that of a call's result. With `load`, the 8 bytes there."""
    target: Blob | Rec
    offset: int = 0
    load: bool = False


class Table:
    def __init__(self, arch: str, registry: dict[str, Any]):
        self.arch, self.x86 = arch, arch == "x86_64"
        self.numbers = {row["name"]: row[f"{arch}_nr"] for row in registry["syscalls"] if f"{arch}_nr" in row}
        self.values = {row["name"]: row[f"{arch}_value"] for row in registry["flags"] if f"{arch}_value" in row}
        self.values.update((name, value) for name, (value, _) in EXTRA.items())
        self.main: list[Rec] = []
        self.into = self.main
        self.children: list[list[Rec]] = []
        self.blobs: list[Blob] = []
        self.rows: dict[str, tuple[list[Rec], list[Blob]]] = {}
        self.row: tuple[list[Rec], list[Blob]] = ([], [])

    def __getattr__(self, name: str) -> int:
        try:
            return self.values[name]
        except KeyError:
            raise AttributeError(name) from None

    def call(self, name: str, *args: Any, rule: Any = "same") -> Rec:
        """`rule` is "same" as Linux, "any", "set" for a number above 0, or the call whose result it is."""
        rec = Rec(self.numbers[name], name, args, rule)
        if self.into is self.main:
            self.row[0].append(rec)
        self.into.append(rec)
        return rec

    def data(self, *parts: Any, size: int = 0) -> At:
        """Constant bytes and addresses. No probe's result."""
        blob = Blob(parts, max(size, sum(len(p) if isinstance(p, bytes) else 8 for p in parts)), None)
        self.blobs.append(blob)
        return At(blob)

    def text(self, value: str) -> At:
        return self.data(value.encode("ascii") + b"\0")

    def out(self, size: int, *rules: tuple[int, int, Any], fill: bytes = b"") -> At:
        """A buffer that has to come out as on Linux, but for the rules."""
        blob = Blob((fill,) if fill else (), size, rules)
        self.blobs.append(blob)
        self.row[1].append(blob)
        return At(blob)

    def spare(self, size: int) -> At:
        return self.data(size=size)

    # What several probes need.
    def file(self, name: str, content: bytes = b"") -> Rec:
        fd = self.call("openat", self.AT_FDCWD, self.text(name), self.O_RDWR | self.O_CREAT | self.O_TRUNC, 0o644)
        if content:
            self.call("write", fd, self.data(content), len(content))
        return fd

    def close(self, *files: Any) -> None:
        for file in files:
            self.call("close", file)

    def pipe(self) -> tuple[At, At]:
        """Its ends, as arguments. A pipe number takes 4 bytes, so each is loaded from its own copy."""
        ends = self.out(8)
        self.call("pipe2", ends, self.O_NONBLOCK)
        return self.halves(ends)

    def halves(self, pair: At) -> tuple[At, At]:
        """Loading 8 bytes at the first number would take the second too. The call takes an `int`, and
        both kernels ignore the upper half of its register, so the first needs nothing more."""
        return At(pair.target, 0, True), At(pair.target, 4, True)

    def show(self, end: tuple[At, At], source: Any, size: int, *rules: tuple[int, int, Any]) -> None:
        """Copy the program's own memory at `source` into a buffer that is compared, through a pipe."""
        self.call("write", end[1], source, size)
        self.call("read", end[0], self.out(size, *rules), size)

    def child(self, body: Callable[[], Any], call: str = "clone", *args: Any) -> Rec:
        """Start a process that makes the calls of `body` and ends."""
        rec = self.call(call, *(args or ((self.SIGCHLD, 0, 0, 0, 0) if call == "clone" else ())), rule="set")
        outer, self.into = self.into, []
        rec.on_zero = self.into
        self.children.append(self.into)
        body()
        self.call("exit_group", 0)
        self.into = outer
        return rec

    def reap(self, child: Rec) -> None:
        self.call("wait4", child, self.out(4), 0, 0, rule=child)

    def stat(self, *more: tuple[int, int, Any], times: str = "any") -> At:
        """A `struct stat`: any device and inode number, and any change time."""
        rules = [(0, 16, "any"), (104, 16, "any"), *more]
        if times == "any":
            rules.append((72, 32, "any"))
        return self.out(144 if self.x86 else 128, *rules)


PROBES: dict[str, Callable[[Table], Any]] = {}


def probe(*names: str) -> Callable[[Callable[[Table], Any]], Callable[[Table], Any]]:
    """One row for each name: a Tier 0 call, or `call:variant`, or a path of Appendix B."""
    def add(make: Callable[..., Any]) -> Callable[..., Any]:
        for name in names:
            if name in PROBES:
                raise ValueError(f"two probes for {name}")
            PROBES[name] = make if len(names) == 1 else (lambda t, name=name: make(t, name))
        return make
    return add


# Identity and exit.
@probe("getpid")
def _(t: Table) -> None:
    pid = t.call("getpid", rule="set")
    t.call("getpid", rule=pid)


@probe("getppid")
def _(t: Table) -> None:
    pid, pipe = t.call("getpid", rule="set"), t.pipe()

    def body() -> None:
        t.call("write", pipe[1], At(t.call("getppid"), RESULT), 8)
    t.reap(t.child(body))
    t.call("read", pipe[0], t.out(8, (0, 8, pid)), 8)
    t.close(*pipe)


@probe("gettid", "set_tid_address")
def _(t: Table, name: str) -> None:
    pid = t.call("getpid", rule="set")
    t.call(name, *((t.spare(8),) if name == "set_tid_address" else ()), rule=pid)


@probe("uname")
def _(t: Table) -> None:
    t.call("uname", t.out(390, (65, 195, "any")))
    t.call("uname", 0)


@probe("exit", "exit_group")
def _(t: Table, name: str) -> None:
    t.reap(t.child(lambda: t.call(name, 5)))


# Credentials: one unprivileged user without other groups or capabilities.
@probe("getuid", "getgid", "geteuid", "getegid")
def _(t: Table, name: str) -> None:
    t.call(name)


@probe("getgroups")
def _(t: Table) -> None:
    t.call("getgroups", 0, 0)
    t.call("getgroups", -1, 0)


@probe("getresuid", "getresgid")
def _(t: Table, name: str) -> None:
    t.call(name, t.out(4), t.out(4), t.out(4))
    t.call(name, 0, 0, 0)


@probe("capget")
def _(t: Table) -> None:
    t.call("capget", t.data(struct.pack("<II", t._LINUX_CAPABILITY_VERSION_3, 0)), t.out(24, fill=b"\xff" * 24))
    t.call("capget", t.out(8, fill=bytes(8)), 0)


# Paths and metadata.
@probe("getcwd")
def _(t: Table) -> None:
    t.call("getcwd", t.out(64), 64)
    t.call("getcwd", t.out(8), 3)


@probe("chdir")
def _(t: Table) -> None:
    t.call("mkdirat", t.AT_FDCWD, t.text("chdir.d"), 0o755)
    t.call("chdir", t.text("chdir.d"))
    t.call("getcwd", t.out(64), 64)
    t.call("chdir", t.text(".."))
    t.call("chdir", t.text("chdir.none"))


@probe("chdir:above-root")
def _(t: Table) -> None:
    t.call("chdir", t.text("/../.."))
    t.call("getcwd", t.out(64), 64)
    t.call("chdir", t.text(WORK))


@probe("fchdir")
def _(t: Table) -> None:
    t.call("mkdirat", t.AT_FDCWD, t.text("fchdir.d"), 0o755)
    folder = t.call("openat", t.AT_FDCWD, t.text("fchdir.d"), t.O_DIRECTORY, 0)
    t.call("fchdir", folder)
    t.call("getcwd", t.out(64), 64)
    t.close(folder)
    t.call("chdir", t.text(WORK))
    t.call("fchdir", 99)


@probe("openat", "open", "openat2")
def _(t: Table, name: str) -> None:
    def open_(path: str, flags: int, mode: int = 0) -> Rec:
        if name == "open":
            return t.call(name, t.text(path), flags, mode)
        if name == "openat":
            return t.call(name, t.AT_FDCWD, t.text(path), flags, mode)
        return t.call(name, t.AT_FDCWD, t.text(path), t.data(struct.pack("<QQQ", flags, mode, 0)), 24)
    new = open_(f"{name}.f", t.O_RDWR | t.O_CREAT | t.O_EXCL, 0o640)
    t.call("fstat", new, t.stat())
    open_(f"{name}.f", t.O_RDWR | t.O_CREAT | t.O_EXCL, 0o640)
    open_(f"{name}.none", t.O_RDONLY)
    open_(f"{name}.f", t.O_RDONLY | t.O_DIRECTORY)
    t.close(new)


@probe("creat")
def _(t: Table) -> None:
    new = t.call("creat", t.text("creat.f"), 0o600)
    t.call("write", new, t.data(b"abc"), 3)
    t.call("read", new, t.spare(8), 3)
    t.call("fstat", new, t.stat())
    t.close(new)


@probe("fstat")
def _(t: Table) -> None:
    fd = t.file("fstat.f", b"hello")
    t.call("fstat", fd, t.stat())
    t.close(fd)
    t.call("fstat", 99, t.stat())


@probe("newfstatat", "stat", "lstat")
def _(t: Table, name: str) -> None:
    t.close(t.file(f"{name}.f", b"hello"))
    for path in (f"{name}.f", ".", f"{name}.none"):
        at = (t.AT_FDCWD, t.text(path)) if name == "newfstatat" else (t.text(path),)
        t.call(name, *at, t.stat(*(((0, 144 if t.x86 else 128, "any"),) if path == "." else ())),
               *((0,) if name == "newfstatat" else ()))


@probe("statx")
def _(t: Table) -> None:
    t.close(t.file("statx.f", b"hello"))
    # statx(2): mask, block size, attributes, links, user, group, mode, inode, size, blocks, then the rest.
    t.call("statx", t.AT_FDCWD, t.text("statx.f"), 0, t.STATX_BASIC_STATS,
           t.out(256, (8, 8, "any"), (32, 8, "any"), (56, 200, "any")))
    t.call("statx", t.AT_FDCWD, t.text("statx.none"), 0, t.STATX_BASIC_STATS, t.out(256))


@probe("getdents64", "getdents")
def _(t: Table, name: str) -> None:
    t.call("mkdirat", t.AT_FDCWD, t.text(f"{name}.d"), 0o755)
    t.close(t.file(f"{name}.d/x"))
    folder = t.call("openat", t.AT_FDCWD, t.text(f"{name}.d"), t.O_DIRECTORY, 0)
    t.call(name, folder, t.out(256, (0, 16, "any"), (24, 16, "any"), (48, 16, "any")), 256)
    t.call(name, folder, t.out(256), 256)
    t.call("lseek", folder, 0, t.SEEK_SET)
    t.call(name, folder, t.out(8), 8)
    t.close(folder)


@probe("mkdirat", "mkdir")
def _(t: Table, name: str) -> None:
    at = (t.AT_FDCWD,) if name == "mkdirat" else ()
    path = t.text(f"{name}.d")
    t.call(name, *at, path, 0o750)
    t.call("newfstatat", t.AT_FDCWD, path, t.stat((48, 8, "any")), 0)
    t.call(name, *at, path, 0o750)
    t.call(name, *at, t.text(f"{name}.none/d"), 0o750)


@probe("unlinkat", "unlink", "rmdir")
def _(t: Table, name: str) -> None:
    path, folder = t.text(f"{name}.f"), t.text(f"{name}.d")
    t.close(t.file(f"{name}.f", b"x"))
    t.call("mkdirat", t.AT_FDCWD, folder, 0o755)
    if name == "unlinkat":
        for target, flag in ((path, t.AT_REMOVEDIR), (path, 0), (path, 0), (folder, 0), (folder, t.AT_REMOVEDIR)):
            t.call(name, t.AT_FDCWD, target, flag)
    else:
        for target in (path, path, folder, folder):
            t.call(name, target)
    t.call("faccessat", t.AT_FDCWD, path, 0)
    t.call("faccessat", t.AT_FDCWD, folder, 0)


@probe("renameat", "rename")
def _(t: Table, name: str) -> None:
    def move(old: str, new: str) -> None:
        if name == "rename":
            t.call(name, t.text(old), t.text(new))
        else:
            t.call(name, t.AT_FDCWD, t.text(old), t.AT_FDCWD, t.text(new))
    t.close(t.file(f"{name}.a", b"first"), t.file(f"{name}.b", b"second"))
    move(f"{name}.a", f"{name}.b")
    fd = t.call("openat", t.AT_FDCWD, t.text(f"{name}.b"), t.O_RDONLY, 0)
    t.call("read", fd, t.out(16), 16)
    t.close(fd)
    move(f"{name}.a", f"{name}.c")


@probe("faccessat", "access")
def _(t: Table, name: str) -> None:
    at = (t.AT_FDCWD,) if name == "faccessat" else ()
    t.close(t.file(f"{name}.f"))
    for path, mode in ((f"{name}.f", 0), (f"{name}.f", t.R_OK), (f"{name}.f", 1), (f"{name}.none", 0)):
        t.call(name, *at, t.text(path), mode)


@probe("link", "linkat")
def _(t: Table, name: str) -> None:
    def link(old: str, new: str) -> None:
        if name == "link":
            t.call(name, t.text(old), t.text(new))
        else:
            t.call(name, t.AT_FDCWD, t.text(old), t.AT_FDCWD, t.text(new), 0)
    t.close(t.file(f"{name}.a", b"one"))
    link(f"{name}.a", f"{name}.b")
    link(f"{name}.a", f"{name}.b")
    t.call("newfstatat", t.AT_FDCWD, t.text(f"{name}.b"), t.stat(), 0)
    link(f"{name}.none", f"{name}.c")


@probe("symlink", "symlinkat")
def _(t: Table, name: str) -> None:
    at = (t.AT_FDCWD,) if name == "symlinkat" else ()
    t.close(t.file(f"{name}.f", b"target"))
    t.call(name, t.text(f"{name}.f"), *at, t.text(f"{name}.l"))
    t.call(name, t.text(f"{name}.f"), *at, t.text(f"{name}.l"))
    t.call("newfstatat", t.AT_FDCWD, t.text(f"{name}.l"), t.stat(), t.AT_SYMLINK_NOFOLLOW)
    fd = t.call("openat", t.AT_FDCWD, t.text(f"{name}.l"), t.O_RDONLY, 0)
    t.call("read", fd, t.out(16), 16)
    t.close(fd)


@probe("readlink", "readlinkat")
def _(t: Table, name: str) -> None:
    at = (t.AT_FDCWD,) if name == "readlinkat" else ()
    for path, size in (("/proc/self/exe", 64), ("/proc/self/exe", 5), ("/data", 64)):
        t.call(name, *at, t.text(path), t.out(64), size)


@probe("chmod", "fchmod", "fchmodat")
def _(t: Table, name: str) -> None:
    fd = t.file(f"{name}.f")
    target = {"chmod": (t.text("chmod.f"),), "fchmod": (fd,)}.get(name, (t.AT_FDCWD, t.text("fchmodat.f")))
    t.call(name, *target, 0o4705)
    t.call("fstat", fd, t.stat())
    t.close(fd)


@probe("umask")
def _(t: Table) -> None:
    t.call("umask", 0o027)
    t.close(t.file("umask.f"))
    t.call("newfstatat", t.AT_FDCWD, t.text("umask.f"), t.stat(), 0)
    t.call("umask", 0o022)


@probe("utime", "utimes", "futimesat", "utimensat")
def _(t: Table, name: str) -> None:
    path = t.text(f"{name}.f")
    t.close(t.file(f"{name}.f"))
    times = t.data(struct.pack("<QQ", 1000, 3000) if name == "utime" else struct.pack("<QQQQ", 1000, 2000, 3000, 4000))
    at = (t.AT_FDCWD,) if name in ("futimesat", "utimensat") else ()
    more = (0,) if name == "utimensat" else ()
    t.call(name, *at, path, times, *more)
    t.call("newfstatat", t.AT_FDCWD, path, t.stat(times="same"), 0)
    t.call(name, *at, path, 0, *more)
    t.call(name, *at, t.text(f"{name}.none"), times, *more)


@probe("mknod", "mknodat")
def _(t: Table, name: str) -> None:
    at = (t.AT_FDCWD,) if name == "mknodat" else ()
    t.call(name, *at, t.text(f"{name}.p"), t.S_IFIFO | 0o644, 0)
    t.call("newfstatat", t.AT_FDCWD, t.text(f"{name}.p"), t.stat(), 0)
    t.call(name, *at, t.text(f"{name}.p"), t.S_IFIFO | 0o644, 0)


@probe("statfs", "fstatfs")
def _(t: Table, name: str) -> None:
    fd = t.file(f"{name}.f")
    # statfs(2): type, block size, blocks, free, available, files, free files, id, name length, fragment.
    # How many blocks there are depends on the volume, and Linux was recorded on one of another size.
    counts = ((16, 8, "set"), (24, 40, "any"), (80, 40, "any"))
    t.call(name, t.text(f"{name}.f") if name == "statfs" else fd, t.out(120, *counts))
    t.close(fd)
    t.call(name, t.text(f"{name}.none") if name == "statfs" else 99, t.out(120))


# Files.
@probe("write")
def _(t: Table) -> None:
    fd = t.file("write.f")
    t.call("write", fd, t.data(b"hello"), 5)
    t.call("write", fd, 0, 5)
    t.call("pread64", fd, t.out(16), 16, 0)
    t.close(fd)
    t.call("write", 99, t.data(b"hello"), 5)


@probe("read")
def _(t: Table) -> None:
    fd = t.file("read.f", b"hello")
    t.call("lseek", fd, 0, t.SEEK_SET)
    for _ in range(3):
        t.call("read", fd, t.out(8), 3)
    t.close(fd)
    folder = t.call("openat", t.AT_FDCWD, t.text("."), t.O_DIRECTORY, 0)
    t.call("read", folder, t.out(8), 8)
    t.close(folder)


@probe("pread64", "pwrite64")
def _(t: Table, name: str) -> None:
    fd = t.file(f"{name}.f", b"hello")
    t.call("pwrite64", fd, t.data(b"XY"), 2, 6)
    t.call("pread64", fd, t.out(16), 16, 1)
    t.call("lseek", fd, 0, t.SEEK_CUR)
    t.call(name, fd, t.spare(8), 1, -1)
    t.close(fd)


@probe("lseek")
def _(t: Table) -> None:
    fd = t.file("lseek.f", b"hello")
    for offset, whence in ((2, t.SEEK_SET), (1, t.SEEK_CUR), (3, t.SEEK_END), (-9, t.SEEK_SET), (0, 9)):
        t.call("lseek", fd, offset, whence)
    t.close(fd)
    pipe = t.pipe()
    t.call("lseek", pipe[0], 0, t.SEEK_SET)
    t.close(*pipe)


@probe("ftruncate", "truncate")
def _(t: Table, name: str) -> None:
    fd = t.file(f"{name}.f", b"hello")
    target = fd if name == "ftruncate" else t.text("truncate.f")
    for size in (2, 7, -1):
        t.call(name, target, size)
    t.call("pread64", fd, t.out(16, fill=b"\xff" * 16), 16, 0)
    t.close(fd)


@probe("close")
def _(t: Table) -> None:
    fd = t.file("close.f")
    t.close(fd, fd, -1)


@probe("writev", "readv", "pwritev", "preadv")
def _(t: Table, name: str) -> None:
    fd = t.file(f"{name}.f", b"0123456789")
    if name in ("writev", "readv"):
        t.call("lseek", fd, 2, t.SEEK_SET)
    more = (4, 0) if name in ("pwritev", "preadv") else ()
    if name in ("writev", "pwritev"):
        vector = t.data(t.data(b"ab"), struct.pack("<Q", 2), t.data(b"cde"), struct.pack("<Q", 3))
    else:
        vector = t.data(t.out(4), struct.pack("<Q", 2), t.out(4), struct.pack("<Q", 3))
    t.call(name, fd, vector, 2, *more)
    t.call(name, fd, vector, -1, *more)
    t.call("lseek", fd, 0, t.SEEK_CUR)
    t.call("pread64", fd, t.out(16), 16, 0)
    t.close(fd)


@probe("dup", "dup2", "dup3")
def _(t: Table, name: str) -> None:
    fd = t.file(f"{name}.f", b"hello")
    copy = t.call(name, fd, *(() if name == "dup" else (20,) if name == "dup2" else (20, t.O_CLOEXEC)))
    t.call("fcntl", copy, t.F_GETFD, 0)
    t.call("lseek", copy, 0, t.SEEK_CUR)
    if name != "dup":
        t.call(name, fd, fd, *((0,) if name == "dup3" else ()))
    t.call(name, 99, *(() if name == "dup" else (20,) if name == "dup2" else (20, 0)))
    t.close(copy, fd)


@probe("dup3:255")
def _(t: Table) -> None:
    """Shells keep their own descriptors up here."""
    fd = t.file("dup255.f")
    t.close(t.call("dup3", fd, 255, 0), fd)


@probe("fcntl")
def _(t: Table) -> None:
    fd = t.file("fcntl.f")
    t.call("fcntl", fd, t.F_GETFL, 0)
    t.call("fcntl", fd, t.F_SETFL, t.O_APPEND | t.O_NONBLOCK)
    t.call("fcntl", fd, t.F_GETFL, 0)
    t.call("fcntl", fd, t.F_SETFD, t.FD_CLOEXEC)
    t.call("fcntl", fd, t.F_GETFD, 0)
    copy = t.call("fcntl", fd, t.F_DUPFD_CLOEXEC, 10)
    t.call("fcntl", copy, t.F_GETFD, 0)
    t.call("fcntl", fd, 12345, 0)
    t.close(copy, fd)


@probe("fcntl:seals")
def _(t: Table) -> None:
    pipe = t.pipe()
    fd = t.call("memfd_create", t.text("t0"), t.MFD_CLOEXEC | t.MFD_ALLOW_SEALING)
    t.call("write", fd, t.data(b"sealed"), 6)
    t.call("fcntl", fd, t.F_GET_SEALS, 0)
    t.call("fcntl", fd, t.F_ADD_SEALS, t.F_SEAL_SHRINK | t.F_SEAL_GROW)
    for size in (3, 6, 9):
        t.call("ftruncate", fd, size)
    t.call("pwrite64", fd, t.data(b"S"), 1, 0)
    t.call("pwrite64", fd, t.data(b"D!"), 2, 5)
    t.call("fcntl", fd, t.F_ADD_SEALS, t.F_SEAL_WRITE | t.F_SEAL_SEAL)
    t.call("pwrite64", fd, t.data(b"s"), 1, 0)
    t.call("fcntl", fd, t.F_ADD_SEALS, t.F_SEAL_EXEC)
    t.call("fcntl", fd, t.F_GET_SEALS, 0)
    t.call("fstat", fd, t.stat())
    # A copy of its own can still change, and the file does not.
    there = t.call("mmap", 0, 4096, t.PROT_READ | t.PROT_WRITE, t.MAP_PRIVATE, fd, 0, rule="set")
    t.call("write", pipe[1], t.data(b"copy"), 4)
    t.call("read", pipe[0], there, 4)
    t.show(pipe, there, 8)
    t.call("munmap", there, 4096)
    t.call("pread64", fd, t.out(8), 8, 0)
    t.close(fd)
    # One that is not made for seals has the seal that ends all sealing.
    fd = t.call("memfd_create", t.text("t0"), 0)
    t.call("fcntl", fd, t.F_GET_SEALS, 0)
    t.call("fcntl", fd, t.F_ADD_SEALS, t.F_SEAL_WRITE)
    t.close(fd, *pipe)
    t.call("memfd_create", t.text("t0"), 0x20)


@probe("close_range")
def _(t: Table) -> None:
    fd = t.file("close_range.f")
    for number in (20, 21, 23):
        t.call("dup3", fd, number, 0)
    t.call("close_range", 20, 22, 0)
    for number in (20, 21, 23):
        t.call("fcntl", number, t.F_GETFD, 0)
    t.call("close_range", 22, 20, 0)
    t.close(23, fd)


@probe("fsync", "fdatasync", "syncfs")
def _(t: Table, name: str) -> None:
    fd = t.file(f"{name}.f", b"hello")
    t.call(name, fd)
    t.close(fd)
    t.call(name, 99)


@probe("sync")
def _(t: Table) -> None:
    t.call("sync")


@probe("sync_file_range")
def _(t: Table) -> None:
    fd = t.file("sync_file_range.f", b"hello")
    t.call("sync_file_range", fd, 0, 0, t.SYNC_FILE_RANGE_WRITE)
    t.call("sync_file_range", fd, 0, 0, 64)
    t.close(fd)


@probe("flock")
def _(t: Table) -> None:
    first = t.file("flock.f")
    second = t.call("openat", t.AT_FDCWD, t.text("flock.f"), t.O_RDWR, 0)
    for fd, how in ((first, t.LOCK_EX), (second, t.LOCK_EX), (first, t.LOCK_UN), (second, t.LOCK_EX)):
        t.call("flock", fd, how | t.LOCK_NB)
    t.close(second, first)


# Controls of Appendix B.
@probe("ioctl")
def _(t: Table) -> None:
    fd = t.file("ioctl.f")
    t.call("ioctl", fd, 0x7777, 0)
    t.close(fd)
    t.call("ioctl", 99, t.FIONREAD, t.out(4))


@probe("ioctl:FIONREAD")
def _(t: Table) -> None:
    pipe = t.pipe()
    t.call("write", pipe[1], t.data(b"hello"), 5)
    t.call("ioctl", pipe[0], t.FIONREAD, t.out(4))
    t.close(*pipe)
    fd = t.file("fionread.f", b"0123456789")
    t.call("lseek", fd, 3, t.SEEK_SET)
    t.call("ioctl", fd, t.FIONREAD, t.out(4))
    t.close(fd)


@probe("ioctl:FIONBIO")
def _(t: Table) -> None:
    pipe = t.pipe()
    for on in (0, 1):
        t.call("ioctl", pipe[0], t.FIONBIO, t.data(struct.pack("<I", on)))
        t.call("fcntl", pipe[0], t.F_GETFL, 0)
    t.close(*pipe)


@probe("ioctl:FIOCLEX", "ioctl:FIONCLEX")
def _(t: Table, name: str) -> None:
    fd = t.file(name.replace(":", "."))
    for request in (("FIOCLEX",) if name.endswith("FIOCLEX") else ("FIOCLEX", "FIONCLEX")):
        t.call("ioctl", fd, getattr(t, request), 0)
        t.call("fcntl", fd, t.F_GETFD, 0)
    t.close(fd)


@probe("ioctl:TCGETS", "ioctl:TIOCGWINSZ")
def _(t: Table, name: str) -> None:
    request = getattr(t, name.partition(":")[2])
    fd = t.file(name.replace(":", "."))
    t.call("ioctl", fd, request, t.out(64))
    t.close(fd)
    t.call("ioctl", 1, request, t.out(64, (0, 64, "any")))


@probe("prctl")
def _(t: Table) -> None:
    t.call("prctl", t.PR_SET_NAME, t.data(b"sixteen bytes or more\0"), 0, 0, 0)
    t.call("prctl", t.PR_GET_NAME, t.out(24), 0, 0, 0)
    t.call("prctl", 0x7777, 0, 0, 0, 0)


@probe("arch_prctl")
def _(t: Table) -> None:
    there = t.spare(16)
    for put, get in ((t.ARCH_SET_FS, t.ARCH_GET_FS), (t.ARCH_SET_GS, t.ARCH_GET_GS)):
        t.call("arch_prctl", put, there)
        t.call("arch_prctl", get, t.out(8))
        t.call("arch_prctl", put, 0)
    t.call("arch_prctl", 0x7777, 0)


# Pipes, processes and threads.
@probe("pipe2", "pipe")
def _(t: Table, name: str) -> None:
    ends = t.out(8)
    t.call(name, ends, *((t.O_CLOEXEC | t.O_NONBLOCK,) if name == "pipe2" else ()))
    first, second = t.halves(ends)
    t.call("fcntl", first, t.F_GETFL, 0)
    t.call("fcntl", second, t.F_GETFD, 0)
    t.show((first, second), t.data(b"hello"), 5)
    t.close(second)
    t.call("read", first, t.out(8), 8)
    t.close(first)


@probe("fork", "vfork")
def _(t: Table, name: str) -> None:
    pipe = t.pipe()

    def body() -> None:
        t.call("write", pipe[1], t.data(b"child"), 5)
        t.call("exit_group", 3)
    t.reap(t.child(body, name))
    t.call("read", pipe[0], t.out(8), 8)
    t.close(*pipe)


@probe("clone:many")
def _(t: Table) -> None:
    # They are all alive at once: none ends before the last has begun.
    ends = t.out(8)
    t.call("pipe2", ends, 0)
    first, second = t.halves(ends)

    def waits(number: int) -> Callable[[], Any]:
        def body() -> None:
            t.call("read", first, t.spare(1), 1)
            t.call("exit_group", number)
        return body
    children = [t.child(waits(number)) for number in range(24)]
    t.call("write", second, t.data(bytes(24)), 24)
    for child in children:
        t.reap(child)
    t.close(first, second)


@probe("clone")
def _(t: Table) -> None:
    tid, pipe = t.out(4, (0, 4, "set")), t.pipe()
    ended = t.out(4, fill=b"\1\0\0\0")
    flags = (t.CLONE_VM | t.CLONE_FS | t.CLONE_FILES | t.CLONE_SIGHAND | t.CLONE_THREAD | t.CLONE_SYSVSEM
             | t.CLONE_PARENT_SETTID | t.CLONE_CHILD_CLEARTID)
    top = At(t.spare(8192).target, 8192)

    def body() -> None:
        t.call("write", pipe[1], t.data(b"thread"), 6)
        t.call("exit", 0)
    t.child(body, "clone", flags, top, tid, *((ended, 0) if t.x86 else (0, ended)))
    t.call("nanosleep", t.data(struct.pack("<QQ", 0, 50_000_000)), 0)
    t.call("read", pipe[0], t.out(8), 8)
    t.close(*pipe)


@probe("clone:vfork")
def _(t: Table) -> None:
    # The parent goes on only when the child has ended, and what the child wrote stays the child's.
    pipe, word = t.pipe(), t.out(8, fill=b"parent")
    t.call("write", pipe[1], t.data(b"child"), 5)

    def body() -> None:
        t.call("read", pipe[0], word, 8)
        t.call("write", pipe[1], t.data(b"ended"), 5)
    child = t.child(body, "clone", t.CLONE_VFORK | t.SIGCHLD, 0, 0, 0, 0)
    t.call("read", pipe[0], t.out(8), 8)
    t.reap(child)
    t.close(*pipe)


@probe("execve")
def _(t: Table) -> None:
    path, none = t.text(f"/data/{PROGRAM_PATH}"), t.data(bytes(8))
    arguments = t.data(path, t.text("again"), bytes(8))
    t.reap(t.child(lambda: t.call("execve", path, arguments, none)))
    t.call("execve", t.text("/data/none"), arguments, none)
    t.call("execve", t.text("/data"), arguments, none)


@probe("wait4")
def _(t: Table) -> None:
    t.call("wait4", -1, 0, 0, 0)
    child = t.child(lambda: t.call("exit_group", 9))
    t.call("wait4", -1, t.out(4), 0, t.out(144, (0, 144, "any")), rule=child)
    t.call("wait4", child, 0, t.WNOHANG, 0)


@probe("restart_syscall")
def _(t: Table) -> None:
    t.call("restart_syscall")


@probe("set_robust_list", "get_robust_list")
def _(t: Table, name: str) -> None:
    head = t.spare(24)
    t.call("set_robust_list", head, 24)
    t.call("set_robust_list", head, 23)
    if name == "get_robust_list":
        t.call(name, 0, t.out(8), t.out(8))


@probe("futex")
def _(t: Table) -> None:
    word = t.data(struct.pack("<I", 1))
    t.call("futex", word, t.FUTEX_WAIT, 2, 0)
    t.call("futex", word, t.FUTEX_WAIT, 1, t.data(struct.pack("<QQ", 0, 1_000_000)))
    t.call("futex", word, t.FUTEX_WAKE, 1)


@probe("sched_yield")
def _(t: Table) -> None:
    t.call("sched_yield")


@probe("sched_getaffinity")
def _(t: Table) -> None:
    # The result is the size of the kernel's own mask: 8 bytes for every 64 processors it could have.
    t.call("sched_getaffinity", 0, 128, t.out(128, (0, 8, "set")), rule="set")
    t.call("sched_getaffinity", 0, 7, t.out(8))


# Memory.
@probe("mmap", "munmap", "mprotect", "madvise")
def _(t: Table, name: str) -> None:
    pipe, private = t.pipe(), t.MAP_PRIVATE | t.MAP_ANONYMOUS
    there = t.call("mmap", 0, 8192, t.PROT_READ | t.PROT_WRITE, private, -1, 0, rule="set")
    t.call("write", pipe[1], t.data(b"hello"), 5)
    t.call("read", pipe[0], there, 5)
    if name == "mmap":
        t.call("mmap", 0, 0, t.PROT_READ, private, -1, 0)
    if name == "madvise":
        t.call("madvise", there, 8192, t.MADV_DONTNEED)
        t.call("madvise", 1, 4096, t.MADV_DONTNEED)
    if name == "mprotect":
        t.call("mprotect", there, 4096, t.PROT_READ)
        t.call("getcwd", there, 64)
        t.call("mprotect", there, 4096, t.PROT_READ | t.PROT_WRITE)
        t.call("getcwd", there, 64)
        t.call("mprotect", 1, 4096, t.PROT_READ)
    t.show(pipe, there, 16)
    t.call("munmap", there, 8192)
    t.call("write", pipe[1], there, 5)
    t.call("munmap", 1, 4096)
    t.close(*pipe)


@probe("mmap:fixed")
def _(t: Table) -> None:
    pipe, there = t.pipe(), 0x500000
    t.call("mmap", there, 8192, t.PROT_READ | t.PROT_WRITE, t.MAP_PRIVATE | t.MAP_ANONYMOUS | t.MAP_FIXED, -1, 0)
    t.call("getcwd", there + 4090, 16)
    t.show(pipe, there + 4088, 16)
    t.call("munmap", there, 4096)
    t.call("write", pipe[1], there, 5)
    t.call("munmap", there + 4096, 4096)
    t.close(*pipe)


@probe("mmap:file")
def _(t: Table) -> None:
    fd, pipe = t.file("mmap.f", b"hello"), t.pipe()
    there = t.call("mmap", 0, 4096, t.PROT_READ, t.MAP_PRIVATE, fd, 0, rule="set")
    t.close(fd)
    t.show(pipe, there, 8)
    t.call("munmap", there, 4096)
    t.close(*pipe)


@probe("mprotect:code", "mprotect:start", "munmap:code")
def _(t: Table, name: str) -> None:
    # The child takes away the page that it runs in, or both of its pages. The call returns, but nothing
    # comes after it. Without the page that it started in it goes on, and ends with the call's answer.
    def child() -> None:
        if name == "munmap:code":
            t.call("munmap", CODE_AT, 2 * 4096)
        elif name == "mprotect:code":
            t.call("mprotect", CODE_AT + LOOP, 4096, t.PROT_READ)
        else:
            t.call("exit_group", t.call("mprotect", CODE_AT, 4096, t.PROT_READ))

    t.reap(t.child(child))


@probe("brk")
def _(t: Table) -> None:
    end = t.call("brk", 0, rule="set")
    t.call("brk", end, rule=end)
    t.call("brk", 1, rule=end)


# Signals.
def handled(t: Table, how: Callable[[], Any], extra: int = 0, signal: int = EXTRA["SIGUSR1"][0]) -> None:
    """A handler for `signal` around `how`, and what it counted."""
    base = CODE_AT + LOOP
    action = t.data(struct.pack("<QQQQ", base + HANDLER[t.arch], t.SA_RESTORER | extra, base + RESTORER[t.arch], 0))
    t.call("rt_sigaction", signal, action, t.out(32), 8)
    how()
    t.call("rt_sigaction", signal, t.data(bytes(32)), t.out(32), 8)
    pipe = t.pipe()
    t.show(pipe, COUNT_AT, 4)
    t.close(*pipe)


@probe("rt_sigaction")
def _(t: Table) -> None:
    handled(t, lambda: t.call("rt_sigaction", t.SIGUSR1, 0, t.out(32), 8))
    t.call("rt_sigaction", t.SIGKILL, t.data(bytes(32)), 0, 8)
    t.call("rt_sigaction", t.SIGUSR1, 0, 0, 7)


@probe("kill", "tkill", "tgkill", "rt_sigreturn")
def _(t: Table, name: str) -> None:
    pid = t.call("getpid", rule="set")
    call, target = {"tkill": ("tkill", (pid,)), "tgkill": ("tgkill", (pid, pid))}.get(name, ("kill", (pid,)))
    t.call(call, *target, 0)
    t.call(call, *target, 99)
    handled(t, lambda: t.call(call, *target, t.SIGUSR1))


@probe("kill:queued")
def _(t: Table) -> None:
    # `fos-guanf`: SIGUSR1 waits once however often it is sent, and a signal from SIGRTMIN up each time. The C
    # libraries keep the first few of those for themselves.
    pid, signal = t.call("getpid", rule="set"), t.SIGRTMIN + 8
    mask = t.data(struct.pack("<Q", 1 << t.SIGUSR1 - 1 | 1 << signal - 1))

    def how(sent: int) -> None:
        t.call("rt_sigprocmask", t.SIG_BLOCK, mask, t.out(8), 8)
        for _ in range(3):
            t.call("kill", pid, sent)
        t.call("rt_sigpending", t.out(8), 8)
        t.call("rt_sigprocmask", t.SIG_UNBLOCK, mask, t.out(8), 8)
    handled(t, lambda: how(t.SIGUSR1))
    handled(t, lambda: how(signal), signal=signal)


def native_stubs(arch: str) -> list[int]:
    """Where a native program of the guest makes two of its calls, `thread_exit` and `channel_send`: in the last
    page of the window that this program runs in, and of the one for native programs. Frame says where these
    are. If they move, the program is another one, and Linux has to be recorded again."""
    frame = ROOT / "crates/frame"

    def value(path: str, pattern: str) -> int:
        found = re.findall(pattern, (frame / path).read_text(encoding="utf-8"))
        if len(found) != 1:
            raise ValueError(f"{path} does not say once: {pattern}")
        return int(found[0].replace("_", ""), 0)

    trap = "fos-frame-api/src/trap.rs"
    page = 4096
    last = (value(trap, r"const LOADED_BLOCKS: usize = (\d+);") * value(trap, r"const BLOCK_PAGES: usize = (\d+);")
            - 1) * page
    fixed = value(trap, r"pub const FIXED: Self = \{\n +let base = (0x[0-9a-fA-F_]+);")
    if arch == "x86_64":
        native = value("fos-frame-x86_64/src/paging.rs",
                       r"pub const LOADED: LoadedWindow = \{\n +let base = (0x[0-9a-fA-F_]+);")
    else:
        native = value("fos-frame-aarch64/src/mmu.rs", r"pub const REMAP_GIGABYTE: u64 = (\d+);") - 1 << 30
    calls = [value(trap, rf"pub const {name}_ID: u16 = (\d+);") for name in ("THREAD_EXIT", "CHANNEL_SEND")]
    return [base + last + 16 * call for base in (fixed, native) for call in calls]


@probe("rt_sigaction:native-stub")
def _(t: Table) -> None:
    # `fos-gmu0o.3.7`: a program has no way into the guest's native calls, also if it knows their address. Each
    # child goes to one with a signal handler there, and dies of it as on Linux, which has nothing there.
    for stub in native_stubs(t.arch):
        def body(stub: int = stub) -> None:
            t.call("rt_sigaction", t.SIGUSR1,
                   t.data(struct.pack("<QQQQ", stub, t.SA_RESTORER, CODE_AT + LOOP + RESTORER[t.arch], 0)), 0, 8)
            t.call("kill", t.call("getpid"), t.SIGUSR1)
        t.reap(t.child(body))


@probe("rt_sigprocmask")
def _(t: Table) -> None:
    pid, mask = t.call("getpid", rule="set"), t.data(struct.pack("<Q", 1 << t.SIGUSR1 - 1))

    def how() -> None:
        t.call("rt_sigprocmask", t.SIG_BLOCK, mask, t.out(8), 8)
        t.call("kill", pid, t.SIGUSR1)
        pipe = t.pipe()
        t.show(pipe, COUNT_AT, 4)
        t.close(*pipe)
        t.call("rt_sigprocmask", t.SIG_UNBLOCK, mask, t.out(8), 8)
    handled(t, how)
    t.call("rt_sigprocmask", 9, mask, 0, 8)


@probe("sigaltstack")
def _(t: Table) -> None:
    pid, stack = t.call("getpid", rule="set"), t.spare(16384)
    t.call("sigaltstack", 0, t.out(24, (4 + 8, 4, "any")))
    t.call("sigaltstack", t.data(stack, struct.pack("<QQ", 0, 16384)), 0)
    t.call("sigaltstack", 0, t.out(24, (12, 4, "any")))
    handled(t, lambda: t.call("kill", pid, t.SIGUSR1), t.SA_ONSTACK)
    t.call("sigaltstack", t.data(stack, struct.pack("<QQ", 0, 16)), 0)
    t.call("sigaltstack", t.data(struct.pack("<QQQ", 0, t.SS_DISABLE, 0)), 0)


@probe("sigaltstack:inside")
def _(t: Table) -> None:
    # `fos-guanf`: a handler that runs on the other stack cannot set another one, unless the one it runs on was
    # to go away for it. Then it finds none, and after its return the first one is back.
    pid, first, second = t.call("getpid", rule="set"), t.spare(16384), t.spare(16384)
    base, pipe = CODE_AT + LOOP, t.pipe()
    t.call("write", pipe[1], t.data(second, struct.pack("<QQ", 0, 16384)), 24)
    t.call("read", pipe[0], SETS_AT, 24)
    t.call("rt_sigaction", t.SIGUSR1, t.data(struct.pack(
        "<QQQQ", base + STACKS[t.arch], t.SA_RESTORER | t.SA_ONSTACK, base + RESTORER[t.arch], 0)), 0, 8)
    for flags in (0, t.SS_AUTODISARM):
        t.call("sigaltstack", t.data(first, struct.pack("<QQ", flags, 16384)), 0)
        t.call("kill", pid, t.SIGUSR1)
        t.show(pipe, SEEN_AT, 32, (12, 4, "any"))
        t.call("sigaltstack", 0, t.out(24, (12, 4, "any")))
    t.call("sigaltstack", t.data(struct.pack("<QQQ", 0, t.SS_DISABLE, 0)), 0)
    t.call("rt_sigaction", t.SIGUSR1, t.data(bytes(32)), 0, 8)
    t.close(*pipe)


# Sockets.
LOOPBACK = struct.pack("<H", 2) + bytes(2) + bytes((127, 0, 0, 1)) + bytes(8)


def listener(t: Table) -> tuple[Rec, At]:
    """A listening TCP socket on a free port of the loopback, and its address."""
    server, address = t.call("socket", t.AF_INET, t.SOCK_STREAM, 0), t.out(16, (2, 2, "set"))
    t.call("bind", server, t.data(LOOPBACK), 16)
    t.call("listen", server, 4)
    t.call("getsockname", server, address, t.out(4, fill=struct.pack("<I", 16)))
    return server, address


@probe("socket")
def _(t: Table) -> None:
    for family, kind in ((t.AF_INET, t.SOCK_STREAM), (t.AF_INET, t.SOCK_DGRAM), (t.AF_UNIX, t.SOCK_STREAM)):
        t.close(t.call("socket", family, kind, 0))
    t.call("socket", 99, t.SOCK_STREAM, 0)


@probe("bind", "listen", "getsockname")
def _(t: Table, name: str) -> None:
    server, address = listener(t)
    if name == "bind":
        other = t.call("socket", t.AF_INET, t.SOCK_STREAM, 0)
        t.call("bind", other, address, 16)
        t.close(other)
        t.call("bind", server, t.data(LOOPBACK), 2)
    t.close(server)
    t.call(name, 99, *((t.data(LOOPBACK), 16) if name == "bind" else (4,) if name == "listen" else
                       (t.out(16), t.out(4))))


@probe("connect", "accept", "accept4", "getpeername", "shutdown")
def _(t: Table, name: str) -> None:
    server, address = listener(t)
    client = t.call("socket", t.AF_INET, t.SOCK_STREAM, 0)
    t.call("connect", client, address, 16)
    peer = t.out(16, (2, 2, "set"))
    size = t.out(4, fill=struct.pack("<I", 16))
    served = t.call(*(("accept4", server, peer, size, t.O_CLOEXEC) if name == "accept4" else
                      ("accept", server, peer, size)))
    t.call("fcntl", served, t.F_GETFD, 0)
    t.call("write", client, t.data(b"hello"), 5)
    t.call("read", served, t.out(8), 8)
    if name == "connect":
        t.call("connect", client, address, 16)
    if name == "getpeername":
        t.call("getpeername", client, t.out(16, (2, 2, "set")), t.out(4, fill=struct.pack("<I", 16)))
        t.call("getpeername", server, t.out(16), t.out(4, fill=struct.pack("<I", 16)))
    if name == "shutdown":
        t.call("shutdown", client, t.SHUT_WR)
        t.call("read", served, t.out(8), 8)
        t.call("sendto", client, t.data(b"x"), 1, t.MSG_NOSIGNAL, 0, 0)
        t.call("shutdown", server, 9)
    t.close(served, client, server)


@probe("connect:refused")
def _(t: Table) -> None:
    server, address = listener(t)
    t.close(server)
    client = t.call("socket", t.AF_INET, t.SOCK_STREAM, 0)
    t.call("connect", client, address, 16)
    t.close(client)


@probe("socketpair")
def _(t: Table) -> None:
    pair = t.out(8)
    t.call("socketpair", t.AF_UNIX, t.SOCK_STREAM, 0, pair)
    first, second = t.halves(pair)
    t.show((first, second), t.data(b"hello"), 5)
    t.show((second, first), t.data(b"back"), 4)
    t.close(first, second)
    t.call("socketpair", t.AF_INET, t.SOCK_STREAM, 0, t.out(8))


@probe("sendto", "recvfrom", "sendmsg", "recvmsg")
def _(t: Table, name: str) -> None:
    pair = t.out(8)
    t.call("socketpair", t.AF_UNIX, t.SOCK_DGRAM, 0, pair)
    first, second = t.halves(pair)
    if name == "sendmsg":
        vector = t.data(t.data(b"he"), struct.pack("<Q", 2), t.data(b"llo"), struct.pack("<Q", 3))
        t.call(name, second, t.data(bytes(16), vector, struct.pack("<Q", 2), bytes(24)), 0)
    else:
        t.call("sendto", second, t.data(b"hello"), 5, 0, 0, 0)
    if name == "recvmsg":
        vector = t.data(t.out(4), struct.pack("<Q", 2), t.out(4), struct.pack("<Q", 2))
        # recvmsg(2): the name and its length, the vectors, the control bytes, and the flags that come back.
        blob = Blob((bytes(16), vector, struct.pack("<Q", 2), bytes(24)), 56, ((16, 8, "any"),))
        t.blobs.append(blob)
        t.row[1].append(blob)
        t.call(name, first, At(blob), 0)
    else:
        t.call("recvfrom", first, t.out(8), 8, 0, 0, 0)
    t.call("recvfrom", first, t.out(8), 8, t.MSG_DONTWAIT, 0, 0)
    t.close(second)
    t.call(name, 99, *((t.spare(56), 0) if name.endswith("msg") else (t.spare(8), 1, 0, 0, 0)))
    t.close(first)


@probe("getsockopt", "setsockopt")
def _(t: Table, name: str) -> None:
    fd, four = t.call("socket", t.AF_INET, t.SOCK_STREAM, 0), struct.pack("<I", 4)
    if name == "setsockopt":
        t.call(name, fd, t.SOL_SOCKET, t.SO_REUSEADDR, t.data(struct.pack("<I", 1)), 4)
        t.call(name, fd, t.SOL_SOCKET, t.SO_REUSEADDR, t.data(struct.pack("<I", 1)), 3)
    for level, option in ((t.SOL_SOCKET, t.SO_TYPE), (t.SOL_SOCKET, t.SO_REUSEADDR), (t.SOL_SOCKET, t.SO_ERROR),
                          (t.SOL_SOCKET, 999)):
        t.call("getsockopt", fd, level, option, t.out(8), t.out(4, fill=four))
    t.close(fd)


# Readiness and event descriptors.
@probe("epoll_create1", "epoll_create")
def _(t: Table, name: str) -> None:
    fd = t.call(name, t.O_CLOEXEC if name == "epoll_create1" else 1)
    t.call("fcntl", fd, t.F_GETFD, 0)
    t.close(fd)
    t.call(name, 1 if name == "epoll_create1" else 0)


@probe("epoll_ctl", "epoll_pwait", "epoll_wait", "epoll_pwait2")
def _(t: Table, name: str) -> None:
    pipe, poller = t.pipe(), t.call("epoll_create1", 0)
    event = t.data(struct.pack("<IQ" if t.x86 else "<I4xQ", t.POLLIN, 0x1234567890))

    def wait(milliseconds: int) -> None:
        if name == "epoll_pwait2":
            t.call(name, poller, t.out(32), 2, t.data(struct.pack("<QQ", *divmod(milliseconds * 1_000_000, 10**9))), 0, 8)
        elif name == "epoll_wait":
            t.call(name, poller, t.out(32), 2, milliseconds)
        else:
            t.call("epoll_pwait", poller, t.out(32), 2, milliseconds, 0, 8)
    t.call("epoll_ctl", poller, t.EPOLL_CTL_ADD, pipe[0], event)
    t.call("epoll_ctl", poller, t.EPOLL_CTL_ADD, pipe[0], event)
    wait(1)
    t.call("write", pipe[1], t.data(b"x"), 1)
    wait(1000)
    t.call("epoll_ctl", poller, t.EPOLL_CTL_DEL, pipe[0], 0)
    t.call("epoll_ctl", poller, t.EPOLL_CTL_DEL, pipe[0], 0)
    wait(0)
    t.close(poller, *pipe)


@probe("epoll_ctl:edges", "epoll_ctl:once")
def _(t: Table, name: str) -> None:
    """Bytes come from another process and nobody reads them (`fos-6ne5g`). An edge-triggered wait ends once for
    each piece and then sleeps its whole time. A one-shot one ends once, and again only when it is asked for again.
    A piece is sent only after the wait before it has ended, so a slow machine cannot make two of them one."""
    once = name == "epoll_ctl:once"
    bits = t.POLLIN | (t.EPOLLONESHOT if once else t.EPOLLET)
    event = t.data(struct.pack("<IQ" if t.x86 else "<I4xQ", bits, 0x1234567890))
    server, address = listener(t)
    client = t.call("socket", t.AF_INET, t.SOCK_STREAM, 0)
    t.call("connect", client, address, 16)
    served, poller = t.call("accept", server, 0, 0), t.call("epoll_create1", 0)
    t.call("epoll_ctl", poller, t.EPOLL_CTL_ADD, served, event)
    ends = t.out(8)
    t.call("pipe2", ends, 0)
    seen = t.halves(ends)
    pieces = 2 if once else 3

    def sends() -> None:
        for _ in range(pieces):
            t.call("nanosleep", t.data(struct.pack("<QQ", 0, 50_000_000)), 0)
            t.call("write", client, t.data(b"x"), 1)
            t.call("read", seen[0], t.spare(1), 1)

    def wait(milliseconds: int) -> None:
        t.call("epoll_pwait", poller, t.out(32), 2, milliseconds, 0, 8)
    child = t.child(sends)
    for _ in range(1 if once else pieces):
        wait(10_000)
        t.call("write", seen[1], t.data(b"x"), 1)
    wait(300)
    if once:
        t.call("epoll_ctl", poller, t.EPOLL_CTL_MOD, served, event)
        wait(10_000)
        t.call("write", seen[1], t.data(b"x"), 1)
    t.reap(child)
    t.call("read", served, t.out(8), 8)
    t.close(poller, *seen, served, client, server)


@probe("ppoll", "poll")
def _(t: Table, name: str) -> None:
    pipe = t.pipe()
    polled = t.out(24)
    # Nothing else is open but the standard three, so the ends are 3 and 4. `pipe` compares that too.
    fill = struct.pack("<ihhihhihh", 3, t.POLLIN, 0, 4, t.POLLOUT, 0, 99, t.POLLIN, 0)
    polled.target.parts = (fill,)

    def wait(count: int) -> None:
        t.call(name, polled, count, *((1,) if name == "poll" else (t.data(struct.pack("<QQ", 0, 1_000_000)), 0, 8)))
    wait(1)
    t.call("write", pipe[1], t.data(b"x"), 1)
    wait(3)
    t.close(*pipe)


@probe("pselect6", "select")
def _(t: Table, name: str) -> None:
    pipe = t.pipe()
    t.call("write", pipe[1], t.data(b"x"), 1)
    wait = t.data(struct.pack("<QQ", 0, 1000))
    t.call(name, 4, t.out(8, fill=struct.pack("<Q", 1 << 3)), 0, 0, wait, 0)
    t.call("read", pipe[0], t.out(8), 8)
    t.call(name, 4, t.out(8, fill=struct.pack("<Q", 1 << 3)), 0, 0, wait, 0)
    t.close(*pipe)


@probe("eventfd2", "eventfd")
def _(t: Table, name: str) -> None:
    fd = t.call(name, 3, *((t.O_NONBLOCK,) if name == "eventfd2" else ()))
    t.call("write", fd, t.data(struct.pack("<Q", 4)), 8)
    t.call("read", fd, t.out(8), 8)
    t.call("read", fd, t.out(8), 7)
    t.close(fd)


@probe("timerfd_create", "timerfd_settime", "timerfd_gettime")
def _(t: Table, name: str) -> None:
    fd = t.call("timerfd_create", t.CLOCK_MONOTONIC, 0)
    t.call("timerfd_gettime", fd, t.out(32))
    t.call("timerfd_settime", fd, 0, t.data(struct.pack("<QQQQ", 0, 0, 0, 1_000_000)), t.out(32))
    t.call("read", fd, t.out(8), 8)
    if name == "timerfd_gettime":
        t.call("timerfd_settime", fd, 0, t.data(struct.pack("<QQQQ", 5, 6, 1000, 0)), t.out(32))
        t.call(name, fd, t.out(32, (16, 16, "set")))
    t.close(fd)
    t.call("timerfd_create", 99, 0)
    t.call("timerfd_settime", 99, 0, t.data(bytes(32)), 0)


# Clocks, limits and facts about the machine.
@probe("clock_gettime", "clock_getres")
def _(t: Table, name: str) -> None:
    for clock in (t.CLOCK_REALTIME, t.CLOCK_MONOTONIC):
        t.call(name, clock, t.out(16, *(((0, 16, "set"),) if name == "clock_gettime" else ())))
    t.call(name, 99, t.out(16))


@probe("gettimeofday")
def _(t: Table) -> None:
    t.call("gettimeofday", t.out(16, (0, 8, "set"), (8, 8, "any")), 0)


@probe("time")
def _(t: Table) -> None:
    now = t.out(8, (0, 8, "set"))
    t.call("time", now, rule="set")


@probe("nanosleep", "clock_nanosleep")
def _(t: Table, name: str) -> None:
    first = (t.CLOCK_MONOTONIC, 0) if name == "clock_nanosleep" else ()
    for nanoseconds in (1_000_000, 1_000_000_000):
        t.call(name, *first, t.data(struct.pack("<QQ", 0, nanoseconds)), 0)


@probe("getrandom")
def _(t: Table) -> None:
    t.call("getrandom", t.out(16, (0, 16, "set")), 16, 0)
    t.call("getrandom", t.out(16), 16, 64)


@probe("getrlimit", "prlimit64")
def _(t: Table, name: str) -> None:
    limits = t.out(16, (0, 8, "set"), (8, 8, "set"))
    t.call(name, *((0, t.RLIMIT_NOFILE, 0, limits) if name == "prlimit64" else (t.RLIMIT_NOFILE, limits)))
    t.call(name, *((0, 99, 0, limits) if name == "prlimit64" else (99, limits)))


@probe("sysinfo")
def _(t: Table) -> None:
    t.call("sysinfo", t.out(112, (0, 8, "set"), (8, 24, "any"), (32, 16, "set"), (48, 32, "any"), (80, 2, "set"),
                            (88, 16, "any")))
    t.call("sysinfo", 0)


# The Tier 0 paths of Appendix B. What the files say is `fos-9xdjs.2`'s to check, against the program itself.
PATHS = ("/proc/self/maps", "/proc/self/auxv", "/proc/self/exe", "/proc/self/cmdline", "/proc/self/stat",
         "/proc/self/status", "/proc/self/comm", "/proc/self/task", "/proc/self/fd", "/proc/cpuinfo", "/proc/meminfo",
         "/proc/sys/kernel/osrelease", "/sys/devices/system/cpu/online", "/sys/devices/system/cpu/present",
         "/sys/devices/system/cpu/possible", "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
         "/dev/tty", "/dev/fd", "/dev/shm", "/proc/self/none")


@probe(*(f"path:{path}" for path in PATHS))
def _(t: Table, name: str) -> None:
    path = name.partition(":")[2]
    fd = t.call("openat", t.AT_FDCWD, t.text(path), t.O_RDONLY, 0)
    random = path in ("/dev/random", "/dev/urandom")
    size = 1 if path.startswith(("/proc", "/sys")) else 16
    t.call("read", fd, t.out(16, *(((0, 16, "any"),) if random or size == 1 else ())), size)
    t.close(fd)
    if path in ("/dev/null", "/dev/zero", "/dev/full"):
        fd = t.call("openat", t.AT_FDCWD, t.text(path), t.O_WRONLY, 0)
        t.call("write", fd, t.data(b"x"), 1)
        t.close(fd)
    if path == "/dev/shm":
        fd = t.file("/dev/shm/t0", b"shared")
        t.call("pread64", fd, t.out(8), 8, 0)
        t.close(fd)
        t.call("unlinkat", t.AT_FDCWD, t.text("/dev/shm/t0"), 0)


@probe("path:/dev/stdin", "path:/dev/stdout", "path:/dev/stderr")
def _(t: Table, name: str) -> None:
    # Which file is behind them is the harness's choice, so only that the name leads to it.
    t.call("faccessat", t.AT_FDCWD, t.text(name.partition(":")[2]), 0)


class Program(NamedTuple):
    table: Table
    elf: bytes
    end: int  # of the table and the buffers, in the program's memory


def probe_names(numbers: Collection[str]) -> list[str]:
    return [name for name in PROBES if name.startswith("path:") or name.partition(":")[0] in numbers]


def build(arch: str, registry: dict[str, Any], leave_out: str | None = None) -> Program:
    """The program with every probe that has a call on `arch`."""
    t = Table(arch, registry)
    t.call("mkdirat", t.AT_FDCWD, t.text(WORK), 0o755)
    t.call("chdir", t.text(WORK))
    t.call("umask", 0o022)
    for name in probe_names(t.numbers):
        if name == leave_out:
            continue
        # So a program that hangs says where.
        line = f"t0 {name}\n".encode("ascii")
        t.row = ([], [])
        t.call("write", 1, t.data(line), len(line))
        t.row = t.rows[name] = ([], [])
        PROBES[name](t)
    return emit(t, START[arch].ljust(LOOP - ENTRY, b"\0") + CODE[arch])


def emit(t: Table, code: bytes) -> Program:
    """Link the table and its output routine. The recorded Tier 0 ELF and the
    separate, timed wait4 program use the same loop and file format."""
    t.row = ([], [])
    out = t.call("openat", t.AT_FDCWD, t.text(OUTPUT), t.O_WRONLY | t.O_CREAT | t.O_TRUNC, 0o644)
    count = len(t.main) + sum(map(len, t.children))
    # The calls that write all this out are in the table too. 16 KiB each is enough for any size.
    first_blob = TABLE_AT + (count + 64) * RECORD
    at = first_blob
    for blob in t.blobs:
        blob.at = at
        at += -(-blob.size // 16) * 16
    end = at + 64
    for start in range(TABLE_AT, end, 16384):
        t.call("pwrite64", out, start, min(16384, end - start), start - TABLE_AT)
    t.call("close", out)
    done = t.data(DONE)
    done.target.at = at
    t.call("write", 1, done, len(DONE))
    t.call("exit_group", 0)
    recs = [*t.main, *(rec for child in t.children for rec in child)]
    if len(recs) > count + 64:
        raise ValueError("the table has no room for the calls that write it out")
    for number, rec in enumerate(recs):
        rec.at = TABLE_AT + number * RECORD

    def place(value: Any) -> tuple[int, bool]:
        if isinstance(value, Rec):
            return value.at + RESULT, True
        if isinstance(value, At):
            return value.target.at + value.offset, value.load
        return value & (1 << 64) - 1, False

    memory = bytearray(end - DATA_AT)
    for rec in recs:
        placed = [place(arg) for arg in rec.args]
        words = [word for word, _ in placed] + [0] * (6 - len(placed))
        loads = sum(1 << bit for bit, (_, load) in enumerate(placed) if load)
        on_zero = rec.on_zero[0].at if rec.on_zero else 0
        struct.pack_into("<10Q", memory, rec.at - DATA_AT, rec.number, *words, 0, loads, on_zero)
    for blob in t.blobs:
        data = b"".join(part if isinstance(part, bytes) else struct.pack("<Q", place(part)[0]) for part in blob.parts)
        memory[blob.at - DATA_AT:blob.at - DATA_AT + len(data)] = data
    head = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\2\1\1", 2, 62 if t.x86 else 183, 1, CODE_AT + ENTRY, 64, 0, 0,
                       64, 56, 3, 64, 0, 0)
    size = ENTRY + len(code)
    room = -(-size // 4096) * 4096
    head += struct.pack("<IIQQQQQQ", 1, 5, 0, CODE_AT, CODE_AT, size, size, 4096)
    head += struct.pack("<IIQQQQQQ", 1, 6, room, DATA_AT, DATA_AT, len(memory), len(memory), 4096)
    head += struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 16)
    return Program(t, (head.ljust(ENTRY, b"\0") + code).ljust(room, b"\0") + bytes(memory), end)


def child_program(arch: str, rows: dict[str, Any]) -> Program:
    """fos-1sq19. A single-threaded parent prints the exit digit from wait4.
    A second child loops in user mode until its half-second timer kills it.
    Keep both the Linux record and the program it describes byte for byte."""
    t = Table(arch, rows)
    # Two signal handlers after the usual code. The first converts the exit
    # byte of the status at COUNT_AT to ASCII. The other just branches to itself.
    if t.x86:
        digit = bytes.fromhex("810425f8ff400000300000 c3")  # add dword [0x40fff8], 0x3000 ; ret
        spin = bytes.fromhex("ebfe")                        # jmp .
    else:
        # mov x9, TABLE_AT ; ldur w10,[x9,-8] ; add w10,w10,3,lsl 12 ; stur w10,[x9,-8] ; ret
        digit = struct.pack("<5I", 0xD2A00829, 0xB85F812A, 0x11400D4A, 0xB81F812A, 0xD65F03C0)
        spin = struct.pack("<I", 0x14000000)                # b .
    base = CODE_AT + ENTRY

    def handler(offset: int) -> None:
        action = struct.pack("<4Q", base + len(CODE[arch]) + offset, t.SA_RESTORER, base + RESTORER[arch], 0)
        t.call("rt_sigaction", t.SIGPIPE, t.data(action), 0, 8)

    def sleep() -> None:
        t.call("nanosleep", t.data(struct.pack("<QQ", 1, 0)), 0)
        t.call("exit_group", 9)

    def compute() -> None:
        handler(len(digit))
        pid = t.call("getpid")
        t.call("setitimer", t.ITIMER_REAL, t.data(struct.pack("<4Q", 0, 0, 0, 500_000)), 0)
        t.call("kill", pid, t.SIGPIPE)

    def guarded(length: int) -> At:
        out = t.out(length + 2, fill=b"\xa5" * (length + 2))
        return At(out.target, 1)

    for name, work in (("sleep", sleep), ("compute", compute)):
        t.row = t.rows[name] = ([], [])
        t.call("clock_gettime", t.CLOCK_MONOTONIC, t.out(16))
        child = t.child(work)
        usage = guarded(t.RU_BYTES)
        status = COUNT_AT if name == "sleep" else t.out(4)
        t.call("wait4", child, status, 0, usage)
        t.call("clock_gettime", t.CLOCK_MONOTONIC, t.out(16))
        t.call("wait4", child, 0, t.WNOHANG, 0)
    # The parent has one thread. Its own ticks must lie between these
    # readings. Its children's ticks must describe both waits together.
    t.row = t.rows["accounts"] = ([], [])
    t.call("getrusage", t.RUSAGE_SELF, guarded(t.RU_BYTES))
    t.call("times", guarded(t.TMS_BYTES))
    t.call("getrusage", t.RUSAGE_THREAD, guarded(t.RU_BYTES))
    t.call("getrusage", t.RUSAGE_CHILDREN, guarded(t.RU_BYTES))
    t.call("clock_gettime", t.CLOCK_MONOTONIC, t.out(16))
    t.row = ([], [])
    handler(0)
    t.call("kill", t.call("getpid"), t.SIGPIPE)
    t.call("write", 1, t.data(b"child exit="), 11)
    t.call("write", 1, COUNT_AT + 1, 1)
    t.call("write", 1, t.data(b"\n"), 1)
    return emit(t, CODE[arch] + digit + spin)


def check_call_records(program: Program, data: bytes) -> None:
    """Only the result word of a call can change as the loop executes it."""
    if len(data) != program.end - TABLE_AT:
        raise ValueError("incomplete call record table")
    # emit() places the writable segment last, ending at program.end.
    original = memoryview(program.elf)[TABLE_AT - program.end:]
    for calls in (program.table.main, *program.table.children):
        for call in calls:
            at = call.at - TABLE_AT
            if (data[at:at + RESULT] != original[at:at + RESULT]
                    or data[at + LOADS:at + RECORD] != original[at + LOADS:at + RECORD]):
                raise ValueError(f"changed {call.name} call record at offset {at}")


def child_times(program: Program, data: bytes) -> dict[str, list[int]]:
    """Read the raw wait results, their guards and the independent wall clock.
    No normalization of the time fields as in the frozen portability table."""
    t = program.table
    check_call_records(program, data)

    def at(blob: Blob) -> bytes:
        start = blob.at - TABLE_AT
        return data[start:start + blob.size]

    def clock(blob: Blob) -> int:
        seconds, nanos = struct.unpack("<qq", at(blob))
        if seconds < 0 or not 0 <= nanos < 1_000_000_000:
            raise ValueError("bad child clock")
        return seconds * 1_000_000_000 + nanos

    def guarded(blob: Blob) -> bytes:
        wire = at(blob)
        if wire[0] != 0xa5 or wire[-1] != 0xa5:
            raise ValueError("corrupted accounting guard")
        return wire[1:-1]

    def usage(blob: Blob) -> list[int]:
        wire = guarded(blob)
        if any(wire[t.RU_MAXRSS:]):
            raise ValueError("returned unmeasured fields")
        times = []
        for offset in (t.RU_UTIME, t.RU_STIME):
            seconds, micros = struct.unpack_from("<qq", wire, offset)
            if seconds < 0 or not 0 <= micros < 1_000_000:
                raise ValueError("bad accounting timeval")
            times.append(seconds * 1_000_000 + micros)
        return times

    result = {}
    for name in ("sleep", "compute"):
        calls, buffers = t.rows[name]
        start, pid, waited, end, again = (signed(data, rec.at + RESULT) for rec in calls)
        if start or end or pid <= 0 or pid != waited or again != -t.ECHILD:
            raise ValueError(f"{name} child did not run and reap once")
        if name == "compute" and int.from_bytes(at(buffers[2]), "little") != t.SIGALRM:
            raise ValueError("computing child did not end on its timer")
        result[name] = [clock(buffers[-1]) - clock(buffers[0]), *usage(buffers[1])]
    calls, buffers = t.rows["accounts"]
    own, elapsed, thread, children, end = (signed(data, rec.at + RESULT) for rec in calls)
    low = clock(t.rows["compute"][1][-1]) * t.CLK_TCK // 1_000_000_000
    high = clock(buffers[-1]) * t.CLK_TCK // 1_000_000_000
    if own or thread or children or end or not low <= elapsed <= high:
        raise ValueError("parent accounting calls or elapsed ticks")
    wire = guarded(buffers[1])
    offsets = (t.TMS_UTIME, t.TMS_STIME, t.TMS_CUTIME, t.TMS_CSTIME)
    result.update(before=usage(buffers[0]), after=usage(buffers[2]), reaped=usage(buffers[3]),
                  ticks=[struct.unpack_from("<q", wire, offset)[0] for offset in offsets])
    return result


def written(volume: bytes | memoryview, name: str = OUTPUT.rpartition("/")[2]) -> bytes | None:
    """A file in the root of a one-group ext4 volume, None if it is not there. The probes leave links and
    pipes behind on Linux, which `ext4_tree` refuses. Read only the two dense files we need."""
    size, sb = 4096, 1024
    if len(volume) < 2 * size:
        raise ValueError("short output volume")
    inodes, blocks = struct.unpack_from("<II", volume, sb)
    inode_size, = struct.unpack_from("<H", volume, sb + 88)
    table, = struct.unpack_from("<I", volume, size + 8)
    first = table + (inodes * inode_size + size - 1) // size
    if (struct.unpack_from("<H", volume, sb + 56) != (0xEF53,) or len(volume) != blocks * size
            or struct.unpack_from("<I", volume, sb + 24) != (2,) or inode_size != 256
            or table < 4 or first >= blocks or blocks > 8 * size):
        raise ValueError("output volume layout")
    used: set[int] = set()

    def content(number: int, kind: int) -> bytes:
        if not 0 < number <= inodes:
            raise ValueError(f"output inode {number}")
        at = table * size + (number - 1) * inode_size
        mode, _, length = struct.unpack_from("<HHI", volume, at)
        magic, count, _, depth = struct.unpack_from("<HHHH", volume, at + 40)
        if mode >> 12 != kind or struct.unpack_from("<I", volume, at + 108) != (0,):
            raise ValueError(f"type or size of inode {number}")
        if magic != 0xF30A or count > 4 or depth:
            raise ValueError(f"extents of inode {number}")
        # A length in a damaged inode must never size an allocation or supply
        # zeroes for a missing part of the output.
        data = bytearray()
        for extent in range(count):
            logical, run, high, start = struct.unpack_from("<IHHI", volume, at + 52 + 12 * extent)
            if (logical * size != len(data) or not run or high or not first <= start <= blocks - run
                    or not used.isdisjoint(range(start, start + run))):
                raise ValueError(f"extent {extent} of inode {number}")
            used.update(range(start, start + run))
            data.extend(volume[start * size:(start + run) * size])
        if length > len(data):
            raise ValueError(f"length of inode {number}")
        return bytes(data[:length])

    root, at, found = content(2, 4), 0, None
    if not root or len(root) % size:
        raise ValueError("output directory length")
    while at < len(root):
        if at % size > size - 8:
            raise ValueError("short output directory record")
        entry, length, count, kind = struct.unpack_from("<IHBB", root, at)
        if length < 8 + count or length % 4 or at % size + length > size:
            raise ValueError("output directory record")
        if entry and root[at + 8:at + 8 + count] == name.encode("ascii"):
            if found is not None or kind != 1:
                raise ValueError("expected one regular output file")
            found = entry
        at += length
    return None if found is None else content(found, 8)


def signed(memory: bytes, at: int) -> int:
    return int.from_bytes(memory[at - TABLE_AT:at - TABLE_AT + 8], "little", signed=True)


def answers(program: Program, memory: bytes) -> dict[str, list[list[Any]]]:
    """What each row was told: its results and its buffers in hexadecimal. Where a rule lets a value
    differ, 1 stands for one that keeps the rule. So every run on the same Linux gives the same record."""
    if len(memory) != program.end - TABLE_AT:
        raise ValueError(f"the program writes {program.end - TABLE_AT} bytes, not {len(memory)}")

    def result(rec: Rec) -> int:
        value = signed(memory, rec.at + RESULT)
        if value <= 0 or rec.rule == "same":
            return value
        if isinstance(rec.rule, Rec):
            # A wrong PID can itself be 1. Encode both outcomes of the
            # comparison, never the unmatched value beside a success token.
            return int(value == signed(memory, rec.rule.at + RESULT))
        if rec.rule in ("set", "any"):
            return 1
        raise ValueError("unknown return rule")

    def buffer(blob: Blob) -> str:
        start = blob.at - TABLE_AT
        data = bytearray(memory[start:start + blob.size])
        for offset, length, rule in blob.rules or ():
            field = bytes(data[offset:offset + length])
            if isinstance(rule, Rec):
                value = int.from_bytes(field, "little")
                kept = value > 0 and value == signed(memory, rule.at + RESULT)
            elif rule in ("any", "set"):
                kept = rule == "set" and any(field)
            else:
                raise ValueError("unknown buffer rule")
            data[offset:offset + length] = int(kept).to_bytes(length, "little")
        return bytes(data).rstrip(b"\0").hex()
    return {name: [[result(rec) for rec in calls], [buffer(blob) for blob in blobs]]
            for name, (calls, blobs) in program.table.rows.items()}


def difference(row: tuple[list[Rec], list[Blob]], linux: list[list[Any]], guest: list[list[Any]]) -> str | None:
    """What a row first has other than Linux, None if nothing."""
    for number, (rec, want, got) in enumerate(zip(row[0], linux[0], guest[0], strict=True), 1):
        if want != got:
            return f"call {number}, {rec.name}: {got}, on Linux {want}"
    for number, (want, got) in enumerate(zip(linux[1], guest[1], strict=True), 1):
        if want != got:
            size = max(len(want), len(got))
            want, got = want.ljust(size, "0"), got.ljust(size, "0")
            at = next(i for i in range(0, size, 2) if want[i:i + 2] != got[i:i + 2])
            return f"buffer {number} at {at // 2}: {got[at:at + 16]}, on Linux {want[at:at + 16]}"
    return None


def registry(root: Path = ROOT) -> dict[str, Any]:
    return tomllib.loads((root / "registries/linux_abi.toml").read_text())


def tier0_calls(arch: str, rows: dict[str, Any]) -> list[str]:
    """The frozen denominator."""
    return sorted(
        row["name"]
        for row in rows["syscalls"]
        if type(row.get("target_tier")) is int and row["target_tier"] == 0 and f"{arch}_nr" in row
    )


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


def linux_observations(path: Path) -> dict[str, Any]:
    """These files record integer ABI facts for exactly the two supported targets."""
    def invalid_number(_text):
        raise ValueError("expected an integer")

    try:
        data = json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=unique_fields,
                          parse_float=invalid_number, parse_constant=invalid_number)
    except (ValueError, RecursionError):
        raise ValueError("invalid Linux observation JSON") from None
    if not isinstance(data, dict) or data.keys() != set(ARCHES):
        raise ValueError("wrong Linux observation architectures")
    for arch in ARCHES:
        if not isinstance(data[arch], dict):
            raise ValueError("invalid Linux architecture record")
    return data


def reference(root: Path = ROOT) -> dict[str, Any]:
    return linux_observations(root / REFERENCE)


def reference_text(record: dict[str, Any]) -> str:
    """One line for each row, so that a changed probe changes its own line."""
    parts = []
    for arch in ARCHES:
        entry = record[arch]
        head = {key: entry[key] for key in ("kernel", "program_sha256")}
        lines = ",\n".join(f"   {json.dumps(name)}: {json.dumps(row)}" for name, row in entry["rows"].items())
        still = ",\n".join(f"   {json.dumps(name)}" for name in entry["open"])
        pending = f"[\n{still}\n  ]" if still else "[]"
        applet = json.dumps(entry["busybox"], indent=1).replace("\n", "\n  ")
        parts.append(f' "{arch}": {{\n  ' + ",\n  ".join(f"{json.dumps(k)}: {json.dumps(v)}" for k, v in head.items())
                     + f',\n  "busybox": {applet}'
                     + f',\n  "open": {pending},\n  "rows": {{\n{lines}\n  }}\n }}')
    return "{\n" + ",\n".join(parts) + "\n}\n"


def valid_answer(row: tuple[list[Rec], list[Blob]], answer: object) -> bool:
    """Require the exact format produced by answers(), including its equality checks."""
    calls, blobs = row
    if not isinstance(answer, list) or len(answer) != 2:
        return False
    returns, outputs = answer
    if (not isinstance(returns, list) or len(returns) != len(calls)
            or not isinstance(outputs, list) or len(outputs) != len(blobs)):
        return False
    for rec, value in zip(calls, returns, strict=True):
        if type(value) is not int or not -(1 << 63) <= value < 1 << 63:
            return False
        if (isinstance(rec.rule, Rec) or rec.rule == "set") and value != 1:
            return False
    for blob, text in zip(blobs, outputs, strict=True):
        if (not isinstance(text, str) or len(text) > 2 * blob.size or len(text) % 2
                or text.endswith("00") or not re.fullmatch("[0-9a-f]*", text)):
            return False
        data = bytes.fromhex(text)
        for offset, length, rule in blob.rules or ():
            # answers() strips trailing zero bytes. A missing field therefore
            # means zero, valid only for an ignored field.
            if not isinstance(rule, Rec) and rule not in ("set", "any"):
                return False
            field = int.from_bytes(data[offset:offset + length], "little")
            if field != (0 if rule == "any" else 1):
                return False
    return True


def record_defect(arch: str, program: Program, entry: dict[str, Any], rows: dict[str, Any]) -> str | None:
    """Why the record of the Linux run cannot judge this program, None if it can."""
    calls = tier0_calls(arch, rows)
    if not calls:
        return "no Tier 0 call in the registry"
    if hashlib.sha256("\n".join(calls).encode("ascii")).hexdigest() != TIER0_NAMES[arch]:
        return f"changed Tier 0 list on {arch}"
    if missing := [name for name in calls if name not in program.table.rows]:
        return f"no probe for {missing}"
    if not isinstance(entry.get("kernel"), str) or not entry["kernel"].strip():
        return "missing Linux kernel identity"
    opened = entry.get("open")
    if (not isinstance(opened, list) or not all(isinstance(name, str) for name in opened)
            or len(opened) != len(set(opened))):
        return "invalid list of open Linux rows"
    if not isinstance(entry.get("rows"), dict):
        return "invalid Linux row table"
    if list(entry["rows"]) != list(program.table.rows):
        changed = sorted(set(entry["rows"]) ^ set(program.table.rows))
        return f"the Linux record has other rows: {changed or 'another order'}"
    if entry.get("program_sha256") != hashlib.sha256(program.elf).hexdigest():
        return "the probes changed since Linux was recorded: record it again"
    for name, row in program.table.rows.items():
        if not valid_answer(row, entry["rows"][name]):
            return f"invalid Linux answers for {name}"
    if vain := [name for name in calls if name not in NEVER_WORK and not any(
            value >= 0 for rec, value in zip(program.table.rows[name][0], entry["rows"][name][0], strict=True)
            if rec.name == name)]:
        return f"on Linux the call never works in {vain}"
    if unknown := sorted(set(entry["open"]) - set(entry["rows"])):
        return f"open rows that do not exist: {unknown}"
    return None


def verdict(found: dict[str, str | None], still_open: list[str]) -> list[str]:
    """What is wrong with a run. A row that fails has to be on the list of open ones, and only such a row
    may be there. So no row that once passed can fail again unseen, and the list only ever gets shorter."""
    if not found:
        return ["no rows"]
    return ([f"{name} differs from Linux: {why}" for name, why in found.items() if why and name not in still_open]
            + [f"{name} is as on Linux now: take it off the open rows" for name in still_open if found.get(name) is None])


def counts(arch: str, found: dict[str, str | None], rows: dict[str, Any]) -> dict[str, Any]:
    """Keep both denominators on early exit. A missing probe can never count as a match."""
    numbers = {row["name"] for row in rows["syscalls"] if f"{arch}_nr" in row}
    probes = {name: ("did-not-run" if name not in found else "passed" if found[name] is None else "failed")
              for name in probe_names(numbers)}
    if unknown := sorted(found.keys() - probes.keys()):
        raise ValueError(f"unexpected Tier 0 rows: {unknown}")
    # Each call needs its own probe and every variant. Failures survive
    # incomplete runs. Paths have rows of their own and never add a call.
    calls = {call: probes.get(call, "did-not-run") for call in tier0_calls(arch, rows)}
    for name, status in probes.items():
        call = name.partition(":")[0]
        if call in calls and (status == "failed" or calls[call] == "passed"):
            calls[call] = status
    return {"calls": len(calls), "calls_as_linux": sum(s == "passed" for s in calls.values()),
            "rows": len(probes), "rows_as_linux": sum(s == "passed" for s in probes.values()),
            "call_table": calls, "probe_table": probes}


def serial_buffers(arch: str, root: Path = ROOT) -> dict[str, bytes]:
    """The measured serial settings and unknown screen size. Both probes start with 64 zero bytes."""
    line = linux_observations(root / "registries/linux_abi_layouts.json")[arch]
    settings = bytes.fromhex(line["console"])
    stride = line["layouts"]["kernel_termios"]["stride"]
    if type(stride) is not int or not 0 < len(settings) == stride <= 64:
        raise ValueError("bad serial settings")
    return {"ioctl:TCGETS": settings.ljust(64, b"\0"), "ioctl:TIOCGWINSZ": bytes(64)}


def compare_guest(program: Program, data: bytes, entry: dict[str, Any]) -> tuple[dict[str, str | None], dict[str, str]]:
    """Linux may have recorded another terminal. Keep its masks and check the guest's serial line separately."""
    check_call_records(program, data)
    told = answers(program, data)
    found = {name: difference(row, entry["rows"][name], told[name]) for name, row in program.table.rows.items()}
    hashes = {}
    for name, expected in serial_buffers(program.table.arch).items():
        calls, outputs = program.table.rows[name]
        request = getattr(program.table, name.partition(":")[2])
        if (not calls or len(outputs) != 2 or calls[-1].name != "ioctl" or
                calls[-1].args != (1, request, At(outputs[1])) or outputs[1].size != len(expected)):
            raise ValueError(f"{name} missing serial read")
        start = outputs[1].at - TABLE_AT
        actual = data[start:start + len(expected)]
        hashes[name] = hashlib.sha256(actual).hexdigest()
        if found[name] is None and actual != expected:
            offset = next(i for i, (got, want) in enumerate(zip(actual, expected, strict=True)) if got != want)
            found[name] = f"serial byte {offset} differs from the measured profile"
    return found, hashes


def applet_program(arch: str) -> bytes:
    """Read an already provisioned binary once. Never pass a host path into a guest."""
    supplied = os.environ.get("FOS_BUSYBOX_DIR")
    if not supplied:
        raise FileNotFoundError(f"set FOS_BUSYBOX_DIR containing bb137-{arch} (docs/spec/graft-tier0.md)")
    size, digest = BUSYBOX[arch]
    path = Path(supplied) / f"bb137-{arch}"
    if not path.is_file():
        raise FileNotFoundError(f"missing BusyBox fixture bb137-{arch}")
    with path.open("rb") as file:
        data = file.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"wrong BusyBox fixture bb137-{arch}, require {size} bytes sha256={digest}")
    return data


def argv_sha256(argv: list[str] | tuple[str, ...]) -> str:
    """Hash the Linux argument bytes, including the terminator on each string."""
    if not argv or not argv[0]:
        raise ValueError("missing program path")
    digest = hashlib.sha256()
    for arg in argv:
        if "\0" in arg:
            raise ValueError("embedded NUL in argument")
        digest.update(arg.encode("ascii"))
        digest.update(b"\0")
    return digest.hexdigest()


def busybox_launch(launch: object) -> bool:
    return (isinstance(launch, dict) and launch == {"cwd": "/", "env": {}, "uid": 1000, "gid": 1000}
            and type(launch["uid"]) is int and type(launch["gid"]) is int)


def applet_plan(arch: str, entry: dict[str, Any], rows: dict[str, Any]) -> dict[str, Any]:
    """Compare the traced set to the frozen denominator without changing either one."""
    ref = entry.get("busybox")
    required_text = ("kernel", "strace", "file", "volume_sha256", "trace_sha256")
    if not isinstance(ref, dict) or any(not isinstance(ref.get(k), str) or not ref[k].strip() for k in required_text):
        raise ValueError("missing or malformed BusyBox reference text")
    args = ["/data/" + BUSYBOX_PATH, *BUSYBOX_ARGS]
    argv = argv_sha256(args)
    if (ref.get("program_sha256") != BUSYBOX[arch][1] or ref.get("argv") != args or ref.get("argv_sha256") != argv
            or not busybox_launch(ref.get("launch"))
            or not re.fullmatch("[0-9a-f]{64}", ref["volume_sha256"]) or ref["volume_sha256"] == "0" * 64
            or not re.fullmatch("[0-9a-f]{64}", ref["trace_sha256"]) or ref["trace_sha256"] == "0" * 64):
        raise ValueError("BusyBox reference does not cover these inputs")
    nr = f"{arch}_nr"
    numbers = {row["name"]: row[nr] for row in rows["syscalls"] if nr in row}
    traced = ref.get("calls")
    trace = ref.get("trace")
    if (not isinstance(traced, dict) or not traced or any(type(n) is not int or n <= 0 for n in traced.values())
            or not isinstance(trace, list) or not all(isinstance(line, str) and line for line in trace)
            or traced.get("getcwd") != 1
            or Counter(" ".join(trace).split(" ")) != traced):
        raise ValueError("empty or invalid BusyBox trace")
    words = [0] * 8
    for name in traced:
        number = numbers.get(name)
        if number is None or not 0 <= number < 512:
            raise ValueError(f"unmapped BusyBox call {name}")
        word, bit = divmod(number, 64)
        if words[word] & (1 << bit):
            raise ValueError(f"ambiguous BusyBox call {name}")
        words[word] |= 1 << bit
    payload = ref["file"].encode("ascii")
    frozen = set(tier0_calls(arch, rows))
    return dict(program_sha256=ref["program_sha256"], argv_sha256=argv,
                launch=ref["launch"], volume_sha256=ref["volume_sha256"],
                trace_sha256=ref["trace_sha256"], kernel=ref["kernel"], strace=ref["strace"],
                calls=sorted(traced), outside_tier0=sorted(traced.keys() - frozen),
                unseen_tier0=sorted(frozen - traced.keys()),
                words="".join(f"{word:016x}" for word in words),
                file_sha256=hashlib.sha256(payload).hexdigest(),
                console_sha256=hashlib.sha256(payload + DONE).hexdigest())


def program_payload(event, result, facts, plan, path: str) -> bytes:
    """Workloads recorded on Linux also require the exact starting volume."""
    if not plan["volume_sha256"] or event.get("volume_sha256") != plan["volume_sha256"]:
        raise ValueError("different Linux filesystem input")
    return verified_console(event, result, facts, plan["program_sha256"], path)


def verified_console(event, result, facts, program_sha256: str, path: str) -> bytes:
    """The single console payload from a verified slot and successful Linux process."""
    import test_frm02_e2e as frame

    arch, attempt = event["arch"], event["attempt"]
    stamp = f"arch={arch} attempt={attempt}"
    if (event["stop"] != "exit" or type(event["returncode"]) is not int or event["returncode"] != 0
            or event["program_sha256"] != program_sha256
            or result["slot_lines"] != [
                f"FOS_SLOT:verified {stamp} slot=1 generation=1 bootfs=1 file=1 authority=execute init=pinned ok",
                f"FOS_SLOT:program {stamp} path={path} sha256={event['program_sha256']} ok"]):
        raise ValueError("the guest did not run its pinned program to completion")
    if defect := frame.loaded_divergence(result["proc_lines"], arch, attempt, "program", facts):
        raise ValueError(defect)
    console = result.get("console") or b""
    header = frame.console_line(arch, attempt)
    prefix, found, payload = console.partition(header)
    if not found or b"FOS_" in prefix or header in payload:
        raise ValueError("missing or conflicting Linux program console header")
    return payload


def applet_observation(event, result, facts, data, plan):
    """No success from the shell alone. Bind the disk, serial lines and separate console."""
    import test_frm02_e2e as frame

    arch, attempt = event["arch"], event["attempt"]
    payload = program_payload(event, result, facts, plan, BUSYBOX_PATH)
    if (payload != data + DONE or hashlib.sha256(payload).hexdigest() != plan["console_sha256"]
            or hashlib.sha256(data).hexdigest() != plan["file_sha256"]):
        raise ValueError("BusyBox output differs on console or volume")
    lines = result.get("graft_lines", [])
    frame.frame_evidence.applet_calls(lines, arch, attempt, plan["words"])
    event["applet_lines"] = lines


def planned(arch: str, root: Path = ROOT) -> dict[str, Any]:
    """What a passing run of this tree has to report: the Linux record with its open rows, against the frozen list."""
    entry = reference(root)[arch]
    rows = registry(root)
    if problem := record_defect(arch, build(arch, rows), entry, rows):
        raise ValueError(problem)
    found = {name: "open" if name in entry["open"] else None for name in entry["rows"]}
    child = child_program(arch, rows)
    return {"linux": entry["kernel"], "program_sha256": entry["program_sha256"],
            "applet": applet_plan(arch, entry, rows),
            "console_sha256": {name: hashlib.sha256(buffer).hexdigest()
                               for name, buffer in serial_buffers(arch, root).items()},
            "child_sha256": hashlib.sha256(child.elf).hexdigest(), "child_hz": child.table.CLK_TCK,
            "child_clock": CHILD_CLOCK, **counts(arch, found, rows)}


def gate_row(event: dict[str, Any], tree: str) -> str:
    """The closing row for the landing gate (frame_evidence.tier0_observation)."""
    keys = ("run", "arch", "status", "linux", "efi_sha256", "builder_sha256", "program_sha256", "changed",
            "applet", "applet_lines",
            "console_sha256", "child_sha256", "child_clock", "child_hz", "child_usages")
    row = {key: event.get(key) for key in keys} | {"tree": tree, "embedding": "Native"} | event.get("counts", {})
    return "row=tier0 " + json.dumps(row, sort_keys=True)


class GuestStopped(ValueError):
    """A missing terminal marker. Only the workload's judge can interpret partial output."""

    def __init__(self, message, after, result):
        super().__init__(message)
        self.after = after
        self.result = result


def source_tree(*paths: str) -> str:
    import test_frm02_e2e as frame

    try:
        tree = frame.current_git_tree("scripts/test_tier0_e2e.py", *paths)
    except (OSError, subprocess.SubprocessError):
        return "unbound"
    return tree if re.fullmatch("[0-9a-f]{40}", tree) else "unbound"


def binary_digest(binary: Path | None) -> str | None:
    try:
        if binary is not None and binary.is_file():
            with binary.open("rb") as stream:
                return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        pass
    return None


class NativeInputs:
    """Bind every signed boot in a run to the same initial source and binaries."""

    def __init__(self, tool: Path | None, images: dict[str, Path | None], *paths: str):
        self.paths = ("scripts/test_rel01_e2e.py", "scripts/rel01_milestone_observer.py",
                      "registries/linux_abi.toml", "registries/linux_abi_constants.json",
                      "registries/linux_abi_layouts.json", REFERENCE, *paths)
        self.tree = source_tree(*self.paths)
        self.tool = tool
        self.builder = binary_digest(tool)
        self.images = dict(images)
        self.efi = {arch: binary_digest(path) for arch, path in images.items()}

    def matches(self, arch: str, event: dict[str, Any]) -> bool:
        image = self.efi[arch]
        return (self.tree != "unbound" and source_tree(*self.paths) == self.tree
                and self.builder is not None and self.builder == event.get("builder_sha256") == binary_digest(self.tool)
                and image is not None and image == event.get("efi_sha256") == binary_digest(self.images[arch]))


def signed_guest(tool: Path, efi: Path, event: dict[str, Any], elf: bytes, timeout_s: float,
                 launch: tuple[str, tuple[str, ...]], qemu_options: list[str] | Callable[[Path], list[str]],
                 done: bytes, volume_sha256: str | None, *, network=None) -> tuple[bytes, bytes, dict[str, Any]] | None:
    """Sign one program disk and verify it after shutdown. Keep the inputs for the workload's own judge."""
    import test_frm02_e2e as frame
    import test_rel01_e2e as rel

    arch, attempt = event["arch"], event["attempt"]
    with tempfile.TemporaryDirectory(dir=frame.safe_scratch_base(), prefix="tier0-") as folder:
        path = Path(folder) / "tier0"
        path.write_bytes(elf)
        guest = rel.prepare_guest(tool, efi.read_bytes(), event, f"CANARY_TIER0_{uuid.uuid4().hex[:10]}", path,
                                  launch=launch)
    if guest.linux != elf:
        raise ValueError("different program on the guest disk")
    if volume_sha256 is not None:
        # Compare the filesystem input, before either OS mounts it.
        event["volume_sha256"] = hashlib.sha256(guest.before[rel.ext4_place(guest.before)]).hexdigest()
        if event["volume_sha256"] != volume_sha256:
            raise ValueError("different Linux filesystem input")
    # Capture options need the directory of this attempt's freshly verified disk.
    extra = qemu_options(guest.image.parent) if callable(qemu_options) else qemu_options
    # The program prints on the console only, so a silent serial line says nothing about it.
    result = frame.run_qemu_case(arch, guest.machine, guest.qemu, guest.firmware, guest.image, guest.cpu, extra, attempt,
                                 timeout_s, cap_s=timeout_s, rel01_selector=guest.selector,
                                 netdev=network.netdev() if network is not None else frame.USER_NETWORK)
    after, lines = guest.image.read_bytes(), result["marker_lines"]
    event.update(stop=rel.stop_kind(result), returncode=result["returncode"], replay_argv=result["argv"],
                 held_ms=result["held_ms"],
                 after_sha256=hashlib.sha256(after).hexdigest())
    if event["stop"] == "host" or rel.no_guest_ran(result, guest.before, after):
        event["detail"] = ("the host stopped QEMU" if event["stop"] == "host" else
                           "the firmware never handed over" if event["stop"] == "deadline" else
                           f"QEMU exit {result['returncode']}" + frame.first_words(result))
        return None
    console = result.get("console") or b""
    if done not in console:
        began = [line[3:].decode("ascii", "replace") for line in console.split(b"\n") if line.startswith(b"t0 ")]
        marker = began[-1] if began and began[-1] in PROBES else "its first calls"
        raise GuestStopped(f"the program stopped in {marker}", after, result)
    ready = [line for line in lines if line.startswith("FOS_BOOT:ready ")]
    if (len(ready) != 1 or ready[0] != lines[-1]
            or not ready[0].startswith(f"FOS_BOOT:ready arch={arch} attempt={attempt} ")
            or not ready[0].endswith(" ok")):
        raise GuestStopped("missing or conflicting ready marker", after, result)
    guest.verify_after()
    return guest.before, after, result


def probe_observation(event, result, elf, probes):
    """Check a table or timed child transcript against the program that produced it."""
    import test_rel01_e2e as rel

    facts = rel.program_facts(elf)
    if probes is None:
        expected = b"child exit=9\n" + DONE
    else:
        # The full table calls sched_yield once. Its execution order is
        # independent of the key order of the published JSON counters.
        if not probes or " yields=0 " not in facts:
            raise ValueError("missing Tier 0 probes or unknown process facts")
        facts = facts.replace(" yields=0 ", " yields=1 ")
        expected = b"".join(f"t0 {name}\n".encode("ascii") for name in probes) + DONE
    if verified_console(event, result, facts, hashlib.sha256(elf).hexdigest(), PROGRAM_PATH) != expected:
        raise ValueError("different Tier 0 probe console")


_SCRATCH_ROOTS: dict[int, list[str]] = {}


def _cleanup_scratch_root(raw_root: str) -> None:
    """Remove a passed Tier 0 guest scratch dir only when strictly inside safe_scratch_base()."""
    import test_frm02_e2e as frame

    try:
        path = Path(raw_root)
        if path.is_symlink() or not path.is_dir():
            return
        base = frame.safe_scratch_base().resolve()
        resolved = path.resolve()
        if resolved != base and base in resolved.parents:
            shutil.rmtree(resolved, ignore_errors=True)
    except OSError:
        pass


def boot(tool: Path, efi: Path, event: dict[str, Any], elf: bytes, timeout_s: float,
         *, child: bool = False, applet: dict[str, Any] | None = None,
         probes: tuple[str, ...] = ()) -> bytes | None:
    """What the program wrote in the guest, None with the reason in `event` if no guest ran it."""
    import test_rel01_e2e as rel

    launch = (BUSYBOX_PATH, BUSYBOX_ARGS) if applet is not None else (PROGRAM_PATH, ())
    extra = ["-icount", CHILD_CLOCK] if child else []
    done = b"child exit=9\n" + DONE if child else DONE
    volume = applet["volume_sha256"] if applet is not None else None
    # Keep the signer's scratch directory and the QEMU command private,
    # including when the host stops before it can return a guest.
    sample = dict(arch=event["arch"], attempt=event["attempt"], case=event["case"])
    try:
        guest = signed_guest(tool, efi, sample, elf, timeout_s, launch, extra, done, volume)
    finally:
        if isinstance(sample.get("root"), str) and sample["root"]:
            _SCRATCH_ROOTS.setdefault(id(event), []).append(sample["root"])
        for key in ("efi_sha256", "program_sha256", "volume_sha256", "before_sha256", "after_sha256",
                    "stop", "returncode", "firmware_sha256", "vars_template_sha256", "selector_sha256",
                    "host_checks", "stack_depth", "held_ms"):
            if key in sample:
                event[key] = sample[key]
    if guest is None:
        event["detail"] = sample["detail"]
        return None
    before, after, result = guest
    try:
        volume = rel.ext4_place(before)
        if len(after) != len(before) or rel.ext4_place(after) != volume:
            raise ValueError("changed output partition")
    except (struct.error, TypeError) as exc:
        raise ValueError("invalid output partition") from exc
    data = written(memoryview(after)[volume])
    if data is None:
        raise ValueError(f"no {OUTPUT} on the volume")
    if applet is not None:
        applet_observation(event, result, rel.program_facts(elf), data, applet)
    else:
        probe_observation(event, result, elf, None if child else probes)
        if child:
            argv = result["argv"]
            clocks = [value for flag, value in zip(argv, argv[1:]) if flag == "-icount"]
            if clocks != [CHILD_CLOCK] or argv.count("-icount") != 1:
                raise ValueError("unexpected child clock")
            event["child_clock"] = clocks[0]
    return data


def wrong(event: dict[str, Any], why: str) -> dict[str, str]:
    """The end of a guest that did not do as Linux: no verdict if the host held its disk for too long (fos-viy14)."""
    from check_lab06 import host_held

    held = host_held(event.get("held_ms"), event.get("returncode"))
    return dict(status="did-not-run", detail=f"{held}: {why}") if held else dict(status="failed", detail=why)


def check_child(tool, efi, timeout_s, rows, event, sample):
    """Measure the reaped child's usage on a fresh disk with a fixed guest clock."""
    import test_frm02_e2e as frame

    child = child_program(event["arch"], rows)
    event["child_sha256"] = hashlib.sha256(child.elf).hexdigest()
    _SCRATCH_ROOTS.pop(id(sample), None)
    try:
        data = boot(tool, efi, sample, child.elf, timeout_s, child=True)
        if data is None:
            raise FileNotFoundError(sample["detail"])
        if sample["efi_sha256"] != event["efi_sha256"] or sample["program_sha256"] != event["child_sha256"]:
            raise ValueError("child boot used different inputs")
        event["child_clock"] = sample["child_clock"]
        event["child_hz"] = child.table.CLK_TCK
        event["child_usages"] = child_times(child, data)
        frame.frame_evidence.child_cpu(event["child_usages"], event["child_hz"])
        for root in _SCRATCH_ROOTS.pop(id(sample), ()):
            _cleanup_scratch_root(root)
    finally:
        _SCRATCH_ROOTS.pop(id(sample), None)


def check_programs(tool, efi, timeout_s, rows, event):
    """Run both additional disks. Keep the first failure even if a later input is missing."""
    arch = event["arch"]
    for kind, suffix, label in (("child", "cpu", "wait4 usage"), ("busybox", "bb", "BusyBox")):
        sample = dict(arch=arch, case="dev-linux", attempt=f"{event['attempt']}-{suffix}")
        event[kind] = sample
        try:
            if kind == "child":
                check_child(tool, efi, timeout_s, rows, event, sample)
            else:
                _SCRATCH_ROOTS.pop(id(sample), None)
                try:
                    data = boot(tool, efi, sample, applet_program(arch), timeout_s, applet=event["applet"])
                    if data is None:
                        raise FileNotFoundError(sample["detail"])
                    if sample["efi_sha256"] != event["efi_sha256"]:
                        raise ValueError("BusyBox boot used a different EFI")
                    event["applet_lines"] = sample["applet_lines"]
                    for root in _SCRATCH_ROOTS.pop(id(sample), ()):
                        _cleanup_scratch_root(root)
                finally:
                    _SCRATCH_ROOTS.pop(id(sample), None)
            sample["status"] = "passed"
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            detail = "host command timed out" if isinstance(exc, subprocess.TimeoutExpired) else "missing input or guest"
            sample.update(status="did-not-run", detail=detail)
            if event["status"] == "passed":
                event.update(status="did-not-run", detail=detail)
        except (KeyError, OSError, TypeError, ValueError, struct.error, subprocess.SubprocessError) as exc:
            detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            sample.update(wrong(sample, detail))
            if sample["status"] == "failed":
                failure = f"{label}: {detail}"
                event["problems"].append(failure)
                event.update(status="failed", detail=event["detail"] if event["status"] == "failed" else failure)
            elif event["status"] == "passed":
                event.update(status="did-not-run", detail=sample["detail"])


def check_table(tool, efi, timeout_s, rows, program, entry, event):
    """Check the primary disk first. A missing prerequisite keeps all its rows unmeasured."""
    arch = event["arch"]
    if problem := record_defect(arch, program, entry, rows):
        event["detail"] = problem
        return
    event["linux"] = entry["kernel"]
    try:
        event["applet"] = applet_plan(arch, entry, rows)
    except (KeyError, OSError, TypeError, ValueError) as exc:
        event["detail"] = f"BusyBox reference: {exc}"
        return
    if tool is None or event["builder_sha256"] is None or efi is None or not efi.is_file():
        missing = "fos-image" if event["builder_sha256"] is None else f"{arch} EFI image"
        event.update(status="did-not-run", detail=f"missing {missing}")
        return
    _SCRATCH_ROOTS.pop(id(event), None)
    try:
        try:
            event["efi_sha256"] = hashlib.sha256(efi.read_bytes()).hexdigest()
            data = boot(tool, efi, event, program.elf, timeout_s, probes=tuple(program.table.rows))
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            detail = "host command timed out" if isinstance(exc, subprocess.TimeoutExpired) else "missing input or guest"
            event.update(status="did-not-run", detail=detail)
            return
        except (KeyError, OSError, TypeError, ValueError, struct.error, subprocess.SubprocessError) as exc:
            event.update(wrong(event, str(exc) if isinstance(exc, ValueError) else type(exc).__name__))
            return
        if data is None:
            event["status"] = "did-not-run"
            return
        try:
            found, event["console_sha256"] = compare_guest(program, data, entry)
        except FileNotFoundError:
            event.update(status="did-not-run", detail="missing Linux layouts")
            return
        except (KeyError, OSError, TypeError, ValueError, struct.error) as exc:
            detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            event.update(wrong(event, detail))
            return
        problems = verdict(found, entry["open"])
        event.update(problems=problems, counts=counts(arch, found, rows),
                     changed=[name for name, why in found.items() if (name in entry["open"]) != bool(why)],
                     differences={name: why for name, why in found.items() if why},
                     **(wrong(event, problems[0]) if problems else dict(status="passed", detail="ok")))
        if not problems:
            for root in _SCRATCH_ROOTS.pop(id(event), ()):
                _cleanup_scratch_root(root)
    finally:
        _SCRATCH_ROOTS.pop(id(event), None)
    check_programs(tool, efi, timeout_s, rows, event)


def run(tool: Path | None, images: dict[str, Path | None], timeout_s: float) -> dict[str, Any]:
    inputs = NativeInputs(tool, images)
    rows = registry()
    problem = None
    try:
        record = reference()
    except FileNotFoundError:
        problem = ("did-not-run", "missing Linux reference")
    except (OSError, ValueError):
        problem = ("failed", "invalid Linux reference")
    landing = os.environ.get("FOS_FRAME_RUN")
    run_id = f"tier0-{uuid.UUID(landing).hex if landing else uuid.uuid4().hex[:10]}"
    report: dict[str, Any] = {"run": run_id, "tree": inputs.tree, "embedding": "Native", "events": []}
    for step, (arch, efi) in enumerate(images.items(), 1):
        program = build(arch, rows)
        event: dict[str, Any] = {
            "run": run_id, "step": step, "arch": arch, "case": "dev-linux", "attempt": f"{run_id}-{arch}",
            "status": "failed", "linux": None, "program_sha256": hashlib.sha256(program.elf).hexdigest(),
            "counts": counts(arch, {}, rows), "builder_sha256": inputs.builder, "changed": None,
            "replay": f"python3 -IB scripts/test_tier0_e2e.py --bin fos-image --efi-{arch} {arch}.efi"}
        report["events"].append(event)
        if problem:
            event["status"], event["detail"] = problem
            continue
        if inputs.tree == "unbound":
            event.update(status="did-not-run", detail="missing source binding")
            continue
        try:
            check_table(tool, efi, timeout_s, rows, program, record[arch], event)
        except (KeyError, TypeError, ValueError, struct.error):
            event.update(status="failed", detail="invalid Tier 0 observation")
        if event["status"] == "passed" and not inputs.matches(arch, event):
            event.update(status="failed", detail="source, builder or EFI changed during observation")
    states = [event["status"] for event in report["events"]]
    report["status"] = next((s for s in ("failed", "did-not-run") if s in states), "passed" if states else "did-not-run")
    return report


def record_linux(images: dict[str, Path], kernel: str) -> dict[str, Any]:
    """Refresh the table only. Keep the open rows and the independently traced applet workload."""
    rows = registry()
    record = reference()
    for arch, path in images.items():
        program = build(arch, rows)
        data = written(path.read_bytes())
        if data is None:
            raise ValueError(f"no {OUTPUT} in {path}")
        check_call_records(program, data)
        record[arch].update(kernel=kernel, program_sha256=hashlib.sha256(program.elf).hexdigest(),
                            rows=answers(program, data))
        if problem := record_defect(arch, program, record[arch], rows):
            raise ValueError(problem)
    return record


def _run_unit_tests() -> int:
    import unittest
    from unittest import mock

    import test_frm02_e2e as frame

    class Tier0UnitTests(unittest.TestCase):
        def test_tier0_calls_rejects_bool_and_float_target_tier(self) -> None:
            fake = {
                "syscalls": [
                    {"name": "read", "target_tier": 0, "x86_64_nr": 0},
                    {"name": "write", "target_tier": False, "x86_64_nr": 1},
                    {"name": "close", "target_tier": 0.0, "x86_64_nr": 3},
                ]
            }
            self.assertEqual(tier0_calls("x86_64", fake), ["read"])

        def test_check_table_redacts_oserror_and_marks_missing_layouts_did_not_run(self) -> None:
            rows = registry()
            rec = reference()["x86_64"]
            prog = build("x86_64", rows)
            with tempfile.TemporaryDirectory(dir=frame.safe_scratch_base()) as td:
                efi = Path(td) / "x.efi"
                efi.write_bytes(b"efi")
                # 1. FileNotFoundError during compare_guest (missing linux_abi_layouts.json) -> did-not-run, no host path leak.
                ev_missing: dict[str, Any] = {
                    "arch": "x86_64",
                    "case": "dev-linux",
                    "attempt": "t-1",
                    "status": "failed",
                    "builder_sha256": "a" * 64,
                }
                with (
                    mock.patch(f"{__name__}.boot", return_value=b"data"),
                    mock.patch(
                        f"{__name__}.compare_guest",
                        side_effect=FileNotFoundError("/SECRET/PATH/linux_abi_layouts.json"),
                    ),
                ):
                    check_table(Path("tool"), efi, 1.0, rows, prog, rec, ev_missing)
                self.assertEqual(ev_missing["status"], "did-not-run")
                self.assertNotIn("/SECRET/PATH", ev_missing["detail"])

                # 2. PermissionError / OSError during compare_guest -> failed with redacted type name, no host path leak.
                ev_perm: dict[str, Any] = {
                    "arch": "x86_64",
                    "case": "dev-linux",
                    "attempt": "t-2",
                    "status": "failed",
                    "builder_sha256": "a" * 64,
                }
                with (
                    mock.patch(f"{__name__}.boot", return_value=b"data"),
                    mock.patch(
                        f"{__name__}.compare_guest",
                        side_effect=PermissionError("/SECRET/PATH/linux_abi_layouts.json"),
                    ),
                ):
                    check_table(Path("tool"), efi, 1.0, rows, prog, rec, ev_perm)
                self.assertEqual(ev_perm["status"], "failed")
                self.assertEqual(ev_perm["detail"], "PermissionError")
                self.assertNotIn("/SECRET/PATH", ev_perm["detail"])

                # 3. struct.error during boot does NOT crash check_table / run across arches.
                ev_struct: dict[str, Any] = {
                    "arch": "x86_64",
                    "case": "dev-linux",
                    "attempt": "t-3",
                    "status": "failed",
                    "builder_sha256": "a" * 64,
                }
                with mock.patch(f"{__name__}.boot", side_effect=struct.error("bad gpt")):
                    check_table(Path("tool"), efi, 1.0, rows, prog, rec, ev_struct)
                self.assertEqual(ev_struct["status"], "failed")
                self.assertEqual(ev_struct["detail"], "error")

        def test_cleanup_scratch_root_only_deletes_children_inside_safe_scratch_base(self) -> None:
            base = frame.safe_scratch_base()
            inside = Path(tempfile.mkdtemp(prefix="tier0-unit-", dir=base))
            (inside / "guest.img").write_bytes(b"x")
            _cleanup_scratch_root(str(inside))
            self.assertFalse(inside.exists())
            # Must NEVER delete paths outside safe_scratch_base (or non-existent /PRIVATE).
            _cleanup_scratch_root("/PRIVATE")
            _cleanup_scratch_root(str(ROOT))
            self.assertTrue(ROOT.is_dir())

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tier0UnitTests)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if res.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", type=Path, help="the host's fos-image")
    parser.add_argument("--timeout", type=float, default=240.0, help="longest run of a guest, in seconds")
    parser.add_argument("--write-programs", type=Path, metavar="DIR", help="only write tier0-<arch> to this directory")
    parser.add_argument("--record", metavar="KERNEL", help="write the Linux record from the volumes of a run on KERNEL")
    parser.add_argument("--unit", action="store_true", help="run offline unit tests for verifier controls")
    for arch in ARCHES:
        parser.add_argument(f"--efi-{arch}", type=Path)
        parser.add_argument(f"--linux-volume-{arch}", type=Path, help="with --record")
    args = parser.parse_args()
    if args.unit:
        return _run_unit_tests()
    if not 0 < args.timeout < math.inf:
        parser.error("--timeout takes a positive number of seconds")
    if args.write_programs:
        for arch in ARCHES:
            with (args.write_programs / f"tier0-{arch}").open("xb") as file:
                file.write(build(arch, registry()).elf)
        return 0
    if args.record:
        images = {arch: path for arch in ARCHES if (path := getattr(args, f"linux_volume_{arch}"))}
        (ROOT / REFERENCE).write_text(reference_text(record_linux(images, args.record)))
        return 0
    images = {arch: path for arch in ARCHES if (path := getattr(args, f"efi_{arch}"))}
    report = run(args.bin.resolve() if args.bin else None, images or dict.fromkeys(ARCHES), args.timeout)
    for event in report["events"]:
        arch, observed = event["arch"], event["counts"]
        for name, state in observed["call_table"].items():
            print(f"{arch} call {name}: {state}")
        for name, state in observed["probe_table"].items():
            why = event.get("differences", {}).get(name)
            print(f"{arch} probe {name}: {state}" + (f" ({why})" if why else ""))
        if "applet" in event:
            for key in ("outside_tier0", "unseen_tier0"):
                print(f"{arch} Linux BusyBox {key}: {','.join(event['applet'][key])}")
        print(f"{arch}: {event['status']}, calls {observed['calls_as_linux']}/{observed['calls']}, "
              f"probes {observed['rows_as_linux']}/{observed['rows']}, {event['detail']}")
    print(json.dumps(report, indent=1))
    if os.environ.get("FOS_FRAME_RUN"):
        print("\n".join(gate_row(event, report["tree"]) for event in report["events"]))
    return {"passed": 0, "failed": 1, "did-not-run": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
