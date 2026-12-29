#!/usr/bin/env python3
"""Record what Linux does with every pair of `open` flags (fos-9xdjs.1).

Run it on a Linux host or guest of either ISA, in an empty directory on a writable file system:

    python3 -IB scripts/probe_linux_open_flags.py > table

The flag values are those of `registries/linux_abi_constants.json`, and the call numbers those of
`registries/linux_abi.toml`. Each row is one call of `openat`:

    <flags> <target> = <errno, or ok> [<F_GETFL> read=<byte or errno> write=<count or errno>] after=<contents>

The rows that start with `landlock` are about a process that has bound itself to a policy (fos-6hmhv):

    landlock <call> <target> = <answer without a policy> [<other answer>:<rights that a policy handles>]...
    landlock <rules> <call> <target> = <answer under a policy that handles all rights and has these rules>

An answer is followed by what the call changed: `ok+none=empty` made the file `none`. A rule `a>b` is none: at that
point, before the process binds itself, `a` gets the name `b`.

`crates/frame/fos-boot/tests/linux_open_flags.txt` holds the output, which has to be the same on both
ISAs, and the kernel's tests make the same calls.
"""
import ctypes
import errno
import itertools
import json
import os
import platform
import struct
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALWAYS = ("APPEND", "NONBLOCK", "CLOEXEC", "NOFOLLOW", "NOATIME", "NOCTTY", "LARGEFILE")
ACCESS = {"RDONLY": 0, "WRONLY": 1, "RDWR": 2, "NOACCESS": 3}
SYNC = ("", "DSYNC", "SYNC")
BEFORE = b"abcdef"


def flag(*names):
    return [("", name) for name in names]


# A flag that makes the call fail hides what the others do. So the first four arrays hold calls that
# succeed: on a file, for a new one, on a directory, and for a path alone. The last has all flags.
ARRAYS = (
    [tuple(ACCESS), SYNC, *flag("CREAT", "TRUNC", *ALWAYS), ("file",)],
    [tuple(ACCESS), SYNC, ("CREAT",), *flag("TRUNC", "EXCL", *ALWAYS), ("none",)],
    [("RDONLY",), SYNC, *flag("DIRECTORY", *ALWAYS), ("dir",)],
    [tuple(ACCESS), SYNC, ("PATH",), *flag("CREAT", "TRUNC", "EXCL", "DIRECT", "TMPFILE", *ALWAYS), ("dir",)],
    [tuple(ACCESS), SYNC, *flag("CREAT", "TRUNC", "EXCL", "DIRECTORY", *ALWAYS), ("file", "none", "dir")],
    [tuple(ACCESS), SYNC, *flag("CREAT", "TRUNC", "EXCL", "DIRECTORY", "PATH", "DIRECT", "TMPFILE", *ALWAYS),
     ("file", "none", "dir")],
)
# The Landlock rights for paths, and what is tried under a policy that handles one of them, or only a right for
# ports, and has no rule. A `link-file` or `link-dir` is `/proc/self/fd/<n>`, `sym` is a symbolic link to `file`, and
# `a>b` gives `a` the name `b`, for `link` as one more. `symlink` makes a symbolic link to `file`.
# `mkfile`, `mkfifo` and `mksock` are three kinds of mknodat.
RIGHTS = ("READ_FILE", "READ_DIR", "WRITE_FILE", "TRUNCATE", "MAKE_REG", "MAKE_DIR", "MAKE_SYM", "MAKE_SOCK",
          "MAKE_FIFO", "REMOVE_FILE", "REMOVE_DIR", "REFER")
PORTS = "BIND_TCP"
CONFINED = (
    ("RDONLY", "file dir none link-file link-dir sym"),
    ("RDONLY|DIRECTORY", "file dir none"),
    ("WRONLY", "file dir none link-file"),
    ("RDWR", "file"),
    ("NOACCESS", "file dir"),
    ("RDONLY|CREAT", "file none none/none file/none"),
    ("WRONLY|CREAT", "file none"),
    ("WRONLY|CREAT|EXCL", "file none"),
    ("RDONLY|TRUNC", "file"),
    ("WRONLY|TRUNC", "file"),
    ("WRONLY|CREAT|TRUNC", "file none"),
    ("PATH", "file dir none"),
    ("stat", "file dir none"),
    ("access", "file none"),
    ("chdir", "file dir"),
    ("chmod", "file none"),
    ("mkdir", "file none none/none file/none"),
    ("unlink", "file dir none sym"),
    ("rmdir", "file dir none"),
    ("rename", "file>none file>other dir>none none>other file>none/none file>far/none dir>far/none file>file dir>dir "
               "sym>none sym>far/none file>sym"),
    ("symlink", "none sym none/none"),
    ("link", "file>none file>sym file>none/none file>far/none sym>none sym>far/none dir>none dir>far/none none>other"),
    ("mkfile", "file none none/none file/none"),
    ("mkfifo", "file none none/none file/none"),
    ("mksock", "file none none/none file/none"),
)
# What is tried under policies that handle all rights for paths and have rules. `a;b` is `a` and then `b`.
MOVES = "MAKE_REG|REMOVE_FILE|REFER"
DIRS = "MAKE_DIR|REMOVE_DIR"
RULED = (
    ("far:READ_FILE", "RDONLY", "far/in file"),
    ("far:READ_DIR", "RDONLY", "far dir far/in"),
    ("box:MAKE_REG|WRITE_FILE", "WRONLY|CREAT", "box/none box/old none"),
    # A file that is moved gets no rights by that.
    (f".:{MOVES}", "rename", "file>far/none file>box/old dir>far/none"),
    (f".:{MOVES},far:READ_FILE", "rename", "file>far/none far/in>none far/in>box/old"),
    (f".:{MOVES},far:READ_DIR", "rename", "file>far/none"),
    (f".:{MOVES},far:MAKE_DIR", "rename", "file>far/none"),
    # The rights to make, remove and move a name are those of the directory that it is in.
    (f"dir:{DIRS}|REFER,far:{DIRS}|REFER", "rmdir", "dir"),
    (f"dir:{DIRS}|REFER,far:{DIRS}|REFER", "rename", "dir>none dir>far/none"),
    (f"dir:{DIRS}", "mkdir", "dir/none none"),
    (f".:{DIRS}|REFER,dir:READ_FILE", "rename", "dir>far/none"),
    (f".:{DIRS}|REFER", "rename", "dir>far/none"),
    (f".:{DIRS}|REFER,far:READ_FILE", "rename", "dir>far/none"),
    (f".:{DIRS}|REFER,far:MAKE_REG", "rename", "dir>far/none"),
    # Which of the two directories needs which right.
    ("far:REMOVE_FILE|REFER,box:MAKE_REG|REFER", "rename", "far/in>box/none far/in>box/old"),
    ("far:REMOVE_FILE|REFER,box:MAKE_REG|REMOVE_FILE|REFER", "rename", "far/in>box/old"),
    ("far:REMOVE_FILE,box:MAKE_REG|REFER", "rename", "far/in>box/none"),
    ("far:REMOVE_FILE|REFER,box:MAKE_REG", "rename", "far/in>box/none"),
    ("far:REFER,box:MAKE_REG|REFER", "rename", "far/in>box/none"),
    ("far:REMOVE_FILE|REFER,box:REFER", "rename", "far/in>box/none"),
    # A symbolic link has a right of its own to be made, also when it moves or gets a second name. A second name
    # takes nothing away, and may not give the file a right either.
    (".:MAKE_SYM|REMOVE_FILE|REFER", "rename", "sym>none sym>far/none file>none file>sym"),
    (".:REMOVE_FILE|REMOVE_DIR,dir:MAKE_SYM", "rename", "sym>dir"),
    (".:REMOVE_FILE|REMOVE_DIR|MAKE_SYM", "rename", "sym>dir"),
    ("box:MAKE_SYM", "symlink", "box/none none"),
    (".:MAKE_SYM|REFER", "link", "sym>none sym>far/none file>none"),
    (".:MAKE_REG|REFER", "link", "file>none file>far/none sym>none"),
    (".:MAKE_REG|REFER,far:READ_FILE", "link", "file>far/none far/in>none"),
    (".:MAKE_REG", "link", "file>none file>far/none"),
    ("far:REFER,box:MAKE_REG|REFER", "link", "far/in>box/none"),
    ("box:MAKE_REG|REFER", "link", "far/in>box/none"),
    ("far:REFER,box:MAKE_REG", "link", "far/in>box/none"),
    # A rule is for the directory, whatever its name is.
    (f".:{DIRS},far:READ_FILE", "rename;RDONLY", "far>none;none/in"),
    (f".:{DIRS},far:READ_FILE", "rename;rename;RDONLY", "far>none;box>far;far/old"),
    (f".:{DIRS},far:READ_FILE,dir:READ_FILE", "rename;RDONLY", "far>dir;dir/in box>dir;dir/old"),
    ("far:READ_FILE,far>none", "RDONLY", "none/in"),
    ("far:READ_FILE,far>none,box>far", "RDONLY", "far/old"),
    (f".:{DIRS}|MAKE_REG|WRITE_FILE,dir:READ_FILE", "WRONLY|CREAT;RDONLY", "dir/none;dir/none"),
    (f".:{DIRS}|MAKE_REG|WRITE_FILE,dir:READ_FILE", "rmdir;mkdir;WRONLY|CREAT;RDONLY", "dir;dir;dir/none;dir/none"),
    # A FIFO, a socket and a regular file each require a distinct right.
    ("box:MAKE_REG", "mkfile", "none box/none"),
    ("box:MAKE_FIFO", "mkfifo", "none box/none"),
    ("box:MAKE_SOCK", "mksock", "none box/none"),
    ("far:MAKE_FIFO|REFER,box:MAKE_SOCK|REFER", "mkfifo;link", "far/none;far/none>box/none"),
    ("far:MAKE_FIFO|REFER,box:MAKE_FIFO|REFER", "mkfifo;link", "far/none;far/none>box/none"),
    ("far:MAKE_SOCK|REMOVE_FILE|REFER,box:MAKE_REG|REFER", "mksock;rename", "far/none;far/none>box/none"),
    ("far:MAKE_SOCK|REMOVE_FILE|REFER,box:MAKE_SOCK|REFER", "mksock;rename", "far/none;far/none>box/none"),
    (".:MAKE_FIFO", "mkfifo;RDONLY|NONBLOCK", "none;none"),
    (".:MAKE_FIFO|READ_FILE", "mkfifo;RDONLY|NONBLOCK", "none;none"),
    (".:MAKE_FIFO|WRITE_FILE", "mkfifo;WRONLY|NONBLOCK", "none;none"),
)


def pairs(row):
    return {frozenset(pair) for pair in itertools.combinations(enumerate(row), 2)}


def all_pairs(factors):
    """Rows that hold every pair of values of two factors, always the same ones."""
    left = {frozenset(((a, x), (b, y))) for (a, xs), (b, ys) in itertools.combinations(enumerate(factors), 2)
            for x in xs for y in ys}
    rows = []
    while left:
        row = dict(min(left, key=lambda pair: sorted(pair)))
        for at, values in enumerate(factors):
            if at not in row:
                row[at] = max(values, key=lambda value: sum(
                    frozenset(((at, value), other)) in left for other in row.items()))
        row = tuple(row[at] for at in range(len(factors)))
        left -= pairs(row)
        rows.append(row)
    return rows


def parse_open_flags(words, bits):
    """Combine `|`-separated open flag names with bitwise OR, failing closed on unknown tokens."""
    if not isinstance(words, str) or not words:
        raise ValueError("empty open flags")
    flags = 0
    for word in words.split("|"):
        if word in ACCESS:
            flags |= ACCESS[word]
        elif word in bits:
            flags |= bits[word]
        else:
            raise ValueError(f"unknown open flag: {word!r}")
    return flags


def apply_landlock_rules(call, open_at, rename, close, known, bits, handled, rules, ports_marker=PORTS):
    """Bind this process to a policy that handles `handled` and has `rules`, closing all temporary FDs."""
    def mask(rights):
        value = 0
        for right in rights:
            if not right:
                raise ValueError("empty landlock right")
            value |= known["landlock_access_fs"]["LANDLOCK_ACCESS_FS_" + right]
        return value

    attr = (ctypes.c_uint64 * 2)(*(0, 1) if handled == (ports_marker,) else (mask(handled), 0))
    policy = call("landlock_create_ruleset", ctypes.addressof(attr), 16, 0)
    if isinstance(policy, str):
        return False
    try:
        for rule in filter(None, rules.split(",")):
            if ">" in rule:
                src, _, dst = rule.partition(">")
                if not src or not dst or ">" in dst:
                    raise ValueError(f"malformed rename rule: {rule!r}")
                rename(src, dst)
                continue
            name, sep, rights = rule.partition(":")
            if not sep or not name or not rights:
                raise ValueError(f"malformed landlock rule: {rule!r}")
            access_mask = mask(rights.split("|"))
            parent_fd = open_at(name.encode(), bits["PATH"])
            if isinstance(parent_fd, str):
                return False
            try:
                beneath = ctypes.create_string_buffer(struct.pack("<Qi", access_mask, parent_fd))
                kind = known["landlock_rule"]["LANDLOCK_RULE_PATH_BENEATH"]
                if call("landlock_add_rule", policy, kind, ctypes.addressof(beneath), 0) != 0:
                    return False
            finally:
                close(parent_fd)
        return (call("prctl", known["prctl"]["PR_SET_NO_NEW_PRIVS"], 1, 0, 0, 0) == 0
                and call("landlock_restrict_self", policy, 0) == 0)
    finally:
        close(policy)


def main():
    if sys.platform != "linux":
        sys.exit("run on Linux")
    isa = platform.machine()
    all_known = json.loads((ROOT / "registries/linux_abi_constants.json").read_bytes())
    if isa not in all_known:
        sys.exit(f"unsupported architecture: {isa}")
    known = all_known[isa]
    registry = tomllib.loads((ROOT / "registries/linux_abi.toml").read_text(encoding="utf-8"))
    numbers = {row["name"]: row.get(f"{isa}_nr") for row in registry["syscalls"]}
    bits = {name.removeprefix("O_"): value for group in ("open", "open_whole") for name, value in known[group].items()}
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long

    def call(name, *args):
        nr = numbers.get(name)
        if nr is None:
            raise RuntimeError(f"syscall {name!r} unavailable on {isa}")
        ctypes.set_errno(0)
        got = libc.syscall(ctypes.c_long(nr),
                           *(arg if isinstance(arg, bytes) else ctypes.c_long(arg) for arg in args))
        if got >= 0:
            return got
        err = ctypes.get_errno()
        return errno.errorcode.get(err, f"ERRNO_{err}")

    def open_at(path, flags):
        return call("openat", known["dirfd"]["AT_FDCWD"], path, flags, 0o644)

    def names(flags):
        """`flags` in words, the longest first, so that `SYNC` is not taken for `DSYNC`."""
        access = next(name for name, value in ACCESS.items() if value == flags & 3)
        found, flags = [access], flags & ~3
        for name, value in sorted(bits.items(), key=lambda item: (-item[1].bit_count(), item)):
            if value and flags & value == value:
                found.append(name)
                flags &= ~value
        return "|".join(found) + (f"|{flags:#x}" if flags else "")

    def text(got):
        return got if isinstance(got, str) else "ok"

    def use(fd):
        """What a descriptor reports and allows."""
        flags = call("fcntl", fd, known["fcntl"]["F_GETFL"], 0)
        flags_text = flags if isinstance(flags, str) else names(flags)
        byte = ctypes.create_string_buffer(1)
        got = call("read", fd, ctypes.addressof(byte), 1)
        read = got if isinstance(got, str) else byte.raw[:got].decode() or "end"
        return f"{flags_text} read={read} write={call('write', fd, b'XY', 2)}"

    os.umask(0o022)
    os.mkdir("dir")
    seen = set()
    for row in itertools.chain.from_iterable(map(all_pairs, ARRAYS)):
        *words, target = row
        words = [word for word in words if word]
        if (*words, target) in seen:
            continue
        seen.add((*words, target))
        if target != "dir":
            if os.path.exists(target):
                os.unlink(target)
            if target == "file":
                Path(target).write_bytes(BEFORE)
        flags = ACCESS[words[0]]
        for word in words[1:]:
            flags |= bits[word]
        fd = open_at(target.encode(), flags)
        line = f"{'|'.join(words)} {target} = {text(fd)}"
        if not isinstance(fd, str):
            try:
                line += " " + use(fd)
            finally:
                os.close(fd)
        if target != "dir":
            line += " after=" + (Path(target).read_text(encoding="utf-8") or "empty" if os.path.exists(target) else "none")
        print(line)

    # `F_SETFL` leaves the two that `fcntl(2)` says it cannot change.
    Path("file").write_bytes(BEFORE)
    for sync in ("DSYNC", "SYNC"):
        fd = open_at(b"file", 2 | bits[sync])
        if isinstance(fd, str):
            raise SystemExit(f"failed to open file with {sync}: {fd}")
        try:
            for change in (0, bits["APPEND"], bits["SYNC"]):
                done = call("fcntl", fd, known["fcntl"]["F_SETFL"], change)
                cur = call("fcntl", fd, known["fcntl"]["F_GETFL"], 0)
                cur_text = cur if isinstance(cur, str) else names(cur)
                print(f"setfl {names(change)} on {sync} = {text(done)} {cur_text}")
        finally:
            os.close(fd)
    # A path in `/proc/self/fd` is a symbolic link.
    fd = open_at(b"file", 0)
    if isinstance(fd, str):
        raise SystemExit(f"failed to open file for NOFOLLOW check: {fd}")
    try:
        print("link NOFOLLOW =", text(open_at(b"/proc/self/fd/%d" % fd, bits["NOFOLLOW"])))
    finally:
        os.close(fd)

    special = {known["file_type"]["S_IFIFO"]: "fifo", known["file_type"]["S_IFSOCK"]: "socket"}

    def left():
        """What there is by name: the contents of each file, and its mode if that is not the usual one. What a
        symbolic link says comes after an arrow."""
        found = {}
        for name in ("file", "other", "none", "none/in", "dir", "dir/in", "dir/old", "dir/none", "far", "far/in",
                     "far/old", "far/none", "box", "box/old", "box/none", "sym"):
            if os.path.islink(name):
                found[name] = "->" + os.readlink(name)
            elif os.path.isdir(name):
                found[name] = "dir"
            elif os.path.exists(name):
                status = os.stat(name).st_mode
                mode = status & 0o7777
                value = special.get(status & known["file_type_mask"]["S_IFMT"])
                if value is None:
                    value = Path(name).read_text(encoding="utf-8") or "empty"
                found[name] = value + (f",{mode:o}" if mode != 0o644 else "")
        return found

    def confine(handled, rules):
        return apply_landlock_rules(call, open_at, os.rename, os.close, known, bits, handled, rules)

    def confined(handled, rules, calls, targets):
        """What calls answer in a child with a policy, and what they changed."""
        for name, held in reversed(left().items()):
            (os.rmdir if held == "dir" else os.unlink)(name)
        Path("file").write_bytes(BEFORE)
        Path("other").write_bytes(b"other")
        for name in ("dir", "far", "box"):
            os.mkdir(name)
        Path("far/in").write_bytes(b"in")
        Path("box/old").write_bytes(b"old")
        os.symlink("file", "sym")
        before = left()
        out, into = os.pipe()
        try:
            pid = os.fork()
        except OSError:
            os.close(out)
            os.close(into)
            raise
        if pid == 0:
            code = 1
            try:
                os.close(out)
                links = {}
                for name in ("file", "dir"):
                    link_fd = open_at(name.encode(), 0)
                    if isinstance(link_fd, str):
                        os._exit(1)
                    links[f"link-{name}"] = b"/proc/self/fd/%d" % link_fd
                if handled and not confine(handled, rules):
                    os._exit(1)
                answers = []
                for words, target in zip(calls.split(";"), targets.split(";"), strict=True):
                    path, _, new = target.partition(">")
                    path, here = links.get(path, path.encode()), known["dirfd"]["AT_FDCWD"]
                    status = ctypes.create_string_buffer(256)
                    name, *args = {
                        "stat": ("newfstatat", here, path, ctypes.addressof(status), 0),
                        "access": ("faccessat", here, path, os.R_OK),
                        "chdir": ("chdir", path),
                        "chmod": ("fchmodat", here, path, 0o600),
                        "mkdir": ("mkdirat", here, path, 0o755),
                        "mkfile": ("mknodat", here, path, known["file_type"]["S_IFREG"] | 0o644, 0),
                        "mkfifo": ("mknodat", here, path, known["file_type"]["S_IFIFO"] | 0o644, 0),
                        "mksock": ("mknodat", here, path, known["file_type"]["S_IFSOCK"] | 0o644, 0),
                        "unlink": ("unlinkat", here, path, 0),
                        "rmdir": ("unlinkat", here, path, known["at"]["AT_REMOVEDIR"]),
                        "rename": ("renameat", here, path, here, new.encode()),
                        "symlink": ("symlinkat", b"file", here, path),
                        "link": ("linkat", here, path, here, new.encode(), 0),
                    }.get(words) or ("openat", here, path, parse_open_flags(words, bits), 0o644)
                    answers.append(text(call(name, *args)))
                os.write(into, ";".join(answers).encode())
                code = 0
            finally:
                os.close(into)
                os._exit(code)
        os.close(into)
        pipe_fd = out
        try:
            with open(pipe_fd, encoding="utf-8") as pipe:
                pipe_fd = None
                answer = pipe.read()
        finally:
            if pipe_fd is not None:
                os.close(pipe_fd)
            _, wait_status = os.waitpid(pid, 0)
        if not os.WIFEXITED(wait_status) or os.WEXITSTATUS(wait_status) != 0 or not answer:
            raise SystemExit(f"no answer: {calls} {targets} under {handled} {rules}")
        after = left()
        return answer + "".join(f"+{name}={after.get(name, 'gone')}" for name in dict.fromkeys((*before, *after))
                                if before.get(name) != after.get(name))

    # What each call answers without a policy, then what else it answers, and under which rights.
    for words, targets in CONFINED:
        for target in targets.split():
            free, others = confined((), "", words, target), {}
            for right in (*RIGHTS, PORTS):
                if (got := confined((right,), "", words, target)) != free:
                    others.setdefault(got, []).append(right)
            others = "".join(f" {got}:{'|'.join(rights)}" for got, rights in others.items())
            print(f"landlock {words} {target} = {free}{others}")
    for rules, words, targets in RULED:
        for target in targets.split():
            print(f"landlock {rules} {words} {target} =", confined(RIGHTS, rules, words, target))


class OpenFlagsProbeUnitTests(unittest.TestCase):
    KNOWN = {
        "landlock_access_fs": {
            "LANDLOCK_ACCESS_FS_READ_FILE": 4,
            "LANDLOCK_ACCESS_FS_WRITE_FILE": 2,
        },
        "landlock_rule": {"LANDLOCK_RULE_PATH_BENEATH": 1},
        "prctl": {"PR_SET_NO_NEW_PRIVS": 38},
    }
    BITS = {"PATH": 0o10000000}

    def test_apply_landlock_rules_closes_policy_and_rule_fds_on_success_and_failure(self):
        # Positive control: policy fd and both O_PATH rule fds are closed after restricting self.
        opened, closed, renamed = [], [], []
        next_fd = itertools.count(100)

        def fake_open_at(path, flags):
            self.assertEqual(flags, self.BITS["PATH"])
            fd = next(next_fd)
            opened.append((fd, path))
            return fd

        def fake_call(name, *args):
            if name == "landlock_create_ruleset":
                return 50
            return 0

        ok = apply_landlock_rules(
            fake_call, fake_open_at, lambda a, b: renamed.append((a, b)), closed.append,
            self.KNOWN, self.BITS, ("READ_FILE", "WRITE_FILE"), "dir:READ_FILE,dir>box,box:WRITE_FILE",
        )
        self.assertTrue(ok)
        self.assertEqual(renamed, [("dir", "box")])
        self.assertEqual(closed, [100, 101, 50])

        # Negative control 1: landlock_create_ruleset returns errno string -> False, no close called.
        closed.clear()
        ok = apply_landlock_rules(
            lambda name, *args: "ENOSYS", fake_open_at, lambda a, b: None, closed.append,
            self.KNOWN, self.BITS, ("READ_FILE",), "dir:READ_FILE",
        )
        self.assertFalse(ok)
        self.assertEqual(closed, [])

        # Negative control 2: open_at returns errno string -> False, policy fd still closed cleanly.
        closed.clear()
        ok = apply_landlock_rules(
            lambda name, *args: 51 if name == "landlock_create_ruleset" else 0,
            lambda path, flags: "ENOENT", lambda a, b: None, closed.append,
            self.KNOWN, self.BITS, ("READ_FILE",), "missing:READ_FILE",
        )
        self.assertFalse(ok)
        self.assertEqual(closed, [51])

        # Negative control 3: landlock_add_rule fails -> False, BOTH rule fd and policy fd closed.
        closed.clear()
        ok = apply_landlock_rules(
            lambda name, *args: 52 if name == "landlock_create_ruleset" else "EINVAL",
            lambda path, flags: 102, lambda a, b: None, closed.append,
            self.KNOWN, self.BITS, ("READ_FILE",), "dir:READ_FILE",
        )
        self.assertFalse(ok)
        self.assertEqual(closed, [102, 52])

        # Negative control 4: prctl failure short-circuits landlock_restrict_self and still closes policy fd.
        closed.clear()
        seen_calls = []

        def fake_prctl_fail(name, *args):
            seen_calls.append(name)
            if name == "landlock_create_ruleset":
                return 53
            if name == "prctl":
                return "EPERM"
            return 0

        ok = apply_landlock_rules(
            fake_prctl_fail, fake_open_at, lambda a, b: None, closed.append,
            self.KNOWN, self.BITS, ("READ_FILE",), "",
        )
        self.assertFalse(ok)
        self.assertNotIn("landlock_restrict_self", seen_calls)
        self.assertEqual(closed, [53])

        # Positive + negative control 5: duplicate rights use bitwise OR (no bit-carry), malformed rules fail closed.
        captured_masks = []

        def fake_capture(name, *args):
            if name == "landlock_create_ruleset":
                captured_masks.append(ctypes.c_uint64.from_address(args[0]).value)
                return 54
            if name == "landlock_add_rule":
                captured_masks.append(ctypes.c_uint64.from_address(args[2]).value)
            return 0

        closed.clear()
        ok = apply_landlock_rules(
            fake_capture, lambda path, flags: 103, lambda a, b: None, closed.append,
            self.KNOWN, self.BITS, ("READ_FILE", "READ_FILE"), "dir:WRITE_FILE|WRITE_FILE",
        )
        self.assertTrue(ok)
        self.assertEqual(captured_masks, [4, 2])
        self.assertEqual(closed, [103, 54])

        for bad_rule in ("dir", ":READ_FILE", "dir:", "dir:READ_FILE|", "a>b>c", "a>", ">b"):
            closed.clear()
            opened.clear()
            with self.assertRaises(ValueError):
                apply_landlock_rules(
                    lambda name, *args: 55 if name == "landlock_create_ruleset" else 0,
                    fake_open_at, lambda a, b: None, closed.append,
                    self.KNOWN, self.BITS, ("READ_FILE",), bad_rule,
                )
            self.assertEqual(opened, [])
            self.assertEqual(closed, [55])

    def test_all_pairs_covers_every_factor_pair(self):
        factors = (("a", "b"), ("x", "y", "z"), (1, 2))
        rows = all_pairs(factors)
        covered = set().union(*(pairs(r) for r in rows))
        expected = {
            frozenset(((i, x), (j, y)))
            for (i, xs), (j, ys) in itertools.combinations(enumerate(factors), 2)
            for x in xs for y in ys
        }
        self.assertEqual(covered, expected)

        # Open flag parsing combines overlapping/repeated bits with bitwise OR and fails closed on unknown tokens.
        sample_bits = {"CREAT": 0o100, "DSYNC": 0o10000, "SYNC": 0o4010000}
        self.assertEqual(parse_open_flags("RDONLY", sample_bits), 0)
        self.assertEqual(parse_open_flags("WRONLY|CREAT", sample_bits), 1 | 0o100)
        self.assertEqual(parse_open_flags("WRONLY|WRONLY", sample_bits), 1)
        self.assertEqual(parse_open_flags("SYNC|DSYNC", sample_bits), 0o4010000)
        for bad_flags in ("", "BOGUS", "RDONLY|BOGUS", "WRONLY|", "|CREAT"):
            with self.assertRaises(ValueError):
                parse_open_flags(bad_flags, sample_bits)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--unit"]:
        sys.argv.pop(1)
        unittest.main()
    sys.exit(main())
