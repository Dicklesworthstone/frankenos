"""GFT.01 checks the two-ISA probe plan before consuming Linux evidence."""
import copy
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_linux_abi as gen
import probe_linux_abi as probe
import probe_linux_census as census_probe
import probe_linux_constants as constant_probe
import probe_linux_layouts as layout_probe


ROOT = Path(__file__).resolve().parents[1]
PROBE = "crates/tools/registry-check/tests/graft.rs"
ARCHES = ("x86_64", "aarch64")
PATHS = ("status", "limits", "statm", "uid_map")
REGISTRY = ROOT / "registries/linux_abi.toml"
LAYOUTS = ROOT / "registries/linux_abi_layouts.json"
CONSTANTS = ROOT / "registries/linux_abi_constants.json"
CENSUS = ROOT / "registries/linux_abi_census.json"
TIER0 = ROOT / "crates/nucleus/fos-nucleus-region/src/graft_tier0.rs"
CALLS = TIER0.with_suffix("") / "calls.rs"
CONSOLE = TIER0.with_suffix("") / "console.rs"
STAT_CALLS = ROOT / "crates/nucleus/fos-nucleus-region/src/graft_tier0/stat_calls.rs"
WAIT_CALLS = ROOT / "crates/nucleus/fos-nucleus-region/src/graft_tier0/wait_calls.rs"
SIGNAL_CALLS = TIER0.with_suffix("") / "signal_calls.rs"
CONSUMER = ROOT / "crates/nucleus/fos-nucleus-region/src/graft_tier0/linux_abi.rs"
BOOT_SRC = ROOT / "crates/frame/fos-boot/src"
BOOT_NUCLEUS = BOOT_SRC / "nucleus.rs"
# The observed groups, read from the probe rather than the generator, and their Graft/fos-boot types.
def constant_flags(isa):
    return {
        "errno": tuple(n for n, _ in constant_probe.ERRNO),
        "open": constant_probe.OPEN,
        "open_whole": constant_probe.OPEN_WHOLE,
        "dirfd": constant_probe.DIRFD,
        "at": constant_probe.AT,
        "seek": constant_probe.SEEK,
        "poll": constant_probe.POLL,
        "ioctl": constant_probe.IOCTL,
        "af": constant_probe.AF,
        "sock": constant_probe.SOCK,
        "shutdown": constant_probe.SHUTDOWN,
        "sockopt_level": constant_probe.SOCKOPT_LEVEL,
        "sockopt": constant_probe.SOCKOPT,
        "tcpopt": constant_probe.TCPOPT,
        "epoll": constant_probe.EPOLL,
        "epoll_flag": constant_probe.EPOLL_FLAG,
        "eventfd": constant_probe.EVENTFD,
        "clock": constant_probe.CLOCK,
        "timer_flag": constant_probe.TIMER_FLAG,
        "timerfd_flag": constant_probe.TIMERFD_FLAG,
        "prctl": constant_probe.PRCTL,
        "seccomp": constant_probe.SECCOMP,
        "seccomp_flag": constant_probe.SECCOMP_FLAG,
        "audit": constant_probe.AUDIT,
        "landlock_flag": constant_probe.LANDLOCK_FLAG,
        "landlock_rule": constant_probe.LANDLOCK_RULE,
        "landlock_access_fs": constant_probe.LANDLOCK_ACCESS_FS,
        "dirent": constant_probe.DIRENT,
        "fcntl": constant_probe.FCNTL,
        "fd_flag": constant_probe.FD_FLAG,
        "wait": constant_probe.WAIT,
        "clone": constant_probe.CLONE,
        "signal": constant_probe.SIGNAL,
        "sigmask": constant_probe.SIGMASK,
        "sig_handler": constant_probe.SIG_HANDLER,
        "sa_flag": constant_probe.SA_FLAG,
        "si_code": constant_probe.SI_CODE,
        "ss_flag": constant_probe.SS_FLAG,
        "sigaction": constant_probe.SIGACTION,
        "siginfo": constant_probe.SIGINFO,
        "altstack": constant_probe.ALTSTACK,
        "signal_frame": constant_probe.SIGNAL_FRAME,
        "signal_fp": constant_probe.expected_signal_fp(isa),
        "msg": constant_probe.MSG,
        "itimer": constant_probe.ITIMER,
        "arch_prctl": constant_probe.expected_arch_prctl(isa),
        "prot": constant_probe.PROT,
        "map": constant_probe.MAP,
        "at_statx": constant_probe.AT_STATX,
        "statx": constant_probe.STATX,
        "rlimit": constant_probe.RLIMIT,
        "rlim": constant_probe.RLIM,
        "utime": constant_probe.UTIME,
        "sync_range": constant_probe.SYNC_RANGE,
        "flock": constant_probe.FLOCK,
        "record_lock": constant_probe.RECORD_LOCK,
        "lock_type": constant_probe.LOCK_TYPE,
        "lock_place": constant_probe.LOCK_PLACE,
        "close_range": constant_probe.CLOSE_RANGE,
        "memfd_flag": constant_probe.MEMFD_FLAG,
        "seals": constant_probe.SEALS,
        "seal": constant_probe.SEAL,
        "resolve": constant_probe.RESOLVE,
        "capability": constant_probe.CAPABILITY,
        "file_type": constant_probe.FILE_TYPE,
        "file_type_mask": constant_probe.FILE_TYPE_MASK,
        "fs_magic": constant_probe.FS_MAGIC,
        "map_whole": constant_probe.MAP_WHOLE,
        "advice": constant_probe.ADVICE,
        "futex": constant_probe.FUTEX,
        "futex_flag": constant_probe.FUTEX_FLAG,
        "st_flag": constant_probe.ST_FLAG,
        "stx": constant_probe.STX,
        "statfs": constant_probe.STATFS,
        "rusage": constant_probe.RU,
        "rusage_who": constant_probe.RU_WHO,
        "tms": constant_probe.TMS,
        "msghdr": constant_probe.MSGHDR,
        "access_mode": constant_probe.ACCESS_MODE,
        "at_access": constant_probe.AT_ACCESS,
        "rename_flag": constant_probe.RENAME_FLAG,
        "stat": constant_probe.STAT,
        "grnd": constant_probe.GRND,
    }


CONSTANT_TYPES = {
    "errno": "i64",
    "dirfd": "i32",
    "open": "u64",
    "open_whole": "u64",
    "at": "u64",
    "seek": "u64",
    "poll": "u32",
    "ioctl": "u64",
    "af": "u16",
    "sock": "u64",
    "shutdown": "i32",
    "sockopt_level": "u64",
    "sockopt": "u64",
    "tcpopt": "u64",
    "epoll": "u64",
    "epoll_flag": "u32",
    "eventfd": "u64",
    "clock": "u64",
    "timer_flag": "u64",
    "timerfd_flag": "u64",
    "prctl": "u64",
    "seccomp": "u64",
    "seccomp_flag": "u64",
    "audit": "u32",
    "landlock_flag": "u64",
    "landlock_rule": "u64",
    "landlock_access_fs": "u64",
    "dirent": "u8",
    "fcntl": "u64",
    "fd_flag": "u64",
    "wait": "u64",
    "clone": "u64",
    "signal": "u64",
    "sigmask": "u64",
    "sig_handler": "u64",
    "sa_flag": "u64",
    "si_code": "i32",
    "ss_flag": "u32",
    "sigaction": "usize",
    "siginfo": "usize",
    "altstack": "usize",
    "signal_frame": "usize",
    "signal_fp": "u32",
    "msg": "u64",
    "itimer": "u64",
    "arch_prctl": "u64",
    "prot": "u64",
    "map": "u64",
    "at_statx": "u64",
    "statx": "u64",
    "rlimit": "u64",
    "rlim": "i64",
    "utime": "u64",
    "sync_range": "u64",
    "flock": "u64",
    "record_lock": "u64",
    "lock_type": "u64",
    "lock_place": "usize",
    "close_range": "u64",
    "memfd_flag": "u64",
    "seals": "u64",
    "seal": "u64",
    "resolve": "u64",
    "capability": "u64",
    "file_type": "u64",
    "file_type_mask": "u64",
    "fs_magic": "u64",
    "map_whole": "u64",
    "advice": "u64",
    "futex": "u64",
    "futex_flag": "u64",
    "st_flag": "u64",
    "stx": "usize",
    "statfs": "usize",
    "rusage": "usize",
    "rusage_who": "i32",
    "tms": "usize",
    "msghdr": "usize",
    "access_mode": "u64",
    "at_access": "u64",
    "rename_flag": "u64",
    "stat": "usize",
    "grnd": "u64",
}
ABI_NAME = re.compile(
    r"^(?:LINUX_\w+|E(?:PERM|NOENT|SRCH|INTR|IO|NXIO|2BIG|NOEXEC|BADF|CHILD|AGAIN|NOMEM|ACCES|FAULT|"
    r"BUSY|EXIST|XDEV|NODEV|NOTDIR|ISDIR|INVAL|NFILE|MFILE|NOTTY|FBIG|NOSPC|SPIPE|ROFS|MLINK|PIPE|"
    r"DOM|RANGE|DEADLK|NAMETOOLONG|NOLCK|NOSYS|NOTEMPTY|LOOP|WOULDBLOCK|NOTSOCK|DESTADDRREQ|"
    r"MSGSIZE|PROTOTYPE|NOPROTOOPT|PROTONOSUPPORT|SOCKTNOSUPPORT|OPNOTSUPP|AFNOSUPPORT|ADDRINUSE|"
    r"ADDRNOTAVAIL|NETDOWN|NETUNREACH|CONNRESET|NOBUFS|ISCONN|NOTCONN|TIMEDOUT|CONNREFUSED|"
    r"HOSTUNREACH|ALREADY|INPROGRESS)|O_\w+|SEEK_\w+|POLL\w+|IOCTL_\w+|SYS_\w+|AT_\w+|"
    r"(?:TIMES?|NUMBER|SIGNALS?|TIMEVAL|TIMESPEC|ITIMER(?:VAL|SPEC)|KERNEL_SIGSET|PSELECT6_SIGARG|"
    r"FDSET_WORD|COUNTER|RLIMIT64|CAP_HEADER|CAP_DATA(?:_LEGACY)?|TIMEZONE|ROBUST_LIST_HEAD)_(?:BYTES|SIZE|STRIDE)|LOCKS_HEAD|"
    r"TC(?:GET|SET)\w+|TIOC\w+|AF_(?:UNIX|LOCAL|INET\w*)|SOCK_\w+|SHUT_\w+|EPOLL\w+|EFD_\w+|"
    r"RUSAGE_\w+|TMS_\w+|CLK_TCK|TFD_TIMER_CANCEL_ON_SET|"
    r"SOL_\w+|SO_\w+|IPPROTO_\w+|TCP_NODELAY|"
    r"CLOCK_\w+|PR_(?:GET|SET)_\w+|SECCOMP_(?:MODE|SET|FILTER)\w*|AUDIT_ARCH\w*|"
    r"LANDLOCK_\w+|DT_(?:UNKNOWN|FIFO|CHR|DIR|BLK|REG|LNK|SOCK|WHT)|"
    r"F_(?:DUPFD\w*|GETFD|SETFD|GETFL|SETFL)|ARCH_(?:SET|GET)_\w+|PROT_\w+|"
    r"(?:TFD_)?TIMER_ABSTIME|FD_CLOEXEC|WNOHANG|WUNTRACED|WCONTINUED|CLONE_\w+|"
    r"SIG(?:KILL|SEGV|PIPE|ALRM|CHLD|CONT|URG|WINCH|STOP|TSTP|TTIN|TTOU|_\w+|ACTION_\w+|INFO_\w+)|"
    r"SA_\w+|SI_(?:USER|TKILL)|CLD_\w+|SS_\w+|MINSIGSTKSZ|FPSIMD_\w+|MSG_\w+|ITIMER_\w+|"
    r"RLIMIT_\w+|RLIM_INFINITY|UTIME_(?:NOW|OMIT)|SYNC_FILE_RANGE_\w+|LOCK_(?:SH|EX|NB|UN)|F_(?:OFD_)?(?:GETLK|SETLKW?)|F_(?:RD|WR|UN)LCK|L_(?:TYPE|WHENCE|START|LEN|PID)|FLOCK_BYTES|CLOSE_RANGE_\w+|MFD_\w+|F_(?:ADD|GET)_SEALS|F_SEAL_\w+|[RWX]_OK|RENAME_(?:NOREPLACE|EXCHANGE|WHITEOUT)|"
    r"RESOLVE_\w+|STATX_\w+|_LINUX_CAPABILITY_\w+|S_IF\w+|(?:PROC_SUPER|SYSFS|TMPFS|PIPEFS|SOCKFS|ANON_INODE_FS)_MAGIC|"
    r"__W(?:NOTHREAD|ALL|CLONE)|ST_\w+|STAT_\w+|GRND_\w+|MADV_\w+|FUTEX_\w+|STX_\w+|STATFS_\w+|RU_\w+|MSGHDR_\w+|"
    r"MAP_(?:SHARED\w*|PRIVATE|FIXED\w*|ANONYMOUS|ANON|NORESERVE|POPULATE|STACK|LOCKED|"
    r"GROWSDOWN|DENYWRITE|EXECUTABLE|FILE|HUGETLB|SYNC))$"
)
# Independent expectations from open(2), NOTES, File access mode.
ACCESS = ("O_RDONLY", "O_WRONLY", "O_RDWR")
ACCESS_PUBLISHED = ("O_RDONLY", "O_WRONLY", "O_RDWR", "O_ACCMODE")
SOURCE = "https://man7.org/linux/man-pages/man2/open.2.html#NOTES"
ABSENT_SYSCALL_SOURCE = "https://man7.org/linux/man-pages/man2/syscalls.2.html#NOTES"
ABSENT_FLAG_SOURCES = {
    ("aarch64", "arch_prctl"): "https://man7.org/linux/man-pages/man2/arch_prctl.2.html#CONFORMING_TO",
    ("x86_64", "signal_fp"): "https://man7.org/linux/man-pages/man2/sigreturn.2.html#NOTES",
}
LAYOUT_SPECS = {
    "stat": layout_probe.FIELDS,
    "epoll_event": layout_probe.EPOLL_FIELDS,
    "utsname": layout_probe.UTSNAME_FIELDS,
    "iovec": layout_probe.IOVEC_FIELDS,
    "pipefd_pair": layout_probe.PIPEFD_PAIR_FIELDS,
    **layout_probe.SHARED_FIELDS,
}
DIVERGENT_LAYOUTS = ("stat", "epoll_event")


def _reject_json_constant(token):
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _load_json(path):
    if path.is_symlink():
        raise ValueError(f"symlinked JSON input refused: {path.name}")
    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=gen.unique_object,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"malformed JSON in {path.name}: {exc}") from exc


def _json_kind(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return value.__class__.__qualname__


def _exact_equal(left, right):
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_exact_equal(left[k], right[k]) for k in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_exact_equal(a, b) for a, b in zip(left, right))
    return _json_kind(left) == _json_kind(right) and left == right


def _exact_row_equal(row, expected):
    return isinstance(row, dict) and _exact_equal(row, expected)


def check_registry(rows):
    if (not isinstance(rows, dict)
            or set(rows) != {"schema", "reference", "paths", "policy", "flags", "syscalls", "layouts"}
            or type(rows["schema"]) is not int or rows["schema"] != 1 or rows["reference"] != "graft-v1"
            or not isinstance(rows["syscalls"], list) or not isinstance(rows["flags"], list)
            or not isinstance(rows["layouts"], list) or not isinstance(rows["paths"], dict)
            or not isinstance(rows["policy"], dict)
            or any(not isinstance(r, dict) for r in rows["syscalls"])
            or any(not isinstance(r, dict) for r in rows["flags"])
            or any(not isinstance(r, dict) for r in rows["layouts"])):
        raise ValueError("unsupported ABI registry")
    census = _load_json(CENSUS)
    observed = _load_json(CONSTANTS)
    census_union = set(census["x86_64"]["syscalls"]) | set(census["aarch64"]["syscalls"])
    if len(rows["syscalls"]) != len(census_union) or {r.get("name") for r in rows["syscalls"]} != census_union:
        raise ValueError("wrong syscall inventory")
    numbered = [r for r in rows["syscalls"] if r.get("x86_64_source") == "probe:graft-v1-x86_64"]
    const_syscalls = [r for r in rows["syscalls"] if r.get("x86_64_source") == "probe:constants-v1-x86_64"]
    census_syscalls = [r for r in rows["syscalls"] if r.get("x86_64_source") == "probe:census-v1-x86_64"]
    if (len(numbered) != 22 or {r["name"] for r in numbered} != set(probe.CALLS)
            or len(numbered) + len(const_syscalls) + len(census_syscalls) != len(census_union)):
        raise ValueError("wrong syscall inventory")
    expected_source_prefix = {
        "probe:graft-v1-x86_64": "probe:graft-v1-",
        "probe:constants-v1-x86_64": "probe:constants-v1-",
        "probe:census-v1-x86_64": "probe:census-v1-",
    }
    for row in rows["syscalls"]:
        name = row["name"]
        group = row.get("group")
        args = row.get("args")
        if (group not in gen.VALID_SYSCALL_GROUPS
                or not isinstance(args, list) or len(args) > 6
                or any(a not in gen.VALID_ARG_KINDS for a in args)):
            raise ValueError(f"wrong syscall classification {name}")
        status = row.get("status")
        if status == "refused":
            if (type(row.get("tier")) is not int or row["tier"] != 4
                    or type(row.get("target_tier")) is not int or row["target_tier"] != 4
                    or group != "refused_by_design"
                    or row.get("refusal_errno") not in gen.VALID_REFUSAL_ERRNOS):
                raise ValueError(f"wrong refused syscall {name}")
            if row in numbered or row in const_syscalls:
                raise ValueError("wrong syscall inventory")
        elif status == "absent":
            if ("tier" in row or "refusal_errno" in row or group == "refused_by_design"
                    or ("target_tier" in row and (type(row["target_tier"]) is not int or not 0 <= row["target_tier"] <= 3))
                    or (group == "unclassified_absent" and "target_tier" in row)):
                raise ValueError(f"wrong absent syscall {name}")
        else:
            raise ValueError("wrong syscall inventory")
        src_prefix = expected_source_prefix[row["x86_64_source"]]
        for isa in ARCHES:
            isa_calls = census[isa]["syscalls"]
            if name in isa_calls:
                nr = row.get(f"{isa}_nr")
                if type(nr) is not int or nr != isa_calls[name]:
                    raise ValueError(f"wrong census syscall {isa}.{name}")
                if row.get(f"{isa}_source") != f"{src_prefix}{isa}":
                    raise ValueError(f"wrong census syscall source {isa}.{name}")
            else:
                if f"{isa}_nr" in row or row.get(f"{isa}_source") != ABSENT_SYSCALL_SOURCE:
                    raise ValueError(f"wrong absent ISA syscall {isa}.{name}")
    # Strip classification keys when verifying exact constants-v1 provenance on the 63 constant syscalls.
    stripped_const = [
        {k: v for k, v in r.items() if k not in ("group", "target_tier", "args")}
        for r in const_syscalls
    ]
    check_constant_rows(stripped_const, observed, "syscalls",
                        {"syscalls": constant_probe.expected_syscalls("x86_64")})
    flags = [r for r in rows["flags"] if r.get("group") == "open" and r.get("name") in ACCESS_PUBLISHED]
    # Each ISA may have constants that the other has not.
    per_isa = [constant_flags(isa) for isa in ARCHES]
    check_constant_rows([r for r in rows["flags"] if r not in flags], observed, "flags",
                        {group: dict.fromkeys(n for names in per_isa for n in names[group]) for group in per_isa[0]})
    if not isinstance(flags, list) or len(flags) != len(ACCESS_PUBLISHED):
        raise ValueError("wrong access mode inventory")
    for value, name in enumerate(ACCESS_PUBLISHED):
        expected = {"group": "open", "name": name}
        for isa in ARCHES:
            expected.update({f"{isa}_value": value, f"{isa}_source": SOURCE})
        if not any(_exact_row_equal(row, expected) for row in flags):
            raise ValueError(f"wrong access mode {name}")
    check_layout_rows(rows["layouts"], _load_json(LAYOUTS))
    if set(rows["paths"]) != set(PATHS):
        raise ValueError("missing or unreviewed path")
    if not _exact_row_equal(rows["policy"], dict(unknown_after_filter="absent:ENOSYS", missing_path="absent:ENOENT",
                                                 hidden_device="/dev/kvm", hidden_tier=4,
                                                 hidden_result="refused:ENOENT")):
        raise ValueError("unknown or refused operation changed")
    required = set()
    for tier, name in enumerate(PATHS):
        row = rows["paths"][name]
        if type(row.get("tier")) is not int or row["tier"] != tier:
            raise ValueError(f"{name}: wrong tier")
        for isa in ARCHES:
            if row.get(isa) != f"{PROBE}#proc_{name}":
                raise ValueError(f"{name}: missing or wrong source for {isa}")
            for outcome in ("one_byte", "not_found"):
                required.add((isa, tier, name, outcome))
        if set(row) != {"tier", *ARCHES}:
            raise ValueError(f"{name}: unsupported ABI fact")
    return required


def check_constant_rows(rows, observed, section, groups):
    """One row per observed constant, each ISA bound to its own constants observation."""
    wanted = [(group, name) for group, names in groups.items() for name in names]
    if len(rows) != len(wanted):
        raise ValueError(f"wrong constant {section} inventory")
    if "sock" in groups:
        for isa in ARCHES:
            kinds = observed[isa]["sock"]
            packet, mask = kinds.get("SOCK_PACKET"), kinds.get("SOCK_TYPE_MASK")
            if (set(kinds) != set(constant_probe.SOCK)
                    or any(type(v) is not int for v in kinds.values())
                    or len(set(kinds.values())) != len(kinds)
                    or not 0 < packet < mask < 32 or mask & (mask + 1)
                    or any(not 0 < v < packet for k, v in kinds.items()
                           if k not in ("SOCK_PACKET", "SOCK_TYPE_MASK"))):
                raise ValueError("wrong socket type field")
    if "shutdown" in groups:
        for isa in ARCHES:
            modes = observed[isa]["shutdown"]
            if (set(modes) != {"SHUT_RD", "SHUT_WR", "SHUT_RDWR"}
                    or any(type(v) is not int or not 0 <= v < 2**31 for v in modes.values())
                    or len(set(modes.values())) != 3):
                raise ValueError("wrong shutdown modes")
    key = "nr" if section == "syscalls" else "value"
    named = {}
    for row in rows:
        named.setdefault(row.get("name"), []).append(row)
    for group, name in wanted:
        expected = {"name": name, **({"status": "absent"} if section == "syscalls" else {"group": group})}
        for isa in ARCHES:
            isa_group = observed[isa][group]
            if name in isa_group:
                if type(isa_group[name]) is not int:
                    raise ValueError(f"wrong constant {group}.{name}")
                if group == "dirent" and not 0 < isa_group[name] < 256:
                    raise ValueError(f"wrong constant {group}.{name}")
                expected.update({f"{isa}_{key}": isa_group[name],
                                 f"{isa}_source": f"probe:constants-v1-{isa}"})
            elif isa == "aarch64" and section == "syscalls" and name in constant_probe.SYSCALLS_X86_ONLY:
                expected[f"{isa}_source"] = ABSENT_SYSCALL_SOURCE
            elif section == "flags" and (isa, group) in ABSENT_FLAG_SOURCES:
                expected[f"{isa}_source"] = ABSENT_FLAG_SOURCES[isa, group]
            else:
                raise ValueError(f"wrong constant {group}.{name}")
        if sum(_exact_row_equal(row, expected) for row in named.get(name, ())) != 1:
            raise ValueError(f"wrong constant {group}.{name}")


def camel(name):
    return "".join(part.capitalize() for part in name.split("_"))


def _extract_block(text, start_delim, end_delim=None):
    if start_delim not in text:
        raise ValueError(f"missing module block {start_delim.strip()!r}")
    rest = text.split(start_delim, 1)[1]
    if end_delim is None:
        return rest
    if end_delim not in rest:
        raise ValueError(f"unterminated module block {start_delim.strip()!r}")
    return rest.split(end_delim, 1)[0]


def check_consumer(module, rows):
    """Parse the consumed module independently: every row decodes on its ISA and every flag/layout is typed."""
    variants = re.findall(r"^    (\w+),$", _extract_block(module, "pub enum Syscall {", "}"), re.M)
    if sorted(variants) != sorted(camel(r["name"]) for r in rows["syscalls"]):
        raise ValueError("wrong call set")
    common = _extract_block(module, "\npub mod common {\n", "\n}\n")
    consts = re.findall(r"^        pub const (\w+): (\w+) = (-?\d+);$", common, re.M)
    expected_common = []
    expected_per_isa = {isa: [] for isa in ARCHES}
    for row in rows["flags"]:
        present = {isa: row[f"{isa}_value"] for isa in ARCHES if f"{isa}_value" in row}
        kind = CONSTANT_TYPES.get(row["group"], "u64")
        if len(present) == len(ARCHES) and len(set(present.values())) == 1:
            expected_common.append((row["name"], kind, str(next(iter(present.values())))))
        else:
            for isa, val in present.items():
                expected_per_isa[isa].append((row["name"], kind, str(val)))
    if sorted(consts) != sorted(expected_common):
        raise ValueError("common flags differ from the registry")
    # Check the width and offset named by every shared field against the
    # observation itself, independently of the generator's offset differences.
    observed = _load_json(LAYOUTS)
    for name, fields in layout_probe.SHARED_FIELDS.items():
        measured = [observed[isa]["layouts"][name] for isa in ARCHES]
        sub = common.partition(f"        pub mod {name} {{\n")[2].partition("\n        }")[0]
        if not _exact_equal(measured[0], measured[1]):
            if sub:
                raise ValueError(f"ISA-specific layout {name} in common")
            continue
        uses = f"pub use super::super::super::{ARCHES[0]}::layout::{name}::*;"
        want = [f"pub const {key.upper()}: super::Field<STRIDE, {key.upper()}_OFFSET, "
                f"{measured[0]['fields'][key]['span']}> = super::Field;" for key in fields]
        if [line.strip() for line in sub.splitlines()] != [uses, *want]:
            raise ValueError(f"common layout {name} differs from the observation")
    if "CONSOLE_TERMIOS" in common:
        raise ValueError("console settings in common")
    for isa in ARCHES:
        block = _extract_block(module, f"\npub mod {isa} {{\n", "\n}\n")
        check_console(block, isa, observed[isa])
        arms = re.findall(r"^            (\d+) => Some\(Syscall::(\w+)\),$", block, re.M)
        expected = sorted(
            (str(r[f"{isa}_nr"]), camel(r["name"]))
            for r in rows["syscalls"]
            if f"{isa}_nr" in r
        )
        if sorted(arms) != expected or block.count("_ => None,") != 1:
            raise ValueError(f"{isa} lookup does not cover its rows")
        isa_consts = re.findall(r"^        pub const (\w+): (\w+) = (-?\d+);$", block, re.M)
        if sorted(isa_consts) != sorted(expected_per_isa[isa]):
            raise ValueError(f"{isa} flags differ from the registry")
        layout_block = _extract_block(block, "\n    pub mod layout {\n")
        for lname in LAYOUT_SPECS:
            sub = _extract_block(layout_block, f"        pub mod {lname} {{\n", "\n        }")
            lpairs = re.findall(r"^            pub const (\w+): usize = (\d+);$", sub, re.M)
            lconsts = dict(lpairs)
            lrows = [r for r in rows["layouts"] if r["name"] == lname]
            want = {
                "STRIDE": str(lrows[0][f"{isa}_stride"]),
                "ALIGN": str(lrows[0][f"{isa}_align"]),
                **{f"{r['field'].upper()}_OFFSET": str(r[f"{isa}_offset"]) for r in lrows},
            }
            if len(lpairs) != len(lconsts) or lconsts != want:
                raise ValueError(f"{isa} layout {lname} differs from the registry")


_RUST_LEX_START = re.compile(
    r"//[^\n]*|/\*|(?<![A-Za-z0-9_])[bc]?r#*\"|(?<![A-Za-z0-9_])[bc]?\"|'"
)
_RUST_BLOCK_TOKEN = re.compile(r"/\*|\*/")
_RUST_STR_TOKEN = re.compile(r'\\.|"', re.S)


def _lex_rust(text, *, strip_line_comments=False, strip_strings=False):
    """Single-pass Rust lexer preserving line counts across comments, strings, and char literals.

    Handles nested block comments (`/* /* ... */ */`), line comments (`// ...`),
    raw/byte/C strings (`"..."`, `b"..."`, `c"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`),
    and char/byte-char literals so string contents like `"/*"` or `"//"` can never hide code.
    """
    out = []
    i, n = 0, len(text)
    while i < n:
        m = _RUST_LEX_START.search(text, i)
        if m is None:
            out.append(text[i:])
            break
        if m.start() > i:
            out.append(text[i:m.start()])
        tok = m.group(0)
        if tok.startswith("//"):
            if not strip_line_comments:
                out.append(tok)
            i = m.end()
        elif tok == "/*":
            depth = 1
            pos = m.end()
            while depth > 0:
                bm = _RUST_BLOCK_TOKEN.search(text, pos)
                if bm is None:
                    pos = n
                    break
                depth += 1 if bm.group(0) == "/*" else -1
                pos = bm.end()
            newlines = text.count("\n", m.start(), pos)
            out.append("\n" * newlines if newlines else " ")
            i = pos
        elif tok.endswith('"') and "r" in tok:
            end_seq = '"' + ("#" * tok.count("#"))
            end_pos = text.find(end_seq, m.end())
            pos = n if end_pos == -1 else end_pos + len(end_seq)
            if strip_strings:
                out.append("\n" * text.count("\n", m.start(), pos) + " ")
            else:
                out.append(text[m.start():pos])
            i = pos
        elif tok.endswith('"'):
            pos = m.end()
            while pos < n:
                sm = _RUST_STR_TOKEN.search(text, pos)
                if sm is None:
                    pos = n
                    break
                pos = sm.end()
                if sm.group(0) == '"':
                    break
            if strip_strings:
                out.append("\n" * text.count("\n", m.start(), pos) + " ")
            else:
                out.append(text[m.start():pos])
            i = pos
        else:
            # Single quote: escaped char literal (`'\''`, `'\\'`, `'\x41'`, `'\u{1234}'`),
            # simple char literal (`'a'`), or lifetime (`'static`).
            end_start = m.end()
            if end_start + 1 < n and text[end_start] == "\\" and text[end_start + 1] != "\n":
                j = text.find("'", end_start + 2)
                nl = text.find("\n", end_start)
                if j != -1 and (nl == -1 or j < nl):
                    out.append(" " if strip_strings else text[m.start():j + 1])
                    i = j + 1
                    continue
            elif end_start + 1 < n and text[end_start + 1] == "'" and text[end_start] != "\n":
                out.append(" " if strip_strings else text[m.start():end_start + 2])
                i = end_start + 2
                continue
            out.append("'")
            i = end_start
    return "".join(out)


def _strip_rust_block_comments(text):
    """Replace Rust block comments /* ... */ (including nested) while preserving line count and // comments."""
    return _lex_rust(text, strip_line_comments=False, strip_strings=False)


def _strip_rust_code(text):
    """Strip Rust comments (// and nested /* ... */) and string/char literals while preserving line count."""
    return _lex_rust(text, strip_line_comments=True, strip_strings=True)


def consumer_bypasses(text):
    """Every way Tier 0 could hold an ABI value, mask, or record layout outside the generated tables."""
    unblocked = _strip_rust_block_comments(text)
    uncommented = _lex_rust(text, strip_line_comments=True, strip_strings=False)
    code_only = _strip_rust_code(text)
    found = [
        f"line {i}: {m[1]}"
        for i, line in enumerate(code_only.splitlines(), 1)
        for m in re.finditer(r"(?<![A-Za-z0-9_])const\s+(\w+)\s*:", line)
        if ABI_NAME.match(m[1])
    ]
    found += [f"line {i}: numbered dispatch" for i, line in enumerate(unblocked.splitlines(), 1)
              if re.search(r"TargetIsa::(?:X86_64|Aarch64)\s*,\s*\d", line)]
    inline_layout_patterns = (
        (r"\bflags\s*&\s*(?:3|0x3|0o3)\b", "inline O_ACCMODE mask"),
        (r"\[\s*0u8\s*;\s*390\s*\]", "inline utsname buffer size"),
        (r"\bidx\s*\*\s*65\b", "inline utsname field stride"),
        (r"\bi\s*\*\s*16\b", "inline iovec stride multiply"),
        (r"\bentry_va\.wrapping_add\(\s*8\s*\)", "inline iovec iov_len offset"),
        (r"\bpair_bytes\s*=\s*\[\s*0u8\s*;\s*8\s*\]", "inline pipefd_pair buffer size"),
        (r"\bpair_bytes\[\s*(?:0\.\.4|4\.\.8)\s*\]", "inline pipefd_pair slice"),
    )
    for i, code in enumerate(code_only.splitlines(), 1):
        for pattern, label in inline_layout_patterns:
            if re.search(pattern, code):
                found.append(f"line {i}: {label}")
    for needle in ("pub mod linux_abi;", "linux_abi::x86_64::lookup(nr)", "linux_abi::aarch64::lookup(nr)",
                   "pub use linux_abi::Syscall as Tier0Call;",
                   "O_ACCMODE",
                   "linux_abi::x86_64::layout::utsname", "linux_abi::aarch64::layout::utsname",
                   "linux_abi::x86_64::layout::iovec", "linux_abi::aarch64::layout::iovec",
                   "linux_abi::x86_64::layout::pipefd_pair", "linux_abi::aarch64::layout::pipefd_pair"):
        if needle not in uncommented:
            found.append(f"missing {needle}")
    return found


def boot_file_bypasses(label, text):
    """Scan one fos-boot source file for handwritten Linux ABI constants or numbered syscall tables."""
    unblocked = _strip_rust_block_comments(text)
    code_only = _strip_rust_code(text)
    found = [
        f"{label}:{i}: {m[1]}"
        for i, line in enumerate(code_only.splitlines(), 1)
        for m in re.finditer(r"(?<![A-Za-z0-9_])const\s+(\w+)\s*:", line)
        if ABI_NAME.match(m[1])
    ]
    found += [
        f"{label}:{i}: numbered dispatch"
        for i, line in enumerate(unblocked.splitlines(), 1)
        if re.search(r"TargetIsa::(?:X86_64|Aarch64)\s*,\s*\d", line)
    ]
    found += [
        f"{label}:{i}: handwritten LinuxSyscall enum"
        for i, line in enumerate(code_only.splitlines(), 1)
        if re.search(r"\benum\s+LinuxSyscall\b", line)
    ]
    if label in ("calls.rs", "console.rs", "wait_calls.rs", "signal_calls.rs", "nucleus/signal.rs",
                 "nucleus.rs"):
        # A cfg(test) item can be followed by production code. Keep all
        # lines, including continuations of a type or a slice expression.
        code = code_only
        if label == "nucleus.rs":
            rules = (
                (r"\bfrom_timespec\s*\([^;{}]*?\+\s*16(?:_?usize)?\b", "handwritten timespec size"),
            )
        else:
            width = r"(?:8|12|16|24|32|36)(?:_?usize)?\s*\]"
            rules = (
                (r"\bsize_of\s*::\s*<\s*Polled\s*>", "host pollfd size"),
                (r"=\s*\[\s*0(?:_?u8)?\s*;\s*" + width, "handwritten structure size"),
                (r"(?::|->)\s*(?:&\s*(?:mut\s+)?)?\[\s*u8\s*;\s*" + width, "handwritten structure type"),
            )
        for pattern, reason in rules:
            for hit in re.finditer(pattern, code):
                line = code.count("\n", 0, hit.start()) + 1
                found.append(f"{label}:{line}: {reason}")
    return found


def stat_bypasses(text):
    """fos-k2d41: the lab and fos-boot have `struct stat` and `struct statx` written in one place, from the generated layouts."""
    uncommented = _lex_rust(text, strip_line_comments=True, strip_strings=False)
    needles = ("linux_abi::x86_64::{layout::stat as at,", "linux_abi::aarch64::{layout::stat as at,")
    return boot_file_bypasses("stat_calls.rs", text) + [f"missing {needle}" for needle in needles if needle not in uncommented]


def wait_bypasses(text):
    """fos-6ne5g: the same for `struct epoll_event`, whose fields are at other places on each ISA."""
    uncommented = _lex_rust(text, strip_line_comments=True, strip_strings=False)
    needles = [f" {isa}::layout::epoll_event::{{DATA_OFFSET, EVENTS_OFFSET, STRIDE}}" for isa in ARCHES]
    return boot_file_bypasses("wait_calls.rs", text) + [f"missing {needle}" for needle in needles if needle not in uncommented]


def boot_consumer_bypasses(src_dir=BOOT_SRC, *, nucleus_override=None):
    """Every way fos-boot could hold a Linux ABI constant, layout, or dispatch outside linux_abi."""
    found = []
    if src_dir.is_symlink():
        return [f"{src_dir.name}: symlinked source directory"]
    rs_paths = []
    for dirpath, dirnames, filenames in os.walk(src_dir, followlinks=False):
        dir_p = Path(dirpath)
        kept_dirs = []
        for dname in sorted(dirnames):
            sub = dir_p / dname
            if sub.is_symlink():
                found.append(f"{sub.relative_to(src_dir).as_posix()}: symlinked source directory")
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            if fname.endswith(".rs"):
                fpath = dir_p / fname
                if fpath.is_symlink():
                    found.append(f"{fpath.relative_to(src_dir).as_posix()}: symlinked source file")
                else:
                    rs_paths.append(fpath)
    for path in sorted(rs_paths):
        text = nucleus_override if (nucleus_override is not None and path == BOOT_NUCLEUS) else path.read_text(encoding="utf-8")
        found.extend(boot_file_bypasses(path.relative_to(src_dir).as_posix(), text))
    nucleus_text = nucleus_override if nucleus_override is not None else BOOT_NUCLEUS.read_text(encoding="utf-8")
    nucleus_uncommented = _lex_rust(nucleus_text, strip_line_comments=True, strip_strings=False)
    nucleus_code = _strip_rust_code(nucleus_text)
    for needle in (
        "fos_nucleus_region::graft_tier0::linux_abi",
        "linux_abi::x86_64::lookup(nr)",
        "linux_abi::aarch64::lookup(nr)",
        "linux_abi::x86_64::open::O_DIRECTORY",
        "linux_abi::aarch64::open::O_DIRECTORY",
        "stat_calls::answer(",
        "wait_calls::answer(",
        "linux_abi::x86_64::audit::AUDIT_ARCH",
        "linux_abi::aarch64::audit::AUDIT_ARCH",
        "landlock_access_fs::{",
    ):
        if needle not in nucleus_uncommented:
            found.append(f"missing {needle}")
    # fos-o8r8d: every Landlock FS right must come from generated landlock_access_fs::{...}
    # and no locally renamed handwritten const may feed linux_landlock_check_path.
    ll_import_match = re.search(r"landlock_access_fs::\{([^}]*)\}", nucleus_code, re.S)
    ll_import_body = ll_import_match.group(1) if ll_import_match else ""
    for ll_name in constant_probe.LANDLOCK_ACCESS_FS:
        if not re.search(rf"\b{ll_name}\b", ll_import_body):
            found.append(f"missing landlock_access_fs::{ll_name}")
    allowed_ll_ident = re.compile(r"^(?:0|ll_access|LINUX_LANDLOCK_ACCESS_FS_[A-Z_]+|if|else|remove_dir)$")
    ll_token_re = re.compile(
        r"\b0[bB][01_]+(?:[ui](?:8|16|32|64|128|size))?\b"
        r"|\b0[oO][0-7_]+(?:[ui](?:8|16|32|64|128|size))?\b"
        r"|\b0[xX][0-9a-fA-F_]+(?:[ui](?:8|16|32|64|128|size))?\b"
        r"|\b[0-9][0-9_]*(?:[ui](?:8|16|32|64|128|size))?\b"
        r"|\b[A-Za-z_][A-Za-z0-9_]*\b"
    )
    for m in re.finditer(r"linux_landlock_check_path\s*\(([^;]+?)\)\s*(?:\?|\{|$)", nucleus_code, re.S):
        body = m.group(1)
        if "proc:" in body or "needed:" in body:
            continue
        # Extract the 4th comma-separated argument (outside nested parens/braces).
        depth = 0
        parts = []
        start = 0
        for idx, ch in enumerate(body):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                parts.append(body[start:idx].strip())
                start = idx + 1
        parts.append(body[start:].strip())
        if len(parts) >= 4:
            needed_expr = parts[3]
            line_no = nucleus_code[:m.start()].count("\n") + 1
            for tok in ll_token_re.findall(needed_expr):
                if not allowed_ll_ident.fullmatch(tok):
                    found.append(f"nucleus.rs:{line_no}: non-generated landlock right {tok}")
    return found


def check_layout_rows(rows, observed):
    """One row per observed field, each ISA bound to its own sentinel observation."""
    total_fields = sum(len(fields) for fields in LAYOUT_SPECS.values())
    if not isinstance(rows, list) or len(rows) != total_fields:
        raise ValueError("wrong layout inventory")
    for lname, fields in LAYOUT_SPECS.items():
        for name in fields:
            expected = {"name": lname, "field": name}
            for isa in ARCHES:
                record = observed[isa]["layouts"][lname]
                offset = record["fields"][name]["offset"]
                stride = record["stride"]
                align = record["align"]
                if type(offset) is not int or type(stride) is not int or type(align) is not int:
                    raise ValueError(f"wrong layout {lname}.{name}")
                expected.update({f"{isa}_offset": offset, f"{isa}_stride": stride,
                                 f"{isa}_align": align, f"{isa}_source": f"probe:sentinel-v1-{isa}"})
                if lname == "kernel_termios":
                    end = offset + record["fields"][name]["span"]
                    expected[f"{isa}_console"] = bytes.fromhex(observed[isa]["console"])[offset:end].hex()
            if sum(_exact_row_equal(row, expected) for row in rows) != 1:
                raise ValueError(f"wrong layout {lname}.{name}")


def check_console(module, isa, observed):
    prefix = "pub const CONSOLE_TERMIOS:"
    size = observed["layouts"]["kernel_termios"]["stride"]
    values = list(bytes.fromhex(observed["console"]))
    actual = [line.strip() for line in module.splitlines() if line.strip().startswith(prefix)]
    if len(values) != size or actual != [f"{prefix} [u8; {size}] = {values};"]:
        raise ValueError(f"{isa}: wrong console settings")


def generated_layouts(module, isa, layouts):
    """Read back each field by full name. One layout name can prefix another."""
    expected = []
    for lname, layout in layouts.items():
        for name, field in layout["fields"].items():
            prefix = f"LAYOUT_{lname.upper()}_{name.upper()}"
            for key, value in (("OFFSET", field["offset"]), ("STRIDE", layout["stride"]),
                               ("ALIGN", layout["align"])):
                expected.append(f"pub const {prefix}_{key}: usize = {value};")
    actual = [line for line in module.splitlines() if line.startswith("pub const LAYOUT_")
              and not line.startswith("pub const LAYOUT_FIELDS:")]
    if sorted(actual) != sorted(expected):
        raise ValueError(f"{isa}: wrong generated layout")
    return sum(len(record["fields"]) for record in layouts.values())


def generated_modes(module, isa, digest):
    for key, value in (("ARCH", isa), ("REGISTRY_SHA256", digest)):
        if module.splitlines().count(f'pub const {key}: &str = "{value}";') != 1:
            raise ValueError(f"{isa}: wrong {key}")
    constants = [(k, v) for k, v in re.findall(r"^pub const FLAG_(\w+): u64 = (\d+);$", module, re.M)
                 if k.removeprefix("OPEN_") in ACCESS_PUBLISHED]
    if sorted(constants) != sorted((f"OPEN_{name}", str(i)) for i, name in enumerate(ACCESS_PUBLISHED)):
        raise ValueError(f"{isa}: wrong generated constants")
    entries = [line.strip() for line in module.splitlines() if line.strip().startswith("FlagEntry {")
               and f'source: "{SOURCE}"' in line]
    expected = [f'FlagEntry {{ group: "open", name: "{name}", value: {i}, source: "{SOURCE}" }},'
                for i, name in enumerate(ACCESS_PUBLISHED)]
    if sorted(entries) != sorted(expected):
        raise ValueError(f"{isa}: wrong generated flag entries")
    return {key.removeprefix("OPEN_"): int(value) for key, value in constants}


def check_dispatch(module, isa, reference):
    """Walk the emitted number -> index -> entry chain, decoder, fuzzing, coverage and §14.2 reqs."""
    constants = re.findall(r"^pub const SYS_(\w+): u64 = (\d+);$", module, re.M)
    all_entries = re.findall(
        r'^    SyscallEntry \{ name: "(\w+)", tier: (Some\(4\)|None), status: "(absent|refused)", '
        r'number: (Some\(\d+\)|None), handler: "", probe: None, source: "([^"]+)", '
        r'group: "(\w+)", target_tier: (?:Some\(\d+\)|None), '
        r'refusal_errno: (?:Some\("(?:EPERM|ENOSYS)"\)|None), args: &\[[^\]]*\] \},$', module, re.M)
    arms = re.findall(r"^        SYS_(\w+) => SYSCALLS.get\((\d+)\),$", module, re.M)
    census = _load_json(CENSUS)
    expected_total = len(set(census["x86_64"]["syscalls"]) | set(census["aarch64"]["syscalls"]))
    if (not len(constants) == len(arms) == len(reference)
            or len(all_entries) != expected_total
            or len(dict(arms)) != len(arms) or len(dict(constants)) != len(constants)
            or module.count("_ => None,") != 1):
        raise ValueError("incomplete generated dispatch")
    lookup = dict(arms)
    values = dict(constants)
    for name, (number, source) in reference.items():
        symbol = name.upper()
        index = int(lookup.get(symbol, len(all_entries)))
        if (values.get(symbol) != str(number) or index >= len(all_entries)
                or (all_entries[index][0], all_entries[index][3], all_entries[index][4])
                != (name, f"Some({number})", source)):
            raise ValueError(f"wrong dispatch for {isa} {name}")
    absent_entries = [entry[0] for entry in all_entries if entry[3] == "None"]
    census_union = set(census["x86_64"]["syscalls"]) | set(census["aarch64"]["syscalls"])
    expected_absent = sorted(census_union - set(census[isa]["syscalls"]))
    if sorted(absent_entries) != expected_absent:
        raise ValueError(f"wrong absent syscalls for {isa}")
    fuzz_entries = re.findall(r'^    FuzzSyscallDesc \{ name: "(\w+)", number: (\d+),', module, re.M)
    if len(fuzz_entries) != len(reference):
        raise ValueError(f"incomplete fuzz descriptions for {isa}")
    req_ids = re.findall(r'^    NucleusInterfaceReq \{ id: "(GFT-REQ-\d+)",', module, re.M)
    if len(req_ids) != len(gen.NUCLEUS_INTERFACE_REQUIREMENTS):
        raise ValueError(f"incomplete nucleus interface requirements for {isa}")
    if "pub fn decode_after_filter(" not in module or "pub const COVERAGE_TIERS:" not in module:
        raise ValueError(f"missing decoder or coverage table for {isa}")


def dispatch_reference(isa, numbers):
    """The 22 traced numbers, constants-probe numbers, and remaining census numbers for this ISA."""
    extra = _load_json(CONSTANTS)[isa]["syscalls"]
    census_calls = _load_json(CENSUS)[isa]["syscalls"]
    out = {n: (v, f"probe:census-v1-{isa}") for n, v in census_calls.items()}
    out.update({n: (v, f"probe:constants-v1-{isa}") for n, v in extra.items()})
    out.update({n: (v, f"probe:graft-v1-{isa}") for n, v in numbers.items()})
    return out


def probe_census():
    """Observe the full per-ISA Linux syscall census afresh and compare with retained and generated."""
    expected_count = 0
    try:
        observation = census_probe.observe()
        isa = observation["isa"]
        retained = _load_json(CENSUS)[isa]
        expected_count = len(retained["syscalls"])
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        module = gen.render_rust_module(gen.validate_and_extract(rows, isa), digest)
        ref_v1 = gen.reference_numbers(isa)
        check_dispatch(module, isa, dispatch_reference(isa, ref_v1))
        first = next(
            (k for k in sorted(set(retained) | set(observation))
             if k not in retained or k not in observation or not _exact_equal(retained[k], observation[k])),
            None,
        )
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=expected_count, verified=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError) as error:
        print(json.dumps(dict(status="failed", expected=expected_count, verified=0, reason=str(error).split(" ")[-1])))
        return 1
    print(json.dumps(dict(isa=isa, source=observation["source"], registry_sha256=digest,
                          observer_sha256=observation["observer_sha256"],
                          status="passed" if first is None else "failed", first_difference=first,
                          expected=expected_count, verified=len(observation["syscalls"]) if first is None else 0,
                          module_sha256=hashlib.sha256(module.encode()).hexdigest())))
    return 0 if first is None else 1


def probe_dispatch():
    expected_count = 0
    try:
        observation = probe.observe()
        isa = observation["isa"]
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        module = gen.render_rust_module(gen.validate_and_extract(rows, isa), digest)
        ref = dispatch_reference(isa, probe.numbers(observation["events"]))
        expected_count = len(ref)
        check_dispatch(module, isa, ref)
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=expected_count, verified=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError):
        print(json.dumps(dict(status="failed", expected=expected_count, verified=0)))
        return 1
    print(json.dumps(dict(observation, status="passed", expected=expected_count, verified=expected_count,
                          registry_sha256=digest, module_sha256=hashlib.sha256(module.encode()).hexdigest())))
    return 0


PROBE_C = ROOT / "scripts/probe_linux_stat_raw.c"
ALLOWED_PROBE_C_INCLUDES = frozenset({"<stddef.h>", "<stdint.h>", "<stdlib.h>", "<string.h>"})


def _strip_c_comments(source_text):
    """Strip C // and /* ... */ comments outside string/char literals while preserving newlines."""
    out = []
    i, n = 0, len(source_text)
    while i < n:
        ch = source_text[i]
        nxt = source_text[i + 1] if i + 1 < n else ""
        if ch in ('"', "'"):
            quote = ch
            start = i
            i += 1
            while i < n:
                if source_text[i] == "\\":
                    i += 2
                    continue
                if source_text[i] == quote:
                    i += 1
                    break
                i += 1
            out.append(source_text[start:i])
            continue
        if ch == "/" and nxt == "/":
            while i < n and source_text[i] != "\n":
                i += 1
            out.append(" ")
            continue
        if ch == "/" and nxt == "*":
            end_pos = source_text.find("*/", i + 2)
            chunk = source_text[i:] if end_pos == -1 else source_text[i:end_pos + 2]
            out.append("\n" * chunk.count("\n") if "\n" in chunk else " ")
            i = n if end_pos == -1 else end_pos + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def compiled_probe_violations(source_text):
    """Audit the compiled stat probe for clean-room compliance: no composite types, ISO C11 headers only."""
    # Apply C translation phase 2 line-splicing before stripping comments outside string/char literals
    # so `// /*`, `"/*"\n#include <sys/stat.h>\n/* */`, or `#\\\ninclude` cannot erase or hide real C code.
    spliced = re.sub(r"\\\r?\n", "", source_text)
    stripped = _strip_c_comments(spliced)
    found = []
    if re.search(r"\b(?:struct|union)\b", stripped):
        found.append("composite_type_forbidden")
    includes = re.findall(r"^\s*#\s*include\s*(\S+)", stripped, re.M)
    if not includes:
        found.append("missing_includes")
    for inc in includes:
        if inc not in ALLOWED_PROBE_C_INCLUDES:
            found.append(f"forbidden_include:{inc}")
    for forbidden in ("sys/stat", "sys/syscall", "fcntl.h", "unistd.h", "linux/", "asm/"):
        if forbidden in stripped:
            found.append(f"forbidden_ref:{forbidden}")
    return found


def check_console_faults(observation):
    """Measure the writable prefix before a fault on the reference serial controls."""
    import ctypes
    import fcntl
    import mmap
    import termios

    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    number = observation["shared_calls"]["ioctl"]
    page = mmap.PAGESIZE
    word = ctypes.sizeof(ctypes.c_ulong)
    master, line = os.openpty()
    try:
        with mmap.mmap(-1, page * 2, flags=mmap.MAP_PRIVATE) as area:
            # All addresses belong to this anonymous mapping. The second
            # page remains readable so that a store past the edge is visible.
            edge = ctypes.addressof(ctypes.c_ubyte.from_buffer(area)) + page
            area[page:] = b"!" * page
            if lib.mprotect(ctypes.c_void_p(edge), ctypes.c_size_t(page), mmap.PROT_READ):
                raise OSError(ctypes.get_errno(), "mprotect")
            for key, request in (("kernel_termios", termios.TCGETS), ("winsize", termios.TIOCGWINSZ)):
                size = observation["layouts"][key]["stride"]
                full = fcntl.ioctl(line, request, bytes(size))
                for room in range(size + 2):
                    for sentinel in layout_probe.SENTINELS:
                        fill = bytes([sentinel])
                        area[:page] = fill * page
                        result = lib.syscall(ctypes.c_long(number), line, request, ctypes.c_void_p(edge - room))
                        if result == -1:
                            result = -ctypes.get_errno()
                        fault = room < size
                        written = min(room, size)
                        if fault and observation["isa"] == "aarch64" and room:
                            written = max(1, room // word * word)
                        expected = fill * (page - room) + full[:written] + fill * (room - written)
                        if (result != (-errno.EFAULT if fault else 0)
                                or area[:page] != expected or area[page:] != b"!" * page):
                            raise ValueError(f"console_copy_{key}_{room}")
    finally:
        os.close(line)
        os.close(master)


def probe_layouts():
    """Compare the local Linux observations with the retained measurements and generated tables."""
    total_fields = sum(len(fields) for fields in LAYOUT_SPECS.values())
    try:
        observation = layout_probe.observe()
        isa = observation["isa"]
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        module = gen.render_rust_module(gen.validate_and_extract(rows, isa), digest)
        verified = generated_layouts(module, isa, observation["layouts"])
        check_console(module, isa, observation)
        check_console_faults(observation)
        retained = _load_json(LAYOUTS)[isa]
        first = None
        for key in ("source", "isa", "embedding", "observer_sha256", "probe_c_sha256",
                    "alignments", "sentinels", "variants", "layouts", "console"):
            if not _exact_equal(retained[key], observation[key]):
                first = key
                break
        if first is None:
            libc = observation["libc"]
            cc = retained["cross_checks"].get(libc)
            if cc is None:
                first = f"cross_checks.{libc}"
            elif not _exact_equal(cc["call"], observation["call"]):
                first = f"cross_checks.{libc}.call"
            elif not _exact_equal(cc["events"], observation["events"]):
                first = f"cross_checks.{libc}.events"
            elif not _exact_equal(cc["shared_calls"], observation["shared_calls"]):
                first = f"cross_checks.{libc}.shared_calls"
            else:
                for cname in layout_probe.REQUIRED_COMPILERS:
                    exp_c = cc["compilers"][cname]
                    obs_c = observation["compilers"][cname]
                    if obs_c["byte_identical"] is not True:
                        first = f"cross_checks.{libc}.compilers.{cname}.byte_identical"
                        break
                    if not _exact_equal(exp_c["events"], obs_c["events"]):
                        first = f"cross_checks.{libc}.compilers.{cname}.events"
                        break
                    if not _exact_equal(exp_c["stat"], obs_c["stat"]):
                        first = f"cross_checks.{libc}.compilers.{cname}.stat"
                        break
                    if not _exact_equal(exp_c["shared"], obs_c["shared"]):
                        first = f"cross_checks.{libc}.compilers.{cname}.shared"
                        break
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=total_fields, verified=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError) as error:
        print(json.dumps(dict(status="failed", expected=total_fields, verified=0,
                              reason=str(error).split(" ")[-1])))
        return 1
    print(json.dumps(dict(isa=isa, source=observation["source"], registry_sha256=digest,
                          observer_sha256=observation["observer_sha256"],
                          probe_c_sha256=observation["probe_c_sha256"],
                          libc=observation["libc"], libc_version=observation["libc_version"],
                          call=observation["call"],
                          compilers={k: v["version"] for k, v in observation["compilers"].items()},
                          status="passed" if first is None else "failed", first_difference=first,
                          expected=total_fields, verified=verified,
                          module_sha256=hashlib.sha256(module.encode()).hexdigest())))
    return 0 if first is None else 1


def probe_constants():
    """Observe every consumed constant afresh on this Linux ISA; compare with retained and generated."""
    total = 0
    try:
        observation = constant_probe.observe()
        isa = observation["isa"]
        total = sum(len(v) for v in constant_flags(isa).values()) + len(constant_probe.expected_syscalls(isa))
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        extracted = {target: gen.validate_and_extract(rows, target) for target in ARCHES}
        module = gen.render_consumer_module(extracted, digest)
        check_consumer(module, rows)
        retained = _load_json(CONSTANTS)[isa]
        first = next(
            (key for key in sorted(set(retained) | set(observation))
             if key not in retained or key not in observation or not _exact_equal(retained[key], observation[key])),
            None,
        )
        if module != CONSUMER.read_text():
            first = first or "consumer_module"
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=total, verified=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError) as error:
        print(json.dumps(dict(status="failed", expected=total, verified=0, reason=str(error).split(" ")[-1])))
        return 1
    print(json.dumps(dict(isa=isa, source=observation["source"], registry_sha256=digest,
                          observer_sha256=observation["observer_sha256"],
                          status="passed" if first is None else "failed", first_difference=first,
                          expected=total, verified=total if first is None else 0,
                          module_sha256=hashlib.sha256(module.encode()).hexdigest())))
    return 0 if first is None else 1


def synthetic_runs(offsets, stride, mutate=None):
    """Sentinel buffers a kernel with this layout would leave, for analysis controls."""
    runs = []
    for index, variant in enumerate(layout_probe.VARIANTS):
        view = dict(st_size=variant["size"], st_mode=0o100000 | variant["mode"], st_nlink=variant["links"],
                    st_uid=variant["uid"], st_gid=variant["gid"], st_atime=variant["atime"][0],
                    st_atime_nsec=variant["atime"][1], st_mtime=variant["mtime"][0],
                    st_mtime_nsec=variant["mtime"][1])
        record = bytearray(stride)
        for name, (offset, width) in offsets.items():
            record[offset:offset + width] = view[name].to_bytes(width, "little")
        buffers = {}
        for alignment in layout_probe.ALIGNMENTS:
            for sentinel in layout_probe.SENTINELS:
                raw = bytearray([sentinel] * layout_probe.BUFFER)
                raw[alignment:alignment + stride] = record
                if mutate:
                    mutate(index, alignment, sentinel, raw)
                buffers[alignment, sentinel] = bytes(raw)
        runs.append((view, buffers))
    return runs


def probe_open_modes():
    isa = os.uname().machine
    if sys.platform != "linux" or isa not in ARCHES or sys.maxsize < 2**63 - 1 or not hasattr(os, "memfd_create"):
        print(json.dumps(dict(status="unavailable", isa=isa, expected=6, executed=0)))
        return 2
    try:
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        modes = generated_modes(gen.render_rust_module(gen.validate_and_extract(rows, isa), digest), isa, digest)
    except OSError:
        print(json.dumps(dict(status="unavailable", isa=isa, expected=6, executed=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError):
        print(json.dumps(dict(status="failed", isa=isa, reason="invalid_table", expected=6, executed=0)))
        return 1
    passed = executed = 0
    context = dict(embedding="Hosted", isa=isa, registry_sha256=digest,
                   generator_sha256=hashlib.sha256(Path(gen.__file__).read_bytes()).hexdigest(),
                   probe_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    try:
        for name in ACCESS:
            with os.fdopen(os.memfd_create("graft-mode"), "r+b", buffering=0) as seed:
                if seed.write(b"A") != 1:
                    raise OSError(errno.EIO, "short seed write")
                path = f"/proc/self/fd/{seed.fileno()}"
                # fdopen owns the reopened descriptor. Use raw pread/pwrite so a
                # refused operation reaches Linux even for the opposite mode.
                mode = {"O_RDONLY": "rb", "O_WRONLY": "wb", "O_RDWR": "r+b"}[name]
                with os.fdopen(os.open(path, modes[name]), mode, buffering=0) as reopened:
                    fd = reopened.fileno()
                    for op, allowed in (("read", name != "O_WRONLY"), ("write", name != "O_RDONLY")):
                        expected = "ok" if allowed else "EBADF"
                        try:
                            ok = os.pread(fd, 1, 0) == b"A" if op == "read" else os.pwrite(fd, b"B", 0) == 1
                            observed = "ok" if ok else "wrong_result"
                        except OSError as error:
                            observed = errno.errorcode.get(error.errno, "unknown_errno")
                        changed = op == "write" and allowed
                        if os.pread(seed.fileno(), 2, 0) != (b"B" if changed else b"A"):
                            observed = "unexpected_contents"
                        executed += 1
                        passed += expected == observed
                        print(json.dumps(dict(context, case=name, step=executed, operation=op,
                                              expected=expected, observed=observed)))
    except OSError as error:
        print(json.dumps(dict(context, status="unavailable", errno=error.errno, expected=6,
                              executed=executed, passed=passed)))
        return 1 if passed != executed else 2
    success = passed == executed == 6
    print(json.dumps(dict(context, status="passed" if success else "failed",
                          expected=6, executed=executed, passed=passed)))
    return 0 if success else 1


class GraftSpec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.digest = gen.load_toml_strict(REGISTRY)

    def test_layout_rows_trace_to_their_own_isa_observation(self):
        observed = json.loads(LAYOUTS.read_text())
        total_layouts = sum(len(fields) for fields in LAYOUT_SPECS.values())
        self.assertEqual(layout_probe.FIELD_COUNT, total_layouts)
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            self.assertEqual(len(gen.validate_and_extract(self.rows, isa)["layouts"]), total_layouts)
            for index, row in enumerate(self.rows["layouts"]):
                lname = row["name"]
                field = row["field"]
                mine = observed[isa]["layouts"][lname]["fields"][field]["offset"]
                theirs = observed[other]["layouts"][lname]["fields"][field]["offset"]
                stride = observed[isa]["layouts"][lname]["stride"]
                alt = theirs if theirs != mine else (mine + 4 if mine + 4 < stride else 0)
                if alt == mine:
                    alt = 1
                # An untraceable offset: the other ISA's where they diverge, else another in-bounds slot.
                for key, value, reason in ((f"{isa}_offset", alt, "UntraceableLayout"),
                                           (f"{isa}_source", f"probe:sentinel-v2-{isa}", "UntraceableLayout"),
                                           (f"{isa}_source", f"probe:sentinel-v1-{other}", "UnsupportedAbiSource"),
                                           (f"{isa}_source", "man:stat(3type)", "UnsupportedAbiSource")):
                    rows = copy.deepcopy(self.rows)
                    rows["layouts"][index][key] = value
                    with self.assertRaisesRegex(gen.ValidationError, f"layouts.{lname}.{field} .*{reason}"):
                        gen.validate_and_extract(rows, isa)
                    with self.assertRaisesRegex(ValueError, f"wrong layout {lname}.{field}"):
                        check_registry(rows)
                    self.assertEqual(len(gen.validate_and_extract(rows, other)["layouts"]), total_layouts)
                rows = copy.deepcopy(self.rows)
                del rows["layouts"][index]
                with self.assertRaisesRegex(gen.ValidationError, f"layouts.{lname}.{field} .*MissingLayoutField"):
                    gen.validate_and_extract(rows, isa)
                with self.assertRaisesRegex(ValueError, "wrong layout inventory"):
                    check_registry(rows)
            for name, fields in layout_probe.SHARED_FIELDS.items():
                # Double the whole stride so even a consistent, aligned
                # change across every field must fail its source check.
                changed = copy.deepcopy(self.rows)
                for row in changed["layouts"]:
                    if row["name"] == name:
                        row[f"{isa}_stride"] *= 2
                with self.assertRaisesRegex(gen.ValidationError, f"layouts.{name}.{fields[0]} .*UntraceableLayout"):
                    gen.validate_and_extract(changed, isa)
                with self.assertRaisesRegex(ValueError, f"wrong layout {name}.{fields[0]}"):
                    check_registry(changed)
                self.assertEqual(len(gen.validate_and_extract(changed, other)["layouts"]), total_layouts)
            # fos-zfp6a seeded control: changed iovec stride (16 -> 24) on all iovec rows fails admission.
            bad_iov = copy.deepcopy(self.rows)
            for row in bad_iov["layouts"]:
                if row["name"] == "iovec":
                    row[f"{isa}_stride"] = 24
            with self.assertRaisesRegex(gen.ValidationError, "layouts.iovec.iov_base .*UntraceableLayout"):
                gen.validate_and_extract(bad_iov, isa)
            with self.assertRaisesRegex(ValueError, "wrong layout iovec.iov_base"):
                check_registry(bad_iov)
            # fos-zfp6a seeded control: changed utsname field width (65 -> 64, stride 384) fails admission.
            bad_uts = copy.deepcopy(self.rows)
            for idx_u, row in enumerate(r for r in bad_uts["layouts"] if r["name"] == "utsname"):
                row[f"{isa}_offset"] = idx_u * 64
                row[f"{isa}_stride"] = 384
            with self.assertRaisesRegex(gen.ValidationError, "layouts.utsname.sysname .*UntraceableLayout"):
                gen.validate_and_extract(bad_uts, isa)
            with self.assertRaisesRegex(ValueError, "wrong layout utsname.sysname"):
                check_registry(bad_uts)

    def test_console_settings_are_bound_to_each_isa_and_compiler(self):
        observed = json.loads(LAYOUTS.read_text())
        extracted = {isa: gen.validate_and_extract(self.rows, isa) for isa in ARCHES}
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            module = gen.render_rust_module(extracted[isa], self.digest)
            check_console(module, isa, observed[isa])
            with self.assertRaisesRegex(ValueError, "wrong console settings"):
                check_console(module, isa, observed[other])
            for replacement in ("missing", "short", "swapped"):
                rows = copy.deepcopy(self.rows)
                row = next(r for r in rows["layouts"] if r["field"] == "c_cflag")
                key = f"{isa}_console"
                if replacement == "missing":
                    del row[key]
                elif replacement == "short":
                    row[key] = row[key][2:]
                else:
                    row[key] = row[f"{other}_console"]
                with self.assertRaisesRegex(gen.ValidationError, "kernel_termios.c_cflag .*UntraceableLayout"):
                    gen.validate_and_extract(rows, isa)
                with self.assertRaisesRegex(ValueError, "wrong layout kernel_termios.c_cflag"):
                    check_registry(rows)
                self.assertEqual(gen.validate_and_extract(rows, other), extracted[other])
            swapped = copy.deepcopy(extracted)
            swapped[isa]["console"] = extracted[other]["console"]
            with self.assertRaisesRegex(ValueError, f"{isa}: wrong console settings"):
                check_consumer(gen.render_consumer_module(swapped, self.digest), self.rows)
            extra = copy.deepcopy(self.rows)
            extra["layouts"][0][f"{isa}_console"] = "00"
            with self.assertRaisesRegex(gen.ValidationError, "UnknownField"):
                gen.validate_and_extract(extra, isa)

    def test_layouts_diverge_and_generated_offsets_match_each_observation(self):
        observed = json.loads(LAYOUTS.read_text())
        total_layouts = sum(len(fields) for fields in LAYOUT_SPECS.values())
        for lname in DIVERGENT_LAYOUTS:
            strides = {isa: observed[isa]["layouts"][lname]["stride"] for isa in ARCHES}
            self.assertNotEqual(strides["x86_64"], strides["aarch64"], lname)
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            module = gen.render_rust_module(gen.validate_and_extract(self.rows, isa), self.digest)
            self.assertEqual(generated_layouts(module, isa, observed[isa]["layouts"]), total_layouts)
            with self.assertRaisesRegex(ValueError, f"{isa}: wrong generated layout"):
                generated_layouts(module, isa, observed[other]["layouts"])
            # Both spellings must be checked, even when one prefixes the other.
            for block in ("CAP_DATA", "CAP_DATA_LEGACY"):
                for suffix in ("OFFSET", "STRIDE", "ALIGN"):
                    prefix = f"pub const LAYOUT_{block}_BYTES_{suffix}:"
                    line, = [s for s in module.splitlines() if s.startswith(prefix)]
                    for changed in ("", line + "\n" + line, re.sub(r"\d+;$", "1234;", line)):
                        with self.assertRaisesRegex(ValueError, f"{isa}: wrong generated layout"):
                            generated_layouts(module.replace(line, changed), isa, observed[isa]["layouts"])

    def test_layout_observation_rechecks_its_own_derivation(self):
        import tempfile
        original = json.loads(LAYOUTS.read_text())
        total_layouts = sum(len(fields) for fields in LAYOUT_SPECS.values())

        def corrupt(edit):
            data = copy.deepcopy(original)
            edit(data)
            return json.dumps(data)

        def fields(data):
            return data["aarch64"]["layouts"]["stat"]["fields"]

        cases = (
            corrupt(lambda d: fields(d)["st_uid"].update(offset=fields(d)["st_uid"]["offset"] + 1)),
            corrupt(lambda d: d["aarch64"]["layouts"]["stat"].update(align=4)),
            corrupt(lambda d: d["aarch64"]["layouts"]["stat"].update(stride=124)),
            corrupt(lambda d: d["aarch64"]["layouts"]["epoll_event"].update(align=4)),
            corrupt(lambda d: d["aarch64"]["layouts"]["epoll_event"]["fields"]["data"].update(offset=4)),
            # fos-zfp6a negative controls: changed utsname field width, iovec stride, pipefd_pair offset.
            corrupt(lambda d: d["aarch64"]["layouts"]["utsname"]["fields"]["nodename"].update(span=64)),
            corrupt(lambda d: d["aarch64"]["layouts"]["utsname"]["fields"]["nodename"].update(offset=64)),
            corrupt(lambda d: d["aarch64"]["layouts"]["utsname"].update(stride=384)),
            corrupt(lambda d: d["aarch64"]["layouts"]["iovec"].update(stride=20)),
            corrupt(lambda d: d["aarch64"]["layouts"]["iovec"]["fields"]["iov_len"].update(offset=4)),
            corrupt(lambda d: d["aarch64"]["layouts"]["pipefd_pair"].update(stride=10)),
            corrupt(lambda d: d["aarch64"]["layouts"]["pipefd_pair"]["fields"]["write_fd"].update(offset=2)),
            corrupt(lambda d: fields(d).pop("st_gid")),
            corrupt(lambda d: d["aarch64"].update(observer_sha256="0" * 64)),
            corrupt(lambda d: d["aarch64"].update(probe_c_sha256="0" * 64)),
            corrupt(lambda d: d["aarch64"].update(source="probe:sentinel-v1-x86_64")),
            corrupt(lambda d: d["aarch64"].update(alignments=[0])),
            corrupt(lambda d: d["aarch64"].pop("console")),
            corrupt(lambda d: d["aarch64"].update(console=d["x86_64"]["console"])),
            corrupt(lambda d: d["aarch64"].update(console=d["aarch64"]["console"][:-2])),
            corrupt(lambda d: d["aarch64"].update(console=d["aarch64"]["console"].upper())),
            corrupt(lambda d: d["aarch64"].update(console=False)),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["glibc"]["shared_calls"].pop("ioctl")),
            # fos-rmv01 negative controls: single library, single compiler, non-identical bytes,
            # cross-library or cross-compiler offset/stride divergence, or mismatched trace calls.
            corrupt(lambda d: d["aarch64"]["cross_checks"].pop("glibc")),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["musl"]["compilers"].pop("clang")),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["glibc"]["compilers"]["gcc"].update(byte_identical=False)),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["glibc"]["compilers"]["gcc"].update(byte_identical=1)),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["glibc"]["compilers"]["clang"]["stat"]["fields"]["st_mode"].update(offset=24)),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["musl"]["compilers"]["gcc"]["stat"].update(stride=136)),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["glibc"]["events"].pop()),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["glibc"]["compilers"]["gcc"]["events"].pop()),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["glibc"]["compilers"]["clang"].update(
                events=[["fstat", 80]] * layout_probe.COMPILED_EVENTS)),
            corrupt(lambda d: d["aarch64"]["cross_checks"]["musl"].update(call="newfstatat")),
            corrupt(lambda d: d.pop("x86_64")),
            json.dumps(original)[:-1] + ', "aarch64": {}}',
        )
        for name, keys in layout_probe.SHARED_FIELDS.items():
            for metric in ("offset", "span"):
                changed = copy.deepcopy(original)
                changed["aarch64"]["layouts"][name]["fields"][keys[0]][metric] += 1
                cases += (json.dumps(changed),)
            for libc in layout_probe.REQUIRED_LIBCS:
                for compiler in layout_probe.REQUIRED_COMPILERS:
                    changed = copy.deepcopy(original)
                    witness = changed["aarch64"]["cross_checks"][libc]["compilers"][compiler]["shared"]
                    witness[name][0] *= 2
                    cases += (json.dumps(changed),)
        for libc in layout_probe.REQUIRED_LIBCS:
            for compiler in layout_probe.REQUIRED_COMPILERS:
                changed = copy.deepcopy(original)
                console = changed["aarch64"]["cross_checks"][libc]["compilers"][compiler]["shared"]["console"]
                console[-1] ^= 1
                cases += (json.dumps(changed),)
        # A boolean can compare equal to the first offset but is not a byte count.
        changed = copy.deepcopy(original)
        changed["aarch64"]["cross_checks"]["musl"]["compilers"]["clang"]["shared"]["pollfd"][2] = False
        cases += (json.dumps(changed),)
        cases += (corrupt(lambda d: d["aarch64"]["cross_checks"]["glibc"]["shared_calls"].pop("ppoll")),
                  corrupt(lambda d: d["aarch64"]["cross_checks"]["musl"]["shared_calls"].update(pselect6=0)),)
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            path = Path(tmp) / "layouts.json"
            saved = gen.LAYOUT_OBSERVATIONS
            gen.LAYOUT_OBSERVATIONS = path
            try:
                for text in cases:
                    path.write_text(text)
                    with self.assertRaisesRegex(gen.ValidationError, "layout_reference .*InvalidObservation"):
                        gen.validate_and_extract(self.rows, "aarch64")
                path.write_text(json.dumps(original))
                self.assertEqual(len(gen.validate_and_extract(self.rows, "aarch64")["layouts"]), total_layouts)
            finally:
                gen.LAYOUT_OBSERVATIONS = saved

    def test_sentinel_analysis_names_each_field_once_or_rejects_the_record(self):
        observed = json.loads(LAYOUTS.read_text())["x86_64"]["layouts"]["stat"]
        offsets = {name: (field["offset"], layout_probe.natural(field["span"]))
                   for name, field in observed["fields"].items()}
        stride = observed["stride"]
        self.assertEqual(layout_probe.analyze(synthetic_runs(offsets, stride)), observed)

        def duplicate_uid(index, alignment, sentinel, raw):
            value = layout_probe.VARIANTS[index]["uid"].to_bytes(4, "little")
            raw[alignment + stride - 8:alignment + stride - 4] = value

        def overwrite(offset, value):
            return lambda index, alignment, sentinel, raw: raw.__setitem__(alignment + offset, value)

        for mutate, reason in ((duplicate_uid, "ambiguous_st_uid"),
                               (lambda i, a, s, raw: raw.__setitem__(a + 112, s), "unwritten_gap"),
                               (lambda i, a, s, raw: a == 8 and raw.__setitem__(a + stride, 0),
                                "inconsistent_stride"),
                               (lambda i, a, s, raw: raw.__setitem__(a + stride, 0), "stride_not_aligned"),
                               (lambda i, a, s, raw: a and raw.__setitem__(0, 0), "prefix_overwritten"),
                               (lambda i, a, s, raw: a == 3 and raw.__setitem__(a + 112, 7),
                                "nondeterministic_record"),
                               (overwrite(offsets["st_gid"][0], 0x77), "absent_st_gid")):
            with self.assertRaisesRegex(ValueError, f"^{reason}$"):
                layout_probe.analyze(synthetic_runs(offsets, stride, mutate))
        # Past every located field and two bytes off a four-byte boundary.
        free = max(offset + width for offset, width in offsets.values()) + 2
        shifted = dict(offsets, st_uid=(free, 4))
        with self.assertRaisesRegex(ValueError, "misaligned_st_uid"):
            layout_probe.analyze(synthetic_runs(shifted, stride))

    def test_layout_trace_names_one_call_and_number(self):
        retained = json.loads(LAYOUTS.read_text())["aarch64"]["cross_checks"]
        for libc_name, expected_call in (("musl", "fstat"), ("glibc", "newfstatat")):
            events = retained[libc_name]["events"]
            call_name, number = layout_probe.call_from_events(events)
            self.assertEqual(call_name, expected_call)
            self.assertEqual(layout_probe.numbers(events), number)
            self.assertEqual(len(events), layout_probe.EVENTS)
            other_call = "newfstatat" if call_name == "fstat" else "fstat"
            for bad in (events[:-1], events + events[:1], [[other_call, number], *events[1:]],
                        [["lstat", number]] * len(events), [["statx", number]] * len(events),
                        [*events[:-1], [call_name, number + 1]], [[call_name, -1]] * len(events)):
                with self.assertRaises(ValueError):
                    layout_probe.numbers(bad)
            for cname in layout_probe.REQUIRED_COMPILERS:
                c_events = retained[libc_name]["compilers"][cname]["events"]
                self.assertEqual(
                    layout_probe.call_from_events(c_events, expected_count=layout_probe.COMPILED_EVENTS),
                    (call_name, number),
                )

    def test_compiled_probe_is_clean_room_and_struct_free(self):
        """fos-rmv01: compiled probe declares no composite type and includes only ISO C11 headers."""
        # Discovery and execution must agree even with a different caller search path.
        with patch.dict(os.environ, PATH=str(ROOT / "scripts"), LD_LIBRARY_PATH=str(ROOT)):
            self.assertEqual(layout_probe.clean_env(), {"PATH": os.defpath, "LC_ALL": "C"})
            for family in ("gcc", "clang"):
                choices = [Path(root) / family for root in os.defpath.split(os.pathsep)]
                tools = [p for p in choices if p.is_file() and os.access(p, os.X_OK)]
                if tools:
                    self.assertEqual(Path(layout_probe.compiler_path(family)), tools[0])
                else:
                    with self.assertRaisesRegex(OSError, "missing_compiler"):
                        layout_probe.compiler_path(family)
            for other in ("cc", "./gcc", "/usr/bin/clang"):
                with self.assertRaisesRegex(ValueError, "unknown_compiler_family"):
                    layout_probe.compiler_path(other)
        source = PROBE_C.read_text(encoding="utf-8")
        self.assertEqual(compiled_probe_violations(source), [])
        for injected, needle in (
            ("\nstruct stat s;\n", "composite_type_forbidden"),
            ("\nunion u { int x; };\n", "composite_type_forbidden"),
            ("\n#include <sys/stat.h>\n", "forbidden_include:<sys/stat.h>"),
            ("\n#include <sys/syscall.h>\n", "forbidden_include:<sys/syscall.h>"),
            ("\n#include <linux/stat.h>\n", "forbidden_include:<linux/stat.h>"),
            ("\n// /*\n#include <sys/stat.h>\nstruct stat s;\n// */\n", "forbidden_include:<sys/stat.h>"),
            ('\nconst char *s = "/*";\n#include <sys/stat.h>\nstruct stat st;\n/* */\n', "forbidden_include:<sys/stat.h>"),
            ('\nconst char *s = "/*";\nstruct stat st;\n/* */\n', "composite_type_forbidden"),
            ("\n#\\\ninclude <linux/stat.h>\n", "forbidden_include:<linux/stat.h>"),
            ("\nstr\\\nuct hidden { int x; };\n", "composite_type_forbidden"),
        ):
            hits = compiled_probe_violations(source + injected)
            self.assertTrue(any(needle in h for h in hits), (needle, hits))

    def test_layout_probe_blocks_compiler_buffer_and_cross_libc_divergence(self):
        """fos-rmv01: any byte difference between compilers or layout shift between libcs fails closed."""
        observed = json.loads(LAYOUTS.read_text())["x86_64"]
        stat_layout = observed["layouts"]["stat"]
        offsets = {name: (field["offset"], layout_probe.natural(field["span"]))
                   for name, field in stat_layout["fields"].items()}
        runs = synthetic_runs(offsets, stat_layout["stride"])
        py_bufs = runs[0][1]
        comp_bufs = dict(py_bufs)
        layout_probe.compare_compiler_buffers(py_bufs, comp_bufs, "clang")
        flipped = bytearray(comp_bufs[0, 0xA5])
        flipped[12] ^= 0x01
        comp_bufs[0, 0xA5] = bytes(flipped)
        with self.assertRaisesRegex(ValueError, "^compiler_record_mismatch_clang$"):
            layout_probe.compare_compiler_buffers(py_bufs, comp_bufs, "clang")

        def synth_obs(libc_name):
            cc = observed["cross_checks"][libc_name]
            return dict(
                source=observed["source"], isa=observed["isa"], embedding=observed["embedding"],
                observer_sha256=observed["observer_sha256"], probe_c_sha256=observed["probe_c_sha256"],
                alignments=observed["alignments"], sentinels=observed["sentinels"], variants=observed["variants"],
                libc=libc_name, libc_version=cc["libc_version"], call=cc["call"], events=cc["events"],
                shared_calls=copy.deepcopy(cc["shared_calls"]),
                console=observed["console"],
                compilers=copy.deepcopy(cc["compilers"]), layouts=copy.deepcopy(observed["layouts"]),
            )

        musl_obs, glibc_obs = synth_obs("musl"), synth_obs("glibc")
        self.assertEqual(layout_probe.combine_isa_observations([musl_obs, glibc_obs]), observed)
        with self.assertRaisesRegex(ValueError, "^missing_required_libc$"):
            layout_probe.combine_isa_observations([musl_obs])
        bad_glibc = copy.deepcopy(glibc_obs)
        bad_glibc["layouts"]["stat"]["fields"]["st_mode"]["offset"] = 16
        with self.assertRaisesRegex(ValueError, "^cross_libc_mismatch_layouts$"):
            layout_probe.combine_isa_observations([musl_obs, bad_glibc])
        settings = bytearray.fromhex(glibc_obs["console"])
        settings[-1] ^= 1
        bad_glibc = dict(glibc_obs, console=settings.hex())
        with self.assertRaisesRegex(ValueError, "^cross_libc_mismatch_console$"):
            layout_probe.combine_isa_observations([musl_obs, bad_glibc])

    def test_access_mode_sources_and_values_are_per_isa(self):
        check_registry(self.rows)
        self.assertEqual([r["name"] for r in self.rows["flags"][:len(ACCESS_PUBLISHED)]], list(ACCESS_PUBLISHED))
        for index in range(len(ACCESS_PUBLISHED)):
            rows = copy.deepcopy(self.rows)
            del rows["flags"][index]
            with self.assertRaisesRegex(ValueError, "inventory"):
                check_registry(rows)
            for isa in ARCHES:
                for key, replacement in (("source", "man:unrelated"), ("value", False), ("value", 4)):
                    rows = copy.deepcopy(self.rows)
                    rows["flags"][index][f"{isa}_{key}"] = replacement
                    with self.assertRaisesRegex(ValueError, "wrong access mode"):
                        check_registry(rows)

    def test_generated_modes_on_both_architectures(self):
        for isa in ARCHES:
            module = gen.render_rust_module(gen.validate_and_extract(self.rows, isa), self.digest)
            self.assertEqual(len(generated_modes(module, isa, self.digest)), len(ACCESS_PUBLISHED))
            for needle in ("pub const FLAG_OPEN_O_RDWR:", 'FlagEntry { group: "open", name: "O_WRONLY"'):
                omitted = "\n".join(line for line in module.splitlines() if needle not in line)
                with self.assertRaisesRegex(ValueError, f"{isa}: wrong generated"):
                    generated_modes(omitted, isa, self.digest)

    def test_probe_subjects_and_denominator(self):
        import landing_gate
        required = check_registry(self.rows)
        self.assertEqual(len(required), 16)
        for isa in ARCHES:
            for tier in range(4):
                self.assertEqual(sum(r[:2] == (isa, tier) for r in required), 2)
        self.assertEqual("crates/" + landing_gate.TARGETS["graft"][0], PROBE)
        self.assertCountEqual(landing_gate.CASES["graft"], ["proc_" + p for p in PATHS])

    def test_generated_dispatch_matches_every_observed_number(self):
        for isa in ARCHES:
            expected = dispatch_reference(isa, gen.reference_numbers(isa))
            module = gen.render_rust_module(gen.validate_and_extract(self.rows, isa), self.digest)
            check_dispatch(module, isa, expected)
            for name in expected:
                needle = f"SYS_{name.upper()} =>"
                broken = "\n".join(line for line in module.splitlines() if needle not in line)
                with self.assertRaisesRegex(ValueError, "incomplete generated dispatch"):
                    check_dispatch(broken, isa, expected)
            with self.assertRaisesRegex(ValueError, "wrong dispatch"):
                check_dispatch(module.replace("SYSCALLS.get(0)", "SYSCALLS.get(1)"), isa, expected)

    def test_reference_requires_each_call_and_both_numbers(self):
        for i, call in enumerate(self.rows["syscalls"]):
            if call["x86_64_source"] != "probe:graft-v1-x86_64":
                continue
            omitted = copy.deepcopy(self.rows)
            del omitted["syscalls"][i]
            for isa in ARCHES:
                with self.assertRaisesRegex(gen.ValidationError, "MissingSyscall"):
                    gen.validate_and_extract(omitted, isa)
                for field, bad, reason in (("nr", None, "MissingSyscallNumber"),
                                           ("nr", 99999, "WrongSyscallNumber"),
                                           ("source", "man:unrelated", "WrongObservation")):
                    rows = copy.deepcopy(self.rows)
                    key = f"{isa}_{field}"
                    if bad is None:
                        del rows["syscalls"][i][key]
                    else:
                        rows["syscalls"][i][key] = bad
                    with self.assertRaisesRegex(gen.ValidationError, f"syscalls.{call['name']} .*{reason}"):
                        gen.validate_and_extract(rows, isa)

    def test_trace_requires_one_complete_consistent_observation(self):
        events = json.loads(gen.OBSERVATIONS.read_text())["aarch64"]["events"]
        self.assertEqual(len(probe.numbers(events)), 22)
        for bad in (events[:-1], events + events[:1], events[::-1],
                    [events[0], [events[1][0], events[0][1]], *events[2:]],
                    [*events[:-1], [events[-1][0], 99999]]):
            with self.assertRaises(ValueError):
                probe.numbers(bad)

    def test_constant_rows_trace_to_their_own_isa_observation(self):
        observed = json.loads(CONSTANTS.read_text())
        check_registry(self.rows)
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            for section, key in (("syscalls", "nr"), ("flags", "value")):
                for index, row in enumerate(self.rows[section]):
                    if row[f"{isa}_source"] != f"probe:constants-v1-{isa}":
                        continue
                    label = f"{section}.{row['group']}.{row['name']}" if section == "flags" else \
                        f"syscalls.{row['name']}"
                    bad_val = 498 if section == "syscalls" else row[f"{isa}_{key}"] + 1
                    for field, value, reason in ((f"{isa}_{key}", bad_val, "UntraceableConstant"),
                                                 (f"{isa}_source", f"probe:constants-v2-{isa}", "UntraceableConstant"),
                                                 (f"{isa}_source", f"probe:constants-v1-{other}",
                                                  "UnsupportedAbiSource")):
                        rows = copy.deepcopy(self.rows)
                        rows[section][index][field] = value
                        with self.assertRaisesRegex(gen.ValidationError, f"{re.escape(label)} .*{reason}"):
                            gen.validate_and_extract(rows, isa)
                        with self.assertRaisesRegex(ValueError, "wrong (?:constant|census syscall|syscall inventory)"):
                            check_registry(rows)
                        gen.validate_and_extract(rows, other)
                    rows = copy.deepcopy(self.rows)
                    del rows[section][index]
                    expected_missing = "MissingSyscall" if section == "syscalls" else "MissingConstant"
                    with self.assertRaisesRegex(gen.ValidationError, expected_missing):
                        gen.validate_and_extract(rows, isa)
        self.assertEqual(observed["x86_64"]["errno"], observed["aarch64"]["errno"])
        self.assertEqual(observed["x86_64"]["landlock_access_fs"], observed["aarch64"]["landlock_access_fs"])
        self.assertNotEqual(observed["x86_64"]["syscalls"], observed["aarch64"]["syscalls"])
        # fos-nv14d: duplicate, wrongly grouped, wrong-architecture, and missing Landlock FS right controls.
        ll_idx = next(
            i for i, r in enumerate(self.rows["flags"])
            if r["group"] == "landlock_access_fs" and r["name"] == "LANDLOCK_ACCESS_FS_READ_FILE"
        )
        dup_rows = copy.deepcopy(self.rows)
        dup_rows["flags"].append(copy.deepcopy(self.rows["flags"][ll_idx]))
        for isa in ARCHES:
            with self.assertRaisesRegex(gen.ValidationError, "flags.landlock_access_fs.LANDLOCK_ACCESS_FS_READ_FILE .*DuplicateFlag"):
                gen.validate_and_extract(dup_rows, isa)
        with self.assertRaisesRegex(ValueError, "wrong constant flags inventory"):
            check_registry(dup_rows)
        wrong_group = copy.deepcopy(self.rows)
        wrong_group["flags"][ll_idx]["group"] = "landlock_flag"
        for isa in ARCHES:
            with self.assertRaisesRegex(gen.ValidationError, "flags.landlock_flag.LANDLOCK_ACCESS_FS_READ_FILE .*UntraceableConstant"):
                gen.validate_and_extract(wrong_group, isa)
        with self.assertRaisesRegex(ValueError, "wrong constant landlock_access_fs.LANDLOCK_ACCESS_FS_READ_FILE"):
            check_registry(wrong_group)
        # fos-o8r8d: for each ISA, (1) hold observation fixed while substituting another right or wrong bit width
        # in the registry, then (2) reverse — hold registry fixed while moving observation to another valid bit!
        import tempfile
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            # Substitute READ_FILE with WRITE_FILE's value (2) on `isa` only.
            sub_rows = copy.deepcopy(self.rows)
            sub_rows["flags"][ll_idx][f"{isa}_value"] = observed[isa]["landlock_access_fs"]["LANDLOCK_ACCESS_FS_WRITE_FILE"]
            with self.assertRaisesRegex(gen.ValidationError, "flags.landlock_access_fs.LANDLOCK_ACCESS_FS_READ_FILE .*UntraceableConstant"):
                gen.validate_and_extract(sub_rows, isa)
            with self.assertRaisesRegex(ValueError, "wrong constant landlock_access_fs.LANDLOCK_ACCESS_FS_READ_FILE"):
                check_registry(sub_rows)
            gen.validate_and_extract(sub_rows, other)
            # Wrong bit width (> u64 and negative) in registry fails InvalidFlagValue on `isa`, leaves `other` intact.
            for bad_width in (1 << 64, -1):
                bw_rows = copy.deepcopy(self.rows)
                bw_rows["flags"][ll_idx][f"{isa}_value"] = bad_width
                with self.assertRaisesRegex(gen.ValidationError, "flags.landlock_access_fs.LANDLOCK_ACCESS_FS_READ_FILE .*InvalidFlagValue"):
                    gen.validate_and_extract(bw_rows, isa)
                gen.validate_and_extract(bw_rows, other)
            # Reverse direction: hold registry fixed, move observation's TRUNCATE to another valid single bit (1 << 20).
            rev_obs = copy.deepcopy(observed)
            rev_obs[isa]["landlock_access_fs"]["LANDLOCK_ACCESS_FS_TRUNCATE"] = 1 << 20
            with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as tmp:
                obs_path = Path(tmp) / "constants_rev.json"
                obs_path.write_text(json.dumps(rev_obs))
                saved_obs = gen.CONSTANT_OBSERVATIONS
                gen.CONSTANT_OBSERVATIONS = obs_path
                try:
                    with self.assertRaisesRegex(gen.ValidationError, "flags.landlock_access_fs.LANDLOCK_ACCESS_FS_TRUNCATE .*UntraceableConstant"):
                        gen.validate_and_extract(self.rows, isa)
                    gen.validate_and_extract(self.rows, other)
                finally:
                    gen.CONSTANT_OBSERVATIONS = saved_obs

    def test_constant_observation_rechecks_its_own_derivation(self):
        import tempfile
        original = json.loads(CONSTANTS.read_text())

        def corrupt(edit):
            data = copy.deepcopy(original)
            edit(data)
            return json.dumps(data)

        cases = (
            corrupt(lambda d: d["aarch64"]["poll"].update(POLLIN=3)),
            corrupt(lambda d: d["aarch64"]["landlock_access_fs"].update(LANDLOCK_ACCESS_FS_READ_FILE=3)),
            corrupt(lambda d: d["aarch64"]["landlock_access_fs"].update(LANDLOCK_ACCESS_FS_WRITE_FILE=d["aarch64"]["landlock_access_fs"]["LANDLOCK_ACCESS_FS_EXECUTE"])),
            corrupt(lambda d: d["aarch64"]["landlock_access_fs"].update(LANDLOCK_ACCESS_FS_TRUNCATE=1 << 64)),
            corrupt(lambda d: d["aarch64"]["landlock_access_fs"].pop("LANDLOCK_ACCESS_FS_REFER")),
            corrupt(lambda d: d["aarch64"]["landlock_access_fs"].pop("LANDLOCK_ACCESS_FS_MAKE_SOCK")),
            corrupt(lambda d: d["aarch64"]["landlock_access_fs"].pop("LANDLOCK_ACCESS_FS_MAKE_FIFO")),
            corrupt(lambda d: d["aarch64"]["errno"].pop("ESOCKTNOSUPPORT")),
            corrupt(lambda d: d["aarch64"]["sock"].pop("SOCK_RAW")),
            corrupt(lambda d: d["aarch64"]["sock"].update(SOCK_RAW=d["aarch64"]["sock"]["SOCK_DGRAM"])),
            corrupt(lambda d: d["aarch64"]["sock"].update(SOCK_TYPE_MASK=0)),
            corrupt(lambda d: d["aarch64"]["sock"].update(SOCK_PACKET=1 << 31)),
            corrupt(lambda d: d["aarch64"]["shutdown"].pop("SHUT_RD")),
            corrupt(lambda d: d["aarch64"]["shutdown"].update(SHUT_RDWR=d["aarch64"]["shutdown"]["SHUT_WR"])),
            corrupt(lambda d: d["aarch64"]["shutdown"].update(SHUT_RD=-1)),
            corrupt(lambda d: d["aarch64"]["shutdown"].update(SHUT_WR=1 << 31)),
            corrupt(lambda d: d["aarch64"]["shutdown"].update(SHUT_WR=True)),
            corrupt(lambda d: d["aarch64"]["dirent"].update(DT_SOCK=d["aarch64"]["dirent"]["DT_LNK"])),
            corrupt(lambda d: d["aarch64"]["dirent"].update(DT_FIFO=d["aarch64"]["dirent"]["DT_SOCK"])),
            corrupt(lambda d: d["aarch64"]["dirent"].update(DT_SOCK=0)),
            corrupt(lambda d: d["aarch64"]["dirent"].update(DT_SOCK=256)),
            corrupt(lambda d: d["aarch64"]["open"].update(O_TRUNC=d["aarch64"]["open"]["O_CREAT"])),
            corrupt(lambda d: d["aarch64"]["open"].update(O_DIRECT=d["aarch64"]["open"]["O_DIRECTORY"])),
            corrupt(lambda d: d["aarch64"]["open"].update(O_PATH=3)),
            corrupt(lambda d: d["aarch64"]["open_whole"].pop("O_TMPFILE")),
            corrupt(lambda d: d["aarch64"]["sockopt"].update(SO_TYPE=d["aarch64"]["sockopt"]["SO_ERROR"])),
            corrupt(lambda d: d["aarch64"]["sockopt_level"].pop("IPPROTO_TCP")),
            corrupt(lambda d: d["aarch64"].pop("tcpopt")),
            corrupt(lambda d: d["aarch64"]["errno"].update(EPERM=d["aarch64"]["errno"]["ENOENT"])),
            corrupt(lambda d: d["aarch64"]["errno"].pop("ENOSYS")),
            corrupt(lambda d: d["aarch64"]["ioctl"].update(TCGETS=-1)),
            corrupt(lambda d: d["aarch64"].update(observer_sha256="0" * 64)),
            corrupt(lambda d: d["aarch64"].pop("scanner_sha256")),
            corrupt(lambda d: d["aarch64"].update(scanner_sha256="0" * 64)),
            corrupt(lambda d: d["aarch64"].update(source="probe:constants-v1-x86_64")),
            corrupt(lambda d: d["aarch64"].update(extra=1)),
            corrupt(lambda d: d.pop("x86_64")),
            json.dumps(original)[:-1] + ', "aarch64": {}}',
        )
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            path = Path(tmp) / "constants.json"
            saved = gen.CONSTANT_OBSERVATIONS
            gen.CONSTANT_OBSERVATIONS = path
            try:
                for text in cases:
                    path.write_text(text)
                    with self.assertRaisesRegex(gen.ValidationError, "constant_reference .*InvalidObservation"):
                        gen.validate_and_extract(self.rows, "aarch64")
                path.write_text(json.dumps(original))
                self.assertEqual(len(gen.validate_and_extract(self.rows, "aarch64")["flags"]), 483)
                self.assertEqual(len(gen.validate_and_extract(self.rows, "x86_64")["flags"]), 482)
                # An invalid type field cannot become valid by changing
                # the transcript and the registry together.
                for isa in ARCHES:
                    for name, invalid in (("SOCK_TYPE_MASK", 14), ("SOCK_PACKET", 1 << 31),
                                          ("SOCK_RAW", 0)):
                        data = copy.deepcopy(original)
                        rows = copy.deepcopy(self.rows)
                        data[isa]["sock"][name] = invalid
                        path.write_text(json.dumps(data))
                        socks = [r for r in rows["flags"] if r["group"] == "sock"]
                        changed = next(r for r in socks if r["name"] == name)
                        changed[f"{isa}_value"] = invalid
                        with self.assertRaisesRegex(gen.ValidationError, "constant_reference .*InvalidObservation"):
                            gen.validate_and_extract(rows, isa)
                        with self.assertRaisesRegex(ValueError, "wrong socket type field"):
                            check_constant_rows(socks, data, "flags", {"sock": constant_probe.SOCK})
                # Even matching changes to both records cannot turn an
                # unidentified directory entry into a socket.
                for isa in ARCHES:
                    for invalid in (0, 256):
                        data = copy.deepcopy(original)
                        rows = copy.deepcopy(self.rows)
                        data[isa]["dirent"]["DT_SOCK"] = invalid
                        path.write_text(json.dumps(data))
                        sock = next(r for r in rows["flags"] if r["name"] == "DT_SOCK")
                        sock[f"{isa}_value"] = invalid
                        with self.assertRaisesRegex(gen.ValidationError, "constant_reference .*InvalidObservation"):
                            gen.validate_and_extract(rows, isa)
                        with self.assertRaisesRegex(ValueError, "wrong constant dirent.DT_SOCK"):
                            check_constant_rows([sock], data, "flags", {"dirent": ("DT_SOCK",)})
            finally:
                gen.CONSTANT_OBSERVATIONS = saved

    def test_consumed_module_is_generated_and_covers_every_row(self):
        extracted = {isa: gen.validate_and_extract(self.rows, isa) for isa in ARCHES}
        module = gen.render_consumer_module(extracted, self.digest)
        self.assertEqual(CONSUMER.read_text(), module, "regenerate with gen_linux_abi.py --consumer")
        check_consumer(module, self.rows)
        self.assertIn(f"Registry SHA-256: {self.digest}", module)
        # Omit one registered number from the Arm table only: the x86 table still covers its rows.
        arm = module.replace("            94 => Some(Syscall::ExitGroup),\n", "")
        self.assertNotEqual(arm, module)
        with self.assertRaisesRegex(ValueError, "aarch64 lookup does not cover its rows"):
            check_consumer(arm, self.rows)
        # A hand edit to a consumed value, otherwise invisible to every Tier 0 harness.
        edited = module.replace("pub const EPERM: i64 = 1;", "pub const EPERM: i64 = 2;")
        self.assertNotEqual(edited, module)
        with self.assertRaisesRegex(ValueError, "common flags differ"):
            check_consumer(edited, self.rows)
        # fos-o8r8d: wrong bit width or substituted right on LANDLOCK_ACCESS_FS_* in consumer module fails.
        ll_width = module.replace(
            "pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 4;",
            "pub const LANDLOCK_ACCESS_FS_READ_FILE: u32 = 4;",
        )
        self.assertNotEqual(ll_width, module)
        with self.assertRaisesRegex(ValueError, "common flags differ"):
            check_consumer(ll_width, self.rows)
        ll_sub = module.replace(
            "pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 4;",
            "pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 2;",
        )
        self.assertNotEqual(ll_sub, module)
        with self.assertRaisesRegex(ValueError, "common flags differ"):
            check_consumer(ll_sub, self.rows)
        # A flag that diverges between ISAs leaves common, so a consumer of common stops compiling.
        self.assertNotIn("O_DIRECTORY", module.split("pub mod common {", 1)[1])
        self.assertIn("pub const O_DIRECTORY: u64 = 65536;", module.split("pub mod x86_64 {", 1)[1].split("\n}\n", 1)[0])
        self.assertIn("pub const O_DIRECTORY: u64 = 16384;", module.split("pub mod aarch64 {", 1)[1].split("\n}\n", 1)[0])
        self.assertNotIn("ARCH_SET_FS", module.split("pub mod aarch64 {", 1)[1].split("\n}\n", 1)[0])
        self.assertNotIn("ARCH_SET_FS", module.split("pub mod common {", 1)[1])
        rows = copy.deepcopy(self.rows)
        poll = next(r for r in rows["flags"] if r["name"] == "POLLIN")
        poll["aarch64_value"] = 2
        split = gen.render_consumer_module(
            {isa: gen.validate_and_extract(rows, isa) for isa in ("x86_64",)} | {
                "aarch64": dict(extracted["aarch64"], flags=[
                    (g, n, 2 if n == "POLLIN" else v, s) for g, n, v, s in extracted["aarch64"]["flags"]])},
            self.digest)
        self.assertNotIn("        pub const POLLIN: u32", split.split("pub mod common {", 1)[1])
        self.assertEqual(split.count("pub const POLLIN: u32"), 2)
        # A single differing field must hide the complete record from common.
        changed = copy.deepcopy(extracted)
        arm = changed["aarch64"]["layouts"]
        for i, (name, key, offset, stride, align, source) in enumerate(arm):
            if (name, key) == ("pollfd", "revents"):
                arm[i] = (name, key, offset + 1, stride, align, source)
        common = gen.render_consumer_module(changed, self.digest).split("pub mod common {", 1)[1]
        self.assertNotIn("pub mod pollfd {", common)
        self.assertIn("pub mod timespec {", common)
        wrong = module.replace("Field<STRIDE, REVENTS_OFFSET, 2>", "Field<STRIDE, REVENTS_OFFSET, 4>")
        self.assertNotEqual(module, wrong)
        with self.assertRaisesRegex(ValueError, "common layout pollfd"):
            check_consumer(wrong, self.rows)
        # Missing required module delimiter or duplicate layout constant must fail closed.
        with self.assertRaisesRegex(ValueError, "missing module block"):
            check_consumer(module.replace("\npub mod common {\n", "\npub mod missing {\n", 1), self.rows)
        dup_layout = module.replace(
            "            pub const STRIDE: usize = 144;\n",
            "            pub const STRIDE: usize = 999;\n            pub const STRIDE: usize = 144;\n",
            1,
        )
        self.assertNotEqual(module, dup_layout)
        with self.assertRaisesRegex(ValueError, "x86_64 layout stat differs"):
            check_consumer(dup_layout, self.rows)

    def test_tier0_consumes_only_generated_tables(self):
        sockets = (TIER0.with_name("graft_sockets.rs"), TIER0.with_suffix("") / "stream_calls.rs",
                   TIER0.with_suffix("") / "stream_calls/local.rs", TIER0.with_suffix("") / "socket_pairs.rs",
                   TIER0.with_suffix("") / "datagram_calls.rs")
        for path in (CALLS, CONSOLE, WAIT_CALLS, SIGNAL_CALLS, BOOT_NUCLEUS,
                     BOOT_SRC / "nucleus/signal.rs", *sockets):
            source = path.read_text()
            label = path.relative_to(BOOT_SRC).as_posix() if path.is_relative_to(BOOT_SRC) else path.name
            self.assertEqual(boot_file_bypasses(label, source), [])
            for constant, width in (("TIME_BYTES", 16), ("TIMES_BYTES", 32), ("NUMBER_BYTES", 8),
                                    ("SIGNALS_BYTES", 8), ("POLLED_BYTES", 8), ("SHUT_WR", 1)):
                edited = source + f"\nconst {constant}: usize = {width};\n"
                self.assertTrue(any(constant in item for item in boot_file_bypasses(label, edited)), (label, constant))
        for literal in ("const EACH: usize = size_of::<Polled>();", "let mut wire = [0u8; 16];"):
            self.assertTrue(boot_file_bypasses("wait_calls.rs", literal))
        self.assertTrue(boot_file_bypasses("nucleus.rs", "calls::from_timespec(&mem[a..a + 16])"))
        # Substitute the right numerical value in real consumers. These still compile
        # and answer correctly. The missing source of the size must fail on its own.
        for path, original, literal in (
            (CALLS, "wire: &[u8; kernel_sigset::STRIDE]", "wire: &[u8; 8]"),
            (CONSOLE, "-> [u8; kernel_termios::STRIDE]", "-> [u8; 36]"),
            (CONSOLE, "bytes = [0; winsize::STRIDE]", "bytes = [0; 8]"),
            (WAIT_CALLS, "bytes = [0; counter::STRIDE]", "bytes = [0; 8]"),
            (WAIT_CALLS, "wire = [0; itimerspec::STRIDE]", "wire = [0;\n                     32usize]"),
            (SIGNAL_CALLS, "wire = [0; itimerval::STRIDE]", "wire = [0; 32]"),
            (BOOT_NUCLEUS, "from_timespec(&ram[at(va)..at(va) + timespec::STRIDE])",
             "from_timespec(\n        &ram[at(va)..at(va) + 16])"),
        ):
            source = path.read_text()
            self.assertIn(original, source)
            label = path.relative_to(BOOT_SRC).as_posix() if path.is_relative_to(BOOT_SRC) else path.name
            hits = boot_file_bypasses(label, source.replace(original, literal, 1))
            self.assertTrue(any("handwritten" in hit for hit in hits), (label, literal))
        text = TIER0.read_text()
        self.assertEqual(consumer_bypasses(text), [])
        for injected, needle in (("\npub const EPERM: i64 = 1;\n", "EPERM"),
                                 ("\n/* inline */ const EPERM: i64 = 1;\n", "EPERM"),
                                 ("\n#[allow(dead_code)] const EPERM: i64 = 1;\n", "EPERM"),
                                 ('\nlet _ = "/*";\nconst EPERM: i64 = 1;\n/* end */\n', "EPERM"),
                                 ('\nlet _ = "//"; let accmode = flags & 3;\n', "inline O_ACCMODE mask"),
                                 ("\nconst SYS_EXIT_AARCH64: u64 = 93;\n", "SYS_EXIT_AARCH64"),
                                 ("\npub(crate) const POLLRDNORM: u32 = 0x40;\n", "POLLRDNORM"),
                                 ("\n// (TargetIsa::Aarch64, 94) => exit\n", "numbered dispatch"),
                                 # fos-zfp6a seeded controls: inline O_ACCMODE mask, utsname/iovec/pipefd literals.
                                 ("\nlet accmode = flags & 3;\n", "inline O_ACCMODE mask"),
                                 ("\nlet mut buf = [0u8; 390];\n", "inline utsname buffer size"),
                                 ("\nlet start = idx * 65;\n", "inline utsname field stride"),
                                 ("\nlet entry_va = iov_ptr.wrapping_add((i * 16) as u64);\n", "inline iovec stride multiply"),
                                 ("\nlet len = mem.read_u64_le(entry_va.wrapping_add(8));\n", "inline iovec iov_len offset"),
                                 ("\nlet mut pair_bytes = [0u8; 8];\n", "inline pipefd_pair buffer size"),
                                 ("\npair_bytes[4..8].copy_from_slice(&w_fd.to_le_bytes());\n", "inline pipefd_pair slice")):
            self.assertTrue(any(needle in f for f in consumer_bypasses(text + injected)), needle)
        self.assertTrue(boot_file_bypasses("wait_calls.rs", "let mut wire = [0u8; /* hide */ 16];"))
        self.assertTrue(boot_file_bypasses("wait_calls.rs", 'let _ = "//"; let mut wire = [0u8; 16];'))
        self.assertTrue(boot_file_bypasses("wait_calls.rs", 'let _ = "/*"; let mut wire = [0u8; 16]; /* */'))
        self.assertTrue(boot_file_bypasses("nucleus.rs", "/* hide */ const LINUX_EPERM: i64 = 1;"))
        self.assertTrue(boot_file_bypasses("nucleus.rs", "#[allow(dead_code)] const LINUX_EPERM: i64 = 1;"))
        self.assertTrue(boot_file_bypasses("nucleus.rs", "#[allow(dead_code)] enum LinuxSyscall { Read }"))
        self.assertEqual(boot_file_bypasses("nucleus.rs", "/* outer /* inner */ const LINUX_EPERM: i64 = 1; */"), [])
        for removed in ("linux_abi::aarch64::lookup(nr)", "O_ACCMODE",
                        "linux_abi::aarch64::layout::utsname", "linux_abi::aarch64::layout::iovec",
                        "linux_abi::aarch64::layout::pipefd_pair"):
            bypass = text.replace(removed, f"/* {removed} */")
            self.assertIn(f"missing {removed}", consumer_bypasses(bypass))
        text = STAT_CALLS.read_text()
        self.assertEqual(stat_bypasses(text), [])
        for injected, needle in (("\nconst STAT_SIZE: usize = 48;\n", "STAT_SIZE"),
                                 ("\nconst STX_ATIME: usize = 64;\n", "STX_ATIME"),
                                 ("\nconst AT_EMPTY_PATH: u64 = 0x1000;\n", "AT_EMPTY_PATH")):
            self.assertTrue(any(needle in f for f in stat_bypasses(text + injected)), needle)
        for isa in ARCHES:
            removed = f"linux_abi::{isa}::{{layout::stat as at,"
            self.assertIn(f"missing {removed}", stat_bypasses(text.replace(removed, "")))
        text = WAIT_CALLS.read_text()
        self.assertEqual(wait_bypasses(text), [])
        for injected, needle in (("\nconst EPOLL_EVENT_SIZE: usize = 12;\n", "EPOLL_EVENT_SIZE"),
                                 ("\nconst POLLIN: u32 = 1;\n", "POLLIN"),
                                 ("\nconst TFD_TIMER_ABSTIME: u64 = 1;\n", "TFD_TIMER_ABSTIME")):
            self.assertTrue(any(needle in f for f in wait_bypasses(text + injected)), needle)
        for isa in ARCHES:
            removed = f" {isa}::layout::epoll_event::{{DATA_OFFSET, EVENTS_OFFSET, STRIDE}}"
            self.assertIn(f"missing {removed}", wait_bypasses(text.replace(removed, "")))
        # A status change on a non-refused call or Tier 4 refusal is rejected by the inventory check.
        rows = copy.deepcopy(self.rows)
        next(r for r in rows["syscalls"] if r["name"] == "exit_group").update(
            status="refused", tier=4, target_tier=4, group="refused_by_design", refusal_errno="EPERM",
        )
        with self.assertRaisesRegex(ValueError, "wrong syscall inventory"):
            check_registry(rows)

    def test_census_rows_cover_every_assigned_syscall_per_isa(self):
        """fos-sa9y: full per-ISA census binds every assigned syscall; Arm omissions fail coverage."""
        census = json.loads(CENSUS.read_text())
        self.assertEqual(len(census["x86_64"]["syscalls"]), 379)
        self.assertEqual(len(census["aarch64"]["syscalls"]), 322)
        for name in ("bpf", "io_uring_setup", "clone"):
            idx = next(i for i, r in enumerate(self.rows["syscalls"]) if r["name"] == name)
            # Omit Arm number while x86_64 remains valid.
            omitted_arm = copy.deepcopy(self.rows)
            del omitted_arm["syscalls"][idx]["aarch64_nr"]
            self.assertEqual(len(gen.validate_and_extract(omitted_arm, "x86_64")["syscalls"]), 379)
            with self.assertRaisesRegex(gen.ValidationError, f"syscalls.{name} .*(UntraceableCensus|MissingSyscallNumber)"):
                gen.validate_and_extract(omitted_arm, "aarch64")
            # Mutate Arm-only number to an unassigned slot while x86_64 remains valid.
            mutated_arm = copy.deepcopy(self.rows)
            mutated_arm["syscalls"][idx]["aarch64_nr"] = 498
            self.assertEqual(len(gen.validate_and_extract(mutated_arm, "x86_64")["syscalls"]), 379)
            with self.assertRaisesRegex(gen.ValidationError, f"syscalls.{name} .*(UntraceableCensus|WrongSyscallNumber)"):
                gen.validate_and_extract(mutated_arm, "aarch64")
            # Delete the row entirely: both ISAs reject with MissingSyscall.
            deleted = copy.deepcopy(self.rows)
            del deleted["syscalls"][idx]
            for isa in ARCHES:
                with self.assertRaisesRegex(gen.ValidationError, f"syscalls.{name} .*MissingSyscall"):
                    gen.validate_and_extract(deleted, isa)
        # Fabricate an aarch64 number on an x86_64-only Tier 4 call (`iopl`).
        iopl_idx = next(i for i, r in enumerate(self.rows["syscalls"]) if r["name"] == "iopl")
        fake_arm = copy.deepcopy(self.rows)
        fake_arm["syscalls"][iopl_idx]["aarch64_nr"] = 172
        fake_arm["syscalls"][iopl_idx]["aarch64_source"] = "probe:census-v1-aarch64"
        with self.assertRaisesRegex(gen.ValidationError, "syscalls.iopl .*UntraceableCensus"):
            gen.validate_and_extract(fake_arm, "aarch64")
        # Clean-room provenance: tampering aarch64_source on graft-v1 or census-v1 syscalls MUST fail check_registry!
        for target_name in ("read", "bpf"):
            bad_src = copy.deepcopy(self.rows)
            next(r for r in bad_src["syscalls"] if r["name"] == target_name)["aarch64_source"] = (
                "linux:arch/arm64/include/uapi/asm/unistd.h"
            )
            with self.assertRaisesRegex(ValueError, f"wrong census syscall source aarch64.{target_name}"):
                check_registry(bad_src)

    def test_census_observation_rechecks_its_own_derivation(self):
        """fos-sa9y: corrupted census JSON or malformed strace scan logs fail closed."""
        import tempfile
        original = json.loads(CENSUS.read_text())

        def corrupt(edit):
            data = copy.deepcopy(original)
            edit(data)
            return json.dumps(data)

        cases = (
            corrupt(lambda d: d["aarch64"].update(scan_limit=64)),
            corrupt(lambda d: d["aarch64"].update(observer_sha256="0" * 64)),
            corrupt(lambda d: d["aarch64"].update(source="probe:census-v1-x86_64")),
            corrupt(lambda d: d["aarch64"]["syscalls"].update(bpf=d["aarch64"]["syscalls"]["read"])),
            corrupt(lambda d: d["aarch64"]["syscalls"].update(bpf=512)),
            corrupt(lambda d: d["aarch64"]["syscalls"].pop("bpf")),
            corrupt(lambda d: d["aarch64"].update(syscalls={"read": 63, "write": 64})),
            corrupt(lambda d: d.pop("x86_64")),
        )
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            path = Path(tmp) / "census.json"
            saved = gen.CENSUS_OBSERVATIONS
            gen.CENSUS_OBSERVATIONS = path
            try:
                for text in cases:
                    path.write_text(text)
                    with self.assertRaisesRegex(gen.ValidationError, "census_reference .*InvalidObservation"):
                        gen.validate_and_extract(self.rows, "aarch64")
                path.write_text(json.dumps(original))
                self.assertEqual(len(gen.validate_and_extract(self.rows, "aarch64")["syscalls"]), 379)
            finally:
                gen.CENSUS_OBSERVATIONS = saved

    def test_census_child_needs_both_a_guard_and_a_start_byte(self):
        from unittest.mock import Mock, patch
        lib = Mock()
        baseline = {"read": 0, "write": 1, "exit_group": 231}
        requests = [(2, ())]
        with patch.object(census_probe, "os") as io, patch.object(census_probe, "confine") as guard:
            guard.side_effect = census_probe.ProbeError("filter_failed")
            with self.assertRaisesRegex(census_probe.ProbeError, "filter_failed"):
                census_probe.scan_child(3, lib, baseline, (), requests)
            io.write.assert_not_called()
            guard.side_effect = None
            io.write.return_value = 1
            for message in (b"", b"R", b"X"):
                io.read.return_value = message
                with self.assertRaisesRegex(census_probe.ProbeError, "scan_start"):
                    census_probe.scan_child(3, lib, baseline, (), requests)
        lib.syscall.assert_not_called()

    def test_census_needs_agreement_on_every_candidate(self):
        # Synthetic trace. No unassigned call is made on the development host.
        baseline = {"read": 0, "write": 1, "exit_group": 231}
        numbers = [i for i in range(512) if i not in baseline.values()]
        lines = [f"[{i:4d}] call_{i}(-1) = -1 ENOSYS (Function not implemented) (INJECTED)"
                 if i < 379 else f"[{i:4d}] syscall_{i:#x}(-1) = -1 EPERM (Operation not permitted)"
                 for i in numbers]
        replies = bytes(errno.ENOSYS if i < 379 else errno.EPERM for i in numbers)
        parsed = census_probe.parse_scan_log("\n".join(lines), baseline, replies)
        self.assertEqual(parsed, baseline | {f"call_{i}": i for i in numbers if i < 379})
        holes = [f"[{i:4d}] syscall_{i:#x}(-1) = -1 EPERM (Operation not permitted)" for i in numbers]
        with self.assertRaisesRegex(census_probe.ProbeError, "census_too_small"):
            census_probe.parse_scan_log("\n".join(holes), baseline, bytes([errno.EPERM] * len(numbers)))
        for rows, answers, reason in (
            (lines[:10], replies, "incomplete_scan"),
            (lines[:-1], replies, "incomplete_scan"),
            (lines[1:], replies, "scan_order"),
            (lines[:23] + lines[24:], replies, "scan_order"),
            (list(reversed(lines)), replies, "scan_order"),
            (lines + lines[:1], replies, "duplicate_nr_2"),
            (lines + ["[ 512] oob_call(-1) = -1 ENOSYS (INJECTED)"], replies, "nr_out_of_range"),
            ([lines[0].replace(" (INJECTED)", "")] + lines[1:], replies, "not_injected_2"),
            ([lines[0].replace("ENOSYS", "EPERM")] + lines[1:], replies, "not_injected_2"),
            ([lines[0].replace("call_2", "read")] + lines[1:], replies, "duplicate_name_read"),
            (lines[:-1] + [lines[-1].replace("0x1ff", "0x1fe")], replies, "wrong_hole_511"),
            (lines[:-1] + [lines[-1].replace("EPERM", "ENOSYS")], replies, "unguarded_hole_511"),
            (lines, replies[:-1], "reply_count"),
            (lines, bytes([errno.EPERM]) + replies[1:], "reply_mismatch_2"),
            (lines, replies[:-1] + bytes([errno.ENOSYS]), "reply_mismatch_511"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(census_probe.ProbeError, reason):
                census_probe.parse_scan_log("\n".join(rows), baseline, answers)
        for bad in ({"read": 0}, baseline | {"write": 0}, baseline | {"exit_group": 512}):
            with self.assertRaises(census_probe.ProbeError):
                census_probe.parse_scan_log("\n".join(lines), bad, replies)

    def test_tier_boundaries_refusals_decoders_and_interface_requirements(self):
        """fos-sa9y: tier boundaries, Tier 4 refusals, argument decoders, fuzzing, coverage, §14.2 reqs."""
        bpf_idx = next(i for i, r in enumerate(self.rows["syscalls"]) if r["name"] == "bpf")
        # Tier 4 refusal cannot be silently promoted or stripped of errno.
        for mutate, reason in (
            (lambda r: r.update(tier=0), "InvalidTier"),
            (lambda r: r.update(refusal_errno="EINVAL"), "InvalidRefusalErrno"),
            (lambda r: r.pop("refusal_errno"), "InvalidRefusalErrno"),
            (lambda r: r.update(group="sockets"), "InvalidTier"),
            (lambda r: r.update(args=["KernelPtr"]), "InvalidArgs"),
            (lambda r: r.update(args=["U64"] * 7), "InvalidArgs"),
        ):
            bad = copy.deepcopy(self.rows)
            mutate(bad["syscalls"][bpf_idx])
            with self.assertRaisesRegex(gen.ValidationError, f"syscalls.bpf .*{reason}"):
                gen.validate_and_extract(bad, "x86_64")
        # Verify generated per-ISA tables cover decoders, LAB.09 fuzzing, Appendix B coverage, §14.2 reqs.
        valid_groups = set(gen.VALID_SYSCALL_GROUPS)
        for req_id, _sec, _summary, groups in gen.NUCLEUS_INTERFACE_REQUIREMENTS:
            self.assertTrue(groups and set(groups) <= valid_groups, req_id)
        for isa, expected_present in (("x86_64", 379), ("aarch64", 322)):
            module = gen.render_rust_module(gen.validate_and_extract(self.rows, isa), self.digest)
            fuzz_count = len(re.findall(r"^    FuzzSyscallDesc \{", module, re.M))
            self.assertEqual(fuzz_count, expected_present)
            tier_rows = re.findall(
                r"^    CoverageTierRow \{ target_tier: (?:Some\(\d+\)|None), total_registered: (\d+), "
                r"present_on_isa: (\d+), implemented: (\d+), partial: (\d+), refused: (\d+), absent: (\d+) \},$",
                module, re.M,
            )
            self.assertEqual(len(tier_rows), 6)
            self.assertEqual(sum(int(r[0]) for r in tier_rows), 379)
            self.assertEqual(sum(int(r[1]) for r in tier_rows), expected_present)
            self.assertEqual(sum(int(r[2]) for r in tier_rows), 0)
            self.assertEqual(sum(int(r[4]) for r in tier_rows), 21)
            self.assertEqual(sum(int(r[5]) for r in tier_rows), 358)
            group_rows = re.findall(r"^    CoverageGroupRow \{", module, re.M)
            self.assertEqual(len(group_rows), len(gen.VALID_SYSCALL_GROUPS))
            self.assertIn("pub fn decode_after_filter(", module)
            self.assertIn("pub const NUCLEUS_INTERFACE_REQUIREMENTS:", module)

    def test_fos_boot_consumes_only_generated_tables(self):
        """fos-58ky4: fos-boot holds zero handwritten Linux ABI constants, layouts, or syscall tables."""
        self.assertEqual(boot_consumer_bypasses(), [])
        text = BOOT_NUCLEUS.read_text()
        for injected, needle in (
            ("\nconst LINUX_EPERM: i64 = 1;\n", "LINUX_EPERM"),
            ("\nconst LINUX_O_DIRECTORY: u64 = 0x10000;\n", "LINUX_O_DIRECTORY"),
            ("\nconst ARCH_SET_FS: u64 = 0x1002;\n", "ARCH_SET_FS"),
            ("\nconst EBADF: i64 = 9;\n", "EBADF"),
            ("\nconst LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;\n", "LANDLOCK_ACCESS_FS_READ_FILE"),
            ("\nconst LINUX_LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;\n", "LINUX_LANDLOCK_ACCESS_FS_TRUNCATE"),
            ("\npub(crate) const LANDLOCK_FS_ALIAS: u64 = 1 << 0;\n", "LANDLOCK_FS_ALIAS"),
            ("\nenum LinuxSyscall { Read }\n", "handwritten LinuxSyscall enum"),
            ("\n// (TargetIsa::X86_64, 257) => openat\n", "numbered dispatch"),
        ):
            hits = boot_consumer_bypasses(nucleus_override=text + injected)
            self.assertTrue(any(needle in h for h in hits), (needle, hits))
        for removed in (
            "linux_abi::x86_64::lookup(nr)",
            "linux_abi::aarch64::lookup(nr)",
            "linux_abi::aarch64::open::O_DIRECTORY",
            "stat_calls::answer(",
            "wait_calls::answer(",
            "landlock_access_fs::{",
        ):
            hits = boot_consumer_bypasses(nucleus_override=text.replace(removed, f"/* {removed} */"))
            self.assertIn(f"missing {removed}", hits)
        # fos-o8r8d: a handwritten Landlock constant returning under a DIFFERENT local name
        # (both replacing a generated import AND feeding linux_landlock_check_path directly) is caught!
        renamed_override = (
            text.replace("LANDLOCK_ACCESS_FS_MAKE_DIR as LINUX_LANDLOCK_ACCESS_FS_MAKE_DIR,\n", "")
            .replace("LINUX_LANDLOCK_ACCESS_FS_MAKE_DIR", "MY_LOCAL_MK_RIGHT")
            + "\nconst MY_LOCAL_MK_RIGHT: u64 = 1 << 7;\n"
        )
        renamed_hits = boot_consumer_bypasses(nucleus_override=renamed_override)
        self.assertIn("missing landlock_access_fs::LANDLOCK_ACCESS_FS_MAKE_DIR", renamed_hits)
        self.assertTrue(
            any("non-generated landlock right MY_LOCAL_MK_RIGHT" in h for h in renamed_hits),
            renamed_hits,
        )
        # Replace call-site usage only (keeping the import intact!) to prove call-site enforcement too,
        # including binary (0b...), octal (0o...), and suffixed (1u64) numeric literals.
        for sneaky_tok in ("SNEAKY_EXEC_BIT", "0b100", "0o4", "1u64"):
            call_only_override = text.replace(
                "linux_landlock_check_path(self.proc, io, text, LINUX_LANDLOCK_ACCESS_FS_EXECUTE)?",
                f"linux_landlock_check_path(self.proc, io, text, {sneaky_tok})?",
            ) + ("\nconst SNEAKY_EXEC_BIT: u64 = 1;\n" if sneaky_tok == "SNEAKY_EXEC_BIT" else "")
            call_hits = boot_consumer_bypasses(nucleus_override=call_only_override)
            self.assertTrue(
                any(f"non-generated landlock right {sneaky_tok}" in h for h in call_hits),
                (sneaky_tok, call_hits),
            )

    def test_constants_probe_parses_only_a_complete_trace(self):
        lines = [
            '[   1] write(1, "K_BEGIN", 7) = 7',
            '[  16] ioctl(0x3, 0x40045431, 0x7ffc) = 0',
            '[   1] write(1, "K_GET", 5) = 5',
            '[  16] ioctl(0x4, 0x5401, 0x7ffc) = 0',
            '[   1] write(1, "K_SIZE", 6) = 6',
            '[  16] ioctl(0x4, 0x5413, 0x7ffc) = 0',
            '[   1] write(1, "K_THREAD", 8) = 8',
            '[pid   516] [  60] exit(0) = ?',
            '[pid   515] [   1] write(1, "K_END", 5) = 5',
            '[pid   515] [ 231] exit_group(23) = ?',
        ]
        requests, numbers = constant_probe.parse_trace("\n".join(lines))
        self.assertEqual(numbers, {"exit": 60, "exit_group": 231})
        self.assertEqual(requests, {"TCGETS": 0x5401, "TIOCGWINSZ": 0x5413})
        for bad, reason in ((lines[:7] + lines[8:], "thread_exit"),
                            (lines[:9], "process_exit"),
                            (lines[:3] + [lines[3].replace("0x4,", "0x5,")] + lines[4:], "ioctl_fd"),
                            (lines[:4] + lines[5:], "invalid_markers"),
                            (lines[:3] + [lines[3], lines[3]] + lines[4:], "ioctl_count"),
                            (lines[:9] + [lines[9].replace("231", "60")], "exit_collision")):
            with self.assertRaisesRegex(ValueError, f"^{reason}$"):
                constant_probe.parse_trace("\n".join(bad))

    def test_number_observation_cannot_prove_flags_or_a_handler(self):
        for isa in ARCHES:
            source = f"probe:graft-v1-{isa}"
            rows = copy.deepcopy(self.rows)
            rows["flags"][0][f"{isa}_source"] = source
            with self.assertRaisesRegex(gen.ValidationError, "WrongObservation"):
                gen.validate_and_extract(rows, isa)
            rows = copy.deepcopy(self.rows)
            rows["syscalls"][0].update(status="implemented", tier=0, target_tier=0, handler="fixture::read")
            rows["syscalls"][0][f"{isa}_probe"] = source
            with self.assertRaisesRegex(gen.ValidationError, "UnsupportedAbiSource"):
                gen.validate_and_extract(rows, isa)

    def test_every_source_is_required_even_when_the_other_isa_is_present(self):
        for path in PATHS:
            for isa in ARCHES:
                rows = copy.deepcopy(self.rows)
                del rows["paths"][path][isa]
                with self.assertRaisesRegex(ValueError, f"{path}: missing or wrong source for {isa}"):
                    check_registry(rows)

    def test_path_cannot_establish_a_layout_or_another_subject(self):
        for name, value, reason in (("aarch64_stride", 16, "unsupported ABI fact"),
                                    ("x86_64", f"{PROBE}#proc_status", "wrong source"),
                                    ("tier", 0, "wrong tier")):
            rows = copy.deepcopy(self.rows)
            rows["paths"]["limits"][name] = value
            with self.assertRaisesRegex(ValueError, f"limits: .*{reason}"):
                check_registry(rows)
            with self.assertRaises(gen.ValidationError):
                gen.validate_and_extract(rows, "x86_64")

    def test_no_smaller_inventory_or_promoted_refusal(self):
        for path in PATHS:
            rows = copy.deepcopy(self.rows)
            del rows["paths"][path]
            with self.assertRaisesRegex(ValueError, "missing or unreviewed path"):
                check_registry(rows)
            with self.assertRaisesRegex(gen.ValidationError, "MissingPaths"):
                gen.validate_and_extract(rows, "aarch64")
        for key in ("unknown_after_filter", "hidden_result", "missing_path"):
            rows = copy.deepcopy(self.rows)
            rows["policy"][key] = "supported"
            with self.assertRaisesRegex(ValueError, "refused operation changed"):
                check_registry(rows)
            with self.assertRaisesRegex(gen.ValidationError, "InvalidPolicy"):
                gen.validate_and_extract(rows, "aarch64")

    def test_strict_int_types_and_unique_json_keys(self):
        """Reject Python bool/float values masquerading as integer ABI numbers and duplicate JSON keys."""
        # Syscall numbers 0 (x86_64 read) and 1 (x86_64 write) compare equal to False/True in Python.
        for name, bad_nr in (("read", False), ("read", 0.0), ("write", True), ("write", 1.0)):
            rows = copy.deepcopy(self.rows)
            next(r for r in rows["syscalls"] if r["name"] == name)["x86_64_nr"] = bad_nr
            with self.assertRaisesRegex(ValueError, f"wrong census syscall x86_64.{name}"):
                check_registry(rows)
        # Refused syscall tier/target_tier and policy hidden_tier must reject floats.
        rows = copy.deepcopy(self.rows)
        next(r for r in rows["syscalls"] if r["status"] == "refused")["tier"] = 4.0
        with self.assertRaisesRegex(ValueError, "wrong refused syscall"):
            check_registry(rows)
        rows = copy.deepcopy(self.rows)
        rows["policy"]["hidden_tier"] = 4.0
        with self.assertRaisesRegex(ValueError, "unknown or refused operation changed"):
            check_registry(rows)
        # Constant values 0 and 1 must reject False/True and floats in check_constant_rows & check_registry.
        for group, name, bad_val in (("af", "AF_UNSPEC", False), ("errno", "EPERM", True), ("poll", "POLLIN", 1.0)):
            rows = copy.deepcopy(self.rows)
            next(r for r in rows["flags"] if r["group"] == group and r["name"] == name)["x86_64_value"] = bad_val
            with self.assertRaisesRegex(ValueError, f"wrong constant {group}.{name}"):
                check_registry(rows)
        # Layout offset 0 and stride/align must reject False and floats in check_layout_rows & check_registry.
        zero_layout = next(
            r for r in self.rows["layouts"] if r["name"] == "epoll_event" and r["field"] == "events"
        )
        self.assertEqual(zero_layout["x86_64_offset"], 0)
        for field_key, bad_val in (("x86_64_offset", False), ("x86_64_stride", float(zero_layout["x86_64_stride"]))):
            rows = copy.deepcopy(self.rows)
            next(
                r for r in rows["layouts"] if r["name"] == "epoll_event" and r["field"] == "events"
            )[field_key] = bad_val
            with self.assertRaisesRegex(ValueError, "wrong layout epoll_event.events"):
                check_registry(rows)
        # _load_json accepts valid JSON and rejects duplicate keys, NaN/Infinity, deep nesting, and symlinks.
        import tempfile
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            good = Path(tmp) / "good.json"
            good.write_text('{"a": 1, "b": 2}', encoding="utf-8")
            self.assertEqual(_load_json(good), {"a": 1, "b": 2})
            for fname, raw in (
                ("dup.json", '{"a": 1, "a": 2}'),
                ("nan.json", '{"a": NaN}'),
                ("inf.json", '{"a": Infinity}'),
                ("deep.json", "{" * 5000),
            ):
                bad_p = Path(tmp) / fname
                bad_p.write_text(raw, encoding="utf-8")
                with self.assertRaises(ValueError):
                    _load_json(bad_p)
            sym_p = Path(tmp) / "sym.json"
            sym_p.symlink_to(good)
            with self.assertRaisesRegex(ValueError, "symlinked JSON input"):
                _load_json(sym_p)
        # Recursive _exact_equal rejects bool/int/float confusion inside nested dicts and lists.
        self.assertFalse(_exact_equal({"read": 0}, {"read": False}))
        self.assertFalse(_exact_equal({"pollfd": [8, 4, 0]}, {"pollfd": [8, 4, False]}))
        self.assertFalse(_exact_equal({"write": 1}, {"write": 1.0}))
        self.assertTrue(_exact_equal({"read": 0, "ok": [True, 1]}, {"read": 0, "ok": [True, 1]}))
        # Malformed non-dict registry fails cleanly with ValueError instead of TypeError/AttributeError.
        for bad_reg in ([], {"schema": 1, "reference": "graft-v1", "paths": {}, "policy": {},
                             "flags": [], "syscalls": ["not-a-dict"], "layouts": []}):
            with self.assertRaisesRegex(ValueError, "unsupported ABI registry"):
                check_registry(bad_reg)


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe-syscalls"]:
        sys.exit(probe_dispatch())
    if sys.argv[1:] == ["--probe-open-modes"]:
        sys.exit(probe_open_modes())
    if sys.argv[1:] == ["--probe-layouts"]:
        sys.exit(probe_layouts())
    if sys.argv[1:] == ["--probe-constants"]:
        sys.exit(probe_constants())
    if sys.argv[1:] == ["--probe-census"]:
        sys.exit(probe_census())
    unittest.main()
