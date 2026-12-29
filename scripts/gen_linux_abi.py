"""GOV.07 clean-room Linux ABI validator and constant-table generator (§32.7, §14.4).

Validates a clean-room ABI registry (e.g. `registries/linux_abi.toml`) against
permitted non-kernel sources under OQ-01's default ("manual pages, standards and
observation only"; no Linux kernel source or UAPI header paths) and emits
`#![forbid(unsafe_code)]`, `#![no_std]` Rust constant modules per architecture
(`x86_64.rs` and `aarch64.rs`).

Exit codes:
  0  validated and generated cleanly
  1  validation failure (missing/forbidden source, invalid schema, policy error)
  2  unavailable / missing input file or invalid CLI arguments
"""
import argparse
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe_linux_abi as probe
import probe_linux_census as census_probe
import probe_linux_constants as constant_probe
import probe_linux_layouts as layout_probe


ARCHES = ("x86_64", "aarch64")
OBSERVATIONS = Path(__file__).resolve().parents[1] / "registries/linux_abi_observations.json"
LAYOUT_OBSERVATIONS = Path(__file__).resolve().parents[1] / "registries/linux_abi_layouts.json"
LAYOUT_KEYS = {"source", "isa", "embedding", "observer_sha256", "probe_c_sha256", "alignments",
               "sentinels", "variants", "cross_checks", "layouts", "console"}
CONSTANT_OBSERVATIONS = Path(__file__).resolve().parents[1] / "registries/linux_abi_constants.json"
CENSUS_OBSERVATIONS = Path(__file__).resolve().parents[1] / "registries/linux_abi_census.json"
CENSUS_KEYS = {"source", "isa", "embedding", "observer_sha256", "scan_limit", "syscalls"}
VALID_SYSCALL_GROUPS = (
    "identity_exit",
    "threads",
    "process",
    "memory",
    "file_io",
    "paths_metadata",
    "xattr",
    "durability",
    "file_locks",
    "readiness",
    "event_descriptors",
    "pipes",
    "futex",
    "signals",
    "clocks_timers",
    "scheduling",
    "credentials",
    "limits_info",
    "sockets",
    "sessions_terminals",
    "memory_files",
    "change_notification",
    "sysv_posix_ipc",
    "mounts",
    "namespaces",
    "io_uring",
    "sandboxing",
    "debugging",
    "refused_by_design",
    "unclassified_absent",
)
VALID_ARG_KINDS = (
    "Fd",
    "DirFd",
    "Ptr",
    "MutPtr",
    "CStr",
    "Size",
    "Offset",
    "Flags",
    "Mode",
    "Pid",
    "Id",
    "Signal",
    "Cmd",
    "IoctlReq",
    "Int",
    "U64",
)
VALID_REFUSAL_ERRNOS = ("EPERM", "ENOSYS")
# Plan §14.2: Nucleus interface requirements demanded by Graft (generated alongside tables).
NUCLEUS_INTERFACE_REQUIREMENTS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "GFT-REQ-01",
        "§14.2",
        "Typed user-memory accessors bounding every copy and returning faults without panicking",
        ("file_io", "paths_metadata", "xattr", "sockets", "signals", "sysv_posix_ipc", "debugging"),
    ),
    (
        "GFT-REQ-02",
        "§14.2",
        "Typed saved user-register view that sanitizes privileged CPU state",
        ("threads", "process", "signals", "sandboxing", "debugging"),
    ),
    (
        "GFT-REQ-03",
        "§14.2",
        "Per-thread work-before-return-to-user-mode flag and hook for signal delivery and cancellation",
        ("signals", "process", "threads"),
    ),
    (
        "GFT-REQ-04",
        "§14.2",
        "Cross-CPU trap force mechanism to pull a running thread on another core into the kernel",
        ("signals", "memory", "debugging", "sandboxing"),
    ),
    (
        "GFT-REQ-05",
        "§14.2",
        "Fault up-call delivering unresolved page faults and CPU exceptions to the thread personality",
        ("signals", "memory", "debugging"),
    ),
    (
        "GFT-REQ-06",
        "§14.2",
        "Nucleus wait primitives reporting Interrupted and Cancelled outcomes distinctly",
        ("readiness", "futex", "pipes", "sockets", "clocks_timers", "event_descriptors", "io_uring"),
    ),
    (
        "GFT-REQ-07",
        "§14.2",
        "Copy-on-write address-space duplication for single-threaded and general fork",
        ("process", "memory"),
    ),
    (
        "GFT-REQ-08",
        "§14.2",
        "Borrowed parent address space for vfork until child execve or exit",
        ("process", "memory"),
    ),
    (
        "GFT-REQ-09",
        "§14.2",
        "Process creation placing the root region as a child of a named launch region held by the instance",
        ("process", "identity_exit", "namespaces"),
    ),
    (
        "GFT-REQ-10",
        "§14.2",
        "Creation of persistent launch regions under a named parent region gated by spawn right",
        ("process", "sessions_terminals", "credentials"),
    ),
    (
        "GFT-REQ-11",
        "§14.2",
        "Fallible instance-budgeted arena allocation returning ENOMEM with zero global kernel heap allocation",
        ("file_io", "paths_metadata", "memory", "memory_files", "readiness", "sockets", "mounts"),
    ),
    (
        "GFT-REQ-12",
        "§14.2/§7.9",
        "Core-stack pivot, fault-fence verification, bounded non-recursive handler frames and core sleeping lock tokens",
        ("sandboxing", "file_locks", "durability", "scheduling", "limits_info", "change_notification"),
    ),
)
SINGLE_BIT_GROUPS = frozenset({
    "open",
    "at",
    "poll",
    "epoll_flag",
    "eventfd",
    "timer_flag",
    "timerfd_flag",
    "seccomp_flag",
    "landlock_flag",
    "landlock_access_fs",
    "fd_flag",
    "wait",
    "clone",
    "sa_flag",
    "ss_flag",
    "msg",
    "prot",
    "map",
    "at_statx",
    "sync_range",
    "close_range",
    "memfd_flag",
    "seal",
    "resolve",
    "futex_flag",
    "st_flag",
    "access_mode",
    "at_access",
    "rename_flag",
    "grnd",
})
SIGNED_FLAG_GROUPS = frozenset({"dirfd", "shutdown", "si_code", "rlim", "rusage_who"})
OPTIONAL_ISA_FLAGS = frozenset({("aarch64", "arch_prctl"), ("x86_64", "signal_fp")})


def constant_groups(target: str) -> dict[str, tuple[str, ...]]:
    return {
        "syscalls": constant_probe.expected_syscalls(target),
        "errno": tuple(name for name, _ in constant_probe.ERRNO),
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
        "signal_fp": constant_probe.expected_signal_fp(target),
        "msg": constant_probe.MSG,
        "itimer": constant_probe.ITIMER,
        "arch_prctl": constant_probe.expected_arch_prctl(target),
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


CONSTANT_KEYS = {"source", "isa", "embedding", "observer_sha256", "scanner_sha256",
                 *constant_groups("x86_64")}
# The C type each flag group has at the Graft/fos-boot boundary.
CONSUMER_TYPES = {
    "errno": "i64",
    "dirfd": "i32",
    "poll": "u32",
    "epoll_flag": "u32",
    "af": "u16",
    "shutdown": "i32",
    "audit": "u32",
    "dirent": "u8",
    "si_code": "i32",
    "ss_flag": "u32",
    "sigaction": "usize",
    "siginfo": "usize",
    "altstack": "usize",
    "signal_frame": "usize",
    "signal_fp": "u32",
    "rlim": "i64",
    "stat": "usize",
    "stx": "usize",
    "statfs": "usize",
    "rusage": "usize",
    "rusage_who": "i32",
    "tms": "usize",
    "msghdr": "usize",
    "lock_place": "usize",
}
PROC_SOURCE = "crates/tools/registry-check/tests/graft.rs#proc_"
PROC_TIERS = {"status": 0, "limits": 1, "statm": 2, "uid_map": 3}
GRAFT_POLICY = dict(unknown_after_filter="absent:ENOSYS", missing_path="absent:ENOENT",
                    hidden_device="/dev/kvm", hidden_tier=4, hidden_result="refused:ENOENT")
FORBIDDEN_SOURCE_FRAGMENTS = (
    "linux/",
    "include/uapi",
    "uapi/",
    "asm-generic",
    "torvalds/linux",
    "torvalds",
    "kernel.org",
    "arch/x86",
    "arch/arm64",
    "/usr/include/",
    "usr/include/",
    "include/linux",
    "glibc/",
    "%2f",
    "%5c",
    "%2e",
    "..",
)
RUST_KEYWORDS = frozenset({
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else",
    "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop",
    "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self",
    "static", "struct", "super", "trait", "true", "type", "unsafe", "use",
    "where", "while", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield", "gen",
})
ALLOWED_FLAG_FIELDS = frozenset({
    "group", "name", "source",
    "x86_64_value", "aarch64_value", "x86_64_source", "aarch64_source",
})
ALLOWED_LAYOUT_FIELDS = frozenset({
    "name", "field", "source",
    "x86_64_offset", "x86_64_stride", "x86_64_align", "x86_64_source",
    "aarch64_offset", "aarch64_stride", "aarch64_align", "aarch64_source",
})
CONSUMER_TYPE_BOUNDS = {
    "u8": (0, 2**8),
    "u16": (0, 2**16),
    "u32": (0, 2**32),
    "u64": (0, 2**64),
    "usize": (0, 2**64),
    "i32": (-(2**31), 2**31),
    "i64": (0, 2**63),
}
PERMITTED_SOURCE_PREFIXES = (
    "https://man7.org/linux/man-pages/",
    "man:",
    "posix:",
    "sysv-abi:",
    "arch-abi:",
    "libc-doc:",
    "conformance:",
    "probe:",
)
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
VALID_STATUSES = ("implemented", "partial", "refused", "absent")
AGENTS_REQUIRED_MARKERS = (
    "Clean-Room Rule for Linux Compatibility",
    "Do not read Linux kernel implementation source",
    "registries/linux_abi.toml",
    "Black-box layout probes",
    "registry-check",
)


class ValidationError(Exception):
    def __init__(self, target: str, row: str, reason: str) -> None:
        super().__init__(f"target={target} row={row} reason={reason}")
        self.target = target
        self.row = row
        self.reason = reason


def is_permitted_source(source: object, *, is_layout: bool = False) -> bool:
    return isinstance(source, str) and is_permitted_text(source, is_layout)


# A thousand rows name a few dozen sources, and the tests check all rows thousands of times.
@functools.lru_cache(maxsize=4096)
def is_permitted_text(source: str, is_layout: bool) -> bool:
    if not source or not source.isascii() or not source.isprintable() or " " in source or "\\" in source or ".." in source:
        return False
    if source.startswith(PROC_SOURCE):
        return not is_layout and source[len(PROC_SOURCE):] in PROC_TIERS
    if is_layout and not source.startswith("probe:sentinel-"):
        return False
    for prefix in PERMITTED_SOURCE_PREFIXES:
        if source.startswith(prefix):
            suffix = source[len(prefix):].lower()
            if not suffix.strip() or any(bad in suffix for bad in FORBIDDEN_SOURCE_FRAGMENTS):
                return False
            if prefix in ("man:", "probe:") and re.search(r"\.h(?:$|[#/?])", suffix):
                return False
            return True
    return False


def names_probe(source: object, target: str) -> bool:
    if not isinstance(source, str) or not source.startswith("probe:") or not is_permitted_source(source):
        return False
    parts = source.removeprefix("probe:").split("-")
    return len(parts) > 1 and all(parts) and [p for p in parts if p in ARCHES] == [target]


def fact_source(row: dict, target: str, key: str, *, layout: bool = False) -> str:
    src = row.get(f"{target}_source")
    if not isinstance(src, str) or not src.strip():
        raise ValidationError(target, key, "MissingAbiSource")
    if (not is_permitted_source(src, is_layout=layout) or src.startswith(PROC_SOURCE)
            or (src.startswith("probe:") and not names_probe(src, target))):
        raise ValidationError(target, key, "UnsupportedAbiSource")
    return src


def check_agents_procedure(agents_path: Path) -> None:
    text = agents_path.read_text(encoding="utf-8")
    for marker in AGENTS_REQUIRED_MARKERS:
        if marker not in text:
            raise ValidationError("all", "AGENTS.md", "MissingCleanRoomProcedure")


def load_toml_strict(path: Path) -> tuple[dict, str]:
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValidationError("all", path.name, "ParseError") from exc
    if type(data.get("schema")) is not int or data["schema"] != 1:
        raise ValidationError("all", "schema", "UnsupportedSchema")
    return data, digest


def rust_str(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
    return f'"{escaped}"'


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate observation key")
    return result


def _reject_non_finite(token: str):
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _strict_json_loads(raw: bytes | str):
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    try:
        return json.loads(text, object_pairs_hook=unique_object, parse_constant=_reject_non_finite)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid observation JSON: {exc}") from exc


def reference_numbers(target: str) -> dict[str, int]:
    """Resolve a reviewed observation independently of the input TOML."""
    try:
        observations = _strict_json_loads(OBSERVATIONS.read_bytes())
        if not isinstance(observations, dict):
            raise ValueError("wrong observation")
        row = observations[target]
        if (not isinstance(row, dict) or set(observations) != set(ARCHES) or len(row) != 5
                or row["isa"] != target or row["embedding"] != "Hosted"
                or row["source"] != f"probe:graft-v1-{target}"
                or row["observer_sha256"] != hashlib.sha256(Path(probe.__file__).read_bytes()).hexdigest()):
            raise ValueError("wrong observation")
        return probe.numbers(row["events"])
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        raise ValidationError(target, "reference", "InvalidObservation") from error


def _validate_layout_record(
    record: dict, expected_fields: tuple[str, ...], mode: str,
    member: tuple[int, int] | None = None,
) -> dict[str, tuple[int, int, int, int]]:
    """Recheck sentinel derivation for one layout record; return `{field: (offset, span, stride, align)}`."""
    stride, align, fields = record["stride"], record["align"], record["fields"]
    if (set(record) != {"stride", "align", "fields"} or set(fields) != set(expected_fields)
            or type(stride) is not int or type(align) is not int
            or stride <= 0 or align <= 0 or (align & (align - 1)) or stride % align):
        raise ValueError("wrong record")
    widths = []
    parsed: dict[str, tuple[int, int, int, int]] = {}
    slot_span = None
    end = 0
    for idx, name in enumerate(expected_fields):
        field = fields[name]
        offset, width = field["offset"], field["span"]
        if (set(field) != {"offset", "span"} or type(offset) is not int or type(width) is not int
                or offset < 0 or width < 1 or offset + width > stride):
            raise ValueError("wrong field")
        if mode == "byte_array":
            if slot_span is None:
                slot_span = width
            if width != slot_span or offset != idx * slot_span:
                raise ValueError("wrong byte_array slot")
        elif mode == "shared":
            # Consecutive fields. A timer member is a complete time. Paths
            # and terminal controls are byte arrays with measured extents.
            span, natural = member or (width, width)
            if name in ("sun_path", "control_bytes"):
                natural = 1
            if width != span or natural & (natural - 1) or offset != end or offset % natural:
                raise ValueError("wrong shared field")
            widths.append(natural)
            end += width
        else:
            nat = layout_probe.natural(width)
            req_align = min(align, nat) if mode == "packed" else nat
            if offset % req_align:
                raise ValueError("wrong field")
            widths.append(nat)
        parsed[name] = (offset, width, stride, align)
    spans = sorted((offset, offset + width) for offset, width, _, _ in parsed.values())
    if any(prev_end > next_start for (_, prev_end), (next_start, _) in zip(spans, spans[1:])):
        raise ValueError("overlapping fields")
    if mode == "shared" and end != stride:
        raise ValueError("wrong shared stride")
    if mode == "byte_array":
        if align != 1 or slot_span is None or slot_span * len(expected_fields) != stride:
            raise ValueError("wrong byte_array alignment")
    else:
        expected_align = min(max(widths), stride & -stride) if mode == "packed" else max(widths)
        if align != expected_align:
            raise ValueError("wrong alignment")
    return parsed


def reference_layouts(target: str) -> tuple[dict[tuple[str, str], tuple[int, int, int]], dict[str, str]]:
    """Resolve the retained sentinel observation for this ISA, rechecking multi-libc/compiler agreement."""
    try:
        observations = _strict_json_loads(LAYOUT_OBSERVATIONS.read_bytes())
        if not isinstance(observations, dict):
            raise ValueError("wrong observation")
        row = observations[target]
        if (not isinstance(row, dict) or set(observations) != set(ARCHES) or set(row) != LAYOUT_KEYS
                or row["isa"] != target or row["embedding"] != "Hosted"
                or row["source"] != f"probe:sentinel-v1-{target}"
                or row["observer_sha256"] != hashlib.sha256(Path(layout_probe.__file__).read_bytes()).hexdigest()
                or row["probe_c_sha256"] != hashlib.sha256(layout_probe.PROBE_C.read_bytes()).hexdigest()
                or not isinstance(row["alignments"], list)
                or any(type(v) is not int for v in row["alignments"])
                or row["alignments"] != list(layout_probe.ALIGNMENTS)
                or not isinstance(row["sentinels"], list)
                or any(type(v) is not int for v in row["sentinels"])
                or row["sentinels"] != list(layout_probe.SENTINELS)
                or type(row["variants"]) is not int
                or row["variants"] != len(layout_probe.VARIANTS)):
            raise ValueError("wrong observation")
        expected_layouts = {
            "stat": (layout_probe.FIELDS, "natural"),
            "epoll_event": (layout_probe.EPOLL_FIELDS, "packed"),
            "utsname": (layout_probe.UTSNAME_FIELDS, "byte_array"),
            "iovec": (layout_probe.IOVEC_FIELDS, "natural"),
            "pipefd_pair": (layout_probe.PIPEFD_PAIR_FIELDS, "natural"),
            **{name: (fields, "byte_array" if fields == ("bytes",) else "shared")
               for name, fields in layout_probe.SHARED_FIELDS.items()},
        }
        if set(row["layouts"]) != set(expected_layouts):
            raise ValueError("unexpected layout")
        result: dict[tuple[str, str], tuple[int, int, int]] = {}
        canonical_stat = None
        nested = {"itimerspec": "timespec", "itimerval": "timeval"}
        for layout_name, (expected_fields, mode) in expected_layouts.items():
            member = None
            if layout_name in nested:
                time = row["layouts"][nested[layout_name]]
                member = (time["stride"], time["align"])
            parsed = _validate_layout_record(row["layouts"][layout_name], expected_fields, mode, member)
            if layout_name == "stat":
                canonical_stat = parsed
            for name, (offset, _span, stride, align) in parsed.items():
                result[(layout_name, name)] = (offset, stride, align)

        console = row["console"]
        terminal = row["layouts"]["kernel_termios"]
        if (not isinstance(console, str) or len(console) != 2 * terminal["stride"]
                or not re.fullmatch("[0-9a-f]+", console)):
            raise ValueError("wrong console record")
        initial = {}
        for name, field in terminal["fields"].items():
            start = 2 * field["offset"]
            initial[name] = console[start:start + 2 * field["span"]]
        shared = layout_probe.shared_record(row["layouts"], console)
        census = reference_census(target)
        call_numbers = {name: census[name] for name in (*layout_probe.LIBRARY_CALLS, *layout_probe.PROCESS_CALLS)}
        cross_checks = row["cross_checks"]
        if not isinstance(cross_checks, dict) or set(cross_checks) != set(layout_probe.REQUIRED_LIBCS):
            raise ValueError("missing cross_checks")
        for libc_name in layout_probe.REQUIRED_LIBCS:
            cc = cross_checks[libc_name]
            if (not isinstance(cc, dict)
                    or set(cc) != {"libc_version", "call", "events", "compilers", "shared_calls"}
                    or cc["shared_calls"] != call_numbers
                    or any(type(nr) is not int for nr in cc["shared_calls"].values())
                    or not isinstance(cc["libc_version"], str)
                    or not layout_probe.VERSION_RE.fullmatch(cc["libc_version"])
                    or cc["call"] not in layout_probe.SUPPORTED_CALLS):
                raise ValueError(f"invalid cross_check {libc_name}")
            traced_call, traced_nr = layout_probe.call_from_events(
                cc["events"], expected_count=layout_probe.EVENTS,
            )
            if traced_call != cc["call"] or census.get(traced_call) != traced_nr:
                raise ValueError(f"mismatched call {libc_name}")
            compilers = cc["compilers"]
            if not isinstance(compilers, dict) or set(compilers) != set(layout_probe.REQUIRED_COMPILERS):
                raise ValueError(f"missing compilers {libc_name}")
            for cname in layout_probe.REQUIRED_COMPILERS:
                comp = compilers[cname]
                if (not isinstance(comp, dict)
                        or set(comp) != {"version", "events", "byte_identical", "stat", "shared"}
                        or not isinstance(comp["version"], str)
                        or not layout_probe.VERSION_RE.fullmatch(comp["version"])
                        or comp["byte_identical"] is not True):
                    raise ValueError(f"invalid compiler {libc_name}.{cname}")
                c_call, c_nr = layout_probe.call_from_events(
                    comp["events"], expected_count=layout_probe.COMPILED_EVENTS,
                )
                if (c_call, c_nr) != (traced_call, traced_nr):
                    raise ValueError(f"mismatched compiler call {libc_name}.{cname}")
                comp_stat = _validate_layout_record(comp["stat"], layout_probe.FIELDS, "natural")
                if comp_stat != canonical_stat:
                    raise ValueError(f"mismatched compiler stat {libc_name}.{cname}")
                if (comp["shared"] != shared
                        or any(type(n) is not int for values in comp["shared"].values() for n in values)):
                    raise ValueError(f"mismatched compiler layouts {libc_name}.{cname}")
        return result, initial
    except (ValueError, KeyError, TypeError, AttributeError, ZeroDivisionError, RecursionError) as error:
        raise ValidationError(target, "layout_reference", "InvalidObservation") from error


def reference_constants(target: str) -> dict[tuple[str, str], int]:
    """Resolve the retained constants observation for this ISA, rechecking what the probe enforced."""
    try:
        observations = _strict_json_loads(CONSTANT_OBSERVATIONS.read_bytes())
        if not isinstance(observations, dict):
            raise ValueError("wrong observation")
        row = observations[target]
        if (not isinstance(row, dict) or set(observations) != set(ARCHES) or set(row) != CONSTANT_KEYS
                or row["isa"] != target or row["embedding"] != "Hosted"
                or row["source"] != f"probe:constants-v1-{target}"
                or row["scanner_sha256"] != hashlib.sha256(Path(census_probe.__file__).read_bytes()).hexdigest()
                or row["observer_sha256"] != hashlib.sha256(Path(constant_probe.__file__).read_bytes()).hexdigest()):
            raise ValueError("wrong observation")
        found = {}
        for group, names in constant_groups(target).items():
            values = row[group]
            if list(values) != list(names) or len(set(values.values())) != len(values):
                raise ValueError(f"wrong group {group}")
            if group in SIGNED_FLAG_GROUPS:
                if any(type(v) is not int or not -(2**31) <= v < 2**31 for v in values.values()):
                    raise ValueError(f"wrong signed group {group}")
            else:
                lo, hi = (0, 2**64) if group == "syscalls" else CONSUMER_TYPE_BOUNDS[CONSUMER_TYPES.get(group, "u64")]
                if any(type(v) is not int or not lo <= v < hi for v in values.values()):
                    raise ValueError(f"wrong group {group}")
            if group == "dirent" and any(not 0 < v < 256 for v in values.values()):
                raise ValueError("missing or out-of-range directory type")
            if group == "shutdown" and any(v < 0 for v in values.values()):
                raise ValueError("negative shutdown mode")
            if group == "sock":
                packet, mask = values["SOCK_PACKET"], values["SOCK_TYPE_MASK"]
                kinds = ("SOCK_STREAM", "SOCK_DGRAM", "SOCK_RAW", "SOCK_SEQPACKET")
                if (not 0 < packet < mask < 32 or mask & (mask + 1)
                        or any(not 0 < values[kind] < packet for kind in kinds)):
                    raise ValueError("socket type outside the observed field")
            if group in SINGLE_BIT_GROUPS and any(v & (v - 1) or not v for v in values.values()):
                raise ValueError(f"not one bit in {group}")
            found.update({(group, name): value for name, value in values.items()})
        return found
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        raise ValidationError(target, "constant_reference", "InvalidObservation") from error


def reference_census(target: str) -> dict[str, int]:
    """Resolve the retained full per-ISA Linux syscall census, rechecking bounds and uniqueness."""
    try:
        observations = _strict_json_loads(CENSUS_OBSERVATIONS.read_bytes())
        if not isinstance(observations, dict):
            raise ValueError("wrong census observation")
        row = observations[target]
        if (not isinstance(row, dict) or set(observations) != set(ARCHES) or set(row) != CENSUS_KEYS
                or row["isa"] != target or row["embedding"] != "Hosted"
                or row["source"] != f"probe:census-v1-{target}"
                or row["observer_sha256"] != hashlib.sha256(Path(census_probe.__file__).read_bytes()).hexdigest()
                or type(row["scan_limit"]) is not int or row["scan_limit"] != census_probe.SCAN_LIMIT):
            raise ValueError("wrong census observation")
        syscalls = row["syscalls"]
        if not isinstance(syscalls, dict) or len(syscalls) != census_probe.EXPECTED_COUNTS[target]:
            raise ValueError("wrong census size")
        seen_nrs: set[int] = set()
        for name, nr in syscalls.items():
            if (not isinstance(name, str) or not IDENT_RE.fullmatch(name)
                    or type(nr) is not int or not 0 <= nr < row["scan_limit"] or nr in seen_nrs):
                raise ValueError(f"bad census entry {name}")
            seen_nrs.add(nr)
        return dict(syscalls)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        raise ValidationError(target, "census_reference", "InvalidObservation") from error


def validate_and_extract(data: dict, target: str) -> dict:
    if target not in ARCHES:
        raise ValidationError(target, "target", "UnsupportedTarget")

    allowed_top = {"schema", "reference", "paths", "policy", "syscalls", "flags", "layouts"}
    extra_top = set(data) - allowed_top
    if extra_top:
        raise ValidationError(target, sorted(extra_top)[0], "UnsupportedSection")
    for section in ("syscalls", "flags", "layouts"):
        if section in data and not isinstance(data[section], list):
            raise ValidationError(target, section, "InvalidRow")

    # 1. Policy (required)
    policy = data.get("policy")
    if not isinstance(policy, dict):
        raise ValidationError(target, "policy", "MissingPolicy")
    for key, expected in GRAFT_POLICY.items():
        if type(policy.get(key)) is not type(expected) or policy[key] != expected:
            raise ValidationError(target, f"policy.{key}", "InvalidPolicy")
    if policy.keys() != GRAFT_POLICY.keys():
        raise ValidationError(target, "policy", "InvalidPolicy")

    # 2. Synthetic /proc paths (required)
    paths = data.get("paths")
    if not isinstance(paths, dict) or not PROC_TIERS.keys() <= paths.keys():
        raise ValidationError(target, "paths", "MissingPaths")
    path_rows: list[tuple[str, int, str]] = []
    for name in sorted(paths):
        row = paths[name]
        if not isinstance(row, dict) or set(row) - {"tier", *ARCHES}:
            raise ValidationError(target, f"paths.{name}", "InvalidRow")
        tier = row.get("tier")
        if type(tier) is not int or PROC_TIERS.get(name) != tier:
            raise ValidationError(target, f"paths.{name}", "InvalidTier")
        src = row.get(target)
        if not isinstance(src, str) or not src.strip():
            raise ValidationError(target, f"paths.{name}", "MissingAbiSource")
        if src != PROC_SOURCE + name or not is_permitted_source(src):
            raise ValidationError(target, f"paths.{name}", "UnsupportedAbiSource")
        path_rows.append((name, tier, src.strip()))

    # 3. Optional syscalls table
    syscall_rows: list[tuple[str, int | None, str, int | None, str, str, str, str, int | None, str, tuple[str, ...]]] = []
    seen_syscalls: set[str] = set()
    seen_numbers: set[int] = set()
    allowed_syscall_fields = {
        "name", "status", "tier", "target_tier", "group", "refusal_errno", "args", "handler",
        "x86_64_nr", "x86_64_source", "x86_64_probe",
        "aarch64_nr", "aarch64_source", "aarch64_probe",
    }
    if "reference" in data and data["reference"] != "graft-v1":
        raise ValidationError(target, "reference", "UnknownReference")
    has_ref = "reference" in data
    required = reference_numbers(target) if has_ref else {}
    observed_constants = reference_constants(target) if has_ref else None
    observed_census = reference_census(target) if has_ref else None
    constant_source = f"probe:constants-v1-{target}"
    census_source = f"probe:census-v1-{target}"
    for idx, row in enumerate(data.get("syscalls", []), 1):
        if not isinstance(row, dict) or set(row) - allowed_syscall_fields:
            raise ValidationError(target, f"syscalls[{idx}]", "InvalidRow")
        name = row.get("name")
        if not isinstance(name, str) or not IDENT_RE.fullmatch(name) or name == "_":
            raise ValidationError(target, f"syscalls[{idx}]", "InvalidName")
        variant_name = variant(name)
        if not variant_name or not IDENT_RE.fullmatch(variant_name) or variant_name in RUST_KEYWORDS:
            raise ValidationError(target, f"syscalls[{idx}]", "InvalidName")
        if name in seen_syscalls:
            raise ValidationError(target, f"syscalls.{name}", "DuplicateSyscall")
        seen_syscalls.add(name)
        status = row.get("status")
        if status not in VALID_STATUSES:
            raise ValidationError(target, f"syscalls.{name}", "InvalidStatus")
        tier = row.get("tier")
        if status == "absent":
            if "tier" in row:
                raise ValidationError(target, f"syscalls.{name}", "InvalidTier")
        elif type(tier) is not int or not 0 <= tier <= 4 or (tier == 4 and status != "refused"):
            raise ValidationError(target, f"syscalls.{name}", "InvalidTier")
        group = row.get("group")
        if group is None:
            if has_ref:
                raise ValidationError(target, f"syscalls.{name}", "MissingGroup")
            group = "refused_by_design" if status == "refused" else "unclassified_absent"
        elif not isinstance(group, str) or group not in VALID_SYSCALL_GROUPS:
            raise ValidationError(target, f"syscalls.{name}", "InvalidGroup")
        target_tier = row.get("target_tier")
        if target_tier is not None and (type(target_tier) is not int or not 0 <= target_tier <= 4):
            raise ValidationError(target, f"syscalls.{name}", "InvalidTargetTier")
        refusal_errno = row.get("refusal_errno")
        if status == "refused":
            if has_ref:
                if tier != 4 or target_tier != 4 or group != "refused_by_design":
                    raise ValidationError(target, f"syscalls.{name}", "InvalidTier")
                if refusal_errno not in VALID_REFUSAL_ERRNOS:
                    raise ValidationError(target, f"syscalls.{name}", "InvalidRefusalErrno")
            else:
                if group != "refused_by_design":
                    raise ValidationError(target, f"syscalls.{name}", "InvalidGroup")
                if target_tier is not None and target_tier != 4:
                    raise ValidationError(target, f"syscalls.{name}", "InvalidTargetTier")
                if refusal_errno is not None and refusal_errno not in VALID_REFUSAL_ERRNOS:
                    raise ValidationError(target, f"syscalls.{name}", "InvalidRefusalErrno")
                refusal_errno = refusal_errno or "ENOSYS"
        else:
            if refusal_errno is not None:
                raise ValidationError(target, f"syscalls.{name}", "InvalidRefusalErrno")
            if group == "refused_by_design":
                raise ValidationError(target, f"syscalls.{name}", "InvalidGroup")
            if status == "absent":
                if target_tier == 4 or (group == "unclassified_absent" and target_tier is not None):
                    raise ValidationError(target, f"syscalls.{name}", "InvalidTargetTier")
            elif target_tier is not None and target_tier != tier:
                raise ValidationError(target, f"syscalls.{name}", "InvalidTargetTier")
            refusal_errno = ""
        raw_args = row.get("args")
        if raw_args is None:
            if has_ref:
                raise ValidationError(target, f"syscalls.{name}", "MissingArgs")
            args_tuple: tuple[str, ...] = ()
        else:
            if (not isinstance(raw_args, list) or len(raw_args) > 6
                    or any(not isinstance(a, str) or a not in VALID_ARG_KINDS for a in raw_args)):
                raise ValidationError(target, f"syscalls.{name}", "InvalidArgs")
            args_tuple = tuple(raw_args)
        src = fact_source(row, target, f"syscalls.{name}")
        nr = row.get(f"{target}_nr")
        if nr is not None and (type(nr) is not int or not 0 <= nr < 2**64):
            raise ValidationError(target, f"syscalls.{name}", "InvalidSyscallNumber")
        if name in required:
            if src != f"probe:graft-v1-{target}":
                raise ValidationError(target, f"syscalls.{name}", "WrongObservation")
            if nr is None:
                raise ValidationError(target, f"syscalls.{name}", "MissingSyscallNumber")
            if nr != required[name]:
                raise ValidationError(target, f"syscalls.{name}", "WrongSyscallNumber")
        elif src.startswith("probe:graft-v1-"):
            raise ValidationError(target, f"syscalls.{name}", "WrongObservation")
        if src.startswith("probe:constants-") and (
                observed_constants is None
                or src != constant_source
                or observed_constants.get(("syscalls", name)) != nr):
            raise ValidationError(target, f"syscalls.{name}", "UntraceableConstant")
        if src.startswith("probe:census-") and (
                observed_census is None
                or src != census_source
                or observed_census.get(name) != nr):
            raise ValidationError(target, f"syscalls.{name}", "UntraceableCensus")
        if observed_census is not None:
            if name in observed_census:
                if nr is None:
                    raise ValidationError(target, f"syscalls.{name}", "MissingSyscallNumber")
                if nr != observed_census[name]:
                    raise ValidationError(target, f"syscalls.{name}", "WrongSyscallNumber")
            elif nr is not None and src in (constant_source, census_source, f"probe:graft-v1-{target}"):
                raise ValidationError(target, f"syscalls.{name}", "UntraceableCensus")
        if nr is not None:
            if type(nr) is not int or not 0 <= nr < 2**64:
                raise ValidationError(target, f"syscalls.{name}", "InvalidSyscallNumber")
            if nr in seen_numbers:
                raise ValidationError(target, f"syscalls.{name}", "DuplicateSyscallNumber")
            seen_numbers.add(nr)
        elif status not in ("absent", "refused"):
            raise ValidationError(target, f"syscalls.{name}", "MissingSyscallNumber")
        handler = row.get("handler", "")
        if not isinstance(handler, str) or (handler and not all(IDENT_RE.fullmatch(p) for p in handler.split("::"))):
            raise ValidationError(target, f"syscalls.{name}", "InvalidHandler")
        if status == "implemented" and not handler:
            raise ValidationError(target, f"syscalls.{name}", "MissingHandler")
        probe_id = row.get(f"{target}_probe", "")
        if status == "implemented" and not probe_id:
            raise ValidationError(target, f"syscalls.{name}", "MissingProbe")
        if f"{target}_probe" in row and (not names_probe(probe_id, target) or probe_id.startswith("probe:graft-v1-")):
            raise ValidationError(target, f"syscalls.{name}", "UnsupportedAbiSource")
        syscall_rows.append(
            (name, tier, status, nr, handler, src, probe_id, group, target_tier, refusal_errno, args_tuple)
        )

    for name in required:
        if name not in seen_syscalls:
            raise ValidationError(target, f"syscalls.{name}", "MissingSyscall")
    for name in observed_census or {}:
        if name not in seen_syscalls:
            raise ValidationError(target, f"syscalls.{name}", "MissingSyscall")

    # 4. Optional flags table
    flag_rows: list[tuple[str, str, int, str]] = []
    seen_flags: set[tuple[str, str]] = set()
    for idx, row in enumerate(data.get("flags", []), 1):
        if not isinstance(row, dict):
            raise ValidationError(target, f"flags[{idx}]", "InvalidRow")
        unknown_flag_fields = set(row) - ALLOWED_FLAG_FIELDS
        if unknown_flag_fields:
            raise ValidationError(target, f"flags[{idx}]", "UnknownField")
        group = row.get("group")
        name = row.get("name")
        if not (
            isinstance(group, str)
            and IDENT_RE.fullmatch(group)
            and group not in ("layout", "Syscall", "_")
            and group not in RUST_KEYWORDS
            and isinstance(name, str)
            and IDENT_RE.fullmatch(name)
            and name != "_"
            and name not in RUST_KEYWORDS
        ):
            raise ValidationError(target, f"flags[{idx}]", "InvalidName")
        key = (group, name)
        if key in seen_flags:
            raise ValidationError(target, f"flags.{group}.{name}", "DuplicateFlag")
        seen_flags.add(key)
        src = fact_source(row, target, f"flags.{group}.{name}")
        if src.startswith("probe:graft-v1-"):
            raise ValidationError(target, f"flags.{group}.{name}", "WrongObservation")
        val_key = f"{target}_value"
        if val_key not in row and (target, group) in OPTIONAL_ISA_FLAGS:
            if src.startswith("probe:constants-"):
                raise ValidationError(target, f"flags.{group}.{name}", "UntraceableConstant")
            continue
        val = row.get(val_key)
        if group in SIGNED_FLAG_GROUPS:
            if type(val) is not int or not -(2**31) <= val < 2**31:
                raise ValidationError(target, f"flags.{group}.{name}", "InvalidFlagValue")
        else:
            ctype = CONSUMER_TYPES.get(group, "u64")
            lo, hi = CONSUMER_TYPE_BOUNDS[ctype]
            if type(val) is not int or not lo <= val < hi:
                raise ValidationError(target, f"flags.{group}.{name}", "InvalidFlagValue")
        if src.startswith("probe:constants-") and (
                observed_constants is None
                or src != constant_source
                or observed_constants.get(key) != val):
            raise ValidationError(target, f"flags.{group}.{name}", "UntraceableConstant")
        flag_rows.append((group, name, val, src.strip()))

    # 5. Optional layouts table (sentinel-buffer probe provenance enforced per §32.7 rule 5).
    # A registry with observed facts admits a layout only as its own ISA's retained observation.
    layout_rows: list[tuple[str, str, int, int, int, str]] = []
    seen_layouts: set[tuple[str, str]] = set()
    seen_layout_offsets: dict[str, set[int]] = {}
    records: dict[str, tuple[int, int]] = {}
    observed_layouts, initial = reference_layouts(target) if "reference" in data else (None, {})
    console: dict[int, str] = {}
    for idx, row in enumerate(data.get("layouts", []), 1):
        if not isinstance(row, dict):
            raise ValidationError(target, f"layouts[{idx}]", "InvalidRow")
        unknown_layout_fields = set(row) - ALLOWED_LAYOUT_FIELDS
        if row.get("name") == "kernel_termios" and observed_layouts is not None:
            unknown_layout_fields -= {f"{arch}_console" for arch in ARCHES}
        if unknown_layout_fields:
            raise ValidationError(target, f"layouts[{idx}]", "UnknownField")
        name = row.get("name")
        field = row.get("field")
        if not (
            isinstance(name, str)
            and IDENT_RE.fullmatch(name)
            and name not in ("_", "Field")
            and name not in RUST_KEYWORDS
            and isinstance(field, str)
            and IDENT_RE.fullmatch(field)
            and field != "_"
            and field.lower() not in ("stride", "align")
            and field not in RUST_KEYWORDS
        ):
            raise ValidationError(target, f"layouts[{idx}]", "InvalidName")
        key = (name, field)
        if key in seen_layouts:
            raise ValidationError(target, f"layouts.{name}.{field}", "DuplicateLayoutField")
        seen_layouts.add(key)
        src = fact_source(row, target, f"layouts.{name}.{field}", layout=True)
        offset = row.get(f"{target}_offset")
        stride = row.get(f"{target}_stride")
        align = row.get(f"{target}_align")
        if (
            type(offset) is not int
            or offset < 0
            or type(stride) is not int
            or not 0 < stride < 2**64
            or type(align) is not int
            or not 0 < align < 2**64
            or align & (align - 1)
            or stride % align
            or offset >= stride
            or records.setdefault(name, (stride, align)) != (stride, align)
        ):
            raise ValidationError(target, f"layouts.{name}.{field}", "InvalidLayoutMetrics")
        if observed_layouts is not None:
            if src != f"probe:sentinel-v1-{target}" or observed_layouts.get(key) != (offset, stride, align):
                raise ValidationError(target, f"layouts.{name}.{field}", "UntraceableLayout")
            if name == "kernel_termios":
                value = row.get(f"{target}_console")
                if value != initial[field]:
                    raise ValidationError(target, f"layouts.{name}.{field}", "UntraceableLayout")
                console[offset] = value
        elif src.startswith("probe:sentinel-v1-"):
            raise ValidationError(target, f"layouts.{name}.{field}", "UntraceableLayout")
        if name in layout_probe.SHARED_FIELDS or name == "kernel_termios":
            if offset in seen_layout_offsets.setdefault(name, set()):
                raise ValidationError(target, f"layouts.{name}.{field}", "InvalidLayoutMetrics")
            seen_layout_offsets[name].add(offset)
        layout_rows.append((name, field, offset, stride, align, src.strip()))

    for name, field in sorted(observed_layouts or {}):
        if (name, field) not in seen_layouts:
            raise ValidationError(target, f"layouts.{name}.{field}", "MissingLayoutField")

    # Every observed constant needs its row; a constant the registry never carries cannot be consumed.
    traced = {("syscalls", row[0]) for row in syscall_rows if row[5] == constant_source}
    traced |= {(group, name) for group, name, _, src in flag_rows if src == constant_source}
    for group, name in observed_constants or {}:
        if (group, name) not in traced:
            raise ValidationError(target, f"{group}.{name}", "MissingConstant")

    # Distinct case-sensitive keys or underscore variants may collapse to the same Rust symbol/enum.
    syscall_variants = [variant(row[0]) for row in syscall_rows]
    if len(syscall_variants) != len(set(syscall_variants)):
        raise ValidationError(target, "syscalls", "DuplicateSymbol")
    symbols = [f"SYS_{row[0].upper()}" for row in syscall_rows if row[3] is not None]
    symbols += [f"FLAG_{group.upper()}_{name.upper()}" for group, name, _, _ in flag_rows]
    symbols += [f"LAYOUT_{name.upper()}_{field.upper()}" for name, field, *_ in layout_rows]
    if len(symbols) != len(set(symbols)):
        raise ValidationError(target, "constants", "DuplicateSymbol")
    return dict(
        target=target,
        policy=policy,
        paths=path_rows,
        syscalls=syscall_rows,
        flags=flag_rows,
        layouts=layout_rows,
        console=bytes.fromhex("".join(console[offset] for offset in sorted(console))),
    )


def console_constant(extracted: dict, indent: str = "") -> list[str]:
    """Keep the reference line's initial bytes ISA-specific even when the layouts agree."""
    values = extracted["console"]
    return [f"{indent}pub const CONSOLE_TERMIOS: [u8; {len(values)}] = {list(values)};"] if values else []


def render_rust_module(extracted: dict, registry_sha256: str) -> str:
    target = extracted["target"]
    policy = extracted["policy"]
    lines = [
        f"//! GENERATED FILE — DO NOT HAND-EDIT (GOV.07 / plan §32.7).",
        f"//! Architecture: {target}",
        f"//! Registry SHA-256: {registry_sha256}",
        "#![no_std]",
        "#![forbid(unsafe_code)]",
        "",
        f"pub const ARCH: &str = {rust_str(target)};",
        f"pub const REGISTRY_SHA256: &str = {rust_str(registry_sha256)};",
        f"pub const POLICY_UNKNOWN_AFTER_FILTER: &str = {rust_str(policy['unknown_after_filter'])};",
        f"pub const POLICY_MISSING_PATH: &str = {rust_str(policy['missing_path'])};",
        f"pub const POLICY_HIDDEN_DEVICE: &str = {rust_str(policy['hidden_device'])};",
        f"pub const POLICY_HIDDEN_TIER: u8 = {policy['hidden_tier']};",
        f"pub const POLICY_HIDDEN_RESULT: &str = {rust_str(policy['hidden_result'])};",
        "",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct ProcPathEntry {",
        "    pub name: &'static str,",
        "    pub tier: u8,",
        "    pub source: &'static str,",
        "}",
        "",
        "pub const PROC_SELF_PATHS: &[ProcPathEntry] = &[",
    ]
    for name, tier, src in extracted["paths"]:
        lines.append(
            f"    ProcPathEntry {{ name: {rust_str(name)}, tier: {tier}, source: {rust_str(src)} }},"
        )
    lines.extend(
        [
            "];",
            "",
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
            "pub enum ArgKind {",
            *[f"    {kind}," for kind in VALID_ARG_KINDS],
            "}",
            "",
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
            "pub enum DecodedArg {",
            "    Fd(i32),",
            "    DirFd(i32),",
            "    Ptr(u64),",
            "    MutPtr(u64),",
            "    CStr(u64),",
            "    Size(u64),",
            "    Offset(i64),",
            "    Flags(u64),",
            "    Mode(u32),",
            "    Pid(i32),",
            "    Id(u32),",
            "    Signal(i32),",
            "    Cmd(u64),",
            "    IoctlReq(u64),",
            "    Int(i64),",
            "    U64(u64),",
            "}",
            "",
            "impl ArgKind {",
            "    #[must_use]",
            "    pub const fn decode(self, raw: u64) -> DecodedArg {",
            "        match self {",
            "            Self::Fd => DecodedArg::Fd(raw as i32),",
            "            Self::DirFd => DecodedArg::DirFd(raw as i32),",
            "            Self::Ptr => DecodedArg::Ptr(raw),",
            "            Self::MutPtr => DecodedArg::MutPtr(raw),",
            "            Self::CStr => DecodedArg::CStr(raw),",
            "            Self::Size => DecodedArg::Size(raw),",
            "            Self::Offset => DecodedArg::Offset(raw as i64),",
            "            Self::Flags => DecodedArg::Flags(raw),",
            "            Self::Mode => DecodedArg::Mode(raw as u32),",
            "            Self::Pid => DecodedArg::Pid(raw as i32),",
            "            Self::Id => DecodedArg::Id(raw as u32),",
            "            Self::Signal => DecodedArg::Signal(raw as i32),",
            "            Self::Cmd => DecodedArg::Cmd(raw),",
            "            Self::IoctlReq => DecodedArg::IoctlReq(raw),",
            "            Self::Int => DecodedArg::Int(raw as i64),",
            "            Self::U64 => DecodedArg::U64(raw),",
            "        }",
            "    }",
            "}",
            "",
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
            "pub struct SyscallEntry {",
            "    pub name: &'static str,",
            "    pub tier: Option<u8>,",
            "    pub status: &'static str,",
            "    pub number: Option<u64>,",
            "    pub handler: &'static str,",
            "    pub probe: Option<&'static str>,",
            "    pub source: &'static str,",
            "    pub group: &'static str,",
            "    pub target_tier: Option<u8>,",
            "    pub refusal_errno: Option<&'static str>,",
            "    pub args: &'static [ArgKind],",
            "}",
            "",
            "pub const SYSCALLS: &[SyscallEntry] = &[",
        ]
    )
    for (
        name, tier, status, nr, handler, src, probe_id, group, target_tier, refusal_errno, args_tuple
    ) in extracted["syscalls"]:
        nr_expr = f"Some({nr})" if nr is not None else "None"
        tier_expr = f"Some({tier})" if tier is not None else "None"
        target_tier_expr = f"Some({target_tier})" if target_tier is not None else "None"
        refusal_expr = f"Some({rust_str(refusal_errno)})" if refusal_errno else "None"
        probe_expr = f"Some({rust_str(probe_id)})" if probe_id else "None"
        args_expr = "&[" + ", ".join(f"ArgKind::{a}" for a in args_tuple) + "]"
        lines.append(
            f"    SyscallEntry {{ name: {rust_str(name)}, tier: {tier_expr}, status: {rust_str(status)}, "
            f"number: {nr_expr}, handler: {rust_str(handler)}, probe: {probe_expr}, source: {rust_str(src)}, "
            f"group: {rust_str(group)}, target_tier: {target_tier_expr}, refusal_errno: {refusal_expr}, "
            f"args: {args_expr} }},"
        )
    lines.append("];")
    arms = []
    for index, row in enumerate(extracted["syscalls"]):
        name, _, _, nr = row[0], row[1], row[2], row[3]
        if nr is not None:
            lines.append(f"pub const SYS_{name.upper()}: u64 = {nr};")
            arms.append(f"        SYS_{name.upper()} => SYSCALLS.get({index}),")
    lines.extend([
        "",
        "/// Raw filters must allow the request before lookup. None means unregistered.",
        "pub fn lookup_after_filter(number: u64) -> Option<&'static SyscallEntry> {",
        "    match number {",
        *arms,
        "        _ => None,",
        "    }",
        "}",
        "",
        "/// Post-filter decoded Linux trap outcome (§14.4, Appendix B.3).",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub enum DecodeOutcome {",
        "    Ready {",
        "        entry: &'static SyscallEntry,",
        "        argc: u8,",
        "        args: [Option<DecodedArg>; 6],",
        "    },",
        "    Refused {",
        "        entry: &'static SyscallEntry,",
        "        errno: &'static str,",
        "        argc: u8,",
        "        args: [Option<DecodedArg>; 6],",
        "    },",
        "    Absent {",
        "        entry: &'static SyscallEntry,",
        "        argc: u8,",
        "        args: [Option<DecodedArg>; 6],",
        "    },",
        "    Unknown {",
        "        number: u64,",
        "    },",
        "}",
        "",
        "/// Decode raw register arguments using the registry-generated signature after seccomp filtering.",
        "pub fn decode_after_filter(number: u64, raw_args: [u64; 6]) -> DecodeOutcome {",
        "    let Some(entry) = lookup_after_filter(number) else {",
        "        return DecodeOutcome::Unknown { number };",
        "    };",
        "    let mut decoded: [Option<DecodedArg>; 6] = [None; 6];",
        "    let mut idx = 0usize;",
        "    while idx < entry.args.len() && idx < 6 {",
        "        decoded[idx] = Some(entry.args[idx].decode(raw_args[idx]));",
        "        idx += 1;",
        "    }",
        "    let argc = idx as u8;",
        "    if let Some(errno) = entry.refusal_errno {",
        "        return DecodeOutcome::Refused { entry, errno, argc, args: decoded };",
        "    }",
        "    if matches!(entry.status.as_bytes(), b\"absent\") {",
        "        return DecodeOutcome::Absent { entry, argc, args: decoded };",
        "    }",
        "    DecodeOutcome::Ready { entry, argc, args: decoded }",
        "}",
        "",
        "/// Generated LAB.09 fuzzing description per dispatchable syscall (§14.4).",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct FuzzSyscallDesc {",
        "    pub name: &'static str,",
        "    pub number: u64,",
        "    pub group: &'static str,",
        "    pub status: &'static str,",
        "    pub target_tier: Option<u8>,",
        "    pub argc: u8,",
        "    pub args: &'static [ArgKind],",
        "    pub reads_user_mem: bool,",
        "    pub writes_user_mem: bool,",
        "    pub takes_path: bool,",
        "}",
        "",
        "pub const FUZZ_DESCRIPTIONS: &[FuzzSyscallDesc] = &[",
    ])
    for (
        name, _tier, status, nr, _handler, _src, _probe_id, group, target_tier, _refusal, args_tuple
    ) in extracted["syscalls"]:
        if nr is None:
            continue
        target_tier_expr = f"Some({target_tier})" if target_tier is not None else "None"
        args_expr = "&[" + ", ".join(f"ArgKind::{a}" for a in args_tuple) + "]"
        reads = "true" if any(a in ("Ptr", "CStr") for a in args_tuple) else "false"
        writes = "true" if any(a == "MutPtr" for a in args_tuple) else "false"
        takes_path = "true" if any(a == "CStr" for a in args_tuple) else "false"
        lines.append(
            f"    FuzzSyscallDesc {{ name: {rust_str(name)}, number: {nr}, group: {rust_str(group)}, "
            f"status: {rust_str(status)}, target_tier: {target_tier_expr}, argc: {len(args_tuple)}, "
            f"args: {args_expr}, reads_user_mem: {reads}, writes_user_mem: {writes}, takes_path: {takes_path} }},"
        )
    lines.extend([
        "];",
        "",
        "/// Appendix B coverage summary per tier for `fos graft coverage` (§14.4, Appendix B).",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct CoverageTierRow {",
        "    pub target_tier: Option<u8>,",
        "    pub total_registered: usize,",
        "    pub present_on_isa: usize,",
        "    pub implemented: usize,",
        "    pub partial: usize,",
        "    pub refused: usize,",
        "    pub absent: usize,",
        "}",
        "",
        "pub const COVERAGE_TIERS: &[CoverageTierRow] = &[",
    ])
    for bucket in (0, 1, 2, 3, 4, None):
        rows_b = [r for r in extracted["syscalls"] if r[8] == bucket]
        tier_expr = f"Some({bucket})" if bucket is not None else "None"
        present = sum(1 for r in rows_b if r[3] is not None)
        impl_c = sum(1 for r in rows_b if r[2] == "implemented")
        part_c = sum(1 for r in rows_b if r[2] == "partial")
        ref_c = sum(1 for r in rows_b if r[2] == "refused")
        abs_c = sum(1 for r in rows_b if r[2] == "absent")
        lines.append(
            f"    CoverageTierRow {{ target_tier: {tier_expr}, total_registered: {len(rows_b)}, "
            f"present_on_isa: {present}, implemented: {impl_c}, partial: {part_c}, "
            f"refused: {ref_c}, absent: {abs_c} }},"
        )
    lines.extend([
        "];",
        "",
        "/// Appendix B coverage summary per functional group for `fos graft coverage` (§14.4, Appendix B.2/B.3).",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct CoverageGroupRow {",
        "    pub group: &'static str,",
        "    pub total_registered: usize,",
        "    pub present_on_isa: usize,",
        "    pub implemented: usize,",
        "    pub partial: usize,",
        "    pub refused: usize,",
        "    pub absent: usize,",
        "}",
        "",
        "pub const COVERAGE_GROUPS: &[CoverageGroupRow] = &[",
    ])
    for grp in VALID_SYSCALL_GROUPS:
        rows_g = [r for r in extracted["syscalls"] if r[7] == grp]
        present = sum(1 for r in rows_g if r[3] is not None)
        impl_c = sum(1 for r in rows_g if r[2] == "implemented")
        part_c = sum(1 for r in rows_g if r[2] == "partial")
        ref_c = sum(1 for r in rows_g if r[2] == "refused")
        abs_c = sum(1 for r in rows_g if r[2] == "absent")
        lines.append(
            f"    CoverageGroupRow {{ group: {rust_str(grp)}, total_registered: {len(rows_g)}, "
            f"present_on_isa: {present}, implemented: {impl_c}, partial: {part_c}, "
            f"refused: {ref_c}, absent: {abs_c} }},"
        )
    lines.extend([
        "];",
        "",
        "/// Nucleus interface requirement demanded by Graft (plan §14.2).",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct NucleusInterfaceReq {",
        "    pub id: &'static str,",
        "    pub section: &'static str,",
        "    pub summary: &'static str,",
        "    pub groups: &'static [&'static str],",
        "}",
        "",
        "pub const NUCLEUS_INTERFACE_REQUIREMENTS: &[NucleusInterfaceReq] = &[",
    ])
    for req_id, section, summary, groups in NUCLEUS_INTERFACE_REQUIREMENTS:
        groups_expr = "&[" + ", ".join(rust_str(g) for g in groups) + "]"
        lines.append(
            f"    NucleusInterfaceReq {{ id: {rust_str(req_id)}, section: {rust_str(section)}, "
            f"summary: {rust_str(summary)}, groups: {groups_expr} }},"
        )
    lines.append("];")

    lines.extend(
        [
            "",
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
            "pub struct FlagEntry {",
            "    pub group: &'static str,",
            "    pub name: &'static str,",
            "    pub value: u64,",
            "    pub source: &'static str,",
            "}",
            "",
            "pub const FLAGS: &[FlagEntry] = &[",
        ]
    )
    unsigned_flags = [(g, n, v, s) for g, n, v, s in extracted["flags"] if g not in SIGNED_FLAG_GROUPS]
    signed_flags = [(g, n, v, s) for g, n, v, s in extracted["flags"] if g in SIGNED_FLAG_GROUPS]
    for group, name, val, src in unsigned_flags:
        lines.append(
            f"    FlagEntry {{ group: {rust_str(group)}, name: {rust_str(name)}, "
            f"value: {val}, source: {rust_str(src)} }},"
        )
    lines.append("];")
    for group, name, val, _ in unsigned_flags:
        lines.append(f"pub const FLAG_{group.upper()}_{name.upper()}: u64 = {val};")

    lines.extend(
        [
            "",
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
            "pub struct SignedFlagEntry {",
            "    pub group: &'static str,",
            "    pub name: &'static str,",
            "    pub value: i64,",
            "    pub source: &'static str,",
            "}",
            "",
            "pub const SIGNED_FLAGS: &[SignedFlagEntry] = &[",
        ]
    )
    for group, name, val, src in signed_flags:
        lines.append(
            f"    SignedFlagEntry {{ group: {rust_str(group)}, name: {rust_str(name)}, "
            f"value: {val}, source: {rust_str(src)} }},"
        )
    lines.append("];")
    for group, name, val, _ in signed_flags:
        lines.append(f"pub const FLAG_{group.upper()}_{name.upper()}: i64 = {val};")

    lines.extend(
        [
            "",
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
            "pub struct LayoutFieldEntry {",
            "    pub name: &'static str,",
            "    pub field: &'static str,",
            "    pub offset: usize,",
            "    pub stride: usize,",
            "    pub align: usize,",
            "    pub source: &'static str,",
            "}",
            "",
            "pub const LAYOUT_FIELDS: &[LayoutFieldEntry] = &[",
        ]
    )
    for name, field, offset, stride, align, src in extracted["layouts"]:
        lines.append(
            f"    LayoutFieldEntry {{ name: {rust_str(name)}, field: {rust_str(field)}, "
            f"offset: {offset}, stride: {stride}, align: {align}, source: {rust_str(src)} }},"
        )
    lines.append("];")
    for name, field, offset, stride, align, _ in extracted["layouts"]:
        prefix = f"LAYOUT_{name.upper()}_{field.upper()}"
        lines.append(f"pub const {prefix}_OFFSET: usize = {offset};")
        lines.append(f"pub const {prefix}_STRIDE: usize = {stride};")
        lines.append(f"pub const {prefix}_ALIGN: usize = {align};")
    lines.extend(console_constant(extracted))

    lines.append("")
    return "\n".join(lines)


def variant(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_"))


def render_consumer_module(extracted: dict[str, dict], registry_sha256: str) -> str:
    """One module for both ISAs: the syscall decoders and every flag, typed for the Graft boundary.

    A flag sits in `common` only while both ISAs observe the same value; otherwise it is emitted only
    under its ISA, so a consumer of `common` stops compiling instead of using one ISA's value for both.
    """
    calls = list(dict.fromkeys(row[0] for target in ARCHES for row in extracted[target]["syscalls"]))
    meta_by_name = {}
    for target in ARCHES:
        for row in extracted[target]["syscalls"]:
            meta_by_name.setdefault(row[0], row)
    lines = [
        "//! GENERATED FILE — DO NOT HAND-EDIT (GOV.07 / plan §32.7).",
        "//! Regenerate: `python3 scripts/gen_linux_abi.py --registry registries/linux_abi.toml",
        "//! --consumer crates/nucleus/fos-nucleus-region/src/graft_tier0/linux_abi.rs`.",
        f"//! Registry SHA-256: {registry_sha256}",
        "//! Each value is a row of `registries/linux_abi.toml`, which names its permitted source.",
        "",
        "/// A system call with a registry row.",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub enum Syscall {",
        *[f"    {variant(name)}," for name in calls],
        "}",
        "",
        "/// Typed argument kind for generated Graft decoders and LAB.09 fuzzing (§14.4).",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub enum ArgKind {",
        *[f"    {kind}," for kind in VALID_ARG_KINDS],
        "}",
        "",
        "/// Typed decoded Linux register argument (§14.4).",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub enum DecodedArg {",
        "    Fd(i32),",
        "    DirFd(i32),",
        "    Ptr(u64),",
        "    MutPtr(u64),",
        "    CStr(u64),",
        "    Size(u64),",
        "    Offset(i64),",
        "    Flags(u64),",
        "    Mode(u32),",
        "    Pid(i32),",
        "    Id(u32),",
        "    Signal(i32),",
        "    Cmd(u64),",
        "    IoctlReq(u64),",
        "    Int(i64),",
        "    U64(u64),",
        "}",
        "",
        "impl ArgKind {",
        "    #[must_use]",
        "    pub const fn decode(self, raw: u64) -> DecodedArg {",
        "        match self {",
        "            Self::Fd => DecodedArg::Fd(raw as i32),",
        "            Self::DirFd => DecodedArg::DirFd(raw as i32),",
        "            Self::Ptr => DecodedArg::Ptr(raw),",
        "            Self::MutPtr => DecodedArg::MutPtr(raw),",
        "            Self::CStr => DecodedArg::CStr(raw),",
        "            Self::Size => DecodedArg::Size(raw),",
        "            Self::Offset => DecodedArg::Offset(raw as i64),",
        "            Self::Flags => DecodedArg::Flags(raw),",
        "            Self::Mode => DecodedArg::Mode(raw as u32),",
        "            Self::Pid => DecodedArg::Pid(raw as i32),",
        "            Self::Id => DecodedArg::Id(raw as u32),",
        "            Self::Signal => DecodedArg::Signal(raw as i32),",
        "            Self::Cmd => DecodedArg::Cmd(raw),",
        "            Self::IoctlReq => DecodedArg::IoctlReq(raw),",
        "            Self::Int => DecodedArg::Int(raw as i64),",
        "            Self::U64 => DecodedArg::U64(raw),",
        "        }",
        "    }",
        "}",
        "",
        "/// Policy disposition of a registered system call (Appendix B.1 / B.3).",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub enum SyscallDisposition {",
        "    Ready,",
        "    Refused(&'static str),",
        "    Absent,",
        "}",
        "",
        "/// Generated classification and argument signature for one registered syscall.",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct SyscallMeta {",
        "    pub call: Syscall,",
        "    pub name: &'static str,",
        "    pub group: &'static str,",
        "    pub target_tier: Option<u8>,",
        "    pub disposition: SyscallDisposition,",
        "    pub args: &'static [ArgKind],",
        "}",
        "",
        "/// Return the generated classification and argument signature for `call`.",
        "#[must_use]",
        "pub const fn syscall_meta(call: Syscall) -> SyscallMeta {",
        "    match call {",
    ]
    for name in calls:
        row = meta_by_name[name]
        status, group, target_tier, refusal_errno, args_tuple = row[2], row[7], row[8], row[9], row[10]
        tier_expr = f"Some({target_tier})" if target_tier is not None else "None"
        if status == "refused":
            disp_expr = f"SyscallDisposition::Refused({rust_str(refusal_errno or 'ENOSYS')})"
        elif status == "absent":
            disp_expr = "SyscallDisposition::Absent"
        else:
            disp_expr = "SyscallDisposition::Ready"
        args_expr = "&[" + ", ".join(f"ArgKind::{a}" for a in args_tuple) + "]"
        lines.append(
            f"        Syscall::{variant(name)} => SyscallMeta {{ call: Syscall::{variant(name)}, "
            f"name: {rust_str(name)}, group: {rust_str(group)}, target_tier: {tier_expr}, "
            f"disposition: {disp_expr}, args: {args_expr} }},"
        )
    lines += [
        "    }",
        "}",
        "",
        "/// Decode raw register arguments for `call` using its generated registry signature.",
        "#[must_use]",
        "pub const fn decode_args(call: Syscall, raw_args: [u64; 6]) -> ([Option<DecodedArg>; 6], u8) {",
        "    let sig = syscall_meta(call).args;",
        "    let mut out: [Option<DecodedArg>; 6] = [None; 6];",
        "    let mut i = 0usize;",
        "    while i < sig.len() && i < 6 {",
        "        out[i] = Some(sig[i].decode(raw_args[i]));",
        "        i += 1;",
        "    }",
        "    (out, i as u8)",
        "}",
        "",
        "/// Nucleus interface requirement demanded by Graft (plan §14.2).",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct NucleusInterfaceReq {",
        "    pub id: &'static str,",
        "    pub section: &'static str,",
        "    pub summary: &'static str,",
        "    pub groups: &'static [&'static str],",
        "}",
        "",
        "pub const NUCLEUS_INTERFACE_REQUIREMENTS: &[NucleusInterfaceReq] = &[",
        *[
            f"    NucleusInterfaceReq {{ id: {rust_str(req_id)}, section: {rust_str(sec)}, "
            f"summary: {rust_str(summary)}, groups: &[{', '.join(rust_str(g) for g in grps)}] }},"
            for req_id, sec, summary, grps in NUCLEUS_INTERFACE_REQUIREMENTS
        ],
        "];",
    ]
    flags = {target: {(g, n): v for g, n, v, _ in extracted[target]["flags"]} for target in ARCHES}
    shared = {key: value for key, value in flags[ARCHES[0]].items()
              if all(flags[target].get(key) == value for target in ARCHES)}

    def groups(values: dict[tuple[str, str], int], indent: str) -> list[str]:
        out = []
        for group in dict.fromkeys(g for g, _ in values):
            kind = CONSUMER_TYPES.get(group, "u64")
            out += ["", f"{indent}pub mod {group} {{"]
            out += [f"{indent}    pub const {n}: {kind} = {v};" for (g, n), v in values.items() if g == group]
            out.append(f"{indent}}}")
        return out

    def layout_mods(layout_rows: list[tuple[str, str, int, int, int, str]], indent: str) -> list[str]:
        if not layout_rows:
            return []
        by_name: dict[str, tuple[int, int, list[tuple[str, int]]]] = {}
        for name, field, offset, stride, align, _ in layout_rows:
            entry = by_name.setdefault(name, (stride, align, []))
            entry[2].append((field, offset))
        out = ["", f"{indent}pub mod layout {{"]
        for idx_l, (name, (stride, align, fields)) in enumerate(by_name.items()):
            if idx_l:
                out.append("")
            out += [
                f"{indent}    pub mod {name} {{",
                f"{indent}        pub const STRIDE: usize = {stride};",
                f"{indent}        pub const ALIGN: usize = {align};",
                *[f"{indent}        pub const {field.upper()}_OFFSET: usize = {offset};"
                  for field, offset in fields],
                f"{indent}    }}",
            ]
        out.append(f"{indent}}}")
        return out

    for target in ARCHES:
        numbered = sorted((nr, name) for name, _, _, nr, *_ in extracted[target]["syscalls"] if nr is not None)
        lines += [
            "",
            f"pub mod {target} {{",
            "    use super::Syscall;",
            "",
            "    /// The registered call behind `number`. `None` means the number has no row.",
            "    pub fn lookup(number: u64) -> Option<Syscall> {",
            "        match number {",
            *[f"            {nr} => Some(Syscall::{variant(name)})," for nr, name in numbered],
            "            _ => None,",
            "        }",
            "    }",
            *groups({k: v for k, v in flags[target].items() if k not in shared}, "    "),
            *console_constant(extracted[target], "    "),
            *layout_mods(extracted[target]["layouts"], "    "),
            "}",
        ]
    lines += ["", "/// Flags and layouts shared by all ISAs.", "pub mod common {"]
    lines += groups(shared, "    ")[1:] if shared else []
    # Emit a field of a shared layout only when every ISA observes the
    # entire same record. These layouts were checked for gaps and overlap,
    # so the next offset or the stride gives the end of each field.
    def shape(target, name):
        return sorted((offset, field, stride, align) for n, field, offset, stride, align, _
                      in extracted[target]["layouts"] if n == name)

    lines += [
        "",
        "    pub mod layout {",
        "        /// A field at a fixed byte offset in one measured record.",
        "        pub struct Field<const SIZE: usize, const AT: usize, const WIDTH: usize>;",
        "",
        "        impl<const SIZE: usize, const AT: usize, const WIDTH: usize> Field<SIZE, AT, WIDTH> {",
        "            pub fn read(self, record: &[u8; SIZE]) -> [u8; WIDTH] {",
        "                const { assert!(AT + WIDTH <= SIZE) };",
        "                core::array::from_fn(|i| record[AT + i])",
        "            }",
        "",
        "            pub fn write(self, record: &mut [u8; SIZE], value: [u8; WIDTH]) {",
        "                const { assert!(AT + WIDTH <= SIZE) };",
        "                record[AT..AT + WIDTH].copy_from_slice(&value);",
        "            }",
        "        }",
    ]
    for name, expected_fields in layout_probe.SHARED_FIELDS.items():
        fields = shape(ARCHES[0], name)
        if (not fields or len(fields) != len(expected_fields)
                or {field for _, field, _, _ in fields} != set(expected_fields)
                or fields[0][0] != 0
                or any(a[0] >= b[0] for a, b in zip(fields, fields[1:]))
                or any(shape(target, name) != fields for target in ARCHES[1:])):
            continue
        lines += [
            "",
            f"        pub mod {name} {{",
            f"            pub use super::super::super::{ARCHES[0]}::layout::{name}::*;",
        ]
        for i, (offset, field, stride, _) in enumerate(fields):
            end = fields[i + 1][0] if i + 1 < len(fields) else stride
            key = field.upper()
            lines.append(f"            pub const {key}: super::Field<STRIDE, {key}_OFFSET, {end - offset}> = super::Field;")
        lines.append("        }")
    lines.append("    }")
    lines += ["}", ""]
    return "\n".join(lines)


def _atomic_write_text(dest: Path, content: str) -> None:
    """Write `content` to a private sibling temp file and atomically replace `dest`, cleaning up on error."""
    if dest.is_symlink():
        raise OSError(f"refusing to overwrite symlink {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=dest.parent,
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(content)
        os.replace(tmp_path, dest)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.07 clean-room Linux ABI table generator")
    parser.add_argument("--registry", type=Path, required=True, help="Path to clean-room ABI TOML registry")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for generated Rust modules")
    parser.add_argument("--target", choices=("x86_64", "aarch64", "both"), default="both")
    parser.add_argument("--check-agents", type=Path, help="Optional AGENTS.md path to verify §32.7 procedure text")
    parser.add_argument("--consumer", type=Path, help="Also write the both-ISA module Graft Tier 0 consumes")
    args = parser.parse_args()

    if not args.registry.is_file():
        print("gen-linux-abi status=unavailable target=all row=registry reason=MissingFile", file=sys.stderr)
        return 2

    try:
        if args.check_agents is not None:
            check_agents_procedure(args.check_agents)
        data, digest = load_toml_strict(args.registry)
        targets = ARCHES if args.target == "both" else (args.target,)
        rendered: list[tuple[str, str, dict]] = []
        for target in targets:
            extracted = validate_and_extract(data, target)
            rendered.append((target, render_rust_module(extracted, digest), extracted))
    except OSError as error:
        err_name = str(error.filename) if error.filename is not None else ""
        row = "AGENTS.md" if args.check_agents is not None and err_name == str(args.check_agents) else "registry"
        if err_name in (
            str(OBSERVATIONS), str(LAYOUT_OBSERVATIONS), str(CONSTANT_OBSERVATIONS),
            str(CENSUS_OBSERVATIONS), str(layout_probe.PROBE_C),
            str(probe.__file__), str(layout_probe.__file__),
            str(constant_probe.__file__), str(census_probe.__file__),
        ):
            row = "reference"
        print(f"gen-linux-abi status=unavailable target=all row={row} reason=MissingFile", file=sys.stderr)
        return 2
    except ValidationError as exc:
        print(f"gen-linux-abi status=failed {exc}", file=sys.stderr)
        return 1

    if args.consumer is not None:
        if args.target != "both":
            print("gen-linux-abi status=unavailable target=all row=consumer reason=NeedsBothTargets",
                  file=sys.stderr)
            return 2
        consumer = render_consumer_module({t: extracted for t, _, extracted in rendered}, digest)
        try:
            _atomic_write_text(args.consumer, consumer)
        except OSError:
            print("gen-linux-abi status=unavailable target=all row=consumer reason=OutputUnavailable",
                  file=sys.stderr)
            return 2
    counts = []
    try:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        for target, code, extracted in rendered:
            _atomic_write_text(args.out_dir / f"{target}.rs", code)
            counts.append(
                f"{target}(paths={len(extracted['paths'])},syscalls={len(extracted['syscalls'])},"
                f"flags={len(extracted['flags'])},layouts={len(extracted['layouts'])})"
            )
    except OSError:
        print("gen-linux-abi status=unavailable target=all row=out_dir reason=OutputUnavailable",
              file=sys.stderr)
        return 2
    print(f"gen-linux-abi status=passed registry_sha256={digest} targets={' '.join(counts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
