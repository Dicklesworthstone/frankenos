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
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe_linux_abi as probe
import probe_linux_constants as constant_probe
import probe_linux_layouts as layout_probe


ARCHES = ("x86_64", "aarch64")
OBSERVATIONS = Path(__file__).resolve().parents[1] / "registries/linux_abi_observations.json"
LAYOUT_OBSERVATIONS = Path(__file__).resolve().parents[1] / "registries/linux_abi_layouts.json"
LAYOUT_KEYS = {"source", "isa", "embedding", "observer_sha256", "probe_c_sha256", "alignments",
               "sentinels", "variants", "cross_checks", "layouts"}
CONSTANT_OBSERVATIONS = Path(__file__).resolve().parents[1] / "registries/linux_abi_constants.json"
SINGLE_BIT_GROUPS = frozenset({
    "open",
    "at",
    "poll",
    "eventfd",
    "seccomp_flag",
    "landlock_flag",
    "prot",
    "map",
})
SIGNED_FLAG_GROUPS = frozenset({"dirfd"})
OPTIONAL_ISA_FLAGS = frozenset({("aarch64", "arch_prctl")})


def constant_groups(target: str) -> dict[str, tuple[str, ...]]:
    return {
        "syscalls": constant_probe.expected_syscalls(target),
        "errno": tuple(name for name, _ in constant_probe.ERRNO),
        "open": constant_probe.OPEN,
        "dirfd": constant_probe.DIRFD,
        "at": constant_probe.AT,
        "seek": constant_probe.SEEK,
        "poll": constant_probe.POLL,
        "ioctl": constant_probe.IOCTL,
        "af": constant_probe.AF,
        "sock": constant_probe.SOCK,
        "epoll": constant_probe.EPOLL,
        "eventfd": constant_probe.EVENTFD,
        "clock": constant_probe.CLOCK,
        "prctl": constant_probe.PRCTL,
        "seccomp": constant_probe.SECCOMP,
        "seccomp_flag": constant_probe.SECCOMP_FLAG,
        "audit": constant_probe.AUDIT,
        "landlock_flag": constant_probe.LANDLOCK_FLAG,
        "landlock_rule": constant_probe.LANDLOCK_RULE,
        "dirent": constant_probe.DIRENT,
        "fcntl": constant_probe.FCNTL,
        "arch_prctl": constant_probe.expected_arch_prctl(target),
        "prot": constant_probe.PROT,
        "map": constant_probe.MAP,
    }


CONSTANT_KEYS = {"source", "isa", "embedding", "observer_sha256", *constant_groups("x86_64")}
# The C type each flag group has at the Graft/fos-boot boundary.
CONSUMER_TYPES = {
    "errno": "i64",
    "dirfd": "i32",
    "poll": "u32",
    "af": "u16",
    "audit": "u32",
    "dirent": "u8",
}
PROC_SOURCE = "crates/tools/registry-check/tests/graft.rs#proc_"
PROC_TIERS = {"status": 0, "limits": 1, "statm": 2, "uid_map": 3}
GRAFT_POLICY = dict(unknown_after_filter="absent:ENOSYS", missing_path="absent:ENOENT",
                    hidden_device="/dev/kvm", hidden_tier=4, hidden_result="refused:ENOENT")
FORBIDDEN_SOURCE_FRAGMENTS = (
    "linux/",
    "include/uapi",
    "torvalds/linux",
    "kernel.org/",
    "arch/x86",
    "arch/arm64",
    "/usr/include/",
    "glibc/",
    "..",
)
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
    if not isinstance(source, str):
        return False
    if not source or not source.isascii() or not source.isprintable() or " " in source or "\\" in source or ".." in source:
        return False
    if source.startswith(PROC_SOURCE):
        return not is_layout and source[len(PROC_SOURCE):] in PROC_TIERS
    if is_layout and not source.startswith("probe:sentinel-"):
        return False
    for prefix in PERMITTED_SOURCE_PREFIXES:
        if source.startswith(prefix):
            suffix = source[len(prefix):].lower()
            return bool(suffix.strip()) and not any(bad in suffix for bad in FORBIDDEN_SOURCE_FRAGMENTS)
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


def reference_numbers(target: str) -> dict[str, int]:
    """Resolve a reviewed observation independently of the input TOML."""
    try:
        observations = json.loads(OBSERVATIONS.read_bytes(), object_pairs_hook=unique_object)
        row = observations[target]
        if (set(observations) != set(ARCHES) or len(row) != 5
                or row["isa"] != target or row["embedding"] != "Hosted"
                or row["source"] != f"probe:graft-v1-{target}"
                or row["observer_sha256"] != hashlib.sha256(Path(probe.__file__).read_bytes()).hexdigest()):
            raise ValueError("wrong observation")
        return probe.numbers(row["events"])
    except (ValueError, KeyError, TypeError) as error:
        raise ValidationError(target, "reference", "InvalidObservation") from error


def _validate_layout_record(
    record: dict, expected_fields: tuple[str, ...], mode: str,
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
        else:
            nat = layout_probe.natural(width)
            req_align = min(align, nat) if mode == "packed" else nat
            if offset % req_align:
                raise ValueError("wrong field")
            widths.append(nat)
        parsed[name] = (offset, width, stride, align)
    if mode == "byte_array":
        if align != 1 or slot_span is None or slot_span * len(expected_fields) != stride:
            raise ValueError("wrong byte_array alignment")
    else:
        expected_align = min(max(widths), stride & -stride) if mode == "packed" else max(widths)
        if align != expected_align:
            raise ValueError("wrong alignment")
    return parsed


def reference_layouts(target: str) -> dict[tuple[str, str], tuple[int, int, int]]:
    """Resolve the retained sentinel observation for this ISA, rechecking multi-libc/compiler agreement."""
    try:
        observations = json.loads(LAYOUT_OBSERVATIONS.read_bytes(), object_pairs_hook=unique_object)
        row = observations[target]
        if (set(observations) != set(ARCHES) or set(row) != LAYOUT_KEYS
                or row["isa"] != target or row["embedding"] != "Hosted"
                or row["source"] != f"probe:sentinel-v1-{target}"
                or row["observer_sha256"] != hashlib.sha256(Path(layout_probe.__file__).read_bytes()).hexdigest()
                or row["probe_c_sha256"] != hashlib.sha256(layout_probe.PROBE_C.read_bytes()).hexdigest()
                or row["alignments"] != list(layout_probe.ALIGNMENTS)
                or row["sentinels"] != list(layout_probe.SENTINELS)
                or row["variants"] != len(layout_probe.VARIANTS)):
            raise ValueError("wrong observation")
        expected_layouts = {
            "stat": (layout_probe.FIELDS, "natural"),
            "epoll_event": (layout_probe.EPOLL_FIELDS, "packed"),
            "utsname": (layout_probe.UTSNAME_FIELDS, "byte_array"),
            "iovec": (layout_probe.IOVEC_FIELDS, "natural"),
            "pipefd_pair": (layout_probe.PIPEFD_PAIR_FIELDS, "natural"),
        }
        if set(row["layouts"]) != set(expected_layouts):
            raise ValueError("unexpected layout")
        result: dict[tuple[str, str], tuple[int, int, int]] = {}
        canonical_stat = None
        for layout_name, (expected_fields, mode) in expected_layouts.items():
            parsed = _validate_layout_record(row["layouts"][layout_name], expected_fields, mode)
            if layout_name == "stat":
                canonical_stat = parsed
            for name, (offset, _span, stride, align) in parsed.items():
                result[(layout_name, name)] = (offset, stride, align)

        cross_checks = row["cross_checks"]
        if not isinstance(cross_checks, dict) or set(cross_checks) != set(layout_probe.REQUIRED_LIBCS):
            raise ValueError("missing cross_checks")
        for libc_name in layout_probe.REQUIRED_LIBCS:
            cc = cross_checks[libc_name]
            if (not isinstance(cc, dict)
                    or set(cc) != {"libc_version", "call", "events", "compilers"}
                    or not isinstance(cc["libc_version"], str)
                    or not layout_probe.VERSION_RE.fullmatch(cc["libc_version"])
                    or cc["call"] not in layout_probe.SUPPORTED_CALLS):
                raise ValueError(f"invalid cross_check {libc_name}")
            traced_call, traced_nr = layout_probe.call_from_events(
                cc["events"], expected_count=layout_probe.EVENTS,
            )
            if traced_call != cc["call"]:
                raise ValueError(f"mismatched call {libc_name}")
            compilers = cc["compilers"]
            if not isinstance(compilers, dict) or set(compilers) != set(layout_probe.REQUIRED_COMPILERS):
                raise ValueError(f"missing compilers {libc_name}")
            for cname in layout_probe.REQUIRED_COMPILERS:
                comp = compilers[cname]
                if (not isinstance(comp, dict)
                        or set(comp) != {"version", "events", "byte_identical", "stat"}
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
        return result
    except (ValueError, KeyError, TypeError, AttributeError, ZeroDivisionError) as error:
        raise ValidationError(target, "layout_reference", "InvalidObservation") from error


def reference_constants(target: str) -> dict[tuple[str, str], int]:
    """Resolve the retained constants observation for this ISA, rechecking what the probe enforced."""
    try:
        observations = json.loads(CONSTANT_OBSERVATIONS.read_bytes(), object_pairs_hook=unique_object)
        row = observations[target]
        if (set(observations) != set(ARCHES) or set(row) != CONSTANT_KEYS
                or row["isa"] != target or row["embedding"] != "Hosted"
                or row["source"] != f"probe:constants-v1-{target}"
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
                if any(type(v) is not int or not 0 <= v < 2**64 for v in values.values()):
                    raise ValueError(f"wrong group {group}")
            if group in SINGLE_BIT_GROUPS and any(v & (v - 1) or not v for v in values.values()):
                raise ValueError(f"not one bit in {group}")
            found.update({(group, name): value for name, value in values.items()})
        return found
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise ValidationError(target, "constant_reference", "InvalidObservation") from error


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
    syscall_rows: list[tuple[str, int | None, str, int | None, str, str, str]] = []
    seen_syscalls: set[str] = set()
    seen_numbers: set[int] = set()
    if "reference" in data and data["reference"] != "graft-v1":
        raise ValidationError(target, "reference", "UnknownReference")
    required = reference_numbers(target) if "reference" in data else {}
    observed_constants = reference_constants(target) if "reference" in data else None
    constant_source = f"probe:constants-v1-{target}"
    for idx, row in enumerate(data.get("syscalls", []), 1):
        if not isinstance(row, dict):
            raise ValidationError(target, f"syscalls[{idx}]", "InvalidRow")
        name = row.get("name")
        if not isinstance(name, str) or not IDENT_RE.fullmatch(name):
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
        src = fact_source(row, target, f"syscalls.{name}")
        nr = row.get(f"{target}_nr")
        if name in required:
            if src != f"probe:graft-v1-{target}":
                raise ValidationError(target, f"syscalls.{name}", "WrongObservation")
            if nr is None:
                raise ValidationError(target, f"syscalls.{name}", "MissingSyscallNumber")
            if nr != required[name]:
                raise ValidationError(target, f"syscalls.{name}", "WrongSyscallNumber")
        elif src.startswith("probe:graft-v1-"):
            raise ValidationError(target, f"syscalls.{name}", "WrongObservation")
        if observed_constants is not None and src.startswith("probe:constants-") and (
                src != constant_source or observed_constants.get(("syscalls", name)) != nr):
            raise ValidationError(target, f"syscalls.{name}", "UntraceableConstant")
        if nr is not None:
            if type(nr) is not int or not 0 <= nr < 2**64:
                raise ValidationError(target, f"syscalls.{name}", "InvalidSyscallNumber")
            if nr in seen_numbers:
                raise ValidationError(target, f"syscalls.{name}", "DuplicateSyscallNumber")
            seen_numbers.add(nr)
        elif status != "absent":
            raise ValidationError(target, f"syscalls.{name}", "MissingSyscallNumber")
        handler = row.get("handler", "")
        if not isinstance(handler, str) or (handler and not all(IDENT_RE.fullmatch(p) for p in handler.split("::"))):
            raise ValidationError(target, f"syscalls.{name}", "InvalidHandler")
        if status == "implemented" and not handler:
            raise ValidationError(target, f"syscalls.{name}", "MissingHandler")
        probe = row.get(f"{target}_probe", "")
        if status == "implemented" and not probe:
            raise ValidationError(target, f"syscalls.{name}", "MissingProbe")
        if f"{target}_probe" in row and (not names_probe(probe, target) or probe.startswith("probe:graft-v1-")):
            raise ValidationError(target, f"syscalls.{name}", "UnsupportedAbiSource")
        syscall_rows.append((name, tier, status, nr, handler, src, probe))

    for name in required:
        if name not in seen_syscalls:
            raise ValidationError(target, f"syscalls.{name}", "MissingSyscall")

    # 4. Optional flags table
    flag_rows: list[tuple[str, str, int, str]] = []
    seen_flags: set[tuple[str, str]] = set()
    for idx, row in enumerate(data.get("flags", []), 1):
        if not isinstance(row, dict):
            raise ValidationError(target, f"flags[{idx}]", "InvalidRow")
        group = row.get("group")
        name = row.get("name")
        if not (isinstance(group, str) and IDENT_RE.fullmatch(group) and isinstance(name, str) and IDENT_RE.fullmatch(name)):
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
        elif type(val) is not int or not 0 <= val < 2**64:
            raise ValidationError(target, f"flags.{group}.{name}", "InvalidFlagValue")
        if observed_constants is not None and src.startswith("probe:constants-") and (
                src != constant_source or observed_constants.get(key) != val):
            raise ValidationError(target, f"flags.{group}.{name}", "UntraceableConstant")
        flag_rows.append((group, name, val, src.strip()))

    # 5. Optional layouts table (sentinel-buffer probe provenance enforced per §32.7 rule 5).
    # A registry with observed facts admits a layout only as its own ISA's retained observation.
    layout_rows: list[tuple[str, str, int, int, int, str]] = []
    seen_layouts: set[tuple[str, str]] = set()
    records: dict[str, tuple[int, int]] = {}
    observed_layouts = reference_layouts(target) if "reference" in data else None
    for idx, row in enumerate(data.get("layouts", []), 1):
        if not isinstance(row, dict):
            raise ValidationError(target, f"layouts[{idx}]", "InvalidRow")
        name = row.get("name")
        field = row.get("field")
        if not (isinstance(name, str) and IDENT_RE.fullmatch(name) and isinstance(field, str) and IDENT_RE.fullmatch(field)):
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
        if observed_layouts is not None and (src != f"probe:sentinel-v1-{target}"
                                             or observed_layouts.get(key) != (offset, stride, align)):
            raise ValidationError(target, f"layouts.{name}.{field}", "UntraceableLayout")
        layout_rows.append((name, field, offset, stride, align, src.strip()))

    for name, field in sorted(observed_layouts or {}):
        if (name, field) not in seen_layouts:
            raise ValidationError(target, f"layouts.{name}.{field}", "MissingLayoutField")

    # Every observed constant needs its row; a constant the registry never carries cannot be consumed.
    traced = {("syscalls", name) for name, *_, src, _ in syscall_rows if src == constant_source}
    traced |= {(group, name) for group, name, _, src in flag_rows if src == constant_source}
    for group, name in observed_constants or {}:
        if (group, name) not in traced:
            raise ValidationError(target, f"{group}.{name}", "MissingConstant")

    # Distinct case-sensitive keys may collapse to the same Rust constant.
    symbols = [f"SYS_{name.upper()}" for name, _, _, nr, *_ in syscall_rows if nr is not None]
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
    )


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
            "pub struct SyscallEntry {",
            "    pub name: &'static str,",
            "    pub tier: Option<u8>,",
            "    pub status: &'static str,",
            "    pub number: Option<u64>,",
            "    pub handler: &'static str,",
            "    pub probe: Option<&'static str>,",
            "    pub source: &'static str,",
            "}",
            "",
            "pub const SYSCALLS: &[SyscallEntry] = &[",
        ]
    )
    for name, tier, status, nr, handler, src, probe in extracted["syscalls"]:
        nr_expr = f"Some({nr})" if nr is not None else "None"
        tier_expr = f"Some({tier})" if tier is not None else "None"
        probe_expr = f"Some({rust_str(probe)})" if probe else "None"
        lines.append(
            f"    SyscallEntry {{ name: {rust_str(name)}, tier: {tier_expr}, status: {rust_str(status)}, "
            f"number: {nr_expr}, handler: {rust_str(handler)}, probe: {probe_expr}, source: {rust_str(src)} }},"
        )
    lines.append("];")
    arms = []
    for index, (name, _, _, nr, *_) in enumerate(extracted["syscalls"]):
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
    ])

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

    lines.append("")
    return "\n".join(lines)


def variant(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_"))


def render_consumer_module(extracted: dict[str, dict], registry_sha256: str) -> str:
    """One module for both ISAs: the syscall decoders and every flag, typed for the Graft boundary.

    A flag sits in `common` only while both ISAs observe the same value; otherwise it is emitted only
    under its ISA, so a consumer of `common` stops compiling instead of using one ISA's value for both.
    """
    calls = list(dict.fromkeys(name for target in ARCHES for name, *_ in extracted[target]["syscalls"]))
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
            *layout_mods(extracted[target]["layouts"], "    "),
            "}",
        ]
    lines += ["", "/// Flags every ISA observes with the same value.", "pub mod common {"]
    lines += groups(shared, "    ")[1:] if shared else []
    lines += ["}", ""]
    return "\n".join(lines)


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
        row = "AGENTS.md" if error.filename == str(args.check_agents) else "registry"
        if error.filename in (str(OBSERVATIONS), str(LAYOUT_OBSERVATIONS), str(layout_probe.PROBE_C)):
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
        tmp = args.consumer.with_name(f".{args.consumer.name}.{os.getpid()}.tmp")
        tmp.write_text(consumer, encoding="utf-8")
        os.replace(tmp, args.consumer)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    counts = []
    for target, code, extracted in rendered:
        dest = args.out_dir / f"{target}.rs"
        tmp = args.out_dir / f".{target}.rs.{os.getpid()}.tmp"
        tmp.write_text(code, encoding="utf-8")
        os.replace(tmp, dest)
        counts.append(
            f"{target}(paths={len(extracted['paths'])},syscalls={len(extracted['syscalls'])},"
            f"flags={len(extracted['flags'])},layouts={len(extracted['layouts'])})"
        )
    print(f"gen-linux-abi status=passed registry_sha256={digest} targets={' '.join(counts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
