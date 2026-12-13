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
import os
from pathlib import Path
import re
import sys
import tomllib


ARCHES = ("x86_64", "aarch64")
PROC_SOURCE = "crates/tools/registry-check/tests/graft.rs#proc_"
PROC_TIERS = {"status": 0, "limits": 1, "statm": 2, "uid_map": 3}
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
LAYOUT_PERMITTED_PREFIXES = (
    "probe:",
    "sysv-abi:",
    "arch-abi:",
    "posix:",
    "https://man7.org/linux/man-pages/",
    "man:",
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
    prefixes = LAYOUT_PERMITTED_PREFIXES if is_layout else PERMITTED_SOURCE_PREFIXES
    for prefix in prefixes:
        if source.startswith(prefix):
            suffix = source[len(prefix):].lower()
            return bool(suffix.strip()) and not any(bad in suffix for bad in FORBIDDEN_SOURCE_FRAGMENTS)
    return False


def check_agents_procedure(agents_path: Path) -> None:
    if not agents_path.is_file():
        raise FileNotFoundError(str(agents_path))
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


def validate_and_extract(data: dict, target: str) -> dict:
    if target not in ARCHES:
        raise ValidationError(target, "target", "UnsupportedTarget")

    allowed_top = {"schema", "paths", "policy", "syscalls", "flags", "layouts"}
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
    req_policy_str = ("unknown_after_filter", "missing_path", "hidden_device", "hidden_result")
    for key in req_policy_str:
        val = policy.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValidationError(target, f"policy.{key}", "InvalidPolicy")
    hidden_tier = policy.get("hidden_tier")
    if type(hidden_tier) is not int or not (0 <= hidden_tier <= 4):
        raise ValidationError(target, "policy.hidden_tier", "InvalidPolicy")

    # 2. Synthetic /proc paths (required)
    paths = data.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise ValidationError(target, "paths", "MissingPaths")
    path_rows: list[tuple[str, int, str]] = []
    for name in sorted(paths):
        row = paths[name]
        if not isinstance(row, dict) or not IDENT_RE.fullmatch(name):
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
    syscall_rows: list[tuple[str, int, str, int | None, str, str]] = []
    seen_syscalls: set[str] = set()
    seen_numbers: set[int] = set()
    for idx, row in enumerate(data.get("syscalls", []), 1):
        if not isinstance(row, dict):
            raise ValidationError(target, f"syscalls[{idx}]", "InvalidRow")
        name = row.get("name")
        if not isinstance(name, str) or not IDENT_RE.fullmatch(name):
            raise ValidationError(target, f"syscalls[{idx}]", "InvalidName")
        if name in seen_syscalls:
            raise ValidationError(target, f"syscalls.{name}", "DuplicateSyscall")
        seen_syscalls.add(name)
        tier = row.get("tier")
        if type(tier) is not int or not (0 <= tier <= 4):
            raise ValidationError(target, f"syscalls.{name}", "InvalidTier")
        status = row.get("status")
        if status not in VALID_STATUSES:
            raise ValidationError(target, f"syscalls.{name}", "InvalidStatus")
        src = row.get(f"{target}_source")
        if not isinstance(src, str) or not src.strip():
            raise ValidationError(target, f"syscalls.{name}", "MissingAbiSource")
        if not is_permitted_source(src) or src.startswith(PROC_SOURCE):
            raise ValidationError(target, f"syscalls.{name}", "UnsupportedAbiSource")
        nr = row.get(f"{target}_nr")
        if nr is not None:
            if type(nr) is not int or not 0 <= nr < 2**64:
                raise ValidationError(target, f"syscalls.{name}", "InvalidSyscallNumber")
            if nr in seen_numbers:
                raise ValidationError(target, f"syscalls.{name}", "DuplicateSyscallNumber")
            seen_numbers.add(nr)
        elif status != "absent":
            raise ValidationError(target, f"syscalls.{name}", "MissingSyscallNumber")
        handler = row.get("handler", "")
        if not isinstance(handler, str):
            raise ValidationError(target, f"syscalls.{name}", "InvalidHandler")
        if status == "implemented" and not handler.strip():
            raise ValidationError(target, f"syscalls.{name}", "MissingHandler")
        syscall_rows.append((name, tier, status, nr, handler.strip(), src.strip()))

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
        src = row.get(f"{target}_source")
        if not isinstance(src, str) or not src.strip():
            raise ValidationError(target, f"flags.{group}.{name}", "MissingAbiSource")
        if not is_permitted_source(src) or src.startswith(PROC_SOURCE):
            raise ValidationError(target, f"flags.{group}.{name}", "UnsupportedAbiSource")
        val = row.get(f"{target}_value")
        if type(val) is not int or not 0 <= val < 2**64:
            raise ValidationError(target, f"flags.{group}.{name}", "InvalidFlagValue")
        flag_rows.append((group, name, val, src.strip()))

    # 5. Optional layouts table (sentinel-buffer probe provenance enforced per §32.7 rule 5)
    layout_rows: list[tuple[str, str, int, int, int, str]] = []
    seen_layouts: set[tuple[str, str]] = set()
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
        src = row.get(f"{target}_source")
        if not isinstance(src, str) or not src.strip():
            raise ValidationError(target, f"layouts.{name}.{field}", "MissingAbiSource")
        if not is_permitted_source(src, is_layout=True):
            raise ValidationError(target, f"layouts.{name}.{field}", "UnsupportedAbiSource")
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
            or offset >= stride
        ):
            raise ValidationError(target, f"layouts.{name}.{field}", "InvalidLayoutMetrics")
        layout_rows.append((name, field, offset, stride, align, src.strip()))

    # Distinct case-sensitive keys may collapse to the same Rust constant.
    symbols = [f"SYS_{name.upper()}" for name, _, _, nr, _, _ in syscall_rows if nr is not None]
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
            "    pub tier: u8,",
            "    pub status: &'static str,",
            "    pub number: Option<u64>,",
            "    pub handler: &'static str,",
            "    pub source: &'static str,",
            "}",
            "",
            "pub const SYSCALLS: &[SyscallEntry] = &[",
        ]
    )
    for name, tier, status, nr, handler, src in extracted["syscalls"]:
        nr_expr = f"Some({nr})" if nr is not None else "None"
        lines.append(
            f"    SyscallEntry {{ name: {rust_str(name)}, tier: {tier}, status: {rust_str(status)}, "
            f"number: {nr_expr}, handler: {rust_str(handler)}, source: {rust_str(src)} }},"
        )
    lines.append("];")
    for name, _, _, nr, _, _ in extracted["syscalls"]:
        if nr is not None:
            lines.append(f"pub const SYS_{name.upper()}: u64 = {nr};")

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
    for group, name, val, src in extracted["flags"]:
        lines.append(
            f"    FlagEntry {{ group: {rust_str(group)}, name: {rust_str(name)}, "
            f"value: {val}, source: {rust_str(src)} }},"
        )
    lines.append("];")
    for group, name, val, _ in extracted["flags"]:
        lines.append(f"pub const FLAG_{group.upper()}_{name.upper()}: u64 = {val};")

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


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.07 clean-room Linux ABI table generator")
    parser.add_argument("--registry", type=Path, required=True, help="Path to clean-room ABI TOML registry")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for generated Rust modules")
    parser.add_argument("--target", choices=("x86_64", "aarch64", "both"), default="both")
    parser.add_argument("--check-agents", type=Path, help="Optional AGENTS.md path to verify §32.7 procedure text")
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
    except FileNotFoundError:
        print("gen-linux-abi status=unavailable target=all row=AGENTS.md reason=MissingFile", file=sys.stderr)
        return 2
    except ValidationError as exc:
        print(f"gen-linux-abi status=failed {exc}", file=sys.stderr)
        return 1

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
