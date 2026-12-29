#!/usr/bin/env python3
"""REL.03 G2 local DSR release pipeline builder and independent bundle verifier
(`fos-d7iry`: `fos-fyhu`, `fos-xbbp`, `fos-uugx`; Plan §§32.9, 31.8).

Standing policy (AGENTS.md):
  DSR Only — Never GitHub Actions. Any bundle carrying GitHub Actions provenance
  or workflow-runner attestation is rejected fail-closed (`PolicyViolation`).

Design:
  1. The assemble/verify commands exercise the local fixture contract.
     Candidate inspection and actual execution evidence are separate.
     When `--fos-image-bin` is supplied, invokes the compiled `fos-image` binary
     to generate real GPT/Ed25519 guest images for `x86_64` and `aarch64` and
     verifies them independently.
  2. Lists every §32.9 required artifact:
       - `guest-x86_64.img`
       - `guest-aarch64.img`
       - `installer.img`
       - `hosted-plane-linux`
       - `hosted-plane-macos`
       - `fos-sdk.tar`
     plus sidecars & ledgers:
       - `constellation.lock`
       - `unsafe_ledger.toml`
       - `c_census.toml`
       - `qualification_table.json` (§31.8 three-state verdicts)
       - `build_witness.json` (Merkle DAG binding source, targets, tools, lock,
         artifacts, ledgers, and receipts — never hashing its own signature!)
  3. Each artifact signature binds `(build_id, candidate_digest, artifact_name,
     artifact_sha256, build_witness_root)` under a domain-separated key so
     pairing a valid checksum with a signature from another build fails closed
     (`CrossBuildSignatureMismatch`, `fos-xbbp`).
  4. Omitting any required artifact blocks publication (`published: false`,
     `status: "failed"`, exit 1) while retaining its explicit missing status in
     `qualification_table.json` (`fos-fyhu`).

Evidence honesty (Doctrine C5):
  Fixture completeness, package integrity and successful execution have
  distinct meanings. No command in this module publishes a release.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import shlex
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zlib
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

REQUIRED_ARTIFACTS: tuple[str, ...] = (
    "guest-x86_64.img",
    "guest-aarch64.img",
    "installer.img",
    "hosted-plane-linux",
    "hosted-plane-macos",
    "fos-sdk.tar",
)

REQUIRED_EVIDENCE_FILES: tuple[str, ...] = (
    "constellation.lock",
    "unsafe_ledger.toml",
    "c_census.toml",
    "qualification_table.json",
    "build_witness.json",
)

VALID_THREE_STATES = frozenset({"passed", "failed", "did not run"})
FORBIDDEN_PROVENANCE_TOKENS = (
    "github",
    "gha",
    "actions",
    "workflow",
    ".github/workflows",
)
NOT_SET = "not set"
ZERO_HEX40 = "0" * 40
ZERO_HEX64 = "0" * 64
COMPILER_SETTING_KEYS: tuple[str, ...] = (
    "target",
    "opt_level",
    "codegen_units",
    "remap_path_prefix",
    "lto",
    "link_args",
    "source_dir",
)
RELEASE_IMAGE_ROLES: dict[str, str] = {
    "guest-x86_64.img": "x86_64",
    "guest-aarch64.img": "aarch64",
}


def _is_not_set(val: Any) -> bool:
    return isinstance(val, str) and val.strip().lower() == NOT_SET


def _is_nonzero_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(HEX64_RE.fullmatch(val)) and val != ZERO_HEX64


def _is_nonzero_hex40(val: Any) -> bool:
    return isinstance(val, str) and bool(HEX40_RE.fullmatch(val)) and val != ZERO_HEX40


def validate_release_record(
    record: Any,
    *,
    expected_arch: str | None = None,
) -> tuple[bool, dict[str, Any], str]:
    """Validate a Step 2a `fos-image build --release` record and extract its observed
    `compiler_settings` from `cargo build -v` `rustc` lines (never from constants)."""
    if not isinstance(record, dict):
        return False, {}, "release record must be a JSON object"
    if type(record.get("schema")) is not int or record["schema"] != 1:
        return False, {}, f"unsupported release record schema {record.get('schema')!r}"
    if record.get("status") != "passed" or record.get("mode") != "release" or record.get("command") != "build":
        return False, {}, "release record must be a passing fos-image build --release output"
    arch = record.get("arch")
    if arch not in ("x86_64", "aarch64"):
        return False, {}, f"invalid release record arch {arch!r}"
    if expected_arch is not None and arch != expected_arch:
        return False, {}, f"release record arch {arch!r} != expected {expected_arch!r}"
    expected_target = f"{arch}-unknown-uefi"
    if record.get("target") != expected_target:
        return False, {}, f"release record target {record.get('target')!r} != {expected_target!r}"

    kernel = record.get("kernel")
    expected_esp_path = "EFI/BOOT/BOOTX64.EFI" if arch == "x86_64" else "EFI/BOOT/BOOTAA64.EFI"
    if (
        not isinstance(kernel, dict)
        or kernel.get("role") != "efi_kernel"
        or kernel.get("esp_path") != expected_esp_path
        or kernel.get("readback_verified") is not True
        or type(kernel.get("bytes")) is not int
        or kernel["bytes"] <= 0
        or not all(
            _is_nonzero_hex64(kernel.get(k))
            for k in ("sha256", "esp_a_sha256", "esp_b_sha256")
        )
    ):
        return False, {}, "release record missing verified efi_kernel binding"

    slot_elf = record.get("slot_elf")
    if (
        not isinstance(slot_elf, dict)
        or slot_elf.get("executed") is not False
        or slot_elf.get("status") != "placeholder_not_started"
        or not _is_nonzero_hex64(slot_elf.get("sha256"))
        or slot_elf["sha256"] == kernel["sha256"]
    ):
        return False, {}, "release record slot_elf must be explicitly unexecuted and distinct from kernel"

    cs = record.get("compiler_settings")
    if not isinstance(cs, dict):
        return False, {}, "release record missing compiler_settings"
    if cs.get("source") != "cargo_build_verbose_rustc":
        return False, {}, f"compiler_settings.source={cs.get('source')!r} must be 'cargo_build_verbose_rustc'"
    if cs.get("crate_name") != "fos_boot":
        return False, {}, f"compiler_settings.crate_name={cs.get('crate_name')!r} must be 'fos_boot'"
    log_sha = cs.get("build_log_sha256")
    if not _is_nonzero_hex64(log_sha):
        return False, {}, "compiler_settings missing non-zero 64-hex build_log_sha256"
    total_lines = cs.get("rustc_lines_total")
    boot_lines = cs.get("fos_boot_rustc_lines")
    if (
        type(total_lines) is not int
        or type(boot_lines) is not int
        or boot_lines < 1
        or total_lines < boot_lines
    ):
        return False, {}, "compiler_settings missing positive rustc line counts"

    observed: dict[str, Any] = {
        "source": "cargo_build_verbose_rustc",
        "crate_name": "fos_boot",
        "build_log_sha256": log_sha,
        "rustc_lines_total": total_lines,
        "fos_boot_rustc_lines": boot_lines,
        "kernel_efi_sha256": kernel["sha256"],
        "slot_elf_sha256": slot_elf["sha256"],
        "slot_elf_executed": False,
    }
    for key in COMPILER_SETTING_KEYS:
        val = cs.get(key)
        if not isinstance(val, str) or not val.strip():
            return False, {}, f"compiler_settings missing observed string for {key!r}"
        observed[key] = val
    if observed["target"] != expected_target:
        return False, {}, f"compiler_settings.target={observed['target']!r} != {expected_target!r}"
    return True, observed, "ok"


def validate_observed_compiler_settings_map(
    observed: Any,
) -> tuple[bool, dict[str, dict[str, Any]], str]:
    """Validate a role -> observed compiler_settings mapping (rejects empty/constant/partial dicts)."""
    if not isinstance(observed, dict) or not observed:
        return False, {}, "missing or empty compiler_settings (no observed build records)"
    bad_roles = sorted(set(observed.keys()) - set(RELEASE_IMAGE_ROLES.keys()))
    if bad_roles:
        return False, {}, f"unexpected compiler_settings roles: {bad_roles}"
    missing_roles = sorted(set(RELEASE_IMAGE_ROLES.keys()) - set(observed.keys()))
    if missing_roles:
        return False, {}, f"missing required compiler_settings roles: {missing_roles}"
    out: dict[str, dict[str, Any]] = {}
    for role, entry in sorted(observed.items()):
        arch = RELEASE_IMAGE_ROLES[role]
        expected_target = f"{arch}-unknown-uefi"
        if not isinstance(entry, dict):
            return False, {}, f"compiler_settings[{role}] must be an object"
        if entry.get("source") != "cargo_build_verbose_rustc" or entry.get("crate_name") != "fos_boot":
            return False, {}, f"compiler_settings[{role}] must come from cargo_build_verbose_rustc for fos_boot"
        log_sha = entry.get("build_log_sha256")
        if not _is_nonzero_hex64(log_sha):
            return False, {}, f"compiler_settings[{role}] missing non-zero 64-hex build_log_sha256"
        total_lines = entry.get("rustc_lines_total")
        boot_lines = entry.get("fos_boot_rustc_lines")
        if (
            type(total_lines) is not int
            or type(boot_lines) is not int
            or boot_lines < 1
            or total_lines < boot_lines
        ):
            return False, {}, f"compiler_settings[{role}] invalid rustc line counts"
        for k in ("kernel_efi_sha256", "slot_elf_sha256"):
            if not _is_nonzero_hex64(entry.get(k)):
                return False, {}, f"compiler_settings[{role}] missing non-zero 64-hex {k}"
        if entry.get("slot_elf_executed") is not False or entry["slot_elf_sha256"] == entry["kernel_efi_sha256"]:
            return False, {}, f"compiler_settings[{role}] conflates unexecuted slot_elf with kernel"
        clean: dict[str, Any] = {
            "source": "cargo_build_verbose_rustc",
            "crate_name": "fos_boot",
            "build_log_sha256": log_sha,
            "rustc_lines_total": total_lines,
            "fos_boot_rustc_lines": boot_lines,
            "kernel_efi_sha256": entry["kernel_efi_sha256"],
            "slot_elf_sha256": entry["slot_elf_sha256"],
            "slot_elf_executed": False,
        }
        for key in COMPILER_SETTING_KEYS:
            val = entry.get(key)
            if not isinstance(val, str) or not val.strip():
                return False, {}, f"compiler_settings[{role}] missing {key!r}"
            clean[key] = val
        if clean["target"] != expected_target:
            return False, {}, f"compiler_settings[{role}].target={clean['target']!r} != {expected_target!r}"
        extra = set(entry.keys()) - set(clean.keys())
        if extra:
            return False, {}, f"compiler_settings[{role}] has unexpected keys: {sorted(extra)}"
        out[role] = clean
    return True, out, "ok"


def extract_compiler_settings_from_records(
    release_records: dict[str, Any] | None,
) -> tuple[bool, dict[str, dict[str, Any]], str]:
    """Read observed compiler_settings from Step 2a release record files or dicts."""
    if not isinstance(release_records, dict) or not release_records:
        return False, {}, "no Step 2a release records supplied; compiler settings cannot be fabricated"
    bad_roles = sorted(set(release_records.keys()) - set(RELEASE_IMAGE_ROLES.keys()))
    if bad_roles:
        return False, {}, f"unknown release record roles: {bad_roles}"
    missing_roles = sorted(set(RELEASE_IMAGE_ROLES.keys()) - set(release_records.keys()))
    if missing_roles:
        return False, {}, f"missing required release record roles: {missing_roles}"
    out: dict[str, dict[str, Any]] = {}
    for role, item in sorted(release_records.items()):
        arch = RELEASE_IMAGE_ROLES[role]
        if isinstance(item, (str, Path)):
            doc, err = _load_json_object(Path(item))
            if doc is None:
                return False, {}, f"release record {role}: {err or 'invalid json'}"
        elif isinstance(item, dict):
            doc = item
        else:
            return False, {}, f"release record {role}: expected file path or JSON object"
        ok, entry, err = validate_release_record(doc, expected_arch=arch)
        if not ok:
            return False, {}, f"release record {role}: {err}"
        out[role] = entry
    return validate_observed_compiler_settings_map(out)


def _has_debug_none_link_arg(link_args: str) -> bool:
    if _is_not_set(link_args):
        return False
    return any(tok.strip().upper() == "/DEBUG:NONE" for tok in link_args.split(";"))


def _is_valid_remap_prefix(remap: Any) -> bool:
    if not isinstance(remap, str) or _is_not_set(remap):
        return False
    entries = [seg.strip() for seg in remap.split(";")]
    if not entries or any(not seg for seg in entries):
        return False
    for seg in entries:
        if "=" not in seg:
            return False
        lhs, rhs = seg.split("=", 1)
        if not lhs.strip() or not rhs.strip():
            return False
    return True


def _is_safe_identity_token(val: Any) -> bool:
    return (
        type(val) is str
        and bool(val.strip())
        and "\n" not in val
        and "\r" not in val
        and "\x00" not in val
    )


def _is_normalized_abs_posix(val: Any) -> bool:
    if not isinstance(val, str) or _is_not_set(val) or not val.startswith("/") or "\x00" in val or "\\" in val:
        return False
    parts = val.split("/")
    return ".." not in parts and "." not in parts


def check_reproducible_compiler_settings(
    observed_map: dict[str, dict[str, Any]],
) -> tuple[bool, list[dict[str, str]]]:
    """Enforce REL.03 reproducibility requirements against observed `rustc` settings.
    Never weakens the check: unset or non-matching required flags fail explicitly."""
    findings: list[dict[str, str]] = []
    for role, entry in sorted(observed_map.items()):
        arch = RELEASE_IMAGE_ROLES[role]
        expected_target = f"{arch}-unknown-uefi"
        if entry["target"] != expected_target:
            findings.append({
                "role": role,
                "field": "target",
                "observed": entry["target"],
                "expected": expected_target,
            })
        if entry["codegen_units"] != "1":
            findings.append({
                "role": role,
                "field": "codegen_units",
                "observed": entry["codegen_units"],
                "expected": "1",
            })
        remap = entry["remap_path_prefix"]
        if not _is_valid_remap_prefix(remap):
            findings.append({
                "role": role,
                "field": "remap_path_prefix",
                "observed": entry["remap_path_prefix"],
                "expected": "explicit --remap-path-prefix (FROM=TO)",
            })
        if _is_not_set(entry["opt_level"]):
            findings.append({
                "role": role,
                "field": "opt_level",
                "observed": entry["opt_level"],
                "expected": "explicit -C opt-level",
            })
        if not _has_debug_none_link_arg(entry["link_args"]):
            findings.append({
                "role": role,
                "field": "link_args",
                "observed": entry["link_args"],
                "expected": "includes /DEBUG:NONE (-Clink-arg=/DEBUG:NONE)",
            })
    return (len(findings) == 0), findings


def _parse_pe32_plus_sections(data: bytes) -> tuple[int, int, list[tuple[str, int, int, int, int]]]:
    """Parse PE32+ header and section table (adapted from `orders/pe_diff.py`)."""
    if len(data) < 0x40 or data[0:2] != b"MZ":
        raise ValueError("missing DOS MZ header")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe < 0x40 or pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    _machine, count, stamp, _, _, optional, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
    if optional < 2 or pe + 24 + optional > len(data):
        raise ValueError("truncated PE optional header")
    opt_magic = struct.unpack_from("<H", data, pe + 24)[0]
    if opt_magic != 0x020B:
        raise ValueError(f"expected PE32+ optional magic 0x020B, got {opt_magic:#x}")
    sec_table = pe + 24 + optional
    if count == 0 or sec_table + 40 * count > len(data):
        raise ValueError("truncated PE section table")
    sections: list[tuple[str, int, int, int, int]] = []
    for idx in range(count):
        at = sec_table + 40 * idx
        name = data[at:at + 8].rstrip(b"\0").decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_start = struct.unpack_from("<IIII", data, at + 8)
        if raw_start + raw_size > len(data):
            raise ValueError(f"PE section {name!r} out of bounds")
        sections.append((name, raw_start, raw_size, vsize, vaddr))
    return pe, stamp, sections


def diff_pe32_plus_sections(bytes_a: bytes, bytes_b: bytes) -> dict[str, Any]:
    """Compare two PE32+ EFI files section by section, naming every differing section
    and the first differing file offset (adapted from `orders/pe_diff.py`)."""
    pe_a, stamp_a, secs_a = _parse_pe32_plus_sections(bytes_a)
    pe_b, stamp_b, secs_b = _parse_pe32_plus_sections(bytes_b)
    identical = bytes_a == bytes_b

    first_diff_offset: int | None = None
    first_diff_section: str | None = None
    min_len = min(len(bytes_a), len(bytes_b))
    for off in range(min_len):
        if bytes_a[off] != bytes_b[off]:
            first_diff_offset = off
            break
    if first_diff_offset is None and len(bytes_a) != len(bytes_b):
        first_diff_offset = min_len

    section_diffs: list[dict[str, Any]] = []
    if first_diff_offset is not None:
        for name, start, size, _vsize, _vaddr in secs_a:
            if start <= first_diff_offset < start + size:
                first_diff_section = name
                break
        if first_diff_section is None:
            first_diff_section = "<pe-header>" if first_diff_offset < (secs_a[0][1] if secs_a else len(bytes_a)) else "<trailing-or-unmapped>"

    for idx in range(max(len(secs_a), len(secs_b))):
        if idx >= len(secs_a) or idx >= len(secs_b):
            sa = secs_a[idx] if idx < len(secs_a) else None
            sb = secs_b[idx] if idx < len(secs_b) else None
            section_diffs.append({
                "name_a": sa[0] if sa else None,
                "name_b": sb[0] if sb else None,
                "structure_mismatch": True,
            })
            continue
        name_a, start_a, size_a, vsize_a, vaddr_a = secs_a[idx]
        name_b, start_b, size_b, vsize_b, _vaddr_b = secs_b[idx]
        x = bytes_a[start_a:start_a + size_a]
        y = bytes_b[start_b:start_b + size_b]
        common = min(len(x), len(y))
        diff_positions = [n for n in range(common) if x[n] != y[n]]
        diff_count = len(diff_positions) + abs(len(x) - len(y))
        sec_first = None
        if diff_positions:
            sec_first = start_a + diff_positions[0]
        elif len(x) != len(y):
            sec_first = start_a + common
        section_diffs.append({
            "name": name_a,
            "name_b": name_b,
            "vsize_a": vsize_a,
            "vsize_b": vsize_b,
            "raw_size_a": size_a,
            "raw_size_b": size_b,
            "vaddr": vaddr_a,
            "differing_bytes": diff_count,
            "first_file_offset": sec_first,
        })

    return {
        "identical": identical,
        "size_a": len(bytes_a),
        "size_b": len(bytes_b),
        "pe_stamp_a": stamp_a,
        "pe_stamp_b": stamp_b,
        "pe_stamp_offset_a": pe_a + 8,
        "pe_stamp_offset_b": pe_b + 8,
        "first_diff_section": first_diff_section,
        "first_diff_offset": first_diff_offset,
        "sections": section_diffs,
    }


def compare_release_records(
    record_a: Any,
    record_b: Any,
    *,
    efi_a: Path | bytes | None = None,
    efi_b: Path | bytes | None = None,
) -> dict[str, Any]:
    """Compare two Step 2a release records for EFI reproducibility.

    Two release records can only be compared when both record an absolute `source_dir`
    and those folders are equal; otherwise returns a named finding (`different source folder`
    or `missing source folder`) rather than an unexplained `not reproducible` verdict.
    When two EFI binaries differ, names every differing PE32+ section and first offset.
    """
    ok_a, cs_a, err_a = validate_release_record(record_a)
    if not ok_a:
        return {"status": "failed", "error_code": "InvalidReleaseRecord", "detail": f"record_a: {err_a}"}
    ok_b, cs_b, err_b = validate_release_record(record_b)
    if not ok_b:
        return {"status": "failed", "error_code": "InvalidReleaseRecord", "detail": f"record_b: {err_b}"}

    arch_a = record_a["arch"]
    arch_b = record_b["arch"]
    if arch_a != arch_b:
        return {
            "status": "failed",
            "error_code": "ArchMismatch",
            "detail": f"record_a arch={arch_a} != record_b arch={arch_b}",
        }
    role = f"guest-{arch_a}.img"

    # Two release records can only be compared if both have absolute equal source folders.
    src_a = cs_a["source_dir"]
    src_b = cs_b["source_dir"]
    if not _is_normalized_abs_posix(src_a) or not _is_normalized_abs_posix(src_b):
        return {
            "status": "failed",
            "error_code": "MissingSourceFolder",
            "finding": "missing source folder",
            "reproducible": None,
            "source_dir_a": src_a,
            "source_dir_b": src_b,
            "compiler_settings_a": cs_a,
            "compiler_settings_b": cs_b,
        }
    if src_a != src_b:
        return {
            "status": "failed",
            "error_code": "DifferentSourceFolder",
            "finding": "different source folder",
            "reproducible": None,
            "source_dir_a": src_a,
            "source_dir_b": src_b,
            "compiler_settings_a": cs_a,
            "compiler_settings_b": cs_b,
        }

    ok_flags_a, findings_a = check_reproducible_compiler_settings({role: cs_a})
    ok_flags_b, findings_b = check_reproducible_compiler_settings({role: cs_b})
    all_findings = [
        *[dict(f, side="a") for f in findings_a],
        *[dict(f, side="b") for f in findings_b],
    ]

    efi_diff: dict[str, Any] | None = None
    if efi_a is not None or efi_b is not None:
        if efi_a is None or efi_b is None:
            return {"status": "failed", "error_code": "IncompleteEfiPair", "detail": "provide both efi_a and efi_b"}
        for label, item in (("efi_a", efi_a), ("efi_b", efi_b)):
            if not isinstance(item, (Path, bytes)):
                return {"status": "failed", "error_code": "InvalidEfiBinary", "detail": f"{label} must be Path or bytes"}
            if isinstance(item, Path) and item.is_symlink():
                return {"status": "failed", "error_code": "SymlinkNotPermitted", "detail": f"{label} symlink not permitted"}
        try:
            bytes_a = efi_a.read_bytes() if isinstance(efi_a, Path) else efi_a
            bytes_b = efi_b.read_bytes() if isinstance(efi_b, Path) else efi_b
        except OSError as exc:
            return {"status": "failed", "error_code": "InvalidEfiBinary", "detail": f"unable to read EFI binary: {exc}"}
        if sha256_bytes(bytes_a) != cs_a["kernel_efi_sha256"]:
            return {"status": "failed", "error_code": "EfiDigestMismatch", "detail": "efi_a bytes do not match record_a kernel.sha256"}
        if sha256_bytes(bytes_b) != cs_b["kernel_efi_sha256"]:
            return {"status": "failed", "error_code": "EfiDigestMismatch", "detail": "efi_b bytes do not match record_b kernel.sha256"}
        try:
            efi_diff = diff_pe32_plus_sections(bytes_a, bytes_b)
        except (ValueError, struct.error) as exc:
            return {"status": "failed", "error_code": "InvalidEfiBinary", "detail": f"malformed PE32+ binary: {exc}"}

    digests_equal = cs_a["kernel_efi_sha256"] == cs_b["kernel_efi_sha256"]
    if efi_diff is not None and efi_diff["identical"] != digests_equal:
        return {"status": "failed", "error_code": "EfiDigestMismatch", "detail": "digest equality disagrees with raw bytes"}

    if not digests_equal:
        return {
            "status": "failed",
            "error_code": "EfiBytesDiffer",
            "identical": False,
            "source_dir": src_a,
            "kernel_efi_sha256_a": cs_a["kernel_efi_sha256"],
            "kernel_efi_sha256_b": cs_b["kernel_efi_sha256"],
            "compiler_settings_a": cs_a,
            "compiler_settings_b": cs_b,
            "compiler_settings_findings": all_findings,
            "pe_diff": efi_diff,
            "first_diff_section": efi_diff["first_diff_section"] if efi_diff else None,
            "first_diff_offset": efi_diff["first_diff_offset"] if efi_diff else None,
        }

    if not (ok_flags_a and ok_flags_b):
        return {
            "status": "failed",
            "error_code": "CompilerSettingsNonCompliant",
            "identical": True,
            "source_dir": src_a,
            "kernel_efi_sha256_a": cs_a["kernel_efi_sha256"],
            "kernel_efi_sha256_b": cs_b["kernel_efi_sha256"],
            "compiler_settings_a": cs_a,
            "compiler_settings_b": cs_b,
            "compiler_settings_findings": all_findings,
            "pe_diff": efi_diff,
        }

    return {
        "status": "passed",
        "identical": True,
        "source_dir": src_a,
        "kernel_efi_sha256_a": cs_a["kernel_efi_sha256"],
        "kernel_efi_sha256_b": cs_b["kernel_efi_sha256"],
        "compiler_settings_a": cs_a,
        "compiler_settings_b": cs_b,
        "compiler_settings_findings": [],
        "pe_diff": efi_diff,
    }


def diff_compiler_settings(
    committed: dict[str, dict[str, Any]],
    observed: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return every role/field where observed compiler settings differ from committed settings."""
    diffs: list[dict[str, Any]] = []
    for role in sorted(set(committed.keys()) | set(observed.keys())):
        c_entry = committed.get(role)
        o_entry = observed.get(role)
        if c_entry is None or o_entry is None:
            diffs.append({"role": role, "field": "*", "committed": c_entry, "observed": o_entry})
            continue
        for key in sorted(set(c_entry.keys()) | set(o_entry.keys())):
            if c_entry.get(key) != o_entry.get(key):
                diffs.append({
                    "role": role,
                    "field": key,
                    "committed": c_entry.get(key),
                    "observed": o_entry.get(key),
                })
    return diffs


def is_allowed_dsr_provenance(tool: Any) -> bool:
    """Enforce Standing Policy: DSR only — explicit allowlist plus forbidden-token rejection."""
    if not isinstance(tool, str):
        return False
    norm = tool.strip().lower()
    if not norm or any(tok in norm for tok in FORBIDDEN_PROVENANCE_TOKENS):
        return False
    return norm == "dsr" or norm.startswith("dsr-")

# Fixture-only DSR signing key (distinct from G0 probe key; never a production key).
FIXTURE_DSR_SIGNING_KEY = b"FOS-REL03-LOCAL-DSR-FIXTURE-SIGNING-KEY-V1"

CANDIDATE_SCHEMA = 2
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FIXTURE_TEXT_PREFIX = b"FRANKENOS-DSR-ARTIFACT-V1"
FIXTURE_C_CENSUS_MARKER = "# C census snapshot (fixture)"
MIN_IMAGE_BYTES = 524_288
MIN_BINARY_BYTES = 4096

CANDIDATE_EVIDENCE_FILES: tuple[str, ...] = (
    "constellation.lock",
    "Cargo.lock",
    "unsafe_ledger.toml",
    "unsafe-crates.toml",
    "c_census.toml",
    "qualification_table.json",
    "payload_commitment.json",
    "build_witness.json",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def _const_eq(a: Any, b: Any) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def compute_merkle_root(leaves: list[tuple[str, str]]) -> str:
    """Compute a deterministic Merkle DAG root over sorted `(label, sha256_hex)` leaves."""
    if not leaves:
        return sha256_bytes(b"FOS-BUILD-WITNESS-EMPTY-V1")
    level = [
        hashlib.sha256(f"leaf:{label}:{digest}".encode("utf-8")).digest()
        for label, digest in sorted(leaves)
    ]
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"node:" + left + right).digest())
        level = next_level
    return level[0].hex()


def sign_artifact_record(
    key: bytes,
    *,
    build_id: str,
    candidate_digest: str,
    artifact_name: str,
    artifact_sha256: str,
    build_witness_root: str,
) -> str:
    """Sign an artifact bound tightly to its exact build_id, candidate_digest, and witness root."""
    msg = (
        f"FOS-REL03-ARTIFACT-SIG-V1\n"
        f"build_id={build_id}\n"
        f"candidate_digest={candidate_digest}\n"
        f"artifact={artifact_name}\n"
        f"sha256={artifact_sha256}\n"
        f"build_witness_root={build_witness_root}\n"
    ).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def sign_bundle_envelope(key: bytes, envelope_body: dict[str, Any]) -> str:
    canonical = json.dumps(
        envelope_body, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hmac.new(key, b"FOS-REL03-BUNDLE-ENV-V1\0" + canonical, hashlib.sha256).hexdigest()


def assemble_dsr_release(
    out_dir: Path,
    *,
    build_id: str,
    source_commit: str,
    fos_image_bin: Path | None = None,
    omit_artifacts: tuple[str, ...] = (),
    provenance_tool: str = "dsr-local",
    signing_key: bytes = FIXTURE_DSR_SIGNING_KEY,
    release_records: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble a local DSR release bundle into `out_dir`.

    Never invokes GitHub Actions and never fabricates compiler settings from constants:
    `release_records` from `fos-image build --release` must supply the observed `rustc`
    settings. When `omit_artifacts` is non-empty, blocks publication (`published: false`)
    and records each omitted artifact's exact missing status in `qualification_table.json` (`fos-fyhu`).
    """
    if not _is_safe_identity_token(build_id) or not _is_safe_identity_token(source_commit):
        return {
            "status": "failed",
            "error_code": "InvalidSourceIdentity",
            "detail": "build_id and source_commit must be non-empty single-line strings",
            "fixture_complete": False,
            "evidence_class": "Hosted",
            "qualified_g2": False,
            "qualifies_production_release": False,
            "published": False,
            "build_id": build_id if isinstance(build_id, str) else "",
            "missing_artifacts": list(omit_artifacts),
            "compiler_settings": None,
            "reason": "InvalidSourceIdentity",
        }
    if out_dir.is_symlink():
        return {
            "status": "failed",
            "error_code": "SymlinkNotPermitted",
            "detail": f"symlink output directory not permitted: {out_dir}",
            "fixture_complete": False,
            "evidence_class": "Hosted",
            "qualified_g2": False,
            "qualifies_production_release": False,
            "published": False,
            "build_id": build_id,
            "missing_artifacts": list(omit_artifacts),
            "compiler_settings": None,
            "reason": "SymlinkNotPermitted",
        }
    cs_valid, compiler_settings, cs_err = extract_compiler_settings_from_records(release_records)
    if not cs_valid:
        return {
            "status": "failed",
            "error_code": "MissingCompilerSettings",
            "detail": cs_err,
            "fixture_complete": False,
            "evidence_class": "Hosted",
            "qualified_g2": False,
            "qualifies_production_release": False,
            "published": False,
            "build_id": build_id,
            "missing_artifacts": list(omit_artifacts),
            "compiler_settings": None,
            "reason": f"MissingCompilerSettings:{cs_err}",
        }
    cs_ok, cs_findings = check_reproducible_compiler_settings(compiler_settings)

    out_dir.mkdir(parents=True, exist_ok=True)
    omit_set = set(omit_artifacts)

    # 1. Read pinned repo ledgers or deterministic fixture fallbacks.
    lock_path = ROOT / "constellation.lock"
    lock_bytes = lock_path.read_bytes() if lock_path.is_file() else b"schema = 1\n"
    unsafe_path = ROOT / "registries/unsafe_ledger.toml"
    unsafe_bytes = unsafe_path.read_bytes() if unsafe_path.is_file() else b"schema = 1\n"
    c_census_path = ROOT / "registries/c_census.toml"
    c_census_bytes = (
        c_census_path.read_bytes()
        if c_census_path.is_file()
        else b"# C census snapshot (fixture)\nschema = 1\nlinked_c_units = []\n"
    )
    (out_dir / "constellation.lock").write_bytes(lock_bytes)
    (out_dir / "unsafe_ledger.toml").write_bytes(unsafe_bytes)
    (out_dir / "c_census.toml").write_bytes(c_census_bytes)

    # 2. Generate required artifacts (real `fos-image` guest images when binary supplied).
    present_artifacts: dict[str, str] = {}
    missing_artifacts: list[str] = []
    for name in REQUIRED_ARTIFACTS:
        if name in omit_set:
            missing_artifacts.append(name)
            continue
        target = out_dir / name
        if fos_image_bin is not None and name in ("guest-x86_64.img", "guest-aarch64.img"):
            arch = "x86_64" if name == "guest-x86_64.img" else "aarch64"
            cmd = [str(fos_image_bin), "build", "--arch", arch, "--out", str(target)]
            if lock_path.is_file():
                cmd.extend(["--lock", str(lock_path)])
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
            if proc.returncode != 0:
                raise RuntimeError(f"fos-image build {arch} failed: {proc.stderr}")
        else:
            # Deterministic reproducible fixture payload for local DSR check.
            payload = (
                f"FRANKENOS-DSR-ARTIFACT-V1\n"
                f"name={name}\n"
                f"build_id={build_id}\n"
                f"source_commit={source_commit}\n"
                f"SOURCE_DATE_EPOCH=0\n"
                f"CARGO_INCREMENTAL=0\n"
            ).encode("utf-8")
            target.write_bytes(payload)
        digest = sha256_file(target)
        present_artifacts[name] = digest
        (out_dir / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")

    # 3. Build qualification table (§31.8 three-state verdicts — missing artifacts NEVER pass!).
    qual_rows: list[dict[str, Any]] = []
    for name in REQUIRED_ARTIFACTS:
        if name in present_artifacts:
            qual_rows.append(
                {
                    "criterion": f"artifact:{name}",
                    "verdict": "passed",
                    "sha256": present_artifacts[name],
                    "decision": "included",
                }
            )
        else:
            qual_rows.append(
                {
                    "criterion": f"artifact:{name}",
                    "verdict": "failed",
                    "sha256": None,
                    "decision": "missing_required_artifact",
                }
            )
    qual_rows.extend(
        [
            {
                "criterion": "provenance:dsr_only_no_github_actions",
                "verdict": "passed" if is_allowed_dsr_provenance(provenance_tool) else "failed",
                "decision": provenance_tool,
            },
            {
                "criterion": "compiler_settings:observed_from_release_record",
                "verdict": "passed" if cs_ok else "failed",
                "decision": (
                    "observed_compliant"
                    if cs_ok
                    else f"non_compliant:{cs_findings[0]['role']}:{cs_findings[0]['field']}={cs_findings[0]['observed']}"
                ),
            },
            {
                "criterion": "reproducibility:double_build_g3",
                "verdict": "did not run",
                "decision": "deferred_to_g3_cross_host_check",
            },
        ]
    )
    qual_doc = {
        "schema": 1,
        "build_id": build_id,
        "source_commit": source_commit,
        "missing_artifacts": missing_artifacts,
        "rows": qual_rows,
    }
    qual_bytes = (json.dumps(qual_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "qualification_table.json").write_bytes(qual_bytes)

    # 4. Build Witness Merkle DAG (commits payload, observed compiler settings & ledgers BEFORE signing!).
    dag_leaves: list[tuple[str, str]] = [
        ("source_commit", sha256_bytes(source_commit.encode("utf-8"))),
        ("constellation.lock", sha256_bytes(lock_bytes)),
        ("unsafe_ledger.toml", sha256_bytes(unsafe_bytes)),
        ("c_census.toml", sha256_bytes(c_census_bytes)),
        ("qualification_table.json", sha256_bytes(qual_bytes)),
        ("compiler_settings", _digest_record(compiler_settings)),
    ]
    for name, digest in sorted(present_artifacts.items()):
        dag_leaves.append((f"artifact:{name}", digest))
    build_witness_root = compute_merkle_root(dag_leaves)

    candidate_digest = sha256_bytes(
        f"FOS-CANDIDATE-V1:{build_id}:{source_commit}:{build_witness_root}".encode("utf-8")
    )

    build_witness = {
        "schema": 1,
        "provenance_tool": provenance_tool,
        "compiler_settings": compiler_settings,
        "build_id": build_id,
        "source_commit": source_commit,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "leaves": [{"label": k, "sha256": v} for k, v in sorted(dag_leaves)],
    }
    (out_dir / "build_witness.json").write_text(
        json.dumps(build_witness, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    # 5. Sign each present artifact bound to `(build_id, candidate_digest, build_witness_root)`.
    artifact_sigs: dict[str, str] = {}
    for name, digest in sorted(present_artifacts.items()):
        sig = sign_artifact_record(
            signing_key,
            build_id=build_id,
            candidate_digest=candidate_digest,
            artifact_name=name,
            artifact_sha256=digest,
            build_witness_root=build_witness_root,
        )
        artifact_sigs[name] = sig
        sig_doc = {
            "schema": 1,
            "build_id": build_id,
            "candidate_digest": candidate_digest,
            "artifact": name,
            "sha256": digest,
            "build_witness_root": build_witness_root,
            "signature": sig,
        }
        (out_dir / f"{name}.sig.json").write_text(
            json.dumps(sig_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    # 6. Publication gate: block publication if ANY required artifact is missing,
    #    provenance violates DSR-only, or observed compiler settings fail reproducibility!
    provenance_bad = not is_allowed_dsr_provenance(provenance_tool)
    complete = not missing_artifacts and not provenance_bad and cs_ok

    manifest_body = {
        "schema": 1,
        "provenance_tool": provenance_tool,
        "build_id": build_id,
        "source_commit": source_commit,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "fixture_complete": complete,
        "published": False,
        "qualified_g2": False,
        "missing_artifacts": missing_artifacts,
        "artifacts": present_artifacts,
        "artifact_signatures": artifact_sigs,
        "evidence_files": {
            "constellation.lock": sha256_bytes(lock_bytes),
            "unsafe_ledger.toml": sha256_bytes(unsafe_bytes),
            "c_census.toml": sha256_bytes(c_census_bytes),
            "qualification_table.json": sha256_bytes(qual_bytes),
        },
        "embedding": "Hosted",
        "qualifies_production_release": False,
    }
    manifest_sig = sign_bundle_envelope(signing_key, manifest_body)
    manifest = {
        "envelope": manifest_body,
        "signature": manifest_sig,
    }
    (out_dir / "release_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {
        "status": "passed" if complete else "failed",
        "error_code": (
            None
            if complete
            else (
                "PolicyViolation"
                if provenance_bad
                else ("CompilerSettingsNonCompliant" if not cs_ok else "MissingRequiredArtifact")
            )
        ),
        "fixture_complete": complete,
        "evidence_class": "Hosted",
        "qualified_g2": False,
        "qualifies_production_release": False,
        "published": False,
        "build_id": build_id,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "missing_artifacts": missing_artifacts,
        "compiler_settings": compiler_settings,
        "compiler_settings_findings": cs_findings,
        "reason": "ok"
        if complete
        else (
            "PolicyViolation:GitHubActionsForbidden"
            if provenance_bad
            else (
                f"CompilerSettingsNonCompliant:{cs_findings[0]['role']}:{cs_findings[0]['field']}={cs_findings[0]['observed']}"
                if not cs_ok
                else f"MissingRequiredArtifacts:{','.join(missing_artifacts)}"
            )
        ),
    }


def _default_source_commit() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    commit = proc.stdout.strip()
    return commit if proc.returncode == 0 and len(commit) == 40 else "unbound"


def _load_json_value(path: Path) -> tuple[Any, str | None]:
    if path.is_symlink():
        return None, f"{path.name}: symlink not permitted"

    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    try:
        parsed = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_reject_constant,
        )
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        return None, f"{path.name}: {exc}"
    return parsed, None


def _load_json_object(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    parsed, err = _load_json_value(path)
    if err is not None:
        return None, err
    if not isinstance(parsed, dict):
        return None, f"{path.name}: expected JSON object"
    return parsed, None


def _compiler_settings_comparison_fields(compared_with_records: bool) -> dict[str, str]:
    if compared_with_records:
        return {
            "compiler_settings_compared_with": "release_record",
            "reason": "bundle compiler_settings compared with supplied release_record inputs",
        }
    return {
        "compiler_settings_compared_with": "nothing",
        "reason": "bundle compiler_settings compared with nothing (no release_record supplied; internal bundle consistency only)",
    }


def verify_dsr_release(
    bundle_dir: Path,
    *,
    fos_image_bin: Path | None = None,
    signing_key: bytes = FIXTURE_DSR_SIGNING_KEY,
    release_records: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Independently verify a local DSR release bundle (checksums, cross-build
    signatures, Build Witness Merkle DAG, observed compiler settings from 2a
    release records, DSR-only provenance, and required artifacts)."""
    compared_with_records = False

    def fail(
        code: str,
        detail: str,
        stage: str,
        missing: list[str] | None = None,
        *,
        compiler_settings: dict[str, Any] | None = None,
        findings: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        compared = "release_record" if compared_with_records else "nothing"
        out: dict[str, Any] = {
            "status": "failed",
            "published": False,
            "error_code": code,
            "stage": stage,
            "detail": detail,
            "reason": f"{detail} (compiler_settings compared with {compared})",
            "compiler_settings_compared_with": compared,
            "missing_artifacts": missing or [],
            "evidence_class": "Hosted",
            "qualifies_production_release": False,
        }
        if compiler_settings is not None:
            out["compiler_settings"] = compiler_settings
        if findings is not None:
            out["compiler_settings_findings"] = findings
        return out

    if bundle_dir.is_symlink():
        return fail("SymlinkNotPermitted", f"symlink bundle directory not permitted: {bundle_dir}", "preflight")
    manifest_path = bundle_dir / "release_manifest.json"
    if manifest_path.is_symlink():
        return fail("SymlinkNotPermitted", f"symlink release manifest not permitted: {manifest_path}", "manifest")
    if not manifest_path.is_file():
        return {
            "status": "did-not-run",
            "published": False,
            "error_code": "MissingManifest",
            "stage": "preflight",
            "detail": f"missing {manifest_path}",
            "reason": f"missing {manifest_path} (compiler_settings compared with nothing)",
            "compiler_settings_compared_with": "nothing",
            "missing_artifacts": list(REQUIRED_ARTIFACTS),
            "evidence_class": "Hosted",
            "qualifies_production_release": False,
        }

    raw, err = _load_json_object(manifest_path)
    if raw is None:
        return fail("MalformedManifest", err or "invalid manifest json", "manifest")
    env_body = raw.get("envelope")
    env_sig = raw.get("signature", "")
    if not isinstance(env_body, dict) or not isinstance(env_sig, str):
        return fail("MalformedManifest", "missing envelope or signature", "manifest")

    # 1. Verify outer bundle signature and schema.
    try:
        expected_env_sig = sign_bundle_envelope(signing_key, env_body)
    except ValueError as exc:
        return fail("MalformedManifest", f"envelope cannot be canonically encoded: {exc}", "manifest")
    if not _const_eq(expected_env_sig, env_sig):
        return fail("BundleSignatureInvalid", "outer release manifest signature mismatch", "manifest")
    if type(env_body.get("schema")) is not int or env_body["schema"] != 1:
        return fail("MalformedManifest", f"unsupported manifest schema {env_body.get('schema')!r}", "manifest")
    if any(env_body.get(k) is not False for k in ("qualifies_production_release", "qualified_g2", "published")):
        return fail(
            "DishonestReleaseQualification",
            "fixture-signed bundle cannot claim qualification or publication",
            "manifest",
        )
    if env_body.get("embedding") != "Hosted":
        return fail(
            "EmbeddingMismatch",
            f"fixture-signed bundle reported embedding={env_body.get('embedding')!r}, expected 'Hosted'",
            "manifest",
        )

    # 2. Enforce Standing Policy: DSR Only — Never GitHub Actions!
    raw_prov = env_body.get("provenance_tool")
    if not is_allowed_dsr_provenance(raw_prov):
        return fail(
            "PolicyViolation",
            f"forbidden or missing provenance_tool={raw_prov!r}; DSR only",
            "provenance",
        )
    prov = raw_prov.strip().lower()

    # 3. Verify all required §32.9 artifacts and evidence files exist (`fos-fyhu`).
    for name in REQUIRED_ARTIFACTS:
        if (bundle_dir / name).is_symlink():
            return fail("SymlinkNotPermitted", f"symlink artifact not permitted: {name}", "artifacts")
    missing_art = [name for name in REQUIRED_ARTIFACTS if not (bundle_dir / name).is_file()]
    raw_declared_missing = env_body.get("missing_artifacts")
    if not isinstance(raw_declared_missing, list) or not all(
        isinstance(x, str) for x in raw_declared_missing
    ):
        return fail("MalformedManifest", "missing_artifacts must be a list of strings", "manifest")
    declared_missing = list(raw_declared_missing)
    all_missing = sorted(set(missing_art) | set(declared_missing))
    if all_missing or env_body.get("fixture_complete") is not True:
        return fail(
            "MissingRequiredArtifact",
            f"publication blocked; missing required artifacts: {all_missing}",
            "artifacts",
            missing=all_missing,
        )

    for ev_name in REQUIRED_EVIDENCE_FILES:
        ev_path = bundle_dir / ev_name
        if ev_path.is_symlink():
            return fail("SymlinkNotPermitted", f"symlink evidence file not permitted: {ev_name}", "evidence")
        if not ev_path.is_file():
            return fail("MissingEvidenceFile", f"missing required evidence file {ev_name}", "evidence")

    for field in ("build_id", "source_commit", "candidate_digest", "build_witness_root"):
        val = env_body.get(field)
        if not _is_safe_identity_token(val):
            return fail("MalformedManifest", f"missing or invalid {field}", "manifest")
    build_id = env_body["build_id"]
    source_commit = env_body["source_commit"]
    candidate_digest = env_body["candidate_digest"]
    declared_root = env_body["build_witness_root"]

    env_artifacts = env_body.get("artifacts")
    env_sigs = env_body.get("artifact_signatures")
    if not isinstance(env_artifacts, dict) or not isinstance(env_sigs, dict):
        return fail("MalformedManifest", "missing or invalid artifacts/artifact_signatures maps", "manifest")
    required_set = set(REQUIRED_ARTIFACTS)
    extra_art = sorted(set(env_artifacts.keys()) - required_set)
    extra_sig = sorted(set(env_sigs.keys()) - required_set)
    if extra_art or extra_sig:
        return fail(
            "UnexpectedArtifactEntry",
            f"unexpected manifest artifact/signature entries: artifacts={extra_art} signatures={extra_sig}",
            "manifest",
        )

    # 3b. Verify manifest evidence_files digests match disk bytes.
    declared_evidence = env_body.get("evidence_files")
    if not isinstance(declared_evidence, dict):
        return fail("MalformedManifest", "missing evidence_files map", "evidence")
    expected_ev_keys = {"constellation.lock", "unsafe_ledger.toml", "c_census.toml", "qualification_table.json"}
    extra_ev = sorted(set(declared_evidence.keys()) - expected_ev_keys)
    if extra_ev:
        return fail(
            "UnexpectedEvidenceEntry",
            f"unexpected manifest evidence_files entries: {extra_ev}",
            "evidence",
        )
    for ev_name in ("constellation.lock", "unsafe_ledger.toml", "c_census.toml", "qualification_table.json"):
        actual_ev_sha = sha256_file(bundle_dir / ev_name)
        if not _const_eq(actual_ev_sha, declared_evidence.get(ev_name)):
            return fail(
                "EvidenceFileDigestMismatch",
                f"evidence file {ev_name} digest does not match manifest",
                "evidence",
            )

    # 4. Verify qualification table uses strict three-state verdicts, matches identity,
    #    covers every required artifact + DSR provenance, and has zero failed criteria.
    qual_doc, qerr = _load_json_object(bundle_dir / "qualification_table.json")
    if qual_doc is None:
        return fail("MalformedQualificationTable", qerr or "invalid qualification_table.json", "qualification")
    if type(qual_doc.get("schema")) is not int or qual_doc["schema"] != 1:
        return fail("MalformedQualificationTable", "unsupported qualification_table schema", "qualification")
    if qual_doc.get("build_id") != build_id or qual_doc.get("source_commit") != source_commit:
        return fail(
            "QualificationIdentityMismatch",
            "qualification_table build_id/source_commit differs from manifest",
            "qualification",
        )
    qual_missing = qual_doc.get("missing_artifacts")
    if not isinstance(qual_missing, list) or qual_missing:
        return fail(
            "IncompleteQualificationTable",
            f"qualification_table reports missing_artifacts={qual_missing!r}",
            "qualification",
            missing=[str(x) for x in qual_missing] if isinstance(qual_missing, list) else [],
        )
    rows = qual_doc.get("rows")
    if not isinstance(rows, list) or not rows:
        return fail("IncompleteQualificationTable", "qualification_table rows missing or empty", "qualification")
    rows_by_criterion: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            return fail("MalformedQualificationTable", "qualification row is not an object", "qualification")
        v = row.get("verdict")
        if v not in VALID_THREE_STATES:
            return fail("InvalidVerdictState", f"invalid three-state verdict {v!r}", "qualification")
        if v == "failed":
            return fail(
                "QualificationCriterionFailed",
                f"qualification criterion failed: {row.get('criterion')}",
                "qualification",
            )
        crit = row.get("criterion")
        if not isinstance(crit, str) or not crit:
            return fail("MalformedQualificationTable", "qualification row missing criterion", "qualification")
        if crit in rows_by_criterion:
            return fail("DuplicateQualificationCriterion", f"duplicate qualification criterion {crit!r}", "qualification")
        rows_by_criterion[crit] = row
    prov_row = rows_by_criterion.get("provenance:dsr_only_no_github_actions")
    if not prov_row or prov_row.get("verdict") != "passed" or prov_row.get("decision") != raw_prov:
        return fail(
            "IncompleteQualificationTable",
            "qualification_table missing matching passing DSR-only provenance row",
            "qualification",
        )

    # 5. Independently verify Build Witness Merkle DAG and ensure no self-hash of manifest signature.
    try:
        bw_text = (bundle_dir / "build_witness.json").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return fail("MalformedBuildWitness", f"build_witness.json: {exc}", "witness")
    if env_sig in bw_text:
        return fail("SelfReferentialBuildWitness", "build witness contains enclosing signature", "witness")
    bw_doc, bw_err = _load_json_object(bundle_dir / "build_witness.json")
    if bw_doc is None:
        return fail("MalformedBuildWitness", bw_err or "invalid build_witness.json", "witness")
    if type(bw_doc.get("schema")) is not int or bw_doc["schema"] != 1:
        return fail("MalformedBuildWitness", "unsupported build_witness schema", "witness")
    raw_bw_prov = bw_doc.get("provenance_tool")
    if not is_allowed_dsr_provenance(raw_bw_prov) or raw_bw_prov.strip().lower() != prov:
        return fail(
            "PolicyViolation",
            f"build_witness provenance_tool={raw_bw_prov!r} violates DSR-only or disagrees with manifest",
            "witness",
        )
    if "env" in bw_doc:
        return fail(
            "ConstantBuildWitnessEnvRejected",
            "build_witness.json carries legacy hardcoded 'env' instead of observed compiler_settings",
            "witness",
        )
    bw_cs_ok, bw_cs, bw_cs_err = validate_observed_compiler_settings_map(bw_doc.get("compiler_settings"))
    if not bw_cs_ok:
        return fail("MissingCompilerSettings", bw_cs_err, "witness")
    if release_records is not None:
        compared_with_records = True
        rec_ok, rec_cs, rec_err = extract_compiler_settings_from_records(release_records)
        if not rec_ok:
            return fail("MissingCompilerSettings", rec_err, "witness", compiler_settings=bw_cs)
        diffs = diff_compiler_settings(bw_cs, rec_cs)
        if diffs:
            return fail(
                "CompilerSettingsMismatch",
                f"build_witness compiler_settings differs from release record: {diffs[0]}",
                "witness",
                compiler_settings=bw_cs,
                findings=diffs,
            )
    cs_ok, cs_findings = check_reproducible_compiler_settings(bw_cs)
    if not cs_ok:
        return fail(
            "CompilerSettingsNonCompliant",
            f"observed compiler_settings failed reproducibility requirements: {cs_findings[0]}",
            "witness",
            compiler_settings=bw_cs,
            findings=cs_findings,
        )
    cs_row = rows_by_criterion.get("compiler_settings:observed_from_release_record")
    if not cs_row or cs_row.get("verdict") != "passed":
        return fail(
            "IncompleteQualificationTable",
            "qualification_table missing passing compiler_settings:observed_from_release_record row",
            "qualification",
            compiler_settings=bw_cs,
        )
    if (
        bw_doc.get("build_id") != build_id
        or bw_doc.get("source_commit") != source_commit
        or bw_doc.get("candidate_digest") != candidate_digest
        or bw_doc.get("build_witness_root") != declared_root
    ):
        return fail("BuildWitnessIdentityMismatch", "build_witness identity differs from manifest", "witness")

    recomputed_leaves: list[tuple[str, str]] = [
        ("source_commit", sha256_bytes(source_commit.encode("utf-8"))),
        ("constellation.lock", sha256_file(bundle_dir / "constellation.lock")),
        ("unsafe_ledger.toml", sha256_file(bundle_dir / "unsafe_ledger.toml")),
        ("c_census.toml", sha256_file(bundle_dir / "c_census.toml")),
        ("qualification_table.json", sha256_file(bundle_dir / "qualification_table.json")),
        ("compiler_settings", _digest_record(bw_cs)),
    ]

    # 6. Independently verify every artifact's file SHA-256, `.sha256` sidecar, qualification row,
    #    AND cross-build signature (`fos-xbbp`)!
    for name in REQUIRED_ARTIFACTS:
        art_path = bundle_dir / name
        sha_path = bundle_dir / f"{name}.sha256"
        sig_path = bundle_dir / f"{name}.sig.json"
        if sha_path.is_symlink() or sig_path.is_symlink():
            return fail("SymlinkNotPermitted", f"symlink sidecar not permitted for {name}", "sidecar")
        if not sha_path.is_file() or not sig_path.is_file():
            return fail("MissingSidecar", f"missing checksum or signature sidecar for {name}", "sidecar")

        actual_sha = sha256_file(art_path)
        try:
            sha_raw = sha_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return fail("ChecksumMismatch", f"{name}.sha256 unreadable: {exc}", "checksum")
        sha_lines = sha_raw.splitlines()
        sha_line = sha_lines[0].strip().split() if len(sha_lines) == 1 else []
        if len(sha_line) != 2 or not _const_eq(sha_line[0], actual_sha) or sha_line[1] != name:
            return fail("ChecksumMismatch", f"{name}.sha256 does not match disk bytes", "checksum")
        if not _const_eq(env_artifacts.get(name), actual_sha):
            return fail("ManifestChecksumMismatch", f"manifest digest mismatch for {name}", "checksum")
        qrow = rows_by_criterion.get(f"artifact:{name}")
        if not qrow or qrow.get("verdict") != "passed" or not _const_eq(qrow.get("sha256"), actual_sha):
            return fail(
                "IncompleteQualificationTable",
                f"qualification_table missing matching passed row for artifact:{name}",
                "qualification",
            )

        sig_doc, serr = _load_json_object(sig_path)
        if sig_doc is None:
            return fail("MalformedSignature", serr or f"invalid {name}.sig.json", "signature")
        if type(sig_doc.get("schema")) is not int or sig_doc["schema"] != 1:
            return fail("MalformedSignature", f"unsupported {name}.sig.json schema", "signature")
        # Catch pairing a valid checksum with a signature from another build (`fos-xbbp`)!
        if (
            not _const_eq(sig_doc.get("build_id"), build_id)
            or not _const_eq(sig_doc.get("candidate_digest"), candidate_digest)
            or not _const_eq(sig_doc.get("build_witness_root"), declared_root)
            or not _const_eq(sig_doc.get("artifact"), name)
            or not _const_eq(sig_doc.get("sha256"), actual_sha)
        ):
            return fail(
                "CrossBuildSignatureMismatch",
                f"{name}.sig.json is bound to build_id={sig_doc.get('build_id')!r}, expected {build_id!r}",
                "signature",
            )
        expected_sig = sign_artifact_record(
            signing_key,
            build_id=build_id,
            candidate_digest=candidate_digest,
            artifact_name=name,
            artifact_sha256=actual_sha,
            build_witness_root=declared_root,
        )
        if not _const_eq(expected_sig, sig_doc.get("signature")):
            return fail("ArtifactSignatureInvalid", f"invalid cryptographic signature for {name}", "signature")
        if not _const_eq(expected_sig, env_sigs.get(name)):
            return fail("ManifestSignatureMismatch", f"manifest signature differs from {name}.sig.json", "signature")

        # If `fos-image` binary is provided, also run real GPT/Ed25519 verification on guest images!
        if fos_image_bin is not None and name in ("guest-x86_64.img", "guest-aarch64.img"):
            arch = "x86_64" if name == "guest-x86_64.img" else "aarch64"
            proc = subprocess.run(
                [str(fos_image_bin), "verify", "--image", str(art_path), "--arch", arch],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            if proc.returncode != 0:
                return fail("GuestImageVerifyFailed", f"fos-image verify {name} failed: {proc.stderr}", "guest-image")

        recomputed_leaves.append((f"artifact:{name}", actual_sha))

    expected_leaves = [{"label": k, "sha256": v} for k, v in sorted(recomputed_leaves)]
    if not _same_json(bw_doc.get("leaves"), expected_leaves):
        return fail("BuildWitnessLeavesMismatch", "build_witness.json leaves disagree with verified inputs", "witness")

    recomputed_root = compute_merkle_root(recomputed_leaves)
    if not _const_eq(recomputed_root, declared_root):
        return fail("BuildWitnessRootMismatch", "recomputed Merkle root does not match declared root", "witness")

    expected_cand = sha256_bytes(
        f"FOS-CANDIDATE-V1:{build_id}:{source_commit}:{recomputed_root}".encode("utf-8")
    )
    if not _const_eq(expected_cand, candidate_digest):
        return fail("CandidateDigestMismatch", "recomputed candidate_digest mismatch", "witness")

    return {
        "status": "passed",
        "fixture_complete": True,
        "published": False,
        "qualified_g2": False,
        "build_id": build_id,
        "source_commit": source_commit,
        "candidate_digest": candidate_digest,
        "build_witness_root": recomputed_root,
        "compiler_settings": bw_cs,
        **_compiler_settings_comparison_fields(compared_with_records),
        "verified_artifacts": list(REQUIRED_ARTIFACTS),
        "missing_artifacts": [],
        "evidence_class": "Hosted",
        "qualifies_production_release": False,
    }


def _validate_gpt_image(path: Path, expected_role: str) -> tuple[bool, dict[str, Any], str]:
    """Independently verify a GPT disk image header (Protective MBR + LBA 1 EFI PART + CRC32)."""
    data = path.read_bytes()
    if data.startswith(FIXTURE_TEXT_PREFIX):
        return False, {}, f"{expected_role}: text fixture payload rejected in candidate mode"
    if len(data) < MIN_IMAGE_BYTES:
        return False, {}, f"{expected_role}: image too small ({len(data)} < {MIN_IMAGE_BYTES} bytes)"
    if data[510:512] != b"\x55\xaa":
        return False, {}, f"{expected_role}: missing Protective MBR boot signature 0x55AA"
    hdr = data[512:512 + 92]
    if len(hdr) < 92 or hdr[0:8] != b"EFI PART":
        return False, {}, f"{expected_role}: missing GPT 'EFI PART' signature at LBA 1"
    hdr_size = struct.unpack_from("<I", hdr, 12)[0]
    if hdr_size < 92 or hdr_size > 512 or 512 + hdr_size > len(data):
        return False, {}, f"{expected_role}: invalid GPT header size {hdr_size}"
    stored_crc = struct.unpack_from("<I", hdr, 16)[0]
    hdr_full = bytearray(data[512:512 + hdr_size])
    hdr_full[16:20] = b"\x00\x00\x00\x00"
    calc_crc = zlib.crc32(bytes(hdr_full)) & 0xFFFFFFFF
    if calc_crc != stored_crc:
        return False, {}, f"{expected_role}: GPT header CRC32 mismatch (stored={stored_crc:#x} calc={calc_crc:#x})"
    num_parts, part_sz = struct.unpack_from("<II", hdr, 80)
    if num_parts == 0 or part_sz < 128:
        return False, {}, f"{expected_role}: invalid GPT partition table geometry"
    return True, {
        "format": "gpt-disk-image",
        "target": expected_role,
        "entry_point": "gpt:lba1:EFI_PART",
        "size_bytes": len(data),
        "gpt_header_size": hdr_size,
        "partition_entries": num_parts,
    }, "ok"


def _validate_linux_elf(path: Path) -> tuple[bool, dict[str, Any], str]:
    """Independently verify a 64-bit Linux ELF executable (magic, class, machine, entry, mode)."""
    st = path.stat()
    if (st.st_mode & 0o111) == 0:
        return False, {}, "hosted-plane-linux: missing executable permission bit"
    data = path.read_bytes()
    if data.startswith(FIXTURE_TEXT_PREFIX):
        return False, {}, "hosted-plane-linux: text fixture payload rejected in candidate mode"
    if len(data) < MIN_BINARY_BYTES:
        return False, {}, f"hosted-plane-linux: binary too small ({len(data)} < {MIN_BINARY_BYTES} bytes)"
    if data[0:4] != b"\x7fELF":
        return False, {}, "hosted-plane-linux: not a Linux ELF executable"
    if data[4] != 2 or data[5] != 1:
        return False, {}, f"hosted-plane-linux: expected 64-bit little-endian ELF (class={data[4]}, endian={data[5]})"
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type not in (2, 3):
        return False, {}, f"hosted-plane-linux: expected ET_EXEC/ET_DYN, got e_type={e_type}"
    machine_names = {62: "x86_64-unknown-linux-gnu", 183: "aarch64-unknown-linux-gnu"}
    if e_machine not in machine_names:
        return False, {}, f"hosted-plane-linux: unsupported ELF e_machine={e_machine}"
    e_entry = struct.unpack_from("<Q", data, 24)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    if e_entry == 0 and e_phnum == 0:
        return False, {}, "hosted-plane-linux: missing entry point and program headers"
    return True, {
        "format": "elf64",
        "target": machine_names[e_machine],
        "entry_point": f"elf:0x{e_entry:x}",
        "size_bytes": len(data),
        "mode_octal": oct(stat.S_IMODE(st.st_mode)),
    }, "ok"


def _validate_macos_macho(path: Path) -> tuple[bool, dict[str, Any], str]:
    """Independently verify a 64-bit or Universal Mach-O executable (magic, filetype, mode)."""
    st = path.stat()
    if (st.st_mode & 0o111) == 0:
        return False, {}, "hosted-plane-macos: missing executable permission bit"
    data = path.read_bytes()
    if data.startswith(FIXTURE_TEXT_PREFIX):
        return False, {}, "hosted-plane-macos: text fixture payload rejected in candidate mode"
    if len(data) < MIN_BINARY_BYTES:
        return False, {}, f"hosted-plane-macos: binary too small ({len(data)} < {MIN_BINARY_BYTES} bytes)"
    magic_be = struct.unpack_from(">I", data, 0)[0]
    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le == 0xFEEDFACF:
        cputype, _cpusub, filetype, ncmds = struct.unpack_from("<IIII", data, 4)
        if filetype != 2 or ncmds == 0:
            return False, {}, f"hosted-plane-macos: expected MH_EXECUTE with load commands (filetype={filetype}, ncmds={ncmds})"
        cpu_map = {0x0100000C: "aarch64-apple-darwin", 0x01000007: "x86_64-apple-darwin"}
        if cputype not in cpu_map:
            return False, {}, f"hosted-plane-macos: unsupported Mach-O cputype=0x{cputype:x}"
        return True, {
            "format": "macho64",
            "target": cpu_map[cputype],
            "entry_point": f"macho:ncmds={ncmds}",
            "size_bytes": len(data),
            "mode_octal": oct(stat.S_IMODE(st.st_mode)),
        }, "ok"
    if magic_be == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 8 or 8 + nfat * 20 > len(data):
            return False, {}, f"hosted-plane-macos: invalid universal Mach-O slice count {nfat}"
        cpu_map = {0x0100000C: "aarch64-apple-darwin", 0x01000007: "x86_64-apple-darwin"}
        header_end = 8 + nfat * 20
        seen_cpus: set[int] = set()
        for idx in range(nfat):
            cputype, _cpusub, offset, size, _align = struct.unpack_from(">IIIII", data, 8 + idx * 20)
            if cputype not in cpu_map or cputype in seen_cpus:
                return False, {}, f"hosted-plane-macos: invalid or duplicate fat slice cputype=0x{cputype:x}"
            if offset < header_end or size < 32 or offset + size > len(data):
                return False, {}, f"hosted-plane-macos: fat slice {idx} out of bounds (offset={offset}, size={size})"
            s_magic, s_cputype, _s_cpusub, s_filetype, s_ncmds = struct.unpack_from("<IIIII", data, offset)
            if s_magic != 0xFEEDFACF or s_cputype != cputype or s_filetype != 2 or s_ncmds == 0:
                return False, {}, f"hosted-plane-macos: fat slice {idx} is not a valid 64-bit MH_EXECUTE Mach-O"
            seen_cpus.add(cputype)
        return True, {
            "format": "macho-universal",
            "target": "universal-apple-darwin",
            "entry_point": f"macho-fat:slices={nfat}",
            "size_bytes": len(data),
            "mode_octal": oct(stat.S_IMODE(st.st_mode)),
        }, "ok"
    return False, {}, "hosted-plane-macos: not a 64-bit or universal Mach-O executable"


SDK_SAMPLE_MANIFEST = b"""[package]
name = "fos-sdk-sample"
version = "0.1.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
fos-seam = { path = "../../crates/lab/fos-seam" }
fos-seam-hosted = { path = "../../crates/lab/fos-seam-hosted" }

[lints.rust]
unsafe_code = "forbid"
"""

SDK_SAMPLE_SOURCE = b"""#![forbid(unsafe_code)]
use fos_seam::{Clock, Entropy, Failure, Request};
use fos_seam_hosted::Host;

fn main() {
    let mut host = Host::new().expect("host seam");
    let t0 = *host.now().value();
    let cx = Request::new(16);
    let mut buf = [0u8; 16];
    assert_eq!(host.fill(&cx, &mut buf).value(), &Ok(()));
    let t1 = *host.now().value();
    assert!(t1 >= t0);
    let saved = buf;
    cx.cancel();
    assert_eq!(host.fill(&cx, &mut buf).value(), &Err(Failure::Cancelled));
    assert_eq!(buf, saved);
    let nonzero = buf.iter().any(|&b| b != 0);
    println!("fos-sdk-sample ok t0={t0} t1={t1} entropy_nonzero={nonzero} cancelled=true");
}
"""


def _sdk_metadata(root: Path, entry: str, home: Path, *, locked: bool = True) -> dict[str, Any]:
    """Resolve the complete package graph, including dev dependencies, without inherited Cargo state."""
    env = {
        "PATH": os.environ["PATH"], "HOME": str(home), "CARGO_HOME": str(home / "cargo"),
        "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
    }
    command = ["cargo", "metadata", "--format-version", "1", "--offline"]
    if locked:
        command.append("--locked")
    run = subprocess.run(command, cwd=root / entry, env=env, capture_output=True, timeout=45)
    if run.returncode:
        raise ValueError(f"{entry}: Cargo resolution failed: {run.stderr.decode(errors='replace')[:1000]}")
    graph = json.loads(run.stdout)
    if not graph["packages"] or not graph["resolve"]["nodes"]:
        raise ValueError(f"{entry}: no packages resolved")
    for package in graph["packages"]:
        if package["source"] is not None or not Path(package["manifest_path"]).resolve().is_relative_to(root):
            raise ValueError(f"{entry}: nonportable dependency {package['name']}")
    return graph


def check_hosted_sdk(root: Path, home: Path) -> dict[str, list[str]]:
    """Inspect all supported Cargo entry points of a private, extracted SDK."""
    for item in ("Cargo.lock", "sdk/sample/Cargo.lock"):
        if not (root / item).is_file() or (root / item).is_symlink():
            raise ValueError(f"missing or nonlocal {item}")
    entries = (".", "crates/lab/fos-seam-hosted", "sdk/sample")
    graphs = {}
    for entry in entries:
        graph = _sdk_metadata(root.resolve(), entry, home)
        names = sorted(p["name"] for p in graph["packages"])
        if not {"fos-seam", "fos-seam-hosted"}.issubset(names):
            raise ValueError(f"{entry}: missing Hosted adapter")
        if entry == "sdk/sample" and (
            names != ["fos-sdk-sample", "fos-seam", "fos-seam-hosted"]
            or Path(graph["workspace_root"]).resolve() != (root / entry).resolve()
        ):
            raise ValueError("sample must build in its own locked workspace")
        graphs[entry] = names
    return graphs


def pack_hosted_sdk(output: Path, commit: str) -> dict[str, Any]:
    """Reproduce the Hosted SDK from the selected Git objects, never a dirty checkout."""
    if not _is_nonzero_hex40(commit):
        raise ValueError("expected a non-zero full source commit")
    tree = subprocess.check_output(["git", "rev-parse", f"{commit}^{{tree}}"], cwd=ROOT, text=True, timeout=30).strip()
    paths = ["Cargo.toml", "Cargo.lock", "LICENSE", "rust-toolchain.toml", "abi/native.toml",
             "nerve/*.nerve", "crates/lab/fos-seam-hosted/tests/services.rs"]
    manifest = subprocess.check_output(["git", "show", f"{commit}:Cargo.toml"], cwd=ROOT, timeout=30)
    # Keep the real workspace, including fos-lab and fos-reference. Stripping
    # dev-dependencies would change which API contract the archive can exercise.
    for member in tomllib.loads(manifest.decode())["workspace"]["members"]:
        paths.extend([f"{member}/Cargo.toml", f"{member}/src"])
    paths.extend(["crates/lab/fos-seam/CONTRACT.md", "crates/lab/fos-seam-hosted/CONTRACT.md"])
    objects = subprocess.check_output(["git", "archive", "--format=tar", commit, "--", *paths],
                                      cwd=ROOT, timeout=120)
    with tempfile.TemporaryDirectory(prefix="fos-sdk-", dir=os.getenv("BIG_SCRATCH") or str(output.parent)) as stage_str:
        stage = Path(stage_str).resolve()
        root = stage / "package"
        root.mkdir()
        with tarfile.open(fileobj=io.BytesIO(objects)) as archive:
            if any(not (m.isfile() or m.isdir()) for m in archive):
                raise ValueError("SDK sources must be regular files")
            archive.extractall(root, filter="data")
        sample = root / "sdk/sample"
        (sample / "src").mkdir(parents=True)
        (sample / "Cargo.toml").write_bytes(SDK_SAMPLE_MANIFEST)
        (sample / "src/main.rs").write_bytes(SDK_SAMPLE_SOURCE)
        metadata = {
            "schema": "fos.sdk.manifest.v1", "abi": "abi/native.toml", "source_commit": commit,
            "source_tree": tree, "crates": ["fos-seam", "fos-seam-hosted"], "sample": "sdk/sample",
        }
        (root / "sdk-manifest.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        home = stage / "home"
        home.mkdir()
        # Cargo creates the standalone lock once in the packaging directory.
        _sdk_metadata(root, "sdk/sample", home, locked=False)
        graphs = check_hosted_sdk(root, home)
        files = sorted(p for p in root.rglob("*") if p.is_file())
        with output.open("xb") as stream, tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for file in files:
                info = tarfile.TarInfo(file.relative_to(root).as_posix())
                info.size = file.stat().st_size
                with file.open("rb") as content:
                    tar.addfile(info, content)
    return {**metadata, "status": "passed", "graphs": graphs, "sha256": sha256_file(output),
            "files": len(files), "evidence_class": "artifact-integrity", "qualified_g2": False,
            "published": False, "qualified_production_release": False}


SDK_RUN = [
    "rch", "exec", "--require-remote", "--source-content-receipt", "--", "cargo", "run",
    "--locked", "--offline", "--manifest-path", "sdk/sample/Cargo.toml", "-j", "1", "--message-format=json",
]


def sdk_sources(archive: Path) -> tuple[dict[str, list[Any]], dict[str, str]]:
    """Check the supported package before resolving any Cargo manifest and again on replay."""
    import landing_gate as gate

    ok, _, reason = _validate_sdk_tar(archive)
    if not ok:
        raise ValueError(reason)
    with tarfile.open(archive) as tar:
        files = {}
        for m in tar:
            if not m.isfile():
                continue
            extracted = tar.extractfile(m)
            if extracted is None:
                raise ValueError(f"unreadable SDK entry {m.name!r}")
            files[m.name] = [sha256_bytes(extracted.read()), m.size, bool(m.mode & 0o111)]
        if "sdk-manifest.json" not in files:
            raise ValueError("missing SDK source identity")
        manifest_stream = tar.extractfile("sdk-manifest.json")
        if manifest_stream is None:
            raise ValueError("unreadable sdk-manifest.json")
        try:
            manifest = gate.decode(manifest_stream.read().decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise ValueError(f"invalid UTF-8 sdk-manifest.json: {exc}") from exc
    _require_fields(manifest, {"schema": "fos.sdk.manifest.v1", "abi": "abi/native.toml",
                               "crates": ["fos-seam", "fos-seam-hosted"], "sample": "sdk/sample"})
    source = {k: manifest.get(k) for k in ("source_commit", "source_tree")}
    if not all(_is_nonzero_hex40(v) for v in source.values()):
        raise ValueError("invalid SDK source identity")
    if any(
        any(part.lower() == ".cargo" for part in Path(n).parts) or Path(n).name.lower() == "build.rs"
        for n in files
    ):
        raise ValueError("unexpected SDK build override")
    for path in ("Cargo.toml", "Cargo.lock", "crates/lab/fos-lab/Cargo.toml",
                 "crates/lab/fos-seam-hosted/Cargo.toml", "sdk/sample/Cargo.lock", "abi/native.toml"):
        if path not in files:
            raise ValueError(f"missing SDK input {path}")
    for path, data in (("sdk/sample/Cargo.toml", SDK_SAMPLE_MANIFEST), ("sdk/sample/src/main.rs", SDK_SAMPLE_SOURCE)):
        if files.get(path) != [sha256_bytes(data), len(data), False]:
            raise ValueError(f"substituted SDK sample {path}")
    return files, source


def verify_sdk_run(archive: Path, observed: dict[str, Any]) -> dict[str, Any]:
    """Rejudge a retained RCH run against the tar bytes, without a checkout or an executable."""
    import landing_gate as gate

    files, source = sdk_sources(archive)
    log, ended = observed.get("rch_log"), observed.get("offload")
    if not isinstance(log, str) or not isinstance(ended, dict) or ended.get("end") != "completed":
        raise ValueError("unconfirmed SDK worker completion")
    gate.check_end(ended, 0, log)
    if gate.COMMAND_FAILED.search(log):
        raise ValueError("SDK build failed")
    if gate.RCH_UNCONFIRMED.search(log) or not gate.verify_source(log, SDK_RUN, files):
        raise ValueError("unconfirmed SDK worker sources")
    marker = "[RCH] source content receipt: "
    receipt_lines = [line[len(marker):] for line in log.splitlines() if line.startswith(marker)]
    if len(receipt_lines) != 1:
        raise ValueError("missing or duplicate SDK source content receipt")
    receipt = gate.decode(receipt_lines[0])
    if (
        not isinstance(receipt, dict)
        or not isinstance(receipt.get("roots"), list)
        or not receipt["roots"]
        or not isinstance(receipt["roots"][0], dict)
        or type(receipt.get("worker_id")) is not str
        or type(receipt.get("build_id")) is not int
        or type(receipt.get("receipt_root")) is not str
    ):
        raise ValueError("malformed SDK source content receipt")
    remote = receipt["roots"][0].get("remote_root")
    if not isinstance(remote, str) or not Path(remote).is_absolute() or ".." in Path(remote).parts:
        raise ValueError("missing SDK worker root")
    # Source paths are Cargo's observations on the original worker. Never
    # resolve them against the replay machine or follow them to run a binary.
    expected = {"fos_seam": "crates/lab/fos-seam", "fos_seam_hosted": "crates/lab/fos-seam-hosted",
                "fos-sdk-sample": "sdk/sample"}
    finished = False
    for line in log.splitlines():
        if line.startswith("fos-sdk-sample") and not finished:
            raise ValueError("sample output before build completion")
        if not (line.startswith("{") and '"reason"' in line):
            continue
        event = gate.decode(line)
        if not isinstance(event, dict) or "reason" not in event:
            continue
        if event["reason"] == "build-finished":
            if finished or expected or event.get("success") is not True:
                raise ValueError("missing or failed SDK build")
            finished = True
        elif event["reason"] == "compiler-artifact":
            target = event.get("target")
            if not isinstance(target, dict) or type(target.get("name")) is not str:
                raise ValueError("malformed SDK compiler-artifact target")
            name = target["name"]
            folder = expected.pop(name, None)
            if folder is None or event.get("fresh") is not False:
                raise ValueError("stale or substituted SDK artifact")
            binary = name == "fos-sdk-sample"
            manifest_path = folder + "/Cargo.toml"
            src = folder + ("/src/main.rs" if binary else "/src/lib.rs")
            if (manifest_path not in files or src not in files
                    or event.get("manifest_path") != str(Path(remote) / manifest_path)
                    or target.get("src_path") != str(Path(remote) / src)
                    or target.get("kind") != ["bin" if binary else "lib"]):
                raise ValueError("SDK artifact was not built from the extracted sources")
            exe = event.get("executable")
            if binary:
                if not isinstance(exe, str):
                    raise ValueError("unexpected SDK executable")
                exe_p = Path(exe)
                if (
                    not exe_p.is_absolute()
                    or ".." in exe_p.parts
                    or not exe_p.is_relative_to(Path(remote))
                    or exe_p.name != name
                ):
                    raise ValueError("unexpected SDK executable")
            elif exe is not None:
                raise ValueError("unexpected SDK executable")
        elif event["reason"] != "compiler-message":
            raise ValueError("unexpected SDK build event")
        else:
            msg = event.get("message")
            if not isinstance(msg, dict) or type(msg.get("level")) is not str or msg["level"] == "error":
                raise ValueError("unexpected SDK build event")
    if not finished:
        raise ValueError("incomplete SDK build")
    lines = [line for line in log.splitlines() if line.startswith("fos-sdk-sample")]
    match = re.fullmatch(r"fos-sdk-sample ok t0=(\d+) t1=(\d+) entropy_nonzero=(?:true|false) cancelled=true",
                         lines[0]) if len(lines) == 1 else None
    if not match or int(match[2]) < int(match[1]):
        raise ValueError("sample did not observe a monotonic Hosted clock, entropy read and cancelled request")
    return {**source, "worker": receipt["worker_id"], "build": receipt["build_id"], "receipt": receipt["receipt_root"],
            "archive_sha256": sha256_file(archive), "observation": lines[0], "embedding": "Hosted"}


def _validate_sdk_tar(path: Path) -> tuple[bool, dict[str, Any], str]:
    """Independently verify a POSIX tar archive for `fos-sdk.tar` with safe paths and SDK entries."""
    raw = path.read_bytes()
    if raw.startswith(FIXTURE_TEXT_PREFIX):
        return False, {}, "fos-sdk.tar: text fixture payload rejected in candidate mode"
    try:
        with tarfile.open(path, "r:") as tf:
            members = tf.getmembers()
    except (OSError, tarfile.TarError) as exc:
        return False, {}, f"fos-sdk.tar: unreadable tar archive ({exc})"
    if not members:
        return False, {}, "fos-sdk.tar: archive is empty"
    names: set[str] = set()
    seen_all: set[str] = set()
    for m in members:
        if not (m.isfile() or m.isdir()):
            return False, {}, f"fos-sdk.tar: forbidden link or special entry {m.name!r}"
        raw_name = m.name
        if not raw_name or raw_name.startswith("/") or "\\" in raw_name or "\x00" in raw_name:
            return False, {}, f"fos-sdk.tar: unsafe path traversal entry {raw_name!r}"
        check_name = raw_name[:-1] if m.isdir() and raw_name.endswith("/") else raw_name
        raw_segs = check_name.split("/")
        if not raw_segs or any(seg in ("", ".", "..") for seg in raw_segs):
            return False, {}, f"fos-sdk.tar: unsafe path traversal entry {raw_name!r}"
        norm = "/".join(raw_segs)
        if norm in seen_all:
            return False, {}, f"fos-sdk.tar: duplicate entry {raw_name!r}"
        seen_all.add(norm)
        if m.isfile():
            names.add(norm)
    has_manifest = any(n in ("sdk-manifest.json", "Cargo.toml") or n.endswith("/Cargo.toml") for n in names)
    has_payload = any(
        n.startswith(("crates/", "include/", "sdk/", "src/")) and not n.endswith("/")
        for n in names
    )
    if not has_manifest or not has_payload:
        return False, {}, "fos-sdk.tar: missing expected SDK entry points (manifest/Cargo.toml and sdk payload files)"
    return True, {
        "format": "posix-tar",
        "target": "sdk-portable",
        "entry_point": "tar:sdk-manifest",
        "size_bytes": len(raw),
        "member_count": len(members),
    }, "ok"


def validate_candidate_artifact(
    name: str,
    path: Path,
    *,
    fos_image_bin: Path | None = None,
) -> tuple[bool, dict[str, Any], str]:
    """Validate type, target, size, permissions, and entry points for one §32.9 candidate payload."""
    if path.is_symlink():
        return False, {}, f"{name}: symlink artifact not permitted"
    if not path.is_file():
        return False, {}, f"{name}: artifact file missing"
    if name in ("guest-x86_64.img", "guest-aarch64.img"):
        ok, meta, err = _validate_gpt_image(path, name)
        if not ok:
            return False, {}, err
        if fos_image_bin is not None:
            arch = "x86_64" if name == "guest-x86_64.img" else "aarch64"
            proc = subprocess.run(
                [str(fos_image_bin), "verify", "--image", str(path), "--arch", arch],
                capture_output=True, text=True, check=False, timeout=30,
            )
            if proc.returncode != 0:
                return False, {}, f"{name}: fos-image verify failed: {proc.stderr.strip()}"
        return True, meta, "ok"
    if name == "installer.img":
        return _validate_gpt_image(path, "installer.img")
    if name == "hosted-plane-linux":
        return _validate_linux_elf(path)
    if name == "hosted-plane-macos":
        return _validate_macos_macho(path)
    if name == "fos-sdk.tar":
        return _validate_sdk_tar(path)
    return False, {}, f"unexpected artifact name {name!r}"


def validate_candidate_ledgers(
    ledger_paths: dict[str, Path],
    expected_source_tree: str,
) -> tuple[bool, dict[str, str], str]:
    """Verify non-placeholder ledgers: constellation.lock, Cargo.lock, unsafe_ledger, unsafe-crates, measured c_census."""
    required = ("constellation.lock", "Cargo.lock", "unsafe_ledger.toml", "unsafe-crates.toml", "c_census.toml")
    digests: dict[str, str] = {}
    for name in required:
        p = ledger_paths.get(name)
        if p is None or p.is_symlink() or not p.is_file():
            return False, {}, f"missing or symlink required ledger {name}"
        raw = p.read_bytes()
        if not raw.strip():
            return False, {}, f"empty ledger {name}"
        digests[name] = sha256_bytes(raw)

    try:
        unsafe_doc = tomllib.loads(ledger_paths["unsafe_ledger.toml"].read_text(encoding="utf-8"))
        crates_doc = tomllib.loads(ledger_paths["unsafe-crates.toml"].read_text(encoding="utf-8"))
        cargo_doc = tomllib.loads(ledger_paths["Cargo.lock"].read_text(encoding="utf-8"))
        census_text = ledger_paths["c_census.toml"].read_text(encoding="utf-8")
        census_doc = tomllib.loads(census_text)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return False, {}, f"malformed ledger TOML: {exc}"

    if not isinstance(unsafe_doc.get("sites"), list) or not unsafe_doc["sites"]:
        return False, {}, "unsafe_ledger.toml lacks recorded [[sites]] entries (placeholder rejected)"
    if not isinstance(crates_doc.get("crates"), list) or not crates_doc["crates"]:
        return False, {}, "unsafe-crates.toml lacks admitted [[crates]] allowlist entries"
    if not isinstance(cargo_doc.get("package"), list) or not cargo_doc["package"]:
        return False, {}, "Cargo.lock lacks [[package]] dependency closure entries"
    if FIXTURE_C_CENSUS_MARKER in census_text:
        return False, {}, "c_census.toml is a fixture placeholder, not a measured C census"
    if census_doc.get("measured") is not True or census_doc.get("source_tree") != expected_source_tree:
        return False, {}, "c_census.toml must declare measured=true bound to the exact source_tree"
    if not isinstance(census_doc.get("linked_c_units"), list):
        return False, {}, "c_census.toml must include linked_c_units list"
    return True, digests, "ok"


def _same_json(left: Any, right: Any) -> bool:
    # In particular an exit status of false is not an integer zero.
    try:
        return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        return False


def _valid_toolchain(value: Any) -> bool:
    return isinstance(value, dict) and all(
        isinstance(value.get(k), str) and value[k].strip() for k in ("host", "rustc")
    )


def _valid_configuration(targets: Any, features: Any) -> bool:
    return bool(targets) and all(
        isinstance(items, list) and all(isinstance(x, str) and x.strip() for x in items)
        and len(items) == len(set(items)) for items in (targets, features)
    )


def _inspection_rows(
    tool: str,
    boundary: str,
    signed: bool,
    *,
    compiler_settings_ok: bool = True,
) -> list[dict[str, str]]:
    return [
        {"criterion": "provenance:dsr_only_no_github_actions", "verdict": "passed", "decision": tool},
        {
            "criterion": "compiler_settings:observed_from_release_record",
            "verdict": "passed" if compiler_settings_ok else "failed",
            "decision": "from_release_record" if compiler_settings_ok else "non_compliant",
        },
        {"criterion": "ledgers:non_placeholder_and_measured_c_census", "verdict": "passed", "decision": "verified"},
        {"criterion": "signing:authorized_release_boundary", "verdict": "passed" if signed else "did not run", "decision": boundary},
        {"criterion": "reproducibility:double_build_g3", "verdict": "did not run", "decision": "independent_g3_obligation"},
        {"criterion": "hardware:bare_metal_qualification", "verdict": "did not run", "decision": "independent_hardware_obligation"},
        {"criterion": "release:production_publication", "verdict": "did not run", "decision": "local_nonpublishing_mode"},
    ]


def _is_valid_dsr_invocation(inv: Any) -> tuple[bool, str]:
    if not isinstance(inv, dict):
        return False, "dsr_invocation must be an object"
    tool = inv.get("tool")
    if not is_allowed_dsr_provenance(tool):
        return False, f"forbidden or invalid dsr_invocation.tool={tool!r}"
    cmd = inv.get("command")
    if not isinstance(cmd, str) or not cmd.strip() or any(t in cmd.lower() for t in FORBIDDEN_PROVENANCE_TOKENS):
        return False, "invalid or forbidden dsr_invocation.command"
    if inv.get("mode") != "local-nonpublishing":
        return False, f"expected dsr_invocation.mode='local-nonpublishing', got {inv.get('mode')!r}"
    if (
        inv.get("no_github_actions") is not True
        or inv.get("public_publish") is not False
        or inv.get("external_upload") is not False
        or inv.get("device_writes") is not False
    ):
        return False, "dsr_invocation violates nonpublishing/local/no-GHA guardrails"
    return True, "ok"


def assemble_candidate_release(
    out_dir: Path,
    *,
    build_id: str,
    source_commit: str,
    source_tree: str,
    dsr_invocation: dict[str, Any],
    toolchain: dict[str, Any],
    targets: list[str],
    features: list[str],
    artifact_inputs: dict[str, dict[str, Any]],
    ledger_paths: dict[str, Path],
    signing_boundary: str = "unavailable",
    signing_key: bytes | None = None,
    fos_image_bin: Path | None = None,
    release_records: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble an isolated REL.03 G2 local DSR candidate bundle from real built payloads (`fos-mirt9`).

    Separates payload commitment (`payload_commitment.json`) from attestation, rejects
    placeholder ledgers/fixtures/mixed builds, truthfully names unavailable producers as
    `did not run` (exit 2), and never claims `published=true`, `signed=true` without an
    authorized non-fixture signer, or `qualified_production_release=true`.
    """
    if not all(_is_nonzero_hex40(v) for v in (source_commit, source_tree)) or not _is_safe_identity_token(build_id):
        return {
            "status": "failed",
            "error_code": "InvalidSourceIdentity",
            "detail": "candidate release requires explicit non-zero 40-hex source_commit and source_tree",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    inv_ok, inv_err = _is_valid_dsr_invocation(dsr_invocation)
    if not inv_ok:
        return {
            "status": "failed",
            "error_code": "PolicyViolation",
            "detail": inv_err,
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    if not _valid_toolchain(toolchain):
        return {
            "status": "failed",
            "error_code": "InvalidToolchain",
            "detail": "toolchain must declare rustc and host",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    if not _valid_configuration(targets, features):
        return {
            "status": "failed",
            "error_code": "InvalidTargets",
            "detail": "expected distinct target triples and features",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    if signing_boundary not in ("unavailable", "authorized") or (
        signing_key is not None and (
            not isinstance(signing_key, bytes) or hmac.compare_digest(signing_key, FIXTURE_DSR_SIGNING_KEY)
        )
    ):
        return {
            "status": "failed",
            "error_code": "FixtureSignerForbiddenForCandidate",
            "detail": "fixture signing key cannot attest a G2 candidate bundle",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    if signing_boundary == "authorized" and not (isinstance(signing_key, bytes) and signing_key):
        return {
            "status": "failed",
            "error_code": "MissingAuthorizedSigningKey",
            "detail": "authorized candidate signing boundary requires a non-empty non-fixture signing key",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    ledgers_ok, ledger_digests, ledger_err = validate_candidate_ledgers(ledger_paths, source_tree)
    if not ledgers_ok:
        return {
            "status": "failed",
            "error_code": "InvalidOrPlaceholderLedger",
            "detail": ledger_err,
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    cs_valid, compiler_settings, cs_err = extract_compiler_settings_from_records(release_records)
    if not cs_valid:
        return {
            "status": "failed",
            "error_code": "MissingCompilerSettings",
            "detail": cs_err,
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    cs_ok, cs_findings = check_reproducible_compiler_settings(compiler_settings)

    if out_dir.is_symlink() or (out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir()))):
        return {
            "status": "failed",
            "error_code": "NonEmptyOutputDirectory",
            "detail": "candidate bundle must be emitted into a new isolated empty directory",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    out_dir.mkdir(parents=True, exist_ok=True)

    # Copy validated non-placeholder ledgers.
    for lname, lpath in ledger_paths.items():
        if lname in ("constellation.lock", "Cargo.lock", "unsafe_ledger.toml", "unsafe-crates.toml", "c_census.toml"):
            (out_dir / lname).write_bytes(lpath.read_bytes())

    if not isinstance(artifact_inputs, dict):
        return {
            "status": "failed",
            "error_code": "MalformedArtifactInputs",
            "detail": "artifact_inputs must be a dict",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    extra_inputs = sorted(set(artifact_inputs.keys()) - set(REQUIRED_ARTIFACTS))
    failures: list[dict[str, str]] = []
    unrun_producers: list[str] = []
    if extra_inputs:
        failures.append({"artifact": ",".join(extra_inputs), "error_code": "UnexpectedArtifactEntry", "detail": f"unexpected inputs: {extra_inputs}"})

    committed_artifacts: dict[str, dict[str, Any]] = {}
    seen_digests: dict[str, str] = {}
    seen_inodes: dict[tuple[int, int], str] = {}

    for name in REQUIRED_ARTIFACTS:
        spec = artifact_inputs.get(name)
        if spec is None:
            unrun_producers.append(name)
            continue
        if not isinstance(spec, dict):
            failures.append({"artifact": name, "error_code": "MalformedArtifactInputs", "detail": f"{name} spec must be an object"})
            continue
        if spec.get("available") is False:
            unrun_producers.append(name)
            continue
        src_path = Path(spec["path"]) if spec.get("path") else None
        p_commit = spec.get("source_commit")
        p_tree = spec.get("source_tree")
        p_receipt = spec.get("producer_receipt_sha256")
        if p_commit != source_commit or p_tree != source_tree:
            failures.append({"artifact": name, "error_code": "MixedBuildSourceMismatch", "detail": f"{name} source {p_commit}/{p_tree} != {source_commit}/{source_tree}"})
            continue
        if not isinstance(p_receipt, str) or not HEX64_RE.fullmatch(p_receipt):
            failures.append({"artifact": name, "error_code": "MissingProducerReceipt", "detail": f"{name} missing 64-hex producer_receipt_sha256"})
            continue
        if src_path is None:
            unrun_producers.append(name)
            continue
        if src_path.is_symlink():
            failures.append({"artifact": name, "error_code": "SymlinkNotPermitted", "detail": f"{name} source path is a symlink"})
            continue
        if not src_path.is_file():
            unrun_producers.append(name)
            continue
        st = src_path.stat()
        inode_key = (st.st_dev, st.st_ino)
        if inode_key in seen_inodes:
            failures.append({"artifact": name, "error_code": "DuplicateOrLinkedArtifact", "detail": f"{name} shares inode with {seen_inodes[inode_key]}"})
            continue
        seen_inodes[inode_key] = name

        ok, meta, err = validate_candidate_artifact(name, src_path, fos_image_bin=fos_image_bin)
        if not ok:
            failures.append({"artifact": name, "error_code": "InvalidArtifactFormat", "detail": err})
            continue

        digest = sha256_file(src_path)
        if digest in seen_digests:
            failures.append({"artifact": name, "error_code": "DuplicateArtifactDigest", "detail": f"{name} duplicates bytes of {seen_digests[digest]}"})
            continue
        seen_digests[digest] = name

        dest = out_dir / name
        dest.write_bytes(src_path.read_bytes())
        os.chmod(dest, stat.S_IMODE(st.st_mode))
        (out_dir / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")
        committed_artifacts[name] = {
            "sha256": digest,
            "producer_receipt_sha256": p_receipt,
            "source_commit": p_commit,
            "source_tree": p_tree,
            **meta,
        }

    if not cs_ok:
        for finding in cs_findings:
            failures.append({
                "artifact": finding["role"],
                "error_code": "CompilerSettingsNonCompliant",
                "detail": (
                    f"{finding['role']} {finding['field']} observed={finding['observed']!r} "
                    f"(expected {finding['expected']})"
                ),
            })

    # Three-state qualification table (§31.8): independent failures dominate incomplete observations!
    qual_rows: list[dict[str, Any]] = []
    failed_by_name = {f["artifact"]: f for f in failures}
    for name in REQUIRED_ARTIFACTS:
        if name in committed_artifacts:
            qual_rows.append({"criterion": f"artifact:{name}", "verdict": "passed", "sha256": committed_artifacts[name]["sha256"], "decision": "format_checked"})
        elif name in failed_by_name:
            qual_rows.append({"criterion": f"artifact:{name}", "verdict": "failed", "sha256": None, "decision": failed_by_name[name]["error_code"]})
        else:
            qual_rows.append({"criterion": f"artifact:{name}", "verdict": "did not run", "sha256": None, "decision": "unavailable_producer"})

    signed = bool(signing_boundary == "authorized" and signing_key and not failures and not unrun_producers)
    qual_rows.extend(_inspection_rows(dsr_invocation["tool"], signing_boundary, signed, compiler_settings_ok=cs_ok))
    qual_doc = {
        "schema": CANDIDATE_SCHEMA,
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "missing_artifacts": sorted(set(unrun_producers) | set(f["artifact"] for f in failures if f["artifact"] in REQUIRED_ARTIFACTS and f["artifact"] not in committed_artifacts)),
        "unrun_producers": sorted(unrun_producers),
        "failed_checks": failures,
        "rows": qual_rows,
    }
    qual_bytes = (json.dumps(qual_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "qualification_table.json").write_bytes(qual_bytes)

    # Detached payload commitment (STRICTLY separate from attestation/signatures!).
    commitment_doc = {
        "schema": CANDIDATE_SCHEMA,
        "kind": "payload_commitment",
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "dsr_invocation": dsr_invocation,
        "toolchain": toolchain,
        "targets": sorted(targets),
        "features": sorted(features),
        "compiler_settings": compiler_settings,
        "ledgers": ledger_digests,
        "artifacts": committed_artifacts,
    }
    commitment_bytes = (json.dumps(commitment_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "payload_commitment.json").write_bytes(commitment_bytes)
    payload_commitment_sha256 = sha256_bytes(commitment_bytes)

    # Detached Build Witness Merkle DAG (commits source, DSR invocation, toolchain, observed compiler settings, ledgers, commitment, payloads).
    dag_leaves: list[tuple[str, str]] = [
        ("source_commit", sha256_bytes(source_commit.encode("utf-8"))),
        ("source_tree", sha256_bytes(source_tree.encode("utf-8"))),
        ("dsr_invocation", sha256_bytes(json.dumps(dsr_invocation, sort_keys=True, separators=(",", ":")).encode("utf-8"))),
        ("toolchain", sha256_bytes(json.dumps(toolchain, sort_keys=True, separators=(",", ":")).encode("utf-8"))),
        ("targets", sha256_bytes(json.dumps(sorted(targets), separators=(",", ":")).encode("utf-8"))),
        ("features", sha256_bytes(json.dumps(sorted(features), separators=(",", ":")).encode("utf-8"))),
        ("compiler_settings", _digest_record(compiler_settings)),
        ("qualification_table.json", sha256_bytes(qual_bytes)),
        ("payload_commitment.json", payload_commitment_sha256),
    ]
    for lname, ldig in sorted(ledger_digests.items()):
        dag_leaves.append((f"ledger:{lname}", ldig))
    for aname, ainfo in sorted(committed_artifacts.items()):
        dag_leaves.append((f"artifact:{aname}", ainfo["sha256"]))
    build_witness_root = compute_merkle_root(dag_leaves)
    candidate_digest = sha256_bytes(
        f"FOS-G2-CANDIDATE-V2:{build_id}:{source_commit}:{source_tree}:{build_witness_root}".encode("utf-8")
    )

    build_witness = {
        "schema": CANDIDATE_SCHEMA,
        "provenance_tool": dsr_invocation["tool"],
        "dsr_invocation": dsr_invocation,
        "compiler_settings": compiler_settings,
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "toolchain": toolchain,
        "targets": sorted(targets),
        "features": sorted(features),
        "payload_commitment_sha256": payload_commitment_sha256,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "leaves": [{"label": k, "sha256": v} for k, v in sorted(dag_leaves)],
    }
    (out_dir / "build_witness.json").write_text(json.dumps(build_witness, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Separate attestation file (unsigned when authorized signing boundary is unavailable).
    artifact_sigs: dict[str, str] = {}
    if signed and signing_key is not None:
        for name, ainfo in sorted(committed_artifacts.items()):
            sig = sign_artifact_record(
                signing_key,
                build_id=build_id,
                candidate_digest=candidate_digest,
                artifact_name=name,
                artifact_sha256=ainfo["sha256"],
                build_witness_root=build_witness_root,
            )
            artifact_sigs[name] = sig
            (out_dir / f"{name}.sig.json").write_text(
                json.dumps({
                    "schema": CANDIDATE_SCHEMA,
                    "build_id": build_id,
                    "candidate_digest": candidate_digest,
                    "artifact": name,
                    "sha256": ainfo["sha256"],
                    "build_witness_root": build_witness_root,
                    "signature": sig,
                }, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

    attestation_doc = {
        "schema": CANDIDATE_SCHEMA,
        "signing_boundary": signing_boundary,
        "signed": signed,
        "signing_status": "passed" if signed else "did not run",
        "payload_commitment_sha256": payload_commitment_sha256,
        "build_witness_root": build_witness_root,
        "candidate_digest": candidate_digest,
        "artifact_signatures": artifact_sigs,
        "envelope_signature": (
            sign_bundle_envelope(signing_key, {
                "build_id": build_id,
                "candidate_digest": candidate_digest,
                "payload_commitment_sha256": payload_commitment_sha256,
                "build_witness_root": build_witness_root,
            }) if signed and signing_key is not None else None
        ),
    }
    (out_dir / "attestation.json").write_text(json.dumps(attestation_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Overall status: independent failures ALWAYS dominate incomplete/unrun producers!
    if failures:
        status = "failed"
    elif unrun_producers:
        status = "did-not-run"
    else:
        status = "passed"

    summary = {
        "schema": CANDIDATE_SCHEMA,
        "status": status,
        "local": True,
        "signed": signed,
        "signing_status": "passed" if signed else "did not run",
        "published": False,
        "qualified_g2": False,
        "evidence_class": "artifact-integrity",
        "qualified_g3_reproducible": False,
        "qualified_production_release": False,
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "payload_commitment_sha256": payload_commitment_sha256,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "compiler_settings": compiler_settings,
        "compiler_settings_findings": cs_findings,
        "verified_artifacts": sorted(committed_artifacts.keys()),
        "unrun_producers": sorted(unrun_producers),
        "failures": failures,
        "embedding": "Hosted",
    }
    (out_dir / "candidate_manifest.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def verify_candidate_release(
    bundle_dir: Path,
    *,
    signing_key: bytes | None = None,
    fos_image_bin: Path | None = None,
    release_records: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Independently verify a G2 candidate bundle (`fos-mirt9`): formats, targets, permissions,
    ledgers, observed compiler settings from 2a release records, commitment/attestation
    separation, Merkle DAG, and unexpected files."""
    compared_with_records = False

    def fail(
        code: str,
        detail: str,
        stage: str,
        *,
        compiler_settings: dict[str, Any] | None = None,
        findings: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        compared = "release_record" if compared_with_records else "nothing"
        out: dict[str, Any] = {
            "status": "failed",
            "error_code": code,
            "stage": stage,
            "detail": detail,
            "reason": f"{detail} (compiler_settings compared with {compared})",
            "compiler_settings_compared_with": compared,
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
        if compiler_settings is not None:
            out["compiler_settings"] = compiler_settings
        if findings is not None:
            out["compiler_settings_findings"] = findings
        return out

    if bundle_dir.is_symlink():
        return fail("SymlinkNotPermitted", "candidate directory is a symlink", "preflight")
    if not bundle_dir.is_dir():
        return {
            "status": "did-not-run",
            "error_code": "MissingBundleDir",
            "stage": "preflight",
            "detail": f"missing {bundle_dir}",
            "reason": f"missing {bundle_dir} (compiler_settings compared with nothing)",
            "compiler_settings_compared_with": "nothing",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    if (bundle_dir / ".assembling.in_progress").exists() or (bundle_dir / ".assembling.in_progress").is_symlink():
        return fail(
            "InterruptedCandidateAssembly",
            "partial candidate assembly marker .assembling.in_progress present; candidate isolated",
            "preflight",
        )
    manifest_path = bundle_dir / "candidate_manifest.json"
    if manifest_path.is_symlink():
        return fail("SymlinkNotPermitted", f"symlink candidate manifest not permitted: {manifest_path}", "manifest")
    if not manifest_path.is_file():
        return {
            "status": "did-not-run",
            "error_code": "MissingCandidateManifest",
            "stage": "preflight",
            "detail": f"missing {manifest_path}",
            "reason": f"missing {manifest_path} (compiler_settings compared with nothing)",
            "compiler_settings_compared_with": "nothing",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    c_doc, c_err = _load_json_object(manifest_path)
    if c_doc is None:
        return fail("MalformedCandidateManifest", c_err or "invalid json", "manifest")
    if type(c_doc.get("schema")) is not int or c_doc["schema"] != CANDIDATE_SCHEMA:
        return fail("MalformedCandidateManifest", f"unexpected schema {c_doc.get('schema')!r}", "manifest")
    if any(c_doc.get(k) is not False for k in (
        "published", "qualified_production_release", "qualified_g2", "qualified_g3_reproducible",
    )):
        return fail("DishonestReleaseClaim", "assembly cannot qualify or publish a release", "manifest")

    # Reject any unexpected extra files in the bundle directory!
    allowed_names = (
        set(REQUIRED_ARTIFACTS)
        | {f"{a}.sha256" for a in REQUIRED_ARTIFACTS}
        | {f"{a}.sig.json" for a in REQUIRED_ARTIFACTS}
        | set(CANDIDATE_EVIDENCE_FILES)
        | {"attestation.json", "candidate_manifest.json"}
    )
    actual_entries = {p.name for p in bundle_dir.iterdir()}
    unexpected_files = sorted(actual_entries - allowed_names)
    if unexpected_files:
        return fail("UnexpectedBundleFiles", f"unexpected files in candidate bundle: {unexpected_files}", "bundle")

    for ev in (*CANDIDATE_EVIDENCE_FILES, "attestation.json"):
        ep = bundle_dir / ev
        if ep.is_symlink():
            return fail("SymlinkNotPermitted", f"symlink evidence file {ev}", "evidence")
        if not ep.is_file():
            return fail("MissingEvidenceFile", f"missing required candidate evidence file {ev}", "evidence")

    pc_doc, pc_err = _load_json_object(bundle_dir / "payload_commitment.json")
    bw_doc, bw_err = _load_json_object(bundle_dir / "build_witness.json")
    att_doc, att_err = _load_json_object(bundle_dir / "attestation.json")
    qual_doc, q_err = _load_json_object(bundle_dir / "qualification_table.json")
    if not pc_doc or not bw_doc or not att_doc or not qual_doc:
        return fail("MalformedEvidence", pc_err or bw_err or att_err or q_err or "invalid json", "evidence")

    # Payload commitment MUST remain strictly separate from attestation/signatures!
    for forbidden_key in ("signature", "signatures", "artifact_signatures", "envelope_signature"):
        if forbidden_key in pc_doc:
            return fail("CommitmentAttestationConflation", f"payload_commitment.json contains attestation key {forbidden_key!r}", "commitment")

    source_commit = pc_doc.get("source_commit", "")
    source_tree = pc_doc.get("source_tree", "")
    build_id = pc_doc.get("build_id", "")
    if not all(_is_nonzero_hex40(v) for v in (source_commit, source_tree)) or not _is_safe_identity_token(build_id):
        return fail("InvalidSourceIdentity", "invalid source_commit/source_tree/build_id", "commitment")
    if not _valid_toolchain(pc_doc.get("toolchain")) or not _valid_configuration(pc_doc.get("targets"), pc_doc.get("features")):
        return fail("InvalidConfiguration", "invalid tools, features or targets", "commitment")
    if pc_doc.get("kind") != "payload_commitment" or any(
        type(d.get("schema")) is not int or d["schema"] != CANDIDATE_SCHEMA
        for d in (pc_doc, bw_doc, qual_doc, att_doc, c_doc)
    ):
        return fail("InvalidEvidenceSchema", "candidate evidence schema mismatch", "evidence")

    inv_ok, inv_err = _is_valid_dsr_invocation(pc_doc.get("dsr_invocation"))
    if not inv_ok:
        return fail("PolicyViolation", inv_err, "provenance")
    if bw_doc.get("provenance_tool") != pc_doc["dsr_invocation"]["tool"] or any(
        not _same_json(bw_doc.get(k), pc_doc[k])
        for k in ("dsr_invocation", "toolchain", "targets", "features", "source_commit", "source_tree", "build_id")
    ):
        return fail("BuildWitnessMismatch", "witness differs from committed build inputs", "witness")

    ledgers_ok, ledger_digests, ledger_err = validate_candidate_ledgers(
        {k: bundle_dir / k for k in ("constellation.lock", "Cargo.lock", "unsafe_ledger.toml", "unsafe-crates.toml", "c_census.toml")},
        source_tree,
    )
    if not ledgers_ok:
        return fail("InvalidOrPlaceholderLedger", ledger_err, "ledgers")
    if pc_doc.get("ledgers") != ledger_digests:
        return fail("LedgerDigestMismatch", "payload_commitment ledgers disagree with disk bytes", "ledgers")

    # Verify every present artifact on disk for format, target, size, permissions, uniqueness, and digest.
    committed = pc_doc.get("artifacts")
    if not isinstance(committed, dict) or set(committed).difference(REQUIRED_ARTIFACTS):
        return fail("MalformedCommitment", "expected only known artifact roles", "commitment")
    seen_digests: dict[str, str] = {}
    unrun_producers: list[str] = []
    for name in REQUIRED_ARTIFACTS:
        ap = bundle_dir / name
        if name not in committed:
            if ap.exists() or ap.is_symlink():
                return fail("UncommittedArtifactOnDisk", f"{name} exists on disk without commitment entry", "artifacts")
            unrun_producers.append(name)
            continue
        ok, meta, err = validate_candidate_artifact(name, ap, fos_image_bin=fos_image_bin)
        if not ok:
            return fail("InvalidArtifactFormat", err, "artifacts")
        actual_sha = sha256_file(ap)
        if actual_sha in seen_digests:
            return fail("DuplicateArtifactDigest", f"{name} duplicates bytes of {seen_digests[actual_sha]}", "artifacts")
        seen_digests[actual_sha] = name
        cinfo = committed[name]
        if not isinstance(cinfo, dict) or not _const_eq(cinfo.get("sha256"), actual_sha):
            return fail("ArtifactDigestMismatch", f"{name} digest disagrees with payload_commitment", "artifacts")
        if cinfo.get("source_commit") != source_commit or cinfo.get("source_tree") != source_tree:
            return fail("MixedBuildSourceMismatch", f"{name} source identity disagrees with bundle", "artifacts")
        if not all(_same_json(cinfo.get(k), v) for k, v in meta.items()):
            return fail("ArtifactMetadataMismatch", f"{name} metadata disagrees with inspected binary", "artifacts")
        producer_ref = cinfo.get("producer_receipt_sha256")
        if not isinstance(producer_ref, str) or not HEX64_RE.fullmatch(producer_ref):
            return fail("MissingProducerReceipt", f"{name} lacks a producer reference", "artifacts")
        sha_path = bundle_dir / f"{name}.sha256"
        if sha_path.is_symlink() or not sha_path.is_file():
            return fail("MissingSidecar", f"missing {name}.sha256", "sidecar")
        if sha_path.read_bytes() != f"{actual_sha}  {name}\n".encode():
            return fail("ChecksumMismatch", f"{name}.sha256 mismatch", "checksum")

    # Verify Build Witness Merkle DAG, observed compiler_settings, leaves, and ensure attestation never leaks.
    try:
        pc_text = (bundle_dir / "payload_commitment.json").read_text(encoding="utf-8")
        bw_text = (bundle_dir / "build_witness.json").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return fail("MalformedEvidence", f"unreadable witness or commitment: {exc}", "witness")
    env_sig_val = att_doc.get("envelope_signature")
    if isinstance(env_sig_val, str) and env_sig_val and (env_sig_val in pc_text or env_sig_val in bw_text):
        return fail("SelfReferentialBuildWitness", "attestation signature leaked into payload_commitment or build_witness", "witness")
    if "env" in bw_doc:
        return fail(
            "ConstantBuildWitnessEnvRejected",
            "build_witness.json carries legacy hardcoded 'env' instead of observed compiler_settings",
            "witness",
        )
    pc_cs_ok, pc_cs, pc_cs_err = validate_observed_compiler_settings_map(pc_doc.get("compiler_settings"))
    if not pc_cs_ok:
        return fail("MissingCompilerSettings", f"payload_commitment: {pc_cs_err}", "commitment")
    bw_cs_ok, bw_cs, bw_cs_err = validate_observed_compiler_settings_map(bw_doc.get("compiler_settings"))
    if not bw_cs_ok:
        return fail("MissingCompilerSettings", f"build_witness: {bw_cs_err}", "witness", compiler_settings=pc_cs)
    if not _same_json(bw_cs, pc_cs):
        diffs = diff_compiler_settings(pc_cs, bw_cs)
        return fail(
            "CompilerSettingsMismatch",
            f"build_witness compiler_settings differs from payload_commitment: {diffs[0]}",
            "witness",
            compiler_settings=bw_cs,
            findings=diffs,
        )
    if release_records is not None:
        compared_with_records = True
        rec_ok, rec_cs, rec_err = extract_compiler_settings_from_records(release_records)
        if not rec_ok:
            return fail("MissingCompilerSettings", rec_err, "witness", compiler_settings=pc_cs)
        diffs = diff_compiler_settings(pc_cs, rec_cs)
        if diffs:
            return fail(
                "CompilerSettingsMismatch",
                f"bundle compiler_settings differs from release record: {diffs[0]}",
                "witness",
                compiler_settings=pc_cs,
                findings=diffs,
            )
    cs_ok, cs_findings = check_reproducible_compiler_settings(pc_cs)
    if not cs_ok:
        return fail(
            "CompilerSettingsNonCompliant",
            f"observed compiler_settings failed reproducibility requirements: {cs_findings[0]}",
            "witness",
            compiler_settings=pc_cs,
            findings=cs_findings,
        )
    pc_sha = sha256_file(bundle_dir / "payload_commitment.json")
    if not _const_eq(bw_doc.get("payload_commitment_sha256"), pc_sha):
        return fail("CommitmentDigestMismatch", "build_witness payload_commitment_sha256 disagrees with disk bytes", "witness")
    qual_sha = sha256_file(bundle_dir / "qualification_table.json")
    recomputed_leaves: list[tuple[str, str]] = [
        ("source_commit", sha256_bytes(source_commit.encode("utf-8"))),
        ("source_tree", sha256_bytes(source_tree.encode("utf-8"))),
        ("dsr_invocation", sha256_bytes(json.dumps(pc_doc["dsr_invocation"], sort_keys=True, separators=(",", ":")).encode("utf-8"))),
        ("toolchain", sha256_bytes(json.dumps(pc_doc["toolchain"], sort_keys=True, separators=(",", ":")).encode("utf-8"))),
        ("targets", sha256_bytes(json.dumps(sorted(pc_doc["targets"]), separators=(",", ":")).encode("utf-8"))),
        ("features", sha256_bytes(json.dumps(sorted(pc_doc["features"]), separators=(",", ":")).encode("utf-8"))),
        ("compiler_settings", _digest_record(pc_cs)),
        ("qualification_table.json", qual_sha),
        ("payload_commitment.json", pc_sha),
    ]
    for lname, ldig in sorted(ledger_digests.items()):
        recomputed_leaves.append((f"ledger:{lname}", ldig))
    for aname in sorted(committed.keys()):
        recomputed_leaves.append((f"artifact:{aname}", committed[aname]["sha256"]))
    expected_leaves = [{"label": k, "sha256": v} for k, v in sorted(recomputed_leaves)]
    if not _same_json(bw_doc.get("leaves"), expected_leaves):
        return fail("BuildWitnessLeavesMismatch", "build_witness.json leaves disagree with verified inputs", "witness")
    recomputed_root = compute_merkle_root(recomputed_leaves)
    if not _const_eq(bw_doc.get("build_witness_root"), recomputed_root):
        return fail("BuildWitnessRootMismatch", "recomputed Merkle root disagrees with build_witness.json", "witness")
    expected_cand = sha256_bytes(
        f"FOS-G2-CANDIDATE-V2:{build_id}:{source_commit}:{source_tree}:{recomputed_root}".encode("utf-8")
    )
    if not _const_eq(bw_doc.get("candidate_digest"), expected_cand):
        return fail("CandidateDigestMismatch", "recomputed candidate_digest disagrees with build_witness.json", "witness")

    # A valid signature covers the payload, not a use of it or an authorization to ship it.
    att_signed = att_doc.get("signed") is True
    boundary = att_doc.get("signing_boundary")
    if boundary not in ("authorized", "unavailable") or (att_signed and boundary != "authorized"):
        return fail("FixtureSignerForbiddenForCandidate", "invalid candidate signing boundary", "attestation")
    shared = {
        "signed": att_signed, "signing_status": "passed" if att_signed else "did not run",
        "payload_commitment_sha256": pc_sha, "build_witness_root": recomputed_root,
        "candidate_digest": expected_cand,
    }
    if any(not _same_json(doc.get(k), v) for k, v in shared.items() for doc in (c_doc, att_doc)):
        return fail("AttestationBindingMismatch", "manifest or attestation names a different candidate", "attestation")
    if not isinstance(att_doc.get("artifact_signatures"), dict) or (
        set(att_doc["artifact_signatures"]) != (set(committed) if att_signed else set())
        or (not att_signed and att_doc.get("envelope_signature") is not None)
    ):
        return fail("InvalidSignatureInventory", "signature inventory differs from attested roles", "attestation")
    for role in REQUIRED_ARTIFACTS:
        if role not in committed and f"{role}.sha256" in actual_entries:
            return fail("OrphanSidecar", role, "sidecar")
        if not att_signed and f"{role}.sig.json" in actual_entries:
            return fail("OrphanSidecar", role, "sidecar")
    if att_signed and unrun_producers:
        return fail("SignedIncompleteBundle", f"signed candidate cannot omit required producers: {unrun_producers}", "attestation")
    if signing_key is not None and not att_signed:
        return fail(
            "UnsignedBundleWithVerificationKey",
            "candidate bundle is unsigned while an explicit verification key was supplied",
            "attestation",
        )
    if att_signed:
        if (not isinstance(signing_key, bytes) or not signing_key
                or hmac.compare_digest(signing_key, FIXTURE_DSR_SIGNING_KEY)):
            return fail("SigningKeyUnavailableForSignedBundle", "signed bundle requires matching non-fixture verification key", "attestation")
        exp_env = sign_bundle_envelope(signing_key, {
            "build_id": build_id,
            "candidate_digest": expected_cand,
            "payload_commitment_sha256": pc_sha,
            "build_witness_root": recomputed_root,
        })
        if not _const_eq(att_doc.get("envelope_signature"), exp_env):
            return fail("AttestationSignatureInvalid", "attestation envelope signature mismatch", "attestation")
        for aname, ainfo in sorted(committed.items()):
            sig_path = bundle_dir / f"{aname}.sig.json"
            if sig_path.is_symlink() or not sig_path.is_file():
                return fail("MissingSidecar", f"missing {aname}.sig.json for signed bundle", "attestation")
            sdoc, serr = _load_json_object(sig_path)
            if not sdoc:
                return fail("MalformedSignature", serr or "invalid sig json", "attestation")
            exp_asig = sign_artifact_record(
                signing_key,
                build_id=build_id,
                candidate_digest=expected_cand,
                artifact_name=aname,
                artifact_sha256=ainfo["sha256"],
                build_witness_root=recomputed_root,
            )
            if not _same_json(sdoc, {
                "schema": CANDIDATE_SCHEMA, "build_id": build_id, "candidate_digest": expected_cand,
                "artifact": aname, "sha256": ainfo["sha256"], "build_witness_root": recomputed_root,
                "signature": exp_asig,
            }) or not _const_eq(att_doc["artifact_signatures"].get(aname), exp_asig):
                return fail("ArtifactSignatureInvalid", f"{aname} attestation signature mismatch", "attestation")

    status = "did-not-run" if unrun_producers else "passed"
    identity = {"build_id": build_id, "source_commit": source_commit, "source_tree": source_tree}
    manifest_fields = {
        **identity, "status": status, "verified_artifacts": sorted(committed),
        "unrun_producers": sorted(unrun_producers), "failures": [], "local": True, "embedding": "Hosted",
        "compiler_settings": pc_cs, "compiler_settings_findings": [],
    }
    if any(not _same_json(c_doc.get(k), v) for k, v in manifest_fields.items()):
        return fail("CandidateManifestMismatch", "summary differs from inspected artifacts", "manifest")
    # The original unsigned v2 package used 'verified_real_payload' for header checks.
    # Its inspection is reproducible, but the label never counts as execution.
    old_format = "evidence_class" not in c_doc and not att_signed
    if not old_format and c_doc.get("evidence_class") != "artifact-integrity":
        return fail("InvalidEvidenceClass", "expected an integrity-only summary", "manifest")
    expected_rows = [
        {"criterion": f"artifact:{name}", "verdict": "passed", "sha256": committed[name]["sha256"],
         "decision": "verified_real_payload" if old_format else "format_checked"}
        if name in committed else
        {"criterion": f"artifact:{name}", "verdict": "did not run", "sha256": None, "decision": "unavailable_producer"}
        for name in REQUIRED_ARTIFACTS
    ]
    expected_rows.extend(_inspection_rows(pc_doc["dsr_invocation"]["tool"], boundary, att_signed))
    if not _same_json(qual_doc, {
        "schema": CANDIDATE_SCHEMA, **identity, "rows": expected_rows, "failed_checks": [],
        "unrun_producers": sorted(unrun_producers), "missing_artifacts": sorted(unrun_producers),
    }):
        return fail("QualificationTableMismatch", "qualification differs from actual checks", "qualification")

    return {
        "status": status,
        "local": True,
        "signed": att_signed,
        "signing_status": "passed" if att_signed else "did not run",
        "published": False,
        "qualified_g2": False,
        "evidence_class": "artifact-integrity",
        "qualified_g3_reproducible": False,
        "qualified_production_release": False,
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "payload_commitment_sha256": pc_sha,
        "candidate_digest": expected_cand,
        "build_witness_root": recomputed_root,
        "compiler_settings": pc_cs,
        **_compiler_settings_comparison_fields(compared_with_records),
        "verified_artifacts": sorted(committed.keys()),
        "unrun_producers": sorted(unrun_producers),
        "embedding": "Hosted",
    }


CANDIDATE_CONSUMER_SPECS: dict[str, dict[str, str]] = {
    "guest-x86_64.img": {"platform": "x86_64-unknown-uefi", "consumer_kind": "qemu-boot-x86_64"},
    "guest-aarch64.img": {"platform": "aarch64-unknown-uefi", "consumer_kind": "qemu-boot-aarch64"},
    "installer.img": {"platform": "installer-isolated-image", "consumer_kind": "installer-open-isolated"},
    "hosted-plane-linux": {"platform": "x86_64-unknown-linux-gnu", "consumer_kind": "hosted-launch-linux"},
    "hosted-plane-macos": {"platform": "aarch64-apple-darwin", "consumer_kind": "hosted-launch-macos"},
    "fos-sdk.tar": {"platform": "sdk-tar-portable", "consumer_kind": "sdk-unpack-build-sample"},
}


def _digest_record(value: Any) -> str:
    return sha256_bytes(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def _require_fields(document: Any, expected: dict[str, Any]) -> None:
    if not isinstance(document, dict):
        raise ValueError("expected a JSON object")
    for field, value in expected.items():
        if field not in document or not _same_json(document[field], value):
            raise ValueError(f"mismatched {field}")


def _dsr_outputs(manifest: dict[str, Any], commitment: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Only dsr build's collected manifest identifies the final output, including any renaming."""
    command = shlex.split(commitment["dsr_invocation"]["command"])
    forbidden_long = ("--dry-run", "--allow-dirty", "--sync-only", "--diagnostic-native")
    if command[:3] != ["dsr", "build", "frankenos"] or any(
        x in forbidden_long
        or any(x.startswith(flag + "=") for flag in forbidden_long)
        or (x.startswith("-") and not x.startswith("--") and "n" in x[1:])
        for x in command[3:]
    ):
        raise ValueError("expected a clean DSR build of frankenos")
    _require_fields(manifest, {"schema_version": "1.0.0", "tool": "frankenos", "status": "success",
                               "run_id": commitment["build_id"], "build_purpose": "release"})
    _require_fields(manifest.get("source"), {"git_sha": commitment["source_commit"]})
    summary = manifest.get("summary")
    if not isinstance(summary, dict):
        raise ValueError("missing DSR summary")
    total = summary.get("total")
    if type(total) is not int or total <= 0:
        raise ValueError("empty DSR run")
    _require_fields(summary, {"success": total, "failed": 0})
    envs = manifest.get("build_environments")
    if not isinstance(envs, list) or len(envs) != total:
        raise ValueError("missing DSR build environments")
    platforms = set()
    for env in envs:
        if not isinstance(env, dict):
            raise ValueError("ambiguous or malformed DSR build environment")
        target = env.get("target")
        triple = env.get("target_triple")
        if (not isinstance(target, str) or not target or env.get("method") not in ("act", "native")
                or not isinstance(env.get("host"), str) or not env["host"].strip()
                or not isinstance(env.get("build_influence_env"), dict)
                or not all(isinstance(v, str) for v in env["build_influence_env"].values())
                or (triple is not None and (not isinstance(triple, str) or not triple))
                or (target, triple) in platforms):
            raise ValueError("ambiguous or malformed DSR build environment")
        platforms.add((target, triple))
    raw_artifacts = manifest.get("artifacts")
    if not isinstance(raw_artifacts, list):
        raise ValueError("malformed DSR artifacts list")
    outputs = {}
    for item in raw_artifacts:
        if not isinstance(item, dict):
            raise ValueError("invalid DSR artifact entry")
        name = item.get("name")
        item_target = item.get("target")
        item_triple = item.get("target_triple")
        if (not isinstance(name, str) or name in ("", ".", "..") or Path(name).name != name
                or "\\" in name or name in outputs
                or not isinstance(item_target, str) or not item_target
                or not isinstance(item_triple, str) or not item_triple):
            raise ValueError("invalid or duplicate DSR artifact")
        if sum(platform == item_target and triple in (None, item_triple)
               for platform, triple in platforms) != 1:
            raise ValueError("artifact has no unique DSR build environment")
        outputs[name] = item
    return outputs


def _producer_inputs(pc: dict[str, Any], role: str) -> str:
    # This projection is available before assembly. The qualification table
    # comes later and is bound independently in the signed execution record.
    return _digest_record({
        **{k: pc[k] for k in ("build_id", "source_commit", "source_tree", "dsr_invocation",
                               "toolchain", "targets", "features", "compiler_settings", "ledgers")},
        "role": role, **CANDIDATE_CONSUMER_SPECS[role],
    })


def _verify_producer(pc: dict[str, Any], manifest_sha: str, outputs: dict[str, Any],
                     role: str, producer: dict[str, Any]) -> None:
    info = pc["artifacts"][role]
    item = outputs[producer["output_name"]]
    _require_fields(item, {"sha256": info["sha256"], "size_bytes": info["size_bytes"]})
    _require_fields(producer, {
        "role": role, "build_id": pc["build_id"], "input_sha256": _producer_inputs(pc, role),
        "dsr_manifest_sha256": manifest_sha, "output_sha256": info["sha256"],
        "target": item["target_triple"], "exit": 0,
    })
    if item["target_triple"] not in pc["targets"]:
        raise ValueError("producer target absent from committed targets")
    if role.startswith(("guest-", "hosted-")) and item["target_triple"] != CANDIDATE_CONSUMER_SPECS[role]["platform"]:
        raise ValueError("producer target belongs to a different platform")
    if _digest_record(producer) != info["producer_receipt_sha256"]:
        raise ValueError("producer receipt digest differs from payload commitment")


def _candidate_input(path: Path) -> tuple[dict[str, Any], bytes]:
    if path.is_symlink():
        raise ValueError(f"symlink input {path.name}")
    if not path.is_file():
        raise FileNotFoundError(path.name)
    raw = path.read_bytes()
    obj, error = _load_json_object(path)
    if obj is None or path.read_bytes() != raw:
        raise ValueError(error or f"changed {path.name}")
    return obj, raw


def _producer_record(pc: dict[str, Any], role: str, output: dict[str, Any], manifest_sha: str) -> dict[str, Any]:
    return {
        "role": role, "build_id": pc["build_id"], "target": output["target_triple"], "exit": 0,
        "output_name": output["name"], "output_sha256": output["sha256"],
        "dsr_manifest_sha256": manifest_sha, "input_sha256": _producer_inputs(pc, role),
    }


def assemble_from_dsr(manifest: Path, inputs: Path, artifacts: Path, census: Path, out: Path) -> dict[str, Any]:
    """Select exact DSR outputs. Do not take ledger bytes from the shared checkout."""
    dsr, raw = _candidate_input(manifest)
    config, _ = _candidate_input(inputs)
    commit = config["source_commit"]
    if not _is_nonzero_hex40(commit):
        raise ValueError("expected a non-zero full source commit")
    tree = subprocess.check_output(["git", "rev-parse", "--verify", f"{commit}^{{tree}}"],
                                   cwd=ROOT, text=True, timeout=30).strip()
    params = dict(build_id=dsr["run_id"], source_commit=commit, source_tree=tree,
                  dsr_invocation=config["dsr_invocation"], toolchain=config["toolchain"])
    outputs = _dsr_outputs(dsr, params)
    names = config["outputs"]
    if (not isinstance(names, dict) or set(names) != set(REQUIRED_ARTIFACTS)
            or len(set(names.values())) != len(names) or artifacts.is_symlink()):
        raise ValueError("ambiguous DSR role selection")
    if any(name not in outputs for name in names.values()):
        raise FileNotFoundError("missing DSR output")
    targets = sorted({outputs[name]["target_triple"] for name in names.values()})
    if not _valid_configuration(targets, config["features"]):
        raise ValueError("invalid DSR target or feature list")
    params.update(targets=targets, features=sorted(config["features"]))
    if census.is_symlink():
        raise ValueError(f"symlink census {census.name}")
    if not census.is_file():
        raise FileNotFoundError(census.name)
    with tempfile.TemporaryDirectory(prefix="fos-dsr-ledgers-", dir=os.getenv("BIG_SCRATCH") or str(out.parent)) as stage_str:
        stage = Path(stage_str)
        paths = {"c_census.toml": census}
        for path in ("constellation.lock", "Cargo.lock", "registries/unsafe_ledger.toml", "registries/unsafe-crates.toml"):
            file = stage / Path(path).name
            data = subprocess.check_output(["git", "show", f"{tree}:{path}"], cwd=ROOT, timeout=30)
            with file.open("xb") as stream:
                stream.write(data)
            paths[file.name] = file
        valid, digests, error = validate_candidate_ledgers(paths, tree)
        if not valid:
            raise ValueError(error)
        raw_records = config.get("release_records")
        if not isinstance(raw_records, dict) or not raw_records:
            raise ValueError("MissingCompilerSettings: inputs config missing release_records")
        resolved_records: dict[str, Any] = {}
        for role, val in raw_records.items():
            if isinstance(val, str):
                p = Path(val)
                resolved_records[role] = p if p.is_absolute() else (inputs.parent / p)
            else:
                resolved_records[role] = val
        cs_valid, compiler_settings, cs_err = extract_compiler_settings_from_records(resolved_records)
        if not cs_valid:
            raise ValueError(f"MissingCompilerSettings: {cs_err}")

        files, committed = {}, {}
        subject = dict(params, compiler_settings=compiler_settings, ledgers=digests, artifacts=committed)
        for role, name in names.items():
            path = artifacts / name
            if path.is_symlink():
                raise ValueError(f"symlink artifact {role}")
            if not path.is_file():
                raise FileNotFoundError(role)
            producer = _producer_record(subject, role, outputs[name], sha256_bytes(raw))
            digest = _digest_record(producer)
            files[role] = dict(path=path, source_commit=commit, source_tree=tree, producer_receipt_sha256=digest)
            committed[role] = dict(sha256=sha256_file(path), size_bytes=path.stat().st_size, producer_receipt_sha256=digest)
            _verify_producer(subject, sha256_bytes(raw), outputs, role, producer)
        result = assemble_candidate_release(
            out, **params, artifact_inputs=files, ledger_paths=paths, release_records=resolved_records
        )
    if result["status"] == "passed":
        packed, _ = _candidate_input(out / "payload_commitment.json")
        _require_fields(packed, {**params, "compiler_settings": compiler_settings, "ledgers": digests})
        for role, info in committed.items():
            _require_fields(packed["artifacts"][role], info)
        return verify_candidate_release(out, release_records=resolved_records)
    return result


def collect_candidate(bundle: Path, manifest: Path, observations: list[Path], out: Path) -> dict[str, Any]:
    """Make a portable, unsigned record from the independent site runs. No command from a record is executed."""
    base = verify_candidate_release(bundle)
    if base["status"] != "passed":
        return base
    pc, commitment = _candidate_input(bundle / "payload_commitment.json")
    if sha256_bytes(commitment) != base["payload_commitment_sha256"]:
        raise ValueError("changed payload commitment")
    dsr, raw = _candidate_input(manifest)
    outputs = _dsr_outputs(dsr, pc)
    producers = []
    manifest_sha = sha256_bytes(raw)
    for role in REQUIRED_ARTIFACTS:
        artifact = pc["artifacts"][role]
        matching = [o for o in outputs.values() if o["sha256"] == artifact["sha256"]]
        if len(matching) != 1:
            raise ValueError(f"no unique DSR output for {role}")
        producer = _producer_record(pc, role, matching[0], manifest_sha)
        _verify_producer(pc, manifest_sha, outputs, role, producer)
        producers.append(producer)
    consumers = {}
    for path in observations:
        row, _ = _candidate_input(path)
        role = row["role"]
        if role not in REQUIRED_ARTIFACTS or role in consumers:
            raise ValueError("unknown or duplicate consumer")
        consumers[role] = row
    run = {
        "schema": "fos.rel03.g2.v1", "scope": "frankenos-local-nonpublishing",
        **{k: base[k] for k in ("build_id", "candidate_digest", "source_commit", "source_tree",
                               "payload_commitment_sha256", "build_witness_root")},
        "qualification_sha256": sha256_file(bundle / "qualification_table.json"),
        "dsr_manifest_sha256": manifest_sha, "producers": producers,
        "consumers": [consumers[r] for r in REQUIRED_ARTIFACTS if r in consumers],
    }
    out.mkdir(mode=0o700)
    with (out / "dsr-manifest.json").open("xb") as file:
        file.write(raw)
    with (out / "execution.json").open("x", encoding="utf-8") as file:
        json.dump(run, file, sort_keys=True, allow_nan=False)
    return verify_candidate_execution(bundle, out)


def guest_attempt(image: bytes) -> str:
    from test_rel01_e2e import esp_file, partition_start

    esp = image[partition_start(image, "ESP-A"):partition_start(image, "ESP-B")]
    config = esp_file(esp, (b"EFI        ", b"FOS        ", b"BOOT    CFG"))
    match = re.fullmatch(rb"attempt=([a-zA-Z0-9._-]{1,64})\nprobe_boot_info=1\n", config)
    if not match:
        raise ValueError("expected the validation-only guest configuration")
    return match[1].decode("ascii")


def _hosted_transitions(observed: dict[str, Any], identity: dict[str, Any]) -> None:
    # HST.02 emits one ordered sequence. A surviving case ID can otherwise
    # conceal a dropped step, such as the second attempt after a lost ACK.
    seq, cut = observed["applied_seq"], observed["cut_digest"]
    if type(seq) is not int or seq <= 0 or not re.fullmatch(r"blake3:[a-f0-9]{64}", cut):
        raise ValueError("missing Hosted cut")
    expected = (
        ("mcp_tools_list", r"tools=(?:[89]|[1-9][0-9]+)"),
        ("fos_mismatched_request_id", "rejected_without_satisfying_sibling"),
        ("mcp_mismatched_request_id", "rejected_without_satisfying_sibling"),
        ("register_participating_alpha", "COOPERATIVE_GATE,kernel_fencing=false"),
        ("register_observe_only_beta", "OBSERVE_ONLY"),
        ("isolated_depot_publish", r"blake3:[a-f0-9]{64}"),
        ("acquire_advisory_lease_alpha", "ok=true"),
        ("inject_lost_mail_ack", "TransportInterrupted"),
        ("lease_contention_conflict", "LEASE_CONFLICT"),
        ("mail_retry_dedup_single_delivery", "delivered_count=1,replayed=true"),
        ("interrupt_after_durable_intent", "TransportInterrupted"),
        ("refuse_blind_repeat_of_unresolved_intent", "UNRESOLVED_OP_REQUIRES_RECONCILE"),
        ("reconcile_unresolved_intent_by_op_id", "UnresolvedAfterDurableIntent,exec=0,repeated=false"),
        ("session_replay_and_redaction", r"events=(?:[4-9]|[1-9][0-9]+),redacted=true"),
        ("empty_atlas_rebuild_drill", f"seq={seq},cut={cut},matched=true"),
        ("clean_teardown_and_offline_rebuild", "sockets_clean=true,offline_cut_match=true"),
    )
    for i, ((name, pattern), step) in enumerate(zip(expected, observed["steps"], strict=True), 1):
        _require_fields(step, {**identity, "step": i, "step_name": name, "passed": True, "kernel_fencing": False})
        if not re.fullmatch(pattern, step["observed"]):
            raise ValueError(f"Hosted outcome differs at {name}")
        if name == "isolated_depot_publish" and step["observed"] != step["expected"]:
            raise ValueError("Hosted Depot digest mismatch")


def _check_use(role: str, candidate: Path, row: dict[str, Any], base: dict[str, Any]) -> None:
    """Re-evaluate the actual consumer output. Never launch a program during replay."""
    path = candidate / role
    sha = sha256_file(path)
    after = sha
    if role.startswith("guest-"):
        from test_frm02_e2e import written_image

        # REL.01 requires exactly the probe sector, with its ESP fingerprint,
        # on the disposable disk. A pristine post-boot disk also fails.
        after = sha256_bytes(written_image(path.read_bytes()))
        if after == sha:
            raise ValueError("missing or prepopulated guest probe sector")
    spec = CANDIDATE_CONSUMER_SPECS[role]
    _require_fields(row, {
        **spec, "role": role, "input": role, "before_sha256": sha, "after_sha256": after, "exit": 0,
        "build_id": base["build_id"], "candidate_digest": base["candidate_digest"],
        "source_commit": base["source_commit"], "source_tree": base["source_tree"],
    })
    if not isinstance(row.get("executor_sha256"), str) or not HEX64_RE.fullmatch(row["executor_sha256"]):
        raise ValueError("missing consumer identity")
    if row["executor_sha256"] == "0" * 64:
        raise ValueError("placeholder consumer identity")
    observed = row["observation"]
    if role.startswith("guest-"):
        import frame_evidence as frame

        arch = spec["platform"].split("-")[0]
        machine, cpu = frame.REL_PROFILE[arch]
        attempt = guest_attempt((candidate / role).read_bytes())
        _require_fields(observed, {"attempt": attempt, "machine": machine, "cpu": cpu, "slot_lines": [
            f"FOS_SLOT:verified arch={arch} attempt={attempt} slot=1 generation=1 bootfs=1 file=1 "
            "authority=validate init=withheld ok",
        ]})
        if not _is_nonzero_hex64(observed.get("firmware_sha256")):
            raise ValueError("missing guest firmware digest")
        frame.marker_stream(observed["markers"], arch, machine, cpu, attempt, None, 128)
    elif role == "installer.img":
        from test_rel01_e2e import cold_partition_start

        image = (candidate / role).read_bytes()
        offset = cold_partition_start(image) + 8192
        sector = image[offset:offset + 512]
        if len(sector) != 512 or sector[:8] != b"FOSJRNL1" or int.from_bytes(sector[8:16], "little") != 1:
            raise ValueError("invalid initial installer sector")
        _require_fields(observed["verify"], {
            "command": "verify", "status": "passed", "arch": "x86_64", "payload_sha256": sector[32:64].hex(),
        })
        _require_fields(observed["journal"], {
            "command": "inspect-journal", "status": "passed", "generation": 1,
            "state": "idle", "committed_slot": 1, "sector_digest": sha256_bytes(sector),
        })
    elif role.startswith("hosted-"):
        from test_hst02_e2e import FROZEN_CASES

        if row["executor_sha256"] != sha:
            raise ValueError("substituted Hosted executable")
        identity = {"embedding": "Hosted", "os": role.removeprefix("hosted-plane-"),
                    "run": base["build_id"], "attempt": 1, "adapter": "unix-domain-socket"}
        _require_fields(observed, {**identity, "cleanup_state": "clean", "all_passed": True})
        steps = observed["steps"]
        if not isinstance(steps, list) or {s["case"] for s in steps} != set(FROZEN_CASES):
            raise ValueError("incomplete Hosted use")
        _hosted_transitions(observed, identity)
    else:
        sample = verify_sdk_run(candidate / role, observed)
        _require_fields(sample, {k: base[k] for k in ("source_commit", "source_tree")})


def _verify_detached(data: bytes, signature: bytes, key: Path) -> None:
    """Use only the operator's independent DSR public key and private snapshots of the signed bytes."""
    with tempfile.TemporaryDirectory(prefix="fos-dsr-verify-", dir=os.getenv("BIG_SCRATCH") or None) as work_str:
        work = Path(work_str)
        signed = work / "subject"
        signed.write_bytes(data)
        (work / "subject.minisig").write_bytes(signature)
        result = subprocess.run(["dsr", "signing", "verify", str(signed), "--public-key", str(key)],
                                check=False, capture_output=True, timeout=30)
    if result.returncode == 3:
        raise FileNotFoundError("DSR public verifier unavailable")
    if result.returncode:
        raise ValueError("invalid detached DSR signature")


def verify_candidate_execution(
    bundle: Path,
    evidence: Path,
    *,
    trusted_public_key: Path | None = None,
    signing_key: bytes | None = None,
    release_records: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Portable replay. No path or executable in the retained documents is followed."""
    base = verify_candidate_release(bundle, signing_key=signing_key, release_records=release_records)
    if base["status"] != "passed":
        return base
    report = dict(base, evidence_class="local-dsr-execution", status="did-not-run",
                  expected=len(REQUIRED_ARTIFACTS), verified_producers=[], verified_consumers=[],
                  checked_observations=[], unavailable=[], first_mismatch=None, authorized=False,
                  installer_boot="did-not-run", replay="verify-candidate --bundle PACKAGE --evidence EVIDENCE")
    subject = "execution.json"

    def mismatch(reason: str) -> None:
        report.update(status="failed", error_code="InvalidExecutionEvidence")
        if report["first_mismatch"] is None:
            report["first_mismatch"] = {"subject": subject, "detail": reason[:200]}

    def retained(name: str) -> bytes:
        path = evidence / name
        if evidence.is_symlink() or path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError(f"invalid evidence file: {name}")
        return path.read_bytes()

    try:
        raw = retained("execution.json")
        run, error = _load_json_object(evidence / "execution.json")
        if run is None or retained("execution.json") != raw:
            raise ValueError(error or "changed execution record")
        _require_fields(run, {
            "schema": "fos.rel03.g2.v1", "scope": "frankenos-local-nonpublishing",
            **{k: base[k] for k in ("build_id", "candidate_digest", "source_commit", "source_tree",
                                    "payload_commitment_sha256", "build_witness_root")},
            "qualification_sha256": sha256_file(bundle / "qualification_table.json"),
        })
        subject = "dsr-manifest.json"
        manifest_raw = retained(subject)
        manifest, error = _load_json_object(evidence / subject)
        if manifest is None or retained(subject) != manifest_raw:
            raise ValueError(error or "changed DSR manifest")
        manifest_sha = sha256_bytes(manifest_raw)
        _require_fields(run, {"dsr_manifest_sha256": manifest_sha})
        pc, error = _load_json_object(bundle / "payload_commitment.json")
        if pc is None or sha256_file(bundle / "payload_commitment.json") != base["payload_commitment_sha256"]:
            raise ValueError(error or "changed payload commitment")
        outputs = _dsr_outputs(manifest, pc)
        if trusted_public_key is None:
            report["unavailable"].append("independent DSR public key")
        else:
            key = trusted_public_key.resolve()
            if (trusted_public_key.is_symlink() or any(key.is_relative_to(p.resolve()) for p in (bundle, evidence))):
                raise ValueError("the bundle cannot choose its own trust root")
            if key.exists() and not key.is_file():
                raise ValueError("invalid independent DSR public key")
            if not key.is_file():
                raise FileNotFoundError("independent DSR public key")
            subject = "execution.json.minisig"
            try:
                _verify_detached(raw, retained(subject), key)
                report["authorized"] = True
            except FileNotFoundError:
                report["unavailable"].append(subject)
        for group in ("producers", "consumers"):
            subject = group
            rows = run[group]
            if not isinstance(rows, list):
                raise ValueError(f"invalid {group}")
            by_role = {}
            for row in rows:
                role = row["role"]
                if role not in REQUIRED_ARTIFACTS or role in by_role:
                    raise ValueError(f"unknown or duplicate {group} role")
                by_role[role] = row
            for role in REQUIRED_ARTIFACTS:
                subject = f"{group}/{role}"
                if role not in by_role:
                    report["unavailable"].append(subject)
                    continue
                try:
                    if group == "producers":
                        _verify_producer(pc, manifest_sha, outputs, role, by_role[role])
                    else:
                        _check_use(role, bundle, by_role[role], base)
                        report["checked_observations"].append(role)
                    if report["authorized"]:
                        if group == "producers":
                            data = (bundle / role).read_bytes()
                            if sha256_bytes(data) != pc["artifacts"][role]["sha256"]:
                                raise ValueError("changed artifact")
                            _verify_detached(data, retained(role + ".minisig"), key)
                        report["verified_" + group].append(role)
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    report["unavailable"].append(subject)
                except (ValueError, KeyError, TypeError, AttributeError, IndexError, tarfile.TarError, struct.error) as exc:
                    mismatch(str(exc))
        if report["status"] == "failed":
            return report
        if report["unavailable"]:
            report["error_code"] = "ExecutionEvidenceUnavailable"
            return report
        if any(report["verified_" + k] != list(REQUIRED_ARTIFACTS) for k in ("producers", "consumers")):
            raise ValueError("incomplete authorized inventory")
        # All six artifacts and the detached evidence have independent DSR signatures.
        # No G3 result, publication or production authorization follows from G2.
        return dict(report, status="passed", signed=True, signing_status="passed", qualified_g2=True)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        report["unavailable"].append(subject)
        if report["status"] != "failed":
            report["error_code"] = "ExecutionEvidenceUnavailable"
        if report["first_mismatch"] is None:
            report["first_mismatch"] = {"subject": subject, "detail": type(exc).__name__}
    except (ValueError, OSError, KeyError, TypeError, AttributeError, IndexError, tarfile.TarError, struct.error) as exc:
        mismatch(str(exc))
    return report


def verify_candidate_consumers(
    bundle_dir: Path,
    consumer_receipts: list[dict[str, Any]],
    *,
    signing_key: bytes | None = None,
    fos_image_bin: Path | None = None,
    release_records: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Check local role and path bindings. Supplied statuses cannot establish execution.

    Catches:
      - Rotated consumer-to-artifact bindings while total inventory & individual digests remain valid
      - Equivalent role from an older build (`build_id`, `source_commit`, `source_tree`, or digest mismatch)
      - Consumer reading an artifact outside the relocated candidate directory (`$PATH` or previous build dir)
      - Failed consumer erased by a later successful artifact (failures ALWAYS dominate unavailability/success)
      - Per-platform unavailability kept strictly separate (`did-not-run`, exit 2) from proven mismatches (`failed`, exit 1)
      - Interrupted assembly (missing manifest/marker) isolated without granting signing or publication.
    """
    if bundle_dir.is_symlink():
        return {
            "status": "failed",
            "error_code": "SymlinkNotPermitted",
            "detail": "candidate directory is a symlink",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    bundle_resolved = bundle_dir.resolve()
    if (bundle_resolved / ".assembling.in_progress").exists() or (bundle_resolved / ".assembling.in_progress").is_symlink():
        return {
            "status": "failed",
            "error_code": "InterruptedCandidateAssembly",
            "detail": "partial candidate assembly marker .assembling.in_progress present; candidate isolated",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    base = verify_candidate_release(
        bundle_dir, signing_key=signing_key, fos_image_bin=fos_image_bin, release_records=release_records
    )
    if base.get("status") == "failed" or "build_id" not in base:
        return base

    pc_doc, pc_err = _load_json_object(bundle_resolved / "payload_commitment.json")
    if pc_doc is None:
        return {
            "status": "failed",
            "error_code": "MalformedCommitment",
            "detail": pc_err or "missing payload_commitment.json",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    committed = pc_doc.get("artifacts") if isinstance(pc_doc.get("artifacts"), dict) else {}
    expected_build_id = base["build_id"]
    expected_commit = base["source_commit"]
    expected_tree = base["source_tree"]

    if not isinstance(consumer_receipts, list):
        return {
            "status": "failed",
            "error_code": "MalformedConsumerReceipts",
            "detail": "consumer_receipts must be a list",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    receipts_by_role: dict[str, dict[str, Any]] = {}
    mismatches: list[dict[str, Any]] = []
    failed_consumers: list[str] = []
    unavailable_consumers: list[str] = []
    bound_artifacts: list[str] = []
    deliverable_rows: list[dict[str, Any]] = []

    for idx, rcpt in enumerate(consumer_receipts):
        if not isinstance(rcpt, dict):
            mismatches.append({"code": "MalformedConsumerReceipt", "index": idx, "detail": "receipt must be an object"})
            continue
        raw_role = rcpt.get("role")
        if type(raw_role) is not str or raw_role not in CANDIDATE_CONSUMER_SPECS:
            mismatches.append({"code": "UnexpectedConsumerRole", "role": raw_role if type(raw_role) is str else "", "detail": f"unknown role {raw_role!r}"})
            continue
        role = raw_role
        if role in receipts_by_role:
            mismatches.append({"code": "DuplicateConsumerRole", "role": role, "detail": f"duplicate consumer receipt for {role}"})
            continue
        receipts_by_role[role] = rcpt

    for role in REQUIRED_ARTIFACTS:
        spec = CANDIDATE_CONSUMER_SPECS[role]
        rcpt = receipts_by_role.get(role)
        cinfo = committed.get(role)
        if rcpt is None:
            unavailable_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "did-not-run", "reason": "missing_consumer_receipt"})
            continue

        raw_r_status = rcpt.get("status")
        if type(raw_r_status) is not str:
            mismatches.append({"code": "InvalidConsumerStatus", "role": role, "observed_status": repr(raw_r_status)})
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "invalid_status"})
            continue
        r_status = raw_r_status
        if r_status == "did-not-run":
            unavailable_consumers.append(role)
            deliverable_rows.append({
                "role": role,
                "platform": spec["platform"],
                "status": "did-not-run",
                "reason": str(rcpt.get("reason") or "platform_unavailable"),
            })
            continue

        # Check build identity (catches equivalent role from an older build!).
        r_build = rcpt.get("build_id")
        r_commit = rcpt.get("source_commit")
        r_tree = rcpt.get("source_tree")
        if r_build != expected_build_id or r_commit != expected_commit or r_tree != expected_tree:
            mismatches.append({
                "code": "OlderBuildConsumerReceipt",
                "role": role,
                "expected_build_id": expected_build_id,
                "observed_build_id": r_build,
                "expected_source_commit": expected_commit,
                "observed_source_commit": r_commit,
                "expected_source_tree": expected_tree,
                "observed_source_tree": r_tree,
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "older_build_receipt"})
            continue

        # Check declared platform & invocation kind (catches rotated consumer bindings!).
        r_plat = rcpt.get("platform")
        r_kind = rcpt.get("consumer_kind")
        if r_plat != spec["platform"] or r_kind != spec["consumer_kind"]:
            mismatches.append({
                "code": "ConsumerBindingMismatch",
                "role": role,
                "expected_platform": spec["platform"],
                "observed_platform": r_plat,
                "expected_consumer_kind": spec["consumer_kind"],
                "observed_consumer_kind": r_kind,
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "platform_or_invocation_mismatch"})
            continue

        # This binds a local name. Only a retained execution can establish what was opened.
        consumed_path_raw = rcpt.get("consumed_path")
        if not isinstance(consumed_path_raw, str) or not consumed_path_raw.strip():
            mismatches.append({"code": "MissingConsumedPath", "role": role, "detail": "consumed_path is required"})
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "missing_consumed_path"})
            continue
        expected_file = (bundle_resolved / role).resolve()
        raw_path_obj = Path(consumed_path_raw)
        try:
            consumed_resolved = raw_path_obj.resolve()
        except (OSError, RuntimeError, ValueError):
            consumed_resolved = Path("/__invalid__")
        if (
            not raw_path_obj.is_absolute()
            or ".." in raw_path_obj.parts
            or consumed_resolved != expected_file
            or raw_path_obj.is_symlink()
        ):
            mismatches.append({
                "code": "ConsumerPathOutsideBundle",
                "role": role,
                "expected_path": str(expected_file),
                "observed_path": str(consumed_resolved),
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "path_outside_bundle"})
            continue

        # Verify exact observed bytes match the committed artifact bytes for THIS role!
        obs_sha = rcpt.get("observed_sha256")
        if not isinstance(cinfo, dict) or not _const_eq(obs_sha, cinfo.get("sha256")):
            mismatches.append({
                "code": "ConsumerBindingMismatch",
                "role": role,
                "expected_sha256": cinfo.get("sha256") if isinstance(cinfo, dict) else None,
                "observed_sha256": obs_sha,
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "artifact_digest_mismatch"})
            continue

        if r_status == "failed":
            mismatches.append({
                "code": "ConsumerExecutionFailed",
                "role": role,
                "detail": str(rcpt.get("reason") or "consumer_failed"),
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": str(rcpt.get("reason") or "consumer_failed")})
            continue

        if r_status != "passed":
            mismatches.append({"code": "InvalidConsumerStatus", "role": role, "observed_status": r_status})
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "invalid_status"})
            continue

        bound_artifacts.append(role)
        deliverable_rows.append({
            "role": role,
            "platform": spec["platform"],
            "consumer_kind": spec["consumer_kind"],
            "status": "did-not-run",
            "reason": "missing_execution_evidence",
            "observed_sha256": obs_sha,
        })

    # Hard failures / mismatches ALWAYS dominate unavailable platforms or later passing artifacts!
    if mismatches or failed_consumers:
        overall_status = "failed"
        err_code = mismatches[0]["code"] if mismatches else "ConsumerExecutionFailed"
    else:
        overall_status = "did-not-run"
        err_code = "ConsumerOrProducerUnavailable" if unavailable_consumers or base["unrun_producers"] else "MissingExecutionEvidence"

    return {
        "status": overall_status,
        "error_code": err_code,
        "local": True,
        "signed": base["signed"] if overall_status != "failed" else False,
        "signing_status": base["signing_status"],
        "published": False,
        "qualified_g2": False,
        "evidence_class": "local-bindings",
        "qualified_g3_reproducible": False,
        "qualified_production_release": False,
        "build_id": expected_build_id,
        "source_commit": expected_commit,
        "source_tree": expected_tree,
        "candidate_digest": base["candidate_digest"],
        "build_witness_root": base["build_witness_root"],
        "bound_artifacts": bound_artifacts,
        "verified_consumers": [],
        "unobserved_consumers": [r for r in REQUIRED_ARTIFACTS if r not in failed_consumers],
        "failed_consumers": failed_consumers,
        "unavailable_consumers": unavailable_consumers,
        "unrun_producers": base["unrun_producers"],
        "deliverable_rows": deliverable_rows,
        "mismatches": mismatches,
        "first_mismatch": mismatches[0] if mismatches else None,
        "embedding": "Hosted",
    }


def _parse_release_record_args(pairs: list[str]) -> dict[str, Path] | None:
    if not pairs:
        return None
    out: dict[str, Path] = {}
    for raw in pairs:
        if "=" not in raw:
            raise ValueError(f"--release-record expects ROLE=PATH, got {raw!r}")
        role, path_str = raw.split("=", 1)
        if not role or not path_str or role in out:
            raise ValueError(f"invalid or duplicate --release-record {raw!r}")
        out[role] = Path(path_str)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.03 G2 local DSR release assembler and verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_asm = sub.add_parser("assemble")
    p_asm.add_argument("--out", required=True)
    p_asm.add_argument("--build-id", required=True)
    p_asm.add_argument("--source-commit", default=None)
    p_asm.add_argument("--fos-image-bin", default=None)
    p_asm.add_argument("--omit", action="append", default=[])
    p_asm.add_argument("--provenance", default="dsr-local")
    p_asm.add_argument("--release-record", action="append", default=[], help="ROLE=PATH to fos-image build --release record")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--bundle", required=True)
    p_ver.add_argument("--fos-image-bin", default=None)
    p_ver.add_argument("--release-record", action="append", default=[], help="ROLE=PATH to verify against")

    sdk = sub.add_parser("pack-sdk", help="Package the Hosted seam and a locked sample from a commit")
    sdk.add_argument("--out", required=True, type=Path)
    sdk.add_argument("--source-commit", required=True)

    assemble = sub.add_parser("assemble-candidate", help="Assemble exact artifacts from one local DSR build")
    assemble.add_argument("--inputs", required=True, type=Path, help="Build inputs and output names by role")
    assemble.add_argument("--artifacts", required=True, type=Path, help="Collected DSR artifact directory")
    assemble.add_argument("--census", required=True, type=Path, help="Measured c_census.toml")
    collect = sub.add_parser("collect-candidate", help="Collect independent site observations without signing")
    collect.add_argument("--bundle", required=True, type=Path)
    collect.add_argument("--observation", action="append", default=[], type=Path, help="Retained observation.json")
    for operation in (assemble, collect):
        operation.add_argument("--manifest", required=True, type=Path, help="Original DSR manifest.json")
        operation.add_argument("--out", required=True, type=Path, help="New private output directory")

    p_vc = sub.add_parser("verify-candidate")
    p_vc.add_argument("--bundle", required=True)
    mode = p_vc.add_mutually_exclusive_group()
    mode.add_argument("--consumers", help="Local path bindings only. These cannot prove use")
    mode.add_argument("--evidence", type=Path, help="Replay retained DSR producers and consumer observations")
    p_vc.add_argument("--trusted-public-key", type=Path, help="Independent operator-approved DSR G2 verification key")
    p_vc.add_argument("--fos-image-bin", default=None)
    p_vc.add_argument("--release-record", action="append", default=[], help="ROLE=PATH to verify against")

    p_cmp = sub.add_parser("compare-release-records", help="Compare two Step 2a release records and optional EFI files")
    p_cmp.add_argument("--record-a", required=True, type=Path)
    p_cmp.add_argument("--record-b", required=True, type=Path)
    p_cmp.add_argument("--efi-a", default=None, type=Path)
    p_cmp.add_argument("--efi-b", default=None, type=Path)

    args = parser.parse_args()
    if args.cmd == "compare-release-records":
        rec_a, err_a = _load_json_object(args.record_a)
        rec_b, err_b = _load_json_object(args.record_b)
        if rec_a is None or rec_b is None:
            res = {"status": "failed", "error_code": "InvalidReleaseRecord", "detail": err_a or err_b or "invalid json"}
        else:
            res = compare_release_records(rec_a, rec_b, efi_a=args.efi_a, efi_b=args.efi_b)
        print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        return 0 if res["status"] == "passed" else 1
    if args.cmd in ("assemble-candidate", "collect-candidate"):
        try:
            if args.cmd == "assemble-candidate":
                result = assemble_from_dsr(args.manifest, args.inputs, args.artifacts, args.census, args.out)
            else:
                result = collect_candidate(args.bundle, args.manifest, args.observation, args.out)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
                tarfile.TarError, subprocess.SubprocessError) as exc:
            missing = isinstance(exc, (FileNotFoundError, subprocess.TimeoutExpired))
            result = {"status": "did-not-run" if missing else "failed",
                      "first_mismatch": str(exc)[:240], "qualified_g2": False, "published": False,
                      "qualified_production_release": False}
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
        return {"passed": 0, "failed": 1, "did-not-run": 2}[result["status"]]
    if args.cmd == "pack-sdk":
        try:
            result = pack_hosted_sdk(args.out, args.source_commit)
        except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
            missing = isinstance(exc, (FileNotFoundError, subprocess.TimeoutExpired))
            result = {"status": "did-not-run" if missing else "failed",
                      "error_code": "SdkPackagingUnavailable" if missing else "SdkPackagingFailed", "detail": str(exc),
                      "qualified_g2": False, "published": False}
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
        return {"passed": 0, "failed": 1, "did-not-run": 2}[result["status"]]
    if args.cmd == "assemble":
        try:
            rel_records = _parse_release_record_args(args.release_record)
        except ValueError as exc:
            print(json.dumps({"status": "failed", "error_code": "InvalidReleaseRecordArg", "detail": str(exc)}, indent=2, sort_keys=True, allow_nan=False))
            return 1
        try:
            res = assemble_dsr_release(
                Path(args.out),
                build_id=args.build_id,
                source_commit=args.source_commit or _default_source_commit(),
                fos_image_bin=Path(args.fos_image_bin) if args.fos_image_bin else None,
                omit_artifacts=tuple(args.omit),
                provenance_tool=args.provenance,
                release_records=rel_records,
            )
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            res = {
                "status": "failed",
                "error_code": "AssemblyFailed",
                "detail": str(exc)[:240],
                "published": False,
                "qualified_g2": False,
                "qualifies_production_release": False,
            }
        print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        return 0 if res["status"] == "passed" else 1

    if args.cmd == "verify-candidate":
        try:
            rel_records = _parse_release_record_args(args.release_record)
        except ValueError as exc:
            print(json.dumps({"status": "failed", "error_code": "InvalidReleaseRecordArg", "detail": str(exc)}, indent=2, sort_keys=True, allow_nan=False))
            return 1
        try:
            if args.evidence is not None:
                if args.fos_image_bin:
                    parser.error("portable replay cannot invoke a supplied image tool")
                res = verify_candidate_execution(
                    Path(args.bundle),
                    args.evidence,
                    trusted_public_key=args.trusted_public_key,
                    release_records=rel_records,
                )
            elif args.trusted_public_key:
                parser.error("--trusted-public-key requires --evidence")
            elif args.consumers:
                cpath = Path(args.consumers)
                if cpath.is_symlink():
                    res = {
                        "status": "failed",
                        "error_code": "SymlinkNotPermitted",
                        "detail": f"{cpath.name}: symlink not permitted",
                        "published": False,
                        "qualified_production_release": False,
                    }
                elif not cpath.is_file():
                    res = {"status": "did-not-run", "error_code": "MissingConsumerReceiptsFile", "published": False, "qualified_production_release": False}
                else:
                    c_payload, cerr = _load_json_value(cpath)
                    if cerr is not None:
                        res = {
                            "status": "failed",
                            "error_code": "MalformedConsumerReceipts",
                            "detail": cerr,
                            "published": False,
                            "qualified_production_release": False,
                        }
                    else:
                        res = verify_candidate_consumers(
                            Path(args.bundle),
                            c_payload,
                            fos_image_bin=Path(args.fos_image_bin) if args.fos_image_bin else None,
                            release_records=rel_records,
                        )
            else:
                res = verify_candidate_release(
                    Path(args.bundle),
                    fos_image_bin=Path(args.fos_image_bin) if args.fos_image_bin else None,
                    release_records=rel_records,
                )
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            res = {
                "status": "failed",
                "error_code": "CandidateVerificationError",
                "detail": str(exc)[:240],
                "published": False,
                "qualified_g2": False,
                "qualified_production_release": False,
            }
        print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        return 0 if res["status"] == "passed" else (2 if res["status"] == "did-not-run" else 1)

    try:
        rel_records = _parse_release_record_args(args.release_record)
    except ValueError as exc:
        print(json.dumps({"status": "failed", "error_code": "InvalidReleaseRecordArg", "detail": str(exc)}, indent=2, sort_keys=True, allow_nan=False))
        return 1
    try:
        res = verify_dsr_release(
            Path(args.bundle),
            fos_image_bin=Path(args.fos_image_bin) if args.fos_image_bin else None,
            release_records=rel_records,
        )
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        res = {
            "status": "failed",
            "error_code": "ReleaseVerificationError",
            "detail": str(exc)[:240],
            "published": False,
            "qualified_g2": False,
            "qualifies_production_release": False,
        }
    print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
    if res["status"] == "passed":
        return 0
    if res["status"] == "did-not-run":
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
