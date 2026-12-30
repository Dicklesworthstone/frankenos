#!/usr/bin/env python3
"""Read-only bare-metal preflight, NVRAM reader, dry-run staging planner, and QEMU GOP
screendump verifier for booting FrankenOS (`x86_64-unknown-uefi`) on `omarchy` (2016 Surface Book).

Safety guarantee (`AGENTS.md`):
- This script NEVER writes to any block device, partition table, ESP, or EFI NVRAM variable on
  `omarchy`, and NEVER reboots `omarchy`.
- `probe` and `read-nvram` execute strictly read-only inspection commands over SSH.
- `plan-stage` validates the compiled EFI binary locally (PE stack budget + SHA-256) and prints
  the exact verbatim commands and affected paths for explicit owner approval.
- `qemu-gop-verify` boots a local QEMU Q35 + EDK2 OVMF guest with `-vga std` + `-no-shutdown`,
  captures a real PPM framebuffer screendump via QEMU HMP monitor, verifies rendered FrankenOS
  banner + `ok` glyph pixels on the GOP display, and checks `FOS_BOOT:` COM1 serial markers.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import math
import os
import posixpath
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_lab06 as lab06  # noqa: E402
import frame_evidence  # noqa: E402
import test_frm02_e2e as frm02  # noqa: E402

DEFAULT_HOST = "jemanuel@100.80.46.93"
DEFAULT_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM64_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"
LINUX_ROOT_X64_TYPE = uuid.UUID("4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709").bytes_le
OQ60_GUID = "464f5330-0060-4f51-6672-616e6b656e30"
OQ60_EFIVAR = f"/sys/firmware/efi/efivars/FosOq60-{OQ60_GUID}"
PCI_BDF_RE = re.compile(r"^[0-9a-fA-F]{4}:([0-9a-fA-F]{2}):[0-9a-fA-F]{2}\.[0-7]$")

# Expected FrankenOS GOP palette RGB triples (must match crates/frame/fos-frame-x86_64/src/fb.rs).
RGB_BG = (0x0B, 0x12, 0x20)
RGB_BANNER_BG = (0x16, 0x26, 0x3D)
RGB_BANNER_FG = (0x79, 0xC0, 0xFF)
RGB_OK = (0x3F, 0xB9, 0x50)
RGB_FAIL = (0xF8, 0x51, 0x49)


def _parse_kv_fields_strict(line: str, *, expect_tail: str | None = None) -> dict[str, str] | None:
    if not isinstance(line, str) or "\n" in line or "\r" in line:
        return None
    tokens = line.strip().split()
    if len(tokens) < 2:
        return None
    if expect_tail is not None:
        if tokens[-1] != expect_tail:
            return None
        body = tokens[1:-1]
    else:
        body = tokens[1:]
    fields: dict[str, str] = {}
    for token in body:
        if "=" not in token:
            return None
        k, v = token.split("=", 1)
        if not k or not v or k in fields:
            return None
        fields[k] = v
    return fields


def verify_boot_markers(serial_text: str, arch: str, attempt: str) -> tuple[bool, dict[str, object]]:
    """Validate full ordered 6-stage `FOS_BOOT:` markers via `check_lab06.parse_and_judge_markers`."""
    cleaned = lab06.serial_text(serial_text.encode("utf-8", errors="replace"))
    verdict = lab06.parse_and_judge_markers(cleaned, arch, attempt, frame_profile=False)
    return verdict.get("verdict") == "passed", verdict


def verify_smp_start_lines(serial_text: str, arch: str, attempt: str, smp: int) -> bool:
    """Validate `FOS_SMP:` markers strictly (single matching `FOS_SMP:start`, zero `fail` lines)."""
    smp_lines = [
        ln.strip() for ln in serial_text.splitlines() if ln.lstrip(" \t").startswith("FOS_SMP:")
    ]
    if any(ln.endswith(" fail") for ln in smp_lines):
        return False
    if smp <= 1:
        return True
    start_lines = [ln for ln in smp_lines if ln.startswith("FOS_SMP:start ")]
    if len(start_lines) != 1:
        return False
    kv = _parse_kv_fields_strict(start_lines[0], expect_tail="ok")
    if kv is None:
        return False
    return (
        kv.get("arch") == arch
        and kv.get("attempt") == attempt
        and kv.get("listed") == str(smp)
        and kv.get("started") == str(smp - 1)
        and kv.get("online") == str(smp)
    )


def fnv1a64(data: bytes) -> int:
    """64-bit FNV-1a digest matching `fos_frame_pci::fnv1a64`."""
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x0100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def _parse_ascii_uint(raw: str | None) -> int:
    if isinstance(raw, str) and raw.isascii() and raw.isdigit():
        return int(raw)
    return 0


def verify_nvme_probe_line(
    line: str,
    attempt: str,
    expected_digest: int,
    *,
    arch: str = "x86_64",
    expect_nonzero_bus: bool = False,
) -> tuple[bool, dict[str, object]]:
    """Validate a `FOS_NVME:probe` serial marker line against expected host disk state."""
    stripped = line.strip()
    if not stripped.startswith("FOS_NVME:probe ") or not stripped.endswith(" ok"):
        return False, {"reason": "missing_ok_marker", "line": stripped}
    kv = _parse_kv_fields_strict(stripped, expect_tail="ok")
    if kv is None:
        return False, {"reason": "malformed_or_duplicate_fields", "line": stripped}
    expected_hex = f"{expected_digest:016x}"
    at = kv.get("at", "")
    bdf_match = PCI_BDF_RE.fullmatch(at)
    bus_ok = bdf_match is not None and (not expect_nonzero_bus or int(bdf_match.group(1), 16) > 0)
    ns = _parse_ascii_uint(kv.get("ns"))
    sectors = _parse_ascii_uint(kv.get("sectors"))
    lba_bytes = _parse_ascii_uint(kv.get("lba_bytes"))
    ok = (
        kv.get("arch") == arch
        and kv.get("attempt") == attempt
        and bool(kv.get("model"))
        and ns >= 1
        and sectors > 0
        and lba_bytes == 512
        and kv.get("mbr") == "1"
        and kv.get("sector0_fnv1a64") == expected_hex
        and bus_ok
    )
    return ok, {
        "fields": kv,
        "expected_sector0_fnv1a64": expected_hex,
        "bus_ok": bus_ok,
    }


def verify_nvme_gpt_line(
    line: str,
    attempt: str,
    *,
    arch: str = "x86_64",
    expected_parts: int,
    expected_esp: str,
    expected_esp_fnv: int,
    expected_data: str = "none",
    expected_linux: str = "none",
    expected_ext4: int = 0,
    expected_ext4_bs: int = 0,
) -> tuple[bool, dict[str, object]]:
    """Validate a `FOS_NVME:gpt` marker line against host-computed GPT/ESP/ext4 expectations."""
    stripped = line.strip()
    if not stripped.startswith("FOS_NVME:gpt ") or not stripped.endswith(" ok"):
        return False, {"reason": "missing_ok_marker", "line": stripped}
    kv = _parse_kv_fields_strict(stripped, expect_tail="ok")
    if kv is None:
        return False, {"reason": "malformed_or_duplicate_fields", "line": stripped}
    expected_hex = f"{expected_esp_fnv:016x}"
    ok = (
        kv.get("arch") == arch
        and kv.get("attempt") == attempt
        and kv.get("parts") == str(expected_parts)
        and kv.get("esp") == expected_esp
        and kv.get("esp_sig") == "1"
        and kv.get("esp_fnv1a64") == expected_hex
        and kv.get("data") == expected_data
        and kv.get("linux") == expected_linux
        and kv.get("ext4") == str(expected_ext4)
        and kv.get("ext4_bs") == str(expected_ext4_bs)
    )
    return ok, {"fields": kv, "expected_esp_fnv1a64": expected_hex}


def verify_nvme_fs_line(
    line: str,
    attempt: str,
    *,
    arch: str = "x86_64",
    expected_fat: int = 16,
    expected_cfg_bytes: int,
    expected_cfg_fnv: int,
    expected_efi_bytes: int,
    expected_ext4_ino: int,
    expected_osrel_bytes: int,
    expected_osrel_fnv: int,
    expected_os_id: str,
) -> tuple[bool, dict[str, object]]:
    """Validate a `FOS_NVME:fs` marker line against host-computed FAT + ext4 file expectations."""
    stripped = line.strip()
    if not stripped.startswith("FOS_NVME:fs ") or not stripped.endswith(" ok"):
        return False, {"reason": "missing_ok_marker", "line": stripped}
    kv = _parse_kv_fields_strict(stripped, expect_tail="ok")
    if kv is None:
        return False, {"reason": "malformed_or_duplicate_fields", "line": stripped}
    expected_cfg_hex = f"{expected_cfg_fnv:016x}"
    expected_osrel_hex = f"{expected_osrel_fnv:016x}"
    ok = (
        kv.get("arch") == arch
        and kv.get("attempt") == attempt
        and kv.get("fat") == str(expected_fat)
        and kv.get("cfg_bytes") == str(expected_cfg_bytes)
        and kv.get("cfg_fnv1a64") == expected_cfg_hex
        and kv.get("efi_bytes") == str(expected_efi_bytes)
        and kv.get("ext4_ino") == str(expected_ext4_ino)
        and kv.get("osrel_bytes") == str(expected_osrel_bytes)
        and kv.get("osrel_fnv1a64") == expected_osrel_hex
        and kv.get("os_id") == expected_os_id
    )
    return ok, {
        "fields": kv,
        "expected_cfg_fnv1a64": expected_cfg_hex,
        "expected_osrel_fnv1a64": expected_osrel_hex,
    }


def _pack_ext4_dir_block(entries: list[tuple[int, int, bytes]]) -> bytes:
    blk = bytearray(4096)
    off = 0
    for idx, (ino, ftype, name) in enumerate(entries):
        raw_len = ((8 + len(name) + 3) // 4) * 4
        rec_len = (4096 - off) if (idx + 1 == len(entries)) else raw_len
        struct.pack_into("<IHBB", blk, off, ino, rec_len, len(name), ftype)
        blk[off + 8 : off + 8 + len(name)] = name
        off += rec_len
    return bytes(blk)


def _pack_ext4_inode(mode: int, size: int, flags: int, i_block: bytes) -> bytes:
    if len(i_block) > 60:
        raise ValueError("i_block exceeds 60 bytes")
    ino = bytearray(256)
    struct.pack_into("<H", ino, 0x00, mode)
    struct.pack_into("<I", ino, 0x04, size)
    struct.pack_into("<I", ino, 0x20, flags)
    ino[0x28 : 0x28 + len(i_block)] = i_block
    return bytes(ino)


def _pack_ext4_inline_extent(phys_block: int, length: int = 1) -> bytes:
    buf = bytearray(60)
    struct.pack_into("<HHHH", buf, 0, 0xF30A, 1, 4, 0)
    struct.pack_into("<IHHI", buf, 12, 0, length, (phys_block >> 32) & 0xFFFF, phys_block & 0xFFFFFFFF)
    return bytes(buf)


def append_linux_ext4_partition(img_path: Path) -> dict[str, object]:
    """Add a 3rd GPT partition (Linux Root x86-64) formatted as a real 4 KiB-block 64-bit ext4
    volume containing `/etc/os-release` (fast symlink -> `../usr/lib/os-release`) and
    `/usr/lib/os-release` (`0xF30A` extent tree), and recompute primary + backup GPT CRC32s."""
    raw = bytearray(img_path.read_bytes())
    sector = 512
    total_sectors = len(raw) // sector
    hdr = bytearray(raw[sector : 2 * sector])
    if hdr[0:8] != b"EFI PART":
        raise ValueError("image missing primary GPT header")
    first_usable, last_usable = struct.unpack_from("<QQ", hdr, 40)
    entry_lba, num_entries, entry_size = struct.unpack_from("<QII", hdr, 72)
    arr_off = entry_lba * sector
    arr_len = num_entries * entry_size
    arr = bytearray(raw[arr_off : arr_off + arr_len])

    esp_span = "none"
    esp_first = 0
    data_span = "none"
    max_used_last = first_usable - 1
    free_slot = None
    for idx in range(num_entries):
        off = idx * entry_size
        guid = bytes(arr[off : off + 16])
        if guid == bytes(16):
            if free_slot is None:
                free_slot = idx
            continue
        p_first, p_last = struct.unpack_from("<QQ", arr, off + 32)
        p_blocks = p_last - p_first + 1
        max_used_last = max(max_used_last, p_last)
        if guid == frm02.ESP_TYPE and esp_span == "none":
            esp_first = p_first
            esp_span = f"{p_first}+{p_blocks}"
        elif guid == frm02.DATA_TYPE and data_span == "none":
            data_span = f"{p_first}+{p_blocks}"

    if free_slot is None or max_used_last + 160 > last_usable:
        raise ValueError("no room for synthetic Linux ext4 GPT partition")
    lx_first = max_used_last + 1
    lx_last = last_usable
    lx_blocks = lx_last - lx_first + 1
    off = free_slot * entry_size
    lx_guid = hashlib.sha256(b"fos-nvme-linux-ext4").digest()[:16]
    struct.pack_into("<16s16sQQQ", arr, off, LINUX_ROOT_X64_TYPE, lx_guid, lx_first, lx_last, 0)
    arr[off + 56 : off + 128] = "LINUX".encode("utf-16-le").ljust(72, b"\0")

    # Format real 4 KiB-block 64-bit ext4 volume inside the Linux partition.
    lx_base = lx_first * sector
    fs_blocks = min(120, (lx_blocks * sector) // 4096)
    if fs_blocks < 20:
        raise ValueError("Linux partition too small for ext4 filesystem")
    sb_off = lx_base + 1024
    struct.pack_into("<I", raw, sb_off + 0, 128)  # s_inodes_count
    struct.pack_into("<I", raw, sb_off + 4, fs_blocks)  # s_blocks_count_lo
    struct.pack_into("<I", raw, sb_off + 20, 0)  # s_first_data_block
    struct.pack_into("<I", raw, sb_off + 24, 2)  # s_log_block_size = 2 -> 4096 B
    struct.pack_into("<I", raw, sb_off + 32, 32768)  # s_blocks_per_group
    struct.pack_into("<I", raw, sb_off + 40, 128)  # s_inodes_per_group
    struct.pack_into("<H", raw, sb_off + 56, 0xEF53)  # s_magic = EXT4_SUPER_MAGIC
    struct.pack_into("<I", raw, sb_off + 76, 1)  # s_rev_level = EXT4_DYNAMIC_REV
    struct.pack_into("<H", raw, sb_off + 88, 256)  # s_inode_size = 256
    struct.pack_into("<I", raw, sb_off + 96, 0x0002 | 0x0040 | 0x0080)  # FILETYPE|EXTENTS|64BIT
    struct.pack_into("<H", raw, sb_off + 0xFE, 64)  # s_desc_size = 64

    # Block Group Descriptor 0 at block 1: inode table starts at block 4 (8 blocks = 128 inodes).
    bgdt_off = lx_base + 4096
    struct.pack_into("<III", raw, bgdt_off, 2, 3, 4)

    def put_inode(ino: int, blob: bytes) -> None:
        ioff = lx_base + 4 * 4096 + (ino - 1) * 256
        raw[ioff : ioff + 256] = blob

    osrel_bytes = b'NAME="FrankenOS NVMe"\nID=frankenos-nvme\nVERSION_ID="0.1"\n'
    ext_fl = 0x0008_0000
    # Inode 2 = `/` (block 12), 12 = `/etc` (block 13), 13 = `/etc/os-release` fast symlink,
    # 14 = `/usr` (block 14), 15 = `/usr/lib` (block 15), 16 = `/usr/lib/os-release` (block 16).
    put_inode(2, _pack_ext4_inode(0x41ED, 4096, ext_fl, _pack_ext4_inline_extent(12)))
    raw[lx_base + 12 * 4096 : lx_base + 13 * 4096] = _pack_ext4_dir_block(
        [(2, 2, b"."), (2, 2, b".."), (12, 2, b"etc"), (14, 2, b"usr")]
    )
    put_inode(12, _pack_ext4_inode(0x41ED, 4096, ext_fl, _pack_ext4_inline_extent(13)))
    raw[lx_base + 13 * 4096 : lx_base + 14 * 4096] = _pack_ext4_dir_block(
        [(12, 2, b"."), (2, 2, b".."), (13, 7, b"os-release")]
    )
    sym_target = b"../usr/lib/os-release"
    put_inode(13, _pack_ext4_inode(0xA1FF, len(sym_target), 0, sym_target))
    put_inode(14, _pack_ext4_inode(0x41ED, 4096, ext_fl, _pack_ext4_inline_extent(14)))
    raw[lx_base + 14 * 4096 : lx_base + 15 * 4096] = _pack_ext4_dir_block(
        [(14, 2, b"."), (2, 2, b".."), (15, 2, b"lib")]
    )
    put_inode(15, _pack_ext4_inode(0x41ED, 4096, ext_fl, _pack_ext4_inline_extent(15)))
    raw[lx_base + 15 * 4096 : lx_base + 16 * 4096] = _pack_ext4_dir_block(
        [(15, 2, b"."), (14, 2, b".."), (16, 1, b"os-release")]
    )
    put_inode(16, _pack_ext4_inode(0x81A4, len(osrel_bytes), ext_fl, _pack_ext4_inline_extent(16)))
    raw[lx_base + 16 * 4096 : lx_base + 16 * 4096 + len(osrel_bytes)] = osrel_bytes

    arr_crc = zlib.crc32(arr) & 0xFFFFFFFF
    raw[arr_off : arr_off + arr_len] = arr
    backup_arr_lba = total_sectors - 1 - (arr_len // sector)
    raw[backup_arr_lba * sector : backup_arr_lba * sector + arr_len] = arr

    # Recompute primary GPT header CRC32.
    struct.pack_into("<I", hdr, 88, arr_crc)
    struct.pack_into("<I", hdr, 16, 0)
    hdr_crc = zlib.crc32(hdr[:92]) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 16, hdr_crc)
    raw[sector : 2 * sector] = hdr

    # Recompute backup GPT header CRC32.
    bhdr = bytearray(hdr)
    struct.pack_into("<QQ", bhdr, 24, total_sectors - 1, 1)
    struct.pack_into("<Q", bhdr, 72, backup_arr_lba)
    struct.pack_into("<I", bhdr, 16, 0)
    bhdr_crc = zlib.crc32(bhdr[:92]) & 0xFFFFFFFF
    struct.pack_into("<I", bhdr, 16, bhdr_crc)
    raw[(total_sectors - 1) * sector : total_sectors * sector] = bhdr

    img_path.write_bytes(raw)
    return {
        "sector0_fnv1a64": fnv1a64(bytes(raw[:sector])),
        "esp_span": esp_span,
        "esp_fnv1a64": fnv1a64(bytes(raw[esp_first * sector : (esp_first + 1) * sector])),
        "data_span": data_span,
        "linux_span": f"{lx_first}+{lx_blocks}",
        "parts": 3,
        "ext4": 1,
        "ext4_bs": 4096,
        "ext4_ino": 16,
        "osrel_bytes": len(osrel_bytes),
        "osrel_fnv1a64": fnv1a64(osrel_bytes),
        "os_id": "frankenos-nvme",
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def parse_oq60_lines(lines: list[str]) -> dict[str, object]:
    """Parse `FOS_OQ60:*`, `FOS_ACPI:*`, and `FOS_TOPO:*` lines into Phase 2 readiness telemetry."""
    probe: dict[str, str] = {}
    gop: dict[str, str] = {}
    cpu: dict[str, str] = {}
    mem: dict[str, str] = {}
    acpi_lines: list[str] = []
    topo_lines: list[str] = []
    boot_lines: list[str] = []
    blockers: list[str] = []
    for ln in lines:
        if ln.startswith("FOS_OQ60:probe "):
            parsed_kv = _parse_kv_fields_strict(ln)
            if parsed_kv is None:
                blockers.append("malformed_oq60_line(FOS_OQ60:probe)")
            elif probe:
                blockers.append("duplicate_oq60_line(FOS_OQ60:probe)")
            else:
                probe = parsed_kv
        elif ln.startswith("FOS_OQ60:gop "):
            parsed_kv = _parse_kv_fields_strict(ln)
            if parsed_kv is None:
                blockers.append("malformed_oq60_line(FOS_OQ60:gop)")
            elif gop:
                blockers.append("duplicate_oq60_line(FOS_OQ60:gop)")
            else:
                gop = parsed_kv
        elif ln.startswith("FOS_OQ60:cpu "):
            parsed_kv = _parse_kv_fields_strict(ln)
            if parsed_kv is None:
                blockers.append("malformed_oq60_line(FOS_OQ60:cpu)")
            elif cpu:
                blockers.append("duplicate_oq60_line(FOS_OQ60:cpu)")
            else:
                cpu = parsed_kv
        elif ln.startswith("FOS_OQ60:mem "):
            parsed_kv = _parse_kv_fields_strict(ln)
            if parsed_kv is None:
                blockers.append("malformed_oq60_line(FOS_OQ60:mem)")
            elif mem:
                blockers.append("duplicate_oq60_line(FOS_OQ60:mem)")
            else:
                mem = parsed_kv
        elif ln.startswith("FOS_ACPI:"):
            acpi_lines.append(ln)
        elif ln.startswith("FOS_TOPO:"):
            topo_lines.append(ln)
        elif ln.startswith("FOS_BOOT:"):
            boot_lines.append(ln)

    for bl in boot_lines:
        if bl.rstrip().endswith(" fail"):
            blockers.append(f"recorded_boot_failure({bl.strip()})")
    cpu_ok = cpu.get("req_ok") == "1" if cpu else None
    if cpu and not cpu_ok:
        blockers.append("cpu_missing_required_features")

    gop_valid = (gop.get("present") == "1" and gop.get("valid") == "1") if gop else False
    mem_present = mem.get("present") == "1"
    usable_descs = _parse_ascii_uint(mem.get("usable"))
    conv_descs = _parse_ascii_uint(mem.get("conv"))
    low_pages = _parse_ascii_uint(mem.get("low_pages"))
    mem_usable = mem_present and usable_descs > 0 and low_pages >= 256
    if mem and not mem_usable:
        attr_str = mem.get("conv_attr", "0x0")
        if conv_descs > 0 and usable_descs == 0:
            blockers.append(f"conventional_ram_rejected_by_attr_filter({attr_str})")
        else:
            blockers.append(f"insufficient_low_usable_ram(usable={usable_descs},low_pages={low_pages})")

    text_below_3g = mem.get("text_below_3g") == "1" if mem else None
    if mem and not text_below_3g:
        blockers.append(f"efi_text_above_3g({probe.get('text', 'unknown')})")

    ecam_count = _parse_ascii_uint(probe.get("ecam"))
    ready_for_phase2 = bool(probe and cpu_ok and mem_usable and text_below_3g and not blockers)

    return {
        "probe": probe,
        "gop": gop,
        "cpu": cpu,
        "mem": mem,
        "acpi_lines": acpi_lines,
        "topo_lines": topo_lines,
        "boot_lines": boot_lines,
        "phase2_readiness": {
            "ready_for_phase2": ready_for_phase2,
            "cpu_ok": cpu_ok,
            "gop_valid": gop_valid,
            "mem_usable": mem_usable if mem else None,
            "text_below_3g": text_below_3g,
            "ecam_windows": ecam_count,
            "acpi_count": len(acpi_lines),
            "topo_count": len(topo_lines),
            "blockers": blockers,
        },
    }


def decode_efivar_bytes(raw: bytes) -> dict[str, object]:
    """Decode a Linux `/sys/firmware/efi/efivars/FosOq60-*` payload (4-byte attrs + UTF-8/ASCII)."""
    if len(raw) < 4:
        raise ValueError(f"efivar payload shorter than 4-byte attribute header ({len(raw)} bytes)")
    attrs = int.from_bytes(raw[:4], "little")
    body = raw[4:].rstrip(b"\x00")
    text = body.decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    parsed = parse_oq60_lines(lines)
    return {
        "attributes": f"0x{attrs:08x}",
        "payload_bytes": len(body),
        "lines": lines,
        "has_probe": bool(parsed["probe"]),
        "has_gop": bool(parsed["gop"]),
        "has_cpu": bool(parsed["cpu"]),
        "has_mem": bool(parsed["mem"]),
        "parsed": parsed,
    }


def make_boot_cfg(mode: str, attempt: str | None) -> tuple[str, bytes]:
    """Build deterministic `\\EFI\\FOS\\BOOT.CFG` content for OQ-60 probe or full native boot."""
    if mode == "oq60":
        att = attempt or "omarchy-oq60-1"
        body = f"attempt={att}\nprobe_firmware=1\n"
    elif mode == "full":
        att = attempt or "omarchy-native-1"
        body = f"attempt={att}\n"
    else:
        raise ValueError(f"unsupported mode `{mode}` (expected `oq60` or `full`)")
    if not all(c.isascii() and (c.isalnum() or c in "._:/-") for c in att) or not (1 <= len(att) <= 64):
        raise ValueError(f"invalid attempt identifier `{att}`")
    return att, body.encode("ascii")


def parse_ppm_p6(data: bytes) -> tuple[int, int, bytes]:
    """Parse binary P6 PPM captured from QEMU `screendump`."""
    if not data.startswith(b"P6") or len(data) < 3 or data[2] not in b" \t\r\n#":
        raise ValueError("not a P6 PPM image")
    idx = 2
    tokens: list[bytes] = []
    n = len(data)
    while len(tokens) < 3:
        while idx < n and data[idx] in b" \t\r\n":
            idx += 1
        if idx < n and data[idx] == ord("#"):
            while idx < n and data[idx] != ord("\n"):
                idx += 1
            continue
        start = idx
        while idx < n and data[idx] not in b" \t\r\n#":
            idx += 1
        if start == idx:
            raise ValueError("truncated PPM header")
        tokens.append(data[start:idx])
    if idx >= n or data[idx] not in b" \t\r\n":
        raise ValueError("missing whitespace after PPM maxval")
    idx += 1
    if not all(t.isascii() and t.isdigit() for t in tokens):
        raise ValueError("malformed PPM header token")
    width, height, maxval = (int(t) for t in tokens)
    if maxval != 255 or width <= 0 or height <= 0 or width > 16384 or height > 16384:
        raise ValueError(f"unsupported PPM geometry {width}x{height} maxval={maxval}")
    pixels = data[idx:]
    expected = width * height * 3
    if len(pixels) < expected:
        raise ValueError(f"truncated PPM pixel payload ({len(pixels)} < {expected})")
    return width, height, pixels[:expected]


def analyze_gop_ppm(data: bytes) -> dict[str, object]:
    """Verify rendered FrankenOS GOP console colors and glyph pixel counts from a P6 PPM."""
    width, height, pixels = parse_ppm_p6(data)
    counts = {
        "bg": 0,
        "banner_bg": 0,
        "banner_fg": 0,
        "ok": 0,
        "fail": 0,
        "other": 0,
    }
    mv = memoryview(pixels)
    # Count exact palette triples across the entire screen.
    for off in range(0, len(mv), 3):
        rgb = (mv[off], mv[off + 1], mv[off + 2])
        if rgb == RGB_BG:
            counts["bg"] += 1
        elif rgb == RGB_BANNER_BG:
            counts["banner_bg"] += 1
        elif rgb == RGB_BANNER_FG:
            counts["banner_fg"] += 1
        elif rgb == RGB_OK:
            counts["ok"] += 1
        elif rgb == RGB_FAIL:
            counts["fail"] += 1
        else:
            counts["other"] += 1
    total = width * height
    rendered_ok = (
        counts["bg"] > total // 4
        and (counts["banner_bg"] + counts["banner_fg"]) >= width * 8
        and counts["banner_bg"] > 0
        and counts["banner_fg"] >= 100
        and counts["ok"] >= 200
        and counts["fail"] == 0
    )
    return {
        "width": width,
        "height": height,
        "total_pixels": total,
        "palette_counts": counts,
        "rendered_ok": rendered_ok,
    }


def _validate_ssh_host(host: str) -> str:
    if (
        not isinstance(host, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*(?:@[A-Za-z0-9][A-Za-z0-9._-]*)?", host)
    ):
        raise ValueError(f"invalid SSH host specification: {host!r}")
    return host


def _validate_esp_path(esp: str) -> str:
    if not isinstance(esp, str) or not esp.startswith("/") or any(c.isspace() or c == "\x00" for c in esp):
        raise ValueError(f"invalid ESP mount path: {esp!r}")
    raw_parts = [p for p in esp.split("/") if p]
    if any(p == ".." for p in raw_parts):
        raise ValueError(f"ESP path must not contain '..': {esp!r}")
    norm = posixpath.normpath(esp)
    if norm == "/" or not norm.startswith("/"):
        raise ValueError(f"refusing root or non-absolute ESP mount path: {esp!r}")
    return norm


def _validate_esp_disk(disk: str) -> str:
    if (
        not isinstance(disk, str)
        or not re.fullmatch(r"/dev/[A-Za-z0-9._/-]+", disk)
        or ".." in disk.split("/")
    ):
        raise ValueError(f"invalid ESP disk device path: {disk!r}")
    return disk


def _validate_esp_part(part: str) -> str:
    if not isinstance(part, str) or not re.fullmatch(r"[1-9][0-9]{0,2}", part):
        raise ValueError(f"invalid ESP partition number: {part!r}")
    return part


def _validate_out_file(out_path: Path) -> Path:
    raw_norm = posixpath.normpath(str(out_path))
    raw_parts = [p for p in raw_norm.split("/") if p]
    if raw_norm.startswith("/") and raw_parts and raw_parts[0] == "dev":
        raise ValueError(f"refusing to write to a /dev/* path: {out_path}")
    if out_path.is_symlink():
        raise ValueError(f"refusing to write to a symlink path: {out_path}")
    resolved_out = out_path.resolve()
    if resolved_out == Path("/dev") or Path("/dev") in resolved_out.parents:
        raise ValueError(f"refusing to write to a /dev/* path: {out_path}")
    try:
        st = os.lstat(resolved_out)
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing to write to a non-regular file: {out_path}")
    return resolved_out


def cmd_probe(args: argparse.Namespace) -> int:
    try:
        host = _validate_ssh_host(args.host)
    except ValueError as exc:
        print(json.dumps({"host": args.host, "reachable": False, "error": str(exc)}, indent=2))
        return 2
    ts_line: str | None = None
    try:
        ts = subprocess.run(
            ["tailscale", "status"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        ts_line = next(
            (ln.strip() for ln in ts.stdout.splitlines() if "omarchy" in ln.lower()),
            None,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        ts_line = None
    remote_script = r"""
set -u
echo "HOST=$(hostname)"
echo "ARCH=$(uname -m)"
echo "KERNEL=$(uname -r)"
echo "UEFI=$([ -d /sys/firmware/efi ] && echo 1 || echo 0)"
echo "DMI_VENDOR=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || echo unknown)"
echo "DMI_PRODUCT=$(cat /sys/class/dmi/id/product_name 2>/dev/null || echo unknown)"
echo "DMI_BIOS=$(cat /sys/class/dmi/id/bios_version 2>/dev/null || echo unknown)"
echo "CPU_FLAGS=$(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null | tr ' ' '\n' | grep -E '^(lm|nx|smep|smap|x2apic|rdrand|rdseed|tsc_deadline_timer|constant_tsc|nonstop_tsc)$' | sort -u | paste -sd, -)"
echo "SECURE_BOOT=$(mokutil --sb-state 2>&1 || bootctl status 2>&1 | grep -i 'Secure Boot' | head -n 1 || echo unknown)"
echo "SBCTL=$(sbctl status 2>&1 | tr '\n' ';' || true)"
echo "---ESP_MOUNTS---"
findmnt -rn -o TARGET,SOURCE,FSTYPE /boot /boot/efi /efi 2>/dev/null || true
echo "---LSBLK---"
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,PARTLABEL 2>/dev/null || true
echo "---EFIBOOTMGR---"
efibootmgr -v 2>&1 || sudo -n efibootmgr -v 2>&1 || true
echo "---LSPCI---"
lspci -nn 2>/dev/null | head -n 40 || true
echo "---FB---"
cat /sys/class/graphics/fb0/virtual_size /sys/class/graphics/fb0/bits_per_pixel 2>/dev/null || true
echo "---OQ60_B64---"
if [ -r /sys/firmware/efi/efivars/FosOq60-464f5330-0060-4f51-6672-616e6b656e30 ]; then
  base64 -w0 /sys/firmware/efi/efivars/FosOq60-464f5330-0060-4f51-6672-616e6b656e30 2>/dev/null || true
fi
"""
    connect_timeout = max(1, math.ceil(float(args.timeout)))
    try:
        ssh = subprocess.run(
            [
                "ssh",
                "-o",
                f"ConnectTimeout={connect_timeout}",
                "-o",
                "BatchMode=yes",
                "--",
                host,
                remote_script,
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=max(10, connect_timeout + 5),
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        print(
            json.dumps(
                {
                    "host": host,
                    "tailscale": ts_line,
                    "reachable": False,
                    "error": str(exc),
                },
                indent=2,
            )
        )
        return 2
    out: dict[str, object] = {
        "host": host,
        "tailscale": ts_line,
        "reachable": ssh.returncode == 0,
        "ssh_exit": ssh.returncode,
    }
    if ssh.returncode != 0:
        out["ssh_stderr"] = ssh.stderr.strip()
        print(json.dumps(out, indent=2))
        return 2
    out["raw_report"] = ssh.stdout
    b64_marker = "---OQ60_B64---\n"
    if b64_marker in ssh.stdout:
        b64_tail = ssh.stdout.split(b64_marker, 1)[1].strip()
        if b64_tail:
            try:
                out["oq60_nvram"] = decode_efivar_bytes(base64.b64decode(b64_tail, validate=True))
            except (ValueError, KeyError, binascii.Error) as exc:
                out["oq60_nvram_error"] = str(exc)
    print(json.dumps(out, indent=2))
    return 0


def cmd_read_nvram(args: argparse.Namespace) -> int:
    try:
        host = _validate_ssh_host(args.host)
    except ValueError as exc:
        print(json.dumps({"host": args.host, "efivar": OQ60_EFIVAR, "status": "unavailable", "error": str(exc)}, indent=2))
        return 2
    connect_timeout = max(1, math.ceil(float(args.timeout)))
    try:
        ssh = subprocess.run(
            [
                "ssh",
                "-o",
                f"ConnectTimeout={connect_timeout}",
                "-o",
                "BatchMode=yes",
                "--",
                host,
                f"base64 -w0 {shlex.quote(OQ60_EFIVAR)}",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=max(10, connect_timeout + 5),
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        print(
            json.dumps(
                {
                    "host": host,
                    "efivar": OQ60_EFIVAR,
                    "status": "unavailable",
                    "error": str(exc),
                },
                indent=2,
            )
        )
        return 2
    if ssh.returncode != 0:
        print(
            json.dumps(
                {
                    "host": host,
                    "efivar": OQ60_EFIVAR,
                    "status": "unavailable",
                    "ssh_exit": ssh.returncode,
                    "stderr": ssh.stderr.strip(),
                },
                indent=2,
            )
        )
        return 2
    try:
        decoded = decode_efivar_bytes(base64.b64decode(ssh.stdout.strip(), validate=True))
    except (ValueError, KeyError, binascii.Error) as exc:
        print(
            json.dumps(
                {
                    "host": host,
                    "efivar": OQ60_EFIVAR,
                    "status": "failed",
                    "error": f"corrupt NVRAM payload: {exc}",
                },
                indent=2,
            )
        )
        return 1
    print(json.dumps({"host": host, "efivar": OQ60_EFIVAR, **decoded}, indent=2))
    return 0


def cmd_plan_stage(args: argparse.Namespace) -> int:
    try:
        host = _validate_ssh_host(args.host)
        esp = _validate_esp_path(args.esp)
        esp_disk = _validate_esp_disk(args.esp_disk)
        esp_part = _validate_esp_part(args.esp_part)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    efi_path = Path(args.efi)
    if not efi_path.is_file():
        print(f"error: EFI binary not found: {efi_path}", file=sys.stderr)
        return 2
    efi_bytes = efi_path.read_bytes()
    efi_sha = hashlib.sha256(efi_bytes).hexdigest()
    try:
        depth, chain = frame_evidence.stack_depth_x86(efi_bytes)
    except ValueError as err:
        print(f"error: static stack depth not bounded: {err}", file=sys.stderr)
        return 1
    if depth > frame_evidence.STACK_BUDGET:
        print(
            f"error: static stack depth {depth} exceeds EDK2 budget {frame_evidence.STACK_BUDGET}",
            file=sys.stderr,
        )
        return 1
    attempt, cfg_bytes = make_boot_cfg(args.mode, args.attempt)
    cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
    q_host = shlex.quote(host)
    q_esp = shlex.quote(esp)
    q_esp_efi = shlex.quote(f"{esp}/EFI/FOS/fos-boot.efi")
    q_esp_cfg = shlex.quote(f"{esp}/EFI/FOS/BOOT.CFG")
    q_disk = shlex.quote(esp_disk)
    q_part = shlex.quote(esp_part)
    cfg_b64 = base64.b64encode(cfg_bytes).decode("ascii")
    plan = {
        "dry_run": True,
        "mutated_remote": False,
        "host": host,
        "mode": args.mode,
        "attempt": attempt,
        "efi_local": str(efi_path.resolve()),
        "efi_bytes": len(efi_bytes),
        "efi_sha256": efi_sha,
        "boot_cfg_sha256": cfg_sha,
        "stack_depth": depth,
        "stack_budget": frame_evidence.STACK_BUDGET,
        "stack_chain": [f"{rva:#x}:{sz}" for rva, sz in chain[:8]],
        "boot_cfg": cfg_bytes.decode("ascii"),
        "affected_remote_paths": [
            f"{esp}/EFI/FOS/fos-boot.efi",
            f"{esp}/EFI/FOS/BOOT.CFG",
            "UEFI NVRAM BootXXXX entry (label: FrankenOS-Test) + BootNext (one-shot only)",
        ],
        "verbatim_commands_requiring_owner_approval": [
            f"scp -- {shlex.quote(str(efi_path.resolve()))} {q_host}:/tmp/fos-boot.efi",
            (
                f"ssh -- {q_host} "
                + shlex.quote(
                    f"set -eu"
                    f" && mountpoint -q {q_esp}"
                    f" && printf '%s  /tmp/fos-boot.efi\\n' {shlex.quote(efi_sha)} | sha256sum -c -"
                    f" && CFG_TMP=$(mktemp /tmp/fos-boot-cfg.XXXXXX)"
                    f" && trap 'rm -f \"$CFG_TMP\"' EXIT"
                    f" && printf '%s' {shlex.quote(cfg_b64)} | base64 -d > \"$CFG_TMP\""
                    f" && printf '%s  %s\\n' {shlex.quote(cfg_sha)} \"$CFG_TMP\" | sha256sum -c -"
                    f" && sudo install -D -m 0644 /tmp/fos-boot.efi {q_esp_efi}"
                    f" && sudo install -D -m 0644 \"$CFG_TMP\" {q_esp_cfg}"
                    f" && printf '%s  %s\\n%s  %s\\n' {shlex.quote(efi_sha)} {q_esp_efi} {shlex.quote(cfg_sha)} {q_esp_cfg} | sha256sum -c -"
                    f" && sync"
                )
            ),
            (
                f"ssh -- {q_host} "
                + shlex.quote(
                    "set -eu"
                    " && EBM=$(sudo efibootmgr -v)"
                    " && BOOTNUM=$(printf '%s\\n' \"$EBM\" | awk '/^Boot[0-9A-Fa-f]{4}\\*?[ \\t]+FrankenOS-Test[ \\t]/ && index(tolower($0), \"\\\\efi\\\\fos\\\\fos-boot.efi\") {sub(/^Boot/,\"\",$1); sub(/\\*$/,\"\",$1); print $1; exit}')"
                    f" && if [ -z \"$BOOTNUM\" ]; then"
                    f" sudo efibootmgr --create-only --disk {q_disk} --part {q_part}"
                    f" --label 'FrankenOS-Test' --loader '\\EFI\\FOS\\fos-boot.efi'"
                    " && EBM=$(sudo efibootmgr -v)"
                    " && BOOTNUM=$(printf '%s\\n' \"$EBM\" | awk '/^Boot[0-9A-Fa-f]{4}\\*?[ \\t]+FrankenOS-Test[ \\t]/ && index(tolower($0), \"\\\\efi\\\\fos\\\\fos-boot.efi\") {sub(/^Boot/,\"\",$1); sub(/\\*$/,\"\",$1); print $1; exit}');"
                    " fi"
                    " && printf '%s\\n' \"$BOOTNUM\" | grep -Eq '^[0-9A-Fa-f]{4}$'"
                    " && sudo efibootmgr --bootnext \"$BOOTNUM\""
                    " && sudo efibootmgr -v"
                )
            ),
            f"ssh -- {q_host} 'sudo systemctl reboot'",
        ],
    }
    print(json.dumps(plan, indent=2))
    return 0


def send_hmp(mon_sock: Path, cmd: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(10.0)
        sock.connect(str(mon_sock))
        try:
            sock.recv(4096)
        except TimeoutError:
            pass
        sock.sendall((cmd + "\n").encode("ascii"))
        time.sleep(0.3)
        chunks: list[bytes] = []
        sock.settimeout(0.5)
        while True:
            try:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            except TimeoutError:
                break
        return b"".join(chunks).decode("utf-8", errors="replace")


def cmd_qemu_gop_verify(args: argparse.Namespace) -> int:
    qemu_bin = shutil.which("qemu-system-x86_64")
    fw_path = lab06.find_edk2_firmware("x86_64")
    efi_path = Path(args.efi)
    if qemu_bin is None or fw_path is None or not efi_path.is_file():
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "qemu": qemu_bin,
                    "firmware": fw_path,
                    "efi_exists": efi_path.is_file(),
                },
                indent=2,
            )
        )
        return 2
    efi_bytes = efi_path.read_bytes()
    try:
        depth, _ = frame_evidence.stack_depth_x86(efi_bytes)
    except ValueError as err:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "reason": f"static stack depth not bounded: {err}",
                },
                indent=2,
            )
        )
        return 1
    if depth > frame_evidence.STACK_BUDGET:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "reason": f"stack depth {depth} > {frame_evidence.STACK_BUDGET}",
                },
                indent=2,
            )
        )
        return 1

    out_ppm_dest: Path | None = None
    if args.out_ppm is not None:
        try:
            out_ppm_dest = _validate_out_file(Path(args.out_ppm))
        except ValueError as exc:
            print(json.dumps({"status": "did-not-run", "error": str(exc)}, indent=2))
            return 2

    attempt, cfg_bytes = make_boot_cfg(args.mode, args.attempt or f"qemu-gop-{args.mode}")
    with (
        tempfile.TemporaryDirectory(prefix="fos-gop-", dir=os.getenv("BIG_SCRATCH") or None) as td,
        tempfile.TemporaryDirectory(prefix="fos-mon-", dir="/tmp") as mon_td,
    ):
        tdir = Path(td)
        img = frm02.build_fat16_esp_image(
            tdir / "esp.img",
            efi_bytes,
            b"BOOTX64 EFI",
            cfg_bytes,
            disk_signature=0x464F5301,
            data=True,
        )
        vars_args = frm02.firmware_vars("x86_64", fw_path, img, persist=args.mode == "oq60")
        mon_sock = Path(mon_td) / "mon.sock"
        serial_log = tdir / "serial.log"
        # Always capture into a fresh, ASCII, whitespace-free scratch file inside mon_td (/tmp)
        # so HMP screendump cannot be injected via --out-ppm or BIG_SCRATCH whitespace.
        tmp_ppm = Path(mon_td) / "screen.ppm"

        smp = max(1, int(getattr(args, "smp", 1)))
        bus = getattr(args, "bus", "virtio")
        with_nvme = bool(getattr(args, "nvme", False))
        nvme_bridge = bool(getattr(args, "nvme_bridge", False))
        if nvme_bridge:
            with_nvme = True
        mem_mb = "1024M" if smp > 1 else "512M"
        disk_args = (
            [
                "-device",
                "qemu-xhci",
                "-drive",
                f"if=none,id=usb1,format=raw,readonly=on,file={img}",
                "-device",
                "usb-storage,drive=usb1",
            ]
            if bus == "xhci"
            else ["-drive", f"if=virtio,format=raw,file={img}"]
        )
        nvme_img: Path | None = None
        nvme_meta: dict[str, object] = {}
        nvme_args: list[str] = []
        if with_nvme:
            nvme_img = tdir / "nvme.img"
            shutil.copyfile(img, nvme_img)
            nvme_meta = append_linux_ext4_partition(nvme_img)
            nvme_args = [
                "-drive",
                f"if=none,id=nv1,format=raw,file={nvme_img}",
            ]
            if nvme_bridge:
                nvme_args.extend(
                    [
                        "-device",
                        "pcie-root-port,id=rp1,chassis=1,slot=1",
                        "-device",
                        "nvme,bus=rp1,serial=fos-nvme-1,drive=nv1",
                    ]
                )
            else:
                nvme_args.extend(
                    [
                        "-device",
                        "nvme,serial=fos-nvme-1,drive=nv1",
                    ]
                )
        qemu_cmd = [
            qemu_bin,
            "-machine",
            "q35",
            "-smp",
            str(smp),
            "-cpu",
            "qemu64,+smep,+smap,+x2apic,+rdrand,+rdseed",
            "-m",
            mem_mb,
            "-display",
            "none",
            "-vga",
            "std",
            "-no-reboot",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={fw_path}",
            *vars_args,
            *disk_args,
            *nvme_args,
            "-serial",
            f"file:{serial_log}",
            "-monitor",
            f"unix:{mon_sock},server,nowait",
        ]
        if args.mode == "full":
            qemu_cmd.append("-no-shutdown")

        proc = subprocess.Popen(
            qemu_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + float(args.timeout)
        serial_text = ""
        timed_out = False
        try:
            if args.mode == "full":
                # Wait for terminal `FOS_BOOT:ready` (or any ` fail`) then capture GOP screendump!
                saw_terminal = False
                while time.monotonic() < deadline:
                    if serial_log.is_file():
                        serial_text = serial_log.read_text(encoding="utf-8", errors="replace")
                        if any(
                            ln.startswith("FOS_BOOT:ready ")
                            or (ln.startswith("FOS_BOOT:") and ln.rstrip().endswith(" fail"))
                            for ln in serial_text.splitlines()
                        ):
                            saw_terminal = True
                            time.sleep(0.4)
                            break
                    if proc.poll() is not None:
                        break
                    time.sleep(0.2)
                if not saw_terminal and proc.poll() is None:
                    timed_out = True
                if proc.poll() is None and mon_sock.exists():
                    try:
                        send_hmp(mon_sock, f"screendump {tmp_ppm}")
                        time.sleep(0.3)
                        send_hmp(mon_sock, "quit")
                    except (OSError, TimeoutError):
                        pass
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    timed_out = True
            else:
                try:
                    proc.wait(timeout=float(args.timeout))
                except subprocess.TimeoutExpired:
                    timed_out = True
            if serial_log.is_file():
                serial_text = serial_log.read_text(encoding="utf-8", errors="replace")
        finally:
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass

        stderr_text = proc.stderr.read() if proc.stderr else ""
        if args.mode == "oq60":
            vars_copy = img.with_suffix(".vars")
            vars_bytes = vars_copy.read_bytes() if vars_copy.is_file() else b""
            has_probe = b"FOS_OQ60:probe " in vars_bytes
            has_gop = b"FOS_OQ60:gop present=1 " in vars_bytes
            has_cpu = b"FOS_OQ60:cpu " in vars_bytes
            has_mem = b"FOS_OQ60:mem " in vars_bytes
            # Extract full ASCII OQ-60 payload (up to 2 KiB) from OVMF VARS store.
            snippet = ""
            pos = vars_bytes.find(b"FOS_OQ60:probe ")
            if pos >= 0:
                raw = vars_bytes[pos : pos + 2048]
                end = raw.find(b"\xff")
                if end >= 0:
                    raw = raw[:end]
                snippet = raw.rstrip(b"\x00").decode("utf-8", errors="replace")
            nvram_lines = [ln for ln in snippet.splitlines() if ln.strip()]
            parsed = parse_oq60_lines(nvram_lines)
            readiness = parsed["phase2_readiness"]
            probe_kv = parsed.get("probe") or {}
            ok = (
                not timed_out
                and proc.returncode == 0
                and has_probe
                and has_gop
                and has_cpu
                and has_mem
                and bool(readiness["gop_valid"])
                and probe_kv.get("attempt") == attempt
                and probe_kv.get("arch") == "x86_64"
                and bool(readiness["ready_for_phase2"])
                and int(readiness["acpi_count"]) >= 1
            )
            print(
                json.dumps(
                    {
                        "status": "passed" if ok else "failed",
                        "mode": "oq60",
                        "attempt": attempt,
                        "timed_out": timed_out,
                        "nvram_has_probe": has_probe,
                        "nvram_has_gop": has_gop,
                        "nvram_has_cpu": has_cpu,
                        "nvram_has_mem": has_mem,
                        "phase2_readiness": readiness,
                        "nvram_lines": nvram_lines,
                        "qemu_rc": proc.returncode,
                        "stderr": stderr_text.strip(),
                    },
                    indent=2,
                )
            )
            return 0 if ok else 1

        marker_lines = [
            ln for ln in serial_text.splitlines() if ln.lstrip(" \t").startswith("FOS_BOOT:")
        ]
        stages_ok, _boot_verdict = verify_boot_markers(serial_text, "x86_64", attempt)
        smp_lines = [
            ln for ln in serial_text.splitlines() if ln.lstrip(" \t").startswith("FOS_SMP:")
        ]
        smp_ok = verify_smp_start_lines(serial_text, "x86_64", attempt, smp)
        nvme_lines = [
            ln for ln in serial_text.splitlines() if ln.lstrip(" \t").startswith("FOS_NVME:")
        ]
        nvme_report: dict[str, object] = {"enabled": with_nvme, "bridge": nvme_bridge, "lines": nvme_lines}
        if with_nvme:
            nvme_sha_after = hashlib.sha256(nvme_img.read_bytes()).hexdigest() if nvme_img else ""
            readonly_unchanged = bool(nvme_meta.get("sha256")) and nvme_sha_after == nvme_meta["sha256"]
            probe_lines = [ln for ln in nvme_lines if ln.lstrip(" \t").startswith("FOS_NVME:probe ")]
            gpt_lines = [ln for ln in nvme_lines if ln.lstrip(" \t").startswith("FOS_NVME:gpt ")]
            fs_lines = [ln for ln in nvme_lines if ln.lstrip(" \t").startswith("FOS_NVME:fs ")]
            probe_ok = False
            gpt_ok = False
            fs_ok = False
            probe_detail: dict[str, object] = {}
            gpt_detail: dict[str, object] = {}
            fs_detail: dict[str, object] = {}
            if len(probe_lines) == 1:
                probe_ok, probe_detail = verify_nvme_probe_line(
                    probe_lines[0],
                    attempt,
                    int(nvme_meta["sector0_fnv1a64"]),
                    expect_nonzero_bus=nvme_bridge,
                )
            if len(gpt_lines) == 1:
                gpt_ok, gpt_detail = verify_nvme_gpt_line(
                    gpt_lines[0],
                    attempt,
                    expected_parts=int(nvme_meta["parts"]),
                    expected_esp=str(nvme_meta["esp_span"]),
                    expected_esp_fnv=int(nvme_meta["esp_fnv1a64"]),
                    expected_data=str(nvme_meta["data_span"]),
                    expected_linux=str(nvme_meta["linux_span"]),
                    expected_ext4=int(nvme_meta["ext4"]),
                    expected_ext4_bs=int(nvme_meta["ext4_bs"]),
                )
            if len(fs_lines) == 1:
                fs_ok, fs_detail = verify_nvme_fs_line(
                    fs_lines[0],
                    attempt,
                    arch="x86_64",
                    expected_fat=16,
                    expected_cfg_bytes=len(cfg_bytes),
                    expected_cfg_fnv=fnv1a64(cfg_bytes),
                    expected_efi_bytes=len(efi_bytes),
                    expected_ext4_ino=int(nvme_meta["ext4_ino"]),
                    expected_osrel_bytes=int(nvme_meta["osrel_bytes"]),
                    expected_osrel_fnv=int(nvme_meta["osrel_fnv1a64"]),
                    expected_os_id=str(nvme_meta["os_id"]),
                )
            nvme_ok = probe_ok and gpt_ok and fs_ok and readonly_unchanged
            nvme_report.update(
                {
                    "ok": nvme_ok,
                    "probe_ok": probe_ok,
                    "gpt_ok": gpt_ok,
                    "fs_ok": fs_ok,
                    "readonly_sha256_unchanged": readonly_unchanged,
                    "probe_detail": probe_detail,
                    "gpt_detail": gpt_detail,
                    "fs_detail": fs_detail,
                }
            )
        else:
            nvme_ok = len(nvme_lines) == 0
            nvme_report["ok"] = nvme_ok
        ppm_report: dict[str, object] = {"captured": False}
        if tmp_ppm.is_file():
            ppm_bytes = tmp_ppm.read_bytes()
            try:
                ppm_report = {"captured": True, **analyze_gop_ppm(ppm_bytes)}
            except ValueError as exc:
                ppm_report = {"captured": True, "rendered_ok": False, "error": str(exc)}
            if out_ppm_dest is not None:
                out_ppm_dest.parent.mkdir(parents=True, exist_ok=True)
                out_ppm_dest.write_bytes(ppm_bytes)
        ok = (
            (not timed_out)
            and proc.returncode == 0
            and stages_ok
            and smp_ok
            and nvme_ok
            and bool(ppm_report.get("rendered_ok"))
        )
        print(
            json.dumps(
                {
                    "status": "passed" if ok else "failed",
                    "mode": "full",
                    "attempt": attempt,
                    "timed_out": timed_out,
                    "smp": smp,
                    "bus": bus,
                    "stages_ok": stages_ok,
                    "smp_ok": smp_ok,
                    "nvme": nvme_report,
                    "smp_lines": smp_lines,
                    "marker_lines": marker_lines,
                    "ppm": ppm_report,
                    "out_ppm": str(out_ppm_dest) if out_ppm_dest is not None and tmp_ppm.is_file() else None,
                    "qemu_rc": proc.returncode,
                    "stderr": stderr_text.strip(),
                },
                indent=2,
            )
        )
        return 0 if ok else 1


def cmd_qemu_arm64_nvme_verify(args: argparse.Namespace) -> int:
    """Boot live QEMU `aarch64 -machine virt -cpu max` with PCIe NVMe containing GPT+ESP+DATA+ext4
    and verify 6-stage boot + `FOS_NVME:probe` + `FOS_NVME:gpt` + cryptographic read-only SHA-256."""
    qemu_bin = shutil.which("qemu-system-aarch64")
    fw_path = lab06.find_edk2_firmware("aarch64")
    efi_path = Path(args.efi)
    if qemu_bin is None or fw_path is None or not efi_path.is_file():
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "qemu": qemu_bin,
                    "firmware": fw_path,
                    "efi_exists": efi_path.is_file(),
                },
                indent=2,
            )
        )
        return 2
    efi_bytes = efi_path.read_bytes()
    try:
        depth, _ = frame_evidence.stack_depth(efi_bytes)
    except ValueError as err:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "reason": f"aarch64 static stack depth not bounded: {err}",
                },
                indent=2,
            )
        )
        return 1
    if depth > frame_evidence.STACK_BUDGET:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "reason": f"aarch64 stack depth {depth} > {frame_evidence.STACK_BUDGET}",
                },
                indent=2,
            )
        )
        return 1
    attempt, cfg_bytes = make_boot_cfg("full", args.attempt or "arm64-nvme-1")
    with tempfile.TemporaryDirectory(prefix="fos-arm64-nvme-", dir=os.getenv("BIG_SCRATCH") or None) as td:
        tdir = Path(td)
        boot_img = frm02.build_fat16_esp_image(
            tdir / "boot.img",
            efi_bytes,
            b"BOOTAA64EFI",
            cfg_bytes,
            disk_signature=0x464F5364,
            data=True,
        )
        nvme_img = tdir / "nvme.img"
        shutil.copyfile(boot_img, nvme_img)
        nvme_meta = append_linux_ext4_partition(nvme_img)
        try:
            res = subprocess.run(
                [
                    qemu_bin,
                    "-machine",
                    "virt",
                    "-cpu",
                    "max",
                    "-m",
                    "512M",
                    "-display",
                    "none",
                    "-no-reboot",
                    "-drive",
                    f"if=pflash,format=raw,readonly=on,file={fw_path}",
                    "-drive",
                    f"if=virtio,format=raw,file={boot_img}",
                    "-drive",
                    f"if=none,id=nv1,format=raw,file={nvme_img}",
                    "-device",
                    "nvme,serial=fos-nvme-arm64,drive=nv1",
                    "-serial",
                    "stdio",
                ],
                capture_output=True,
                text=True,
                timeout=float(args.timeout),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            print(
                json.dumps(
                    {
                        "status": "failed",
                        "arch": "aarch64",
                        "attempt": attempt,
                        "timed_out": True,
                        "marker_lines": [ln for ln in out_s.splitlines() if ln.lstrip(" \t").startswith("FOS_BOOT:")],
                        "stderr": err_s.strip(),
                    },
                    indent=2,
                )
            )
            return 1
        lines = res.stdout.splitlines()
        marker_lines = [ln for ln in lines if ln.lstrip(" \t").startswith("FOS_BOOT:")]
        stages_ok, _boot_verdict = verify_boot_markers(res.stdout, "aarch64", attempt)
        nvme_lines = [ln for ln in lines if ln.lstrip(" \t").startswith("FOS_NVME:")]
        probe_lines = [ln for ln in nvme_lines if ln.lstrip(" \t").startswith("FOS_NVME:probe ")]
        gpt_lines = [ln for ln in nvme_lines if ln.lstrip(" \t").startswith("FOS_NVME:gpt ")]
        fs_lines = [ln for ln in nvme_lines if ln.lstrip(" \t").startswith("FOS_NVME:fs ")]
        probe_ok, probe_detail = (
            verify_nvme_probe_line(
                probe_lines[0],
                attempt,
                int(nvme_meta["sector0_fnv1a64"]),
                arch="aarch64",
            )
            if len(probe_lines) == 1
            else (False, {"reason": "missing_probe_line"})
        )
        gpt_ok, gpt_detail = (
            verify_nvme_gpt_line(
                gpt_lines[0],
                attempt,
                arch="aarch64",
                expected_parts=int(nvme_meta["parts"]),
                expected_esp=str(nvme_meta["esp_span"]),
                expected_esp_fnv=int(nvme_meta["esp_fnv1a64"]),
                expected_data=str(nvme_meta["data_span"]),
                expected_linux=str(nvme_meta["linux_span"]),
                expected_ext4=int(nvme_meta["ext4"]),
                expected_ext4_bs=int(nvme_meta["ext4_bs"]),
            )
            if len(gpt_lines) == 1
            else (False, {"reason": "missing_gpt_line"})
        )
        fs_ok, fs_detail = (
            verify_nvme_fs_line(
                fs_lines[0],
                attempt,
                arch="aarch64",
                expected_fat=16,
                expected_cfg_bytes=len(cfg_bytes),
                expected_cfg_fnv=fnv1a64(cfg_bytes),
                expected_efi_bytes=len(efi_bytes),
                expected_ext4_ino=int(nvme_meta["ext4_ino"]),
                expected_osrel_bytes=int(nvme_meta["osrel_bytes"]),
                expected_osrel_fnv=int(nvme_meta["osrel_fnv1a64"]),
                expected_os_id=str(nvme_meta["os_id"]),
            )
            if len(fs_lines) == 1
            else (False, {"reason": "missing_fs_line"})
        )
        sha_after = hashlib.sha256(nvme_img.read_bytes()).hexdigest()
        readonly_unchanged = sha_after == nvme_meta["sha256"]
        ok = res.returncode == 0 and stages_ok and probe_ok and gpt_ok and fs_ok and readonly_unchanged
        print(
            json.dumps(
                {
                    "status": "passed" if ok else "failed",
                    "arch": "aarch64",
                    "attempt": attempt,
                    "stack_depth": depth,
                    "stack_budget": frame_evidence.STACK_BUDGET,
                    "stages_ok": stages_ok,
                    "nvme": {
                        "ok": probe_ok and gpt_ok and fs_ok and readonly_unchanged,
                        "probe_ok": probe_ok,
                        "gpt_ok": gpt_ok,
                        "fs_ok": fs_ok,
                        "readonly_sha256_unchanged": readonly_unchanged,
                        "lines": nvme_lines,
                        "probe_detail": probe_detail,
                        "gpt_detail": gpt_detail,
                        "fs_detail": fs_detail,
                    },
                    "marker_lines": marker_lines,
                    "qemu_rc": res.returncode,
                    "stderr": res.stderr.strip(),
                },
                indent=2,
            )
        )
        return 0 if ok else 1


def cmd_build_usb_image(args: argparse.Namespace) -> int:
    """Build a standalone 10 MiB GPT + FAT16 EFI System Partition image file for USB/VM boot.

    Never writes to a raw block device (refuses non-regular /dev/* paths); prints the exact
    SHA-256 and a verbatim `dd` command for owner review if flashing a removable USB drive.
    """
    efi_path = Path(args.efi)
    try:
        out_path = _validate_out_file(Path(args.out))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not efi_path.is_file():
        print(f"error: EFI binary not found: {efi_path}", file=sys.stderr)
        return 2
    if out_path.exists():
        print(f"error: output image already exists (refusing overwrite): {out_path}", file=sys.stderr)
        return 2
    efi_bytes = efi_path.read_bytes()
    try:
        depth, _ = frame_evidence.stack_depth_x86(efi_bytes)
    except ValueError as err:
        print(f"error: static stack depth not bounded: {err}", file=sys.stderr)
        return 1
    if depth > frame_evidence.STACK_BUDGET:
        print(
            f"error: static stack depth {depth} exceeds EDK2 budget {frame_evidence.STACK_BUDGET}",
            file=sys.stderr,
        )
        return 1
    attempt, cfg_bytes = make_boot_cfg(args.mode, args.attempt)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    frm02.build_fat16_esp_image(
        out_path,
        efi_bytes,
        b"BOOTX64 EFI",
        cfg_bytes,
        disk_signature=0x464F5355,
        data=True,
    )
    img_bytes = out_path.read_bytes()
    print(
        json.dumps(
            {
                "status": "built",
                "mode": args.mode,
                "attempt": attempt,
                "image": str(out_path.resolve()),
                "image_bytes": len(img_bytes),
                "image_sha256": hashlib.sha256(img_bytes).hexdigest(),
                "efi_sha256": hashlib.sha256(efi_bytes).hexdigest(),
                "stack_depth": depth,
                "stack_budget": frame_evidence.STACK_BUDGET,
                "boot_cfg": cfg_bytes.decode("ascii"),
            },
            indent=2,
        )
    )
    return 0


def cmd_unit() -> int:
    # 1. NVRAM efivar decoder & Phase 2 readiness check (passing + fail-closed controls).
    raw = (7).to_bytes(4, "little") + (
        b"FOS_OQ60:probe arch=x86_64 attempt=omarchy-oq60-1 text=0x7a000000..0x7a0c0000 acpi_rsdp=0x1234 efi_rng=1 ecam=1 ecam_base=0xe0000000\n"
        b"FOS_OQ60:gop present=1 valid=1 base=0xc0000000 size=0x1700000 width=3000 height=2000 stride=3008 fmt=bgrx\n"
        b"FOS_OQ60:cpu req_ok=1 lm=1 nx=1 smep=1 smap=1 x2apic=1 rdrand=1 rdseed=1 tsc_deadline=1 invtsc=1 phys_bits=39\n"
        b"FOS_OQ60:mem present=1 descs=120 stride=48 conv=14 usable=14 conv_attr=0xf low_pages=100000 max_conv_end=0x27fffffff text_below_3g=1 rsdp_type=9\n"
        b"FOS_ACPI:madt arch=x86_64 attempt=omarchy-oq60-1 ok\n\x00"
    )
    dec = decode_efivar_bytes(raw)
    readiness = dec["parsed"]["phase2_readiness"]
    assert (
        dec["attributes"] == "0x00000007"
        and dec["has_probe"]
        and dec["has_gop"]
        and dec["has_cpu"]
        and dec["has_mem"]
        and readiness["ready_for_phase2"] is True
        and readiness["gop_valid"] is True
        and readiness["blockers"] == []
    ), dec

    # Fail-closed readiness: UEFI EFI_MEMORY_XP attribute rejecting conventional RAM.
    xp_block = parse_oq60_lines(
        [
            "FOS_OQ60:probe arch=x86_64 attempt=sb text=0x70000000..0x700c0000 acpi_rsdp=0x90000 efi_rng=1 ecam=1 ecam_base=0xe0000000",
            "FOS_OQ60:gop present=1 valid=1 base=0xc0000000 size=0x1700000 width=3000 height=2000 stride=3008 fmt=bgrx",
            "FOS_OQ60:cpu req_ok=1 lm=1 nx=1 smep=1 smap=1 x2apic=1 rdrand=1 rdseed=1 tsc_deadline=1 invtsc=1 phys_bits=39",
            "FOS_OQ60:mem present=1 descs=90 stride=48 conv=12 usable=0 conv_attr=0x400f low_pages=0 max_conv_end=0x27fffffff text_below_3g=1 rsdp_type=9",
        ]
    )["phase2_readiness"]
    assert xp_block["ready_for_phase2"] is False, xp_block
    assert any("0x400f" in b for b in xp_block["blockers"]), xp_block

    # Fail-closed readiness: EFI text loaded above 3 GiB or missing CPU feature.
    hi_text = parse_oq60_lines(
        [
            "FOS_OQ60:probe arch=x86_64 attempt=sb text=0xd0000000..0xd00c0000 acpi_rsdp=0x90000 efi_rng=1 ecam=1 ecam_base=0xe0000000",
            "FOS_OQ60:cpu req_ok=0 lm=1 nx=1 smep=1 smap=0 x2apic=1 rdrand=1 rdseed=0 tsc_deadline=1 invtsc=1 phys_bits=39",
            "FOS_OQ60:mem present=1 descs=90 stride=48 conv=12 usable=12 conv_attr=0xf low_pages=50000 max_conv_end=0x27fffffff text_below_3g=0 rsdp_type=9",
        ]
    )["phase2_readiness"]
    assert hi_text["ready_for_phase2"] is False and len(hi_text["blockers"]) == 2, hi_text

    # Fail-closed readiness: recorded loader failure persisted in FosOq60 NVRAM.
    fail_nvram = decode_efivar_bytes(
        (7).to_bytes(4, "little")
        + b"FOS_BOOT:loader arch=x86_64 attempt=omarchy-native-1 reason=no_free_frames fail\n"
    )
    assert (
        fail_nvram["parsed"]["phase2_readiness"]["ready_for_phase2"] is False
        and any("no_free_frames" in b for b in fail_nvram["parsed"]["phase2_readiness"]["blockers"])
    ), fail_nvram

    # 2. BOOT.CFG generator & invalid attempt refusal.
    att, cfg = make_boot_cfg("oq60", None)
    assert att == "omarchy-oq60-1" and cfg == b"attempt=omarchy-oq60-1\nprobe_firmware=1\n"
    try:
        make_boot_cfg("full", "bad attempt with spaces")
        raise AssertionError("invalid attempt should have failed")
    except ValueError:
        pass

    # 3. Synthetic PPM analyzer (both passing screen and seeded failure / blank screen).
    w, h = 64, 32
    pixels = bytearray()
    for y in range(h):
        for x in range(w):
            if y < 10:
                rgb = RGB_BANNER_FG if (x % 2 == 0 and y < 4) else RGB_BANNER_BG
            elif y < 22 and x < 30:
                rgb = RGB_OK
            else:
                rgb = RGB_BG
            pixels.extend(rgb)
    good_ppm = f"P6\n{w} {h}\n255\n".encode("ascii") + bytes(pixels)
    rep = analyze_gop_ppm(good_ppm)
    assert rep["rendered_ok"], rep

    # Seeded defect: blank screen must fail closed.
    blank_ppm = f"P6\n{w} {h}\n255\n".encode("ascii") + bytes(RGB_BG) * (w * h)
    assert not analyze_gop_ppm(blank_ppm)["rendered_ok"]

    # Seeded defect: red fail pixels must fail closed.
    fail_pixels = bytearray(pixels)
    fail_pixels[0:3] = bytes(RGB_FAIL)
    fail_ppm = f"P6\n{w} {h}\n255\n".encode("ascii") + bytes(fail_pixels)
    assert not analyze_gop_ppm(fail_ppm)["rendered_ok"]

    # 4. NVMe marker verification (positive + digest mismatch + bridge bus check).
    sample_sector = bytes([0x42]) * 510 + b"\x55\xaa"
    sample_digest = fnv1a64(sample_sector)
    good_nvme = (
        f"FOS_NVME:probe arch=x86_64 attempt=nv1 at=0000:01:00.0 id=1b36:0010 "
        f"ver=1.4 model=QEMU_NVMe_Ctrl ns=1 sectors=10240 lba_bytes=512 mbr=1 "
        f"sector0_fnv1a64={sample_digest:016x} ok"
    )
    ok_nvme, det_nvme = verify_nvme_probe_line(
        good_nvme, "nv1", sample_digest, expect_nonzero_bus=True
    )
    assert ok_nvme, det_nvme
    bad_nvme, _ = verify_nvme_probe_line(good_nvme, "nv1", sample_digest ^ 1)
    assert not bad_nvme
    bus0_nvme = good_nvme.replace("at=0000:01:00.0", "at=0000:00:04.0")
    bus0_fail, _ = verify_nvme_probe_line(
        bus0_nvme, "nv1", sample_digest, expect_nonzero_bus=True
    )
    assert not bus0_fail

    # 5. NVMe GPT + ESP + ext4 marker verification (positive + mismatch controls).
    esp_digest = fnv1a64(b"esp-boot-sector" + bytes(497))
    good_gpt = (
        f"FOS_NVME:gpt arch=aarch64 attempt=nv1 at=0000:00:04.0 parts=3 esp=2048+6144 "
        f"esp_sig=1 esp_fnv1a64={esp_digest:016x} data=8192+1024 linux=9216+990 "
        f"ext4=1 ext4_bs=4096 ok"
    )
    ok_gpt, det_gpt = verify_nvme_gpt_line(
        good_gpt,
        "nv1",
        arch="aarch64",
        expected_parts=3,
        expected_esp="2048+6144",
        expected_esp_fnv=esp_digest,
        expected_data="8192+1024",
        expected_linux="9216+990",
        expected_ext4=1,
        expected_ext4_bs=4096,
    )
    assert ok_gpt, det_gpt
    bad_gpt_esp, _ = verify_nvme_gpt_line(
        good_gpt,
        "nv1",
        arch="aarch64",
        expected_parts=3,
        expected_esp="2048+6144",
        expected_esp_fnv=esp_digest ^ 1,
        expected_data="8192+1024",
        expected_linux="9216+990",
        expected_ext4=1,
        expected_ext4_bs=4096,
    )
    assert not bad_gpt_esp
    bad_gpt_ext4, _ = verify_nvme_gpt_line(
        good_gpt,
        "nv1",
        arch="aarch64",
        expected_parts=3,
        expected_esp="2048+6144",
        expected_esp_fnv=esp_digest,
        expected_data="8192+1024",
        expected_linux="9216+990",
        expected_ext4=1,
        expected_ext4_bs=1024,
    )
    assert not bad_gpt_ext4

    # 6. NVMe FAT + ext4 FS marker verification (positive + digest & os_id mismatch controls).
    sample_cfg = b"attempt=nv1\n"
    sample_osrel = b'NAME="FrankenOS NVMe"\nID=frankenos-nvme\n'
    good_fs = (
        f"FOS_NVME:fs arch=x86_64 attempt=nv1 at=0000:01:00.0 fat=16 "
        f"cfg_bytes={len(sample_cfg)} cfg_fnv1a64={fnv1a64(sample_cfg):016x} "
        f"efi_bytes=949248 ext4_ino=16 osrel_bytes={len(sample_osrel)} "
        f"osrel_fnv1a64={fnv1a64(sample_osrel):016x} os_id=frankenos-nvme ok"
    )
    ok_fs, det_fs = verify_nvme_fs_line(
        good_fs,
        "nv1",
        arch="x86_64",
        expected_fat=16,
        expected_cfg_bytes=len(sample_cfg),
        expected_cfg_fnv=fnv1a64(sample_cfg),
        expected_efi_bytes=949248,
        expected_ext4_ino=16,
        expected_osrel_bytes=len(sample_osrel),
        expected_osrel_fnv=fnv1a64(sample_osrel),
        expected_os_id="frankenos-nvme",
    )
    assert ok_fs, det_fs
    bad_fs_cfg, _ = verify_nvme_fs_line(
        good_fs,
        "nv1",
        arch="x86_64",
        expected_fat=16,
        expected_cfg_bytes=len(sample_cfg),
        expected_cfg_fnv=fnv1a64(sample_cfg) ^ 1,
        expected_efi_bytes=949248,
        expected_ext4_ino=16,
        expected_osrel_bytes=len(sample_osrel),
        expected_osrel_fnv=fnv1a64(sample_osrel),
        expected_os_id="frankenos-nvme",
    )
    assert not bad_fs_cfg
    bad_fs_id, _ = verify_nvme_fs_line(
        good_fs,
        "nv1",
        arch="x86_64",
        expected_fat=16,
        expected_cfg_bytes=len(sample_cfg),
        expected_cfg_fnv=fnv1a64(sample_cfg),
        expected_efi_bytes=949248,
        expected_ext4_ino=16,
        expected_osrel_bytes=len(sample_osrel),
        expected_osrel_fnv=fnv1a64(sample_osrel),
        expected_os_id="arch",
    )
    assert not bad_fs_id

    # 7. Unicode superscript digit rejection & malformed PPM header refusal.
    unicode_nvme = good_nvme.replace("ns=1", "ns=²")
    ok_uni_nvme, _ = verify_nvme_probe_line(unicode_nvme, "nv1", sample_digest)
    assert not ok_uni_nvme
    uni_oq60 = parse_oq60_lines(
        [
            "FOS_OQ60:probe arch=x86_64 attempt=sb ecam=²",
            "FOS_OQ60:cpu req_ok=1",
            "FOS_OQ60:mem present=1 conv=² usable=² low_pages=² text_below_3g=1",
        ]
    )["phase2_readiness"]
    assert uni_oq60["ready_for_phase2"] is False and uni_oq60["ecam_windows"] == 0
    try:
        parse_ppm_p6(b"P6\nabc 1\n255\n\x00\x00\x00")
        raise AssertionError("malformed PPM header should have raised ValueError")
    except ValueError:
        pass
    for bad_ppm in (b"P64 1\n255\n\x00\x00\x00", b"P6\n20000 1\n255\n"):
        try:
            parse_ppm_p6(bad_ppm)
            raise AssertionError(f"invalid PPM {bad_ppm!r} should have raised ValueError")
        except ValueError:
            pass
    for bad_bdf in ("0000:0:00.0", "0000:000:00.0", "0000:zz:00.0", ":::"):
        bad_line = good_nvme.replace("at=0000:01:00.0", f"at={bad_bdf}")
        ok_bdf, _ = verify_nvme_probe_line(bad_line, "nv1", sample_digest, expect_nonzero_bus=True)
        assert not ok_bdf, bad_bdf
    try:
        make_boot_cfg("full", "omarchy-²")
        raise AssertionError("non-ASCII attempt should have failed")
    except ValueError:
        pass
    with tempfile.TemporaryDirectory(prefix="fos-omarchy-unit-") as unit_td:
        utd = Path(unit_td)
        assert _validate_out_file(utd / "ok.img") == (utd / "ok.img").resolve()
        link_path = utd / "sym.img"
        link_path.symlink_to(utd / "target.img")
        for bad_out in (Path("//dev/null"), Path("/dev"), Path("/dev/./sda"), link_path, utd):
            try:
                _validate_out_file(bad_out)
                raise AssertionError(f"bad output path {bad_out} should have been refused")
            except ValueError:
                pass

    # 8. Strict duplicate-key, ordered-boot-marker, and SMP start verification controls.
    dup_nvme = good_nvme.replace(" ok", " ns=99 ok")
    assert not verify_nvme_probe_line(dup_nvme, "nv1", sample_digest, expect_nonzero_bus=True)[0]
    malformed_nvme = good_nvme.replace(" ok", " stray_token ok")
    assert not verify_nvme_probe_line(malformed_nvme, "nv1", sample_digest, expect_nonzero_bus=True)[0]
    dup_gpt = good_gpt.replace(" ok", " ext4=0 ok")
    assert not verify_nvme_gpt_line(
        dup_gpt, "nv1", arch="aarch64", expected_parts=3, expected_esp="2048+6144",
        expected_esp_fnv=esp_digest, expected_data="8192+1024", expected_linux="9216+990",
        expected_ext4=1, expected_ext4_bs=4096,
    )[0]
    dup_fs = good_fs.replace(" ok", " fat=32 ok")
    assert not verify_nvme_fs_line(
        dup_fs, "nv1", arch="x86_64", expected_fat=16, expected_cfg_bytes=len(sample_cfg),
        expected_cfg_fnv=fnv1a64(sample_cfg), expected_efi_bytes=949248, expected_ext4_ino=16,
        expected_osrel_bytes=len(sample_osrel), expected_osrel_fnv=fnv1a64(sample_osrel),
        expected_os_id="frankenos-nvme",
    )[0]
    dup_oq60 = parse_oq60_lines(
        [
            "FOS_OQ60:probe arch=x86_64 attempt=sb attempt=sb2 ecam=1",
            "FOS_OQ60:cpu req_ok=1",
            "FOS_OQ60:mem present=1 conv=12 usable=12 low_pages=50000 text_below_3g=1",
        ]
    )["phase2_readiness"]
    assert dup_oq60["ready_for_phase2"] is False and any("malformed_oq60_line" in b for b in dup_oq60["blockers"])
    valid_boot = lab06.make_valid_marker_stream("x86_64", "om1")
    assert verify_boot_markers(valid_boot, "x86_64", "om1")[0]
    boot_lines_list = valid_boot.splitlines()
    swapped_boot = "\n".join([boot_lines_list[0], boot_lines_list[2], boot_lines_list[1], *boot_lines_list[3:]]) + "\n"
    assert not verify_boot_markers(swapped_boot, "x86_64", "om1")[0]
    dup_stage_boot = valid_boot + boot_lines_list[-1] + "\n"
    assert not verify_boot_markers(dup_stage_boot, "x86_64", "om1")[0]
    foreign_boot = valid_boot + "FOS_BOOT:loader arch=aarch64 attempt=other ok\n"
    assert not verify_boot_markers(foreign_boot, "x86_64", "om1")[0]
    good_smp = "FOS_SMP:start arch=x86_64 attempt=om1 listed=4 started=3 online=4 ok\n"
    assert verify_smp_start_lines(good_smp, "x86_64", "om1", 4)
    assert not verify_smp_start_lines(good_smp.replace("attempt=om1", "attempt=other"), "x86_64", "om1", 4)
    assert not verify_smp_start_lines(good_smp + good_smp, "x86_64", "om1", 4)
    assert not verify_smp_start_lines(good_smp.replace(" ok", " online=4 ok"), "x86_64", "om1", 4)
    assert not verify_smp_start_lines(good_smp + "FOS_SMP:extra fail\n", "x86_64", "om1", 4)
    assert not verify_smp_start_lines("FOS_SMP:start arch=x86_64 attempt=om1 fail\n", "x86_64", "om1", 1)

    print(json.dumps({"status": "passed", "mode": "unit", "checks": 36}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only bare-metal preflight, dry-run staging planner, and QEMU GOP verifier for omarchy."
    )
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit tests")
    sub = parser.add_subparsers(dest="cmd")

    p_probe = sub.add_parser("probe", help="Read-only SSH UEFI/hardware/Secure-Boot/NVRAM probe")
    p_probe.add_argument("--host", default=DEFAULT_HOST)
    p_probe.add_argument("--timeout", type=float, default=6.0)

    p_nvram = sub.add_parser("read-nvram", help="Read and decode FosOq60 EFI variable over SSH")
    p_nvram.add_argument("--host", default=DEFAULT_HOST)
    p_nvram.add_argument("--timeout", type=float, default=6.0)

    p_plan = sub.add_parser("plan-stage", help="Validate EFI locally and emit verbatim commands for owner approval")
    p_plan.add_argument("--efi", type=Path, default=DEFAULT_EFI)
    p_plan.add_argument("--mode", choices=("oq60", "full"), default="oq60")
    p_plan.add_argument("--attempt", default=None)
    p_plan.add_argument("--host", default=DEFAULT_HOST)
    p_plan.add_argument("--esp", default="/boot")
    p_plan.add_argument("--esp-disk", default="/dev/nvme0n1")
    p_plan.add_argument("--esp-part", default="1")

    p_qemu = sub.add_parser("qemu-gop-verify", help="Boot local QEMU Q35+OVMF with -vga std and verify rendered GOP pixels")
    p_qemu.add_argument("--efi", type=Path, default=DEFAULT_EFI)
    p_qemu.add_argument("--mode", choices=("full", "oq60"), default="full")
    p_qemu.add_argument("--attempt", default=None)
    p_qemu.add_argument("--smp", type=int, default=1, help="Logical CPUs for QEMU guest (e.g., 4 for Surface Book parity)")
    p_qemu.add_argument("--bus", choices=("virtio", "xhci"), default="virtio", help="Disk bus (virtio or xhci USB)")
    p_qemu.add_argument("--nvme", action="store_true", help="Attach a live PCIe NVMe controller and verify strictly read-only FOS_NVME:probe")
    p_qemu.add_argument("--nvme-bridge", action="store_true", help="Place the PCIe NVMe controller behind a pcie-root-port on Bus 1 (Surface Book topology)")
    p_qemu.add_argument("--out-ppm", type=Path, default=None)
    p_qemu.add_argument("--timeout", type=float, default=45.0)

    p_arm = sub.add_parser(
        "qemu-arm64-nvme-verify",
        help="Boot live QEMU aarch64 virt -cpu max with PCIe NVMe GPT+ESP+ext4 and verify read-only",
    )
    p_arm.add_argument("--efi", type=Path, default=DEFAULT_ARM64_EFI)
    p_arm.add_argument("--attempt", default=None)
    p_arm.add_argument("--timeout", type=float, default=45.0)

    p_usb = sub.add_parser(
        "build-usb-image",
        help="Build a standalone GPT+FAT16 UEFI disk image file (never writes to /dev/*)",
    )
    p_usb.add_argument("--efi", type=Path, default=DEFAULT_EFI)
    p_usb.add_argument("--mode", choices=("oq60", "full"), default="full")
    p_usb.add_argument("--attempt", default=None)
    p_usb.add_argument("--out", type=Path, required=True)

    args = parser.parse_args()
    if args.unit:
        return cmd_unit()
    if hasattr(args, "timeout") and not (math.isfinite(args.timeout) and args.timeout > 0):
        parser.error("--timeout must be a positive finite number")
    if args.cmd == "probe":
        return cmd_probe(args)
    if args.cmd == "read-nvram":
        return cmd_read_nvram(args)
    if args.cmd == "plan-stage":
        return cmd_plan_stage(args)
    if args.cmd == "qemu-gop-verify":
        return cmd_qemu_gop_verify(args)
    if args.cmd == "qemu-arm64-nvme-verify":
        return cmd_qemu_arm64_nvme_verify(args)
    if args.cmd == "build-usb-image":
        return cmd_build_usb_image(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
