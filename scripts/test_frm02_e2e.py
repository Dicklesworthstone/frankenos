#!/usr/bin/env python3
r"""FRM.02 G0 live QEMU x86_64 early bring-up verification harness (`fos-2u1kb`: `fos-64e`, `fos-721`, `fos-how`).

Builds a pure-Python FAT16 EFI System Partition image containing the freestanding
`fos-boot.efi` (`x86_64-unknown-uefi`) binary and `\EFI\FOS\BOOT.CFG`,
boots REAL headless `qemu-system-x86_64` under EDK2 UEFI firmware, and judges the
captured COM1 `FOS_BOOT:` marker stream using `LAB.06` (`scripts/check_lab06.py`).

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every frozen live QEMU + negative control case passed)
  1 = failed (at least one case failed or guest hung)
  2 = did-not-run (missing QEMU, missing EDK2 firmware, or missing compiled `fos-boot.efi`;
      or, with no case failed, a case whose deadline passed before the firmware handed over)
"""

from __future__ import annotations

import argparse
from collections import Counter
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zlib

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import frame_evidence  # noqa: E402

DEFAULT_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
EXPECTED = (
    "fos-64e-721-clean-boot-rdrand", "fos-64e-masked-smap-refused", "fos-64e-masked-nx-refused",
    "fos-64e-no-entropy-refused", "fos-64e-efi-virtio-rng-without-rdrand",
    "fos-how-clean-repeat-fresh-attempt", "fos-m65l-q35-two-sockets-numa", "fos-64e-truncated-boot-info",
    "fos-n2tl3-usable-overlaps-kernel",
    "fos-n2tl3-x86_64-granule",
    "fos-bx7y4-x86_64-loaded-wx", "fos-bx7y4-x86_64-loaded-entry", "fos-bx7y4-x86_64-loaded-trap",
    "fos-bx7y4-x86_64-loaded-status", "fos-yyv4z-x86_64-loaded-divide",
    "fos-gmu0o.3.3-x86_64-loaded-kernel", "fos-lbmwn-x86_64-kill-restart",
    "fos-lsuqz-x86_64-linux-restart", "fos-w6o81-x86_64-disk-stands-still",
    "fos-nfxov-x86_64-service", "fos-nfxov-x86_64-service-received", "fos-nfxov-x86_64-service-dispatched",
    "fos-nfxov-x86_64-service-suspended",
    "fos-n2tl3-x86_64-kernel", "fos-n2tl3-x86_64-bootfs",
    "fos-n2tl3-x86_64-manifest", "fos-n2tl3-x86_64-signature", "fos-n2tl3-x86_64-handoff",
    "fos-n2tl3-x86_64-unsigned",
    "fos-n2tl3-x86_64-certificate", "fos-n2tl3-x86_64-release", "fos-n2tl3-x86_64-other-slot",
    "fos-n2tl3-x86_64-rollback", "fos-n2tl3-x86_64-unselected", "fos-n2tl3-x86_64-cross-isa",
    "fos-n2tl3-x86_64-no-chain", "fos-n2tl3-x86_64-oversize",
    "fos-n2tl3-x86_64-journal-mac", "fos-n2tl3-x86_64-no-journal", "fos-n2tl3-x86_64-journal-gen",
    "fos-n2tl3-x86_64-journal-floor", "fos-n2tl3-x86_64-journal-image", "fos-n2tl3-x86_64-journal-trial",
    "fos-721-judge-rejects-dropped-trap", "fos-721-judge-rejects-stale-attempt",
    "fos-721-judge-rejects-silent-exit",
)


def safe_scratch_base() -> Path:
    candidates: list[Path] = []
    if os.environ.get("BIG_SCRATCH"):
        candidates.append(Path(os.environ["BIG_SCRATCH"]))
    candidates.append(Path("/Volumes/SANDISK_SSD/scratch"))
    candidates.append(Path(tempfile.gettempdir()))
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved != ROOT and ROOT not in resolved.parents:
            return resolved
    return Path("/tmp")


def current_git_tree(*additional_paths: str) -> str:
    # check.sh runs in a git-archive export. The parent verifies all exported
    # files against the worker receipt independently of this correlation tag.
    if not (ROOT / ".git").exists() and os.environ.get("FOS_FRAME_RUN"):
        return os.environ.get("FOS_SOURCE_TREE", "unbound")
    # The EFI is a separate input identified by its full digest. Only
    # attribute the runner and its sources to a matching index snapshot.
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "write-tree"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode:
        return "unbound"
    tree = proc.stdout.strip()
    paths = ["crates/frame", "scripts/check_lab06.py", "scripts/check_frm01.py",
             "scripts/test_frm02_e2e.py", "scripts/test_frm03_e2e.py", "scripts/frame_evidence.py",
             *additional_paths]
    matches = subprocess.run(["git", "-C", str(ROOT), "diff", "--quiet", tree, "--", *paths],
                             capture_output=True, timeout=15)
    return tree if matches.returncode == 0 else "unbound"


def suite_run(prefix: str) -> str:
    landing = os.environ.get("FOS_FRAME_RUN")
    return prefix + "-" + (uuid.UUID(landing).hex if landing else uuid.uuid4().hex[:8])


STAGING_TAMPERS = {
    "kernel": ("KERNEL  ELF", -1, "kernel_digest"),
    "bootfs": ("BOOTFS  BIN", -1, "bootfs_digest"),
    "manifest": ("BOOT    SIG", 16, "probe_signature_invalid"),
    "signature": ("BOOT    SIG", 239, "probe_signature_invalid"),
    "handoff": ("BOOTINFOBIN", 120, "boot_info_digest"),
    "unsigned": ("BOOT    SIG", None, "missing_probe_file"),
    "certificate": ("BOOT    SIG", 312, "certificate_signature"),
    "release": ("BOOT    SIG", 511, "release_signature"),
}
JOURNAL_TAMPERS = {
    "journal-mac": ("COLD    BIN", 511, "journal_mac"),
    "no-journal": ("COLD    BIN", None, "missing_probe_file"),
}
TAMPERS = {**STAGING_TAMPERS, **JOURNAL_TAMPERS}
# Preserve the boot sequence in the receipt, regardless of mutation technique.
REFUSALS = {
    **{name: reason for name, (_, _, reason) in STAGING_TAMPERS.items()},
    "other-slot": "release_slot", "rollback": "release_rollback", "unselected": "release_selection",
    "cross-isa": "release_isa", "no-chain": "release_framing", "oversize": "release_framing",
    **{name: reason for name, (_, _, reason) in JOURNAL_TAMPERS.items()},
    "journal-gen": "journal_generation", "journal-floor": "journal_floor",
    "journal-image": "journal_payload", "journal-trial": "journal_state",
}


def probe_inputs(arch, wire, case):
    variant = case.removeprefix(f"fos-n2tl3-{arch}-")
    signed_variant = variant if variant in ("other-slot", "rollback", "unselected") else "selected"
    files = frm01.staging_files(arch, signed_variant)
    files["BOOTINFOBIN"] = wire
    signed = files["BOOT    SIG"]
    if variant == "cross-isa":
        other = frm01.staging_files("aarch64" if arch == "x86_64" else "x86_64")
        files["BOOT    SIG"] = signed[:240] + other["BOOT    SIG"][240:]
    elif variant == "no-chain":
        files["BOOT    SIG"] = signed[:240]
    elif variant == "oversize":
        files["BOOT    SIG"] = signed + b"\0"
    elif variant in ("journal-gen", "journal-floor", "journal-image", "journal-trial"):
        files["COLD    BIN"] = frm01.cold_segment(files["KERNEL  ELF"], files["BOOTFS  BIN"], variant)
    elif variant in TAMPERS:
        filename, offset, _ = TAMPERS[variant]
        if offset is None:
            files.pop(filename)
        else:
            altered = bytearray(files[filename])
            altered[offset] ^= 1
            files[filename] = bytes(altered)
    return files


def build_fat16_esp_image(
    dest: Path,
    efi_bytes: bytes,
    efi_filename_83: bytes,
    boot_cfg_bytes: bytes,
    probe: dict[str, bytes] | None = None,
    *,
    disk_signature: int,
    data: bool = True,
) -> Path:
    """Create a 10 MiB GPT disk with one FAT16 EFI System Partition in pure Python, laid out as
    UEFI writes one: a protective MBR, the primary header at LBA 1 and 128 entries at LBA 2 to
    33, and the backup array and header at the end. With `data`, an empty FrankenOS data
    partition of 1024 blocks follows the ESP, for the guest's first write. The disk signature
    also sets the FAT volume serial and seeds every GUID, so sector 0 and the partition's first
    block vary per case and a guest's read of them, and its write, is fresh."""
    if efi_filename_83 not in (b"BOOTX64 EFI", b"BOOTAA64EFI"):
        raise ValueError("wrong EFI boot filename")
    if problem := lab06.esp_room_problem([len(part) for part in (efi_bytes, boot_cfg_bytes, *(probe or {}).values())]):
        # fos-ourhk: whichever suite wanted this disk, it ends as failed (exit 1) and says both sizes.
        raise SystemExit(f"status=failed {problem}")
    sector_size = 512
    part_start_lba = 2048
    part_sectors = lab06.ESP_SECTORS
    total_sectors = part_start_lba + part_sectors + 2048  # room for the backup GPT
    rsvd_sectors = 1
    num_fats = 2
    fat_sectors = lab06.ESP_FAT_SECTORS
    root_entries = 512
    root_sectors = (root_entries * 32) // sector_size  # 32
    data_start_rel = rsvd_sectors + num_fats * fat_sectors + root_sectors  # 161

    img = bytearray(total_sectors * sector_size)

    # 1. Protective MBR, then the primary and backup GPT naming the EFI System Partition.
    img[446 : 446 + 16] = struct.pack("<BBBBBBBBII", 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF,
                                      1, min(total_sectors - 1, 0xFFFF_FFFF))
    struct.pack_into("<I", img, 440, disk_signature)
    img[510] = 0x55
    img[511] = 0xAA
    seed = disk_signature.to_bytes(4, "little")
    disk_guid = hashlib.sha256(b"frm02 disk " + seed).digest()[:16]
    part_guid = hashlib.sha256(b"frm02 esp " + seed).digest()[:16]
    entries = bytearray(GPT_ENTRIES * 128)
    struct.pack_into("<16s16sQQQ", entries, 0, ESP_TYPE, part_guid, part_start_lba,
                     part_start_lba + part_sectors - 1, 0)
    entries[56:128] = "EFI System".encode("utf-16-le").ljust(72, b"\0")
    if data:
        data_guid = hashlib.sha256(b"frm02 data " + seed).digest()[:16]
        data_first = part_start_lba + part_sectors
        struct.pack_into("<16s16sQQQ", entries, 128, DATA_TYPE, data_guid, data_first, data_first + 1023, 0)
        entries[128 + 56 : 256] = "DATA".encode("utf-16-le").ljust(72, b"\0")
    entries_crc = zlib.crc32(entries)

    def gpt_header(own: int, other: int, entry_lba: int) -> bytes:
        header = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x0001_0000, 92, 0, 0, own,
                                       other, 34, total_sectors - 34, disk_guid, entry_lba,
                                       GPT_ENTRIES, 128, entries_crc))
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        return bytes(header)

    backup = total_sectors - 33
    img[sector_size : sector_size + 92] = gpt_header(1, total_sectors - 1, 2)
    img[2 * sector_size : 2 * sector_size + len(entries)] = entries
    img[backup * sector_size : backup * sector_size + len(entries)] = entries
    last = (total_sectors - 1) * sector_size
    img[last : last + 92] = gpt_header(total_sectors - 1, 1, backup)

    p_off = part_start_lba * sector_size

    # 2. FAT16 BIOS Parameter Block.
    bpb = bytearray(sector_size)
    bpb[0:3] = b"\xEB\x3C\x90"
    bpb[3:11] = b"FRANKEN "
    struct.pack_into("<H", bpb, 11, sector_size)
    bpb[13] = 1  # sectors per cluster
    struct.pack_into("<H", bpb, 14, rsvd_sectors)
    bpb[16] = num_fats
    struct.pack_into("<H", bpb, 17, root_entries)
    struct.pack_into("<H", bpb, 19, part_sectors)
    bpb[21] = 0xF8
    struct.pack_into("<H", bpb, 22, fat_sectors)
    struct.pack_into("<H", bpb, 24, 63)
    struct.pack_into("<H", bpb, 26, 255)
    struct.pack_into("<I", bpb, 28, part_start_lba)
    bpb[36] = 0x80
    bpb[38] = 0x29
    struct.pack_into("<I", bpb, 39, disk_signature)
    bpb[43:54] = b"FRANKENOS  "
    bpb[54:62] = b"FAT16   "
    bpb[510] = 0x55
    bpb[511] = 0xAA
    img[p_off : p_off + sector_size] = bpb

    # 3. Cluster allocator + FAT table.
    fat = [0] * (fat_sectors * sector_size // 2)
    fat[0] = 0xFFF8
    fat[1] = 0xFFFF
    next_cluster = 2

    def alloc_chain(payload: bytes) -> int:
        nonlocal next_cluster
        n_clus = max(1, (len(payload) + sector_size - 1) // sector_size)
        first = next_cluster
        for i in range(n_clus):
            c = first + i
            fat[c] = (c + 1) if i + 1 < n_clus else 0xFFFF
            lba = part_start_lba + data_start_rel + (c - 2)
            chunk = payload[i * sector_size : (i + 1) * sector_size]
            img[lba * sector_size : lba * sector_size + len(chunk)] = chunk
        next_cluster += n_clus
        return first

    def dir_entry(name83: bytes, attr: int, first_cluster: int, size: int) -> bytes:
        entry = bytearray(32)
        entry[0:11] = name83
        entry[11] = attr
        struct.pack_into("<H", entry, 26, first_cluster)
        struct.pack_into("<I", entry, 28, size)
        return bytes(entry)

    # Reserve directory clusters: 2 = /EFI, 3 = /EFI/BOOT, 4 = /EFI/FOS.
    efi_dir_c = next_cluster
    fat[efi_dir_c] = 0xFFFF
    next_cluster += 1
    boot_dir_c = next_cluster
    fat[boot_dir_c] = 0xFFFF
    next_cluster += 1
    fos_dir_c = next_cluster
    fat[fos_dir_c] = 0xFFFF
    next_cluster += 1

    efi_file_c = alloc_chain(efi_bytes)
    cfg_file_c = alloc_chain(boot_cfg_bytes)
    info_entry = b""
    for name, data in (probe or {}).items():
        if name not in ("BOOTINFOBIN", "BOOTFS  BIN", "KERNEL  ELF", "BOOT    SIG", "COLD    BIN"):
            raise ValueError("unsupported probe file")
        info_entry += dir_entry(name.encode("ascii"), 0x20, alloc_chain(data), len(data))

    def write_cluster(c: int, data: bytes) -> None:
        lba = part_start_lba + data_start_rel + (c - 2)
        img[lba * sector_size : lba * sector_size + len(data)] = data

    # Root directory -> EFI
    root_off = (part_start_lba + rsvd_sectors + num_fats * fat_sectors) * sector_size
    img[root_off : root_off + 32] = dir_entry(b"EFI        ", 0x10, efi_dir_c, 0)

    # /EFI -> ., .., BOOT, FOS (strict 8.3 short directory names)
    efi_dir = (
        dir_entry(b".          ", 0x10, efi_dir_c, 0)
        + dir_entry(b"..         ", 0x10, 0, 0)
        + dir_entry(b"BOOT       ", 0x10, boot_dir_c, 0)
        + dir_entry(b"FOS        ", 0x10, fos_dir_c, 0)
    )
    write_cluster(efi_dir_c, efi_dir)

    # /EFI/BOOT -> ., .., BOOTX64.EFI
    boot_dir = (
        dir_entry(b".          ", 0x10, boot_dir_c, 0)
        + dir_entry(b"..         ", 0x10, efi_dir_c, 0)
        + dir_entry(efi_filename_83, 0x20, efi_file_c, len(efi_bytes))
    )
    write_cluster(boot_dir_c, boot_dir)

    # /EFI/FOS -> ., .., BOOT.CFG
    fos_dir = (
        dir_entry(b".          ", 0x10, fos_dir_c, 0)
        + dir_entry(b"..         ", 0x10, efi_dir_c, 0)
        + dir_entry(b"BOOT    CFG", 0x20, cfg_file_c, len(boot_cfg_bytes))
        + info_entry
    )
    write_cluster(fos_dir_c, fos_dir)

    # Serialize both FAT copies.
    fat_bytes = struct.pack(f"<{len(fat)}H", *fat)
    for copy_idx in range(num_fats):
        f_off = (part_start_lba + rsvd_sectors + copy_idx * fat_sectors) * sector_size
        img[f_off : f_off + len(fat_bytes)] = fat_bytes

    with dest.open("xb") as f:
        f.write(img)
    return dest


# The variable store template each x86 code firmware pairs with. Given a writable copy of one, OVMF
# keeps its variables there instead of saving them as \NvVars on the first writable FAT volume:
# the guest's own disk, which the judge requires to change only where the guest writes.
FIRMWARE_VARS = {
    "edk2-x86_64-code.fd": "edk2-i386-vars.fd",
    "OVMF_CODE.fd": "OVMF_VARS.fd",
    "OVMF_CODE_4M.fd": "OVMF_VARS_4M.fd",
}


EDK2_AUTH_VAR_STORE_GUID = uuid.UUID("aaf32c78-947b-439a-a180-2e144ec37792").bytes_le
EDK2_FTW_WORKING_GUID = uuid.UUID("9e58292b-7c68-497d-a0ce-6500fd9f1b95").bytes_le


def validate_fresh_edk2_vars(template_path: Path) -> tuple[bytes, int, int]:
    """Validate that an EDK2 variable store template is healthy and completely erased (fos-zzfwd).

    A torn or previously-written pflash variable store (for example one left behind when QEMU is
    killed during first-boot VariableRuntimeDxe writes) can hang EDK2 before BdsDxe on every later
    boot. Refuse any malformed header, non-erased variable store body, or dirty FTW working queue
    before QEMU ever launches.
    """
    with template_path.open("rb") as template:
        header = template.read(100)
        if (len(header) != 100 or header[40:44] != b"_FVH" or header[48:50] != b"H\0"
                or header[72:88] != EDK2_AUTH_VAR_STORE_GUID or header[92:94] != b"\x5a\xfe"):
            raise ValueError("unsupported EDK2 variable store")
        size = int.from_bytes(header[88:92], "little") - 28
        if not 256 <= size <= 4 * 1024 * 1024:
            raise ValueError("unsupported EDK2 variable store")
        body = template.read(size)
        if len(body) != size or body != b"\xff" * size:
            raise ValueError("expected a fresh EDK2 variable store")
        fv_len = int.from_bytes(header[32:40], "little")
        scan_len = min(max(fv_len, 100 + size), 4 * 1024 * 1024) - (100 + size)
        tail = template.read(scan_len) if scan_len > 0 else b""
        ftw_pos = tail.find(EDK2_FTW_WORKING_GUID)
        if ftw_pos >= 0:
            if ftw_pos + 32 > len(tail) or tail[ftw_pos + 20] != 0xfe:
                raise ValueError("corrupted EDK2 FTW working block")
            wsize = int.from_bytes(tail[ftw_pos + 24 : ftw_pos + 32], "little")
            q_start = ftw_pos + 32
            if wsize == 0 or q_start + wsize > len(tail):
                raise ValueError("corrupted EDK2 FTW working block")
            if tail[q_start : q_start + wsize] != b"\xff" * wsize:
                raise ValueError("dirty EDK2 FTW working block")
    return header, size, 100 + size


def firmware_vars(arch: str, firmware_path: str, img_path: Path,
                  rel01_selector: bytes | None = None, *, persist: bool = False) -> list[str]:
    """Create a validated fresh QEMU pflash copy. REL.01 pins its slot outside the boot disk.

    Unless ``persist=True`` (used only when the harness inspects guest NVRAM output afterwards),
    the pflash drive is attached with ``snapshot=on`` so OVMF writes variables only into QEMU's
    ephemeral overlay: the FAT boot disk stays untouched (no ``\\NvVars`` fallback) and the
    backing ``.vars`` file can never be left torn or hanging if QEMU is killed mid-write.
    """
    if arch != "x86_64" and rel01_selector is None:
        return []
    code = Path(firmware_path)
    name = "edk2-arm-vars.fd" if arch == "aarch64" else FIRMWARE_VARS.get(code.name)
    template_path = (code.parent / name) if name is not None else None
    if template_path is None or not template_path.is_file():
        raise ValueError(f"{arch} firmware has no variable store template beside it")
    header, size, remainder_offset = validate_fresh_edk2_vars(template_path)
    record = b""
    if rel01_selector is not None:
        vendor = uuid.UUID("464f5330-0060-4f51-6672-616e6b656e30").bytes_le
        key = "FosRel01\0".encode("utf-16-le")
        record = struct.pack("<HBBI28xII16s", 0x55aa, 0x3f, 0, 7, len(key),
                             len(rel01_selector), vendor) + key + rel01_selector
        if len(record) > size:
            raise ValueError("oversized REL.01 selector")
    copy = img_path.with_suffix(".vars")
    with template_path.open("rb") as template, copy.open("xb") as output:
        if rel01_selector is not None:
            output.write(header + record + b"\xff" * (size - len(record)))
            template.seek(remainder_offset)
        shutil.copyfileobj(template, output)
    opts = "if=pflash,format=raw" if persist else "if=pflash,format=raw,snapshot=on"
    return ["-drive", f"{opts},file={copy}"]


# Each case's network: QEMU's user-mode network, restricted from the host and the internet, so the
# guest reaches only QEMU's own gateway; no IPv6, so nothing but the gateway's answer arrives. The
# function has no option ROM, and the MAC address comes from the attempt, so the judge knows the
# guest read it from the function's configuration.
LAB_IP = "10.0.2.15"
LAB_GATEWAY = "10.0.2.2"
# QEMU's user-mode network answers for its gateway as 52:55 followed by the gateway's address.
LAB_GATEWAY_MAC = "52:55:0a:00:02:02"
NIC_DEVICE = re.compile(r"virtio-net-pci,netdev=n0,mac=([0-9a-f]{2}(?::[0-9a-f]{2}){5}),romfile=")


def nic_mac(attempt: str) -> str:
    """The case's MAC address: QEMU's unicast prefix and three bytes of the attempt's digest."""
    digest = hashlib.sha256(b"frm nic " + attempt.encode("utf-8")).digest()
    return "52:54:00:" + ":".join(f"{b:02x}" for b in digest[:3])


def attaches_network(extra_args: list[str] | tuple[str, ...]) -> bool:
    """Every case gets the network function except one that adds virtio-rng: with both, EDK2's
    firmware hangs before the loader in about one boot in twenty (measured on virt and q35)."""
    return "virtio-rng-pci" not in extra_args


# What the network function is connected to, but for a case that brings a network of its own.
USER_NETWORK = "user,id=n0,restrict=on,ipv6=off"


def nic_args(attempt: str, extra_args: list[str] | tuple[str, ...] = (), netdev: str = USER_NETWORK) -> list[str]:
    if not attaches_network(extra_args):
        return ["-nic", "none"]
    return ["-netdev", netdev,
            "-device", f"virtio-net-pci,netdev=n0,mac={nic_mac(attempt)},romfile="]


def case_inventory(base: tuple[str, ...], extra_args: list[str]) -> tuple[str, ...]:
    """The machine's functions for a case: the network function where the case attaches it, and
    one virtio-rng function for each the case adds."""
    network = attaches_network(extra_args)
    return (tuple(f for f in base if network or f != VIRTIO_NET)
            + (VIRTIO_RNG,) * extra_args.count("virtio-rng-pci"))


# Every case also gets one virtio console. QEMU writes what arrives on its port 0 to a file beside
# the case's image; EDK2 prints its own text there too, before the loader starts. The guest's one
# line must come after it, once, and last.
CONSOLE_DEVICE = "virtconsole,bus=vs0.0,chardev=vcon0"


def trace_path(img_path: Path) -> Path:
    return img_path.with_name(img_path.name + ".trace")


def console_path(img_path: Path) -> Path:
    return img_path.with_name(img_path.name + ".console")


def console_args(img_path: Path) -> list[str]:
    return ["-device", "virtio-serial-pci,id=vs0",
            "-chardev", f"file,id=vcon0,path={console_path(img_path)}",
            "-device", CONSOLE_DEVICE]


# Each claimed function's MSI-X table size, set on QEMU's command line for its device type. None is
# QEMU's default for that device, so the guest must read each count from the function itself.
MSIX_VECTORS = {"virtio-blk-pci": 5, "virtio-net-pci": 6, "virtio-serial-pci": 7}
MSIX_GLOBAL = re.compile(r"(virtio-[a-z]+-pci)\.vectors=([1-9][0-9]{0,3})")


def vector_args() -> list[str]:
    return [arg for device, count in MSIX_VECTORS.items() for arg in ("-global", f"{device}.vectors={count}")]


def argv_vectors(argv: list[str]) -> dict[str, int]:
    """Each device type's MSI-X table size from QEMU's own argv; a type given twice counts as not given."""
    found: dict[str, list[int]] = {}
    for flag, value in zip(argv, argv[1:]):
        if flag == "-global" and (match := MSIX_GLOBAL.fullmatch(value)):
            found.setdefault(match[1], []).append(int(match[2]))
    return {device: counts[0] for device, counts in found.items() if len(counts) == 1}


def console_line(arch: str, attempt: str) -> bytes:
    """The one line the guest prints on the console."""
    return f"FOS_CONSOLE:line arch={arch} attempt={attempt} ok\n".encode("utf-8")


# fos-4954o: each Linux instance of the loader's own program prints digests of the 32 bytes getrandom
# gave it and of its 16 AT_RANDOM bytes.
RANDOM_LINE = re.compile(rb"rand=([0-9a-f]{32}) at=([0-9a-f]{16})\n")


def without_random(console: bytes, instances: int) -> tuple[bytes, str | None]:
    """The console before its last `instances` random lines, and what is wrong with those."""
    width = len(b"rand= at=\n") + 32 + 16
    at = max(len(console) - instances * width, 0)
    drawn = [RANDOM_LINE.fullmatch(console[i:i + width]) for i in range(at, len(console), width)]
    if len(drawn) != instances or None in drawn:
        return console, f"console does not end with {instances} random lines"
    if any(len({line[group] for line in drawn}) != instances for group in (1, 2)):
        return console, "two instances got the same random bytes"
    return console[:at], None


def argv_mac(argv: list[str]) -> str | None:
    """The MAC address QEMU was given for the case's one network function, from its own argv."""
    found = [m[1] for arg in argv if (m := NIC_DEVICE.fullmatch(arg))]
    return found[0] if len(found) == 1 else None


# EDK2's boot manager prints this on both ISAs when it hands a boot option control.
FIRMWARE_HANDOFF = "BdsDxe: loading Boot"


def never_began(returncode: int | None, serial: bytes, console: bytes | None) -> bool:
    """fos-5fnm1: QEMU ended with an error before the firmware printed one byte. Then the host or the
    command line stopped it, no guest of ours ran, and the case did not run."""
    return returncode not in (0, None) and not serial and not console


def unreached(timed_out: bool, serial: str, console: bytes | None) -> bool:
    """fos-zzfwd: the case's deadline passed before the firmware handed any boot option control,
    and nothing of ours printed, so no guest of ours ran. As LAB.06 has it, a deadline is a guest
    failure only after observing the requested target; such a case did not run."""
    return (timed_out and FIRMWARE_HANDOFF not in serial and "FOS_" not in serial
            and b"FOS_" not in (console or b""))


class StillDisk:
    """Serve the boot disk over a private NBD Unix socket and hold the guest's own first request
    still for SECONDS by inspecting the serial stream when each request arrives (fos-w6o81,
    fos-se9p4). Requests before the guest's mmu marker belong to the firmware and pass immediately;
    holding the guest's request synchronously makes the stall independent of host load or polling."""

    SECONDS = 8.0
    _NBD_MAGIC = b"NBDMAGIC"
    _NBD_IHAVEOPT = b"IHAVEOPT"
    _NBD_REP_MAGIC = 0x0003E889045565A9
    _NBD_REQUEST_MAGIC = 0x25609513
    _NBD_SIMPLE_REPLY_MAGIC = 0x67446698
    _NBD_OPT_EXPORT_NAME = 1
    _NBD_OPT_ABORT = 2
    _NBD_OPT_LIST = 3
    _NBD_OPT_INFO = 6
    _NBD_OPT_GO = 7
    _NBD_REP_ACK = 1
    _NBD_REP_SERVER = 2
    _NBD_REP_INFO = 3
    _NBD_REP_ERR_UNSUP = (1 << 31) | 1
    _NBD_INFO_EXPORT = 0
    _NBD_INFO_BLOCK_SIZE = 3
    _NBD_CMD_READ = 0
    _NBD_CMD_WRITE = 1
    _NBD_CMD_DISC = 2
    _NBD_CMD_FLUSH = 3
    _NBD_CMD_FLAG_FUA = 1
    _NBD_EINVAL = 22
    _MAX_IO = 33_554_432

    def __init__(self) -> None:
        self.fault: str | None = "the disk was never held still and let go"
        self.drive_arg: str = ""
        self._sock: socket.socket | None = None
        self._conn: socket.socket | None = None
        self._conn_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._serial_fd: int | None = None
        self._held = False

    def attach_serial(self, fd: int) -> None:
        self._serial_fd = fd

    def _read_serial(self) -> bytes:
        fd = self._serial_fd
        if fd is None:
            return b""
        try:
            size = os.fstat(fd).st_size
            return os.pread(fd, size, 0) if size > 0 else b""
        except OSError:
            return b""

    def _recv_exact(self, conn: socket.socket, n: int, *, allow_eof: bool = False) -> bytes | None:
        buf = bytearray()
        while len(buf) < n:
            try:
                chunk = conn.recv(n - len(buf))
            except socket.timeout:
                if self._stop.is_set():
                    return None
                continue
            if not chunk:
                if allow_eof and not buf:
                    return None
                raise EOFError("unexpected EOF from NBD client")
            buf.extend(chunk)
        return bytes(buf)

    def _send(self, conn: socket.socket, data: bytes) -> None:
        """Send all of `data`. A busy host may take longer than the socket's timeout (fos-viy14)."""
        left = memoryview(data)
        while left:
            try:
                left = left[conn.send(left):]
            except socket.timeout:
                if self._stop.is_set():
                    raise

    def _send_opt_reply(self, conn: socket.socket, opt: int, reply_type: int, payload: bytes) -> None:
        self._send(conn, struct.pack(">QIII", self._NBD_REP_MAGIC, opt, reply_type, len(payload)) + payload)

    def _hold_guest_request(self) -> bool:
        self._held = True
        if b"FOS_BOOT:ready " in self._read_serial():
            self.fault = "the guest did not wait for its disk"
            return True
        deadline = time.monotonic() + self.SECONDS
        while not self._stop.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self._stop.wait(min(0.05, remaining))
        if b"FOS_BOOT:ready " in self._read_serial():
            self.fault = "the guest did not wait for its disk"
            return not self._stop.is_set()
        if self._stop.is_set() and time.monotonic() < deadline:
            return False
        self.fault = None
        return True

    def _write(self, disk, offset: int, payload: bytes, durable: bool) -> int:
        """Put a write on the disk. Return the error that the guest gets, or zero."""
        disk.seek(offset)
        disk.write(payload)
        disk.flush()
        if durable:
            os.fsync(disk.fileno())
        return 0

    def _flush(self, disk) -> None:
        disk.flush()
        os.fsync(disk.fileno())

    def _serve_conn(self, conn: socket.socket, disk, size: int) -> None:
        # Fixed newstyle handshake with NO_ZEROES, FLUSH, and FUA.
        trans_flags = 0x0001 | 0x0004 | 0x0008
        self._send(conn, struct.pack(">8s8sH", self._NBD_MAGIC, self._NBD_IHAVEOPT, 0x0003))
        raw_flags = self._recv_exact(conn, 4)
        if raw_flags is None:
            return
        (client_flags,) = struct.unpack(">I", raw_flags)
        if not (client_flags & 1):
            raise ValueError("NBD client did not negotiate fixed newstyle")
        while True:
            hdr = self._recv_exact(conn, 16, allow_eof=True)
            if hdr is None:
                return
            magic, opt, opt_len = struct.unpack(">8sII", hdr)
            if magic != self._NBD_IHAVEOPT or opt_len > 65536:
                raise ValueError("bad NBD option header")
            if opt_len:
                if self._recv_exact(conn, opt_len) is None:
                    return
            if opt in (self._NBD_OPT_INFO, self._NBD_OPT_GO):
                self._send_opt_reply(
                    conn, opt, self._NBD_REP_INFO,
                    struct.pack(">HQH", self._NBD_INFO_EXPORT, size, trans_flags),
                )
                self._send_opt_reply(
                    conn, opt, self._NBD_REP_INFO,
                    struct.pack(">HIII", self._NBD_INFO_BLOCK_SIZE, 512, 4096, self._MAX_IO),
                )
                self._send_opt_reply(conn, opt, self._NBD_REP_ACK, b"")
                if opt == self._NBD_OPT_GO:
                    break
            elif opt == self._NBD_OPT_EXPORT_NAME:
                self._send(conn, struct.pack(">QH", size, trans_flags))
                if not (client_flags & 2):
                    self._send(conn, b"\0" * 124)
                break
            elif opt == self._NBD_OPT_ABORT:
                self._send_opt_reply(conn, opt, self._NBD_REP_ACK, b"")
                return
            elif opt == self._NBD_OPT_LIST:
                self._send_opt_reply(conn, opt, self._NBD_REP_SERVER, struct.pack(">I", 0))
                self._send_opt_reply(conn, opt, self._NBD_REP_ACK, b"")
            else:
                self._send_opt_reply(conn, opt, self._NBD_REP_ERR_UNSUP, b"")

        while True:
            req = self._recv_exact(conn, 28, allow_eof=True)
            if req is None:
                return
            magic, flags, cmd, handle, offset, length = struct.unpack(">IHHQQI", req)
            if magic != self._NBD_REQUEST_MAGIC:
                raise ValueError("bad NBD request magic")
            if cmd == self._NBD_CMD_DISC:
                disk.flush()
                return
            payload = b""
            if cmd == self._NBD_CMD_WRITE:
                if length > self._MAX_IO:
                    raise ValueError("oversized NBD write")
                if length:
                    got = self._recv_exact(conn, length)
                    if got is None:
                        return
                    payload = got
            if not self._held and b"FOS_BOOT:mmu " in self._read_serial():
                if not self._hold_guest_request():
                    return
            if cmd == self._NBD_CMD_READ:
                if length > self._MAX_IO or offset + length > size:
                    self._send(conn, struct.pack(">IIQ", self._NBD_SIMPLE_REPLY_MAGIC, self._NBD_EINVAL, handle))
                else:
                    disk.seek(offset)
                    data = disk.read(length)
                    if len(data) != length:
                        raise ValueError("short disk image read")
                    self._send(conn, struct.pack(">IIQ", self._NBD_SIMPLE_REPLY_MAGIC, 0, handle) + data)
            elif cmd == self._NBD_CMD_WRITE:
                if offset + length > size:
                    self._send(conn, struct.pack(">IIQ", self._NBD_SIMPLE_REPLY_MAGIC, self._NBD_EINVAL, handle))
                else:
                    error = self._write(disk, offset, payload, bool(flags & self._NBD_CMD_FLAG_FUA))
                    self._send(conn, struct.pack(">IIQ", self._NBD_SIMPLE_REPLY_MAGIC, error, handle))
            elif cmd == self._NBD_CMD_FLUSH:
                self._flush(disk)
                self._send(conn, struct.pack(">IIQ", self._NBD_SIMPLE_REPLY_MAGIC, 0, handle))
            else:
                self._send(conn, struct.pack(">IIQ", self._NBD_SIMPLE_REPLY_MAGIC, self._NBD_EINVAL, handle))

    def _run(self, img_path: Path) -> None:
        assert self._sock is not None
        with img_path.open("r+b") as disk:
            disk.seek(0, os.SEEK_END)
            size = disk.tell()
            while not self._stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with self._conn_lock:
                    if self._stop.is_set():
                        conn.close()
                        break
                    self._conn = conn
                try:
                    conn.settimeout(0.2)
                    self._serve_conn(conn, disk, size)
                except (OSError, ValueError, EOFError) as error:
                    if self.fault != "the guest did not wait for its disk" and (
                        not self._stop.is_set() or isinstance(error, ValueError)
                    ):
                        self.fault = f"the disk server failed: {error}"
                finally:
                    with self._conn_lock:
                        self._conn = None
                    try:
                        conn.close()
                    except OSError:
                        pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        with self._conn_lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except OSError:
                    pass
                self._conn = None
        self._serial_fd = None

    @contextlib.contextmanager
    def serve(self, img_path: Path):
        if not img_path.is_file():
            raise ValueError(f"missing disk image for StillDisk: {img_path}")
        with tempfile.TemporaryDirectory(prefix="fos-nbd-", dir="/tmp") as tmpdir:
            sock_path = Path(tmpdir) / "s"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(sock_path))
            listener.listen(4)
            listener.settimeout(0.1)
            self._sock = listener
            self.drive_arg = (
                f"if=virtio,format=raw,file.driver=nbd,file.server.type=unix,file.server.path={sock_path}"
            )
            self._thread = threading.Thread(target=self._run, args=(img_path,), daemon=True)
            self._thread.start()
            try:
                yield self
            finally:
                self.stop()


class FailingDisk(StillDisk):
    """The boot disk again, held still for nobody. It fails every write to `refused`, ranges of
    bytes, and a power cut empties its write cache (fos-9xdjs.1). `cut` is what one at the first
    write that fails would leave of it, and `kept` what one at the end does."""

    _NBD_EIO = 5

    def __init__(self, refused: list[range]) -> None:
        super().__init__()
        self.refused = refused
        self.cut: bytes | None = None
        self.kept = bytearray()
        self._cached: list[tuple[int, bytes]] = []
        self._held, self.fault = True, "the guest wrote nothing where the disk fails"

    def _write(self, disk, offset: int, payload: bytes, durable: bool) -> int:
        if any(offset < bad.stop and bad.start < offset + len(payload) for bad in self.refused):
            if self.cut is None:
                self.cut, self.fault = bytes(self.kept), None
            return self._NBD_EIO
        if durable:
            self.kept[offset:offset + len(payload)] = payload
        self._cached.append((offset, payload))
        return super()._write(disk, offset, payload, durable)

    def _flush(self, disk) -> None:
        for offset, payload in self._cached:
            self.kept[offset:offset + len(payload)] = payload
        self._cached.clear()
        super()._flush(disk)

    @contextlib.contextmanager
    def serve(self, img_path: Path):
        self.kept[:] = img_path.read_bytes()
        with super().serve(img_path):
            yield self


class LoggedDisk(StillDisk):
    """The boot disk again, held still for nobody. QEMU's `blklogwrites` driver also puts each write
    and flush into a log, in the format of Linux's dm-log-writes (fos-gmu0o.17)."""

    _MAGIC = 0x6A736677736872
    _ROOM = 64 << 20  # a sparse file, larger than what any case writes
    _FLUSH, _FUA = 1, 2

    def __init__(self, qemu: str) -> None:
        super().__init__()
        self._held, self.fault = True, None
        self._log: Path | None = None
        # QEMU names what else is wrong with this only if it knows the driver.
        asked = subprocess.run([qemu, "-M", "none", "-nographic", "-blockdev",
                                "driver=blklogwrites,node-name=n,file=none,log=none"],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if "node-name='none'" not in asked.stderr:
            raise FileNotFoundError(f"{qemu} has no blklogwrites driver")

    @contextlib.contextmanager
    def serve(self, img_path: Path):
        self._log = img_path.with_suffix(".writes")
        with self._log.open("xb") as out:
            out.truncate(self._ROOM)
        self.drive_arg = (f"if=virtio,driver=blklogwrites,file.driver=file,file.filename={img_path},"
                          f"log.driver=file,log.filename={self._log}")
        yield self

    def writes(self) -> list[tuple[int, bytes] | None]:
        """What reached the disk, in order: the place and the bytes of a write, or None for a flush."""
        found: list[tuple[int, bytes] | None] = []
        with self._log.open("rb") as log:
            magic, version, entries, size = struct.unpack_from("<QQQI", log.read(512))
            if (magic, version, size) != (self._MAGIC, 1, 512):
                raise ValueError("QEMU kept no log of the disk's writes")
            for number in range(entries):
                head = log.read(512)
                if len(head) != 512:
                    raise ValueError(f"the log of the disk's writes ends before entry {number}")
                sector, count, flags = struct.unpack_from("<QQQ", head)
                if flags & ~(self._FLUSH | self._FUA) or count * 512 > self._ROOM:
                    raise ValueError(f"entry {number} in the log of the disk's writes is neither write nor flush")
                if flags & self._FLUSH:
                    found.append(None)
                if count:
                    found.append((sector * 512, log.read(count * 512)))
                if flags & self._FUA:
                    found.append(None)
        return found


def run_qemu_case(
    arch: str,
    machine: str,
    qemu_bin: str,
    firmware_path: str,
    img_path: Path,
    cpu_arg: str,
    extra_args: list[str],
    attempt: str,
    timeout_s: float = 20.0,
    *,
    cap_s: float = 120.0,
    rel01_selector: bytes | None = None,
    supervised: bool = False,
    still: StillDisk | None = None,
    observer=None,
    netdev: str = USER_NETWORK,
) -> dict[str, object]:
    """Boot one case. The guest fails once its serial stream stays silent for timeout_s, or at cap_s
    in all (fos-t9jbc): a loaded host stretches a TCG guest's run, not the silences of a healthy one."""
    if not all(math.isfinite(limit) and limit > 0 for limit in (timeout_s, cap_s)) or cap_s < timeout_s:
        raise ValueError("expected a positive finite timeout within the cap")
    if any(ch in str(img_path) for ch in ",\n\r"):
        raise ValueError("invalid QEMU drive filename")
    console = console_path(img_path)
    if console.exists():
        raise ValueError("the case's console file already exists")
    disk = lab06.DiskTrace(trace_path(img_path))
    with (still.serve(img_path) if still else contextlib.nullcontext()):
        drive = still.drive_arg if still else f"if=virtio,format=raw,file={img_path}"
        argv = [
            qemu_bin,
            "-machine",
            machine,
            "-cpu",
            cpu_arg,
            "-m",
            "128M",
            "-nographic",
            "-serial",
            "stdio",
            "-monitor",
            "none",
            "-no-reboot",
            *disk.argv(),
            *vector_args(),
            *nic_args(attempt, extra_args, netdev),
            *console_args(img_path),
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={firmware_path}",
            *firmware_vars(arch, firmware_path, img_path, rel01_selector),
            "-drive",
            drive,
            *extra_args,
        ]
        said: list[str] = []
        with (observer if observer is not None else contextlib.nullcontext()):
            t0 = time.monotonic()
            rc, raw_out, stop = lab06.watch_qemu_serial(argv, cap_s, timeout_s, still, observer=observer, disk=disk,
                                                        said=said)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
    clean_out = lab06.serial_text(raw_out)
    # Judge the original framing, before filtering firmware noise for the log.
    judged = lab06.parse_and_judge_markers(clean_out, arch, attempt, frame_profile=True,
                                           gicv2_compat=arch == "aarch64" and machine == "virt",
                                           supervised=supervised)
    marker_lines = [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                    if ln.lstrip(" \t").startswith("FOS_BOOT:")]
    pci_lines = [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                 if ln.lstrip(" \t").startswith("FOS_PCI:")]
    acpi_lines = [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                  if ln.lstrip(" \t").startswith("FOS_ACPI:")]
    topology_lines = [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                      if ln.lstrip(" \t").startswith("FOS_TOPO:")]
    proc_lines = [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                  if ln.lstrip(" \t").startswith("FOS_PROC:")]
    printed = console.read_bytes() if console.is_file() else None
    return {
        "argv": argv,
        "timed_out": rc is None,
        "stop": stop,
        "unreached": unreached(rc is None, clean_out, printed) or never_began(rc, raw_out, printed),
        "qemu_said": said[0],
        "held_ms": disk.longest_ms,
        "returncode": rc,
        "elapsed_ms": elapsed_ms,
        "marker_lines": marker_lines,
        # Preserve the physical position of each FRM.16 crossing relative to
        # trap setup and timer bring-up. Never reconstruct it from separate lists.
        "component_trace": [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                            if ln.lstrip(" \t").startswith(("FOS_BOOT:", "FOS_COMPONENT:"))],
        # The boot loader describes the platform before Frame can reject a
        # CPU. Preserve the order of reports without logging their addresses.
        "report_order": [ln.lstrip(" \t").split(" ", 1)[0] for ln in clean_out.split("\n")
                         if ln.lstrip(" \t").startswith("FOS_")],
        "slot_lines": [line.strip() for line in clean_out.splitlines()
                       if line.lstrip().startswith("FOS_SLOT:")],
        "pci_lines": pci_lines,
        "acpi_lines": acpi_lines,
        "topology_lines": topology_lines,
        "proc_lines": proc_lines,
        "graft_lines": [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                        if ln.lstrip(" \t").startswith("FOS_GRAFT:")],
        "svc_lines": [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                      if ln.lstrip(" \t").startswith("FOS_SVC:")],
        "route_lines": [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                        if ln.lstrip(" \t").startswith("FOS_ROUTE:")],
        "refused_lines": [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                          if ln.lstrip(" \t").startswith("FOS_IPC:")],
        "timer_lines": deadline_lines(clean_out),
        "smp": smp_observations(raw_out),
        "threads_lines": threads_lines(clean_out),
        "programs_lines": programs_lines(clean_out),
        "console": printed,
        "judged": judged,
        "still": still.fault if still else None,
    }


# QEMU q35 as this harness starts it: host bridge, VGA, the network function, the
# console, the boot disk and the ICH9 LPC, AHCI and SMBus functions. Identity and
# class only; QEMU picks the slots.
VIRTIO_NET = "1af4:1000 020000"
VIRTIO_CONSOLE = "1af4:1003 078000"
Q35_INVENTORY = ("8086:29c0 060000", "1234:1111 030000", VIRTIO_NET, VIRTIO_CONSOLE, "1af4:1001 010000",
                 "8086:2918 060100", "8086:2922 010601", "8086:2930 0c0500")
VIRTIO_RNG = "1af4:1005 00ff00"
PCI_FUNCTION = re.compile(r"at=0000:00:([01][0-9a-f])\.([0-7]) id=([0-9a-f]{4}:[0-9a-f]{4}) class=([0-9a-f]{6}) ok")
PCI_CLAIM = re.compile(r"at=0000:(00:[01][0-9a-f]\.[0-7]) id=([0-9a-f]{4}:[0-9a-f]{4})"
                       r"((?: bar[0-5]=0x[0-9a-f]+\+0x[0-9a-f]+@(?:0x[0-9a-f]+|none))+) command=0x([0-9a-f]{4}) ok")
PCI_BAR = re.compile(r" bar([0-5])=0x([0-9a-f]+)\+0x([0-9a-f]+)@(0x[0-9a-f]+|none)")
PCI_CAPS = re.compile(r"at=0000:(00:[01][0-9a-f]\.[0-7]) caps=([0-9a-f]{2}(?:,[0-9a-f]{2})*) "
                      r"msix=([1-9][0-9]{0,3}) table=bar([0-5])\+0x([0-9a-f]+) pba=bar([0-5])\+0x([0-9a-f]+) ok")
# A virtio function as QEMU builds it: the five vendor capabilities virtio 1.x requires (common,
# notify, ISR, device and PCI configuration access) and MSI-X, in any order.
VIRTIO_CAPS = ["09"] * 5 + ["11"]
# aarch64 reaches a BAR past its 39-bit identity map through the last gigabyte.
ARM_REMAP = range(0x7F_C000_0000, 0x80_0000_0000)


def fnv1a64(data: bytes) -> int:
    """The digest a guest's `FOS_PCI:read` line gives of a sector."""
    digest = 0xCBF2_9CE4_8422_2325
    for byte in data:
        digest = ((digest ^ byte) * 0x0100_0000_01B3) & 0xFFFF_FFFF_FFFF_FFFF
    return digest


ESP_TYPE = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").bytes_le
GPT_ENTRIES = 128
BOOTFS_PATH = (b"EFI        ", b"FOS        ", b"BOOTFS  BIN")
# Where the sealed bootfs keeps /etc/os-release's one page: the boot path refuses any other.
RELEASE_OFFSET = 4096
# FrankenOS's data partition type, as fos-image writes it, and the record the guest writes first
# there: this magic, the FNV-1a of the ESP's first block (little-endian), then zeros.
DATA_TYPE = bytes((0x07, 0x4F, 0x53, 0x46, 0x10, 0x21, 0x40, 0x07,
                   0x80, 0x07, 0x46, 0x52, 0x41, 0x4E, 0x4B, 0x07))
DATA_MAGIC = b"FOS-DATA-PROBE1\0"


def esp_file_block(esp: bytes, path: tuple[bytes, ...], offset: int) -> int:
    """The volume block that holds byte `offset` of the file at `path` on a FAT16 volume."""
    sector, spc, reserved, fats, root_entries, _, _, fat_size = struct.unpack_from("<HBHBHHBH", esp, 11)
    if sector != 512 or fat_size == 0 or spc == 0:
        raise ValueError("ESP is not FAT16 with 512-byte sectors")
    root = reserved + fats * fat_size
    data = root + root_entries * 32 // 512

    def chain(cluster: int) -> list[int]:
        out: list[int] = []
        while 2 <= cluster < 0xFFF8:
            if len(out) > 65536:
                raise ValueError("ESP cluster chain loops")
            out.append(cluster)
            cluster = struct.unpack_from("<H", esp, reserved * 512 + cluster * 2)[0]
        return out

    def entries(cluster: int | None) -> list[bytes]:
        if cluster is None:
            blob = esp[root * 512 : data * 512]
        else:
            blob = b"".join(esp[(data + (c - 2) * spc) * 512 : (data + (c - 1) * spc) * 512] for c in chain(cluster))
        out = []
        for at in range(0, len(blob), 32):
            e = blob[at : at + 32]
            if e[0] == 0:
                break
            # A deleted entry starts with 0xE5, which no 8.3 name looked for does.
            if not e[11] & 0x08:
                out.append(e)
        return out

    cluster = None
    for name in path:
        found = [e for e in entries(cluster) if e[:11] == name]
        if not found:
            raise ValueError(f"ESP has no {name!r}")
        cluster = struct.unpack_from("<H", found[0], 26)[0]
    clusters = chain(cluster)
    index = offset // 512
    if index // spc >= len(clusters):
        raise ValueError("ESP file is shorter than the offset")
    return data + (clusters[index // spc] - 2) * spc + index % spc


def boot_volume(img: Path) -> tuple[int, int, int, int]:
    """The EFI System Partition as the guest must find it in the image's own primary GPT: its
    first block, its length in blocks, the digest of its first block, and the volume block of
    the sealed /etc/os-release page in the bootfs archive the ESP carries."""
    data = img.read_bytes()
    if data[512:520] != b"EFI PART":
        raise ValueError("disk image has no GPT")
    entry_lba, count, size = struct.unpack_from("<QII", data, 512 + 72)
    for i in range(count):
        at = entry_lba * 512 + i * size
        if data[at : at + 16] == ESP_TYPE:
            first, last = struct.unpack_from("<QQ", data, at + 32)
            esp = data[first * 512 : (last + 1) * 512]
            return (first, last - first + 1, fnv1a64(esp[:512]),
                    esp_file_block(esp, BOOTFS_PATH, RELEASE_OFFSET))
    raise ValueError("disk image has no EFI System Partition")


def data_volume(data: bytes) -> tuple[int, int, bytes] | None:
    """The first FrankenOS data partition in the image's own primary GPT, as the guest must write
    it: its first block, its length in blocks, and the record its first block must then hold; or
    None without one."""
    if data[512:520] != b"EFI PART":
        raise ValueError("disk image has no GPT")
    entry_lba, count, size = struct.unpack_from("<QII", data, 512 + 72)
    esp = None
    found = None
    for i in range(count):
        at = entry_lba * 512 + i * size
        first, last = struct.unpack_from("<QQ", data, at + 32)
        if data[at : at + 16] == ESP_TYPE and esp is None:
            esp = data[first * 512 : (first + 1) * 512]
        if data[at : at + 16] == DATA_TYPE and found is None:
            found = (first, last - first + 1)
    if found is None:
        return None
    if esp is None:
        raise ValueError("disk image has no EFI System Partition")
    record = DATA_MAGIC + struct.pack("<Q", fnv1a64(esp)) + bytes(512 - 24)
    return found[0], found[1], record


def written_image(before: bytes) -> bytes:
    """The image as a passing guest must leave it: unchanged but for the first block of its data
    partition, which holds the record."""
    data = data_volume(before)
    if data is None:
        return before
    first, _, record = data
    return before[: first * 512] + record + before[(first + 1) * 512 :]


def image_divergence(before: bytes, after: bytes, mode: str) -> str | None:
    """After poweroff, from the image file itself: a passing guest wrote exactly its record and
    nothing else, and a refused boot wrote nothing. Nor did a case stopped before the firmware
    handed over (fos-zzfwd), whatever it was meant to show."""
    if mode == "unreached":
        return None if after == before else "disk changed before the firmware handed over"
    if mode in ("pass", "program", *SUPERVISED_MODES, *PAIR_MODES, "loaded"):
        return None if after == written_image(before) else "disk image after the guest differs from its write"
    return None if after == before else "refused boot changed its disk"


def spoiled(before: bytes, after: bytes, mode: str) -> bool:
    """The guest wrote what no guest may write. A slow disk can only keep its one record from getting there."""
    return after != before and image_divergence(before, after, mode) is not None


def excused(event: dict) -> str | None:
    """fos-viy14: why this case has no verdict although it went wrong, or None if it has one."""
    if event["first_divergence"] is None or event.get("spoiled") is not False:
        return None
    return lab06.host_held(event.get("held_ms"), event.get("returncode"))


def disk_facts(img: Path) -> tuple[tuple[int, int], tuple[int, int, int, int], tuple[int, int, bytes] | None]:
    """What the guest must read of its boot disk, sector 0 then the EFI System Partition, and what
    it must write on its data partition."""
    return first_sector(img), boot_volume(img), data_volume(img.read_bytes())


def first_sector(img: Path) -> tuple[int, int]:
    """The boot disk as its guest must read it: capacity in sectors, digest of sector 0."""
    data = img.read_bytes()
    if not data or len(data) % 512:
        raise ValueError("disk image is not whole sectors")
    return len(data) // 512, fnv1a64(data[:512])


def read_divergence(line: str, head: str, disk: str | None, sector: tuple[int, int]) -> str | None:
    """After the claim, the guest reads sector 0 of the claimed disk through it: exactly the
    image's capacity and sector 0, or nothing when no disk was claimed."""
    if disk is None:
        return None if line == f"FOS_PCI:read {head}at=none ok" else "read without a disk"
    capacity, digest = sector
    want = f"FOS_PCI:read {head}at=0000:{disk} sector=0 capacity={capacity} fnv1a64={digest:016x} ok"
    return None if line == want else "boot disk read missing, refused or different from the image"


def irq_divergence(line: str, arch: str, head: str, disk: str | None) -> str | None:
    """Then the guest reports the disk's MSI-X interrupt. On x86_64 Frame routed the disk's entry 0
    to vector 0x40 before the read, the read completed by it, and the entry delivered exactly once.
    On aarch64, and with no disk, nothing is routed."""
    if disk is None or arch != "x86_64":
        return None if line == f"FOS_PCI:irq {head}at=none ok" else "MSI-X reported where nothing is routed"
    want = f"FOS_PCI:irq {head}at=0000:{disk} entry=0 vector=0x40 deliveries=1 ok"
    return None if line == want else "boot disk read did not complete by its MSI-X interrupt"


def volume_divergence(line: str, head: str, disk: str | None, volume: tuple[int, int, int, int]) -> str | None:
    """Then the guest finds the EFI System Partition with blockd and reads its first block through
    a read-only volume that refused a read past its end and a write, and rereads the sealed
    bootfs page from the archive on the ESP: exactly the image's, or nothing when no disk was
    claimed."""
    if disk is None:
        return None if line == f"FOS_PCI:volume {head}at=none ok" else "volume without a disk"
    first, blocks, digest, bootfs = volume
    want = (f"FOS_PCI:volume {head}at=0000:{disk} esp={first}+{blocks} fnv1a64={digest:016x} "
            f"beyond=out_of_range write=denied bootfs={bootfs} ok")
    return None if line == want else "boot volume missing, refused or different from the image"


def write_divergence(line: str, head: str, disk: str | None, data: tuple[int, int, bytes] | None) -> str | None:
    """Then the guest writes its record as the first block of the data partition through a blockd
    volume, its flush held until the write was on the device, reads it back and is refused a
    write past the partition: exactly the image's partition and record, `data=none` without
    one, or nothing when no disk was claimed."""
    if disk is None:
        return None if line == f"FOS_PCI:write {head}at=none ok" else "write without a disk"
    if data is None:
        want = f"FOS_PCI:write {head}at=0000:{disk} data=none ok"
    else:
        first, blocks, record = data
        want = (f"FOS_PCI:write {head}at=0000:{disk} data={first}+{blocks} fnv1a64={fnv1a64(record):016x} "
                "flush=held_until_persisted readback=match beyond=out_of_range ok")
    return None if line == want else "data write missing, refused or different from the image"


def claim_divergence(line: str, arch: str, head: str, disk: str | None, tag: str = "claim",
                     ident: str = "1af4:1001") -> str | None:
    """The guest claims the boot disk and no other function (on the `nic` line, the network
    function): memory decoding on, bus mastering still off, and at least one memory BAR mapped
    where it lies or, on aarch64, in the remap gigabyte."""
    if disk is None:
        return None if line == f"FOS_PCI:{tag} {head}at=none ok" else f"{tag} without its function"
    match = PCI_CLAIM.fullmatch(line.removeprefix(f"FOS_PCI:{tag} {head}"))
    if not line.startswith(f"FOS_PCI:{tag} {head}") or match is None or match[2] != ident:
        return f"{ident} {tag} missing, refused or malformed"
    if match[1] != disk:
        return f"{tag} names another function"
    command = int(match[4], 16)
    if command & 0x2 == 0 or command & 0x4:
        return "claim left memory decoding off or bus mastering on"
    bars = PCI_BAR.findall(match[3])
    indices = [int(i) for i, *_ in bars]
    if indices != sorted(set(indices)):
        return "claim BARs repeated or out of order"
    mapped = 0
    for _, base_hex, size_hex, at in bars:
        base, size = int(base_hex, 16), int(size_hex, 16)
        if size & (size - 1) or base % size:
            return "claim BAR misaligned or not a power of two"
        if at == "none":
            continue
        va = int(at, 16)
        if arch == "aarch64" and va >= 1 << 39:
            return "claim maps a BAR outside the 39-bit address space"
        if va != base and not (arch == "aarch64" and base >= 1 << 39 and va in ARM_REMAP):
            return "claim maps a BAR somewhere else"
        mapped += 1
    return None if mapped else "claim maps no BAR"


def caps_divergence(line: str, head: str, function: str | None, claimed: str,
                    vectors: int | None) -> str | None:
    """After each claim line: the claimed function's capability IDs, exactly a virtio function's,
    and its MSI-X table and pending bits, as many vectors as QEMU's argv gave its device type, each
    inside a memory BAR the claim line lists and apart from each other."""
    if function is None:
        return None if line == f"FOS_PCI:caps {head}at=none ok" else "capabilities without a claimed function"
    match = PCI_CAPS.fullmatch(line.removeprefix(f"FOS_PCI:caps {head}"))
    if not line.startswith(f"FOS_PCI:caps {head}") or match is None:
        return "capability line missing, refused or malformed"
    if match[1] != function:
        return "capability line names another function"
    if sorted(match[2].split(",")) != VIRTIO_CAPS:
        return "capabilities differ from a virtio function's"
    if vectors is None or int(match[3]) != vectors:
        return "MSI-X table size differs from the case's argv"
    sizes = {int(i): int(size, 16) for i, _, size, _ in PCI_BAR.findall(claimed)}
    placed = []
    for bar, offset, length in ((int(match[4]), int(match[5], 16), vectors * 16),
                                (int(match[6]), int(match[7], 16), (vectors + 63) // 64 * 8)):
        if bar not in sizes or offset % 8 or offset + length > sizes[bar]:
            return "MSI-X structure outside the claimed memory BARs"
        placed.append((bar, offset, offset + length))
    (table_bar, table_start, table_end), (pba_bar, pba_start, pba_end) = placed
    if table_bar == pba_bar and table_start < pba_end and pba_start < table_end:
        return "MSI-X table and pending bits overlap"
    return None


def arp_divergence(line: str, head: str, net: str | None, mac: str | None) -> str | None:
    """Last, the guest resolves QEMU's gateway by ARP over the network function, from the MAC
    address the case gave it: exactly QEMU's answer, or nothing when no function was claimed."""
    if net is None:
        return None if line == f"FOS_PCI:arp {head}at=none ok" else "arp without a network function"
    want = (f"FOS_PCI:arp {head}at=0000:{net} mac={mac} ip={LAB_IP} gateway={LAB_GATEWAY} "
            f"gateway_mac={LAB_GATEWAY_MAC} ok")
    return None if line == want else "gateway not resolved, or not as QEMU's network answers"


def printed_divergence(line: str, head: str, con: str | None, console: bytes | None,
                       want: bytes) -> str | None:
    """Last, the guest prints one line on the console: the line names the bytes the device took,
    and QEMU's file ends with exactly those bytes, after only the firmware's own text."""
    if con is None:
        return None if line == f"FOS_PCI:printed {head}at=none ok" else "printed without a console"
    if line != f"FOS_PCI:printed {head}at=0000:{con} bytes={len(want)} fnv1a64={fnv1a64(want):016x} ok":
        return "console line not printed, or not as the guest sent it"
    if console is None or not console.endswith(want) or b"FOS_" in console[:-len(want)]:
        return "console file does not end with exactly the guest's line"
    return None


def inventory_divergence(lines: list[str], arch: str, attempt: str, expected: tuple[str, ...],
                         disk_read: tuple, mac: str | None = None,
                         console: bytes | None = None, vectors: dict[str, int] | None = None) -> str | None:
    """The guest names each PCI function once, in address order, and exactly the machine's,
    then reports bus mastering off on every one of them, then claims the boot disk, the
    network function and the console, each followed by its capabilities and MSI-X placement,
    reads the disk's first sector, by its MSI-X interrupt on x86_64, reads its EFI System Partition
    through blockd, writes its data partition through blockd, resolves the gateway by ARP and
    prints one line on the console."""
    head = f"arch={arch} attempt={attempt} "
    sector, volume, data = disk_read
    vectors = vectors or {}
    tail = 14
    (*functions, last, quiet, claimed, claimed_caps, nic, nic_caps, con_claim, con_caps,
     read, irq, vol, wrote, arp, printed) = lines if len(lines) >= tail else ["missing"] * tail
    if last != f"FOS_PCI:inventory {head}windows=1 functions={len(functions)} ok":
        return "PCI inventory missing, refused or miscounted"
    if quiet != f"FOS_PCI:quiesce {head}functions={len(functions)} bus_master=0 ok":
        return "PCI bus mastering not shown off on every function"
    found = []
    disk = None
    net = None
    con = None
    for line in functions:
        match = PCI_FUNCTION.fullmatch(line.removeprefix(f"FOS_PCI:function {head}"))
        if match is None:
            return "malformed PCI function line"
        found.append(((int(match[1], 16), int(match[2])), f"{match[3]} {match[4]}"))
        if match[3] == "1af4:1001" and disk is None:
            disk = f"00:{match[1]}.{match[2]}"
        if match[3] == "1af4:1000" and net is None:
            net = f"00:{match[1]}.{match[2]}"
        if match[3] == "1af4:1003" and con is None:
            con = f"00:{match[1]}.{match[2]}"
    addresses = [at for at, _ in found]
    if addresses != sorted(set(addresses)):
        return "PCI functions repeated or out of order"
    if sorted(ident for _, ident in found) != sorted(expected):
        return "PCI inventory differs from the machine"
    if net is not None and mac is None:
        return "network function without the MAC address the case gave it"
    return (claim_divergence(claimed, arch, head, disk)
            or caps_divergence(claimed_caps, head, disk, claimed, vectors.get("virtio-blk-pci"))
            or claim_divergence(nic, arch, head, net, "nic", "1af4:1000")
            or caps_divergence(nic_caps, head, net, nic, vectors.get("virtio-net-pci"))
            or claim_divergence(con_claim, arch, head, con, "console", "1af4:1003")
            or caps_divergence(con_caps, head, con, con_claim, vectors.get("virtio-serial-pci"))
            or read_divergence(read, head, disk, sector) or irq_divergence(irq, arch, head, disk)
            or volume_divergence(vol, head, disk, volume)
            or write_divergence(wrote, head, disk, data) or arp_divergence(arp, head, net, mac)
            or printed_divergence(printed, head, con, console, console_line(arch, attempt)))


# q35 as QEMU describes it in ACPI with its one CPU: that CPU's local APIC at the default
# address, one I/O APIC with IRQ 0 on GSI 2 and the four PCI interrupts (5, 9, 10, 11)
# overridden, five in all, NMI on LINT1 and the 8259s present; the ICH9 power-management
# block's SCI 9, its 24-bit timer at 0x608 and the reset register at 0xCF9 taking 0x0F, MSI
# allowed and the 8042 present; QEMU's HPET at its default address with three 64-bit
# comparators that can take the legacy routes.
Q35_ACPI = (
    ("madt", "cpus=1 enabled=1 apic_max=0 lapic=0xfee00000 ioapics=1 ioapic=0xfec00000 overrides=5 "
             "irq0=2 nmis=1 pcat=1 ok"),
    ("fadt", "sci=9 msi=1 hw_reduced=0 i8042=1 pmtmr=io:0x608/24 reset=io:0xcf9/0xf ok"),
    ("hpet", "at=0xfed00000 vendor=0x8086 comparators=3 counter=64 legacy=1 ok"),
)


# FRM.07: two packages of three cores of two threads over two 64 MiB nodes, 21 apart. QEMU
# numbers each package's x2APIC IDs from a multiple of 8 (0-5 and 8-13), and the low node's
# memory stops short of the 640 KiB hole.
NUMA_ARGS = (
    "-smp", "12,sockets=2,cores=3,threads=2",
    "-object", "memory-backend-ram,id=m0,size=64M", "-object", "memory-backend-ram,id=m1,size=64M",
    "-numa", "node,nodeid=0,cpus=0-5,memdev=m0", "-numa", "node,nodeid=1,cpus=6-11,memdev=m1",
    "-numa", "dist,src=0,dst=1,val=21",
)
NUMA_MADT = ("cpus=12 enabled=12 apic_max=13 lapic=0xfee00000 ioapics=1 ioapic=0xfec00000 overrides=5 "
             "irq0=2 nmis=1 pcat=1 ok")


def configured_machine(argv: list[str]) -> str | None:
    """The machine a case configured: "q35" with no processor or node option, "numa" with exactly
    NUMA_ARGS last, None with any other."""
    if (tuple(argv[-len(NUMA_ARGS):]) == NUMA_ARGS and argv.count("-smp") == 1
            and argv.count("-numa") == 3):
        return "numa"
    return None if "-smp" in argv or "-numa" in argv else "q35"


# FRM.07 on aarch64: QEMU virt with four processors, which its ACPI tables and its device tree list
# alike.
VIRT_SMP_ARGS = ("-smp", "4")
# And with two sockets of one cluster of two cores of two threads over two nodes 21 apart, of
# 128 MiB and 16 MiB. A first node under 128 MiB hangs the firmware (96+32 and 64+64 did), so the
# second adds 16 MiB to the harness's 128 MiB; the free frames stay under LAB.06's 32768.
VIRT_NUMA_ARGS = (
    "-m", "144M", "-smp", "8,sockets=2,clusters=1,cores=2,threads=2",
    "-object", "memory-backend-ram,id=m0,size=128M", "-object", "memory-backend-ram,id=m1,size=16M",
    "-numa", "node,nodeid=0,cpus=0-3,memdev=m0", "-numa", "node,nodeid=1,cpus=4-7,memdev=m1",
    "-numa", "dist,src=0,dst=1,val=21",
)


def virt_processors(argv: list[str]) -> int | None:
    """The processors a virt case configured: four with exactly VIRT_SMP_ARGS last, eight with
    exactly VIRT_NUMA_ARGS last, one with no processor or node option, None with any other."""
    if tuple(argv[-len(VIRT_SMP_ARGS):]) == VIRT_SMP_ARGS and argv.count("-smp") == 1 and "-numa" not in argv:
        return 4
    if (tuple(argv[-len(VIRT_NUMA_ARGS):]) == VIRT_NUMA_ARGS and argv.count("-smp") == 1
            and argv.count("-numa") == 3):
        return 8
    return None if "-smp" in argv or "-numa" in argv else 1


# fos-jotdz: the static program linked into the loader, staged by Nucleus's ELF path in its own window:
# 303 image pages and 32 of stack (fos-xm6wm), two yields that must preserve every register, then a zero exit.
LOADED_FACTS = "pages=335 yields=2 status=0 ok"
# fos-bx7y4: each BOOT.CFG `probe_loaded` control runs a defective copy of the loaded program. The
# boot reaches ready and fails there with the defect's own reason. Only a program that exits gets
# its FOS_PROC line: the inverted data byte fails check 6 before either yield.
LOADED = {
    "wx": ("loaded_elf", None),
    "entry": ("loaded_elf", None),
    "trap": ("loaded_refused", None),
    "status": ("loaded_status", "pages=335 yields=0 status=6 ok"),
}


# fos-lbmwn: a `restart` case sets `supervise=restart`. Nucleus kills the loaded program at its
# first yield, refuses ready unless the killed program's handle died with its region, and runs a
# fresh load to the usual exit. Frame reports the killed run first.
KILLED_FACTS = "pages=335 yields=1 ok"
# fos-lsuqz: a `linux` case adds `personality=linux` to that. The program makes its calls as Linux system
# calls, and Frame says so in both lines. The first instance is killed with a pattern in every vector
# register, and the second must find them clear. None of its mmap pool is mapped until mmap gives it out
# (fos-1njuo), so it has the native program's pages, and on aarch64 one more for its signal trampoline.
SUPERVISED_MODES = ("restart", "linux")
LINUX_PAGES = {"x86_64": 335, "aarch64": 336}
LINUX_FACTS = {"kill": "pages={pages} yields=1 personality=linux ok",
               "exit": "pages={pages} yields=2 status=0 personality=linux ok"}


def loaded_divergence(lines: list[str], arch: str, attempt: str, mode: str = "pass",
                      program: str | None = None) -> str | None:
    """Every passing boot runs the loaded program once to a zero exit, and Frame reports it once;
    a supervised boot first reports the run it killed at its first yield. In mode `program` the
    caller says what the file it supplied must give (fos-a5chj)."""
    facts = ({event: fact.format(pages=LINUX_PAGES.get(arch)) for event, fact in LINUX_FACTS.items()}
             if mode == "linux" else {"exit": program if mode == "program" else LOADED_FACTS})
    if mode in PAIR_MODES:
        facts = {"exit": PAIR_FACTS.format(yields=PAIR_MODES[mode][1])}
    if mode == "restart":
        facts = {"kill": KILLED_FACTS, **facts}
    if lines != [f"FOS_PROC:{event} arch={arch} attempt={attempt} {fact}" for event, fact in facts.items()]:
        return "loaded program line missing, repeated or different"
    return None


# fos-skwl8: in its first round of channels, the linked native program makes two calls that are refused
# although a handle goes with them: a send that would carry the end where its message waits
# (INVALID_ARGUMENT), and a receive with too little room (BUFFER_TOO_SMALL). It repeats the second.
REFUSED_CALLS = (("channel_send", "1"), ("channel_receive", "3"))
REFUSED_LINE = re.compile(r"FOS_IPC:refused arch=(\S+) attempt=(\S+) region=([1-9]\d*) made=(\d+) call=(\w+) "
                          r"error=(\d+) ok")


def refused_divergence(lines: list[str], arch: str, attempt: str, mode: str) -> str | None:
    """Each run of that program reports its two refused calls, in a region of its own: one run in a
    passing boot, two under `restart`. No other program makes such a call. Names the first line that
    differs."""
    runs = {"pass": 1, "restart": 2}.get(mode, 0)
    rows = [REFUSED_LINE.fullmatch(line) for line in lines]
    regions = [rows[n][3] if len(rows) > n and rows[n] else None for n in range(0, 2 * runs, 2)]
    for n in range(2 * runs):
        call, error = REFUSED_CALLS[n % 2]
        if (n >= len(rows) or rows[n] is None
                or rows[n].groups() != (arch, attempt, regions[n // 2], "32", call, error)):
            return f"refused call {n + 1} ({call}) missing or different"
    if len(rows) != 2 * runs:
        return "extra refused call"
    return None if len(set(regions)) == runs else "restarted program kept its region"


# fos-u1uu5: init's supervisor decides that restart, and the guest prints each audit record it makes.
# Logical time stands at the end of the fourth 4 ms worker slice until the back-off's interrupt.
SUPERVISION = ("start", "ready", "fault", "closed", "grant", "restart", "ready", "stop")
SLICE_NS = 4_000_000
SVC_LINE = re.compile(r"FOS_SVC:([a-z]+) arch=(\S+) attempt=(\S+) seq=(\d+) tick=(\d+) service=3 region=(\d+) "
                      r"pool=ordinary ok")


def supervision_divergence(lines: list[str], arch: str, attempt: str, restarted: bool) -> str | None:
    """A supervised boot reports exactly these eight records in order. The replacement runs in another
    region, at least one slice of back-off and less than a quarter slice of jitter after the first
    instance's region closed. Any other boot reports none. Names the first record that differs."""
    if not restarted:
        return "supervision record in an unsupervised boot" if lines else None
    closed = 4 * SLICE_NS
    rows = [SVC_LINE.fullmatch(line) for line in lines]
    first, second = (rows[n][6] if len(rows) > n and rows[n] else None for n in (0, 4))
    granted = int(rows[4][5]) if len(rows) > 4 and rows[4] else 0
    if not SLICE_NS <= granted - closed < SLICE_NS * 5 // 4 or first == second:
        granted = None
    for n, event in enumerate(SUPERVISION):
        region, tick = (first, closed) if n < 4 else (second, granted)
        if (n >= len(rows) or rows[n] is None or tick is None
                or rows[n].groups() != (event, arch, attempt, str(n + 1), str(tick), region)):
            return f"supervision record {n + 1} ({event}) missing or different"
    return None if len(rows) == len(SUPERVISION) else "extra supervision record"


# fos-nfxov: a `service=` case runs the loader's linked client beside a linked console service that
# init supervises, and every request goes through the service's route. The client gives way once,
# then asks three times for "pair <n>\n" on the console, giving way while it waits for each answer.
# ERR:NOT_READY and ERR:NOT_PERFORMED say nothing was done, and it asks again after giving way;
# ERR:UNCERTAIN ends the round, since the request may have been done. In `service-received` the first
# run is stopped holding the first request, before the console; in `service-dispatched`, at its next
# call after the console took it. The replacement starts with no back-off, so the boot's ticks and every
# record's tick stay at the end of the fourth slice. In `service-suspended` the one run is suspended
# where `service-received` stops it, and resumed once the client has given way three more times: the
# console has nothing until then. Each mode: its BOOT.CFG value, the client's yields.
PAIR_MODES = {"service": ("console", 4), "service-received": ("crash-received", 6),
              "service-dispatched": ("crash-dispatched", 5), "service-suspended": ("suspend-received", 7)}
PAIR_RESTARTS = ("service-received", "service-dispatched")
PAIR_FACTS = "pages=35 yields={yields} status=0 ok"
REQUESTS = b"pair 1\npair 2\npair 3\n"
ROUTE_LINE = re.compile(r"FOS_ROUTE:([a-z_]+) arch=(\S+) attempt=(\S+) seq=(\d+) generation=(\d+) "
                        r"region=(\d+) request=(\d+|none) ok")


def served(generation: int, request: int) -> list[tuple[str, int, str]]:
    return [(event, generation, str(request)) for event in ("submit", "receive", "dispatch", "replied")]


def pair_route(mode: str) -> list[tuple[str, int, str]]:
    """Every route event of the mode, `(event, generation, request)`. A stopped run ends its one open
    request after the stop and before the close, and no request is made again."""
    if mode not in PAIR_RESTARTS:
        first = served(1, 1)
        if mode == "service-suspended":
            first[2:2] = [("pause", 1, "none"), ("resume", 1, "none")]
        middle = [*first, *served(1, 2), *served(1, 3)]
        return [("start", 1, "none"), ("ready", 1, "none"), *middle, ("stop", 1, "none"), ("closed", 1, "none")]
    if mode == "service-received":
        first, outcome, later = [("submit", 1, "1"), ("receive", 1, "1")], "not_performed", (2, 3, 4)
    else:
        first, outcome, later = served(1, 1)[:3], "uncertain", (2, 3)
    return [("start", 1, "none"), ("ready", 1, "none"), *first, ("stop", 1, "none"), (outcome, 1, "1"),
            ("closed", 1, "none"), ("start", 2, "none"), ("ready", 2, "none"),
            *(event for request in later for event in served(2, request)), ("stop", 2, "none"),
            ("closed", 2, "none")]


def without_requests(console: bytes) -> tuple[bytes, str | None]:
    """The console before the client's requests, and whether each of them is there exactly once."""
    if not console.endswith(REQUESTS) or b"pair " in console[:-len(REQUESTS)]:
        return console, "console does not end with each of the client's requests once"
    return console[:-len(REQUESTS)], None


def pair_divergence(svc: list[str], route: list[str], arch: str, attempt: str, mode: str,
                    refused: bool = False) -> str | None:
    """The supervisor's records and the route's events, each consecutive from 1, agree on the region
    of each run, and a replacement runs in a region of its own. Any other boot prints no route event.
    With `refused`, the client exits on its first answer, so the boot fails before either stops.
    Names the first line that differs."""
    if mode not in PAIR_MODES:
        return "route event in a boot without a service" if route else None
    tick, restarted = str(4 * SLICE_NS), mode in PAIR_RESTARTS
    events = SUPERVISION if restarted else ("start", "ready", "stop")[:2 if refused else 3]
    rows = [SVC_LINE.fullmatch(line) for line in svc]
    regions = [rows[n][6] if len(rows) > n and rows[n] else None for n in (0, 4 if restarted else 0)]
    if restarted and regions[0] is not None and regions[0] == regions[1]:
        return "replacement ran in its predecessor's region"
    for n, event in enumerate(events):
        region = regions[0] if n < 4 else regions[1]
        if n >= len(rows) or rows[n] is None or rows[n].groups() != (event, arch, attempt, str(n + 1), tick, region):
            return f"supervision record {n + 1} ({event}) missing or different"
    if len(rows) != len(events):
        return "extra supervision record"
    expected = pair_route(mode)[:6 if refused else None]
    for n, (event, generation, request) in enumerate(expected):
        row = ROUTE_LINE.fullmatch(route[n]) if n < len(route) else None
        want = (event, arch, attempt, str(n + 1), str(generation), regions[generation - 1], request)
        if row is None or row.groups() != want:
            return f"route event {n + 1} ({event}) missing or different"
    return None if len(route) == len(expected) else "extra route event"


def acpi_divergence(lines: list[str], arch: str, attempt: str, argv: list[str]) -> str | None:
    """On x86_64 the guest reports the MADT, FADT and HPET as QEMU describes the configured
    machine, once each and in that order; on aarch64 it prints no such line."""
    if arch != "x86_64":
        return "ACPI platform line on aarch64" if lines else None
    machine = configured_machine(argv)
    if machine is None:
        return "invalid expectation"
    expected = Q35_ACPI if machine == "q35" else (("madt", NUMA_MADT), *Q35_ACPI[1:])
    if len(lines) != len(expected):
        return "ACPI platform lines missing or repeated"
    for line, (name, facts) in zip(lines, expected):
        if line != f"FOS_ACPI:{name} arch={arch} attempt={attempt} {facts}":
            return f"ACPI {name} differs from {machine}"
    return None


# q35 as this harness starts it, for FRM.07: one processor, x2APIC ID 0, no SRAT. QEMU's
# qemu64 answers CPUID leaf 0xB with one thread per core and one core per package.
Q35_TOPOLOGY = (
    ("cpus", "leaf=0xb thread_bits=0 core_bits=0 cpus=1 online=1 packages=1 cores=1 boot=0 tiers=uniform ok"),
    ("numa", "nodes=1 srat=none ok"),
)
NUMA_TOPOLOGY = (
    ("cpus", "leaf=0xb thread_bits=1 core_bits=2 cpus=12 online=12 packages=2 cores=6 boot=0 tiers=uniform ok"),
    ("numa", "nodes=2 ids=0,1 cpus=6,6 memory=0x3fa0000,0x4000000 distances=10,21/21,10 ok"),
)


# virt as this harness starts it, for FRM.07 on aarch64, by its processor count: QEMU's PPTT and its
# device tree's cpu-map give one socket and cluster for one processor or four (one core each), and
# two sockets of one cluster of two cores of two threads for VIRT_NUMA_ARGS. MPIDR plays no part.
VIRT_PLACES = {
    1: "cpus=1 packages=1 clusters=1 cores=1 boot=0x0 tiers=unread ok",
    4: "cpus=4 packages=1 clusters=1 cores=4 boot=0x0 tiers=unread ok",
    8: "cpus=8 packages=2 clusters=2 cores=4 boot=0x0 tiers=unread ok",
}
VIRT_NODES = "nodes=2 ids=0,1 cpus=4,4 memory=0x8000000,0x1000000 distances=10,21/21,10 ok"


def virt_topology(argv: list[str]) -> tuple[tuple[str, str], ...] | None:
    """The two lines a virt case must print: from the PPTT, SRAT and SLIT under ACPI, from the
    device tree with `acpi=off`."""
    count = virt_processors(argv)
    if count is None or argv.count("-machine") != 1:
        return None
    tree = "acpi=off" in argv[argv.index("-machine") + 1].split(",")
    source = "cpu-map" if tree else "pptt"
    nodes = VIRT_NODES if count == 8 else ("nodes=1 numa-node-id=none ok" if tree else "nodes=1 srat=none ok")
    return (("cpus", f"source={source} {VIRT_PLACES[count]}"), ("numa", nodes))


def topology_divergence(lines: list[str], arch: str, attempt: str, argv: list[str]) -> str | None:
    """The guest places the configured machine's processors and nodes, once each and in that
    order."""
    machine = "virt" if arch == "aarch64" else configured_machine(argv) if arch == "x86_64" else None
    if machine == "virt":
        expected = virt_topology(argv)
    else:
        expected = None if machine is None else Q35_TOPOLOGY if machine == "q35" else NUMA_TOPOLOGY
    if expected is None:
        return "invalid expectation"
    if len(lines) != len(expected):
        return "topology lines missing or repeated"
    for line, (name, facts) in zip(lines, expected):
        if line != f"FOS_TOPO:{name} arch={arch} attempt={attempt} {facts}":
            return f"topology {name} differs from {machine}"
    return None


def smp_observations(serial: bytes) -> list[tuple[str, str]]:
    """Keep the preceding boot stage. Never strip escapes inside a processor report."""
    stage = ""
    reports = []
    for raw in serial.decode("utf-8", errors="replace").split("\n"):
        line = raw.removesuffix("\r").strip(" \t")
        if line.startswith("FOS_BOOT:"):
            stage = line.partition(" ")[0]
        elif line.startswith("FOS_SMP:"):
            reports.append((stage, line))
    return reports


def argv_processors(arch: str, argv: list[str]) -> tuple[int | None, str]:
    """How many processors QEMU's arguments give the guest, and the machine's name."""
    if arch == "aarch64":
        count = virt_processors(argv)
        return count, f"virt/{count}"
    machine = configured_machine(argv) if arch == "x86_64" else None
    return None if machine is None else 12 if machine == "numa" else 1, str(machine)


def smp_divergence(reports: list[tuple[str, str]], arch: str, attempt: str, argv: list[str]) -> str | None:
    """The guest starts every processor of the configured machine, once, just after the timer
    stage."""
    count, machine = argv_processors(arch, argv)
    if count is None:
        return "invalid expectation"
    expected = (f"FOS_SMP:start arch={arch} attempt={attempt} "
                f"listed={count} started={count - 1} online={count} ok")
    if reports != [("FOS_BOOT:timer", expected)]:
        return f"SMP start differs from {machine}"
    return None


# The kernel's threads at boot (`fos-gmu0o.3.2`, `docs/spec/smp.md`). Everything that the guest can
# know beforehand is computed here from QEMU's processors and BOOT.CFG, not taken from the line.
THREADS_DEFAULT = (1, 8)
THREADS_MOST = 12
# Pages that the kernel's heap could still have given at the least (`fos-7pojb`), 0 once it has refused
# somebody. A run queue that grows takes one or two at once.
THREADS_SPARE = 4
# How many regions the first worker opens and closes.
THREADS_REGIONS = 3
THREADS_LINE = re.compile(
    r"FOS_SCHED:threads arch=(\S+) attempt=(\S+) listed=(\d+) cpus=(\d+) online=(0x[0-9a-f]+) "
    r"workers=(\d+) rounds=(\d+) seed=(\d+) done=(\d+)/(\d+) count=(\d+) moved=(\d+) timed=(\d+) "
    r"objects=(\d+) calls=(\d+) first=(\S+) regions=(\d+/\d+) sliced=(\d+) late=(\d+) dirty=(\d+) unpaid=(\d+) "
    r"helped=(\d+) lives=(\d+/\d+) left=(\d+) reached=(\d+(?:,\d+)*) dispatched=(\d+(?:,\d+)*) worked=(\d+(?:,\d+)*) cleaned=(\d+(?:,\d+)*) "
    r"domains=(\d+(?:,\d+)*) nodes=(\d+(?:,\d+)*) spare=(\d+) (ok|fail)")


def threads_lines(serial: str) -> list[str]:
    return [ln.removesuffix("\r").strip(" \t") for ln in serial.split("\n")
            if ln.lstrip(" \t").startswith("FOS_SCHED:threads")]


def threads_divergence(lines: list[str], arch: str, attempt: str, listed: int, online: int | None = None,
                       plan: tuple[int, int] = THREADS_DEFAULT, sockets: int = 1) -> str | None:
    """Kernel threads ran on each processor of `online`, all if that is not said, of a machine that
    lists `listed`. Calls of others reached each one, all their work was done once, registers went to
    another processor in the middle of computing, and each object answered like its model. The regions
    that closed were cleaned in slices, and others helped (`fos-gmu0o.3.11`). Every worker opened and
    closed a region in each round, beside the others, and nothing is left (`fos-twuo4`). The scheduler knew which
    of the equal `sockets`, each a node of its own, every processor is in."""
    if len(lines) != 1:
        return f"{len(lines)} threads lines"
    match = THREADS_LINE.fullmatch(lines[0])
    if match is None:
        return f"threads stopped or malformed: {lines[0]}"
    seed, rounds = plan
    cpus = min(listed, THREADS_MOST)
    there = ((1 << listed) - 1 if online is None else online) & ((1 << cpus) - 1)
    here = there.bit_count()
    workers = cpus + min(cpus, 4)
    asked = workers * rounds
    said = dict(zip(("arch", "attempt", "listed", "cpus", "online", "workers", "rounds", "seed", "done", "asked",
                     "count"), match.groups()))
    want = dict(arch=arch, attempt=attempt, listed=listed, cpus=cpus, online=hex(there), workers=workers,
                rounds=rounds, seed=seed, done=asked, asked=asked, count=asked)
    wrong = next((key for key in want if said[key] != str(want[key])), None)
    if wrong:
        return f"threads {wrong}={said[wrong]}, not {want[wrong]}"
    moved, timed, objects, calls = (int(word) for word in match.group(12, 13, 14, 15))
    if match[16] != "none":
        return f"threads object differs from its model at {match[16]}"
    # The port, the handle table and a channel for each worker, two of them in one object. In each round
    # a worker sends a letter, looks for one at least once, asks the port three times and the table for
    # a handle, which it returns twice if it gets it. It is woken twice at most, so at most two looks
    # are in vain.
    if objects != 2 + (workers + 1) // 2 or not 6 * asked + 2 <= calls <= 10 * asked:
        return f"threads objects={objects} calls={calls} for {workers} workers and {rounds} rounds"
    for name, group in (("late", 19), ("dirty", 20), ("unpaid", 21), ("left", 24)):
        if match[group] != "0":
            return f"threads {name}={match[group]}"
    if match[17] != f"{THREADS_REGIONS}/{THREADS_REGIONS}":
        return f"threads regions={match[17]}, not {THREADS_REGIONS}"
    if match[23] != f"{asked}/{asked}":
        return f"threads lives={match[23]}, not {asked}"
    sliced, helped = int(match[18]), int(match[22])
    cleaned = [int(count) for count in match[28].split(",")]
    if (sliced < 2 or len(cleaned) != cpus or sum(cleaned) < THREADS_REGIONS * sliced
            or any(count and not there >> cpu & 1 for cpu, count in enumerate(cleaned))):
        return f"threads sliced={sliced} cleaned={match[28]} with {here} of {cpus} processors"
    if (helped > 0) != (here > 1) or helped > sum(cleaned):
        return f"threads helped={helped} on {here} processors"
    for name, group in (("reached", 25), ("dispatched", 26), ("worked", 27)):
        counts = [int(count) for count in match[group].split(",")]
        # Nobody calls the only processor.
        busy = 0 if here == 1 and name == "reached" else there
        if len(counts) != cpus or any((count > 0) != (busy >> cpu & 1) for cpu, count in enumerate(counts)):
            return f"threads {name}={match[group]} with {here} of {cpus} processors"
    # Last, because threads also stay where they are if a processor hears no calls.
    if here > 1 and not (moved and timed):
        return f"threads moved={moved} timed={timed} on {here} processors"
    if here == 1 and moved:
        return f"threads moved={moved} on one processor"
    # Each worker computes once before its rounds and twice in each of them.
    if sum(int(count) for count in match[27].split(",")) < 2 * asked + workers:
        return f"threads worked={match[27]} for {workers} workers and {rounds} rounds"
    side = listed // sockets
    sides = ",".join(str(cpu - cpu % side) for cpu in range(cpus))
    for name, group in (("domains", 29), ("nodes", 30)):
        if match[group] != sides:
            return f"threads {name}={match[group]}, not {sides}"
    if int(match[31]) < THREADS_SPARE:
        return f"threads spare={match[31]}, fewer than {THREADS_SPARE} pages of the boot heap"
    return None if match[32] == "ok" else "threads line ends in fail"


# The programs that these threads run then, in address spaces of their own (`fos-gmu0o.3.3`). For each
# number of workers, how many answers two rounds have and what the lab makes of them with seed 1. The
# lab runs the same code on virtual processors (`fos-fuzz`, `programs_lab`), and its numbers are the same
# for every schedule and on both architectures.
PROGRAMS_DEFAULT = (1, 2)
PROGRAMS_ANSWERS = {
    2: (101, "0xf7e18b61dcd687cd"),
    4: (158, "0xb61673f1dde059f3"),
    6: (215, "0x6387a1492531217a"),
    8: (272, "0x8c43768c06efcc17"),
    12: (368, "0x749305dff67388b3"),
    16: (464, "0xbcbb1b03a5a04618"),
}
PROGRAMS_LINE = re.compile(
    r"FOS_VM:programs arch=(\S+) attempt=(\S+) cpus=(\d+) workers=(\d+) families=(\d+) rounds=(\d+) seed=(\d+) "
    r"steps=(\d+) digest=(0x[0-9a-f]{16}) together=(\d+) turns=(\d+) first=(\S+) tables=(\d+) memory=(\d+) "
    r"left=(\d+) refused=(\d+) missing=(\d+) spare=(\d+) runs=(\d+) (ok|fail)")
# After the programs the boot fills the kernel's heap with runs of 64 pages until it is refused one. The
# heap has at most 16 blocks of 64 pages, and nothing else lives there then.
PROGRAMS_RUNS = 16


def programs_lines(serial: str) -> list[str]:
    return [ln.removesuffix("\r").strip(" \t") for ln in serial.split("\n")
            if ln.lstrip(" \t").startswith("FOS_VM:")]


def programs_divergence(lines: list[str], arch: str, attempt: str, listed: int, online: int | None = None,
                        seed: int = PROGRAMS_DEFAULT[0]) -> str | None:
    """Programs ran in address spaces of their own on the processors of `online`, all if that is not said,
    of a machine that lists `listed`. Each answer is the one that is expected, programs of two families ran
    at once if there are two processors for them, and no page is left. Another seed has other answers, as
    many, so only the guest itself can compare those."""
    if len(lines) != 1:
        return f"{len(lines)} programs lines"
    match = PROGRAMS_LINE.fullmatch(lines[0])
    if match is None:
        return f"programs stopped or malformed: {lines[0]}"
    cpus = min(listed, THREADS_MOST)
    here = (((1 << listed) - 1 if online is None else online) & ((1 << cpus) - 1)).bit_count()
    workers = cpus + min(cpus, 4)
    families = min(workers // 2, 4)
    if match[12] != "none":
        return f"programs answer differs at {match[12]}"
    steps, digest = PROGRAMS_ANSWERS.get(workers, (None, None))
    want = dict(arch=arch, attempt=attempt, cpus=here, workers=workers, families=families,
                rounds=PROGRAMS_DEFAULT[1], seed=seed, steps=steps)
    said = dict(zip(want, match.groups()))
    want |= dict(tables=0, memory=0, left=0, refused=0, missing=0, runs=PROGRAMS_RUNS)
    said |= dict(zip(("tables", "memory", "left", "refused", "missing", "runs"), match.group(13, 14, 15, 16, 17, 19)))
    if seed == PROGRAMS_DEFAULT[0]:
        want["digest"], said["digest"] = digest, match[9]
    wrong = next((key for key in want if said[key] != str(want[key])), None)
    if wrong:
        return f"programs {wrong}={said[wrong]}, not {want[wrong]}"
    together, turns, spare = (int(word) for word in match.group(10, 11, 18))
    if (together > 0) != (here > 1 and families > 1):
        return f"programs together={together} on {here} processors with {families} families"
    # A partner's program does not end by itself, so even one processor has to take it back.
    if not turns:
        return "programs turns=0"
    if spare < THREADS_SPARE:
        return f"programs spare={spare}, fewer than {THREADS_SPARE} pages of the boot heap"
    return None if match[20] == "ok" else "programs line ends in fail"


# What Frame arms at boot (`BOOT_DELAYS_NS`), and how early in ppm an interrupt may come
# (`OQ-TIME-01`). An early interrupt must not wake anybody.
DEADLINES_NS = (6_000_000, 2_000_000, 4_000_000)
MAX_EARLY_PPM = 5_000
DEADLINE_LINE = re.compile(
    r"FOS_TIMER:deadlines arch=(\S+) attempt=(\S+) source=(\w+) "
    r"wakes=(\d+:\d+:\d+(?:,\d+:\d+:\d+)*) irqs=(\d+) early_ppm=(\d+) tries=([1-8]) ok"
)


def deadline_lines(serial: str) -> list[str]:
    return [ln.removesuffix("\r").strip(" \t") for ln in serial.split("\n")
            if ln.lstrip(" \t").startswith("FOS_TIMER:")]


def judge_deadlines(lines: list[str], arch: str, attempt: str,
                    source: str | None = None) -> tuple[str, dict[str, object]]:
    """Judge the times at which a guest's real timer woke its three deadlines. `irqs=0` is no
    defect: a host that stops the guest for 6 ms lets every deadline pass before it is armed.
    `source` is the route it must have taken, by default that of an emulated processor."""
    obs: dict[str, object] = {"line": lines}
    if len(lines) != 1:
        return "DeadlineLineCount", obs
    match = DEADLINE_LINE.fullmatch(lines[0])
    if match is None:
        return "DeadlinesRefused", obs
    source = source or {"x86_64": "X86CalibratedLapicAcpiPm", "aarch64": "Arm64GenericTimer"}.get(arch)
    if match.group(1, 2, 3) != (arch, attempt, source):
        return "ForeignDeadlines", obs
    wakes = [tuple(int(n) for n in wake.split(":")) for wake in match[4].split(",")]
    if sorted((ident, due) for ident, due, _ in wakes) != list(enumerate(DEADLINES_NS)):
        return "WrongDeadlines", obs
    if any(at < due for _, due, at in wakes):
        return "EarlyWake", obs
    if wakes != sorted(wakes, key=lambda wake: wake[1]) or wakes != sorted(wakes, key=lambda wake: wake[2]):
        return "WakesOutOfOrder", obs
    if int(match[6]) > MAX_EARLY_PPM:
        return "EarlyInterrupt", obs
    obs["irqs"], obs["early_ppm"], obs["tries"] = (int(match[n]) for n in (5, 6, 7))
    obs["late_ns"] = {ident: at - due for ident, due, at in wakes}
    return "ok", obs


def first_words(res: dict) -> str:
    """The first line that QEMU itself said about its end."""
    lines = (res.get("qemu_said") or "").splitlines()
    return ": " + lines[0][:300] if lines else ""


def case_divergence(res: dict, arch: str, attempt: str, mode: str, required: tuple[str, ...],
                    inventory: tuple[str, ...] | None = None,
                    disk_read: tuple | None = None) -> str | None:
    if res["timed_out"]:
        return {"quiet": "guest fell silent before shutdown",
                "flood": "guest asked for the disk without an end"}.get(res["stop"], "guest shutdown timed out")
    if res["returncode"] != 0:
        return f"QEMU exit {res['returncode']}" + first_words(res)
    if res.get("still"):
        return res["still"]
    judged = res["judged"]
    lines = res["marker_lines"]
    validation = {"bootinfo_validated=1", "probe_signature=1", "probe_chain=1", "probe_journal=1"}
    if judged["stages_passed"] and not validation <= set(lines[0].split(" ")):
        return "loader did not validate the signed BootInfo fixture"
    if "mmu" in judged["stages_passed"] and "bootinfo_bytes=296" not in lines[2].split(" "):
        return "expected all 296 BootInfo fixture bytes preserved at mmu"
    if mode in ("pass", "program", *SUPERVISED_MODES, *PAIR_MODES):
        if mode != "pass" and inventory is None:
            return "invalid expectation"
        if judged["verdict"] != "passed":
            # A guest that stops itself names the reason in its own line.
            said = next((": " + line for line in lines if line.endswith(" fail")), "")
            return f"{judged['error_code']} at line {judged['first_bad_line']}{said}"
        for token in required:
            # General Frame observations were checked at their own stages.
            # These additional case-specific constraints belong to handoff.
            if token.startswith(("desc=", "entropy_sources=")):
                present = token in lines[1].split(" ")
            else:
                present = any(token in line.split(" ") for line in lines)
            if not present:
                return f"missing {token}"
        argv = res.get("argv", [])
        if inventory is not None:
            if disk_read is None:
                return "invalid expectation"
            console, problem = res.get("console"), None
            if mode == "linux" and console is not None:
                console, problem = without_random(console, len(LINUX_FACTS))
            if mode in PAIR_MODES and console is not None:
                console, problem = without_requests(console)
            problem = (problem
                       or inventory_divergence(res.get("pci_lines", []), arch, attempt, inventory, disk_read,
                                               argv_mac(argv), console, argv_vectors(argv))
                       or acpi_divergence(res.get("acpi_lines", []), arch, attempt, argv)
                       or topology_divergence(res.get("topology_lines", []), arch, attempt, argv)
                       or loaded_divergence(res.get("proc_lines", []), arch, attempt, mode, res.get("program_facts"))
                       or refused_divergence(res.get("refused_lines", []), arch, attempt, mode)
                       or (pair_divergence(res.get("svc_lines", []), res.get("route_lines", []), arch, attempt, mode)
                           if mode in PAIR_MODES else
                           supervision_divergence(res.get("svc_lines", []), arch, attempt, mode in SUPERVISED_MODES)
                           or pair_divergence([], res.get("route_lines", []), arch, attempt, mode)))
            if problem:
                return problem
        timed, seen = judge_deadlines(res.get("timer_lines", []), arch, attempt)
        if timed != "ok":
            return f"timer deadlines: {timed} in {seen['line']}"
        # The second and the third refuse a machine whose processors they do not know.
        count, machine = argv_processors(arch, argv)
        listed = count or 0
        return (smp_divergence(res.get("smp", []), arch, attempt, argv)
                or threads_divergence(res.get("threads_lines", []), arch, attempt, listed,
                                      sockets=2 if machine in ("numa", "virt/8") else 1)
                or programs_divergence(res.get("programs_lines", []), arch, attempt, listed))
    if res.get("svc_lines"):
        return "supervision record in an unsupervised boot"
    if res.get("route_lines"):
        return "route event in a boot without a service"
    if res.get("refused_lines"):
        return "refused call in a boot that stops before it"
    if mode == "loaded":
        if len(required) != 2:
            return "invalid expectation"
        reason, facts = required
        previous = list(lab06.REQUIRED_STAGES[:-1])
        expected = f"FOS_BOOT:ready arch={arch} attempt={attempt} {reason} fail"
        if (judged["error_code"] != "BootStageFailed" or judged["stages_passed"] != previous
                or len(lines) != len(previous) + 1 or lines[-1] != expected):
            return f"expected {previous} followed by {expected}, got {judged['error_code']}"
        proc = [] if facts is None else [f"FOS_PROC:exit arch={arch} attempt={attempt} {facts}"]
        if res.get("proc_lines") != proc:
            return "loaded program line missing, repeated or different"
        return None
    if mode != "refuse" or len(required) != 3:
        return "invalid expectation"
    if res.get("smp"):
        return "refused boot reported processor startup"
    if res.get("proc_lines"):
        return "refused boot reported a loaded program"
    if b"FOS_" in (res.get("console") or b""):
        return "refused boot printed on the console"
    prefix, reason, verdict = required
    stage = prefix.removeprefix("FOS_BOOT:")
    previous = list(lab06.REQUIRED_STAGES[:lab06.REQUIRED_STAGES.index(stage)])
    expected = f"{prefix} arch={arch} attempt={attempt} {reason} fail"
    if (verdict != "fail" or judged["error_code"] != "BootStageFailed"
            or judged["stages_passed"] != previous or len(lines) != len(previous) + 1
            or lines[-1] != expected):
        return f"expected only {previous} followed by {expected}, got {judged['error_code']}"
    return None


def reconcile(expected: tuple[str, ...], events: list[dict], run: str, tree: str) -> dict:
    """Require exactly one ordered terminal observation for each frozen case."""
    counts = Counter(ev["case"] for ev in events)
    missing = [cid for cid in expected if not counts[cid]]
    errors = []
    if not expected or len(set(expected)) != len(expected):
        errors.append("empty or duplicate case roster")
    if [ev["case"] for ev in events] != list(expected):
        errors.append("missing, reordered, duplicate or foreign case")
    if tree == "unbound":
        errors.append("runner source tree is unbound")
    passed = 0
    unreached, held = [], {}
    for step, ev in enumerate(events, 1):
        cid = ev["case"]
        if (type(ev.get("step")) is not int or (ev["run"], ev["tree"], ev["step"]) != (run, tree, step)
                or counts[cid] != 1 or step > len(expected) or cid != expected[step - 1]
                or not ev["attempt"].endswith("-" + run)):
            errors.append(f"unexpected event {step} for {cid}")
        elif ev.get("unreached") is True and ev["first_divergence"] is None:
            unreached.append(cid)  # fos-zzfwd: stopped before the firmware handed over; did not run
        elif why := excused(ev):
            held[cid] = f"{why}: {ev['first_divergence']}"  # fos-viy14: did not run
        elif ev["first_divergence"] is not None:
            errors.append(f"{cid}: {ev['first_divergence']}")
        elif ev["judged_verdict"] != ("passed" if ev.get("mode") in ("pass", *SUPERVISED_MODES, *PAIR_MODES)
                                      else "failed"):
            errors.append(f"unexpected terminal verdict for {cid}")
        elif "mode" not in ev and ev["error_code"] != ev["expected"]:
            errors.append(f"wrong negative control for {cid}")
        else:
            passed += 1
    unrun = len(missing) + len(unreached) + len(held)
    return dict(cases_total=len(expected), cases_passed=passed, cases_failed=len(expected) - passed - unrun,
                cases_unrun=unrun, missing=missing, unreached=unreached, held=held, failures=errors)


def suite_status(counts: dict) -> tuple[str, int]:
    """Any failure fails the suite. Otherwise a case that did not run leaves it unrun (exit 2)."""
    if counts["failures"]:
        return "failed", 1
    return ("did-not-run", 2) if counts["cases_unrun"] else ("passed", 0)


def finish_suite(path: Path, events: list[dict], expected: tuple[str, ...], run: str, tree: str,
                 arch: str, clean_id: str, markers: list[str], omitted: str) -> dict:
    """Mutate only the accepted capture. Keep replay controls distinct from guest boots."""
    for event in events:
        event["embedding"] = "Native"
    # fos-zzfwd: replaying a capture that was never taken does not run either.
    uncaptured = any((ev.get("unreached") is True or excused(ev)) and ev["attempt"] == clean_id for ev in events)
    controls = (
        (clean_id, [line for line in markers if not line.startswith(f"FOS_BOOT:{omitted} ")], "StageOutOfOrder"),
        ("foreign-" + run, markers, "ForeignAttemptMarker"),
        ("silent-" + run, [], "MissingMandatoryStages"),
    )
    for cid, (attempt, lines, error) in zip(expected[-3:], controls, strict=True):
        stream = "\n".join(lines)
        start = time.monotonic_ns()
        result = lab06.parse_and_judge_markers(stream, arch, attempt, frame_profile=True)
        elapsed = (time.monotonic_ns() - start) / 1_000_000
        matched = result["verdict"] == "failed" and result["error_code"] == error
        unrun = uncaptured and error != "MissingMandatoryStages" and not markers
        if error != "MissingMandatoryStages" and not markers:
            matched = unrun
        events.append(dict(run=run, tree=tree, step=len(events) + 1, case=cid, arch=arch,
                           attempt=attempt, embedding="Simulated", expected=error, unreached=unrun,
                           marker_lines=lines, fixture_sha256=hashlib.sha256(stream.encode()).hexdigest(),
                           judged_verdict=result["verdict"], error_code=result["error_code"],
                           first_bad_line=result["first_bad_line"], elapsed_ms=elapsed,
                           first_divergence=None if matched else f"expected {error} from captured stream"))
    encoded = b"".join((json.dumps(ev, sort_keys=True) + "\n").encode() for ev in events)
    with path.open("xb") as fh:
        fh.write(encoded)
    counts = reconcile(expected, events, run, tree)
    if path.read_bytes() != encoded:
        counts["failures"].append("saved event log differs from observed results")
    if current_git_tree() != tree:
        counts["failures"].append("index snapshot changed during execution")
    if os.environ.get("FOS_FRAME_RUN"):
        keys = ("run", "tree", "arch", "case", "step", "attempt", "machine", "cpu",
                "efi_sha256", "image_sha256", "returncode", "marker_lines", "embedding")
        for event in events:
            if event["embedding"] == "Native":
                wire = {k: event[k] for k in keys}
                if event["unreached"] and event["first_divergence"] is None:
                    wire["unreached" if event["returncode"] is None else "never_began"] = True
                elif excused(event):
                    wire["held_ms"] = event["held_ms"]
                print("row=frame " + json.dumps(wire, sort_keys=True))
    return counts


def cleanup_case_artifacts(img_path: Path) -> None:
    """Remove a passed case's spent disk, console log, and NVRAM copy (fos-twvy0)."""
    for artifact in (
        img_path,
        console_path(img_path),
        trace_path(img_path),
        img_path.with_suffix(".vars"),
        img_path.with_suffix(".writes"),
    ):
        try:
            artifact.unlink(missing_ok=True)
        except OSError:
            pass


def cleanup_suite_scratch(
    scratch: Path,
    events_path: Path,
    code: int,
    *,
    remove_all: bool = False,
) -> None:
    """Clean scratch after a passing suite while retaining everything on failure/unrun (fos-twvy0)."""
    if code != 0 or not scratch.exists():
        return
    resolved_scratch = scratch.resolve()
    resolved_events = events_path.resolve()
    if remove_all or not resolved_events.is_relative_to(resolved_scratch):
        shutil.rmtree(scratch, ignore_errors=True)
        return
    for child in list(scratch.iterdir()):
        if child.resolve() == resolved_events:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)
        else:
            try:
                child.unlink(missing_ok=True)
            except OSError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="FRM.02 live QEMU x86_64 E2E harness (fos-2u1kb).")
    parser.add_argument("--efi", type=Path, default=DEFAULT_EFI)
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events output path")
    parser.add_argument("--timeout", type=float, default=20.0,
                        help="Longest a guest's serial output may stay silent, in seconds; 120 s caps each boot")
    args = parser.parse_args()

    run_id = suite_run("frm02")
    tree = current_git_tree()
    qemu_bin = shutil.which("qemu-system-x86_64")
    firmware_path = lab06.find_edk2_firmware("x86_64")

    # fos-uamkm: the check of a kernel thread's stack needs the names of the image.
    names = unnamed = None
    if args.efi.is_file():
        try:
            names = frame_evidence.image_names(args.efi)
        except (OSError, ValueError) as err:
            unnamed = f"{args.efi.with_name('fos_boot.pdb')}: {err}"

    if qemu_bin is None or firmware_path is None or names is None or tree == "unbound":
        missing = []
        if tree == "unbound":
            missing.append("matching index snapshot for Frame and scripts")
        if qemu_bin is None:
            missing.append("qemu-system-x86_64")
        if firmware_path is None:
            missing.append("edk2-x86_64-code.fd")
        if not args.efi.is_file():
            missing.append(str(args.efi))
        elif names is None:
            missing.append(unnamed)
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "did-not-run",
                    "cases_total": len(EXPECTED), "cases_passed": 0, "cases_failed": 0,
                    "cases_unrun": len(EXPECTED), "missing": EXPECTED,
                    "evidence_class": "Native",
                    "qualifies_frm02_qemu_x86_64": False,
                    "missing_prerequisites": missing,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    efi_bytes = args.efi.read_bytes()
    efi_sha = hashlib.sha256(efi_bytes).hexdigest()
    # fos-i12zh: an image that may overrun EDK2's 128 KiB DXE stack fails before any boot, since
    # the overrun would hang the guest with no marker.
    budget = frame_evidence.STACK_BUDGET
    try:
        depth, chain = frame_evidence.stack_depth_x86(efi_bytes)
        stack_problem = None if depth <= budget else f"static stack depth {depth} exceeds {budget}"
    except ValueError as err:
        depth, chain, stack_problem = None, [], f"static stack depth not bounded: {err}"
    stack = {"stack_depth": depth, "stack_budget": budget,
             "stack_chain": [f"{rva:#x}:{size}" for rva, size in chain]}
    # fos-uamkm: a thread that uses up its stack stops the machine, and only if an interrupt comes at its deepest point.
    threads, thread_problem = frame_evidence.thread_stack_record(efi_bytes, names)
    stack |= threads
    # fos-ourhk: the probe's files beside the loader take less than 64 KiB.
    room_problem = lab06.esp_room_problem([len(efi_bytes), 1 << 16])
    problems = [problem for problem in (stack_problem, thread_problem, room_problem) if problem]
    if problems:
        print(json.dumps({"run": run_id, "tree": tree, "arch": "x86_64", "evidence_class": "Native",
                          "efi_sha256": efi_sha, "status": "failed", "qualifies_frm02_qemu_x86_64": False,
                          **stack, "cases_total": len(EXPECTED), "cases_passed": 0, "cases_failed": 0,
                          "cases_unrun": len(EXPECTED), "failures": problems}, indent=2, sort_keys=True))
        return 1
    scratch = safe_scratch_base() / f"frm02-e2e-{uuid.uuid4().hex[:10]}"
    scratch.mkdir(parents=True, exist_ok=True)
    events_path = args.events if args.events is not None else (scratch / "events.jsonl")
    events_path.parent.mkdir(parents=True, exist_ok=True)

    cases = [
        (
            "fos-64e-721-clean-boot-rdrand",
            "frm02-clean-1",
            "qemu64,+smep,+smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-clean-1\n",
            "pass",
            ("wx=enforced", "bp_vector=3", "bp_count=1", "pf_vector=14", "pf_count=1", "cr2_matched=1", "source=x2apic_oneshot"),
        ),
        (
            "fos-64e-masked-smap-refused",
            "frm02-no-smap",
            "qemu64,+smep,-smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-no-smap\n",
            "refuse",
            ("FOS_BOOT:handoff", "missing=smap", "fail"),
        ),
        (
            "fos-64e-masked-nx-refused",
            "frm02-no-nx",
            "qemu64,-nx,+smep,+smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-no-nx\n",
            "refuse",
            ("FOS_BOOT:handoff", "missing=nx", "fail"),
        ),
        (
            "fos-64e-no-entropy-refused",
            "frm02-no-rng",
            "qemu64,+smep,+smap,+x2apic,-rdrand,-rdseed",
            [],
            "attempt=frm02-no-rng\ndisable_fw_rng=1\ndisable_hw_rng=1\n",
            "refuse",
            ("FOS_BOOT:handoff", "reason=no_entropy_source", "fail"),
        ),
        (
            "fos-64e-efi-virtio-rng-without-rdrand",
            "frm02-efi-rng",
            "qemu64,+smep,+smap,+x2apic,-rdrand,-rdseed",
            ["-device", "virtio-rng-pci"],
            "attempt=frm02-efi-rng\n",
            "pass",
            ("entropy_sources=1", "bp_count=1", "pf_count=1"),
        ),
        (
            "fos-how-clean-repeat-fresh-attempt",
            "frm02-repeat-2",
            "qemu64,+smep,+smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-repeat-2\n",
            "pass",
            (f"attempt=frm02-repeat-2-{run_id}", "bp_count=1", "pf_count=1"),
        ),
        (
            "fos-m65l-q35-two-sockets-numa",
            "frm02-numa",
            "qemu64,+smep,+smap,+x2apic,+rdrand",
            list(NUMA_ARGS),
            "attempt=frm02-numa\n",
            "pass",
            ("bp_count=1", "pf_count=1", "source=x2apic_oneshot"),
        ),
        (
            "fos-64e-truncated-boot-info",
            "frm02-bad-info",
            "qemu64,+smep,+smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-bad-info\n",
            "refuse",
            ("FOS_BOOT:loader", "reason=invalid_boot_info_probe", "fail"),
        ),
        (
            "fos-n2tl3-usable-overlaps-kernel", "frm02-overlap",
            "qemu64,+smep,+smap,+x2apic,+rdrand", [], "attempt=frm02-overlap\n",
            "refuse", ("FOS_BOOT:loader", "reason=extent_overlap", "fail"),
        ),
        ("fos-n2tl3-x86_64-granule", "frm02-bad-page", "qemu64,+smep,+smap,+x2apic,+rdrand", [],
         "attempt=frm02-bad-page\ngranule=16384\n", "refuse",
         ("FOS_BOOT:loader", "reason=unsupported_granule", "fail")),
    ]
    for key, (reason, facts) in LOADED.items():
        cases.append((f"fos-bx7y4-x86_64-loaded-{key}", f"frm02-loaded-{key}", "qemu64,+smep,+smap,+x2apic,+rdrand", [],
                      f"attempt=frm02-loaded-{key}\nprobe_loaded={key}\n", "loaded", (f"reason={reason}", facts)))
    # fos-yyv4z: a divide error in ring 3 stops the program, as an undefined instruction does.
    cases.append(("fos-yyv4z-x86_64-loaded-divide", "frm02-loaded-divide", "qemu64,+smep,+smap,+x2apic,+rdrand", [],
                  "attempt=frm02-loaded-divide\nprobe_loaded=divide\n", "loaded", ("reason=loaded_refused", None)))
    # fos-gmu0o.3.3: the program reads the local APIC, which only the kernel's root has. If the CPU found the
    # page and refused it, the program was not on its own root, and the reason is loaded_foreign_page.
    cases.append(("fos-gmu0o.3.3-x86_64-loaded-kernel", "frm02-loaded-kernel", "qemu64,+smep,+smap,+x2apic,+rdrand", [],
                  "attempt=frm02-loaded-kernel\nprobe_loaded=kernel\n", "loaded", ("reason=loaded_refused", None)))
    cases.append(("fos-lbmwn-x86_64-kill-restart", "frm02-restart", "qemu64,+smep,+smap,+x2apic,+rdrand", [],
                  "attempt=frm02-restart\nsupervise=restart\n", "restart", ("bp_count=1",)))
    cases.append(("fos-lsuqz-x86_64-linux-restart", "frm02-linux", "qemu64,+smep,+smap,+x2apic,+rdrand", [],
                  "attempt=frm02-linux\nsupervise=restart\npersonality=linux\n", "linux", ("bp_count=1",)))
    cases.append(("fos-w6o81-x86_64-disk-stands-still", "frm02-still", "qemu64,+smep,+smap,+x2apic,+rdrand", [],
                  "attempt=frm02-still\n", "pass", ("bp_count=1",)))
    for mode, (value, _) in PAIR_MODES.items():
        cases.append((f"fos-nfxov-x86_64-{mode}", f"frm02-{mode}", "qemu64,+smep,+smap,+x2apic,+rdrand", [],
                      f"attempt=frm02-{mode}\nservice={value}\n", mode, ("bp_count=1",)))
    for name, reason in REFUSALS.items():
        cases.append((f"fos-n2tl3-x86_64-{name}", f"frm02-{name}", "qemu64,+smep,+smap,+x2apic,+rdrand",
                      [], f"attempt=frm02-{name}\n", "refuse", ("FOS_BOOT:loader", f"reason={reason}", "fail")))

    events: list[dict[str, object]] = []
    clean_markers_for_corrupt_check: list[str] = []
    info, _, _ = frm01.staging_inputs("x86_64")
    wire = frm01.encode_boot_info(info)
    frm01.decode_and_validate_boot_info(wire)
    overlap = tuple(e._replace(base=info.kernel_base) if e.kind == frm01.KIND_USABLE else e
                    for e in info.extents)
    bad_wires = {
        "fos-64e-truncated-boot-info": wire[:-1],
        "fos-n2tl3-usable-overlaps-kernel": frm01.encode_boot_info(info._replace(extents=overlap)),
    }

    for step, (cid, attempt, cpu_arg, extra_args, cfg_text, mode, req_tokens) in enumerate(cases, 1):
        cfg_text = cfg_text.replace(f"attempt={attempt}\n", f"attempt={attempt}-{run_id}\n", 1)
        attempt += "-" + run_id
        img = build_fat16_esp_image(
            scratch / f"{cid}.img",
            efi_bytes,
            b"BOOTX64 EFI",
            (cfg_text + "probe_boot_info=1\n").encode("utf-8"),
            probe_inputs("x86_64", bad_wires.get(cid, wire), cid),
            disk_signature=secrets.randbits(32),
        )
        before = img.read_bytes()
        res = run_qemu_case(
            "x86_64", "q35", qemu_bin, firmware_path, img, cpu_arg, extra_args, attempt, timeout_s=args.timeout,
            supervised=mode in SUPERVISED_MODES,
            still=StillDisk() if cid.endswith("-disk-stands-still") else None,
        )
        markers: list[str] = res["marker_lines"]  # type: ignore[assignment]
        judged: dict[str, object] = res["judged"]  # type: ignore[assignment]
        inventory = (case_inventory(Q35_INVENTORY, extra_args) if mode in ("pass", *SUPERVISED_MODES, *PAIR_MODES)
                     else None)
        div = (image_divergence(before, img.read_bytes(), "unreached") if res["unreached"] else
               case_divergence(res, "x86_64", attempt, mode, req_tokens, inventory, disk_facts(img))
               or frame_evidence.component_divergence(res["component_trace"], "x86_64", attempt)
               or image_divergence(before, img.read_bytes(), mode))
        if cid == "fos-64e-721-clean-boot-rdrand" and div is None and not res["unreached"]:
            clean_markers_for_corrupt_check = list(markers)
        events.append(
            {
                "run": run_id,
                "step": step,
                "case": cid,
                "tree": tree,
                "arch": "x86_64",
                "cpu": cpu_arg,
                "machine": "q35",
                "attempt": attempt,
                "efi_sha256": efi_sha,
                "image_sha256": hashlib.sha256(img.read_bytes()).hexdigest(),
                "replay_argv": res["argv"], "returncode": res["returncode"],
                "expected": req_tokens, "error_code": judged.get("error_code"),
                "mode": mode,
                "judged_verdict": judged.get("verdict"),
                "stages_passed": judged.get("stages_passed"),
                "marker_lines": res["component_trace"] if div is None else [],
                "pci_lines": res["pci_lines"] if div is None else [],
                "acpi_lines": res["acpi_lines"] if div is None else [],
                "topology_lines": res["topology_lines"] if div is None else [],
                "proc_lines": res["proc_lines"] if div is None else [],
                "svc_lines": res["svc_lines"] if div is None else [],
                "route_lines": res["route_lines"] if div is None else [],
                "refused_lines": res["refused_lines"] if div is None else [],
                "timer_lines": res["timer_lines"] if div is None else [],
                "threads_lines": res["threads_lines"] if div is None else [],
                "programs_lines": res["programs_lines"] if div is None else [],
                "smp_lines": [line for _, line in res["smp"]] if div is None else [],
                "console_sha256": (None if res["console"] is None
                                   else hashlib.sha256(res["console"]).hexdigest()),
                "elapsed_ms": res["elapsed_ms"],
                "unreached": res["unreached"], "qemu_said": res["qemu_said"],
                "held_ms": res["held_ms"], "spoiled": spoiled(before, img.read_bytes(), mode),
                "first_divergence": div,
            }
        )
        if div is None and not res["unreached"]:
            cleanup_case_artifacts(img)

    counts = finish_suite(events_path, events, EXPECTED, run_id, tree, "x86_64",
                          "frm02-clean-1-" + run_id, clean_markers_for_corrupt_check, "trap")
    status, code = suite_status(counts)
    cleanup_suite_scratch(scratch, events_path, code, remove_all=bool(os.environ.get("FOS_FRAME_RUN")))
    summary = {
        "run": run_id,
        "tree": tree,
        "arch": "x86_64",
        "evidence_class": "Native",
        "efi_sha256": efi_sha,
        "firmware_path": firmware_path,
        "qemu_bin": qemu_bin,
        "status": status,
        "qualifies_frm02_qemu_x86_64": code == 0,
        **counts,
        **stack,
        "events_path": str(events_path) if events_path.is_file() else None,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
