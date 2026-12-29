#!/usr/bin/env python3
"""FRM.01 G0 readiness checker (`fos-hb9ap`: `fos-ytk`, `fos-51l`).

Implements:
  - `BootInfo` binary encoder, decoder, and strict layout validator for `x86_64` (4 KiB)
    and `aarch64` (4 KiB / 16 KiB), rejecting truncation, trailing bytes, overflow,
    misalignment, overlapping Reserved/Usable extents, missing firmware handoff pointers,
    and invalid ISA/granule combinations BEFORE allocator handoff (`fos-ytk`).
  - Signed boot fixture generator and loader-boundary verifier for both `x86_64` and
    `aarch64`, verifying domain-separated fixture manifest signatures and content-addressed
    SHA-256 digests of kernel, bootfs, and `BootInfo` (`fos-51l`).

Evidence honesty (Doctrine C5):
  - All verdicts here are tagged `Simulated+Static` using a non-production test fixture
    key (`FixtureTestKeyOnly`). Real QEMU boot and production hardware signing remain
    separate integration obligations (`FRM.02`, `FRM.03`, `LAB.06`, `SEC.06`).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import struct
import sys
from typing import NamedTuple

BOOTINFO_MAGIC = b"FOSBINFO"
BOOTINFO_VERSION = 1
FIXTURE_MAGIC = b"FOSBOOTF"
FIXTURE_VERSION = 1

ARCH_X86_64 = 1
ARCH_AARCH64 = 2
ARCH_NAMES = {ARCH_X86_64: "x86_64", ARCH_AARCH64: "aarch64"}
ARCH_BY_NAME = {"x86_64": ARCH_X86_64, "aarch64": ARCH_AARCH64}

# Memory map extent kinds (`docs/spec/boot.md`).
KIND_USABLE = 1
KIND_RESERVED = 2
KIND_KERNEL = 3
KIND_BOOTFS = 4
KIND_LOADER_TRANSFER = 5
KIND_ACPI = 6
KIND_MMIO = 7
VALID_KINDS = frozenset(
    {
        KIND_USABLE,
        KIND_RESERVED,
        KIND_KERNEL,
        KIND_BOOTFS,
        KIND_LOADER_TRANSFER,
        KIND_ACPI,
        KIND_MMIO,
    }
)
KIND_NAMES = {
    KIND_USABLE: "Usable",
    KIND_RESERVED: "Reserved",
    KIND_KERNEL: "Kernel",
    KIND_BOOTFS: "Bootfs",
    KIND_LOADER_TRANSFER: "LoaderTransfer",
    KIND_ACPI: "Acpi",
    KIND_MMIO: "Mmio",
}
FLAG_NO_DUMP = 1
VALID_EXTENT_FLAGS = FLAG_NO_DUMP

EXPECTED_G0_STAGES = ("loader", "handoff", "mmu", "trap", "timer", "ready")

# Explicit non-production fixture test key (never claimed as production hardware signing).
FIXTURE_TEST_KEY_ID = "FixtureTestKeyOnly-G0-v1"
FIXTURE_TEST_KEY_BYTES = hashlib.sha256(b"frankenos-frm01-g0-nonproduction-fixture-key-v1").digest()
MANIFEST_SIG_DOMAIN = b"FOS-BOOT-FIXTURE-MANIFEST-V1\x00"

# Header format:
#   8s magic, H version, H arch, I page_granule,
#   Q kernel_base, Q kernel_len, 32s kernel_sha256,
#   Q bootfs_base, Q bootfs_len, 32s bootfs_sha256,
#   Q firmware_ptr, I fb_width, I fb_height, I fb_stride, I fb_format,
#   I slot_id, I trial_counter, I extent_count, I reserved_flags
BOOTINFO_HDR_FMT = "<8sHHIQQ32sQQ32sQIIIIIIII"
BOOTINFO_HDR_SIZE = struct.calcsize(BOOTINFO_HDR_FMT)
EXTENT_FMT = "<QQII"  # base, length, kind, flags
EXTENT_SIZE = struct.calcsize(EXTENT_FMT)
U64_MAX = (1 << 64) - 1


class MemoryExtent(NamedTuple):
    base: int
    length: int
    kind: int
    flags: int = 0


class BootInfo(NamedTuple):
    arch: int
    page_granule: int
    kernel_base: int
    kernel_len: int
    kernel_sha256: bytes
    bootfs_base: int
    bootfs_len: int
    bootfs_sha256: bytes
    firmware_ptr: int
    fb_width: int
    fb_height: int
    fb_stride: int
    fb_format: int
    slot_id: int
    trial_counter: int
    extents: tuple[MemoryExtent, ...]


class ValidationError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# BLAKE3 (2021-11-02 specification), unkeyed, 32-byte output, written from the
# public specification for STO.02 page and root digests. No guest code.
_B3_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_B3_PERMUTE = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START, _B3_CHUNK_END, _B3_PARENT, _B3_ROOT = 1, 2, 4, 8


def _b3_compress(cv: tuple[int, ...], block: bytes, counter: int, block_len: int, flags: int) -> list[int]:
    mask = 0xFFFFFFFF
    m = list(struct.unpack("<16I", block.ljust(64, b"\0")))
    s = [*cv, *_B3_IV[:4], counter & mask, counter >> 32, block_len, flags]

    def g(a: int, b: int, c: int, d: int, x: int, y: int) -> None:
        s[a] = (s[a] + s[b] + x) & mask
        s[d] = ((s[d] ^ s[a]) >> 16 | (s[d] ^ s[a]) << 16) & mask
        s[c] = (s[c] + s[d]) & mask
        s[b] = ((s[b] ^ s[c]) >> 12 | (s[b] ^ s[c]) << 20) & mask
        s[a] = (s[a] + s[b] + y) & mask
        s[d] = ((s[d] ^ s[a]) >> 8 | (s[d] ^ s[a]) << 24) & mask
        s[c] = (s[c] + s[d]) & mask
        s[b] = ((s[b] ^ s[c]) >> 7 | (s[b] ^ s[c]) << 25) & mask

    for round_no in range(7):
        g(0, 4, 8, 12, m[0], m[1]); g(1, 5, 9, 13, m[2], m[3])
        g(2, 6, 10, 14, m[4], m[5]); g(3, 7, 11, 15, m[6], m[7])
        g(0, 5, 10, 15, m[8], m[9]); g(1, 6, 11, 12, m[10], m[11])
        g(2, 7, 8, 13, m[12], m[13]); g(3, 4, 9, 14, m[14], m[15])
        if round_no < 6:
            m = [m[i] for i in _B3_PERMUTE]
    return [s[i] ^ s[i + 8] for i in range(8)] + [s[i + 8] ^ cv[i] for i in range(8)]


def _b3_node(data: bytes, chunk: int) -> tuple[tuple[int, ...], bytes, int, int, int]:
    """The final compression inputs of the subtree over `data`, not yet compressed:
    (chaining value, block, counter, block length, flags)."""
    if len(data) > 1024:
        left = 1024 << ((len(data) - 1) // 1024).bit_length() - 1
        halves = [_b3_node(part, at) for part, at in ((data[:left], chunk), (data[left:], chunk + left // 1024))]
        block = b"".join(struct.pack("<8I", *_b3_compress(*node)[:8]) for node in halves)
        return _B3_IV, block, 0, 64, _B3_PARENT
    blocks = [data[i:i + 64] for i in range(0, len(data), 64)] or [b""]
    cv = _B3_IV
    for i, block in enumerate(blocks[:-1]):
        cv = tuple(_b3_compress(cv, block, chunk, 64, _B3_CHUNK_START if i == 0 else 0)[:8])
    start = _B3_CHUNK_START if len(blocks) == 1 else 0
    return cv, blocks[-1], chunk, len(blocks[-1]), start | _B3_CHUNK_END


def blake3(data: bytes) -> bytes:
    cv, block, _, block_len, flags = _b3_node(data, 0)
    return struct.pack("<8I", *_b3_compress(cv, block, 0, block_len, flags | _B3_ROOT)[:8])


BOOTFS_MODE_READ, BOOTFS_MODE_EXEC = 1, 2


def build_bootfs(files: dict[str, tuple[int, bytes]]) -> tuple[bytes, bytes]:
    """An STO.02 archive of sealed files {path: (mode, body)} and its root digest:
    sorted 60-byte entries, a flat table of per-page BLAKE3 hashes, 4 KiB-aligned bodies."""
    if not isinstance(files, dict):
        raise ValueError("bootfs files must be a dict")
    for path, entry in files.items():
        if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
            raise ValueError(f"invalid bootfs path: {path!r}")
        parts = path.split("/")[1:]
        if not parts or any(seg in ("", ".", "..") for seg in parts):
            raise ValueError(f"non-canonical bootfs path: {path!r}")
        if len(path.encode("utf-8")) > 0xFFFF:
            raise ValueError(f"bootfs path exceeds u16 length: {path!r}")
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise ValueError(f"bootfs entry for {path!r} must be (mode, body)")
        mode, body = entry
        if type(mode) is not int or mode not in (1, 2, 3):
            raise ValueError(f"invalid bootfs mode {mode!r} for {path!r}")
        if not isinstance(body, bytes):
            raise ValueError(f"bootfs body for {path!r} must be bytes")
    paths = sorted(files, key=str.encode)
    pages = {p: [files[p][1][i:i + 4096].ljust(4096, b"\0") for i in range(0, len(files[p][1]), 4096)]
             for p in paths}
    table_len = sum(60 + len(p.encode()) for p in paths)
    hashes_at = 64 + table_len
    total_pages = sum(len(v) for v in pages.values())
    bodies_at = -(-(hashes_at + 32 * total_pages) // 4096) * 4096
    table, hashes, bodies, first = b"", b"", b"", 0
    for path in paths:
        mode, body = files[path]
        page_hashes = [blake3(page) for page in pages[path]]
        file_hash = (blake3(b"") if not page_hashes else page_hashes[0] if len(page_hashes) == 1
                     else blake3(b"".join(page_hashes)))
        table += struct.pack("<HHIIQQ32s", len(path.encode()), mode, first, len(page_hashes),
                             bodies_at + len(bodies), len(body), file_hash) + path.encode()
        hashes += b"".join(page_hashes)
        bodies += b"".join(pages[path])
        first += len(page_hashes)
    header = struct.pack("<8sIIIIQQQ16x", b"FOSBFS01", 1, 4096, len(paths), 64, hashes_at, bodies_at,
                         bodies_at + len(bodies))
    meta = (header + table + hashes).ljust(bodies_at, b"\0")
    return meta + bodies, blake3(meta)


# What `fos-boot` assembles into its read-only data, in this order (`programs()` in its main.rs): the
# loaded program, and the client and the service of `service=` (fos-nfxov).
LINKED_PROGRAMS = ("init", "client", "service")


def linked_elfs_from_efi(efi: bytes, arch: str) -> dict[str, bytes]:
    """The programs that `fos-boot` links, copied out of the loader image under test: every ELF64
    ET_DYN for the ISA, each ending where its last PT_LOAD's file bytes end. Any other number of
    them than `LINKED_PROGRAMS` is refused."""
    machines = {"x86_64": 62, "aarch64": 183}
    if arch not in machines:
        raise ValueError(f"unsupported arch {arch!r}")
    machine = machines[arch]
    found = []
    at = efi.find(b"\x7fELF\x02\x01\x01")
    while at >= 0:
        next_at = at + 1
        if at + 64 <= len(efi) and efi[at + 16:at + 20] == struct.pack("<HH", 3, machine):
            phoff, = struct.unpack_from("<Q", efi, at + 32)
            phentsize, phnum = struct.unpack_from("<HH", efi, at + 54)
            if phentsize < 56 or phoff < 64 or at + phoff + phnum * phentsize > len(efi):
                raise ValueError(f"malformed or truncated {arch} ELF program headers in loader image")
            loads = [struct.unpack_from("<IIQQQQQQ", efi, at + phoff + i * phentsize) for i in range(phnum)]
            end = max((offset + filesz for kind, _, offset, _, _, filesz, _, _ in loads if kind == 1), default=0)
            if end < 64 or at + end > len(efi):
                raise ValueError(f"truncated {arch} ELF PT_LOAD payload in loader image")
            found.append(efi[at:at + end])
            next_at = at + end
        at = efi.find(b"\x7fELF\x02\x01\x01", next_at)
    if len(found) != len(LINKED_PROGRAMS):
        raise ValueError(f"expected {len(LINKED_PROGRAMS)} embedded {arch} ELFs "
                         f"({', '.join(LINKED_PROGRAMS)}), found {len(found)}")
    return dict(zip(LINKED_PROGRAMS, found))


def init_elf_from_efi(efi: bytes, arch: str) -> bytes:
    """The loaded program that `fos-boot` links."""
    return linked_elfs_from_efi(efi, arch)["init"]


def encode_boot_info(info: BootInfo) -> bytes:
    hdr = struct.pack(
        BOOTINFO_HDR_FMT,
        BOOTINFO_MAGIC,
        BOOTINFO_VERSION,
        info.arch,
        info.page_granule,
        info.kernel_base,
        info.kernel_len,
        info.kernel_sha256,
        info.bootfs_base,
        info.bootfs_len,
        info.bootfs_sha256,
        info.firmware_ptr,
        info.fb_width,
        info.fb_height,
        info.fb_stride,
        info.fb_format,
        info.slot_id,
        info.trial_counter,
        len(info.extents),
        0,
    )
    body = b"".join(struct.pack(EXTENT_FMT, e.base, e.length, e.kind, e.flags) for e in info.extents)
    return hdr + body


def decode_and_validate_boot_info(raw: bytes) -> BootInfo:
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValidationError("MalformedBootInfo", "BootInfo payload must be bytes-like")
    if len(raw) < BOOTINFO_HDR_SIZE:
        raise ValidationError("TruncatedHeader", f"buffer len {len(raw)} < header {BOOTINFO_HDR_SIZE}")
    (
        magic,
        version,
        arch,
        granule,
        k_base,
        k_len,
        k_sha,
        b_base,
        b_len,
        b_sha,
        fw_ptr,
        fb_w,
        fb_h,
        fb_stride,
        fb_fmt,
        slot_id,
        trial_counter,
        ext_count,
        reserved_flags,
    ) = struct.unpack(BOOTINFO_HDR_FMT, raw[:BOOTINFO_HDR_SIZE])

    if magic != BOOTINFO_MAGIC:
        raise ValidationError("BadMagic", f"unexpected BootInfo magic {magic!r}")
    if version != BOOTINFO_VERSION:
        raise ValidationError("UnsupportedVersion", f"unsupported BootInfo version {version}")
    if arch not in ARCH_NAMES:
        raise ValidationError("UnsupportedArch", f"unknown arch tag {arch}")
    if reserved_flags != 0:
        raise ValidationError("NonZeroReservedFlags", f"reserved_flags={reserved_flags:#x} must be 0")

    if arch == ARCH_X86_64 and granule != 4096:
        raise ValidationError("UnsupportedGranule", f"x86_64 requires 4096 granule, got {granule}")
    if arch == ARCH_AARCH64 and granule not in (4096, 16384):
        raise ValidationError("UnsupportedGranule", f"aarch64 requires 4096 or 16384 granule, got {granule}")

    if ext_count == 0 or ext_count > 1024:
        raise ValidationError("InvalidExtentCount", f"extent_count {ext_count} outside 1..=1024")
    expected_len = BOOTINFO_HDR_SIZE + ext_count * EXTENT_SIZE
    if len(raw) < expected_len:
        raise ValidationError("TruncatedPayload", f"buffer len {len(raw)} < expected {expected_len}")
    if len(raw) > expected_len:
        raise ValidationError("TrailingBytes", f"buffer len {len(raw)} > expected {expected_len}")

    if fw_ptr == 0:
        label = "acpi_rsdp" if arch == ARCH_X86_64 else "dtb_ptr"
        raise ValidationError("MissingFirmwarePointer", f"{ARCH_NAMES[arch]} requires non-zero {label}")
    if slot_id > 1:
        raise ValidationError("SlotOutOfRange", f"slot_id {slot_id} outside 0..=1")

    # Validate kernel & bootfs spans (alignment, non-empty, no u64 overflow, disjoint).
    for name, base, length in (("kernel", k_base, k_len), ("bootfs", b_base, b_len)):
        if length == 0:
            raise ValidationError("EmptyImageSpan", f"{name} length must be non-zero")
        if (base % granule) != 0 or (length % granule) != 0:
            raise ValidationError("UnalignedExtent", f"{name} [{base:#x}, +{length:#x}) not {granule}-byte aligned")
        if base + length > U64_MAX + 1:
            raise ValidationError("ExtentOverflow", f"{name} [{base:#x}, +{length:#x}) overflows u64")
    if k_base < b_base + b_len and b_base < k_base + k_len:
        raise ValidationError("KernelBootfsOverlap", "kernel and bootfs spans overlap")

    extents: list[MemoryExtent] = []
    offset = BOOTINFO_HDR_SIZE
    for i in range(ext_count):
        base, length, kind, flags = struct.unpack(EXTENT_FMT, raw[offset : offset + EXTENT_SIZE])
        offset += EXTENT_SIZE
        if kind not in VALID_KINDS:
            raise ValidationError("UnknownExtentKind", f"extent[{i}] has unknown kind {kind}")
        if (flags & ~VALID_EXTENT_FLAGS) != 0:
            raise ValidationError("UnknownExtentFlags", f"extent[{i}] has unknown flags {flags:#x}")
        if length == 0:
            raise ValidationError("EmptyExtent", f"extent[{i}] has zero length")
        if (base % granule) != 0 or (length % granule) != 0:
            raise ValidationError(
                "UnalignedExtent",
                f"extent[{i}] ({KIND_NAMES[kind]}) [{base:#x}, +{length:#x}) not {granule}-byte aligned",
            )
        if base + length > U64_MAX + 1:
            raise ValidationError(
                "ExtentOverflow",
                f"extent[{i}] ({KIND_NAMES[kind]}) [{base:#x}, +{length:#x}) overflows u64",
            )
        extents.append(MemoryExtent(base, length, kind, flags))

    # Pairwise disjointness check (explicitly distinguish Reserved/Protected vs Usable overlap!).
    ordered = sorted(extents, key=lambda e: (e.base, e.length))
    for i in range(len(ordered) - 1):
        a = ordered[i]
        b = ordered[i + 1]
        if a.base + a.length > b.base:
            kinds = {a.kind, b.kind}
            if KIND_USABLE in kinds and kinds != {KIND_USABLE}:
                raise ValidationError(
                    "OverlappingReservedAndAllocatable",
                    f"{KIND_NAMES[a.kind]} [{a.base:#x},{a.base + a.length:#x}) overlaps "
                    f"{KIND_NAMES[b.kind]} [{b.base:#x},{b.base + b.length:#x})",
                )
            raise ValidationError(
                "OverlappingExtents",
                f"{KIND_NAMES[a.kind]} [{a.base:#x},{a.base + a.length:#x}) overlaps "
                f"{KIND_NAMES[b.kind]} [{b.base:#x},{b.base + b.length:#x})",
            )

    if not any(e.kind == KIND_USABLE for e in extents):
        raise ValidationError("NoUsableMemory", "memory map contains no Usable extent")
    for kind, base, length in ((KIND_KERNEL, k_base, k_len), (KIND_BOOTFS, b_base, b_len)):
        spans = [(e.base, e.length) for e in extents if e.kind == kind]
        if spans != [(base, length)]:
            name = KIND_NAMES[kind]
            raise ValidationError(f"{name}NotCovered", f"expected one exact {name} extent")
    transfer = [e for e in extents if e.kind == KIND_LOADER_TRANSFER]
    if not transfer:
        raise ValidationError("MissingLoaderTransferPage", "memory map lacks protected LoaderTransfer extent")
    if len(transfer) != 1 or transfer[0].length != granule:
        raise ValidationError("InvalidLoaderTransferSize", "expected exactly one transfer page")
    if not transfer[0].flags & FLAG_NO_DUMP:
        raise ValidationError("DumpableLoaderTransfer", "transfer page must carry NO_DUMP")
    if not any(
        e.kind in (KIND_ACPI, KIND_RESERVED) and e.base <= fw_ptr < e.base + e.length
        for e in extents
    ):
        raise ValidationError(
            "FirmwarePointerNotProtected",
            f"firmware pointer {fw_ptr:#x} does not fall inside any Acpi or Reserved extent",
        )

    return BootInfo(
        arch=arch,
        page_granule=granule,
        kernel_base=k_base,
        kernel_len=k_len,
        kernel_sha256=k_sha,
        bootfs_base=b_base,
        bootfs_len=b_len,
        bootfs_sha256=b_sha,
        firmware_ptr=fw_ptr,
        fb_width=fb_w,
        fb_height=fb_h,
        fb_stride=fb_stride,
        fb_format=fb_fmt,
        slot_id=slot_id,
        trial_counter=trial_counter,
        extents=tuple(extents),
    )


def make_valid_boot_info(arch_name: str, granule: int | None = None, kernel_payload: bytes | None = None, bootfs_payload: bytes | None = None) -> BootInfo:
    if arch_name not in ARCH_BY_NAME:
        raise ValueError(f"unsupported arch {arch_name}")
    arch = ARCH_BY_NAME[arch_name]
    g = granule if granule is not None else (4096 if arch == ARCH_X86_64 else 16384)
    if type(g) is not int or g <= 0 or g > 0xFFFFFFFF:
        raise ValidationError("UnsupportedGranule", f"invalid page granule {g!r}")
    k_bytes = kernel_payload if kernel_payload is not None else make_synthetic_elf64(arch_name)
    b_bytes = bootfs_payload if bootfs_payload is not None else make_synthetic_bootfs(arch_name)
    k_base = 0x0020_0000
    k_len = max(g, ((len(k_bytes) + g - 1) // g) * g)
    b_base = 0x0040_0000
    b_len = max(g, ((len(b_bytes) + g - 1) // g) * g)
    extents = (
        MemoryExtent(0x0001_0000, 0x0001_0000, KIND_RESERVED),
        MemoryExtent(0x0010_0000, 0x0001_0000, KIND_ACPI),
        MemoryExtent(k_base, k_len, KIND_KERNEL),
        MemoryExtent(b_base, b_len, KIND_BOOTFS),
        MemoryExtent(0x0060_0000, g, KIND_LOADER_TRANSFER, FLAG_NO_DUMP),
        MemoryExtent(0x0100_0000, 0x0400_0000, KIND_USABLE),
    )
    fw_ptr = 0x0010_0000 if arch == ARCH_X86_64 else 0x0010_4000
    return BootInfo(
        arch=arch,
        page_granule=g,
        kernel_base=k_base,
        kernel_len=k_len,
        kernel_sha256=sha256_bytes(k_bytes),
        bootfs_base=b_base,
        bootfs_len=b_len,
        bootfs_sha256=sha256_bytes(b_bytes),
        firmware_ptr=fw_ptr,
        fb_width=1024,
        fb_height=768,
        fb_stride=4096,
        fb_format=1,
        slot_id=0,
        trial_counter=0,
        extents=extents,
    )


def make_synthetic_elf64(arch_name: str) -> bytes:
    """Minimal deterministic synthetic ELF64 ET_DYN header + payload for FRM.01 readiness fixtures."""
    e_machine = 62 if arch_name == "x86_64" else 183  # EM_X86_64=62, EM_AARCH64=183
    elf_hdr = struct.pack(
        "<4sBBBBB7sHHIQQQIHHHHHH",
        b"\x7fELF",
        2,  # ELFCLASS64
        1,  # ELFDATA2LSB
        1,  # EV_CURRENT
        0,  # ELFOSABI_NONE
        0,
        b"\x00" * 7,
        3,  # ET_DYN (PIE)
        e_machine,
        1,
        0x200000,
        64,
        0,
        0,
        64,
        56,
        0,
        64,
        0,
        0,
    )
    return elf_hdr + f"FOS_KERNEL_FIXTURE_{arch_name}_V1".encode("ascii")


def make_synthetic_bootfs(arch_name: str) -> bytes:
    return f"FOS_BOOTFS_FIXTURE_{arch_name}_V1:init,devd,blockd,witnessd,ffsd".encode("ascii")


def staging_inputs(arch: str) -> tuple[BootInfo, bytes, bytes]:
    """Independent ELF64 and STO.02 encoding for the validation-only guests."""
    kernel = bytearray(make_synthetic_elf64(arch)[:64])
    struct.pack_into("<Q", kernel, 24, 232)
    struct.pack_into("<H", kernel, 56, 3)
    kernel += struct.pack("<II6Q", 6, 4, 64, 64, 64, 168, 168, 8)
    kernel += struct.pack("<II6Q", 1, 5, 0, 0, 0, 236, 4096, 4096)
    kernel += struct.pack("<II6Q", 0x6474e551, 6, 0, 0, 0, 0, 0, 16)
    kernel += bytes.fromhex("c3000000" if arch == "x86_64" else "c0035fd6")
    path = b"/etc/os-release"
    body = b"NAME=FrankenOS\nID=frankenos\n"
    # b3sum of the zero-padded data page, independent of the guest reader.
    page = bytes.fromhex("274ad2fca29fb496e70a9a0f247541e5792413e5a9011be939e8a0b0bfd6e706")
    entry = struct.pack("<HHIIQQ32s", len(path), 1, 0, 1, 4096, len(body), page) + path
    header = struct.pack("<8sIIIIQQQ16x", b"FOSBFS01", 1, 4096, 1, 64,
                         64 + len(entry), 4096, 8192)
    bootfs = (header + entry + page).ljust(4096, b"\0") + body.ljust(4096, b"\0")
    return make_valid_boot_info(arch, 4096, bytes(kernel), bootfs), bytes(kernel), bootfs


def slot_chain(arch: str, stage: bytes, variant: str) -> bytes:
    """Independent, fixed Ed25519 vectors. Never sign the data under test.

    The two public test seeds are SHA-256 of ASCII 'frankenos public qemu
    {root,release} test seed v1' with the indicated role substituted.
    """
    key = bytes.fromhex("8687884fec18fec6bab115ea03844bc4ec918f015ab70def0fd263f881266484")
    certificate = struct.pack("<16s8s32sQQ", b"FOS-QEMU-CERT-1\0", b"qemu-dev", key, 100, 200)
    root_sig = bytes.fromhex(
        "e54788dd96924c32ad1d0ec82ebc1636c4dec4b1058191e9511a4dbb60e774c7"
        "2d9d2aa59a17e662f739919a88da56f3af6da54069a1c9f85302898cc115fd0c")
    # Each variant has a valid signature, even when policy must refuse it.
    signatures = {
        "x86_64": {
            "selected":   "172678320bbe96b19ebe6795a5703d32b1eb514421051ccc22bedd7fc9689276"
                          "c991153bed0785281701a72010425afc824b170bf05fbbdc3792067c76052005",
            "other-slot": "00294ac81f5fdf4050aea4ebf46a7782343851f40b4bef4b2772668eaaf70d6d"
                          "62f2ab11f7102bb86c87d4962fcd558014c6cf0500d098cfc6a6f4bc3e6b0407",
            "rollback":   "4239facd581b0e65d2ea979bdc956d68454ee2c4283a1507d4ffa9a8e7eab87d"
                          "3ca8e7a54a512c0dfc4b409cdcdf434dd497bdb48844ca83b09b7d3fbc42490d",
            "unselected": "6778b43577e412047f6c18f150631e40d0acc94703a4c09a34b28b3b44862d95"
                          "16f78f68762c516241ec861ffbf49fab981a062585be16534463bb7c0c049701",
        },
        "aarch64": {
            "selected":   "b29b9cd913c15692be0e5809c9d4f196b72a0b20fe9482e91cfb16744b19d8fd"
                          "e59014b49e2173159b7eb23206e7e7e27714900a8bfb927833769f3b62154c07",
            "other-slot": "1394ab24313cac9e988ab48cf698decf8209fccf9de9e658484cf6b6b3c3e106"
                          "055b4abc6b0a4ab4dd9fb5421eceff2093c8235000349630ff71c0804632030f",
            "rollback":   "6d161910ea2f67524b3ce88e2f0ba35766151bf63b541c110200de711d6e3d71"
                          "3ae9e6383a41dc57d017dc7e44348a6a583f254b28cc06d1c4f42b2ccbba980e",
            "unselected": "a533bb620087f6f1a3bf3b130e24af8f62e1af491dcfadf7d961bc02c989b7f1"
                          "facc791dd84e888f971abcc876ada3405e2ce2a6491f3fed5a23c843741b6502",
        },
    }
    slot, epoch = {"selected": (0, 7), "other-slot": (1, 7),
                   "rollback": (0, 6), "unselected": (0, 8)}[variant]
    isa = {"x86_64": ARCH_X86_64, "aarch64": ARCH_AARCH64}[arch]
    statement = struct.pack("<16sIIQQ32s", b"FOS-QEMU-SLOT-1\0", isa, slot, 4, epoch, sha256_bytes(stage))
    return certificate + root_sig + statement + bytes.fromhex(signatures[arch][variant])


def cold_segment(kernel: bytes, bootfs: bytes, variant: str = "idle") -> bytes:
    """Independent encoding of REL.01's initial ColdUpdateJournal sector."""
    payload = struct.pack("<I", len(kernel)) + kernel + struct.pack("<I", len(bootfs)) + bootfs
    digest = sha256_bytes(payload)
    record = bytearray(480)
    struct.pack_into("<8sQQ4B", record, 0, b"FOSJRNL1", 1, 7, 1, 0, 2, 1)
    record[32:64] = record[112:144] = digest
    struct.pack_into("<Q", record, 104, 7)
    # Policy controls carry valid MACs. Only journal-mac corrupts the tag.
    if variant == "journal-gen":
        struct.pack_into("<Q", record, 8, 2)
    elif variant == "journal-floor":
        struct.pack_into("<Q", record, 16, 6)
        struct.pack_into("<Q", record, 104, 6)
    elif variant == "journal-image":
        record[32:64] = record[112:144] = sha256_bytes(payload[:-1])
    elif variant == "journal-trial":
        record[25] = 2
        record[28:30] = bytes([1, 3])
        struct.pack_into("<Q", record, 64, 1)
        record[72:104] = sha256_bytes(b"trial")
    elif variant != "idle":
        raise ValueError("unknown cold journal control")
    key = sha256_bytes(b"frankenos public qemu journal test seed v1")
    return bytes(record) + hmac.digest(key, b"FOS-COLD-JOURNAL-V1\0" + record, "sha256")


def staging_files(arch: str, variant: str = "selected") -> dict[str, bytes]:
    """The original G0 key covers staging only. Slot selection needs the separate chain."""
    signatures = {
        "x86_64": "e65883d84260098b8c2cdf78d772476bce68413c5def32c3c2aad9bae00d525c"
                  "b600d72c67624b7a21e059b80a7b9ae358796449818e6c9a34b54299de4d9306",
        "aarch64": "940fe968904c817e0c4365a3a03e5d073ade5e32041e8851b096feae198ae5c6"
                   "084fc3ab74637e4f2ff9d5d60ef5454c1e38ca99eba13406dfab2e970d0bb309",
    }
    info, kernel, bootfs = staging_inputs(arch)
    files = {"BOOTINFOBIN": encode_boot_info(info), "KERNEL  ELF": kernel, "BOOTFS  BIN": bootfs}
    root = bytes.fromhex("84e78e6afa30d7f8468f5512c63c6f430c1c72d4c226b09d33db26b6a50b00d7")
    message = b"FOS-G1-STAGE-V1\0" + b"".join(sha256_bytes(data) for data in files.values())
    stage = message + root + sha256_bytes(kernel.ljust(4096, b"\0")) + bytes.fromhex(signatures[arch])
    files["BOOT    SIG"] = stage + slot_chain(arch, stage, variant)
    files["COLD    BIN"] = cold_segment(kernel, bootfs)
    return files


def probe_files(arch: str) -> dict[str, bytes]:
    """FAT short names and signed G0 inputs. Never sign the bytes under test.

    Detached Ed25519 test vectors for the canonical 4K fixtures below. The
    public test seed is SHA-256 of ASCII 'frankenos public probe test seed v1'.
    This trust domain is separate from the JSON/HMAC readiness model.
    """
    signatures = {
        "x86_64": "992bdb62f4845369c4bdd5128508b3b5f3541cc17d9801c149885d6a67a18ca4"
                  "40aa84b5f3d0fd586648e94ccd7ba8fde9c2fb8212b78e8082884200e97b3700",
        "aarch64": "9cc8be96696d0bfa62b6db2427e2eff19407affa1b5de641ecab72758221fdcc"
                   "42b57f4d11d2137c5d59c57d9046a6277a3a75ffa58dfdecc27fd7ecf921b301",
    }
    files = {"BOOTINFOBIN": encode_boot_info(make_valid_boot_info(arch, 4096)),
             "KERNEL  ELF": make_synthetic_elf64(arch), "BOOTFS  BIN": make_synthetic_bootfs(arch)}
    message = b"FOS-G0-PROBE-V1\0" + b"".join(sha256_bytes(data) for data in files.values())
    files["BOOT    SIG"] = message + bytes.fromhex(signatures[arch])
    return files


def sign_manifest(manifest_bytes: bytes) -> str:
    return hmac.new(FIXTURE_TEST_KEY_BYTES, MANIFEST_SIG_DOMAIN + manifest_bytes, hashlib.sha256).hexdigest()


def _reject_json_constant(token: str) -> object:
    raise ValidationError("MalformedManifest", f"non-finite JSON constant: {token}")


def manifest_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValidationError("MalformedManifest", "duplicate manifest field")
    return fields


def digest_matches(value: object, expected: str) -> bool:
    return isinstance(value, str) and value.isascii() and hmac.compare_digest(value, expected)


def build_signed_fixture(arch_name: str, granule: int | None = None) -> dict[str, object]:
    kernel = make_synthetic_elf64(arch_name)
    bootfs = make_synthetic_bootfs(arch_name)
    info = make_valid_boot_info(arch_name, granule=granule, kernel_payload=kernel, bootfs_payload=bootfs)
    bootinfo_bytes = encode_boot_info(info)
    manifest = {
        "schema": FIXTURE_VERSION,
        "arch": arch_name,
        "page_granule": info.page_granule,
        "slot_id": info.slot_id,
        "trial_counter": info.trial_counter,
        "key_id": FIXTURE_TEST_KEY_ID,
        "kernel_sha256": hashlib.sha256(kernel).hexdigest(),
        "bootfs_sha256": hashlib.sha256(bootfs).hexdigest(),
        "bootinfo_sha256": hashlib.sha256(bootinfo_bytes).hexdigest(),
        "expected_marker_stages": list(EXPECTED_G0_STAGES),
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    sig = sign_manifest(manifest_bytes)
    return {
        "magic": FIXTURE_MAGIC.decode("ascii"),
        "version": FIXTURE_VERSION,
        "arch": arch_name,
        "manifest_bytes": manifest_bytes,
        "signature": sig,
        "kernel": kernel,
        "bootfs": bootfs,
        "bootinfo": bootinfo_bytes,
    }


def verify_signed_fixture(fixture: dict[str, object], expected_arch: str) -> dict[str, object]:
    """Loader-boundary verification: reject ANY tamper before handoff."""
    if expected_arch not in ARCH_BY_NAME:
        raise ValidationError("UnsupportedArch", f"unknown expected arch {expected_arch!r}")
    if not isinstance(fixture, dict):
        raise ValidationError("MalformedFixture", "fixture must be a dict")
    if fixture.get("magic") != FIXTURE_MAGIC.decode("ascii"):
        raise ValidationError("BadFixtureMagic", f"unexpected fixture magic {fixture.get('magic')!r}")
    version = fixture.get("version")
    if type(version) is not int or version != FIXTURE_VERSION:
        raise ValidationError("UnsupportedFixtureVersion", f"unexpected fixture version {version!r}")

    manifest_bytes = fixture.get("manifest_bytes")
    sig = fixture.get("signature")
    kernel = fixture.get("kernel")
    bootfs = fixture.get("bootfs")
    bootinfo_bytes = fixture.get("bootinfo")
    if not (
        isinstance(manifest_bytes, bytes)
        and isinstance(sig, str)
        and isinstance(kernel, bytes)
        and isinstance(bootfs, bytes)
        and isinstance(bootinfo_bytes, bytes)
    ):
        raise ValidationError("MalformedFixture", "fixture missing required byte payloads or signature")

    expected_sig = sign_manifest(manifest_bytes)
    if not digest_matches(sig, expected_sig):
        raise ValidationError("SignatureMismatch", "manifest signature verification failed before handoff")

    try:
        manifest = json.loads(
            manifest_bytes.decode("utf-8"),
            object_pairs_hook=manifest_fields,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValidationError("MalformedManifest", "invalid manifest JSON") from exc
    if not isinstance(manifest, dict):
        raise ValidationError("MalformedManifest", "manifest root is not an object")

    schema = manifest.get("schema")
    if type(schema) is not int or schema != FIXTURE_VERSION:
        raise ValidationError("UnsupportedManifestSchema", f"unexpected manifest schema {schema!r}")
    if manifest.get("key_id") != FIXTURE_TEST_KEY_ID:
        raise ValidationError("UnexpectedKeyId", f"unexpected manifest key_id {manifest.get('key_id')!r}")
    if manifest.get("expected_marker_stages") != list(EXPECTED_G0_STAGES):
        raise ValidationError("ManifestMarkerStagesMismatch", "manifest expected_marker_stages diverges from G0 contract")

    if manifest.get("arch") != expected_arch or fixture.get("arch") != expected_arch:
        raise ValidationError(
            "ArchMismatch",
            f"fixture arch ({fixture.get('arch')}/{manifest.get('arch')}) != expected {expected_arch}",
        )

    actual_k_sha = hashlib.sha256(kernel).hexdigest()
    manifest_k_sha = manifest.get("kernel_sha256")
    if not digest_matches(manifest_k_sha, actual_k_sha):
        raise ValidationError("KernelTampered", "kernel digest does not match signed manifest")

    actual_b_sha = hashlib.sha256(bootfs).hexdigest()
    manifest_b_sha = manifest.get("bootfs_sha256")
    if not digest_matches(manifest_b_sha, actual_b_sha):
        raise ValidationError("BootfsTampered", "bootfs digest does not match signed manifest")

    actual_bi_sha = hashlib.sha256(bootinfo_bytes).hexdigest()
    manifest_bi_sha = manifest.get("bootinfo_sha256")
    if not digest_matches(manifest_bi_sha, actual_bi_sha):
        raise ValidationError("BootInfoTampered", "bootinfo digest does not match signed manifest")

    decoded = decode_and_validate_boot_info(bootinfo_bytes)
    if ARCH_NAMES[decoded.arch] != expected_arch:
        raise ValidationError("ArchMismatch", f"BootInfo arch {ARCH_NAMES[decoded.arch]} != {expected_arch}")
    m_granule = manifest.get("page_granule")
    m_slot = manifest.get("slot_id")
    m_trial = manifest.get("trial_counter")
    if type(m_granule) is not int or m_granule != decoded.page_granule:
        raise ValidationError("ManifestBootInfoMismatch", f"manifest page_granule {m_granule!r} != BootInfo {decoded.page_granule}")
    if type(m_slot) is not int or m_slot != decoded.slot_id:
        raise ValidationError("ManifestBootInfoMismatch", f"manifest slot_id {m_slot!r} != BootInfo {decoded.slot_id}")
    if type(m_trial) is not int or m_trial != decoded.trial_counter:
        raise ValidationError("ManifestBootInfoMismatch", f"manifest trial_counter {m_trial!r} != BootInfo {decoded.trial_counter}")
    if decoded.kernel_len < len(kernel):
        raise ValidationError("KernelSpanTooSmall", f"BootInfo kernel_len {decoded.kernel_len} < payload {len(kernel)}")
    if decoded.bootfs_len < len(bootfs):
        raise ValidationError("BootfsSpanTooSmall", f"BootInfo bootfs_len {decoded.bootfs_len} < payload {len(bootfs)}")
    if not digest_matches(decoded.kernel_sha256.hex(), actual_k_sha):
        raise ValidationError("KernelDigestBindingMismatch", "BootInfo kernel_sha256 disagrees with verified kernel")
    if not digest_matches(decoded.bootfs_sha256.hex(), actual_b_sha):
        raise ValidationError("BootfsDigestBindingMismatch", "BootInfo bootfs_sha256 disagrees with verified bootfs")

    # Verify ELF64 little-endian PIE (`ET_DYN`) header + `e_machine` matches target ISA.
    if len(kernel) < 64 or kernel[:4] != b"\x7fELF" or kernel[4] != 2 or kernel[5] != 1 or kernel[6] != 1:
        raise ValidationError("InvalidElfHeader", "kernel payload is not a valid little-endian ELF64 image")
    e_type, e_machine = struct.unpack("<HH", kernel[16:20])
    if e_type != 3:
        raise ValidationError("NonPieKernelElf", f"kernel ELF e_type {e_type} != ET_DYN (3)")
    expected_machine = 62 if expected_arch == "x86_64" else 183
    if e_machine != expected_machine:
        raise ValidationError("ElfArchMismatch", f"ELF e_machine {e_machine} != expected {expected_machine}")

    return {
        "status": "passed",
        "evidence_class": "Simulated+Static",
        "key_scope": FIXTURE_TEST_KEY_ID,
        "arch": expected_arch,
        "page_granule": decoded.page_granule,
        "slot_id": decoded.slot_id,
        "trial_counter": decoded.trial_counter,
        "extent_count": len(decoded.extents),
        "kernel_sha256": actual_k_sha,
        "bootfs_sha256": actual_b_sha,
        "bootinfo_sha256": actual_bi_sha,
        "expected_marker_stages": list(EXPECTED_G0_STAGES),
        "handoff_admitted": True,
    }


def flip_byte(data: bytes, index: int) -> bytes:
    if not data:
        raise ValueError("cannot flip byte in empty payload")
    buf = bytearray(data)
    buf[index % len(buf)] ^= 0x01
    return bytes(buf)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.01 G0 readiness checker (fos-hb9ap).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bi = sub.add_parser("bootinfo-check")
    p_bi.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p_bi.add_argument("--granule", type=int, default=None)
    p_bi.add_argument(
        "--mutate",
        choices=(
            "none",
            "overlap-reserved-usable",
            "truncate",
            "overflow",
            "unaligned",
            "missing-fw-ptr",
            "fw-in-usable",
            "unknown-extent-flags",
            "dumpable-transfer",
            "oversized-transfer",
            "duplicate-transfer",
        ),
        default="none",
    )

    p_fx = sub.add_parser("fixture-check")
    p_fx.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p_fx.add_argument(
        "--tamper",
        choices=("none", "kernel-byte", "bootfs-byte", "bootinfo-byte", "manifest-byte", "sig-byte", "wrong-arch"),
        default="none",
    )

    args = parser.parse_args(argv)
    try:
        if args.cmd == "bootinfo-check":
            info = make_valid_boot_info(args.arch, granule=args.granule)
            if args.mutate == "overlap-reserved-usable":
                bad_ext = (
                    *info.extents,
                    MemoryExtent(0x0001_0000, 0x0001_0000, KIND_USABLE),  # overlaps KIND_RESERVED at 0x10000
                )
                info = info._replace(extents=bad_ext)
            elif args.mutate == "overflow":
                bad_ext = (*info.extents, MemoryExtent(U64_MAX - info.page_granule + 1, info.page_granule * 2, KIND_RESERVED))
                info = info._replace(extents=bad_ext)
            elif args.mutate == "unaligned":
                bad_ext = (*info.extents, MemoryExtent(0x0600_0123, info.page_granule, KIND_RESERVED))
                info = info._replace(extents=bad_ext)
            elif args.mutate == "missing-fw-ptr":
                info = info._replace(firmware_ptr=0)
            elif args.mutate == "fw-in-usable":
                info = info._replace(firmware_ptr=0x0100_0000)
            elif args.mutate == "unknown-extent-flags":
                e0 = info.extents[0]._replace(flags=0x80)
                info = info._replace(extents=(e0, *info.extents[1:]))
            elif args.mutate.endswith("-transfer"):
                pages = list(info.extents)
                index = next(i for i, e in enumerate(pages) if e.kind == KIND_LOADER_TRANSFER)
                page = pages[index]
                if args.mutate == "dumpable-transfer":
                    pages[index] = page._replace(flags=0)
                elif args.mutate == "oversized-transfer":
                    pages[index] = page._replace(length=2 * info.page_granule)
                else:
                    pages.append(page._replace(base=page.base + info.page_granule))
                info = info._replace(extents=tuple(pages))

            wire = encode_boot_info(info)
            if args.mutate == "truncate":
                wire = wire[:-8]
            decoded = decode_and_validate_boot_info(wire)
            out: dict[str, object] = {
                "unit": "fos-ytk",
                "status": "passed",
                "evidence_class": "Simulated+Static",
                "arch": ARCH_NAMES[decoded.arch],
                "page_granule": decoded.page_granule,
                "extent_count": len(decoded.extents),
                "roundtrip_exact": encode_boot_info(decoded) == wire,
                "bootinfo_sha256": hashlib.sha256(wire).hexdigest(),
            }
            print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
            return 0 if out["roundtrip_exact"] else 1

        if args.cmd == "fixture-check":
            fx = build_signed_fixture(args.arch)
            check_arch = args.arch
            if args.tamper == "kernel-byte":
                fx["kernel"] = flip_byte(bytes(fx["kernel"]), len(bytes(fx["kernel"])) - 1)
            elif args.tamper == "bootfs-byte":
                fx["bootfs"] = flip_byte(bytes(fx["bootfs"]), 0)
            elif args.tamper == "bootinfo-byte":
                fx["bootinfo"] = flip_byte(bytes(fx["bootinfo"]), -1)
            elif args.tamper == "manifest-byte":
                fx["manifest_bytes"] = flip_byte(bytes(fx["manifest_bytes"]), 2)
            elif args.tamper == "sig-byte":
                s = str(fx["signature"])
                fx["signature"] = ("0" if s[0] != "0" else "1") + s[1:]
            elif args.tamper == "wrong-arch":
                check_arch = "aarch64" if args.arch == "x86_64" else "x86_64"

            res = verify_signed_fixture(fx, check_arch)
            res["unit"] = "fos-51l"
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            return 0
    except ValidationError as err:
        print(
            json.dumps(
                {
                    "unit": "fos-ytk" if args.cmd == "bootinfo-check" else "fos-51l",
                    "status": "failed",
                    "evidence_class": "Simulated+Static",
                    "error_code": err.code,
                    "detail": err.detail,
                    "handoff_admitted": False,
                },
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
