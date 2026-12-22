#!/usr/bin/env python3
"""Lays out the disk that the page boots: a GPT with an EFI System Partition and a data partition,
whose ext4 volume holds one Linux program. The volume comes from the same writer the project's QEMU
lanes use.

    disk.py <program> <path on the volume> <output, without an extension>

It writes the image as <output>.img.gz, and what the page has to know about it as <output>.json:
the program's path, hash and size, and where it lies in the image, so that a visitor can flip a bit."""
import gzip
import hashlib
import json
import struct
import sys
import uuid
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import test_rel01_e2e as rel

SECTOR = 512
ESP = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le
DATA = bytes.fromhex("074f53461021400780074652414e4b07")
VOLUME_BLOCKS = 1024  # 4 MiB
FIRST_DATA = 2048


def table(kind, name, number, first, last):
    return struct.pack("<16s16sQQQ72s", kind, bytes([number] * 16), first, last, 0,
                       name.encode("utf-16-le"))


def header(entries, here, other, entry_lba, last_usable):
    def pack(crc):
        return struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, crc, 0, here, other, 34,
                           last_usable, bytes([7] * 16), entry_lba, 128, 128, zlib.crc32(entries))
    return pack(zlib.crc32(pack(0))).ljust(SECTOR, b"\0")


def disk(program, path):
    volume = rel.ext4_volume(VOLUME_BLOCKS, path, program)
    # The ext4 volume starts eight sectors into its partition, as the kernel expects.
    last_data = FIRST_DATA + 8 + len(volume) // SECTOR - 1
    total = last_data + 1 + 33
    entries = (table(ESP, "ESP", 1, 34, FIRST_DATA - 1) +
               table(DATA, "DATA", 2, FIRST_DATA, last_data)).ljust(128 * 128, b"\0")
    image = bytearray(total * SECTOR)
    image[446:462] = struct.pack("<BBBBBBBBII", 0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF, 1, total - 1)
    image[510:512] = b"\x55\xaa"
    image[SECTOR:2 * SECTOR] = header(entries, 1, total - 1, 2, total - 34)
    image[2 * SECTOR:2 * SECTOR + len(entries)] = entries
    image[-33 * SECTOR:-SECTOR] = entries
    image[-SECTOR:] = header(entries, total - 1, 1, total - 33, total - 34)
    at = (FIRST_DATA + 8) * SECTOR
    image[at:at + len(volume)] = volume
    return bytes(image)


def main():
    program, path, out = Path(sys.argv[1]).read_bytes(), sys.argv[2], Path(sys.argv[3])
    image = disk(program, path)
    packed = gzip.compress(image, 9, mtime=0)
    out.with_name(out.name + ".img.gz").write_bytes(packed)
    about = {"path": path, "sha256": hashlib.sha256(program).hexdigest(), "bytes": len(program),
             "at": image.index(program[:4096])}
    out.with_name(out.name + ".json").write_text(json.dumps(about) + "\n")
    print(f"{out.name}: {len(program)} bytes, {len(packed)} as a compressed disk")


if __name__ == "__main__":
    main()
