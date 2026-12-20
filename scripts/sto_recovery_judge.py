#!/usr/bin/env python3
"""Cross-process read-only ext4 observer and recovery-credit binding judge (`fos-0268x`, `fos-vptb5`).

Never invokes `ffsd` to decode an ext4 image when observing on-disk bytes: parses the published
4 KiB extent-based ext4 layout strictly read-only in a separate process, and additionally runs
system `e2fsck -fn` + `debugfs` whenever installed (honestly reporting `did_not_run` when absent).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from typing import Any

BLOCK_SIZE = 4096
EXT4_SB_OFFSET = 1024
EXT4_MAGIC = 0xEF53
EXT4_EXTENT_MAGIC = 0xF30A
EXT4_ROOT_INO = 2
EXT4_GOOD_OLD_FIRST_INO = 11
EXT4_INODE_SIZE = 256
EXT4_INODES_PER_GROUP = 128
EXT4_BLOCKS_PER_GROUP = BLOCK_SIZE * 8
EXT4_FEATURE_INCOMPAT_FILETYPE = 0x0002
EXT4_FEATURE_INCOMPAT_EXTENTS = 0x0040
EXT4_FEATURE_RO_COMPAT_LARGE_FILE = 0x0002
EXT4_S_IFREG = 0x8000
EXT4_S_IFDIR = 0x4000
BGDT_BLOCK = 1
BLOCK_BITMAP_BLOCK = 2
INODE_BITMAP_BLOCK = 3
INODE_TABLE_START_BLOCK = 4
FIRST_DATA_BLOCK_NUM = 12


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


_B3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_MASK = 0xFFFFFFFF


def _b3_rotr(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _B3_MASK)) & _B3_MASK


def _b3_compress(cv: list[int], block_words: list[int], counter: int, block_len: int, flags: int) -> list[int]:
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _B3_MASK, (counter >> 32) & _B3_MASK, block_len, flags,
    ]
    m = list(block_words)
    for r in range(7):
        for a, b, c, d, mx, my in (
            (0, 4, 8, 12, m[0], m[1]),
            (1, 5, 9, 13, m[2], m[3]),
            (2, 6, 10, 14, m[4], m[5]),
            (3, 7, 11, 15, m[6], m[7]),
            (0, 5, 10, 15, m[8], m[9]),
            (1, 6, 11, 12, m[10], m[11]),
            (2, 7, 8, 13, m[12], m[13]),
            (3, 4, 9, 14, m[14], m[15]),
        ):
            s[a] = (s[a] + s[b] + mx) & _B3_MASK
            s[d] = _b3_rotr(s[d] ^ s[a], 16)
            s[c] = (s[c] + s[d]) & _B3_MASK
            s[b] = _b3_rotr(s[b] ^ s[c], 12)
            s[a] = (s[a] + s[b] + my) & _B3_MASK
            s[d] = _b3_rotr(s[d] ^ s[a], 8)
            s[c] = (s[c] + s[d]) & _B3_MASK
            s[b] = _b3_rotr(s[b] ^ s[c], 7)
        if r < 6:
            m = [m[i] for i in _B3_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def blake3_hex(data: bytes) -> str:
    """Pure-Python standard BLAKE3 (2021-11-02) matching `depotd::blake3_hex` bit-for-bit."""
    CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
    cv_stack: list[list[int]] = []
    num_chunks = max(1, (len(data) + 1023) // 1024)
    for chunk_idx in range(num_chunks):
        chunk = data[chunk_idx * 1024 : (chunk_idx + 1) * 1024]
        cv = list(_B3_IV)
        num_blocks = max(1, (len(chunk) + 63) // 64)
        for blk_idx in range(num_blocks):
            blk = chunk[blk_idx * 64 : (blk_idx + 1) * 64]
            padded = blk + b"\x00" * (64 - len(blk))
            words = list(struct.unpack("<16I", padded))
            flags = 0
            if blk_idx == 0:
                flags |= CHUNK_START
            if blk_idx == num_blocks - 1:
                flags |= CHUNK_END
                if num_chunks == 1:
                    out = _b3_compress(cv, words, chunk_idx, len(blk), flags | ROOT)
                    return "blake3:" + struct.pack("<8I", *out[:8]).hex()
            cv = _b3_compress(cv, words, chunk_idx, len(blk), flags)[:8]
        total = chunk_idx + 1
        while (total & 1) == 0 and chunk_idx < num_chunks - 1:
            left = cv_stack.pop()
            cv = _b3_compress(list(_B3_IV), left + cv, 0, 64, PARENT)[:8]
            total >>= 1
        cv_stack.append(cv)
    cur = cv_stack.pop()
    while cv_stack:
        left = cv_stack.pop()
        is_root = ROOT if not cv_stack else 0
        out = _b3_compress(list(_B3_IV), left + cur, 0, 64, PARENT | is_root)
        cur = out[:8]
    return "blake3:" + struct.pack("<8I", *cur).hex()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def git_source_identity(repo_root: Path) -> tuple[str, str]:
    rev = "unknown"
    tree = "unknown"
    try:
        r1 = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False,
        )
        if r1.returncode == 0 and r1.stdout.strip():
            rev = r1.stdout.strip()
        r2 = subprocess.run(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False,
        )
        if r2.returncode == 0 and r2.stdout.strip():
            tree = r2.stdout.strip()
    except OSError:
        pass
    return rev, tree


def find_e2fsprogs_tool(name: str) -> str | None:
    for prefix in (
        "/sbin",
        "/usr/sbin",
        "/opt/homebrew/opt/e2fsprogs/sbin",
        "/usr/local/opt/e2fsprogs/sbin",
    ):
        cand = Path(prefix) / name
        if cand.is_file():
            return str(cand)
    return shutil.which(name)


def inspect_block_boundary_bytes(raw: bytes) -> dict[str, Any]:
    """Independently classify raw disk image bytes without invoking any ffsd decoder."""
    total_bytes = len(raw)
    if total_bytes < BLOCK_SIZE * 2 or (total_bytes % BLOCK_SIZE) != 0:
        return {
            "format": "unknown-or-corrupt",
            "geometry": f"unknown:bytes={total_bytes}",
            "features": "unknown",
            "total_bytes": total_bytes,
            "reason": f"unaligned or truncated image length {total_bytes}",
        }
    block_count = total_bytes // BLOCK_SIZE
    blk0 = raw[0:BLOCK_SIZE]
    if blk0[0:8] == b"FRNKEXT4":
        magic = struct.unpack_from("<H", blk0, 1024 + 56)[0]
        if magic != EXT4_MAGIC:
            return {
                "format": "unknown-or-corrupt",
                "geometry": f"unknown:bytes={total_bytes}",
                "features": "unknown",
                "total_bytes": total_bytes,
                "reason": f"FRNKEXT4 header with bad magic 0x{magic:04x}",
            }
        mount_gen = struct.unpack_from("<Q", blk0, 8)[0]
        block_size = struct.unpack_from("<I", blk0, 16)[0]
        return {
            "format": "model-frnkext4",
            "geometry": f"model-frnkext4:bs={block_size}:blocks={block_count}:bytes={total_bytes}",
            "features": "frnkext4-journal-ring-blake3,no-ext4-bgdt",
            "total_bytes": total_bytes,
            "block_count": block_count,
            "mount_gen": mount_gen,
        }

    sb = blk0[EXT4_SB_OFFSET : EXT4_SB_OFFSET + 1024]
    magic = struct.unpack_from("<H", sb, 0x38)[0]
    if magic != EXT4_MAGIC:
        return {
            "format": "unknown-or-corrupt",
            "geometry": f"unknown:bytes={total_bytes}",
            "features": "unknown",
            "total_bytes": total_bytes,
            "reason": f"invalid ext4 superblock magic 0x{magic:04x}",
        }
    sb_inodes, sb_blocks = struct.unpack_from("<II", sb, 0x00)
    first_data_block = struct.unpack_from("<I", sb, 0x14)[0]
    log_bs = struct.unpack_from("<I", sb, 0x18)[0]
    blocks_per_group = struct.unpack_from("<I", sb, 0x20)[0]
    inodes_per_group = struct.unpack_from("<I", sb, 0x28)[0]
    inode_size = struct.unpack_from("<H", sb, 0x58)[0]
    f_compat, f_incompat, f_ro = struct.unpack_from("<III", sb, 0x5C)
    supported_incompat = EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS
    if (
        block_count < 32
        or log_bs != 2
        or first_data_block != 0
        or sb_blocks != block_count
        or sb_inodes != EXT4_INODES_PER_GROUP
        or blocks_per_group != EXT4_BLOCKS_PER_GROUP
        or inodes_per_group != EXT4_INODES_PER_GROUP
        or inode_size != EXT4_INODE_SIZE
        or f_incompat != supported_incompat
        or (f_ro & ~EXT4_FEATURE_RO_COMPAT_LARGE_FILE) != 0
        or (f_compat & 0x0004) != 0
    ):
        return {
            "format": "unknown-or-corrupt",
            "geometry": f"unknown:bytes={total_bytes}",
            "features": "unknown",
            "total_bytes": total_bytes,
            "reason": (
                f"unsupported ext4 geometry blocks={sb_blocks}/{block_count} inodes={sb_inodes} "
                f"log_bs={log_bs} isize={inode_size} incompat=0x{f_incompat:x}"
            ),
        }
    bg = raw[BGDT_BLOCK * BLOCK_SIZE : (BGDT_BLOCK + 1) * BLOCK_SIZE]
    bg_bb, bg_ib, bg_it = struct.unpack_from("<III", bg, 0x00)
    if (bg_bb, bg_ib, bg_it) != (BLOCK_BITMAP_BLOCK, INODE_BITMAP_BLOCK, INODE_TABLE_START_BLOCK):
        return {
            "format": "unknown-or-corrupt",
            "geometry": f"unknown:bytes={total_bytes}",
            "features": "unknown",
            "total_bytes": total_bytes,
            "reason": f"unexpected BGDT pointers {(bg_bb, bg_ib, bg_it)}",
        }
    label_raw = sb[0x78:0x88].split(b"\x00", 1)[0]
    label = label_raw.decode("utf-8", errors="replace")
    uuid_hex = sb[0x68:0x78].hex()
    feats = []
    if f_incompat & EXT4_FEATURE_INCOMPAT_EXTENTS:
        feats.append("extents")
    if f_incompat & EXT4_FEATURE_INCOMPAT_FILETYPE:
        feats.append("filetype")
    if f_ro & EXT4_FEATURE_RO_COMPAT_LARGE_FILE:
        feats.append("large_file")
    feats.append("single-group-4k")
    feats.append("jbd2" if (f_compat & 0x0004) else "no-journal")
    return {
        "format": "ext4-extent-4k-0xef53",
        "geometry": f"ext4-extent-4k:bs={BLOCK_SIZE}:blocks={sb_blocks}:inodes={sb_inodes}:bytes={total_bytes}",
        "features": ",".join(feats),
        "total_bytes": total_bytes,
        "block_count": sb_blocks,
        "inode_count": sb_inodes,
        "volume_name": label,
        "uuid_hex": uuid_hex,
    }


def _bitmap_bit(raw: bytes, blk_idx: int, bit_idx: int) -> bool:
    off = blk_idx * BLOCK_SIZE + (bit_idx // 8)
    return bool(raw[off] & (1 << (bit_idx % 8)))


def _read_inode(raw: bytes, ino: int, inode_count: int, block_count: int) -> dict[str, Any]:
    if ino < 1 or ino > inode_count:
        raise ValueError(f"inode {ino} out of bounds 1..={inode_count}")
    if not _bitmap_bit(raw, INODE_BITMAP_BLOCK, ino - 1):
        raise ValueError(f"inode {ino} not marked allocated in inode bitmap")
    per_blk = BLOCK_SIZE // EXT4_INODE_SIZE
    idx = ino - 1
    blk = INODE_TABLE_START_BLOCK + (idx // per_blk)
    off = blk * BLOCK_SIZE + (idx % per_blk) * EXT4_INODE_SIZE
    buf = raw[off : off + EXT4_INODE_SIZE]
    mode = struct.unpack_from("<H", buf, 0x00)[0]
    size = struct.unpack_from("<I", buf, 0x04)[0]
    links = struct.unpack_from("<H", buf, 0x1A)[0]
    blocks_512 = struct.unpack_from("<I", buf, 0x1C)[0]
    flags = struct.unpack_from("<I", buf, 0x20)[0]
    if (flags & 0x0008_0000) == 0:
        raise ValueError(f"inode {ino} missing EXT4_EXTENTS_FL")
    if (mode & 0xF000) == EXT4_S_IFREG and struct.unpack_from("<I", buf, 0x6C)[0] != 0:
        raise ValueError(f"inode {ino} has unsupported i_size_high")
    eb = 0x28
    eh_magic, eh_entries, eh_max, eh_depth = struct.unpack_from("<HHHH", buf, eb)
    if eh_magic != EXT4_EXTENT_MAGIC or eh_depth != 0 or eh_entries > 4 or eh_entries > eh_max:
        raise ValueError(
            f"inode {ino} invalid extent header magic=0x{eh_magic:04x} depth={eh_depth} entries={eh_entries}"
        )
    extents: list[tuple[int, int, int]] = []
    prev_end = 0
    for i in range(eh_entries):
        eo = eb + 12 + i * 12
        logical, length, start_hi, phys = struct.unpack_from("<IHHI", buf, eo)
        if start_hi != 0 or length == 0 or length > 32768:
            raise ValueError(f"inode {ino} invalid extent ({logical}, {length}, {start_hi}, {phys})")
        if logical < prev_end:
            raise ValueError(f"inode {ino} unsorted/overlapping extents")
        if phys < FIRST_DATA_BLOCK_NUM or phys + length > block_count:
            raise ValueError(f"inode {ino} extent blocks {phys}..{phys + length} out of range")
        prev_end = logical + length
        extents.append((logical, length, phys))
    return {
        "ino": ino,
        "mode": mode,
        "is_dir": (mode & 0xF000) == EXT4_S_IFDIR,
        "is_reg": (mode & 0xF000) == EXT4_S_IFREG,
        "size": size,
        "links": links,
        "blocks_512": blocks_512,
        "extents": extents,
    }


def _read_file_bytes(raw: bytes, inode: dict[str, Any], block_count: int) -> bytes:
    size = inode["size"]
    if size > block_count * BLOCK_SIZE:
        raise ValueError(f"inode {inode['ino']} size {size} exceeds volume bytes")
    out = bytearray(size)
    for logical, length, phys in inode["extents"]:
        for step in range(length):
            byte_start = (logical + step) * BLOCK_SIZE
            if byte_start >= size:
                break
            take = min(BLOCK_SIZE, size - byte_start)
            p_off = (phys + step) * BLOCK_SIZE
            out[byte_start : byte_start + take] = raw[p_off : p_off + take]
    return bytes(out)


def _read_dir_entries(raw: bytes, inode: dict[str, Any]) -> list[tuple[int, int, str]]:
    entries: list[tuple[int, int, str]] = []
    for _logical, length, phys in inode["extents"]:
        for step in range(length):
            blk = raw[(phys + step) * BLOCK_SIZE : (phys + step + 1) * BLOCK_SIZE]
            off = 0
            while off < BLOCK_SIZE:
                if off + 8 > BLOCK_SIZE:
                    raise ValueError("truncated dir entry header")
                ino, rec_len, name_len, file_type = struct.unpack_from("<IHBB", blk, off)
                if rec_len < 8 or (rec_len % 4) != 0 or off + rec_len > BLOCK_SIZE:
                    raise ValueError(f"invalid dir rec_len={rec_len} at off={off}")
                if ino != 0:
                    if name_len == 0 or 8 + name_len > rec_len:
                        raise ValueError("invalid dir name_len")
                    name = blk[off + 8 : off + 8 + name_len].decode("utf-8")
                    entries.append((ino, file_type, name))
                off += rec_len
    return entries


def parse_ext4_readonly(raw: bytes) -> dict[str, Any]:
    """Independent clean-room read-only ext4 parser + structural validator over raw bytes."""
    det = inspect_block_boundary_bytes(raw)
    if det["format"] != "ext4-extent-4k-0xef53":
        return {
            "structural_valid": False,
            "detected_format": det["format"],
            "geometry": det["geometry"],
            "features": det["features"],
            "reason": det.get("reason", f"non-ext4 format {det['format']}"),
            "files_hex": {},
            "dirs": [],
            "namespace_digest": None,
        }

    block_count = det["block_count"]
    inode_count = det["inode_count"]
    sb = raw[EXT4_SB_OFFSET : EXT4_SB_OFFSET + 1024]
    bg = raw[BGDT_BLOCK * BLOCK_SIZE : (BGDT_BLOCK + 1) * BLOCK_SIZE]
    sb_free_blocks = struct.unpack_from("<I", sb, 0x0C)[0]
    sb_free_inodes = struct.unpack_from("<I", sb, 0x10)[0]
    bg_free_blocks, bg_free_inodes, bg_used_dirs = struct.unpack_from("<HHH", bg, 0x0C)
    if sb_free_blocks != bg_free_blocks or sb_free_inodes != bg_free_inodes:
        return {
            "structural_valid": False,
            "detected_format": det["format"],
            "geometry": det["geometry"],
            "features": det["features"],
            "reason": "superblock and BGDT free counters disagree",
            "files_hex": {},
            "dirs": [],
            "namespace_digest": None,
        }

    claimed_blocks: set[int] = set(range(FIRST_DATA_BLOCK_NUM))
    claimed_inodes: set[int] = set(range(1, EXT4_GOOD_OLD_FIRST_INO))
    expected_links: dict[int, int] = {}
    visited_dirs: set[int] = set()
    files_bytes: dict[str, bytes] = {}
    dirs: list[str] = []

    try:
        stack: list[tuple[int, int, str]] = [(EXT4_ROOT_INO, EXT4_ROOT_INO, "/")]
        while stack:
            dir_ino, exp_parent, dir_path = stack.pop()
            if dir_ino in visited_dirs:
                raise ValueError(f"directory cycle at inode {dir_ino}")
            visited_dirs.add(dir_ino)
            claimed_inodes.add(dir_ino)
            dirs.append(dir_path)
            dinode = _read_inode(raw, dir_ino, inode_count, block_count)
            if not dinode["is_dir"]:
                raise ValueError(f"inode {dir_ino} is not a directory")
            pblocks = [phys + s for _l, ln, phys in dinode["extents"] for s in range(ln)]
            if len(pblocks) * (BLOCK_SIZE // 512) != dinode["blocks_512"]:
                raise ValueError(f"dir inode {dir_ino} i_blocks_lo mismatch")
            if dinode["size"] != len(pblocks) * BLOCK_SIZE:
                raise ValueError(f"dir inode {dir_ino} size mismatch")
            for b in pblocks:
                if b in claimed_blocks:
                    raise ValueError(f"double-allocated block {b}")
                claimed_blocks.add(b)
            seen_names: set[str] = set()
            saw_dot = False
            saw_dotdot = False
            for child_ino, ftype, name in _read_dir_entries(raw, dinode):
                if name in seen_names:
                    raise ValueError(f"duplicate dir entry {name!r} in inode {dir_ino}")
                seen_names.add(name)
                if name == ".":
                    if child_ino != dir_ino:
                        raise ValueError("invalid '.' entry")
                    saw_dot = True
                    expected_links[dir_ino] = expected_links.get(dir_ino, 0) + 1
                elif name == "..":
                    if child_ino != exp_parent:
                        raise ValueError("invalid '..' entry")
                    saw_dotdot = True
                    expected_links[exp_parent] = expected_links.get(exp_parent, 0) + 1
                else:
                    expected_links[child_ino] = expected_links.get(child_ino, 0) + 1
                    child_path = f"/{name}" if dir_path == "/" else f"{dir_path}/{name}"
                    if ftype == 2:
                        if child_ino < EXT4_GOOD_OLD_FIRST_INO or child_ino in claimed_inodes:
                            raise ValueError(f"invalid or duplicate dir inode {child_ino}")
                        claimed_inodes.add(child_ino)
                        stack.append((child_ino, dir_ino, child_path))
                    elif ftype == 1:
                        if child_ino in claimed_inodes:
                            raise ValueError(f"duplicate file inode {child_ino}")
                        claimed_inodes.add(child_ino)
                        finode = _read_inode(raw, child_ino, inode_count, block_count)
                        if not finode["is_reg"]:
                            raise ValueError(f"file entry {child_path} points to non-regular inode")
                        fpblocks = [phys + s for _l, ln, phys in finode["extents"] for s in range(ln)]
                        if len(fpblocks) * (BLOCK_SIZE // 512) != finode["blocks_512"]:
                            raise ValueError(f"file inode {child_ino} i_blocks_lo mismatch")
                        for b in fpblocks:
                            if b <= FIRST_DATA_BLOCK_NUM or b in claimed_blocks:
                                raise ValueError(f"bad or double-allocated file block {b}")
                            claimed_blocks.add(b)
                        files_bytes[child_path] = _read_file_bytes(raw, finode, block_count)
                    else:
                        raise ValueError(f"unsupported dir entry file_type={ftype} for {child_path}")
            if not (saw_dot and saw_dotdot):
                raise ValueError(f"dir inode {dir_ino} missing '.' or '..'")

        # Exact bitmap & link-count verification.
        for b in range(block_count):
            if _bitmap_bit(raw, BLOCK_BITMAP_BLOCK, b) != (b in claimed_blocks):
                raise ValueError(f"block bitmap mismatch at block {b}")
        for ino in range(1, inode_count + 1):
            if _bitmap_bit(raw, INODE_BITMAP_BLOCK, ino - 1) != (ino in claimed_inodes):
                raise ValueError(f"inode bitmap mismatch at inode {ino}")
        for ino, exp_l in expected_links.items():
            if _read_inode(raw, ino, inode_count, block_count)["links"] != exp_l:
                raise ValueError(f"inode {ino} link count mismatch")
        if bg_used_dirs != len(visited_dirs):
            raise ValueError(f"bg_used_dirs {bg_used_dirs} != {len(visited_dirs)}")
        actual_free_blocks = sum(1 for b in range(block_count) if not _bitmap_bit(raw, BLOCK_BITMAP_BLOCK, b))
        actual_free_inodes = sum(1 for i in range(inode_count) if not _bitmap_bit(raw, INODE_BITMAP_BLOCK, i))
        if sb_free_blocks != actual_free_blocks or sb_free_inodes != actual_free_inodes:
            raise ValueError("free block/inode counter mismatch")
    except Exception as exc:  # noqa: BLE001
        return {
            "structural_valid": False,
            "detected_format": det["format"],
            "geometry": det["geometry"],
            "features": det["features"],
            "reason": str(exc),
            "files_hex": {},
            "dirs": sorted(dirs),
            "namespace_digest": None,
        }

    ns_parts = []
    for p in sorted(files_bytes):
        ns_parts.append(f"{len(p)}:{p}={sha256_bytes(files_bytes[p])}\n")
    ns_digest = sha256_bytes("".join(ns_parts).encode("utf-8"))
    return {
        "structural_valid": True,
        "detected_format": det["format"],
        "geometry": det["geometry"],
        "features": det["features"],
        "volume_name": det.get("volume_name", ""),
        "uuid_hex": det.get("uuid_hex", ""),
        "files_hex": {k: v.hex() for k, v in sorted(files_bytes.items())},
        "dirs": sorted(dirs),
        "namespace_digest": ns_digest,
    }


def run_external_e2fsprogs_ro(image_path: Path, expected_files: dict[str, bytes]) -> dict[str, Any]:
    """Run external read-only `e2fsck -fn` and `debugfs -R cat` when installed."""
    e2fsck_bin = find_e2fsprogs_tool("e2fsck")
    debugfs_bin = find_e2fsprogs_tool("debugfs")
    if e2fsck_bin is None or debugfs_bin is None:
        return {
            "status": "did_not_run",
            "e2fsck_bin": e2fsck_bin,
            "debugfs_bin": debugfs_bin,
            "reason": "e2fsck_or_debugfs_not_installed",
        }
    e2 = subprocess.run(
        [e2fsck_bin, "-f", "-n", str(image_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
        check=False,
    )
    if e2.returncode != 0:
        return {
            "status": "failed",
            "e2fsck_bin": e2fsck_bin,
            "debugfs_bin": debugfs_bin,
            "exit_code": e2.returncode,
            "stderr": (e2.stdout + "\n" + e2.stderr).strip(),
        }
    verified = 0
    with tempfile.TemporaryDirectory(prefix="fos-dbg-") as dump_dir:
        for idx, (fpath, expected) in enumerate(sorted(expected_files.items())):
            dump_path = Path(dump_dir) / f"f{idx}.bin"
            dbg = subprocess.run(
                [debugfs_bin, "-R", f"dump {fpath} {dump_path}", str(image_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
                check=False,
            )
            if dbg.returncode != 0 or not dump_path.is_file():
                return {
                    "status": "failed",
                    "e2fsck_bin": e2fsck_bin,
                    "debugfs_bin": debugfs_bin,
                    "reason": f"debugfs dump failed for {fpath}: {dbg.stderr.decode('utf-8', errors='replace')}",
                }
            got = dump_path.read_bytes()
            if got != expected:
                return {
                    "status": "failed",
                    "e2fsck_bin": e2fsck_bin,
                    "debugfs_bin": debugfs_bin,
                    "reason": f"debugfs byte mismatch for {fpath}",
                }
            verified += 1
    return {
        "status": "passed",
        "e2fsck_bin": e2fsck_bin,
        "debugfs_bin": debugfs_bin,
        "files_verified": verified,
    }


def observe_image_readonly_inprocess(image_path: Path, source_revision: str) -> dict[str, Any]:
    raw = image_path.read_bytes()
    parsed = parse_ext4_readonly(raw)
    files_bytes = {k: bytes.fromhex(v) for k, v in parsed["files_hex"].items()}
    ext_e2 = (
        run_external_e2fsprogs_ro(image_path, files_bytes)
        if parsed["structural_valid"]
        else {
            "status": "did_not_run",
            "reason": "image_not_valid_ext4",
        }
    )
    return {
        "observer_pid": os.getpid(),
        "reader_kind": (
            "external_e2fsprogs"
            if ext_e2.get("status") == "passed"
            else "cross_process_spec_observer"
        ),
        "reader_tool": (
            f"e2fsck+debugfs+{Path(__file__).name}"
            if ext_e2.get("status") == "passed"
            else Path(__file__).name
        ),
        "source_revision": source_revision,
        "image_sha256": sha256_bytes(raw),
        "image_bytes": len(raw),
        "detected_format": parsed["detected_format"],
        "geometry": parsed["geometry"],
        "features": parsed["features"],
        "structural_valid": parsed["structural_valid"],
        "reason": parsed.get("reason"),
        "files_hex": parsed["files_hex"],
        "dirs": parsed["dirs"],
        "namespace_digest": parsed["namespace_digest"],
        "external_e2fsprogs": ext_e2,
        "status": "passed" if parsed["structural_valid"] else "failed",
    }


def observe_image_cross_process(image_path: Path, source_revision: str) -> dict[str, Any]:
    """Run the read-only ext4 observer in a strictly separate Python process."""
    proc = subprocess.run(
        [
            sys.executable,
            "-IB",
            str(Path(__file__).resolve()),
            "observe-image",
            "--image",
            str(image_path),
            "--source-revision",
            source_revision,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
        check=False,
    )
    if not proc.stdout.strip():
        raise RuntimeError(
            f"cross-process observer produced no output (rc={proc.returncode}): {proc.stderr}"
        )
    obs = json.loads(proc.stdout.strip())
    if obs.get("observer_pid") == os.getpid():
        raise RuntimeError("cross-process observer unexpectedly shared parent PID")
    return obs


def load_trace_jsonl(trace_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    header: dict[str, Any] | None = None
    events: list[dict[str, Any]] = []
    for line in trace_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        rec = obj.get("record")
        if rec == "header":
            header = obj
        elif rec == "event":
            events.append(obj)
    if header is None:
        raise ValueError(f"missing header record in trace {trace_path}")
    return header, events


def materialize_durable_cut_from_trace(
    base_bytes: bytes,
    events: list[dict[str, Any]],
    cut_index: int,
    *,
    verify_block_digests: bool = True,
) -> bytes:
    if cut_index < 0 or cut_index > len(events):
        raise ValueError(f"cut_index {cut_index} out of range 0..={len(events)}")
    durable = bytearray(base_bytes)
    volatile = bytearray(base_bytes)
    pending: dict[int, bytes] = {}
    for ev in events[:cut_index]:
        kind = ev.get("kind")
        if kind == "write_block":
            lba = ev.get("lba")
            blk_hex = ev.get("post_block_hex")
            if not isinstance(lba, int) or not isinstance(blk_hex, str):
                raise ValueError(f"malformed write_block event: {ev}")
            blk = bytes.fromhex(blk_hex)
            if len(blk) != BLOCK_SIZE:
                raise ValueError(f"invalid block length {len(blk)}")
            start = lba * BLOCK_SIZE
            if start + BLOCK_SIZE > len(durable):
                raise ValueError(f"LBA {lba} out of range")
            if verify_block_digests:
                pre_exp = blake3_hex(bytes(volatile[start : start + BLOCK_SIZE]))
                if ev.get("pre_block_digest") != pre_exp:
                    raise ValueError(f"pre_block_digest chain broken at seq={ev.get('seq')} lba={lba}")
                post_exp = blake3_hex(blk)
                if ev.get("post_block_digest") != post_exp:
                    raise ValueError(f"post_block_digest mismatch at seq={ev.get('seq')} lba={lba}")
            volatile[start : start + BLOCK_SIZE] = blk
            pending[start] = blk
        elif kind == "flush":
            if ev.get("flushed_durably") is True:
                for start, blk in pending.items():
                    durable[start : start + BLOCK_SIZE] = blk
                pending.clear()
    return bytes(durable)


def compute_receipt_digest(
    base_bytes: bytes,
    cut_bytes: bytes,
    trace_header: dict[str, Any],
    events: list[dict[str, Any]],
    cut_index: int,
    reader_obs: dict[str, Any] | None,
) -> str:
    stream_canon = json.dumps({"header": trace_header, "events": events}, sort_keys=True).encode("utf-8")
    reader_part = (
        f"{reader_obs.get('reader_kind')}:{reader_obs.get('status')}:{reader_obs.get('image_sha256')}:{reader_obs.get('structural_valid')}"
        if reader_obs
        else "none"
    )
    preimage = "|".join(
        [
            "FOS-STO-PY-RECEIPT-V1",
            sha256_bytes(base_bytes),
            sha256_bytes(cut_bytes),
            sha256_bytes(stream_canon),
            str(cut_index),
            reader_part,
        ]
    ).encode("utf-8")
    return sha256_bytes(preimage)


def legacy_judge(report: dict[str, Any]) -> dict[str, Any]:
    """Model the pre-fos-0268x / pre-fos-vptb5 boolean/65-cut admission judge for delta comparison."""
    if report.get("target") == "ffsd/sto05":
        admitted = report.get("all_passed") is True and report.get("fos_mhng") is True
        return {"judge": "legacy_boolean", "admitted_real_recovery": admitted}
    if report.get("target") == "ffsd/sto10":
        admitted = (
            report.get("all_passed") is True
            and report.get("fos_iyxc") is True
            and report.get("cuts_executed") == 65
        )
        return {"judge": "legacy_65cut_boolean", "admitted_served_campaign": admitted}
    admitted = report.get("all_passed") is True or report.get("status") == "passed"
    return {"judge": "legacy_boolean", "admitted": admitted}


def evaluate_bound_evidence(
    *,
    declared_source_revision: str,
    declared_engine: str,
    declared_features: str,
    declared_transport: str,
    declared_embedding: str,
    declared_format: str,
    declared_geometry: str,
    declared_mount_gen: int,
    declared_owner_pid: int,
    base_bytes: bytes,
    cut_bytes: bytes,
    trace_header: dict[str, Any],
    trace_events: list[dict[str, Any]],
    cut_index: int,
    executed_cuts: list[int] | None,
    acknowledged_ops: list[dict[str, Any]],
    reader_obs: dict[str, Any] | None,
    replica: dict[str, Any] | None = None,
    asserted_receipt_digest: str | None = None,
) -> dict[str, Any]:
    """Fail-closed Python recovery judge enforcing every fos-0268x & fos-vptb5 binding predicate."""
    rejections: list[str] = []
    cut_sha256 = sha256_bytes(cut_bytes)
    base_sha256 = sha256_bytes(base_bytes)
    computed_receipt = compute_receipt_digest(
        base_bytes, cut_bytes, trace_header, trace_events, cut_index, reader_obs
    )

    if asserted_receipt_digest is not None and asserted_receipt_digest != computed_receipt:
        rejections.append("tampered_receipt_digest")

    # 1. Header provenance checks.
    if not declared_source_revision or trace_header.get("source_revision") != declared_source_revision:
        rejections.append("source_revision_mismatch")
    if trace_header.get("engine") != declared_engine:
        rejections.append("engine_mismatch")
    if trace_header.get("features") != declared_features:
        rejections.append("feature_mismatch")
    if trace_header.get("transport") != declared_transport:
        rejections.append("transport_mismatch")
    if trace_header.get("mount_gen") != declared_mount_gen:
        rejections.append("mount_generation_mismatch")
    if trace_header.get("owner_pid") != declared_owner_pid:
        rejections.append("owner_pid_mismatch")

    # 2. Block-boundary independent format & geometry inspection on raw bytes!
    base_det = inspect_block_boundary_bytes(base_bytes)
    cut_det = inspect_block_boundary_bytes(cut_bytes)
    expected_fmt_for_engine = (
        "model-frnkext4" if declared_engine == "ffsd-model-frnkext4" else "ext4-extent-4k-0xef53"
    )
    if (
        declared_format != expected_fmt_for_engine
        or trace_header.get("format") != declared_format
        or base_det["format"] != declared_format
        or cut_det["format"] != declared_format
    ):
        rejections.append("block_boundary_format_mismatch")
    if (
        trace_header.get("geometry") != declared_geometry
        or base_det["geometry"] != declared_geometry
        or cut_det["geometry"] != declared_geometry
    ):
        rejections.append("geometry_mismatch")
    if base_det["features"] != declared_features or cut_det["features"] != declared_features:
        rejections.append("feature_mismatch")

    # 3. Observed block stream sequencing, attribution, and nonzero events check.
    total_events = len(trace_events)
    if total_events == 0:
        rejections.append("zero_observed_events")
    observed_ops: set[str] = set()
    device_id = trace_header.get("device_id")
    for idx, ev in enumerate(trace_events):
        if ev.get("seq") != idx + 1:
            rejections.append("non_monotonic_trace_seq")
            break
        if ev.get("mount_gen") != declared_mount_gen:
            rejections.append("mount_generation_mismatch")
            break
        if ev.get("owner_pid") != declared_owner_pid:
            rejections.append("owner_pid_mismatch")
            break
        if ev.get("device_id") != device_id:
            rejections.append("block_owner_device_mismatch")
            break
        oid = ev.get("op_id")
        if isinstance(oid, str):
            observed_ops.add(oid)

    # 4. Replay exact durable prefix from base_bytes + trace_events[0..cut_index]!
    if cut_index < 0 or cut_index > total_events:
        rejections.append("invalid_cut_index")
    elif total_events > 0:
        try:
            replayed = materialize_durable_cut_from_trace(base_bytes, trace_events, cut_index)
            if sha256_bytes(replayed) != cut_sha256:
                rejections.append("durable_prefix_mismatch")
        except Exception:  # noqa: BLE001
            rejections.append("durable_prefix_mismatch")

    # 5. Every acknowledged client op_id must be present in the observed trace at matching mount_gen.
    for ack in acknowledged_ops:
        if ack.get("mount_gen") != declared_mount_gen:
            rejections.append("mount_generation_mismatch")
        if ack.get("op_id") not in observed_ops:
            rejections.append(f"operation_id_unobserved:{ack.get('op_id')}")

    # 6. Exhaustive cut coverage check against ACTUAL observed stream length N (never hardcoded 65!).
    cuts_complete = False
    if executed_cuts is not None and total_events > 0:
        seen: set[int] = set()
        dupes: list[int] = []
        for c in executed_cuts:
            if not isinstance(c, int) or c < 1 or c > total_events or c in seen:
                dupes.append(c)
            else:
                seen.add(c)
        missing = [c for c in range(1, total_events + 1) if c not in seen]
        if missing or dupes:
            rejections.append(
                f"missing_or_duplicate_cut:missing={missing}:duplicate={dupes}"
            )
        else:
            cuts_complete = True

    # 7. Persistence profile, sync debt, and failure-domain replica audit.
    profile = trace_header.get("persistence_profile", "honest")
    cut_sync_debt = (
        trace_events[cut_index - 1].get("sync_debt", 0)
        if 0 < cut_index <= total_events
        else 0
    )
    replica_covered = False
    if replica is not None:
        if replica.get("device_id") == device_id:
            rejections.append("same_domain_replica_forbidden")
        elif replica.get("structural_valid") is True:
            r_files = replica.get("files_hex", {})
            replica_covered = all(
                (not ack.get("sync_acknowledged"))
                or r_files.get(ack["path"]) == ack.get("expected_hex")
                for ack in acknowledged_ops
            )

    if profile == "honest":
        if cut_sync_debt > 0 and any(a.get("sync_acknowledged") for a in acknowledged_ops):
            rejections.append("skipped_flush_debt_outstanding")
    elif profile == "skip-flush":
        if cut_sync_debt > 0:
            rejections.append("skipped_flush_debt_outstanding")
    elif profile == "dishonest-drop-flush":
        if not replica_covered:
            rejections.append("dishonest_flush_without_independent_replica")

    # 8. Independent cross-process read-only reader verification.
    reader_missing_dnr = False
    reader_indep_ok = False
    external_e2_ok = False
    if reader_obs is None:
        reader_missing_dnr = True
        rejections.append("missing_independent_reader")
    else:
        rk = reader_obs.get("reader_kind")
        if rk == "producer_decoder":
            rejections.append("producer_decoder_not_independent")
        elif reader_obs.get("status") == "did_not_run":
            reader_missing_dnr = True
            rejections.append("missing_independent_reader")
        else:
            if reader_obs.get("source_revision") != declared_source_revision:
                rejections.append("source_revision_mismatch")
            if reader_obs.get("image_sha256") != cut_sha256:
                rejections.append("reader_image_digest_mismatch")
            if reader_obs.get("detected_format") != declared_format:
                rejections.append("reader_format_mismatch")
            if reader_obs.get("status") != "passed" or reader_obs.get("structural_valid") is not True:
                rejections.append("reader_structural_failure")
            else:
                got_files = reader_obs.get("files_hex", {})
                all_present = True
                for ack in acknowledged_ops:
                    if not ack.get("sync_acknowledged"):
                        continue
                    if got_files.get(ack["path"]) != ack.get("expected_hex") and not replica_covered:
                        all_present = False
                        rejections.append(f"lost_acknowledged_write:{ack['op_id']}:{ack['path']}")
                if all_present:
                    reader_indep_ok = True
                    ext_e2 = reader_obs.get("external_e2fsprogs", {})
                    external_e2_ok = ext_e2.get("status") == "passed"

    # 9. Subject & embedding ceilings: model-only NEVER grants real credit; hosted alone NEVER qualifies G1!
    model_only = declared_engine == "ffsd-model-frnkext4"
    if model_only:
        rejections.append("model_only_subject_cannot_grant_real_credit")
    can_qualify_g1 = declared_engine == "ffs-core-ext4" and declared_embedding == "Native"

    soft_reasons = {
        "hosted_server_alone_cannot_qualify_g1_root",
        "missing_independent_reader",
        "zero_observed_events",
    }
    has_hard_violation = any(r not in soft_reasons for r in rejections)

    hosted_served_credit = (not model_only) and (not has_hard_violation) and total_events > 0
    indep_credit = hosted_served_credit and reader_indep_ok and (not reader_missing_dnr)
    served_campaign_credit = indep_credit and cuts_complete
    g1_root_qualified = can_qualify_g1 and served_campaign_credit and external_e2_ok

    if not can_qualify_g1 and not model_only:
        rejections.append("hosted_server_alone_cannot_qualify_g1_root")

    if has_hard_violation:
        status = "failed"
    elif total_events == 0 or reader_missing_dnr:
        status = "did_not_run"
    else:
        status = "passed"

    return {
        "status": status,
        "model_only_subject": model_only,
        "hosted_served_recovery_credit": hosted_served_credit,
        "independent_recovery_credit": indep_credit,
        "external_e2fsprogs_credit": indep_credit and external_e2_ok,
        "served_campaign_credit": served_campaign_credit,
        "g1_root_qualified": g1_root_qualified,
        "observed_event_count": total_events,
        "cut_index": cut_index,
        "base_sha256": base_sha256,
        "cut_sha256": cut_sha256,
        "computed_receipt_digest": computed_receipt,
        "first_mismatch": rejections[0] if rejections else None,
        "rejections": rejections,
    }


def _run_ffsd(binary: Path, argv: list[str], *, stdin_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(binary), *argv],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=60,
        check=False,
    )


def _start_observed_server(
    binary: Path,
    image: Path,
    sock: Path,
    trace: Path,
    *,
    mount_gen: int,
    device_id: str,
    source_revision: str,
    persistence_profile: str = "honest",
) -> tuple[subprocess.Popen[str], dict[str, Any]]:
    proc = subprocess.Popen(
        [
            str(binary),
            "serve",
            "--image",
            str(image),
            "--sock",
            str(sock),
            "--mount-gen",
            str(mount_gen),
            "--trace",
            str(trace),
            "--device-id",
            device_id,
            "--source-revision",
            source_revision,
            "--persistence-profile",
            persistence_profile,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    line = proc.stdout.readline().strip()
    if not line:
        rc = proc.wait(timeout=10)
        err = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"ffsd serve exited early (rc={rc}): {err}")
    ready = json.loads(line)
    if ready.get("status") != "ready" or ready.get("owner_pid") != proc.pid:
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError(f"unexpected ready line or PID mismatch: {ready} vs {proc.pid}")
    return proc, ready


def _client_op(
    binary: Path,
    sock: Path,
    argv: list[str],
    *,
    client: str = "distinct-client",
    mount_gen: int = 1,
    op_id: str | None = None,
    stdin_bytes: bytes | None = None,
) -> tuple[int, dict[str, Any]]:
    cmd = ["client", "--sock", str(sock), "--client", client, "--mount-gen", str(mount_gen)]
    if op_id is not None:
        cmd.extend(["--op-id", op_id])
    cmd.extend(argv)
    res = _run_ffsd(binary, cmd, stdin_bytes=stdin_bytes)
    text = res.stdout.decode("utf-8", errors="replace").strip()
    payload = json.loads(text) if text.startswith("{") else {"ok": False, "stdout": text}
    return res.returncode, payload


def run_swap_and_binding_regression(binary: Path, root: Path, source_revision: str) -> dict[str, Any]:
    """Full fos-0268x + fos-vptb5 cross-process swap, lineage, cut, persistence & replica suite."""
    transitions: list[dict[str, Any]] = []
    deltas: list[dict[str, Any]] = []

    # 1. Reproduce model result + incompatible `ffsd ext4-check` on the IDENTICAL 128-block bytes!
    model_img = root / "model-128.img"
    sto05_res = _run_ffsd(binary, ["sto05", "--image", str(model_img)])
    if sto05_res.returncode != 0:
        raise RuntimeError(f"ffsd sto05 failed: {sto05_res.stderr.decode('utf-8', errors='replace')}")
    model_rep = json.loads(sto05_res.stdout.decode("utf-8"))
    if (
        model_rep.get("all_passed") is not True
        or model_rep.get("real_root_credit_granted") is not False
        or model_rep.get("independent_recovery_credit_granted") is not False
        or model_rep.get("served_campaign_credit_granted") is not False
        or model_rep.get("g1_root_qualified") is not False
    ):
        raise RuntimeError(f"model sto05 credit separation broken: {model_rep}")
    ext4_chk_on_model = _run_ffsd(binary, ["ext4-check", "--image", str(model_img)])
    if ext4_chk_on_model.returncode == 0:
        raise RuntimeError("expected ffsd ext4-check to refuse FRNKEXT4 model geometry!")
    model_obs = observe_image_cross_process(model_img, source_revision)
    if model_obs["detected_format"] != "model-frnkext4" or model_obs["structural_valid"] is not False:
        raise RuntimeError(f"cross-process observer misclassified FRNKEXT4 model: {model_obs}")
    model_bytes = model_img.read_bytes()
    deltas.append(
        {
            "case": "model_frnkext4_on_sto05",
            "legacy_judge": legacy_judge(model_rep),
            "bound_judge": {
                "model_all_passed": model_rep["all_passed"],
                "real_root_credit_granted": model_rep["real_root_credit_granted"],
                "independent_recovery_credit_granted": model_rep["independent_recovery_credit_granted"],
                "g1_root_qualified": model_rep["g1_root_qualified"],
            },
            "ext4_check_exit_on_identical_bytes": ext4_chk_on_model.returncode,
            "changed_admission": True,
        }
    )
    transitions.append({"step": "model_vs_ext4_check_discriminant", "observed": "refused_as_expected"})

    # 2. Start real served 128-block (EXACT SAME SIZE as model!) ext4 path with block-boundary trace!
    served_img = root / "served-128.ext4"
    fmt = _run_ffsd(binary, ["ext4-format", "--image", str(served_img), "--blocks", "128", "--label", "FOSG1"])
    if fmt.returncode != 0:
        raise RuntimeError(f"ext4-format failed: {fmt.stderr.decode('utf-8', errors='replace')}")
    base_bytes = served_img.read_bytes()
    if len(base_bytes) != len(model_bytes):
        raise RuntimeError(f"same-size precondition failed: {len(base_bytes)} vs {len(model_bytes)}")

    sock1 = root / "served-primary.sock"
    trace1 = root / "served-primary.trace.jsonl"
    srv1, ready1 = _start_observed_server(
        binary,
        served_img,
        sock1,
        trace1,
        mount_gen=1,
        device_id="hosted-primary-dev0",
        source_revision=source_revision,
        persistence_profile="honest",
    )
    hello_bytes = b"NAME=FrankenOS\nBOUND=G1\n"
    second_bytes = b"SECOND-FILE-PAYLOAD\n"
    try:
        rc, r = _client_op(binary, sock1, ["mkdir", "-p", "/etc"], mount_gen=1, op_id="op-mk-etc")
        assert rc == 0 and r["ok"], r
        rc, r = _client_op(
            binary,
            sock1,
            ["write", "/etc/hello.txt", "--stdin"],
            mount_gen=1,
            op_id="op-wr-hello",
            stdin_bytes=hello_bytes,
        )
        assert rc == 0 and r["ok"], r
        rc, r = _client_op(
            binary,
            sock1,
            ["write", "/etc/second.txt", "--stdin"],
            mount_gen=1,
            op_id="op-wr-second",
            stdin_bytes=second_bytes,
        )
        assert rc == 0 and r["ok"], r
        rc, r = _client_op(
            binary, sock1, ["mv", "/etc/second.txt", "/etc/moved.txt"], mount_gen=1, op_id="op-mv-second"
        )
        assert rc == 0 and r["ok"], r
        rc, r = _client_op(binary, sock1, ["fsync"], mount_gen=1, op_id="op-fsync-1")
        assert rc == 0 and r["ok"], r
        rc, tsum = _client_op(binary, sock1, ["trace-summary"], mount_gen=1)
        assert rc == 0 and tsum["ok"] and tsum["sync_debt"] == 0, tsum
        rc, sd = _client_op(binary, sock1, ["shutdown"], client="admin", mount_gen=1)
        assert rc == 0 and sd["ok"], sd
        assert srv1.wait(timeout=10) == 0
    finally:
        if srv1.poll() is None:
            srv1.kill()
            srv1.wait(timeout=5)

    trace_header, trace_events = load_trace_jsonl(trace1)
    total_events = len(trace_events)
    if total_events == 0 or total_events == 65:
        # Note: denominator MUST come from the observed write/flush stream, never a hardcoded 65.
        if total_events == 0:
            raise RuntimeError("expected nonzero observed write/flush events from real served ext4")
    final_cut_bytes = served_img.read_bytes()
    replayed_final = materialize_durable_cut_from_trace(base_bytes, trace_events, total_events)
    if replayed_final != final_cut_bytes:
        raise RuntimeError("durable cut replay at N disagreed with actual on-disk served ext4 bytes!")

    # Verify EVERY observed cut 1..=N materializes structurally valid ext4 in monotonic allowed prefixes!
    allowed_file_sets = [
        {},
        {"/etc/hello.txt": hello_bytes.hex()},
        {"/etc/hello.txt": hello_bytes.hex(), "/etc/second.txt": second_bytes.hex()},
        {"/etc/hello.txt": hello_bytes.hex(), "/etc/moved.txt": second_bytes.hex()},
    ]
    cut_indices_executed: list[int] = []
    mid_cut_idx = max(1, total_events // 2)
    mid_cut_img = root / "served-mid-cut.ext4"
    for cut_k in range(1, total_events + 1):
        c_bytes = materialize_durable_cut_from_trace(
            base_bytes, trace_events, cut_k, verify_block_digests=False
        )
        parsed_k = parse_ext4_readonly(c_bytes)
        if not parsed_k["structural_valid"]:
            raise RuntimeError(f"served cut {cut_k}/{total_events} structurally invalid: {parsed_k}")
        if parsed_k["files_hex"] not in allowed_file_sets:
            raise RuntimeError(f"served cut {cut_k}/{total_events} invalid namespace: {parsed_k['files_hex']}")
        if cut_k == mid_cut_idx:
            mid_cut_img.write_bytes(c_bytes)
        cut_indices_executed.append(cut_k)

    # Cross-process read-only observation on BOTH intermediate cut and final served image!
    mid_obs = observe_image_cross_process(mid_cut_img, source_revision)
    final_obs = observe_image_cross_process(served_img, source_revision)
    if not mid_obs["structural_valid"] or not final_obs["structural_valid"]:
        raise RuntimeError(f"cross-process read-only observation failed: mid={mid_obs} final={final_obs}")
    if (
        final_obs["files_hex"].get("/etc/hello.txt") != hello_bytes.hex()
        or final_obs["files_hex"].get("/etc/moved.txt") != second_bytes.hex()
    ):
        raise RuntimeError(f"final cross-process read-only files mismatch: {final_obs['files_hex']}")

    served_acks = [
        {
            "op_id": "op-wr-hello",
            "client_id": "distinct-client",
            "mount_gen": 1,
            "path": "/etc/hello.txt",
            "expected_hex": hello_bytes.hex(),
            "sync_acknowledged": True,
        },
        {
            "op_id": "op-mv-second",
            "client_id": "distinct-client",
            "mount_gen": 1,
            "path": "/etc/moved.txt",
            "expected_hex": second_bytes.hex(),
            "sync_acknowledged": True,
        },
    ]
    base_kwargs: dict[str, Any] = dict(
        declared_source_revision=source_revision,
        declared_engine="ffsd-ext4-fs",
        declared_features=trace_header["features"],
        declared_transport="unix-socket",
        declared_embedding="Hosted",
        declared_format="ext4-extent-4k-0xef53",
        declared_geometry=trace_header["geometry"],
        declared_mount_gen=1,
        declared_owner_pid=ready1["owner_pid"],
        base_bytes=base_bytes,
        cut_bytes=final_cut_bytes,
        trace_header=trace_header,
        trace_events=trace_events,
        cut_index=total_events,
        executed_cuts=cut_indices_executed,
        acknowledged_ops=served_acks,
        reader_obs=final_obs,
    )
    served_verdict = evaluate_bound_evidence(**base_kwargs)
    if (
        served_verdict["status"] != "passed"
        or served_verdict["hosted_served_recovery_credit"] is not True
        or served_verdict["independent_recovery_credit"] is not True
        or served_verdict["served_campaign_credit"] is not True
        or served_verdict["g1_root_qualified"] is not False
    ):
        raise RuntimeError(f"clean served ext4 verdict wrong: {served_verdict}")
    transitions.append(
        {
            "step": "served_ext4_exhaustive_cuts_and_cross_process_ro",
            "observed_cuts": total_events,
            "external_e2fsprogs_status": final_obs["external_e2fsprogs"]["status"],
            "g1_root_qualified": served_verdict["g1_root_qualified"],
        }
    )

    # 3. Negative controls for EVERY join/swap/cut/reader/receipt rule!
    neg_results: dict[str, str] = {}

    # 3a. Same-size image swap: FRNKEXT4 substituted for served ext4!
    v_swap = evaluate_bound_evidence(**{**base_kwargs, "cut_bytes": model_bytes})
    assert v_swap["status"] == "failed" and "block_boundary_format_mismatch" in v_swap["rejections"], v_swap
    neg_results["same_size_frnkext4_swap"] = v_swap["first_mismatch"]

    # 3b. Tampered receipt alone on the swapped image CANNOT flip it to eligible!
    v_receipt = evaluate_bound_evidence(
        **{
            **base_kwargs,
            "cut_bytes": model_bytes,
            "asserted_receipt_digest": served_verdict["computed_receipt_digest"],
        }
    )
    assert (
        v_receipt["status"] == "failed"
        and "tampered_receipt_digest" in v_receipt["rejections"]
        and "block_boundary_format_mismatch" in v_receipt["rejections"]
    ), v_receipt
    neg_results["tampered_receipt_alone"] = v_receipt["first_mismatch"]

    # 3c. Spliced trace (alter an early write_block payload + digest — even one overwritten by a
    # later superblock write! — must fail the per-LBA pre_block_digest causal chain!).
    spliced_events = [dict(ev) for ev in trace_events]
    for ev in spliced_events:
        if ev.get("kind") == "write_block" and "post_block_hex" in ev:
            fake_blk = b"\xa5" * BLOCK_SIZE
            ev["post_block_hex"] = fake_blk.hex()
            ev["post_block_digest"] = blake3_hex(fake_blk)
            break
    v_splice = evaluate_bound_evidence(**{**base_kwargs, "trace_events": spliced_events})
    assert v_splice["status"] == "failed" and "durable_prefix_mismatch" in v_splice["rejections"], v_splice
    neg_results["spliced_trace"] = v_splice["first_mismatch"]

    # 3d. Different mount generation!
    v_mgen = evaluate_bound_evidence(**{**base_kwargs, "declared_mount_gen": 2})
    assert v_mgen["status"] == "failed" and "mount_generation_mismatch" in v_mgen["rejections"], v_mgen
    neg_results["different_mount_gen"] = v_mgen["first_mismatch"]

    # 3e. Equal user bytes, different durable prefix (fresh 128-block ext4 with DIFFERENT volume label)!
    alt_img = root / "alt-equal-user-bytes-128.ext4"
    assert _run_ffsd(binary, ["ext4-format", "--image", str(alt_img), "--blocks", "128", "--label", "DIFFPFX"]).returncode == 0
    assert _run_ffsd(binary, ["ext4-mkdir", "--image", str(alt_img), "-p", "/etc"]).returncode == 0
    assert _run_ffsd(binary, ["ext4-write", "--image", str(alt_img), "/etc/hello.txt", "--stdin"], stdin_bytes=hello_bytes).returncode == 0
    assert _run_ffsd(binary, ["ext4-write", "--image", str(alt_img), "/etc/moved.txt", "--stdin"], stdin_bytes=second_bytes).returncode == 0
    alt_bytes = alt_img.read_bytes()
    alt_obs = observe_image_cross_process(alt_img, source_revision)
    assert alt_obs["files_hex"] == final_obs["files_hex"], "must have identical user bytes!"
    assert sha256_bytes(alt_bytes) != sha256_bytes(final_cut_bytes), "must differ in durable prefix!"
    v_alt = evaluate_bound_evidence(**{**base_kwargs, "cut_bytes": alt_bytes, "reader_obs": alt_obs})
    assert v_alt["status"] == "failed" and "durable_prefix_mismatch" in v_alt["rejections"], v_alt
    neg_results["equal_user_bytes_different_durable_prefix"] = v_alt["first_mismatch"]

    # 3f. Omitted cut compensated by a duplicate cut index (len == N)!
    dup_cuts = list(cut_indices_executed)
    dup_cuts[1] = dup_cuts[0]
    v_dup = evaluate_bound_evidence(**{**base_kwargs, "executed_cuts": dup_cuts})
    assert (
        v_dup["status"] == "failed"
        and v_dup["served_campaign_credit"] is False
        and any(r.startswith("missing_or_duplicate_cut:") for r in v_dup["rejections"])
    ), v_dup
    neg_results["omitted_cut_compensated_by_duplicate"] = v_dup["first_mismatch"]

    # 3g. Copy of producer decoder passed as independent reader -> rejected!
    prod_obs = {**final_obs, "reader_kind": "producer_decoder", "reader_tool": "ffsd-ext4-check"}
    v_prod = evaluate_bound_evidence(**{**base_kwargs, "reader_obs": prod_obs})
    assert (
        v_prod["status"] == "failed"
        and v_prod["independent_recovery_credit"] is False
        and "producer_decoder_not_independent" in v_prod["rejections"]
    ), v_prod
    neg_results["producer_decoder_not_independent"] = v_prod["first_mismatch"]

    # 3h. Missing independent reader -> `did_not_run`, denies independent credit WITHOUT erasing hosted check!
    dnr_obs = {**final_obs, "reader_kind": "external_e2fsprogs", "status": "did_not_run"}
    v_dnr = evaluate_bound_evidence(**{**base_kwargs, "reader_obs": dnr_obs})
    assert (
        v_dnr["status"] == "did_not_run"
        and v_dnr["hosted_served_recovery_credit"] is True
        and v_dnr["independent_recovery_credit"] is False
    ), v_dnr
    neg_results["missing_independent_reader"] = v_dnr["first_mismatch"]

    # 3i. Zero observed events -> `did_not_run`, denies all credit!
    v_zero = evaluate_bound_evidence(
        **{**base_kwargs, "trace_events": [], "cut_index": 0, "executed_cuts": [], "acknowledged_ops": []}
    )
    assert (
        v_zero["status"] == "did_not_run"
        and v_zero["hosted_served_recovery_credit"] is False
        and "zero_observed_events" in v_zero["rejections"]
    ), v_zero
    neg_results["zero_observed_events"] = v_zero["first_mismatch"]

    # 4. Seeded live persistence-profile faults: lost acknowledged write, skipped flush,
    #    same-domain replica refusal vs independent-domain replica survival!
    crit_bytes = b"CRITICAL-COMMIT-BYTES\n"

    # 4a. Dishonest drop-flush primary (`dom-primary`) + honest independent replica (`dom-replica-2`)!
    dishonest_img = root / "dishonest-primary.ext4"
    repl_img = root / "independent-replica.ext4"
    assert _run_ffsd(binary, ["ext4-format", "--image", str(dishonest_img), "--blocks", "128", "--label", "DPRIM"]).returncode == 0
    assert _run_ffsd(binary, ["ext4-format", "--image", str(repl_img), "--blocks", "128", "--label", "IREPL"]).returncode == 0
    d_base = dishonest_img.read_bytes()
    d_sock = root / "dprim.sock"
    d_trace = root / "dprim.trace.jsonl"
    r_sock = root / "irepl.sock"
    r_trace = root / "irepl.trace.jsonl"

    d_srv, d_ready = _start_observed_server(
        binary,
        dishonest_img,
        d_sock,
        d_trace,
        mount_gen=3,
        device_id="dom-primary",
        source_revision=source_revision,
        persistence_profile="dishonest-drop-flush",
    )
    r_srv, _r_ready = _start_observed_server(
        binary,
        repl_img,
        r_sock,
        r_trace,
        mount_gen=3,
        device_id="dom-replica-2",
        source_revision=source_revision,
        persistence_profile="honest",
    )
    try:
        rc, r1 = _client_op(
            binary, d_sock, ["write", "/crit.txt", "--stdin"], mount_gen=3, op_id="op-crit", stdin_bytes=crit_bytes
        )
        assert rc == 0 and r1["ok"], r1
        rc, r2 = _client_op(
            binary, r_sock, ["write", "/crit.txt", "--stdin"], mount_gen=3, op_id="op-crit", stdin_bytes=crit_bytes
        )
        assert rc == 0 and r2["ok"], r2
        _client_op(binary, d_sock, ["shutdown"], client="admin", mount_gen=3)
        _client_op(binary, r_sock, ["shutdown"], client="admin", mount_gen=3)
        assert d_srv.wait(timeout=10) == 0
        assert r_srv.wait(timeout=10) == 0
    finally:
        for p in (d_srv, r_srv):
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)

    d_hdr, d_evs = load_trace_jsonl(d_trace)
    d_cut_bytes = dishonest_img.read_bytes()
    d_obs = observe_image_cross_process(dishonest_img, source_revision)
    r_obs = observe_image_cross_process(repl_img, source_revision)
    assert "/crit.txt" not in d_obs["files_hex"], "dishonest primary should have lost /crit.txt on disk!"
    assert r_obs["files_hex"].get("/crit.txt") == crit_bytes.hex(), "independent replica must preserve /crit.txt!"
    d_acks = [
        {
            "op_id": "op-crit",
            "client_id": "distinct-client",
            "mount_gen": 3,
            "path": "/crit.txt",
            "expected_hex": crit_bytes.hex(),
            "sync_acknowledged": True,
        }
    ]
    d_kwargs: dict[str, Any] = dict(
        declared_source_revision=source_revision,
        declared_engine="ffsd-ext4-fs",
        declared_features=d_hdr["features"],
        declared_transport="unix-socket",
        declared_embedding="Hosted",
        declared_format="ext4-extent-4k-0xef53",
        declared_geometry=d_hdr["geometry"],
        declared_mount_gen=3,
        declared_owner_pid=d_ready["owner_pid"],
        base_bytes=d_base,
        cut_bytes=d_cut_bytes,
        trace_header=d_hdr,
        trace_events=d_evs,
        cut_index=len(d_evs),
        executed_cuts=list(range(1, len(d_evs) + 1)),
        acknowledged_ops=d_acks,
        reader_obs=d_obs,
    )
    v_lost = evaluate_bound_evidence(**d_kwargs)
    assert (
        v_lost["status"] == "failed"
        and "dishonest_flush_without_independent_replica" in v_lost["rejections"]
        and any(r.startswith("lost_acknowledged_write:") for r in v_lost["rejections"])
    ), v_lost
    neg_results["seeded_lost_acknowledged_write"] = v_lost["first_mismatch"]
    deltas.append(
        {
            "case": "seeded_dishonest_primary_lost_write",
            "legacy_judge": {"judge": "legacy_client_ok", "admitted": True},
            "bound_judge": {"status": v_lost["status"], "first_mismatch": v_lost["first_mismatch"]},
            "changed_admission": True,
        }
    )

    v_same_dom = evaluate_bound_evidence(
        **{
            **d_kwargs,
            "replica": {
                "device_id": "dom-primary",
                "structural_valid": True,
                "files_hex": r_obs["files_hex"],
            },
        }
    )
    assert v_same_dom["status"] == "failed" and "same_domain_replica_forbidden" in v_same_dom["rejections"], v_same_dom
    neg_results["seeded_same_domain_replica"] = v_same_dom["first_mismatch"]

    v_indep_dom = evaluate_bound_evidence(
        **{
            **d_kwargs,
            "replica": {
                "device_id": "dom-replica-2",
                "structural_valid": True,
                "files_hex": r_obs["files_hex"],
            },
        }
    )
    assert (
        v_indep_dom["status"] == "passed"
        and v_indep_dom["independent_recovery_credit"] is True
        and v_indep_dom["g1_root_qualified"] is False
    ), v_indep_dom
    transitions.append({"step": "independent_domain_replica_recovery", "observed": "passed"})

    # 4b. Seeded skipped flush (`skip-flush`)!
    skip_img = root / "skip-flush.ext4"
    assert _run_ffsd(binary, ["ext4-format", "--image", str(skip_img), "--blocks", "128", "--label", "SKPFL"]).returncode == 0
    s_base = skip_img.read_bytes()
    s_sock = root / "skip.sock"
    s_trace = root / "skip.trace.jsonl"
    s_srv, s_ready = _start_observed_server(
        binary,
        skip_img,
        s_sock,
        s_trace,
        mount_gen=4,
        device_id="dom-skip",
        source_revision=source_revision,
        persistence_profile="skip-flush",
    )
    try:
        rc, r_sk = _client_op(
            binary, s_sock, ["write", "/skip.txt", "--stdin"], mount_gen=4, op_id="op-skip", stdin_bytes=crit_bytes
        )
        assert rc == 0 and r_sk["ok"], r_sk
        _client_op(binary, s_sock, ["shutdown"], client="admin", mount_gen=4)
        assert s_srv.wait(timeout=10) == 0
    finally:
        if s_srv.poll() is None:
            s_srv.kill()
            s_srv.wait(timeout=5)
    s_hdr, s_evs = load_trace_jsonl(s_trace)
    s_obs = observe_image_cross_process(skip_img, source_revision)
    v_skip = evaluate_bound_evidence(
        declared_source_revision=source_revision,
        declared_engine="ffsd-ext4-fs",
        declared_features=s_hdr["features"],
        declared_transport="unix-socket",
        declared_embedding="Hosted",
        declared_format="ext4-extent-4k-0xef53",
        declared_geometry=s_hdr["geometry"],
        declared_mount_gen=4,
        declared_owner_pid=s_ready["owner_pid"],
        base_bytes=s_base,
        cut_bytes=skip_img.read_bytes(),
        trace_header=s_hdr,
        trace_events=s_evs,
        cut_index=len(s_evs),
        executed_cuts=list(range(1, len(s_evs) + 1)),
        acknowledged_ops=[
            {
                "op_id": "op-skip",
                "client_id": "distinct-client",
                "mount_gen": 4,
                "path": "/skip.txt",
                "expected_hex": crit_bytes.hex(),
                "sync_acknowledged": True,
            }
        ],
        reader_obs=s_obs,
    )
    assert (
        v_skip["status"] == "failed"
        and "skipped_flush_debt_outstanding" in v_skip["rejections"]
        and any(r.startswith("lost_acknowledged_write:") for r in v_skip["rejections"])
    ), v_skip
    neg_results["seeded_skipped_flush"] = v_skip["first_mismatch"]

    return {
        "status": "passed",
        "served_observed_cuts": total_events,
        "served_verdict": served_verdict,
        "external_e2fsprogs": final_obs["external_e2fsprogs"],
        "negative_controls_rejected": neg_results,
        "negative_control_count": len(neg_results),
        "classification_deltas": deltas,
        "transitions": transitions,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_obs = sub.add_parser("observe-image")
    p_obs.add_argument("--image", required=True)
    p_obs.add_argument("--source-revision", default="unknown")

    p_self = sub.add_parser("self-test")
    p_self.add_argument("--bin", required=True)

    args = parser.parse_args()
    if args.cmd == "observe-image":
        img = Path(args.image).resolve()
        if not img.is_file():
            print(json.dumps({"status": "did_not_run", "reason": f"missing image {img}"}))
            return 2
        rep = observe_image_readonly_inprocess(img, args.source_revision)
        print(json.dumps(rep, sort_keys=True))
        return 0 if rep["status"] == "passed" else 1

    binary = Path(args.bin).resolve()
    if not binary.is_file():
        print(json.dumps({"status": "did_not_run", "reason": "missing ffsd binary"}))
        return 2
    repo_root = Path(__file__).resolve().parent.parent
    source_rev, source_tree = git_source_identity(repo_root)
    run_id = str(uuid.uuid4())
    root = Path(tempfile.mkdtemp(prefix="fos-judge-", dir="/tmp")).resolve()
    cleaned = False
    try:
        res = run_swap_and_binding_regression(binary, root, source_rev)
        shutil.rmtree(root, ignore_errors=True)
        cleaned = not root.exists()
        print(
            json.dumps(
                {
                    "run": run_id,
                    "source_revision": source_rev,
                    "source_tree": source_tree,
                    "embedding": "Simulated+Hosted",
                    "binary_sha256": sha256_file(binary),
                    "cleanup": "ok" if cleaned else "partial",
                    "replay_command": "python3 -IB scripts/sto_recovery_judge.py self-test --bin <ffsd>",
                    **res,
                },
                sort_keys=True,
            )
        )
        return 0
    except Exception as exc:  # noqa: BLE001
        shutil.rmtree(root, ignore_errors=True)
        print(
            json.dumps(
                {
                    "run": run_id,
                    "source_revision": source_rev,
                    "source_tree": source_tree,
                    "status": "failed",
                    "error": str(exc),
                },
                sort_keys=True,
            )
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
