#!/usr/bin/env python3
"""Cross-process read-only ext4 observer and recovery-credit binding judge (`fos-0268x`, `fos-vptb5`).

Never invokes `ffsd` to decode an ext4 image when observing on-disk bytes: parses the published
4 KiB extent-based ext4 layout strictly read-only in a separate process, and additionally runs
system `e2fsck -fn` + `debugfs` whenever installed (honestly reporting `did_not_run` when absent).
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import itertools
import json
import os
from pathlib import Path
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Any

SECTOR_SIZE = 512
SECTORS_PER_BLOCK = 4096 // SECTOR_SIZE
INNER_SECTOR_BOUNDARIES = SECTORS_PER_BLOCK - 1
EXHAUSTIVE_WRITE_LIMIT = 12
DEFAULT_SAMPLE_SIZE = 256

MAX_OFFLINE_ATTEMPTS = 32
MAX_OFFLINE_TRACE_EVENTS = 64
MAX_OFFLINE_PREFIXES = 64
FILE_MUTATING_OPS = frozenset({"write", "append", "mv", "rm"})
INDEPENDENT_READER_KINDS = frozenset({"external_e2fsprogs", "cross_process_spec_observer"})
VALID_PERSISTENCE_PROFILES = frozenset({"honest", "skip-flush", "dishonest-drop-flush"})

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


def _require(cond: bool, msg: str = "verification failed") -> None:
    if not cond:
        raise RuntimeError(msg)


def _loads_strict(text: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)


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


_BLAKE3_CONTENT_CACHE: dict[bytes, str] = {}
_DURABLE_REPLAY_CACHE: dict[tuple[str, str, int], str | None] = {}
_ALL_CUT_SHAS_CACHE: dict[tuple[str, str], list[str] | None] = {}


def blake3_hex(data: bytes) -> str:
    """Pure-Python standard BLAKE3 (2021-11-02) matching `depotd::blake3_hex` bit-for-bit.

    Content-addressed memoization keyed by SHA-256(data) is cryptographically isomorphic to
    recomputing BLAKE3 on identical immutable byte buffers.
    """
    cache_key = hashlib.sha256(data).digest()
    cached = _BLAKE3_CONTENT_CACHE.get(cache_key)
    if cached is not None:
        return cached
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
                    res = "blake3:" + struct.pack("<8I", *out[:8]).hex()
                    if len(_BLAKE3_CONTENT_CACHE) >= 4096:
                        _BLAKE3_CONTENT_CACHE.clear()
                    _BLAKE3_CONTENT_CACHE[cache_key] = res
                    return res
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
    res = "blake3:" + struct.pack("<8I", *cur).hex()
    if len(_BLAKE3_CONTENT_CACHE) >= 4096:
        _BLAKE3_CONTENT_CACHE.clear()
    _BLAKE3_CONTENT_CACHE[cache_key] = res
    return res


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
    except (OSError, subprocess.SubprocessError):
        return rev, tree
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
                    if "/" in name or "\x00" in name:
                        raise ValueError(f"invalid dir entry name {name!r}")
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
    file_inodes: dict[str, int] = {}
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
                        file_inodes[child_path] = child_ino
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
        "file_inodes": {k: v for k, v in sorted(file_inodes.items())},
        "dirs": sorted(dirs),
        "namespace_digest": ns_digest,
    }


def run_external_e2fsprogs_ro(
    image_path: Path,
    expected_files: dict[str, bytes],
    file_inodes: dict[str, int] | None = None,
) -> dict[str, Any]:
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
    with tempfile.TemporaryDirectory(prefix="fos-dbg-", dir=os.getenv("BIG_SCRATCH") or None) as dump_dir:
        resolved_image = str(Path(image_path).resolve())
        for idx, (fpath, expected) in enumerate(sorted(expected_files.items())):
            out_name = f"f{idx}.bin"
            dump_path = Path(dump_dir) / out_name
            ino = file_inodes.get(fpath) if file_inodes is not None else None
            if ino is not None:
                if type(ino) is not int or ino < 1:
                    return {
                        "status": "failed",
                        "e2fsck_bin": e2fsck_bin,
                        "debugfs_bin": debugfs_bin,
                        "reason": f"invalid inode {ino!r} for {fpath}",
                    }
                dump_cmd = f"dump <{ino}> {out_name}"
            else:
                if any(ch.isspace() or ch in ';\"\'\\<>|`$' or ord(ch) < 0x20 for ch in fpath):
                    return {
                        "status": "failed",
                        "e2fsck_bin": e2fsck_bin,
                        "debugfs_bin": debugfs_bin,
                        "reason": f"unsafe debugfs path without inode: {fpath!r}",
                    }
                dump_cmd = f"dump {fpath} {out_name}"
            dbg = subprocess.run(
                [debugfs_bin, "-R", dump_cmd, resolved_image],
                cwd=dump_dir,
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
    file_inodes = parsed.get("file_inodes") or {}
    ext_e2 = (
        run_external_e2fsprogs_ro(image_path, files_bytes, file_inodes=file_inodes)
        if parsed["structural_valid"]
        else {
            "status": "did_not_run",
            "reason": "image_not_valid_ext4",
        }
    )
    ext_failed = ext_e2.get("status") == "failed"
    overall_valid = bool(parsed["structural_valid"]) and not ext_failed
    reason = parsed.get("reason")
    if ext_failed and not reason:
        reason = ext_e2.get("reason") or "external_e2fsprogs_failed"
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
        "structural_valid": overall_valid,
        "reason": reason,
        "files_hex": parsed["files_hex"],
        "dirs": parsed["dirs"],
        "namespace_digest": parsed["namespace_digest"],
        "external_e2fsprogs": ext_e2,
        "status": "passed" if overall_valid else "failed",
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
    obs = _loads_strict(proc.stdout.strip())
    if not isinstance(obs, dict):
        raise RuntimeError("cross-process observer returned non-object JSON")
    if obs.get("observer_pid") == os.getpid():
        raise RuntimeError("cross-process observer unexpectedly shared parent PID")
    return obs


def load_trace_jsonl(trace_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    header: dict[str, Any] | None = None
    events: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(trace_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        obj = _loads_strict(line)
        if not isinstance(obj, dict):
            raise ValueError(f"non-object JSON line {line_no} in trace {trace_path}")
        rec = obj.get("record")
        if rec == "header":
            if header is not None:
                raise ValueError(f"duplicate header record at line {line_no} in trace {trace_path}")
            header = obj
        elif rec == "event":
            events.append(obj)
        else:
            raise ValueError(f"unknown trace record kind {rec!r} at line {line_no} in trace {trace_path}")
    if header is None:
        raise ValueError(f"missing header record in trace {trace_path}")
    return header, events


def _durable_cut_sha256_all(
    base_bytes: bytes,
    events: list[dict[str, Any]],
) -> list[str]:
    """Compute exact SHA-256 of durable cut `1..=len(events)` in one linear pass."""
    durable = bytearray(base_bytes)
    volatile = bytearray(base_bytes)
    pending: dict[int, bytes] = {}
    cur_sha = sha256_bytes(bytes(durable))
    cur_durable_b3 = blake3_hex(bytes(durable))
    out: list[str] = []
    for ev in events:
        if not isinstance(ev, dict):
            raise ValueError(f"malformed trace event: {ev!r}")
        kind = ev.get("kind")
        if kind == "write_block":
            lba = ev.get("lba")
            blk_hex = ev.get("post_block_hex")
            if not _is_strict_int(lba) or not isinstance(blk_hex, str):
                raise ValueError(f"malformed write_block event: {ev}")
            blk = bytes.fromhex(blk_hex)
            if len(blk) != BLOCK_SIZE:
                raise ValueError(f"invalid block length {len(blk)}")
            start = lba * BLOCK_SIZE
            if start < 0 or start + BLOCK_SIZE > len(durable):
                raise ValueError(f"LBA {lba} out of range")
            if ev.get("pre_block_digest") is not None:
                pre_exp = blake3_hex(bytes(volatile[start : start + BLOCK_SIZE]))
                if ev.get("pre_block_digest") != pre_exp:
                    raise ValueError(f"pre_block_digest chain broken at seq={ev.get('seq')} lba={lba}")
            if ev.get("post_block_digest") is not None:
                post_exp = blake3_hex(blk)
                if ev.get("post_block_digest") != post_exp:
                    raise ValueError(f"post_block_digest mismatch at seq={ev.get('seq')} lba={lba}")
            if ev.get("durable_prefix_digest") is not None and ev.get("durable_prefix_digest") != cur_durable_b3:
                raise ValueError(f"durable_prefix_digest mismatch at seq={ev.get('seq')}")
            volatile[start : start + BLOCK_SIZE] = blk
            pending[start] = blk
        elif kind == "flush":
            if ev.get("flushed_durably") is True and pending:
                for start, blk in pending.items():
                    durable[start : start + BLOCK_SIZE] = blk
                pending.clear()
                cur_sha = sha256_bytes(bytes(durable))
                cur_durable_b3 = blake3_hex(bytes(durable))
            if ev.get("durable_prefix_digest") is not None and ev.get("durable_prefix_digest") != cur_durable_b3:
                raise ValueError(f"flush durable_prefix_digest mismatch at seq={ev.get('seq')}")
        else:
            raise ValueError(f"unknown trace event kind {kind!r}")
        out.append(cur_sha)
    return out


def materialize_durable_cut_from_trace(
    base_bytes: bytes,
    events: list[dict[str, Any]],
    cut_index: int,
    *,
    verify_block_digests: bool = True,
) -> bytes:
    if not _is_strict_int(cut_index) or cut_index < 0 or cut_index > len(events):
        raise ValueError(f"cut_index {cut_index} out of range 0..={len(events)}")
    durable = bytearray(base_bytes)
    volatile = bytearray(base_bytes)
    pending: dict[int, bytes] = {}
    durable_digest = blake3_hex(bytes(durable))
    for ev in events[:cut_index]:
        if not isinstance(ev, dict):
            raise ValueError(f"malformed trace event: {ev!r}")
        kind = ev.get("kind")
        if kind == "write_block":
            lba = ev.get("lba")
            blk_hex = ev.get("post_block_hex")
            if not _is_strict_int(lba) or not isinstance(blk_hex, str):
                raise ValueError(f"malformed write_block event: {ev}")
            blk = bytes.fromhex(blk_hex)
            if len(blk) != BLOCK_SIZE:
                raise ValueError(f"invalid block length {len(blk)}")
            start = lba * BLOCK_SIZE
            if start < 0 or start + BLOCK_SIZE > len(durable):
                raise ValueError(f"LBA {lba} out of range")
            if verify_block_digests:
                pre_exp = blake3_hex(bytes(volatile[start : start + BLOCK_SIZE]))
                if ev.get("pre_block_digest") != pre_exp:
                    raise ValueError(f"pre_block_digest chain broken at seq={ev.get('seq')} lba={lba}")
                post_exp = blake3_hex(blk)
                if ev.get("post_block_digest") != post_exp:
                    raise ValueError(f"post_block_digest mismatch at seq={ev.get('seq')} lba={lba}")
                if ev.get("durable_prefix_digest") is not None and ev.get("durable_prefix_digest") != durable_digest:
                    raise ValueError(f"durable_prefix_digest mismatch at seq={ev.get('seq')}")
            volatile[start : start + BLOCK_SIZE] = blk
            pending[start] = blk
        elif kind == "flush":
            if ev.get("flushed_durably") is True:
                for start, blk in pending.items():
                    durable[start : start + BLOCK_SIZE] = blk
                pending.clear()
                durable_digest = blake3_hex(bytes(durable))
            if verify_block_digests and ev.get("durable_prefix_digest") is not None:
                if ev.get("durable_prefix_digest") != durable_digest:
                    raise ValueError(f"flush durable_prefix_digest mismatch at seq={ev.get('seq')}")
        else:
            raise ValueError(f"unknown trace event kind {kind!r}")
    return bytes(durable)


def _is_strict_int(val: Any) -> bool:
    """True iff `val` is a real `int` and NOT a `bool` (rejects Boolean-as-count!)."""
    return type(val) is int


def _ack_content_digest_and_len(ack: dict[str, Any]) -> tuple[str, int]:
    exp_hex = ack.get("expected_hex")
    if isinstance(exp_hex, str):
        try:
            raw = bytes.fromhex(exp_hex)
            dig = blake3_hex(raw)
            ln = ack.get("byte_len")
            if ln is not None and (not _is_strict_int(ln) or ln != len(raw)):
                return ("invalid_byte_len", -1)
            return (dig, len(raw))
        except ValueError:
            return ("invalid_hex", -1)
    if "content_digest" in ack and isinstance(ack["content_digest"], str):
        ln = ack.get("byte_len", 0)
        if not _is_strict_int(ln) or ln < 0:
            return ("invalid_byte_len", -1)
        return (ack["content_digest"], ln)
    ln = ack.get("byte_len", 0)
    if not _is_strict_int(ln) or ln < 0:
        return ("invalid_byte_len", -1)
    return ("-", ln)


def _canonical_joint_tuple(ack: dict[str, Any], resolved_op_name: str) -> str:
    dig, ln = _ack_content_digest_and_len(ack)
    dst = ack.get("dst_path") or "-"
    flags = str(ack.get("flags", ""))
    return "|".join(
        [
            str(ack.get("mount_gen")),
            str(ack.get("client_id", "")),
            str(ack.get("op_id", "")),
            resolved_op_name,
            str(ack.get("path", "")),
            str(dst),
            dig,
            str(ln),
            flags,
        ]
    )


def _apply_effect_to_namespace(ns: dict[str, str], rec: dict[str, Any], op_name: str) -> bool:
    """Apply one logical effect to the projected namespace; returns False if unchecked."""
    if op_name == "write":
        if isinstance(rec.get("expected_hex"), str):
            ns[str(rec["path"])] = rec["expected_hex"]
            return True
        return False
    if op_name == "append":
        if isinstance(rec.get("expected_hex"), str):
            p = str(rec["path"])
            ns[p] = ns.get(p, "") + rec["expected_hex"]
            return True
        return False
    if op_name == "mv":
        dst = rec.get("dst_path")
        src = str(rec.get("path", ""))
        if isinstance(dst, str) and dst:
            if src in ns:
                ns[dst] = ns.pop(src)
                return True
            if isinstance(rec.get("expected_hex"), str):
                ns[dst] = rec["expected_hex"]
                return True
        return False
    if op_name == "rm":
        ns.pop(str(rec.get("path", "")), None)
        return True
    return True


def compute_receipt_digest(
    base_bytes: bytes,
    cut_bytes: bytes,
    trace_header: dict[str, Any],
    events: list[dict[str, Any]],
    cut_index: int,
    reader_obs: dict[str, Any] | None,
) -> str:
    stream_canon = json.dumps({"header": trace_header, "events": events}, sort_keys=True, allow_nan=False).encode("utf-8")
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


def compute_receipt_digest_v2(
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
    device_id: Any,
    base_bytes: bytes,
    cut_bytes: bytes,
    trace_header: dict[str, Any],
    events: list[dict[str, Any]],
    cut_index: int,
    executed_cuts: list[int] | None,
    acknowledged_ops: list[dict[str, Any]],
    reader_obs: dict[str, Any] | None,
    executed_cut_evidence: list[dict[str, Any]] | None = None,
) -> str:
    """V2 receipt binding validated acknowledgements, backend, source, embedding, cuts, and reader."""
    stream_canon = json.dumps({"header": trace_header, "events": events}, sort_keys=True, allow_nan=False).encode("utf-8")
    reader_part = (
        f"{reader_obs.get('reader_kind')}:{reader_obs.get('reader_tool')}:"
        f"{reader_obs.get('source_revision')}:{reader_obs.get('status')}:"
        f"{reader_obs.get('image_sha256')}:{reader_obs.get('structural_valid')}"
        if isinstance(reader_obs, dict)
        else "none"
    )
    ack_tuples = sorted(
        f"{_canonical_joint_tuple(a, str(a.get('op_name') or 'unspecified'))}|{a.get('sync_acknowledged')}|{a.get('outcome', 'applied')}"
        for a in acknowledged_ops
        if isinstance(a, dict)
    )
    if executed_cut_evidence is not None:
        ev_rows = sorted(
            f"{e.get('cut_index')}:{e.get('image_sha256')}:{e.get('reader_kind')}:{e.get('status')}:{e.get('structural_valid')}"
            if isinstance(e, dict)
            else f"malformed:{type(e).__name__}"
            for e in executed_cut_evidence
        )
        cuts_part = "evidenced:" + ",".join(ev_rows)
    elif executed_cuts is not None and all(_is_strict_int(c) for c in executed_cuts):
        cuts_part = "unproven:" + ",".join(str(c) for c in sorted(executed_cuts))
    else:
        cuts_part = "none"
    preimage = "|".join(
        [
            "FOS-STO-PY-RECEIPT-V2",
            str(declared_source_revision),
            str(declared_engine),
            str(declared_features),
            str(declared_transport),
            str(declared_embedding),
            str(declared_format),
            str(declared_geometry),
            str(declared_mount_gen),
            str(declared_owner_pid),
            str(device_id),
            sha256_bytes(base_bytes),
            sha256_bytes(cut_bytes),
            sha256_bytes(stream_canon),
            str(cut_index),
            cuts_part,
            reader_part,
            ";".join(ack_tuples),
        ]
    ).encode("utf-8")
    return sha256_bytes(preimage)


def evaluate_concurrent_partial_order(
    calls: list[dict[str, Any]],
    observed_files_hex: dict[str, str],
    trace_order: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Verify concurrent partial-order linearizations (`fos-0268x` Notes & `fos-vptb5` AC #9)."""
    n = len(calls)
    if n == 0:
        ok = len(observed_files_hex) == 0
        return {
            "status": "passed" if ok else "failed",
            "commuted_independent_pair": False,
            "overlapping_same_path": False,
            "legal_linearizations_matching": 1 if ok else 0,
            "distinct_possible_namespaces": 1,
            "chosen_order": [],
            "reason": None if ok else "nonempty_namespace_with_zero_calls",
        }
    if n > 7:
        return {
            "status": "did_not_run",
            "commuted_independent_pair": False,
            "overlapping_same_path": False,
            "legal_linearizations_matching": 0,
            "distinct_possible_namespaces": 0,
            "chosen_order": [],
            "reason": "partial_order_enumeration_cap_exceeded",
        }

    for call in calls:
        if not isinstance(call, dict):
            return {
                "status": "failed",
                "commuted_independent_pair": False,
                "overlapping_same_path": False,
                "legal_linearizations_matching": 0,
                "distinct_possible_namespaces": 0,
                "chosen_order": [],
                "reason": "invalid_call_record",
            }
        inv = call.get("invoke_order")
        comp = call.get("complete_order")
        if (inv is not None and not _is_strict_int(inv)) or (comp is not None and not _is_strict_int(comp)):
            return {
                "status": "failed",
                "commuted_independent_pair": False,
                "overlapping_same_path": False,
                "legal_linearizations_matching": 0,
                "distinct_possible_namespaces": 0,
                "chosen_order": [],
                "reason": "invalid_call_interval:non_integer_order",
            }
        if inv is not None and comp is not None and inv > comp:
            return {
                "status": "failed",
                "commuted_independent_pair": False,
                "overlapping_same_path": False,
                "legal_linearizations_matching": 0,
                "distinct_possible_namespaces": 0,
                "chosen_order": [],
                "reason": "invalid_call_interval:invoke_order_after_complete_order",
            }
        op_n = str(call.get("op_name") or "write")
        if (op_n in ("write", "append") and not isinstance(call.get("expected_hex"), str)) or (
            op_n == "mv" and not (isinstance(call.get("dst_path"), str) and call["dst_path"])
        ):
            return {
                "status": "did_not_run",
                "commuted_independent_pair": False,
                "overlapping_same_path": False,
                "legal_linearizations_matching": 0,
                "distinct_possible_namespaces": 0,
                "chosen_order": [],
                "reason": "unchecked_operation_missing_expected_content_or_dst",
            }

    must_precede = [[False] * n for _ in range(n)]
    for i in range(n):
        ci = calls[i].get("complete_order")
        for j in range(n):
            if i == j:
                continue
            ij = calls[j].get("invoke_order")
            if _is_strict_int(ci) and _is_strict_int(ij) and ci < ij:
                must_precede[i][j] = True

    commuted = False
    overlapping = False
    for i in range(n):
        pi = {p for p in (calls[i].get("path"), calls[i].get("dst_path")) if isinstance(p, str) and p}
        for j in range(i + 1, n):
            if must_precede[i][j] or must_precede[j][i]:
                continue
            pj = {p for p in (calls[j].get("path"), calls[j].get("dst_path")) if isinstance(p, str) and p}
            if pi.isdisjoint(pj):
                commuted = True
            else:
                overlapping = True

    all_orders: list[list[int]] = []
    used = [False] * n
    cur: list[int] = []

    def dfs() -> None:
        if len(cur) == n:
            all_orders.append(list(cur))
            return
        for idx in range(n):
            if used[idx]:
                continue
            if any((not used[p]) and must_precede[p][idx] for p in range(n)):
                continue
            used[idx] = True
            cur.append(idx)
            dfs()
            cur.pop()
            used[idx] = False

    dfs()

    distinct_ns: set[tuple[tuple[str, str], ...]] = set()
    matching_orders: list[list[int]] = []
    any_unchecked = False
    for ord_idx in all_orders:
        ns: dict[str, str] = {}
        order_checked = True
        for idx in ord_idx:
            op_n = str(calls[idx].get("op_name") or "write")
            if not _apply_effect_to_namespace(ns, calls[idx], op_n):
                order_checked = False
                any_unchecked = True
                break
        if not order_checked:
            continue
        distinct_ns.add(tuple(sorted(ns.items())))
        if ns == observed_files_hex:
            matching_orders.append(ord_idx)

    if not distinct_ns and any_unchecked:
        return {
            "status": "did_not_run",
            "commuted_independent_pair": commuted,
            "overlapping_same_path": overlapping,
            "legal_linearizations_matching": 0,
            "distinct_possible_namespaces": 0,
            "chosen_order": [],
            "reason": "unchecked_operation_missing_expected_content_or_source",
        }

    if not matching_orders:
        return {
            "status": "failed",
            "commuted_independent_pair": commuted,
            "overlapping_same_path": overlapping,
            "legal_linearizations_matching": 0,
            "distinct_possible_namespaces": len(distinct_ns),
            "chosen_order": [],
            "reason": "partial_order_violation:observed_namespace_unreachable_under_legal_linearizations",
        }

    if trace_order is not None:
        for ord_idx in matching_orders:
            keys = [(str(calls[i]["client_id"]), str(calls[i]["op_id"])) for i in ord_idx]
            if keys == trace_order:
                return {
                    "status": "passed",
                    "commuted_independent_pair": commuted,
                    "overlapping_same_path": overlapping,
                    "legal_linearizations_matching": len(matching_orders),
                    "distinct_possible_namespaces": len(distinct_ns),
                    "chosen_order": keys,
                    "reason": None,
                }
        return {
            "status": "failed",
            "commuted_independent_pair": commuted,
            "overlapping_same_path": overlapping,
            "legal_linearizations_matching": len(matching_orders),
            "distinct_possible_namespaces": len(distinct_ns),
            "chosen_order": [],
            "reason": "trace_order_violates_partial_order_or_observed_namespace",
        }

    if len(distinct_ns) > 1 and overlapping:
        return {
            "status": "did_not_run",
            "commuted_independent_pair": commuted,
            "overlapping_same_path": overlapping,
            "legal_linearizations_matching": len(matching_orders),
            "distinct_possible_namespaces": len(distinct_ns),
            "chosen_order": [],
            "reason": "unresolved_concurrent_overlap_requires_independent_order_witness",
        }

    chosen = [(str(calls[i]["client_id"]), str(calls[i]["op_id"])) for i in matching_orders[0]]
    return {
        "status": "passed",
        "commuted_independent_pair": commuted,
        "overlapping_same_path": overlapping,
        "legal_linearizations_matching": len(matching_orders),
        "distinct_possible_namespaces": len(distinct_ns),
        "chosen_order": chosen,
        "reason": None,
    }


def evaluate_bound_evidence_legacy_3b95a3e(
    *,
    declared_mount_gen: int,
    trace_events: list[dict[str, Any]],
    acknowledged_ops: list[dict[str, Any]],
    reader_obs: dict[str, Any] | None,
) -> dict[str, Any]:
    """Pre-fos-0268x-rev2 whole-stream op_id-only admission rule for old/new comparison."""
    obs_ops = {ev.get("op_id") for ev in trace_events if isinstance(ev.get("op_id"), str)}
    got_files = (reader_obs or {}).get("files_hex", {})
    ok = True
    for ack in acknowledged_ops:
        if ack.get("mount_gen") != declared_mount_gen or ack.get("op_id") not in obs_ops:
            ok = False
        if ack.get("sync_acknowledged") and got_files.get(ack.get("path")) != ack.get("expected_hex"):
            ok = False
    return {"judge": "legacy_3b95a3e_whole_stream_op_id", "admitted": ok}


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
    executed_cut_evidence: list[dict[str, Any]] | None = None,
    replica: dict[str, Any] | None = None,
    asserted_receipt_digest: str | None = None,
    declared_serving_instance_id: str | None = None,
    declared_run_id: str | None = None,
    independent_client_log: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Fail-closed Python recovery judge enforcing every fos-0268x & fos-vptb5 two-view predicate."""
    rejections: list[str] = []
    cut_sha256 = sha256_bytes(cut_bytes)
    base_sha256 = sha256_bytes(base_bytes)
    base_blake3 = blake3_hex(base_bytes)
    device_id = trace_header.get("device_id")

    # Reject Boolean-as-count immediately on every integer parameter!
    if not _is_strict_int(declared_mount_gen) or not _is_strict_int(declared_owner_pid) or not _is_strict_int(cut_index):
        rejections.append("boolean_or_invalid_integer_argument")

    computed_receipt = compute_receipt_digest(
        base_bytes, cut_bytes, trace_header, trace_events, cut_index, reader_obs
    )
    computed_receipt_v2 = compute_receipt_digest_v2(
        declared_source_revision=declared_source_revision,
        declared_engine=declared_engine,
        declared_features=declared_features,
        declared_transport=declared_transport,
        declared_embedding=declared_embedding,
        declared_format=declared_format,
        declared_geometry=declared_geometry,
        declared_mount_gen=declared_mount_gen,
        declared_owner_pid=declared_owner_pid,
        device_id=device_id,
        base_bytes=base_bytes,
        cut_bytes=cut_bytes,
        trace_header=trace_header,
        events=trace_events,
        cut_index=cut_index,
        executed_cuts=executed_cuts,
        executed_cut_evidence=executed_cut_evidence,
        acknowledged_ops=acknowledged_ops,
        reader_obs=reader_obs,
    )

    if asserted_receipt_digest is not None:
        if asserted_receipt_digest != computed_receipt_v2 and asserted_receipt_digest != computed_receipt:
            rejections.append("tampered_receipt_digest")

    # 1. Header provenance checks (including base_image_digest and embedding parity with Rust!).
    if not declared_source_revision or trace_header.get("source_revision") != declared_source_revision:
        rejections.append("source_revision_mismatch")
    if trace_header.get("engine") != declared_engine:
        rejections.append("engine_mismatch")
    if trace_header.get("features") != declared_features:
        rejections.append("feature_mismatch")
    if trace_header.get("transport") != declared_transport:
        rejections.append("transport_mismatch")
    if trace_header.get("embedding") != declared_embedding:
        rejections.append("embedding_mismatch")
    if not _is_strict_int(trace_header.get("mount_gen")) or trace_header.get("mount_gen") != declared_mount_gen:
        rejections.append("mount_generation_mismatch")
    if not _is_strict_int(trace_header.get("owner_pid")) or trace_header.get("owner_pid") != declared_owner_pid:
        rejections.append("owner_pid_mismatch")
    if not isinstance(device_id, str) or not device_id.strip():
        rejections.append("block_owner_device_mismatch")
    if trace_header.get("base_image_digest") != base_blake3:
        rejections.append("base_image_lineage_mismatch")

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

    # 3. Observed block stream sequencing, attribution, and strict cut partition
    #    (`observed_spans` in `events[0..cut_index]` vs `future_spans` in `events[cut_index..]`)
    #    keyed by `(mount_gen, client_id, op_id)`!
    total_events = len(trace_events)
    if total_events == 0:
        rejections.append("zero_observed_events")
    effective_cut = max(0, min(cut_index, total_events)) if _is_strict_int(cut_index) else 0
    observed_spans: dict[tuple[int, str, str], dict[str, Any]] = {}
    future_spans: dict[tuple[int, str, str], dict[str, Any]] = {}
    last_durable_flush_seq = 0

    for idx, ev in enumerate(trace_events):
        seq = ev.get("seq")
        if not _is_strict_int(seq) or seq != idx + 1:
            rejections.append("non_monotonic_trace_seq")
            break
        ev_mg = ev.get("mount_gen")
        if not _is_strict_int(ev_mg) or ev_mg != declared_mount_gen:
            rejections.append("mount_generation_mismatch")
            break
        ev_pid = ev.get("owner_pid")
        if not _is_strict_int(ev_pid) or ev_pid != declared_owner_pid:
            rejections.append("owner_pid_mismatch")
            break
        if ev.get("device_id") != device_id:
            rejections.append("block_owner_device_mismatch")
            break
        cid = str(ev.get("client_id", ""))
        oid = str(ev.get("op_id", ""))
        op_n = str(ev.get("op_name", ""))
        key = (ev_mg, cid, oid)
        if seq <= effective_cut:
            if ev.get("kind") == "flush" and ev.get("flushed_durably") is True:
                last_durable_flush_seq = seq
            sp = observed_spans.get(key)
            if sp is None:
                observed_spans[key] = {
                    "op_name": op_n,
                    "first_seq": seq,
                    "last_seq": seq,
                    "write_count": 1 if ev.get("kind") == "write_block" else 0,
                    "flush_count": 1 if ev.get("kind") == "flush" else 0,
                }
            else:
                if sp["op_name"] != op_n:
                    rejections.append(f"operation_kind_mismatch:{cid}:{oid}:{sp['op_name']}!={op_n}")
                sp["last_seq"] = seq
                if ev.get("kind") == "write_block":
                    sp["write_count"] += 1
                elif ev.get("kind") == "flush":
                    sp["flush_count"] += 1
        elif key not in observed_spans:
            sp = future_spans.get(key)
            if sp is None:
                future_spans[key] = {
                    "op_name": op_n,
                    "first_seq": seq,
                    "last_seq": seq,
                    "write_count": 1 if ev.get("kind") == "write_block" else 0,
                    "flush_count": 1 if ev.get("kind") == "flush" else 0,
                }
            else:
                if sp["op_name"] != op_n:
                    rejections.append(f"operation_kind_mismatch:{cid}:{oid}:{sp['op_name']}!={op_n}")
                sp["last_seq"] = seq

    # 4. Replay exact durable prefix from base_bytes + trace_events[0..cut_index]!
    if not _is_strict_int(cut_index) or cut_index < 0 or cut_index > total_events:
        rejections.append("invalid_cut_index")
    elif total_events > 0:
        stream_key = sha256_bytes(
            json.dumps({"header": trace_header, "events": trace_events}, sort_keys=True, allow_nan=False).encode("utf-8")
        )
        replay_cache_key = (base_sha256, stream_key, cut_index)
        if replay_cache_key in _DURABLE_REPLAY_CACHE:
            replayed_sha = _DURABLE_REPLAY_CACHE[replay_cache_key]
        else:
            try:
                replayed = materialize_durable_cut_from_trace(base_bytes, trace_events, cut_index)
                replayed_sha = sha256_bytes(replayed)
            except Exception:  # noqa: BLE001
                replayed_sha = None
            if len(_DURABLE_REPLAY_CACHE) >= 1024:
                _DURABLE_REPLAY_CACHE.clear()
            _DURABLE_REPLAY_CACHE[replay_cache_key] = replayed_sha
        if replayed_sha is None or replayed_sha != cut_sha256:
            rejections.append("durable_prefix_mismatch")

    # 5. Two-view historical logical ledger + ordered namespace projection (`fos-0268x` AC #4-#8)!
    profile = trace_header.get("persistence_profile", "honest")
    if profile not in VALID_PERSISTENCE_PROFILES:
        rejections.append("invalid_persistence_profile")
    historical_ledger: list[dict[str, Any]] = []
    expected_namespace: dict[str, str] = {}
    historical_fsync_count = 0
    use_projected_namespace = False
    workload_boundary_complete = False
    boundary_incomplete_dnr = False
    cap_exceeded_dnr = False
    unchecked_evidence_dnr = False

    if independent_client_log is not None:
        if independent_client_log.get("source_revision") != declared_source_revision:
            rejections.append("source_revision_mismatch")
        if independent_client_log.get("device_id") != device_id:
            rejections.append("block_owner_device_mismatch")
        log_mg = independent_client_log.get("mount_gen")
        if not _is_strict_int(log_mg) or log_mg != declared_mount_gen:
            rejections.append("mount_generation_mismatch")
        log_pid = independent_client_log.get("owner_pid")
        if not _is_strict_int(log_pid) or log_pid != declared_owner_pid:
            rejections.append("owner_pid_mismatch")
        if (
            declared_serving_instance_id is not None
            and independent_client_log.get("serving_instance_id") != declared_serving_instance_id
        ):
            rejections.append("serving_instance_mismatch")
        if (
            declared_run_id is not None
            and independent_client_log.get("run_id") != declared_run_id
        ):
            rejections.append("cross_run_join_mismatch")

        calls = independent_client_log.get("calls")
        if not isinstance(calls, list):
            rejections.append("invalid_independent_client_log")
            calls = []

        if independent_client_log.get("enforce_bounded_caps") is True:
            if len(calls) > MAX_OFFLINE_ATTEMPTS:
                cap_exceeded_dnr = True
                rejections.append(f"resource_cap_exceeded:attempts={len(calls)}>{MAX_OFFLINE_ATTEMPTS}")
            if total_events > MAX_OFFLINE_TRACE_EVENTS:
                cap_exceeded_dnr = True
                rejections.append(f"resource_cap_exceeded:trace_events={total_events}>{MAX_OFFLINE_TRACE_EVENTS}")
            prefix_count = (
                len(executed_cut_evidence)
                if executed_cut_evidence is not None
                else (len(executed_cuts) if executed_cuts is not None else 0)
            )
            if prefix_count > MAX_OFFLINE_PREFIXES:
                cap_exceeded_dnr = True
                rejections.append(f"resource_cap_exceeded:prefixes={prefix_count}>{MAX_OFFLINE_PREFIXES}")

        applied_by_partition: dict[tuple[str, str], tuple[str, str]] = {}
        logged_span_keys: set[tuple[int, str, str]] = set()
        ledger_with_rec: list[tuple[dict[str, Any], dict[str, Any]]] = []

        for call in calls:
            op_n = str(call.get("op_name") or "write")
            cid = str(call.get("client_id", ""))
            oid = str(call.get("op_id", ""))
            mg = call.get("mount_gen")
            outcome = str(call.get("outcome") or "applied")
            part_key = (cid, oid)
            req_tuple = _canonical_joint_tuple(call, op_n)

            if not _is_strict_int(mg):
                rejections.append("boolean_or_invalid_integer_argument")
                continue
            dig, ln = _ack_content_digest_and_len(call)
            if ln < 0:
                rejections.append("boolean_or_invalid_integer_argument")
                continue

            if outcome == "applied":
                if mg != declared_mount_gen:
                    rejections.append("mount_generation_mismatch")
                    continue
                if part_key in applied_by_partition:
                    rejections.append(f"duplicate_acknowledged_operation:{cid}:{oid}")
                    continue
                applied_by_partition[part_key] = (op_n, req_tuple)
                span_key = (mg, cid, oid)
                logged_span_keys.add(span_key)
                span = observed_spans.get(span_key)
                if span is not None:
                    if span["op_name"] != op_n:
                        rejections.append(f"operation_kind_mismatch:{cid}:{oid}:{op_n}!={span['op_name']}")
                        continue
                    if profile == "honest":
                        durable_at_cut = span["last_seq"] <= last_durable_flush_seq
                    elif profile in ("skip-flush", "dishonest-drop-flush"):
                        durable_at_cut = True
                    else:
                        durable_at_cut = False
                    if durable_at_cut:
                        if op_n == "fsync":
                            historical_fsync_count += 1
                        eff = {
                            "mount_gen": mg,
                            "client_id": cid,
                            "op_id": oid,
                            "op_name": op_n,
                            "path": str(call.get("path", "")),
                            "dst_path": call.get("dst_path"),
                            "content_digest": dig,
                            "byte_len": ln,
                            "flags": str(call.get("flags", "")),
                            "first_seq": span["first_seq"],
                            "last_seq": span["last_seq"],
                            "tuple": req_tuple,
                            "sync_acknowledged": bool(call.get("sync_acknowledged", False)),
                        }
                        ledger_with_rec.append((eff, call))
                elif span_key in future_spans:
                    if future_spans[span_key]["op_name"] != op_n:
                        rejections.append(
                            f"operation_kind_mismatch:{cid}:{oid}:{op_n}!={future_spans[span_key]['op_name']}"
                        )
                else:
                    rejections.append(f"client_operation_unobserved:{cid}:{oid}")
            elif outcome == "replayed_retry":
                prev = applied_by_partition.get(part_key)
                if prev is None or prev[1] != req_tuple:
                    rejections.append(f"retry_or_refusal_mutated_state:{cid}:{oid}:replayed_retry")
            elif outcome == "conflict":
                prev = applied_by_partition.get(part_key)
                if prev is None or prev[1] == req_tuple:
                    rejections.append(f"retry_or_refusal_mutated_state:{cid}:{oid}:conflict")
            elif outcome == "stale_generation":
                if mg == declared_mount_gen:
                    rejections.append(f"retry_or_refusal_mutated_state:{cid}:{oid}:stale_gen_matches_current")
                if (mg, cid, oid) in observed_spans or (mg, cid, oid) in future_spans:
                    rejections.append(f"retry_or_refusal_mutated_state:{cid}:{oid}:stale_emitted_trace")
            elif outcome == "refused":
                if part_key not in applied_by_partition and (
                    (mg, cid, oid) in observed_spans or (mg, cid, oid) in future_spans
                ):
                    rejections.append(f"retry_or_refusal_mutated_state:{cid}:{oid}:refused_emitted_trace")
            else:
                rejections.append(f"unknown_attempt_outcome:{outcome}")

        ledger_with_rec.sort(key=lambda item: (item[0]["first_seq"], item[0]["last_seq"]))
        for eff, rec in ledger_with_rec:
            if not _apply_effect_to_namespace(expected_namespace, rec, eff["op_name"]):
                unchecked_evidence_dnr = True
                rejections.append(
                    f"unchecked_operation_evidence:{eff['client_id']}:{eff['op_id']}:{eff['op_name']}"
                )
            historical_ledger.append(eff)
        use_projected_namespace = True

        # Check for any unlogged extra mutating dispatches in the trace at `<= cut_index`!
        for span_key, span in sorted(observed_spans.items()):
            if span["op_name"] in FILE_MUTATING_OPS and span_key not in logged_span_keys:
                rejections.append(f"unaccounted_observed_effect:{span_key[1]}:{span_key[2]}:{span['op_name']}")

        # Validate the ENTIRE declared `acknowledged_ops` relation against View 1 as an exact
        # full-joint-tuple multiset!
        expected_file_tuples: Counter[str] = Counter()
        expected_all_tuples: Counter[str] = Counter()
        for eff in historical_ledger:
            expected_all_tuples[eff["tuple"]] += 1
            if eff["op_name"] in FILE_MUTATING_OPS:
                expected_file_tuples[eff["tuple"]] += 1

        declared_file_tuples: Counter[str] = Counter()
        seen_ack_keys: set[tuple[int, str, str]] = set()
        for ack in acknowledged_ops:
            ack_mg = ack.get("mount_gen")
            if not _is_strict_int(ack_mg):
                rejections.append("boolean_or_invalid_integer_argument")
                continue
            if ack_mg != declared_mount_gen:
                rejections.append("mount_generation_mismatch")
                continue
            dig, ln = _ack_content_digest_and_len(ack)
            if ln < 0:
                rejections.append("boolean_or_invalid_integer_argument")
                continue
            cid = str(ack.get("client_id", ""))
            oid = str(ack.get("op_id", ""))
            key = (ack_mg, cid, oid)
            if key in seen_ack_keys:
                rejections.append(f"duplicate_acknowledged_operation:{cid}:{oid}")
                continue
            seen_ack_keys.add(key)
            if key in future_spans:
                rejections.append(
                    f"future_operation_at_earlier_cut:{cid}:{oid}:first_seq={future_spans[key]['first_seq']}:cut={cut_index}"
                )
                continue
            span = observed_spans.get(key)
            if span is None:
                rejections.append(f"client_operation_unobserved:{cid}:{oid}")
                continue
            decl_op = str(ack.get("op_name") or span["op_name"])
            if decl_op != span["op_name"]:
                rejections.append(f"operation_kind_mismatch:{cid}:{oid}:{decl_op}!={span['op_name']}")
                continue
            tup = _canonical_joint_tuple(ack, decl_op)
            if expected_all_tuples[tup] == 0:
                rejections.append(f"joint_relation_mismatch:{cid}:{oid}:{decl_op}")
                continue
            if decl_op in FILE_MUTATING_OPS:
                declared_file_tuples[tup] += 1

        exp_cnt = sum(expected_file_tuples.values())
        decl_cnt = sum(declared_file_tuples.values())
        if declared_file_tuples != expected_file_tuples:
            if decl_cnt < exp_cnt:
                rejections.append(f"dropped_historical_effect:expected={exp_cnt}:observed={decl_cnt}")
            else:
                rejections.append(f"joint_relation_mismatch:expected_effects={exp_cnt}:declared_effects={decl_cnt}")

        if independent_client_log.get("workload_boundary_complete") is True:
            workload_boundary_complete = not cap_exceeded_dnr
        else:
            boundary_incomplete_dnr = True
            rejections.append("workload_boundary_incomplete")
    else:
        # Strict fallback without `independent_client_log`: client-scoped span join, future-cut
        # rejection, duplicate rejection, operation kind match, per-span block-effect verification,
        # and full accounting of observed file-mutating spans!
        seen_ack_keys = set()
        for ack in acknowledged_ops:
            ack_mg = ack.get("mount_gen")
            if not _is_strict_int(ack_mg):
                rejections.append("boolean_or_invalid_integer_argument")
                continue
            if ack_mg != declared_mount_gen:
                rejections.append("mount_generation_mismatch")
                continue
            dig, ln = _ack_content_digest_and_len(ack)
            if ln < 0:
                rejections.append("boolean_or_invalid_integer_argument")
                continue
            cid = str(ack.get("client_id", ""))
            oid = str(ack.get("op_id", ""))
            key = (ack_mg, cid, oid)
            if key in seen_ack_keys:
                rejections.append(f"duplicate_acknowledged_operation:{cid}:{oid}")
                continue
            seen_ack_keys.add(key)
            if key in future_spans:
                rejections.append(
                    f"future_operation_at_earlier_cut:{cid}:{oid}:first_seq={future_spans[key]['first_seq']}:cut={cut_index}"
                )
                continue
            span = observed_spans.get(key)
            if span is None:
                any_client_had_op = any(k[2] == oid for k in observed_spans) or any(k[2] == oid for k in future_spans)
                if any_client_had_op:
                    rejections.append(f"client_operation_unobserved:{cid}:{oid}")
                else:
                    rejections.append(f"operation_id_unobserved:{oid}")
                continue
            decl_op_opt = ack.get("op_name")
            if decl_op_opt is not None:
                if str(decl_op_opt) != span["op_name"]:
                    rejections.append(f"operation_kind_mismatch:{cid}:{oid}:{decl_op_opt}!={span['op_name']}")
            elif ack.get("expected_hex") is not None and span["op_name"] in {"mkdir", "fsync", "rm", "rmdir"}:
                rejections.append(f"operation_kind_mismatch:{cid}:{oid}:file_write!={span['op_name']}")
            if ack.get("dst_path") is not None and span["op_name"] != "mv":
                rejections.append(f"operation_kind_mismatch:{cid}:{oid}:mv!={span['op_name']}")
            # Verify per-span block-level effect right after the span's durable flush!
            if (
                declared_engine != "ffsd-model-frnkext4"
                and profile == "honest"
                and ack.get("sync_acknowledged")
                and isinstance(ack.get("expected_hex"), str)
                and _is_strict_int(cut_index)
                and cut_index <= total_events
            ):
                fc = next(
                    (
                        e["seq"]
                        for e in trace_events[:effective_cut]
                        if e.get("seq", 0) >= span["last_seq"]
                        and e.get("kind") == "flush"
                        and e.get("flushed_durably") is True
                    ),
                    None,
                )
                if fc is not None:
                    try:
                        sb = materialize_durable_cut_from_trace(base_bytes, trace_events, fc, verify_block_digests=False)
                        sp_parsed = parse_ext4_readonly(sb)
                        sp_files = sp_parsed.get("files_hex", {})
                        dst_p = ack.get("dst_path")
                        src_p = ack.get("path")
                        if isinstance(dst_p, str) and dst_p:
                            span_ok = (dst_p == src_p or src_p not in sp_files) and (sp_files.get(dst_p) == ack.get("expected_hex"))
                        else:
                            span_ok = sp_files.get(src_p) == ack.get("expected_hex")
                        if not span_ok:
                            rejections.append(
                                f"joint_relation_mismatch:span_block_effect:{cid}:{oid}:{dst_p or src_p}"
                            )
                    except Exception:  # noqa: BLE001
                        rejections.append(f"joint_relation_mismatch:span_replay:{cid}:{oid}")

        observed_file_spans = 0
        for span_key, span in sorted(observed_spans.items()):
            if span["op_name"] == "fsync":
                historical_fsync_count += 1
            if span["op_name"] in FILE_MUTATING_OPS:
                observed_file_spans += 1
                if span_key not in seen_ack_keys:
                    rejections.append(f"unaccounted_observed_effect:{span_key[1]}:{span_key[2]}:{span['op_name']}")
        if observed_file_spans > 0 and len(acknowledged_ops) == 0:
            rejections.append(f"dropped_historical_effect:expected={observed_file_spans}:observed=0")
        verified_sync_ack_count = 0
        for ack in acknowledged_ops:
            if not ack.get("sync_acknowledged"):
                continue
            ack_mg = ack.get("mount_gen")
            cid = str(ack.get("client_id", ""))
            oid = str(ack.get("op_id", ""))
            span = observed_spans.get((ack_mg, cid, oid)) if _is_strict_int(ack_mg) else None
            resolved_op = ack.get("op_name") or (span["op_name"] if span is not None else None)
            needs_expected_content = resolved_op in ("write", "append", "mv") or ack.get("dst_path") is not None
            if needs_expected_content and not isinstance(ack.get("expected_hex"), str):
                unchecked_evidence_dnr = True
                rejections.append(
                    f"unchecked_operation_evidence:{cid}:{oid}:{resolved_op or 'unspecified'}"
                )
            else:
                verified_sync_ack_count += 1
        if observed_file_spans > 0 and verified_sync_ack_count == 0 and len(acknowledged_ops) > 0:
            unchecked_evidence_dnr = True
            rejections.append("unchecked_operation_evidence:no_verified_sync_acks")

    # 6. Exhaustive cut coverage check against ACTUAL observed stream length N (never hardcoded 65!)
    #    requiring per-cut image digest and independent reader result (`fos-3uj6m.1`).
    #    Bare `executed_cuts` index ranges without per-cut evidence are refused (`unproven_cut_claim`).
    cuts_complete = False
    cut_reader_missing_dnr = False
    if total_events > 0:
        if executed_cut_evidence is None:
            if executed_cuts is not None and len(executed_cuts) > 0:
                rejections.append(f"unproven_cut_claim:claimed={len(executed_cuts)}:evidenced=0")
        else:
            if executed_cuts is not None and len(executed_cuts) != len(executed_cut_evidence):
                rejections.append(
                    f"unproven_cut_claim:claimed={len(executed_cuts)}:evidenced={len(executed_cut_evidence)}"
                )
            seen: set[int] = set()
            dupes: list[Any] = []
            all_ev_ok = True
            stream_key_cuts = sha256_bytes(
                json.dumps({"header": trace_header, "events": trace_events}, sort_keys=True, allow_nan=False).encode("utf-8")
            )
            all_cuts_key = (base_sha256, stream_key_cuts)
            if all_cuts_key in _ALL_CUT_SHAS_CACHE:
                exp_cut_shas = _ALL_CUT_SHAS_CACHE[all_cuts_key]
            else:
                try:
                    exp_cut_shas = _durable_cut_sha256_all(base_bytes, trace_events)
                except Exception:  # noqa: BLE001
                    exp_cut_shas = None
                if len(_ALL_CUT_SHAS_CACHE) >= 256:
                    _ALL_CUT_SHAS_CACHE.clear()
                _ALL_CUT_SHAS_CACHE[all_cuts_key] = exp_cut_shas
            for ev in executed_cut_evidence:
                if not isinstance(ev, dict):
                    all_ev_ok = False
                    rejections.append("malformed_cut_evidence")
                    continue
                c = ev.get("cut_index")
                if not _is_strict_int(c) or c < 1 or c > total_events or c in seen:
                    dupes.append(c)
                    all_ev_ok = False
                    continue
                seen.add(c)
                if ev.get("reader_kind") not in INDEPENDENT_READER_KINDS:
                    all_ev_ok = False
                    rejections.append("producer_decoder_not_independent")
                    continue
                if ev.get("status") == "did_not_run":
                    all_ev_ok = False
                    cut_reader_missing_dnr = True
                    rejections.append("missing_independent_reader")
                    continue
                if ev.get("status") != "passed" or ev.get("structural_valid") is not True:
                    all_ev_ok = False
                    rejections.append("reader_structural_failure")
                    continue
                if exp_cut_shas is None:
                    all_ev_ok = False
                    rejections.append("durable_prefix_mismatch")
                    continue
                if ev.get("image_sha256") != exp_cut_shas[c - 1]:
                    all_ev_ok = False
                    rejections.append("reader_image_digest_mismatch")
            missing = [c for c in range(1, total_events + 1) if c not in seen]
            if missing or dupes:
                rejections.append(
                    f"missing_or_duplicate_cut:missing={missing}:duplicate={dupes}"
                )
            elif all_ev_ok and (
                executed_cuts is None or len(executed_cuts) == len(executed_cut_evidence)
            ):
                cuts_complete = True

    # 7. Persistence profile, sync debt, and failure-domain replica audit.
    cut_sync_debt = (
        trace_events[cut_index - 1].get("sync_debt", 0)
        if _is_strict_int(cut_index) and 0 < cut_index <= total_events
        else 0
    )
    if not _is_strict_int(cut_sync_debt):
        rejections.append("boolean_or_invalid_integer_argument")
        cut_sync_debt = 1

    replica_covered = False
    if replica is not None:
        if not isinstance(replica, dict):
            rejections.append("invalid_replica_evidence")
        else:
            rep_dev = replica.get("device_id")
            if not isinstance(rep_dev, str) or not rep_dev.strip():
                rejections.append("invalid_replica_evidence")
            elif rep_dev == device_id:
                rejections.append("same_domain_replica_forbidden")
            elif (
                profile == "dishonest-drop-flush"
                and replica.get("structural_valid") is True
                and isinstance(replica.get("files_hex"), dict)
            ):
                r_files = replica["files_hex"]
                if use_projected_namespace:
                    replica_covered = (not unchecked_evidence_dnr) and (r_files == expected_namespace)
                else:
                    sync_acks = [ack for ack in acknowledged_ops if ack.get("sync_acknowledged")]
                    if sync_acks and not unchecked_evidence_dnr:
                        all_rep_ok = True
                        for ack in sync_acks:
                            exp_hex = ack.get("expected_hex")
                            dst_path = ack.get("dst_path")
                            src_path = ack.get("path")
                            if isinstance(exp_hex, str) and isinstance(dst_path, str) and dst_path:
                                ok_r = (dst_path == src_path or src_path not in r_files) and r_files.get(dst_path) == exp_hex
                            elif isinstance(exp_hex, str):
                                ok_r = r_files.get(src_path) == exp_hex
                            elif dst_path is not None:
                                ok_r = False
                            else:
                                ok_r = src_path not in r_files
                            if not ok_r:
                                all_rep_ok = False
                                break
                        replica_covered = all_rep_ok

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
    elif not isinstance(reader_obs, dict):
        rejections.append("reader_structural_failure")
    else:
        rk = reader_obs.get("reader_kind")
        if rk not in INDEPENDENT_READER_KINDS:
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
            ext_e2_top = reader_obs.get("external_e2fsprogs")
            if isinstance(ext_e2_top, dict) and ext_e2_top.get("status") == "failed":
                rejections.append("external_e2fsprogs_failed")
            if reader_obs.get("status") != "passed" or reader_obs.get("structural_valid") is not True:
                rejections.append("reader_structural_failure")
            else:
                got_files = reader_obs.get("files_hex")
                if not isinstance(got_files, dict):
                    rejections.append("reader_structural_failure")
                elif use_projected_namespace:
                    ns_ok = True
                    for path, exp_hex in sorted(expected_namespace.items()):
                        if got_files.get(path) != exp_hex and not replica_covered:
                            ns_ok = False
                            rejections.append(f"lost_acknowledged_write:projected:{path}")
                    for obs_path in sorted(got_files.keys()):
                        if obs_path not in expected_namespace and not replica_covered:
                            ns_ok = False
                            rejections.append(f"lost_acknowledged_write:unexpected_visible:{obs_path}")
                    if ns_ok and not unchecked_evidence_dnr:
                        reader_indep_ok = True
                        ext_e2 = reader_obs.get("external_e2fsprogs")
                        external_e2_ok = (
                            rk == "external_e2fsprogs"
                            and isinstance(ext_e2, dict)
                            and ext_e2.get("status") == "passed"
                        )
                else:
                    all_present = True
                    for ack in acknowledged_ops:
                        if not ack.get("sync_acknowledged"):
                            continue
                        exp_hex = ack.get("expected_hex")
                        dst_path = ack.get("dst_path")
                        src_path = ack.get("path")
                        if isinstance(exp_hex, str) and isinstance(dst_path, str) and dst_path:
                            matched = (dst_path == src_path or src_path not in got_files) and got_files.get(dst_path) == exp_hex
                        elif isinstance(exp_hex, str):
                            matched = got_files.get(src_path) == exp_hex
                        elif dst_path is not None:
                            matched = False
                        else:
                            matched = src_path not in got_files
                        if not matched and not replica_covered:
                            all_present = False
                            if isinstance(exp_hex, str) or dst_path is None:
                                rejections.append(
                                    f"lost_acknowledged_write:{ack['op_id']}:{dst_path or src_path}"
                                )
                    if all_present and not unchecked_evidence_dnr:
                        reader_indep_ok = True
                        ext_e2 = reader_obs.get("external_e2fsprogs")
                        external_e2_ok = (
                            rk == "external_e2fsprogs"
                            and isinstance(ext_e2, dict)
                            and ext_e2.get("status") == "passed"
                        )

    # 9. Subject & embedding ceilings + workload-boundary discipline!
    model_only = declared_engine == "ffsd-model-frnkext4"
    if model_only:
        rejections.append("model_only_subject_cannot_grant_real_credit")
    can_qualify_g1 = declared_engine == "ffs-core-ext4" and declared_embedding == "Native"

    def _is_soft(r: str) -> bool:
        return (
            r in {
                "hosted_server_alone_cannot_qualify_g1_root",
                "missing_independent_reader",
                "zero_observed_events",
                "workload_boundary_incomplete",
                "unchecked_operation_evidence",
            }
            or r.startswith("resource_cap_exceeded:")
            or r.startswith("unchecked_operation_evidence:")
        )

    has_hard_violation = any(not _is_soft(r) for r in rejections)

    hosted_served_credit = (
        (not model_only) and (not has_hard_violation) and (not unchecked_evidence_dnr) and total_events > 0
    )
    indep_credit = hosted_served_credit and reader_indep_ok and (not reader_missing_dnr)
    all_calls_proven = (
        indep_credit
        and workload_boundary_complete
        and (not boundary_incomplete_dnr)
        and (not cap_exceeded_dnr)
    )
    served_campaign_credit = (
        indep_credit
        and cuts_complete
        and (not boundary_incomplete_dnr)
        and (not cap_exceeded_dnr)
    )
    g1_root_qualified = can_qualify_g1 and served_campaign_credit and external_e2_ok

    if not can_qualify_g1 and not model_only:
        rejections.append("hosted_server_alone_cannot_qualify_g1_root")

    if has_hard_violation:
        status = "failed"
    elif (
        total_events == 0
        or reader_missing_dnr
        or cut_reader_missing_dnr
        or boundary_incomplete_dnr
        or cap_exceeded_dnr
        or unchecked_evidence_dnr
    ):
        status = "did_not_run"
    else:
        status = "passed"

    hist_eff_count = (
        sum(1 for e in historical_ledger if e["op_name"] in FILE_MUTATING_OPS)
        if use_projected_namespace
        else sum(1 for sp in observed_spans.values() if sp["op_name"] in FILE_MUTATING_OPS)
    )
    vis_count = (
        len(expected_namespace)
        if use_projected_namespace
        else len((reader_obs or {}).get("files_hex", {}))
    )

    return {
        "status": status,
        "model_only_subject": model_only,
        "hosted_served_recovery_credit": hosted_served_credit,
        "independent_recovery_credit": indep_credit,
        "external_e2fsprogs_credit": indep_credit and external_e2_ok,
        "served_campaign_credit": served_campaign_credit,
        "all_calls_proven": all_calls_proven,
        "workload_boundary_complete": workload_boundary_complete,
        "g1_root_qualified": g1_root_qualified,
        "observed_event_count": total_events,
        "historical_effect_count": hist_eff_count,
        "historical_fsync_count": historical_fsync_count,
        "projected_visible_file_count": vis_count,
        "cut_index": cut_index,
        "base_sha256": base_sha256,
        "cut_sha256": cut_sha256,
        "computed_receipt_digest": computed_receipt,
        "computed_receipt_v2_digest": computed_receipt_v2,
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


def _stop_observed_server(proc: subprocess.Popen[str]) -> None:
    try:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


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
    if proc.stdout is None:
        _stop_observed_server(proc)
        raise RuntimeError("ffsd serve started without stdout pipe")
    try:
        readable, _, _ = select.select([proc.stdout], [], [], 30.0)
        if not readable:
            raise TimeoutError("ffsd serve timed out waiting for ready line")
        line = proc.stdout.readline().strip()
        if not line:
            rc = proc.wait(timeout=10)
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"ffsd serve exited early (rc={rc}): {err}")
        ready = _loads_strict(line)
        if not isinstance(ready, dict) or ready.get("status") != "ready" or ready.get("owner_pid") != proc.pid:
            raise RuntimeError(f"unexpected ready line or PID mismatch: {ready} vs {proc.pid}")
        return proc, ready
    except Exception:
        _stop_observed_server(proc)
        raise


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
    if text.startswith("{"):
        parsed = _loads_strict(text)
        payload = parsed if isinstance(parsed, dict) else {"ok": False, "stdout": text}
    else:
        payload = {"ok": False, "stdout": text}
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
    model_rep = _loads_strict(sto05_res.stdout.decode("utf-8"))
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
        _require(rc == 0 and r["ok"], repr(r))
        rc, r = _client_op(
            binary,
            sock1,
            ["write", "/etc/hello.txt", "--stdin"],
            mount_gen=1,
            op_id="op-wr-hello",
            stdin_bytes=hello_bytes,
        )
        _require(rc == 0 and r["ok"], repr(r))
        rc, r = _client_op(
            binary,
            sock1,
            ["write", "/etc/second.txt", "--stdin"],
            mount_gen=1,
            op_id="op-wr-second",
            stdin_bytes=second_bytes,
        )
        _require(rc == 0 and r["ok"], repr(r))
        rc, r = _client_op(
            binary, sock1, ["mv", "/etc/second.txt", "/etc/moved.txt"], mount_gen=1, op_id="op-mv-second"
        )
        _require(rc == 0 and r["ok"], repr(r))
        rc, r = _client_op(binary, sock1, ["fsync"], mount_gen=1, op_id="op-fsync-1")
        _require(rc == 0 and r["ok"], repr(r))
        rc, tsum = _client_op(binary, sock1, ["trace-summary"], mount_gen=1)
        _require(rc == 0 and tsum["ok"] and tsum["sync_debt"] == 0, repr(tsum))
        rc, sd = _client_op(binary, sock1, ["shutdown"], client="admin", mount_gen=1)
        _require(rc == 0 and sd["ok"], repr(sd))
        srv1_rc = srv1.wait(timeout=10)
        _require(srv1_rc == 0, f"srv1 exit={srv1_rc}")
    finally:
        _stop_observed_server(srv1)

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
    cut_evidences_executed: list[dict[str, Any]] = []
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
        cut_evidences_executed.append(
            {
                "cut_index": cut_k,
                "image_sha256": sha256_bytes(c_bytes),
                "reader_kind": "cross_process_spec_observer",
                "reader_tool": Path(__file__).name,
                "status": "passed",
                "structural_valid": True,
            }
        )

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

    served_calls = [
        {
            "op_id": "op-mk-etc",
            "client_id": "distinct-client",
            "mount_gen": 1,
            "op_name": "mkdir",
            "path": "/etc",
            "byte_len": 0,
            "flags": "parents=true",
            "outcome": "applied",
            "sync_acknowledged": True,
        },
        {
            "op_id": "op-wr-hello",
            "client_id": "distinct-client",
            "mount_gen": 1,
            "op_name": "write",
            "path": "/etc/hello.txt",
            "expected_hex": hello_bytes.hex(),
            "byte_len": len(hello_bytes),
            "outcome": "applied",
            "sync_acknowledged": True,
        },
        {
            "op_id": "op-wr-second",
            "client_id": "distinct-client",
            "mount_gen": 1,
            "op_name": "write",
            "path": "/etc/second.txt",
            "expected_hex": second_bytes.hex(),
            "byte_len": len(second_bytes),
            "outcome": "applied",
            "sync_acknowledged": True,
        },
        {
            "op_id": "op-mv-second",
            "client_id": "distinct-client",
            "mount_gen": 1,
            "op_name": "mv",
            "path": "/etc/second.txt",
            "dst_path": "/etc/moved.txt",
            "byte_len": 0,
            "outcome": "applied",
            "sync_acknowledged": True,
        },
        {
            "op_id": "op-fsync-1",
            "client_id": "distinct-client",
            "mount_gen": 1,
            "op_name": "fsync",
            "path": "",
            "byte_len": 0,
            "outcome": "applied",
            "sync_acknowledged": True,
        },
    ]
    served_client_log = {
        "source_revision": source_revision,
        "run_id": "run-twofile-clean",
        "serving_instance_id": f"inst-twofile-{ready1['owner_pid']}",
        "device_id": "hosted-primary-dev0",
        "mount_gen": 1,
        "owner_pid": ready1["owner_pid"],
        "workload_boundary_complete": True,
        "enforce_bounded_caps": True,
        "calls": served_calls,
    }
    served_acks = [served_calls[1], served_calls[2], served_calls[3]]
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
        declared_serving_instance_id=served_client_log["serving_instance_id"],
        declared_run_id=served_client_log["run_id"],
        base_bytes=base_bytes,
        cut_bytes=final_cut_bytes,
        trace_header=trace_header,
        trace_events=trace_events,
        cut_index=total_events,
        executed_cuts=None,
        executed_cut_evidence=cut_evidences_executed,
        acknowledged_ops=served_acks,
        independent_client_log=served_client_log,
        reader_obs=final_obs,
    )
    served_verdict = evaluate_bound_evidence(**base_kwargs)
    if (
        served_verdict["status"] != "passed"
        or served_verdict["hosted_served_recovery_credit"] is not True
        or served_verdict["independent_recovery_credit"] is not True
        or served_verdict["served_campaign_credit"] is not True
        or served_verdict["all_calls_proven"] is not True
        or served_verdict["historical_effect_count"] != 3
        or served_verdict["historical_fsync_count"] != 1
        or served_verdict["projected_visible_file_count"] != 2
        or served_verdict["g1_root_qualified"] is not False
    ):
        raise RuntimeError(f"clean served ext4 verdict wrong: {served_verdict}")
    # Verify fixed V2 receipt passes clean check!
    v2_clean = evaluate_bound_evidence(
        **{**base_kwargs, "asserted_receipt_digest": served_verdict["computed_receipt_v2_digest"]}
    )
    _require(v2_clean["status"] == "passed" and v2_clean["served_campaign_credit"] is True, repr(v2_clean))
    transitions.append(
        {
            "step": "served_ext4_exhaustive_cuts_and_cross_process_ro",
            "observed_cuts": total_events,
            "historical_effects": served_verdict["historical_effect_count"],
            "historical_fsyncs": served_verdict["historical_fsync_count"],
            "visible_files": served_verdict["projected_visible_file_count"],
            "external_e2fsprogs_status": final_obs["external_e2fsprogs"]["status"],
            "g1_root_qualified": served_verdict["g1_root_qualified"],
        }
    )

    # 3. Negative controls for EVERY join/swap/cut/reader/receipt/two-view rule!
    neg_results: dict[str, str] = {}

    # 3.0 Five peer-review acknowledgement mutations on the clean two-file trace with fixed receipt
    #     (`fos-0268x` Notes & `fos-vptb5` AC #4), recording old (3b95a3e) vs new outcomes!
    legacy_two_acks = [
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
    five_ack_mutations: list[tuple[str, list[dict[str, Any]], list[dict[str, Any]]]] = [
        (
            "ack_mut_foreign_client_on_write",
            [{**served_acks[0], "client_id": "other-client"}, served_acks[1], served_acks[2]],
            [{**legacy_two_acks[0], "client_id": "other-client"}, legacy_two_acks[1]],
        ),
        (
            "ack_mut_mkdir_id_substituted_for_write",
            [{**served_acks[0], "op_id": "op-mk-etc"}, served_acks[1], served_acks[2]],
            [{**legacy_two_acks[0], "op_id": "op-mk-etc"}, legacy_two_acks[1]],
        ),
        (
            "ack_mut_write_and_rename_ids_swapped",
            [
                {**served_acks[0], "op_id": "op-mv-second"},
                served_acks[1],
                {**served_acks[2], "op_id": "op-wr-hello"},
            ],
            [
                {**legacy_two_acks[0], "op_id": "op-mv-second"},
                {**legacy_two_acks[1], "op_id": "op-wr-hello"},
            ],
        ),
        ("ack_mut_empty_acknowledgements", [], []),
        (
            "ack_mut_duplicate_first_acknowledgement",
            [served_acks[0], served_acks[0]],
            [legacy_two_acks[0], legacy_two_acks[0]],
        ),
    ]
    for m_name, m_acks, m_legacy_acks in five_ack_mutations:
        old_d = evaluate_bound_evidence_legacy_3b95a3e(
            declared_mount_gen=1,
            trace_events=trace_events,
            acknowledged_ops=m_legacy_acks,
            reader_obs=final_obs,
        )
        new_with_rcpt = evaluate_bound_evidence(
            **{
                **base_kwargs,
                "acknowledged_ops": m_acks,
                "asserted_receipt_digest": served_verdict["computed_receipt_v2_digest"],
            }
        )
        new_nolog = evaluate_bound_evidence(
            **{
                **base_kwargs,
                "acknowledged_ops": m_legacy_acks,
                "independent_client_log": None,
                "asserted_receipt_digest": None,
            }
        )
        _require(
            new_with_rcpt["status"] == "failed" and new_with_rcpt["served_campaign_credit"] is False,
            repr((m_name, new_with_rcpt)),
        )
        _require(
            new_nolog["status"] == "failed" and new_nolog["served_campaign_credit"] is False,
            repr((m_name, new_nolog)),
        )
        neg_results[m_name] = str(new_with_rcpt["first_mismatch"])
        deltas.append(
            {
                "case": m_name,
                "old_3b95a3e_admitted": old_d["admitted"],
                "new_status": new_with_rcpt["status"],
                "new_nolog_status": new_nolog["status"],
                "first_mismatch": new_with_rcpt["first_mismatch"],
                "changed_admission": old_d["admitted"] is True,
            }
        )

    # 3.0b Stale base digest, mismatched embedding, incomplete workload boundary, reused PID & cross-run!
    bad_base_hdr = {**trace_header, "base_image_digest": blake3_hex(b"\x00" * len(base_bytes))}
    v_stale_base = evaluate_bound_evidence(**{**base_kwargs, "trace_header": bad_base_hdr})
    _require(
        v_stale_base["status"] == "failed" and "base_image_lineage_mismatch" in v_stale_base["rejections"],
        repr(v_stale_base),
    )
    neg_results["stale_base_digest"] = str(v_stale_base["first_mismatch"])

    v_bad_emb = evaluate_bound_evidence(**{**base_kwargs, "declared_embedding": "Native"})
    _require(v_bad_emb["status"] == "failed" and "embedding_mismatch" in v_bad_emb["rejections"], repr(v_bad_emb))
    neg_results["mismatched_embedding"] = str(v_bad_emb["first_mismatch"])

    v_reused_pid = evaluate_bound_evidence(
        **{**base_kwargs, "declared_serving_instance_id": "other-instance-same-pid"}
    )
    _require(
        v_reused_pid["status"] == "failed" and "serving_instance_mismatch" in v_reused_pid["rejections"],
        repr(v_reused_pid),
    )
    neg_results["reused_pid_different_instance"] = str(v_reused_pid["first_mismatch"])

    v_cross_run = evaluate_bound_evidence(**{**base_kwargs, "declared_run_id": "foreign-run-id"})
    _require(
        v_cross_run["status"] == "failed" and "cross_run_join_mismatch" in v_cross_run["rejections"],
        repr(v_cross_run),
    )
    neg_results["cross_run_join"] = str(v_cross_run["first_mismatch"])

    inc_log = {**served_client_log, "workload_boundary_complete": False}
    v_inc_bound = evaluate_bound_evidence(**{**base_kwargs, "independent_client_log": inc_log})
    _require(
        v_inc_bound["status"] == "did_not_run"
        and v_inc_bound["hosted_served_recovery_credit"] is True
        and v_inc_bound["all_calls_proven"] is False
        and v_inc_bound["served_campaign_credit"] is False,
        repr(v_inc_bound),
    )
    neg_results["incomplete_workload_boundary_withheld"] = str(v_inc_bound["first_mismatch"])

    v_inc_plus_contradiction = evaluate_bound_evidence(
        **{
            **base_kwargs,
            "independent_client_log": inc_log,
            "acknowledged_ops": [{**served_acks[0], "client_id": "other-client"}, served_acks[1], served_acks[2]],
        }
    )
    _require(v_inc_plus_contradiction["status"] == "failed", repr(v_inc_plus_contradiction))
    neg_results["contradiction_survives_incomplete_boundary"] = str(v_inc_plus_contradiction["first_mismatch"])

    # 3a. Same-size image swap: FRNKEXT4 substituted for served ext4!
    v_swap = evaluate_bound_evidence(**{**base_kwargs, "cut_bytes": model_bytes})
    _require(
        v_swap["status"] == "failed" and "block_boundary_format_mismatch" in v_swap["rejections"],
        repr(v_swap),
    )
    neg_results["same_size_frnkext4_swap"] = v_swap["first_mismatch"]

    # 3b. Tampered receipt alone on the swapped image CANNOT flip it to eligible!
    v_receipt = evaluate_bound_evidence(
        **{
            **base_kwargs,
            "cut_bytes": model_bytes,
            "asserted_receipt_digest": served_verdict["computed_receipt_digest"],
        }
    )
    _require(
        v_receipt["status"] == "failed"
        and "tampered_receipt_digest" in v_receipt["rejections"]
        and "block_boundary_format_mismatch" in v_receipt["rejections"],
        repr(v_receipt),
    )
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
    _require(
        v_splice["status"] == "failed" and "durable_prefix_mismatch" in v_splice["rejections"],
        repr(v_splice),
    )
    neg_results["spliced_trace"] = v_splice["first_mismatch"]

    # 3d. Different mount generation!
    v_mgen = evaluate_bound_evidence(**{**base_kwargs, "declared_mount_gen": 2})
    _require(
        v_mgen["status"] == "failed" and "mount_generation_mismatch" in v_mgen["rejections"],
        repr(v_mgen),
    )
    neg_results["different_mount_gen"] = v_mgen["first_mismatch"]

    # 3e. Equal user bytes, different durable prefix (fresh 128-block ext4 with DIFFERENT volume label)!
    alt_img = root / "alt-equal-user-bytes-128.ext4"
    _require(_run_ffsd(binary, ["ext4-format", "--image", str(alt_img), "--blocks", "128", "--label", "DIFFPFX"]).returncode == 0, "alt ext4-format failed")
    _require(_run_ffsd(binary, ["ext4-mkdir", "--image", str(alt_img), "-p", "/etc"]).returncode == 0, "alt ext4-mkdir failed")
    _require(_run_ffsd(binary, ["ext4-write", "--image", str(alt_img), "/etc/hello.txt", "--stdin"], stdin_bytes=hello_bytes).returncode == 0, "alt write hello failed")
    _require(_run_ffsd(binary, ["ext4-write", "--image", str(alt_img), "/etc/moved.txt", "--stdin"], stdin_bytes=second_bytes).returncode == 0, "alt write moved failed")
    alt_bytes = alt_img.read_bytes()
    alt_obs = observe_image_cross_process(alt_img, source_revision)
    _require(alt_obs["files_hex"] == final_obs["files_hex"], "must have identical user bytes!")
    _require(sha256_bytes(alt_bytes) != sha256_bytes(final_cut_bytes), "must differ in durable prefix!")
    v_alt = evaluate_bound_evidence(**{**base_kwargs, "cut_bytes": alt_bytes, "reader_obs": alt_obs})
    _require(
        v_alt["status"] == "failed" and "durable_prefix_mismatch" in v_alt["rejections"],
        repr(v_alt),
    )
    neg_results["equal_user_bytes_different_durable_prefix"] = v_alt["first_mismatch"]

    # 3f. Omitted cut compensated by a duplicate cut index (same len == N) + unproven bare-range
    #     claims (`fos-3uj6m.1`)!
    v_unproven_range = evaluate_bound_evidence(
        **{
            **base_kwargs,
            "executed_cuts": list(range(1, total_events + 1)),
            "executed_cut_evidence": None,
        }
    )
    _require(
        v_unproven_range["status"] == "failed"
        and v_unproven_range["served_campaign_credit"] is False
        and any(r.startswith("unproven_cut_claim:") for r in v_unproven_range["rejections"]),
        repr(v_unproven_range),
    )
    neg_results["unproven_bare_cut_range_refused"] = v_unproven_range["first_mismatch"]

    v_single_ev = evaluate_bound_evidence(
        **{
            **base_kwargs,
            "executed_cuts": list(range(1, total_events + 1)),
            "executed_cut_evidence": [cut_evidences_executed[-1]],
        }
    )
    _require(
        v_single_ev["status"] == "failed"
        and v_single_ev["served_campaign_credit"] is False
        and any(r.startswith("unproven_cut_claim:") for r in v_single_ev["rejections"]),
        repr(v_single_ev),
    )
    neg_results["single_cut_claiming_full_range_refused"] = v_single_ev["first_mismatch"]

    forged_ev = [dict(e) for e in cut_evidences_executed]
    forged_ev[0]["image_sha256"] = "sha256:" + ("0" * 64)
    v_forged_ev = evaluate_bound_evidence(**{**base_kwargs, "executed_cut_evidence": forged_ev})
    _require(
        v_forged_ev["status"] == "failed"
        and v_forged_ev["served_campaign_credit"] is False
        and "reader_image_digest_mismatch" in v_forged_ev["rejections"],
        repr(v_forged_ev),
    )
    neg_results["forged_per_cut_digest_refused"] = v_forged_ev["first_mismatch"]

    dup_cuts = list(cut_evidences_executed)
    dup_cuts[1] = dict(dup_cuts[0])
    v_dup = evaluate_bound_evidence(**{**base_kwargs, "executed_cut_evidence": dup_cuts})
    _require(
        v_dup["status"] == "failed"
        and v_dup["served_campaign_credit"] is False
        and any(r.startswith("missing_or_duplicate_cut:") for r in v_dup["rejections"]),
        repr(v_dup),
    )
    neg_results["omitted_cut_compensated_by_duplicate"] = v_dup["first_mismatch"]

    # 3g. Copy of producer decoder passed as independent reader -> rejected!
    prod_obs = {**final_obs, "reader_kind": "producer_decoder", "reader_tool": "ffsd-ext4-check"}
    v_prod = evaluate_bound_evidence(**{**base_kwargs, "reader_obs": prod_obs})
    _require(
        v_prod["status"] == "failed"
        and v_prod["independent_recovery_credit"] is False
        and "producer_decoder_not_independent" in v_prod["rejections"],
        repr(v_prod),
    )
    neg_results["producer_decoder_not_independent"] = v_prod["first_mismatch"]

    # 3h. Missing independent reader -> `did_not_run`, denies independent credit WITHOUT erasing hosted check!
    dnr_obs = {**final_obs, "reader_kind": "external_e2fsprogs", "status": "did_not_run"}
    v_dnr = evaluate_bound_evidence(**{**base_kwargs, "reader_obs": dnr_obs})
    _require(
        v_dnr["status"] == "did_not_run"
        and v_dnr["hosted_served_recovery_credit"] is True
        and v_dnr["independent_recovery_credit"] is False,
        repr(v_dnr),
    )
    neg_results["missing_independent_reader"] = v_dnr["first_mismatch"]

    # 3i. Zero observed events -> `did_not_run`, denies all credit!
    v_zero = evaluate_bound_evidence(
        **{
            **base_kwargs,
            "trace_events": [],
            "cut_index": 0,
            "executed_cuts": None,
            "executed_cut_evidence": [],
            "acknowledged_ops": [],
            "independent_client_log": None,
        }
    )
    _require(
        v_zero["status"] == "did_not_run"
        and v_zero["hosted_served_recovery_credit"] is False
        and "zero_observed_events" in v_zero["rejections"],
        repr(v_zero),
    )
    neg_results["zero_observed_events"] = v_zero["first_mismatch"]

    # 4. Seeded live persistence-profile faults: lost acknowledged write, skipped flush,
    #    same-domain replica refusal vs independent-domain replica survival!
    crit_bytes = b"CRITICAL-COMMIT-BYTES\n"

    # 4a. Dishonest drop-flush primary (`dom-primary`) + honest independent replica (`dom-replica-2`)!
    dishonest_img = root / "dishonest-primary.ext4"
    repl_img = root / "independent-replica.ext4"
    _require(_run_ffsd(binary, ["ext4-format", "--image", str(dishonest_img), "--blocks", "128", "--label", "DPRIM"]).returncode == 0, "dishonest format failed")
    _require(_run_ffsd(binary, ["ext4-format", "--image", str(repl_img), "--blocks", "128", "--label", "IREPL"]).returncode == 0, "replica format failed")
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
    r_srv: subprocess.Popen[str] | None = None
    try:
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
        rc, r1 = _client_op(
            binary, d_sock, ["write", "/crit.txt", "--stdin"], mount_gen=3, op_id="op-crit", stdin_bytes=crit_bytes
        )
        _require(rc == 0 and r1["ok"], repr(r1))
        rc, r2 = _client_op(
            binary, r_sock, ["write", "/crit.txt", "--stdin"], mount_gen=3, op_id="op-crit", stdin_bytes=crit_bytes
        )
        _require(rc == 0 and r2["ok"], repr(r2))
        _client_op(binary, d_sock, ["shutdown"], client="admin", mount_gen=3)
        _client_op(binary, r_sock, ["shutdown"], client="admin", mount_gen=3)
        d_rc = d_srv.wait(timeout=10)
        r_rc = r_srv.wait(timeout=10)
        _require(d_rc == 0 and r_rc == 0, f"server exit codes d={d_rc} r={r_rc}")
    finally:
        _stop_observed_server(d_srv)
        if r_srv is not None:
            _stop_observed_server(r_srv)

    d_hdr, d_evs = load_trace_jsonl(d_trace)
    d_cut_bytes = dishonest_img.read_bytes()
    d_obs = observe_image_cross_process(dishonest_img, source_revision)
    r_obs = observe_image_cross_process(repl_img, source_revision)
    _require("/crit.txt" not in d_obs["files_hex"], "dishonest primary should have lost /crit.txt on disk!")
    _require(r_obs["files_hex"].get("/crit.txt") == crit_bytes.hex(), "independent replica must preserve /crit.txt!")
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
        executed_cuts=None,
        executed_cut_evidence=None,
        acknowledged_ops=d_acks,
        reader_obs=d_obs,
    )
    v_lost = evaluate_bound_evidence(**d_kwargs)
    _require(
        v_lost["status"] == "failed"
        and "dishonest_flush_without_independent_replica" in v_lost["rejections"]
        and any(r.startswith("lost_acknowledged_write:") for r in v_lost["rejections"]),
        repr(v_lost),
    )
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
    _require(
        v_same_dom["status"] == "failed" and "same_domain_replica_forbidden" in v_same_dom["rejections"],
        repr(v_same_dom),
    )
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
    _require(
        v_indep_dom["status"] == "passed"
        and v_indep_dom["independent_recovery_credit"] is True
        and v_indep_dom["g1_root_qualified"] is False,
        repr(v_indep_dom),
    )
    transitions.append({"step": "independent_domain_replica_recovery", "observed": "passed"})

    # 4b. Seeded skipped flush (`skip-flush`)!
    skip_img = root / "skip-flush.ext4"
    _require(_run_ffsd(binary, ["ext4-format", "--image", str(skip_img), "--blocks", "128", "--label", "SKPFL"]).returncode == 0, "skip format failed")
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
        _require(rc == 0 and r_sk["ok"], repr(r_sk))
        _client_op(binary, s_sock, ["shutdown"], client="admin", mount_gen=4)
        s_rc = s_srv.wait(timeout=10)
        _require(s_rc == 0, f"skip server exit={s_rc}")
    finally:
        _stop_observed_server(s_srv)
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
        executed_cuts=None,
        executed_cut_evidence=None,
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
    _require(
        v_skip["status"] == "failed"
        and "skipped_flush_debt_outstanding" in v_skip["rejections"]
        and any(r.startswith("lost_acknowledged_write:") for r in v_skip["rejections"]),
        repr(v_skip),
    )
    neg_results["seeded_skipped_flush"] = v_skip["first_mismatch"]

    # =========================================================================
    # 5. `fos-vptb5` AC #5-#9 exhaustive combinatorial, 4-write swap, overwrite+
    #    rename cut-by-cut, and concurrent partial-order live regressions!
    # =========================================================================
    match_bytes = b"match\n"
    comb_summary: dict[str, Any] = {}

    def _run_shared_id_server(
        tag: str,
        writes: list[tuple[str, str, str]],
        *,
        test_retry_conflict_stale: bool = False,
    ) -> dict[str, Any]:
        img = root / f"{tag}.ext4"
        _require(_run_ffsd(binary, ["ext4-format", "--image", str(img), "--blocks", "128", "--label", tag[:10].upper()]).returncode == 0, f"{tag} format failed")
        b_bytes = img.read_bytes()
        sock = root / f"{tag}.sock"
        tr = root / f"{tag}.trace.jsonl"
        srv, rdy = _start_observed_server(
            binary, img, sock, tr, mount_gen=1, device_id=f"dev-{tag}", source_revision=source_revision
        )
        calls: list[dict[str, Any]] = []
        file_acks: list[dict[str, Any]] = []
        try:
            for cid, oid, path in writes:
                rc_w, rw = _client_op(
                    binary, sock, ["write", path, "--stdin"], client=cid, mount_gen=1, op_id=oid, stdin_bytes=match_bytes
                )
                _require(rc_w == 0 and rw["ok"], repr(rw))
                rec = {
                    "op_id": oid,
                    "client_id": cid,
                    "mount_gen": 1,
                    "op_name": "write",
                    "path": path,
                    "expected_hex": match_bytes.hex(),
                    "byte_len": len(match_bytes),
                    "outcome": "applied",
                    "sync_acknowledged": True,
                }
                calls.append(rec)
                file_acks.append(rec)
            if test_retry_conflict_stale:
                rc_ts0, ts0 = _client_op(binary, sock, ["trace-summary"], client="a", mount_gen=1)
                _require(rc_ts0 == 0 and ts0["ok"], repr(ts0))
                ev_before = ts0["event_count"]
                c0, o0, p0 = writes[0]
                rc_r, rr = _client_op(
                    binary, sock, ["write", p0, "--stdin"], client=c0, mount_gen=1, op_id=o0, stdin_bytes=match_bytes
                )
                _require(rc_r == 0 and rr.get("ok") and rr.get("replayed") is True, repr(rr))
                calls.append({**file_acks[0], "outcome": "replayed_retry"})
                rc_c, rcf = _client_op(
                    binary, sock, ["write", p0, "--stdin"], client=c0, mount_gen=1, op_id=o0, stdin_bytes=b"diff!\n"
                )
                _require(rc_c != 0 or rcf.get("code") == "IDEMPOTENCY_CONFLICT", repr((rc_c, rcf)))
                calls.append(
                    {
                        "op_id": o0,
                        "client_id": c0,
                        "mount_gen": 1,
                        "op_name": "write",
                        "path": p0,
                        "expected_hex": b"diff!\n".hex(),
                        "byte_len": 6,
                        "outcome": "conflict",
                        "sync_acknowledged": False,
                    }
                )
                rc_s, rst = _client_op(
                    binary, sock, ["write", "/stale", "--stdin"], client=c0, mount_gen=9, op_id="op-stale", stdin_bytes=match_bytes
                )
                _require(rc_s != 0 or rst.get("code") == "STALE_MOUNT_GEN", repr((rc_s, rst)))
                calls.append(
                    {
                        "op_id": "op-stale",
                        "client_id": c0,
                        "mount_gen": 9,
                        "op_name": "write",
                        "path": "/stale",
                        "expected_hex": match_bytes.hex(),
                        "byte_len": len(match_bytes),
                        "outcome": "stale_generation",
                        "sync_acknowledged": False,
                    }
                )
                rc_ts1, ts1 = _client_op(binary, sock, ["trace-summary"], client="a", mount_gen=1)
                _require(rc_ts1 == 0 and ts1["event_count"] == ev_before, repr((ev_before, ts1)))
            rc_f, rf = _client_op(binary, sock, ["fsync"], client="a", mount_gen=1, op_id="op-final-fsync")
            _require(rc_f == 0 and rf["ok"], repr(rf))
            calls.append(
                {
                    "op_id": "op-final-fsync",
                    "client_id": "a",
                    "mount_gen": 1,
                    "op_name": "fsync",
                    "path": "",
                    "byte_len": 0,
                    "outcome": "applied",
                    "sync_acknowledged": True,
                }
            )
            _client_op(binary, sock, ["shutdown"], client="admin", mount_gen=1)
            srv_rc = srv.wait(timeout=10)
            _require(srv_rc == 0, f"{tag} server exit={srv_rc}")
        finally:
            _stop_observed_server(srv)
        hdr, evs = load_trace_jsonl(tr)
        c_bytes = img.read_bytes()
        obs = observe_image_cross_process(img, source_revision)
        clog = {
            "source_revision": source_revision,
            "run_id": f"run-{tag}",
            "serving_instance_id": f"inst-{tag}-{rdy['owner_pid']}",
            "device_id": f"dev-{tag}",
            "mount_gen": 1,
            "owner_pid": rdy["owner_pid"],
            "workload_boundary_complete": True,
            "enforce_bounded_caps": True,
            "calls": calls,
        }
        kw = dict(
            declared_source_revision=source_revision,
            declared_engine="ffsd-ext4-fs",
            declared_features=hdr["features"],
            declared_transport="unix-socket",
            declared_embedding="Hosted",
            declared_format="ext4-extent-4k-0xef53",
            declared_geometry=hdr["geometry"],
            declared_mount_gen=1,
            declared_owner_pid=rdy["owner_pid"],
            declared_serving_instance_id=clog["serving_instance_id"],
            declared_run_id=clog["run_id"],
            base_bytes=b_bytes,
            cut_bytes=c_bytes,
            trace_header=hdr,
            trace_events=evs,
            cut_index=len(evs),
            executed_cuts=None,
            executed_cut_evidence=None,
            acknowledged_ops=file_acks,
            independent_client_log=clog,
            reader_obs=obs,
        )
        return {"kw": kw, "file_acks": file_acks, "evs": evs, "clog": clog}

    # 5a. 2-client shared-op_id AB, BA, and owner-swap (`2/21` match in EVERY run)!
    pairs4 = [("a", "/a"), ("a", "/b"), ("b", "/a"), ("b", "/b")]
    all_21_specs: list[list[tuple[str, str]]] = [[]]
    for p1 in pairs4:
        all_21_specs.append([p1])
        for p2 in pairs4:
            all_21_specs.append([p1, p2])
    _require(len(all_21_specs) == 21, f"expected 21 specs, got {len(all_21_specs)}")
    for run_tag, wlist in (
        ("ab-shared", [("a", "op-shared", "/a"), ("b", "op-shared", "/b")]),
        ("ba-shared", [("b", "op-shared", "/b"), ("a", "op-shared", "/a")]),
        ("swap-owner", [("a", "op-shared", "/b"), ("b", "op-shared", "/a")]),
    ):
        info = _run_shared_id_server(run_tag, wlist, test_retry_conflict_stale=(run_tag == "ab-shared"))
        base_ok = evaluate_bound_evidence(**info["kw"])
        _require(base_ok["status"] == "passed" and base_ok["historical_fsync_count"] == 1, repr(base_ok))
        passed_21 = 0
        for spec in all_21_specs:
            cand = [
                {
                    "op_id": "op-shared",
                    "client_id": c,
                    "mount_gen": 1,
                    "op_name": "write",
                    "path": p,
                    "expected_hex": match_bytes.hex(),
                    "byte_len": len(match_bytes),
                    "sync_acknowledged": True,
                }
                for (c, p) in spec
            ]
            if evaluate_bound_evidence(**{**info["kw"], "acknowledged_ops": cand})["status"] == "passed":
                passed_21 += 1
        _require(passed_21 == 2, f"{run_tag}: expected 2/21 passed, got {passed_21}")
        comb_summary[f"{run_tag}_21_lists"] = {"total": 21, "passed": passed_21, "rejected": 21 - passed_21}

    # 5b. 3-client cycle `c->/a, a->/b, b->/c` with shared op_id: exact 820 lists (`6/820` match)!
    info3 = _run_shared_id_server("cyc3-shared", [("c", "op-cyc", "/a"), ("a", "op-cyc", "/b"), ("b", "op-cyc", "/c")])
    pairs9 = [(c, p) for c in ("a", "b", "c") for p in ("/a", "/b", "/c")]
    total_820 = 0
    passed_820 = 0
    for length in range(4):
        for combo in itertools.product(pairs9, repeat=length):
            total_820 += 1
            cand = [
                {
                    "op_id": "op-cyc",
                    "client_id": c,
                    "mount_gen": 1,
                    "op_name": "write",
                    "path": p,
                    "expected_hex": match_bytes.hex(),
                    "byte_len": len(match_bytes),
                    "sync_acknowledged": True,
                }
                for (c, p) in combo
            ]
            if evaluate_bound_evidence(**{**info3["kw"], "acknowledged_ops": cand})["status"] == "passed":
                passed_820 += 1
    _require(total_820 == 820 and passed_820 == 6, repr((total_820, passed_820)))
    comb_summary["cyc3_820_lists"] = {"total": total_820, "passed": passed_820, "rejected": total_820 - passed_820}

    # 5c. 4-write swap `(a,/a),(a,/b),(b,/a),(b,/b)` with `x,y,y,x` vs `y,x,x,y` (`fos-vptb5` AC #6)!
    w4_a = _run_shared_id_server(
        "four-xyyx", [("a", "x", "/a"), ("a", "y", "/b"), ("b", "y", "/a"), ("b", "x", "/b")]
    )
    w4_b = _run_shared_id_server(
        "four-yxxy", [("a", "y", "/a"), ("a", "x", "/b"), ("b", "x", "/a"), ("b", "y", "/b")]
    )
    # Confirm identical pairwise multisets `(client, op)`, `(client, path)`, `(op, path)`!
    def _pairwise(acks: list[dict[str, Any]]) -> tuple[Counter[Any], Counter[Any], Counter[Any]]:
        return (
            Counter((a["client_id"], a["op_id"]) for a in acks),
            Counter((a["client_id"], a["path"]) for a in acks),
            Counter((a["op_id"], a["path"]) for a in acks),
        )
    _require(_pairwise(w4_a["file_acks"]) == _pairwise(w4_b["file_acks"]), "4-write runs must share all 3 pairwise multisets!")
    rcpt4_a = evaluate_bound_evidence(**w4_a["kw"])["computed_receipt_v2_digest"]
    rcpt4_b = evaluate_bound_evidence(**w4_b["kw"])["computed_receipt_v2_digest"]
    own_ok = 0
    cross_rej = 0
    for perm_a in itertools.permutations(w4_a["file_acks"]):
        if evaluate_bound_evidence(**{**w4_a["kw"], "acknowledged_ops": list(perm_a), "asserted_receipt_digest": rcpt4_a})["status"] == "passed":
            own_ok += 1
        if evaluate_bound_evidence(**{**w4_b["kw"], "acknowledged_ops": list(perm_a), "asserted_receipt_digest": rcpt4_b})["status"] == "failed":
            cross_rej += 1
    for perm_b in itertools.permutations(w4_b["file_acks"]):
        if evaluate_bound_evidence(**{**w4_b["kw"], "acknowledged_ops": list(perm_b), "asserted_receipt_digest": rcpt4_b})["status"] == "passed":
            own_ok += 1
        if evaluate_bound_evidence(**{**w4_a["kw"], "acknowledged_ops": list(perm_b), "asserted_receipt_digest": rcpt4_a})["status"] == "failed":
            cross_rej += 1
    _require(own_ok == 48 and cross_rej == 48, repr((own_ok, cross_rej)))
    # Boolean-as-count, changed path, duplicate, missing, and independent-log omission on w4_a!
    _require(evaluate_bound_evidence(**{**w4_a["kw"], "declared_mount_gen": True})["status"] == "failed", "bool mount_gen")  # type: ignore[arg-type]
    _require(evaluate_bound_evidence(**{**w4_a["kw"], "acknowledged_ops": [{**w4_a["file_acks"][0], "byte_len": True}, *w4_a["file_acks"][1:]]})["status"] == "failed", "bool byte_len")
    _require(evaluate_bound_evidence(**{**w4_a["kw"], "acknowledged_ops": [{**w4_a["file_acks"][0], "path": "/wrong"}, *w4_a["file_acks"][1:]]})["status"] == "failed", "wrong path")
    _require(evaluate_bound_evidence(**{**w4_a["kw"], "acknowledged_ops": w4_a["file_acks"][:3]})["status"] == "failed", "missing ack")
    _require(evaluate_bound_evidence(**{**w4_a["kw"], "independent_client_log": {**w4_a["clog"], "calls": w4_a["clog"]["calls"][1:]}})["status"] == "failed", "omitted log call")
    comb_summary["four_write_swap"] = {
        "own_permutations_accepted": own_ok,
        "cross_substitutions_rejected": cross_rej,
        "pairwise_multisets_identical": True,
    }

    # 5d. Overwrite + rename cut-by-cut (`fos-vptb5` AC #7)!
    ow_img = root / "ow-rename.ext4"
    _require(_run_ffsd(binary, ["ext4-format", "--image", str(ow_img), "--blocks", "128", "--label", "OWREN"]).returncode == 0, "ow format failed")
    ow_base = ow_img.read_bytes()
    ow_sock = root / "ow-rename.sock"
    ow_tr = root / "ow-rename.trace.jsonl"
    ow_srv, ow_rdy = _start_observed_server(
        binary, ow_img, ow_sock, ow_tr, mount_gen=1, device_id="dev-ow", source_revision=source_revision
    )
    ow_v1 = b"first-ver\n"
    ow_v2 = b"updated-ver2\n"
    try:
        rc_ow1, _ = _client_op(binary, ow_sock, ["write", "/a", "--stdin"], client="a", mount_gen=1, op_id="ow-1", stdin_bytes=ow_v1)
        _require(rc_ow1 == 0, f"ow-1 rc={rc_ow1}")
        _, ow_s1 = _client_op(binary, ow_sock, ["trace-summary"], client="a", mount_gen=1)
        cut_after_ow1 = ow_s1["event_count"]
        rc_ow2, _ = _client_op(binary, ow_sock, ["write", "/a", "--stdin"], client="b", mount_gen=1, op_id="ow-2", stdin_bytes=ow_v1)
        _require(rc_ow2 == 0, f"ow-2 rc={rc_ow2}")
        rc_ow3, _ = _client_op(binary, ow_sock, ["write", "/a", "--stdin"], client="a", mount_gen=1, op_id="ow-3", stdin_bytes=ow_v2)
        _require(rc_ow3 == 0, f"ow-3 rc={rc_ow3}")
        rc_ow4, _ = _client_op(binary, ow_sock, ["mv", "/a", "/b"], client="a", mount_gen=1, op_id="ow-4")
        _require(rc_ow4 == 0, f"ow-4 rc={rc_ow4}")
        _client_op(binary, ow_sock, ["shutdown"], client="admin", mount_gen=1)
        ow_rc = ow_srv.wait(timeout=10)
        _require(ow_rc == 0, f"ow server exit={ow_rc}")
    finally:
        _stop_observed_server(ow_srv)
    ow_hdr, ow_evs = load_trace_jsonl(ow_tr)
    ow_calls = [
        {"op_id": "ow-1", "client_id": "a", "mount_gen": 1, "op_name": "write", "path": "/a", "expected_hex": ow_v1.hex(), "byte_len": len(ow_v1), "outcome": "applied", "sync_acknowledged": True},
        {"op_id": "ow-2", "client_id": "b", "mount_gen": 1, "op_name": "write", "path": "/a", "expected_hex": ow_v1.hex(), "byte_len": len(ow_v1), "outcome": "applied", "sync_acknowledged": True},
        {"op_id": "ow-3", "client_id": "a", "mount_gen": 1, "op_name": "write", "path": "/a", "expected_hex": ow_v2.hex(), "byte_len": len(ow_v2), "outcome": "applied", "sync_acknowledged": True},
        {"op_id": "ow-4", "client_id": "a", "mount_gen": 1, "op_name": "mv", "path": "/a", "dst_path": "/b", "byte_len": 0, "outcome": "applied", "sync_acknowledged": True},
    ]
    ow_clog = {
        "source_revision": source_revision,
        "run_id": "run-ow-rename",
        "serving_instance_id": f"inst-ow-{ow_rdy['owner_pid']}",
        "device_id": "dev-ow",
        "mount_gen": 1,
        "owner_pid": ow_rdy["owner_pid"],
        "workload_boundary_complete": True,
        "enforce_bounded_caps": True,
        "calls": ow_calls,
    }
    ow_early_img = root / "ow-early-cut.ext4"
    ow_early_bytes = materialize_durable_cut_from_trace(ow_base, ow_evs, cut_after_ow1)
    ow_early_img.write_bytes(ow_early_bytes)
    ow_early_obs = observe_image_cross_process(ow_early_img, source_revision)
    ow_early_kw = dict(
        declared_source_revision=source_revision,
        declared_engine="ffsd-ext4-fs",
        declared_features=ow_hdr["features"],
        declared_transport="unix-socket",
        declared_embedding="Hosted",
        declared_format="ext4-extent-4k-0xef53",
        declared_geometry=ow_hdr["geometry"],
        declared_mount_gen=1,
        declared_owner_pid=ow_rdy["owner_pid"],
        declared_serving_instance_id=ow_clog["serving_instance_id"],
        declared_run_id=ow_clog["run_id"],
        base_bytes=ow_base,
        cut_bytes=ow_early_bytes,
        trace_header=ow_hdr,
        trace_events=ow_evs,
        cut_index=cut_after_ow1,
        executed_cuts=None,
        executed_cut_evidence=None,
        acknowledged_ops=[ow_calls[0]],
        independent_client_log=ow_clog,
        reader_obs=ow_early_obs,
    )
    _require(evaluate_bound_evidence(**ow_early_kw)["status"] == "passed", "ow_early_kw failed")
    v_fut = evaluate_bound_evidence(**{**ow_early_kw, "acknowledged_ops": [ow_calls[0], ow_calls[1]]})
    _require(
        v_fut["status"] == "failed" and any(r.startswith("future_operation_at_earlier_cut:") for r in v_fut["rejections"]),
        repr(v_fut),
    )
    neg_results["future_op_at_earlier_cut"] = str(v_fut["first_mismatch"])

    ow_fin_bytes = ow_img.read_bytes()
    ow_fin_obs = observe_image_cross_process(ow_img, source_revision)
    _require(ow_fin_obs["files_hex"] == {"/b": ow_v2.hex()}, repr(ow_fin_obs["files_hex"]))
    ow_fin_kw = {
        **ow_early_kw,
        "cut_bytes": ow_fin_bytes,
        "cut_index": len(ow_evs),
        "acknowledged_ops": ow_calls,
        "reader_obs": ow_fin_obs,
    }
    v_ow_fin = evaluate_bound_evidence(**ow_fin_kw)
    _require(
        v_ow_fin["status"] == "passed"
        and v_ow_fin["historical_effect_count"] == 4
        and v_ow_fin["projected_visible_file_count"] == 1,
        repr(v_ow_fin),
    )
    v_ow_drop_hist = evaluate_bound_evidence(**{**ow_fin_kw, "acknowledged_ops": [ow_calls[0], ow_calls[2], ow_calls[3]]})
    _require(
        v_ow_drop_hist["status"] == "failed"
        and any(r.startswith("dropped_historical_effect:") for r in v_ow_drop_hist["rejections"]),
        repr(v_ow_drop_hist),
    )
    neg_results["overwrite_rename_dropped_history"] = str(v_ow_drop_hist["first_mismatch"])
    comb_summary["overwrite_rename"] = {
        "cut_after_first_write": cut_after_ow1,
        "total_events": len(ow_evs),
        "historical_effects": v_ow_fin["historical_effect_count"],
        "visible_files": v_ow_fin["projected_visible_file_count"],
        "future_op_rejected_at_first_flush": True,
    }

    # 5e. Concurrent partial-order lab checks (`fos-vptb5` AC #9)!
    c_comm = evaluate_concurrent_partial_order(
        [
            {"client_id": "a", "op_id": "x1", "op_name": "write", "path": "/x", "expected_hex": b"x".hex(), "invoke_order": 1, "complete_order": 4},
            {"client_id": "b", "op_id": "y1", "op_name": "write", "path": "/y", "expected_hex": b"y".hex(), "invoke_order": 2, "complete_order": 3},
        ],
        {"/x": b"x".hex(), "/y": b"y".hex()},
    )
    _require(c_comm["status"] == "passed" and c_comm["commuted_independent_pair"] is True, repr(c_comm))
    c_ov_calls = [
        {"client_id": "a", "op_id": "s1", "op_name": "write", "path": "/s", "expected_hex": b"1".hex(), "invoke_order": 1, "complete_order": 4},
        {"client_id": "b", "op_id": "s2", "op_name": "write", "path": "/s", "expected_hex": b"2".hex(), "invoke_order": 2, "complete_order": 3},
    ]
    _require(evaluate_concurrent_partial_order(c_ov_calls, {"/s": b"2".hex()})["status"] == "did_not_run", "overlap unresolved")
    _require(evaluate_concurrent_partial_order(c_ov_calls, {"/s": b"2".hex()}, trace_order=[("a", "s1"), ("b", "s2")])["status"] == "passed", "overlap witness")
    _require(
        evaluate_concurrent_partial_order(
            [
                {"client_id": "a", "op_id": "q1", "op_name": "write", "path": "/s", "expected_hex": b"1".hex(), "invoke_order": 1, "complete_order": 2},
                {"client_id": "b", "op_id": "q2", "op_name": "write", "path": "/s", "expected_hex": b"2".hex(), "invoke_order": 3, "complete_order": 4},
            ],
            {"/s": b"1".hex()},
        )["status"] == "failed",
        "order violation",
    )
    comb_summary["concurrent_partial_order"] = {"commuting_passed": True, "overlap_unresolved_dnr": True, "overlap_witness_passed": True, "order_violation_failed": True}

    return {
        "status": "passed",
        "served_observed_cuts": total_events,
        "served_verdict": served_verdict,
        "combinatorial_and_two_view": comb_summary,
        "external_e2fsprogs": final_obs["external_e2fsprogs"],
        "negative_controls_rejected": neg_results,
        "negative_control_count": len(neg_results),
        "classification_deltas": deltas,
        "transitions": transitions,
    }


def _splitmix64_next(state: int) -> tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return state, (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF


def _apply_pending_write(img: bytearray, lba: int, blk: bytes) -> None:
    start = lba * BLOCK_SIZE
    end = start + BLOCK_SIZE
    if start < 0 or end > len(img):
        raise ValueError(f"LBA {lba} out of range for image length {len(img)}")
    img[start:end] = blk


def _apply_torn_write(img: bytearray, lba: int, blk: bytes, sectors_kept: int) -> None:
    if sectors_kept < 1 or sectors_kept > INNER_SECTOR_BOUNDARIES:
        raise ValueError(f"invalid torn sector boundary {sectors_kept}")
    start = lba * BLOCK_SIZE
    end = start + BLOCK_SIZE
    if start < 0 or end > len(img):
        raise ValueError(f"LBA {lba} out of range for image length {len(img)}")
    keep = sectors_kept * SECTOR_SIZE
    img[start : start + keep] = blk[:keep]


def build_crash_states_from_trace(
    base_bytes: bytes,
    events: list[dict[str, Any]],
    *,
    sample_seed: int = 0x57010001,
    sample_size: int = DEFAULT_SAMPLE_SIZE,
    flush_group_filter: int | None = None,
) -> dict[str, Any]:
    """Build single-write subset states (exhaustive up to 12 pending writes per flush group;
    deterministic SplitMix64 sample above) and 7-inner-sector torn-write states (`fos-3uj6m.1`).
    """
    if len(base_bytes) == 0 or (len(base_bytes) % BLOCK_SIZE) != 0:
        raise ValueError(f"base_bytes length {len(base_bytes)} must be a positive multiple of {BLOCK_SIZE}")

    raw_groups: list[dict[str, Any]] = []
    base_durable = bytearray(base_bytes)
    pending: list[dict[str, Any]] = []
    start_seq: int | None = None

    for ev in events:
        if not isinstance(ev, dict):
            raise ValueError(f"malformed trace event: {ev!r}")
        kind = ev.get("kind")
        if kind == "write_block":
            lba = ev.get("lba")
            blk_hex = ev.get("post_block_hex")
            if not _is_strict_int(lba) or lba < 0 or (lba + 1) * BLOCK_SIZE > len(base_bytes) or not isinstance(blk_hex, str):
                raise ValueError(f"malformed write_block event: {ev}")
            blk = bytes.fromhex(blk_hex)
            if len(blk) != BLOCK_SIZE:
                raise ValueError(f"invalid write_block size {len(blk)}")
            if start_seq is None:
                start_seq = int(ev.get("seq", 0))
            pending.append(
                {
                    "seq": int(ev.get("seq", 0)),
                    "lba": lba,
                    "block": blk,
                    "op_id": str(ev.get("op_id", "")),
                    "op_name": str(ev.get("op_name", "")),
                }
            )
        elif kind == "flush":
            if ev.get("flushed_durably") is True:
                g_idx = len(raw_groups)
                raw_groups.append(
                    {
                        "group_index": g_idx,
                        "start_seq": start_seq if start_seq is not None else int(ev.get("seq", 0)),
                        "end_seq": int(ev.get("seq", 0)),
                        "flush_seq": int(ev.get("seq", 0)),
                        "base_durable": bytes(base_durable),
                        "pending": list(pending),
                    }
                )
                for w in pending:
                    _apply_pending_write(base_durable, w["lba"], w["block"])
                pending.clear()
                start_seq = None
        else:
            raise ValueError(f"unknown trace event kind {kind!r}")

    if pending or not raw_groups:
        g_idx = len(raw_groups)
        raw_groups.append(
            {
                "group_index": g_idx,
                "start_seq": start_seq if start_seq is not None else 0,
                "end_seq": pending[-1]["seq"] if pending else 0,
                "flush_seq": None,
                "base_durable": bytes(base_durable),
                "pending": list(pending),
            }
        )

    groups_out: list[dict[str, Any]] = []
    for rg in raw_groups:
        g_idx = rg["group_index"]
        if flush_group_filter is not None and g_idx != flush_group_filter:
            continue
        g_base: bytes = rg["base_durable"]
        g_pending: list[dict[str, Any]] = rg["pending"]
        m = len(g_pending)
        subset_states: list[dict[str, Any]] = []
        sampled = False
        g_seed: int | None = None
        g_sample_size: int | None = None

        if m <= EXHAUSTIVE_WRITE_LIMIT:
            for mask in range(1 << m):
                img = bytearray(g_base)
                indices: list[int] = []
                for i in range(m):
                    if (mask >> i) & 1:
                        _apply_pending_write(img, g_pending[i]["lba"], g_pending[i]["block"])
                        indices.append(i)
                raw_img = bytes(img)
                subset_states.append(
                    {
                        "group_index": g_idx,
                        "kind": "subset",
                        "mask": mask,
                        "write_indices": indices,
                        "bytes": raw_img,
                        "sha256": sha256_bytes(raw_img),
                    }
                )
        else:
            sampled = True
            target_n = max(2, int(sample_size))
            g_seed = int(sample_seed)
            chosen: set[tuple[int, ...]] = {(), tuple(range(m))}
            rng = (int(sample_seed) ^ ((g_idx * 0xD1B54A32D192ED03) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
            attempts = 0
            max_attempts = max(64, target_n * 16)
            while len(chosen) < target_n and attempts < max_attempts:
                attempts += 1
                picked: list[int] = []
                word = 0
                for i in range(m):
                    if (i & 63) == 0:
                        rng, word = _splitmix64_next(rng)
                    if (word >> (i & 63)) & 1:
                        picked.append(i)
                chosen.add(tuple(picked))
            g_sample_size = len(chosen)
            for indices_t in sorted(chosen):
                img = bytearray(g_base)
                mask = 0
                for i in indices_t:
                    _apply_pending_write(img, g_pending[i]["lba"], g_pending[i]["block"])
                    if i < 64:
                        mask |= 1 << i
                raw_img = bytes(img)
                subset_states.append(
                    {
                        "group_index": g_idx,
                        "kind": "subset",
                        "mask": mask,
                        "write_indices": list(indices_t),
                        "bytes": raw_img,
                        "sha256": sha256_bytes(raw_img),
                    }
                )

        torn_states: list[dict[str, Any]] = []
        for i, w in enumerate(g_pending):
            for others_present in (False, True):
                ctx_base = bytearray(g_base)
                if others_present:
                    for j, other in enumerate(g_pending):
                        if j != i:
                            _apply_pending_write(ctx_base, other["lba"], other["block"])
                for sectors in range(1, INNER_SECTOR_BOUNDARIES + 1):
                    img = bytearray(ctx_base)
                    _apply_torn_write(img, w["lba"], w["block"], sectors)
                    raw_img = bytes(img)
                    torn_states.append(
                        {
                            "group_index": g_idx,
                            "kind": "torn_sector",
                            "write_index": i,
                            "lba": w["lba"],
                            "sectors_kept": sectors,
                            "others_present": others_present,
                            "bytes": raw_img,
                            "sha256": sha256_bytes(raw_img),
                        }
                    )

        op_names = sorted({w["op_name"] for w in g_pending if w["op_name"]})
        op_ids = sorted({w["op_id"] for w in g_pending if w["op_id"]})
        groups_out.append(
            {
                "group_index": g_idx,
                "start_seq": rg["start_seq"],
                "end_seq": rg["end_seq"],
                "flush_seq": rg["flush_seq"],
                "pending_write_count": m,
                "op_names": op_names,
                "op_ids": op_ids,
                "sampled": sampled,
                "sample_seed": g_seed,
                "sample_size": g_sample_size,
                "subset_states": subset_states,
                "torn_states": torn_states,
            }
        )

    return {
        "total_groups": len(raw_groups),
        "groups_built": len(groups_out),
        "flush_group_filter": flush_group_filter,
        "total_subset_states": sum(len(g["subset_states"]) for g in groups_out),
        "total_torn_states": sum(len(g["torn_states"]) for g in groups_out),
        "any_sampled": any(g["sampled"] for g in groups_out),
        "sample_seed": sample_seed,
        "sample_size": sample_size,
        "groups": groups_out,
    }


def _read_inode_lenient(raw: bytes, ino: int, inode_count: int, block_count: int) -> dict[str, Any]:
    """Read an ext4 inode without requiring bitmap allocation bits (for damage classification)."""
    if ino < 1 or ino > inode_count:
        raise ValueError(f"inode {ino} out of bounds")
    per_blk = BLOCK_SIZE // EXT4_INODE_SIZE
    idx = ino - 1
    blk = INODE_TABLE_START_BLOCK + (idx // per_blk)
    off = blk * BLOCK_SIZE + (idx % per_blk) * EXT4_INODE_SIZE
    buf = raw[off : off + EXT4_INODE_SIZE]
    mode = struct.unpack_from("<H", buf, 0x00)[0]
    size = struct.unpack_from("<I", buf, 0x04)[0]
    flags = struct.unpack_from("<I", buf, 0x20)[0]
    if (flags & 0x0008_0000) == 0:
        raise ValueError(f"inode {ino} missing EXT4_EXTENTS_FL")
    eb = 0x28
    eh_magic, eh_entries, eh_max, eh_depth = struct.unpack_from("<HHHH", buf, eb)
    if eh_magic != EXT4_EXTENT_MAGIC or eh_depth != 0 or eh_entries > 4 or eh_entries > eh_max:
        raise ValueError(f"inode {ino} invalid extent header")
    extents: list[tuple[int, int, int]] = []
    prev_end = 0
    for i in range(eh_entries):
        eo = eb + 12 + i * 12
        logical, length, start_hi, phys = struct.unpack_from("<IHHI", buf, eo)
        if start_hi != 0 or length == 0 or length > 32768 or logical < prev_end:
            raise ValueError(f"inode {ino} invalid extent")
        if phys < FIRST_DATA_BLOCK_NUM or phys + length > block_count:
            raise ValueError(f"inode {ino} extent out of range")
        prev_end = logical + length
        extents.append((logical, length, phys))
    return {
        "ino": ino,
        "is_dir": (mode & 0xF000) == EXT4_S_IFDIR,
        "is_reg": (mode & 0xF000) == EXT4_S_IFREG,
        "size": size,
        "extents": extents,
    }


def parse_ext4_files_lenient(raw: bytes) -> dict[str, Any]:
    """Read-only directory/file extractor that ignores bitmap, free-counter, and link-count drift
    so we can separate lost names/contents from repairable counter/bitmap-only failures.
    """
    det = inspect_block_boundary_bytes(raw)
    if det["format"] != "ext4-extent-4k-0xef53":
        return {"tree_readable": False, "files_hex": {}, "dirs": [], "reason": det.get("reason", "bad_format")}
    block_count = det["block_count"]
    inode_count = det["inode_count"]
    visited_dirs: set[int] = set()
    claimed_inodes: set[int] = set()
    files_bytes: dict[str, bytes] = {}
    dirs: list[str] = []
    try:
        stack: list[tuple[int, int, str]] = [(EXT4_ROOT_INO, EXT4_ROOT_INO, "/")]
        while stack:
            dir_ino, exp_parent, dir_path = stack.pop()
            if dir_ino in visited_dirs:
                raise ValueError(f"directory cycle at inode {dir_ino}")
            visited_dirs.add(dir_ino)
            dirs.append(dir_path)
            dinode = _read_inode_lenient(raw, dir_ino, inode_count, block_count)
            if not dinode["is_dir"]:
                raise ValueError(f"inode {dir_ino} not a dir")
            seen_names: set[str] = set()
            saw_dot = False
            saw_dotdot = False
            for child_ino, ftype, name in _read_dir_entries(raw, dinode):
                if name in seen_names:
                    raise ValueError(f"duplicate dir entry {name!r}")
                seen_names.add(name)
                if name == ".":
                    if child_ino != dir_ino:
                        raise ValueError("invalid '.' entry")
                    saw_dot = True
                elif name == "..":
                    if child_ino != exp_parent:
                        raise ValueError("invalid '..' entry")
                    saw_dotdot = True
                else:
                    child_path = f"/{name}" if dir_path == "/" else f"{dir_path}/{name}"
                    if ftype == 2:
                        if child_ino < EXT4_GOOD_OLD_FIRST_INO or child_ino in claimed_inodes:
                            raise ValueError(f"invalid dir inode {child_ino}")
                        claimed_inodes.add(child_ino)
                        stack.append((child_ino, dir_ino, child_path))
                    elif ftype == 1:
                        if child_ino in claimed_inodes:
                            raise ValueError(f"duplicate file inode {child_ino}")
                        claimed_inodes.add(child_ino)
                        finode = _read_inode_lenient(raw, child_ino, inode_count, block_count)
                        if not finode["is_reg"]:
                            raise ValueError(f"non-regular file inode {child_ino}")
                        files_bytes[child_path] = _read_file_bytes(raw, finode, block_count)
                        file_inodes[child_path] = child_ino
                    else:
                        raise ValueError(f"unsupported file_type {ftype}")
            if not (saw_dot and saw_dotdot):
                raise ValueError(f"missing '.' or '..' in {dir_path}")
    except Exception as exc:  # noqa: BLE001
        return {"tree_readable": False, "files_hex": {}, "dirs": sorted(dirs), "reason": str(exc)}
    return {
        "tree_readable": True,
        "files_hex": {k: v.hex() for k, v in sorted(files_bytes.items())},
        "dirs": sorted(dirs),
        "reason": None,
    }


def _recover_copy_pair_uncached(
    binary: Path,
    state_bytes: bytes,
    work_dir: Path,
    e2fsck_bin: str | None,
    slot_id: int,
) -> tuple[str, dict[str, Any]]:
    """Recover on two independent copies (ffsd under test + e2fsck -E journal_only), then judge
    both read-only with e2fsck -f -n (never repairing!). Thread-safe via distinct `slot_id`.
    """
    digest = sha256_bytes(state_bytes)

    # Copy 1: open/check with the ffsd binary under test, then check read-only.
    copy_ffsd = work_dir / f"copy-ffsd-{slot_id}.ext4"
    copy_ffsd.write_bytes(state_bytes)
    ffsd_chk = _run_ffsd(binary, ["ext4-check", "--image", str(copy_ffsd)])
    ffsd_after_bytes = copy_ffsd.read_bytes()

    # Copy 2: independent journal-only replay via `e2fsck -E journal_only` (NO repair!),
    # then check read-only with `e2fsck -f -n`.
    copy_e2 = work_dir / f"copy-e2fsck-{slot_id}.ext4"
    copy_e2.write_bytes(state_bytes)
    if e2fsck_bin is not None:
        j_only = subprocess.run(
            [e2fsck_bin, "-E", "journal_only", "-p", str(copy_e2)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )
        e2_on_ffsd = subprocess.run(
            [e2fsck_bin, "-f", "-n", str(copy_ffsd)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )
        e2_on_jonly = subprocess.run(
            [e2fsck_bin, "-f", "-n", str(copy_e2)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )
        e2_status = "passed" if (e2_on_ffsd.returncode == 0 and e2_on_jonly.returncode == 0) else "failed"
        e2_detail = {
            "status": e2_status,
            "journal_only_rc": j_only.returncode,
            "e2fsck_fn_ffsd_copy_rc": e2_on_ffsd.returncode,
            "e2fsck_fn_journal_only_copy_rc": e2_on_jonly.returncode,
            "stderr_sample": (e2_on_jonly.stdout + " " + e2_on_jonly.stderr).strip()[:240],
        }
        judged_bytes = copy_e2.read_bytes()
    else:
        e2_detail = {
            "status": "did_not_run",
            "reason": "e2fsck_not_installed",
        }
        judged_bytes = ffsd_after_bytes

    strict = parse_ext4_readonly(judged_bytes)
    if e2fsck_bin is not None:
        ffsd_strict = parse_ext4_readonly(ffsd_after_bytes)
        if strict["structural_valid"] and (
            ffsd_chk.returncode != 0
            or not ffsd_strict["structural_valid"]
            or ffsd_strict["files_hex"] != strict["files_hex"]
        ):
            strict = {
                **strict,
                "structural_valid": False,
                "reason": f"ffsd_copy_diverged_from_e2fsck_copy(ffsd_rc={ffsd_chk.returncode})",
            }
    lenient = (
        {"tree_readable": True, "files_hex": strict["files_hex"], "dirs": strict["dirs"], "reason": None}
        if strict["structural_valid"]
        else parse_ext4_files_lenient(judged_bytes)
    )
    return digest, {
        "sha256": digest,
        "ffsd_check_rc": ffsd_chk.returncode,
        "e2fsck": e2_detail,
        "strict": strict,
        "lenient": lenient,
    }


def _recover_copy_pair(
    binary: Path,
    state_bytes: bytes,
    work_dir: Path,
    e2fsck_bin: str | None,
    cache: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    digest = sha256_bytes(state_bytes)
    cached = cache.get(digest)
    if cached is not None:
        return cached
    _, res = _recover_copy_pair_uncached(binary, state_bytes, work_dir, e2fsck_bin, 0)
    cache[digest] = res
    return res


def _judge_six_clauses(
    obs: dict[str, Any],
    *,
    allowed_prefixes: list[dict[str, str]],
    durable_synced_files: dict[str, str],
    active_rename_pairs: list[tuple[str, str, str]],
    known_written_hex_by_path: dict[str, set[str]],
) -> dict[str, Any]:
    """Judge all six clauses of plan §18.12 on one recovered crash-state copy."""
    e2_status = obs["e2fsck"]["status"]
    strict_ok = obs["strict"]["structural_valid"] is True
    lenient = obs["lenient"]
    tree_readable = lenient["tree_readable"] is True
    files_hex: dict[str, str] = lenient["files_hex"]

    # Clause (a): structural ext4 consistency (decided by e2fsck when installed; did_not_run when absent).
    clause_a = e2_status  # "passed" | "failed" | "did_not_run"

    # Clause (b): every durably synced write/fsync before this group survives with exact bytes.
    clause_b_ok = tree_readable and all(
        files_hex.get(p) == exp_hex for p, exp_hex in durable_synced_files.items()
    )

    # Clause (c): namespace paths equal one of the workload's allowed prefix path sets.
    allowed_path_sets = [set(pfx.keys()) for pfx in allowed_prefixes]
    clause_c_ok = tree_readable and (set(files_hex.keys()) in allowed_path_sets)

    # Clause (d): atomic rename yields old name or new name, never neither and never corrupt bytes.
    lost_both_rename_names = False
    clause_d_ok = tree_readable
    if tree_readable:
        for old_p, new_p, expected_hex in active_rename_pairs:
            has_old = old_p in files_hex
            has_new = new_p in files_hex
            if not has_old and not has_new:
                clause_d_ok = False
                lost_both_rename_names = True
            elif has_old and files_hex[old_p] != expected_hex:
                clause_d_ok = False
            elif has_new and files_hex[new_p] != expected_hex:
                clause_d_ok = False
    elif active_rename_pairs:
        clause_d_ok = False

    # Clause (e): no file exposes bytes never written to it.
    clause_e_ok = tree_readable and all(
        val_hex in known_written_hex_by_path.get(p, set()) for p, val_hex in files_hex.items()
    )

    # Clause (f): unsynced file data is present or absent per file independently (exact known version
    # or matches one of the allowed prefixes; never partial/corrupt bytes).
    clause_f_ok = tree_readable and (files_hex in allowed_prefixes)

    data_or_name_damaged = not (
        tree_readable and clause_b_ok and clause_c_ok and clause_d_ok and clause_e_ok and clause_f_ok
    )
    structurally_inconsistent = (not strict_ok) or (clause_a == "failed")

    if data_or_name_damaged:
        classification = "lost_name_or_content"
    elif structurally_inconsistent:
        classification = "repairable_counters_or_bitmaps_only"
    else:
        classification = "clean"

    return {
        "classification": classification,
        "clause_a": clause_a,
        "independent_parser_structural_ok": strict_ok,
        "clause_b_ok": clause_b_ok,
        "clause_c_ok": clause_c_ok,
        "clause_d_ok": clause_d_ok,
        "clause_e_ok": clause_e_ok,
        "clause_f_ok": clause_f_ok,
        "lost_both_rename_names": lost_both_rename_names,
        "reason": obs["strict"].get("reason") or lenient.get("reason"),
    }


def _tiny_encode_home(seq: int, val: bytes) -> bytes:
    buf = bytearray(BLOCK_SIZE)
    buf[0:8] = b"TINYHOME"
    struct.pack_into("<QI", buf, 8, seq, len(val))
    buf[20 : 20 + len(val)] = val
    dig = blake3_hex(bytes(buf[: BLOCK_SIZE - 64])).removeprefix("blake3:").encode("ascii")
    buf[BLOCK_SIZE - 64 : BLOCK_SIZE] = dig[:64]
    return bytes(buf)


def _tiny_decode_home(blk: bytes) -> tuple[int, bytes] | None:
    if len(blk) != BLOCK_SIZE or blk[0:8] != b"TINYHOME":
        return None
    exp = blake3_hex(blk[: BLOCK_SIZE - 64]).removeprefix("blake3:").encode("ascii")
    if blk[BLOCK_SIZE - 64 : BLOCK_SIZE] != exp[:64]:
        return None
    seq, ln = struct.unpack_from("<QI", blk, 8)
    if 20 + ln > BLOCK_SIZE - 64:
        return None
    return seq, blk[20 : 20 + ln]


def _tiny_encode_jdat(seq: int, val: bytes) -> bytes:
    buf = bytearray(BLOCK_SIZE)
    buf[0:8] = b"TINYJDAT"
    struct.pack_into("<QI", buf, 8, seq, len(val))
    buf[20 : 20 + len(val)] = val
    return bytes(buf)


def _tiny_encode_jcmt(seq: int, committed: bool, jdat: bytes) -> bytes:
    buf = bytearray(BLOCK_SIZE)
    buf[0:8] = b"TINYJCMT"
    struct.pack_into("<QB", buf, 8, seq, 1 if committed else 0)
    data_dig = blake3_hex(jdat).removeprefix("blake3:").encode("ascii")
    buf[24:88] = data_dig[:64]
    cmt_dig = blake3_hex(bytes(buf[: BLOCK_SIZE - 64])).removeprefix("blake3:").encode("ascii")
    buf[BLOCK_SIZE - 64 : BLOCK_SIZE] = cmt_dig[:64]
    return bytes(buf)


def recover_tiny_journaled_copy_py(state_bytes: bytes) -> tuple[int, bytes] | None:
    if len(state_bytes) != 4 * BLOCK_SIZE:
        return None
    copy = bytearray(state_bytes)
    jdat = bytes(copy[BLOCK_SIZE : 2 * BLOCK_SIZE])
    jcmt = bytes(copy[2 * BLOCK_SIZE : 3 * BLOCK_SIZE])
    if jcmt[0:8] == b"TINYJCMT" and jcmt[16] == 1:
        exp_cmt = blake3_hex(jcmt[: BLOCK_SIZE - 64]).removeprefix("blake3:").encode("ascii")
        if jcmt[BLOCK_SIZE - 64 : BLOCK_SIZE] == exp_cmt[:64]:
            obs_data = blake3_hex(jdat).removeprefix("blake3:").encode("ascii")
            if jcmt[24:88] == obs_data[:64] and jdat[0:8] == b"TINYJDAT":
                jseq, jlen = struct.unpack_from("<QI", jdat, 8)
                if 20 + jlen <= BLOCK_SIZE - 64:
                    copy[0:BLOCK_SIZE] = _tiny_encode_home(jseq, jdat[20 : 20 + jlen])
    return _tiny_decode_home(bytes(copy[0:BLOCK_SIZE]))


def run_tiny_journaled_control_py(*, remove_commit_flush: bool) -> dict[str, Any]:
    """Small non-ext4 journaled control (`fos-3uj6m.1` AC #4) using the exact same state builder."""
    old_val = b"OLD-VALUE-V1"
    new_val = b"NEW-VALUE-V2-UPDATED"
    base = bytearray(4 * BLOCK_SIZE)
    base[0:BLOCK_SIZE] = _tiny_encode_home(1, old_val)
    base[2 * BLOCK_SIZE : 3 * BLOCK_SIZE] = _tiny_encode_jcmt(0, False, bytes(BLOCK_SIZE))

    jdat_v2 = _tiny_encode_jdat(2, new_val)
    jcmt_v2 = _tiny_encode_jcmt(2, True, jdat_v2)
    home_v2 = _tiny_encode_home(2, new_val)
    jcmt_clr = _tiny_encode_jcmt(2, False, jdat_v2)

    events: list[dict[str, Any]] = []
    seq = 0

    def push_w(lba: int, blk: bytes) -> None:
        nonlocal seq
        seq += 1
        events.append(
            {
                "seq": seq,
                "kind": "write_block",
                "lba": lba,
                "post_block_hex": blk.hex(),
                "op_id": "tx-2",
                "op_name": "write",
            }
        )

    def push_f() -> None:
        nonlocal seq
        seq += 1
        events.append({"seq": seq, "kind": "flush", "flushed_durably": True, "op_id": "tx-2", "op_name": "fsync"})

    push_w(1, jdat_v2)
    push_f()
    push_w(2, jcmt_v2)
    if not remove_commit_flush:
        push_f()
    push_w(0, home_v2)
    push_f()
    push_w(2, jcmt_clr)
    push_f()

    matrix = build_crash_states_from_trace(bytes(base), events)
    failed_subsets = 0
    failed_torn = 0
    valid_states = {(1, old_val), (2, new_val)}
    for g in matrix["groups"]:
        for s in g["subset_states"]:
            if recover_tiny_journaled_copy_py(s["bytes"]) not in valid_states:
                failed_subsets += 1
        for t in g["torn_states"]:
            if recover_tiny_journaled_copy_py(t["bytes"]) not in valid_states:
                failed_torn += 1

    return {
        "format": "tiny-journaled-non-ext4-control",
        "flush_removed": remove_commit_flush,
        "subset_states_checked": matrix["total_subset_states"],
        "torn_states_checked": matrix["total_torn_states"],
        "failed_subset_states": failed_subsets,
        "failed_torn_states": failed_torn,
        "passed": (failed_subsets == 0 and failed_torn == 0),
    }


def run_crash_state_builder_unit_tests() -> dict[str, Any]:
    """Verify all required state-builder unit cases (`fos-3uj6m.1` AC #1, #2, #7, #8)."""
    base = bytes(20 * BLOCK_SIZE)

    def mk_w(seq: int, lba: int, fill: int) -> dict[str, Any]:
        blk = bytes([fill]) * BLOCK_SIZE
        return {"seq": seq, "kind": "write_block", "lba": lba, "post_block_hex": blk.hex(), "op_id": f"op-{seq}", "op_name": "write"}

    def mk_f(seq: int) -> dict[str, Any]:
        return {"seq": seq, "kind": "flush", "flushed_durably": True, "op_id": f"fl-{seq}", "op_name": "fsync"}

    # 1. No write.
    r0 = build_crash_states_from_trace(base, [])
    _require(
        r0["total_subset_states"] == 1
        and r0["total_torn_states"] == 0
        and r0["groups"][0]["subset_states"][0]["bytes"] == base,
        "no_write failed",
    )

    # 2. One write.
    r1 = build_crash_states_from_trace(base, [mk_w(1, 0, 0x11), mk_f(2)])
    _require(
        r1["total_subset_states"] == 2 and r1["total_torn_states"] == INNER_SECTOR_BOUNDARIES * 2,
        "one_write failed",
    )

    # 3. Three pending writes -> exact 8 states matching hand-written list & all durable replay images reached.
    evs3 = [mk_w(1, 0, 0xAA), mk_w(2, 1, 0xBB), mk_w(3, 2, 0xCC), mk_f(4)]
    r3 = build_crash_states_from_trace(base, evs3)
    _require(
        r3["total_subset_states"] == 8 and r3["total_torn_states"] == 3 * INNER_SECTOR_BOUNDARIES * 2,
        "three_writes count failed",
    )
    hand_8 = [
        (0x00, 0x00, 0x00),
        (0xAA, 0x00, 0x00),
        (0x00, 0xBB, 0x00),
        (0xAA, 0xBB, 0x00),
        (0x00, 0x00, 0xCC),
        (0xAA, 0x00, 0xCC),
        (0x00, 0xBB, 0xCC),
        (0xAA, 0xBB, 0xCC),
    ]
    for idx, (e0, e1, e2) in enumerate(hand_8):
        b = r3["groups"][0]["subset_states"][idx]["bytes"]
        _require(
            (b[0], b[BLOCK_SIZE], b[2 * BLOCK_SIZE]) == (e0, e1, e2),
            repr((idx, b[0], b[BLOCK_SIZE], b[2 * BLOCK_SIZE])),
        )
    sub3_shas = {s["sha256"] for s in r3["groups"][0]["subset_states"]}
    for k in range(len(evs3) + 1):
        rep_bytes = materialize_durable_cut_from_trace(base, evs3, k, verify_block_digests=False)
        _require(sha256_bytes(rep_bytes) in sub3_shas, f"missing durable replay cut {k}")

    # 4. Two flush groups.
    evs2g = [mk_w(1, 0, 0xAA), mk_w(2, 1, 0xBB), mk_f(3), mk_w(4, 2, 0xCC), mk_w(5, 3, 0xDD), mk_w(6, 4, 0xEE), mk_f(7)]
    r2g = build_crash_states_from_trace(base, evs2g)
    _require(r2g["total_groups"] == 2, f"expected 2 groups, got {r2g['total_groups']}")
    _require(len(r2g["groups"][0]["subset_states"]) == 4 and len(r2g["groups"][1]["subset_states"]) == 8, "two_flush_groups counts")
    g1_empty = r2g["groups"][1]["subset_states"][0]["bytes"]
    _require((g1_empty[0], g1_empty[BLOCK_SIZE], g1_empty[2 * BLOCK_SIZE]) == (0xAA, 0xBB, 0x00), "g1 base bytes")

    # 5. Same block written twice in one group.
    rdup = build_crash_states_from_trace(base, [mk_w(1, 5, 0xAA), mk_w(2, 5, 0xBB), mk_f(3)])
    _require([s["bytes"][5 * BLOCK_SIZE] for s in rdup["groups"][0]["subset_states"]] == [0x00, 0xAA, 0xBB, 0xBB], "dup block states")
    t_all_3 = next(
        t for t in rdup["groups"][0]["torn_states"]
        if t["write_index"] == 1 and t["sectors_kept"] == 3 and t["others_present"] is True
    )
    off5 = 5 * BLOCK_SIZE
    _require(t_all_3["bytes"][off5 : off5 + 3 * SECTOR_SIZE] == bytes([0xBB]) * (3 * SECTOR_SIZE), "torn prefix")
    _require(t_all_3["bytes"][off5 + 3 * SECTOR_SIZE : off5 + BLOCK_SIZE] == bytes([0xAA]) * (5 * SECTOR_SIZE), "torn suffix")

    # 6. Above 12 writes -> sampled deterministically with seed and size!
    big_evs = [mk_w(i + 1, i, 0x30 + i) for i in range(EXHAUSTIVE_WRITE_LIMIT + 2)] + [mk_f(EXHAUSTIVE_WRITE_LIMIT + 3)]
    sa = build_crash_states_from_trace(base, big_evs, sample_seed=0xCAFE1234, sample_size=64)
    sb = build_crash_states_from_trace(base, big_evs, sample_seed=0xCAFE1234, sample_size=64)
    _require(sa["any_sampled"] is True and sa["groups"][0]["sampled"] is True, "sampled flag")
    _require(sa["groups"][0]["sample_seed"] == 0xCAFE1234 and sa["groups"][0]["sample_size"] == 64, "sample metadata")
    _require(
        [s["sha256"] for s in sa["groups"][0]["subset_states"]] == [s["sha256"] for s in sb["groups"][0]["subset_states"]],
        "deterministic sampling",
    )

    return {
        "passed": True,
        "cases_verified": [
            "no_write",
            "one_write",
            "three_writes_hand_checked_and_durable_replay_covered",
            "two_flush_groups",
            "same_block_written_twice_in_one_group",
            "above_limit_sampled_deterministic",
        ],
    }


def run_real_ext4_mid_sync_campaign(
    binary: Path,
    root: Path,
    source_revision: str,
    *,
    sample_seed: int = 0x57010001,
    sample_size: int = DEFAULT_SAMPLE_SIZE,
    flush_group_filter: int | None = None,
) -> dict[str, Any]:
    """Run the 10-call real served ext4 mid-sync single-write subset & 7-sector tear campaign
    (`fos-3uj6m.1`), recovering each state copy first and judging all six clauses of plan §18.12.
    """
    t0 = time.monotonic()
    e2fsck_bin = find_e2fsprogs_tool("e2fsck")
    work_dir = root / "mid-sync-real-ext4"
    work_dir.mkdir(parents=True, exist_ok=True)
    img_path = work_dir / "ten-call-128.ext4"
    sock_path = work_dir / "ten-call.sock"
    trace_path = work_dir / "ten-call.trace.jsonl"

    fmt = _run_ffsd(binary, ["ext4-format", "--image", str(img_path), "--blocks", "128", "--label", "STO10MID"])
    if fmt.returncode != 0:
        raise RuntimeError(f"ext4-format failed: {fmt.stderr.decode('utf-8', errors='replace')}")
    base_bytes = img_path.read_bytes()

    a_v1 = b"alpha-v1\n"
    b_v1 = b"beta-v1\n"
    keep_v1 = b"keep-durable\n"
    a_v2 = b"alpha-v2-overwrite\n"

    calls_spec: list[tuple[str, str, list[str], bytes | None]] = [
        ("c01-mkdir-d1", "mkdir", ["mkdir", "-p", "/d1"], None),
        ("c02-mkdir-d2", "mkdir", ["mkdir", "-p", "/d2"], None),
        ("c03-write-d1-a", "write", ["write", "/d1/a.txt", "--stdin"], a_v1),
        ("c04-write-d1-b", "write", ["write", "/d1/b.txt", "--stdin"], b_v1),
        ("c05-write-d2-keep", "write", ["write", "/d2/keep.txt", "--stdin"], keep_v1),
        ("c06-overwrite-d1-a", "write", ["write", "/d1/a.txt", "--stdin"], a_v2),
        ("c07-same-dir-mv", "mv", ["mv", "/d1/b.txt", "/d1/b_same.txt"], None),
        ("c08-cross-dir-mv", "mv", ["mv", "/d1/b_same.txt", "/d2/b_moved.txt"], None),
        ("c09-rm-d1-a", "rm", ["rm", "/d1/a.txt"], None),
        ("c10-fsync", "fsync", ["fsync"], None),
    ]

    srv, _ready = _start_observed_server(
        binary,
        img_path,
        sock_path,
        trace_path,
        mount_gen=1,
        device_id="hosted-mid-sync-dev0",
        source_revision=source_revision,
        persistence_profile="honest",
    )
    try:
        for op_id, _kind, argv, payload in calls_spec:
            rc, resp = _client_op(binary, sock_path, argv, mount_gen=1, op_id=op_id, stdin_bytes=payload)
            if rc != 0 or not resp.get("ok"):
                raise RuntimeError(f"10-call op {op_id} failed: rc={rc} resp={resp}")
        _client_op(binary, sock_path, ["shutdown"], client="admin", mount_gen=1)
        if srv.wait(timeout=10) != 0:
            raise RuntimeError("ffsd serve failed to exit cleanly after 10-call workload")
    finally:
        _stop_observed_server(srv)

    _hdr, events = load_trace_jsonl(trace_path)
    flush_count = sum(1 for e in events if e.get("kind") == "flush" and e.get("flushed_durably") is True)
    legacy_cut_shas: set[str] = set()
    for cut_k in range(len(events) + 1):
        c_bytes = materialize_durable_cut_from_trace(base_bytes, events, cut_k, verify_block_digests=False)
        legacy_cut_shas.add(sha256_bytes(c_bytes))

    matrix = build_crash_states_from_trace(
        base_bytes,
        events,
        sample_seed=sample_seed,
        sample_size=sample_size,
        flush_group_filter=flush_group_filter,
    )

    if flush_group_filter is None:
        all_subset_shas = {s["sha256"] for g in matrix["groups"] for s in g["subset_states"]}
        missing_legacy = legacy_cut_shas - all_subset_shas
        if missing_legacy:
            raise RuntimeError(f"subset builder missed {len(missing_legacy)} legacy durable replay images!")

    # Allowed file-map prefixes after each of the 10 calls (each call syncs at end of call).
    prefix_by_op: list[tuple[str, dict[str, str], list[tuple[str, str, str]]]] = [
        ("c01-mkdir-d1", {}, []),
        ("c02-mkdir-d2", {}, []),
        ("c03-write-d1-a", {"/d1/a.txt": a_v1.hex()}, []),
        ("c04-write-d1-b", {"/d1/a.txt": a_v1.hex(), "/d1/b.txt": b_v1.hex()}, []),
        ("c05-write-d2-keep", {"/d1/a.txt": a_v1.hex(), "/d1/b.txt": b_v1.hex(), "/d2/keep.txt": keep_v1.hex()}, []),
        ("c06-overwrite-d1-a", {"/d1/a.txt": a_v2.hex(), "/d1/b.txt": b_v1.hex(), "/d2/keep.txt": keep_v1.hex()}, []),
        (
            "c07-same-dir-mv",
            {"/d1/a.txt": a_v2.hex(), "/d1/b_same.txt": b_v1.hex(), "/d2/keep.txt": keep_v1.hex()},
            [("/d1/b.txt", "/d1/b_same.txt", b_v1.hex())],
        ),
        (
            "c08-cross-dir-mv",
            {"/d1/a.txt": a_v2.hex(), "/d2/b_moved.txt": b_v1.hex(), "/d2/keep.txt": keep_v1.hex()},
            [("/d1/b_same.txt", "/d2/b_moved.txt", b_v1.hex())],
        ),
        ("c09-rm-d1-a", {"/d2/b_moved.txt": b_v1.hex(), "/d2/keep.txt": keep_v1.hex()}, []),
        ("c10-fsync", {"/d2/b_moved.txt": b_v1.hex(), "/d2/keep.txt": keep_v1.hex()}, []),
    ]
    known_written: dict[str, set[str]] = {
        "/d1/a.txt": {a_v1.hex(), a_v2.hex()},
        "/d1/b.txt": {b_v1.hex()},
        "/d1/b_same.txt": {b_v1.hex()},
        "/d2/b_moved.txt": {b_v1.hex()},
        "/d2/keep.txt": {keep_v1.hex()},
    }

    # Build pre-group durable prefix map for every flush group index 0..len(prefix_by_op).
    op_to_index = {op_id: idx for idx, (op_id, _, _) in enumerate(prefix_by_op)}
    all_prefixes = [{}] + [pfx for _, pfx, _ in prefix_by_op]

    recovery_cache: dict[str, dict[str, Any]] = {}
    unique_states: dict[str, bytes] = {}
    for g in matrix["groups"]:
        for st in g["subset_states"]:
            unique_states.setdefault(st["sha256"], st["bytes"])
        for st in g["torn_states"]:
            unique_states.setdefault(st["sha256"], st["bytes"])

    # Recover & observe every unique image copy in parallel across cores (100% pure/isomorphic).
    unique_items = list(unique_states.items())
    max_workers = max(1, min(8, os.cpu_count() or 4))
    if max_workers > 1 and len(unique_items) > 1:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [
                pool.submit(
                    lambda b=raw_b: _recover_copy_pair_uncached(
                        binary, b, work_dir, e2fsck_bin, threading.get_ident()
                    )
                )
                for _sha, raw_b in unique_items
            ]
            for fut in futs:
                dig, res = fut.result()
                recovery_cache[dig] = res
    else:
        for _sha, raw_b in unique_items:
            dig, res = _recover_copy_pair_uncached(binary, raw_b, work_dir, e2fsck_bin, 0)
            recovery_cache[dig] = res
    subset_counts = {"total": 0, "clean": 0, "lost_name_or_content": 0, "repairable_counters_or_bitmaps_only": 0}
    torn_counts = {"total": 0, "clean": 0, "lost_name_or_content": 0, "repairable_counters_or_bitmaps_only": 0}
    clause_counts: dict[str, dict[str, int]] = {
        "clause_a_e2fsck": {"passed": 0, "failed": 0, "did_not_run": 0},
        "clause_a_independent_parser": {"passed": 0, "failed": 0},
        "clause_b_synced_present": {"passed": 0, "failed": 0},
        "clause_c_namespace_prefix": {"passed": 0, "failed": 0},
        "clause_d_rename_atomic": {"passed": 0, "failed": 0, "lost_both_names": 0},
        "clause_e_no_unwritten_bytes": {"passed": 0, "failed": 0},
        "clause_f_unsynced_per_file": {"passed": 0, "failed": 0},
    }
    group_summaries: list[dict[str, Any]] = []
    same_dir_rename_stats: dict[str, Any] | None = None
    cross_dir_rename_stats: dict[str, Any] | None = None
    first_divergence: dict[str, Any] | None = None

    for g in matrix["groups"]:
        g_idx = g["group_index"]
        op_id = g["op_ids"][0] if g["op_ids"] else (prefix_by_op[g_idx][0] if g_idx < len(prefix_by_op) else f"group-{g_idx}")
        p_idx = op_to_index.get(op_id, min(g_idx, len(prefix_by_op) - 1))
        pre_files = {} if p_idx == 0 else prefix_by_op[p_idx - 1][1]
        post_files = prefix_by_op[p_idx][1]
        active_renames = prefix_by_op[p_idx][2]
        # Durable files that are unchanged across this call must survive; renamed/removed files may
        # legally be in either pre-call or post-call state.
        durable_unchanged = {p: h for p, h in pre_files.items() if post_files.get(p) == h}
        group_allowed = [pre_files, post_files] if pre_files != post_files else [pre_files]

        g_sub = {"total": 0, "clean": 0, "lost_name_or_content": 0, "repairable_counters_or_bitmaps_only": 0, "lost_both_rename_names": 0}
        g_torn = {"total": 0, "clean": 0, "lost_name_or_content": 0, "repairable_counters_or_bitmaps_only": 0, "lost_both_rename_names": 0}

        for bucket_name, states_list, tot_c, grp_c in (
            ("subset", g["subset_states"], subset_counts, g_sub),
            ("torn_sector", g["torn_states"], torn_counts, g_torn),
        ):
            for st in states_list:
                obs = _recover_copy_pair(binary, st["bytes"], work_dir, e2fsck_bin, recovery_cache)
                verdict = _judge_six_clauses(
                    obs,
                    allowed_prefixes=group_allowed,
                    durable_synced_files=durable_unchanged,
                    active_rename_pairs=active_renames,
                    known_written_hex_by_path=known_written,
                )
                cls = verdict["classification"]
                tot_c["total"] += 1
                tot_c[cls] += 1
                grp_c["total"] += 1
                grp_c[cls] += 1
                if verdict["lost_both_rename_names"]:
                    grp_c["lost_both_rename_names"] += 1
                    clause_counts["clause_d_rename_atomic"]["lost_both_names"] += 1

                clause_counts["clause_a_e2fsck"][verdict["clause_a"]] += 1
                clause_counts["clause_a_independent_parser"]["passed" if verdict["independent_parser_structural_ok"] else "failed"] += 1
                clause_counts["clause_b_synced_present"]["passed" if verdict["clause_b_ok"] else "failed"] += 1
                clause_counts["clause_c_namespace_prefix"]["passed" if verdict["clause_c_ok"] else "failed"] += 1
                clause_counts["clause_d_rename_atomic"]["passed" if verdict["clause_d_ok"] else "failed"] += 1
                clause_counts["clause_e_no_unwritten_bytes"]["passed" if verdict["clause_e_ok"] else "failed"] += 1
                clause_counts["clause_f_unsynced_per_file"]["passed" if verdict["clause_f_ok"] else "failed"] += 1

                if cls != "clean" and first_divergence is None:
                    first_divergence = {
                        "group_index": g_idx,
                        "op_id": op_id,
                        "state_kind": bucket_name,
                        "classification": cls,
                        "clause_a": verdict["clause_a"],
                        "reason": verdict["reason"],
                        "state_sha256": st["sha256"],
                        "detail": (
                            {"mask": st["mask"], "write_indices": st["write_indices"]}
                            if bucket_name == "subset"
                            else {
                                "write_index": st["write_index"],
                                "lba": st["lba"],
                                "sectors_kept": st["sectors_kept"],
                                "others_present": st["others_present"],
                            }
                        ),
                    }

        g_sum = {
            "group_index": g_idx,
            "op_id": op_id,
            "pending_writes": g["pending_write_count"],
            "sampled": g["sampled"],
            "sample_seed": g["sample_seed"],
            "sample_size": g["sample_size"],
            "subsets": g_sub,
            "torn_sectors": g_torn,
        }
        group_summaries.append(g_sum)
        if op_id == "c07-same-dir-mv":
            same_dir_rename_stats = g_sum
        elif op_id == "c08-cross-dir-mv":
            cross_dir_rename_stats = g_sum

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    total_failures = (
        subset_counts["lost_name_or_content"]
        + subset_counts["repairable_counters_or_bitmaps_only"]
        + torn_counts["lost_name_or_content"]
        + torn_counts["repairable_counters_or_bitmaps_only"]
    )
    if total_failures > 0:
        overall_status = "failed"
    elif e2fsck_bin is None:
        overall_status = "did_not_run"
    else:
        overall_status = "passed"

    return {
        "status": overall_status,
        "repair_owner_beads": ["fos-mhng", "fos-ea7s", "UCR-37"] if overall_status == "failed" else [],
        "repair_note": (
            "Served ext4-extent-4k-0xef53 has no journal and writes dirty blocks in ascending LBA order "
            "before one sync() flush; mid-sync power cuts leave damaged names/contents and inconsistent "
            "counters/bitmaps until FrankenFS / UCR-37 single-unit publication lands (fos-mhng, fos-ea7s)."
            if overall_status == "failed"
            else "All mid-sync subset and torn-sector states recovered cleanly."
        ),
        "calls_executed": len(calls_spec),
        "trace_events": len(events),
        "durable_flushes": flush_count,
        "legacy_durable_replay_distinct_images": len(legacy_cut_shas),
        "legacy_replay_images_all_reached": flush_group_filter is None,
        "flush_group_filter": flush_group_filter,
        "any_sampled": matrix["any_sampled"],
        "sample_seed": sample_seed,
        "sample_size": sample_size,
        "e2fsck_bin": e2fsck_bin,
        "clause_a_status": (
            "did_not_run"
            if e2fsck_bin is None
            else ("failed" if clause_counts["clause_a_e2fsck"]["failed"] > 0 else "passed")
        ),
        "unique_images_recovered": len(recovery_cache),
        "subset_states": subset_counts,
        "torn_sector_states": torn_counts,
        "clauses_a_to_f": clause_counts,
        "same_dir_rename": same_dir_rename_stats,
        "cross_dir_rename": cross_dir_rename_stats,
        "flush_groups": group_summaries,
        "first_divergence": first_divergence,
        "elapsed_ms": elapsed_ms,
    }


def _make_minimal_ext4_image(files: dict[str, bytes], block_count: int = 32) -> bytes:
    """Build a minimal structurally valid single-group 4 KiB extent ext4 image for offline unit tests."""
    img = bytearray(block_count * BLOCK_SIZE)

    def set_bit(blk_idx: int, bit_idx: int) -> None:
        img[blk_idx * BLOCK_SIZE + (bit_idx // 8)] |= 1 << (bit_idx % 8)

    # Mark metadata blocks 0..FIRST_DATA_BLOCK_NUM-1 and root dir block 12 allocated.
    next_blk = FIRST_DATA_BLOCK_NUM + 1
    used_blocks = list(range(FIRST_DATA_BLOCK_NUM)) + [FIRST_DATA_BLOCK_NUM]
    used_inodes = list(range(1, EXT4_GOOD_OLD_FIRST_INO))

    file_entries: list[tuple[int, str, bytes, int | None]] = []
    next_ino = EXT4_GOOD_OLD_FIRST_INO
    for raw_path, content in sorted(files.items()):
        name = raw_path.lstrip("/")
        _require("/" not in name and len(name) > 0, f"only root-level test paths supported: {raw_path}")
        ino = next_ino
        next_ino += 1
        used_inodes.append(ino)
        data_blk: int | None = None
        if content:
            _require(len(content) <= BLOCK_SIZE, "test file exceeds 1 block")
            data_blk = next_blk
            next_blk += 1
            used_blocks.append(data_blk)
            img[data_blk * BLOCK_SIZE : data_blk * BLOCK_SIZE + len(content)] = content
        file_entries.append((ino, name, content, data_blk))

    for b in used_blocks:
        set_bit(BLOCK_BITMAP_BLOCK, b)
    for ino in used_inodes:
        set_bit(INODE_BITMAP_BLOCK, ino - 1)

    free_blocks = block_count - len(used_blocks)
    free_inodes = EXT4_INODES_PER_GROUP - len(used_inodes)

    # Superblock at offset 1024.
    sb = EXT4_SB_OFFSET
    struct.pack_into("<IIII", img, sb + 0x00, EXT4_INODES_PER_GROUP, block_count, 0, free_blocks)
    struct.pack_into("<III", img, sb + 0x10, free_inodes, 0, 2)
    struct.pack_into("<III", img, sb + 0x20, EXT4_BLOCKS_PER_GROUP, EXT4_BLOCKS_PER_GROUP, EXT4_INODES_PER_GROUP)
    struct.pack_into("<H", img, sb + 0x38, EXT4_MAGIC)
    struct.pack_into("<H", img, sb + 0x58, EXT4_INODE_SIZE)
    struct.pack_into("<III", img, sb + 0x5C, 0, EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS, 0)
    img[sb + 0x78 : sb + 0x78 + 8] = b"W4UNITFS"

    # Block group descriptor table at block 1.
    bg = BGDT_BLOCK * BLOCK_SIZE
    struct.pack_into("<III", img, bg + 0x00, BLOCK_BITMAP_BLOCK, INODE_BITMAP_BLOCK, INODE_TABLE_START_BLOCK)
    struct.pack_into("<HHH", img, bg + 0x0C, free_blocks, free_inodes, 1)

    def write_inode(ino: int, mode: int, size: int, links: int, phys_blk: int | None) -> None:
        per_blk = BLOCK_SIZE // EXT4_INODE_SIZE
        idx = ino - 1
        off = (INODE_TABLE_START_BLOCK + idx // per_blk) * BLOCK_SIZE + (idx % per_blk) * EXT4_INODE_SIZE
        struct.pack_into("<H", img, off + 0x00, mode)
        struct.pack_into("<I", img, off + 0x04, size)
        struct.pack_into("<H", img, off + 0x1A, links)
        struct.pack_into("<I", img, off + 0x1C, (BLOCK_SIZE // 512) if phys_blk is not None else 0)
        struct.pack_into("<I", img, off + 0x20, 0x0008_0000)
        entries = 1 if phys_blk is not None else 0
        struct.pack_into("<HHHH", img, off + 0x28, EXT4_EXTENT_MAGIC, entries, 4, 0)
        if phys_blk is not None:
            struct.pack_into("<IHHI", img, off + 0x28 + 12, 0, 1, 0, phys_blk)

    write_inode(EXT4_ROOT_INO, EXT4_S_IFDIR | 0o755, BLOCK_SIZE, 2, FIRST_DATA_BLOCK_NUM)
    for ino, _name, content, data_blk in file_entries:
        write_inode(ino, EXT4_S_IFREG | 0o644, len(content), 1, data_blk)

    # Root directory block entries.
    dir_entries: list[tuple[int, int, bytes]] = [(EXT4_ROOT_INO, 2, b"."), (EXT4_ROOT_INO, 2, b"..")]
    for ino, name, _content, _blk in file_entries:
        dir_entries.append((ino, 1, name.encode("utf-8")))
    dir_off = FIRST_DATA_BLOCK_NUM * BLOCK_SIZE
    cursor = 0
    for idx, (ino, ftype, nbytes) in enumerate(dir_entries):
        is_last = idx == len(dir_entries) - 1
        rec_len = (BLOCK_SIZE - cursor) if is_last else ((8 + len(nbytes) + 3) & ~3)
        struct.pack_into("<IHBB", img, dir_off + cursor, ino, rec_len, len(nbytes), ftype)
        img[dir_off + cursor + 8 : dir_off + cursor + 8 + len(nbytes)] = nbytes
        cursor += rec_len

    return bytes(img)


def run_wave4_judge_hardening_unit_tests() -> dict[str, Any]:
    """Offline positive + planted-negative regression suite covering S1-S7 hardening."""
    base_bytes = _make_minimal_ext4_image({})
    payload = b"wave4-durable-payload\n"
    after_write = _make_minimal_ext4_image({"/a.txt": payload})
    after_mv = _make_minimal_ext4_image({"/b.txt": payload})
    base_parsed = parse_ext4_readonly(base_bytes)
    write_parsed = parse_ext4_readonly(after_write)
    mv_parsed = parse_ext4_readonly(after_mv)
    _require(base_parsed["structural_valid"] and write_parsed["structural_valid"] and mv_parsed["structural_valid"], "synthetic ext4 invalid")
    _require(write_parsed["files_hex"] == {"/a.txt": payload.hex()}, repr(write_parsed))
    _require(mv_parsed["files_hex"] == {"/b.txt": payload.hex()}, repr(mv_parsed))

    def _build_trace(
        src_img: bytes,
        dst_img: bytes,
        *,
        op_id: str,
        op_name: str,
        profile: str = "honest",
        flushed_durably: bool = True,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        hdr = {
            "record": "header",
            "source_revision": "rev-w4",
            "engine": "ffsd-ext4-fs",
            "features": base_parsed["features"],
            "transport": "unix-socket",
            "embedding": "Hosted",
            "persistence_profile": profile,
            "format": base_parsed["detected_format"],
            "geometry": base_parsed["geometry"],
            "owner_pid": 4242,
            "device_id": "dev-w4-primary",
            "mount_gen": 1,
            "base_image_digest": blake3_hex(src_img),
        }
        evs: list[dict[str, Any]] = []
        seq = 0
        dur_dig = blake3_hex(src_img)
        for lba in range(len(src_img) // BLOCK_SIZE):
            pre = src_img[lba * BLOCK_SIZE : (lba + 1) * BLOCK_SIZE]
            post = dst_img[lba * BLOCK_SIZE : (lba + 1) * BLOCK_SIZE]
            if pre != post:
                seq += 1
                evs.append({
                    "record": "event",
                    "seq": seq,
                    "kind": "write_block",
                    "lba": lba,
                    "post_block_hex": post.hex(),
                    "pre_block_digest": blake3_hex(pre),
                    "post_block_digest": blake3_hex(post),
                    "durable_prefix_digest": dur_dig,
                    "flushed_durably": False,
                    "sync_debt": 1,
                    "op_id": op_id,
                    "client_id": "c1",
                    "op_name": op_name,
                    "mount_gen": 1,
                    "owner_pid": 4242,
                    "device_id": "dev-w4-primary",
                })
        seq += 1
        final_dur = blake3_hex(dst_img if flushed_durably else src_img)
        evs.append({
            "record": "event",
            "seq": seq,
            "kind": "flush",
            "flushed_durably": flushed_durably,
            "sync_debt": 0 if flushed_durably else 1,
            "durable_prefix_digest": final_dur,
            "op_id": op_id,
            "client_id": "c1",
            "op_name": op_name,
            "mount_gen": 1,
            "owner_pid": 4242,
            "device_id": "dev-w4-primary",
        })
        return hdr, evs

    hdr_w, evs_w = _build_trace(base_bytes, after_write, op_id="op-w1", op_name="write")
    reader_w = {
        "reader_kind": "cross_process_spec_observer",
        "reader_tool": "sto_recovery_judge.py",
        "source_revision": "rev-w4",
        "image_sha256": sha256_bytes(after_write),
        "detected_format": write_parsed["detected_format"],
        "structural_valid": True,
        "status": "passed",
        "files_hex": write_parsed["files_hex"],
        "external_e2fsprogs": {"status": "did_not_run"},
    }
    ack_w = {
        "op_id": "op-w1",
        "client_id": "c1",
        "mount_gen": 1,
        "op_name": "write",
        "path": "/a.txt",
        "expected_hex": payload.hex(),
        "byte_len": len(payload),
        "outcome": "applied",
        "sync_acknowledged": True,
    }
    clog_w = {
        "source_revision": "rev-w4",
        "device_id": "dev-w4-primary",
        "mount_gen": 1,
        "owner_pid": 4242,
        "workload_boundary_complete": True,
        "calls": [ack_w],
    }
    clean_kw: dict[str, Any] = dict(
        declared_source_revision="rev-w4",
        declared_engine="ffsd-ext4-fs",
        declared_features=hdr_w["features"],
        declared_transport="unix-socket",
        declared_embedding="Hosted",
        declared_format=hdr_w["format"],
        declared_geometry=hdr_w["geometry"],
        declared_mount_gen=1,
        declared_owner_pid=4242,
        base_bytes=base_bytes,
        cut_bytes=after_write,
        trace_header=hdr_w,
        trace_events=evs_w,
        cut_index=len(evs_w),
        executed_cuts=None,
        executed_cut_evidence=None,
        acknowledged_ops=[ack_w],
        independent_client_log=clog_w,
        reader_obs=reader_w,
    )

    # Positive control: clean trace passes and does NOT claim external_e2fsprogs_credit with spec observer.
    v_ok = evaluate_bound_evidence(**clean_kw)
    _require(v_ok["status"] == "passed" and v_ok["independent_recovery_credit"] is True and v_ok["external_e2fsprogs_credit"] is False, repr(v_ok))

    # S1: Unknown reader_kind rejected in both reader_obs and executed_cut_evidence; external_e2fsprogs_credit requires reader_kind == external_e2fsprogs.
    v_bad_rk = evaluate_bound_evidence(**{**clean_kw, "reader_obs": {**reader_w, "reader_kind": "forged_reader"}})
    _require(v_bad_rk["status"] == "failed" and "producer_decoder_not_independent" in v_bad_rk["rejections"], repr(v_bad_rk))
    v_spoof_ext = evaluate_bound_evidence(
        **{**clean_kw, "reader_obs": {**reader_w, "external_e2fsprogs": {"status": "passed"}}}
    )
    _require(v_spoof_ext["external_e2fsprogs_credit"] is False, repr(v_spoof_ext))
    cut_shas = _durable_cut_sha256_all(base_bytes, evs_w)
    bad_cut_evs = [
        {"cut_index": i + 1, "image_sha256": sha, "reader_kind": "bogus_reader", "status": "passed", "structural_valid": True}
        for i, sha in enumerate(cut_shas)
    ]
    v_bad_cut_rk = evaluate_bound_evidence(**{**clean_kw, "executed_cut_evidence": bad_cut_evs})
    _require(v_bad_cut_rk["status"] == "failed" and "producer_decoder_not_independent" in v_bad_cut_rk["rejections"], repr(v_bad_cut_rk))

    # S2: Unknown persistence_profile fails closed.
    v_bad_prof = evaluate_bound_evidence(**{**clean_kw, "trace_header": {**hdr_w, "persistence_profile": "made-up-profile"}})
    _require(v_bad_prof["status"] == "failed" and "invalid_persistence_profile" in v_bad_prof["rejections"], repr(v_bad_prof))

    # S3: Unchecked write (lacking expected_hex) earns ZERO recovery credit and returns did_not_run in both modes!
    unchecked_ack = {
        "op_id": "op-w1", "client_id": "c1", "mount_gen": 1, "op_name": "write",
        "path": "/a.txt", "byte_len": 0, "outcome": "applied", "sync_acknowledged": True,
    }
    # Hollow write + empty recovered files (matches Rust write_ack_without_expected_content_returns_did_not_run):
    # previously slipped through as passed; now returns did_not_run with zero credit!
    v_unchk_log = evaluate_bound_evidence(
        **{
            **clean_kw,
            "acknowledged_ops": [unchecked_ack],
            "independent_client_log": {**clog_w, "calls": [unchecked_ack]},
            "reader_obs": {**reader_w, "files_hex": {}},
        }
    )
    _require(
        v_unchk_log["status"] == "did_not_run"
        and v_unchk_log["hosted_served_recovery_credit"] is False
        and v_unchk_log["independent_recovery_credit"] is False
        and any(r.startswith("unchecked_operation_evidence:") for r in v_unchk_log["rejections"]),
        repr(v_unchk_log),
    )
    # Fallback mode (independent_client_log=None): hollow write earns zero credit and returns did_not_run!
    v_unchk_fb = evaluate_bound_evidence(
        **{
            **clean_kw,
            "acknowledged_ops": [unchecked_ack],
            "independent_client_log": None,
            "reader_obs": {**reader_w, "files_hex": {}},
        }
    )
    _require(
        v_unchk_fb["status"] == "did_not_run"
        and v_unchk_fb["hosted_served_recovery_credit"] is False
        and any(r.startswith("unchecked_operation_evidence:") for r in v_unchk_fb["rejections"]),
        repr(v_unchk_fb),
    )

    # S3: Fallback mv checks destination path + source absence (not old source path).
    hdr_mv, evs_mv = _build_trace(after_write, after_mv, op_id="op-mv1", op_name="mv")
    reader_mv = {
        **reader_w,
        "image_sha256": sha256_bytes(after_mv),
        "files_hex": mv_parsed["files_hex"],
    }
    ack_mv = {
        "op_id": "op-mv1", "client_id": "c1", "mount_gen": 1, "op_name": "mv",
        "path": "/a.txt", "dst_path": "/b.txt", "expected_hex": payload.hex(),
        "byte_len": len(payload), "sync_acknowledged": True,
    }
    v_mv_ok = evaluate_bound_evidence(
        **{
            **clean_kw,
            "base_bytes": after_write,
            "cut_bytes": after_mv,
            "trace_header": hdr_mv,
            "trace_events": evs_mv,
            "cut_index": len(evs_mv),
            "acknowledged_ops": [ack_mv],
            "independent_client_log": None,
            "reader_obs": reader_mv,
        }
    )
    _require(v_mv_ok["status"] == "passed" and v_mv_ok["independent_recovery_credit"] is True, repr(v_mv_ok))

    # S3: Dishonest primary with empty/missing device_id replica or vacuous acknowledged_ops rejected!
    hdr_dish, evs_dish = _build_trace(base_bytes, after_write, op_id="op-w1", op_name="write", profile="dishonest-drop-flush", flushed_durably=False)
    v_bad_rep = evaluate_bound_evidence(
        **{
            **clean_kw,
            "cut_bytes": base_bytes,
            "trace_header": hdr_dish,
            "trace_events": evs_dish,
            "cut_index": len(evs_dish),
            "reader_obs": {**reader_w, "image_sha256": sha256_bytes(base_bytes), "files_hex": {}},
            "replica": {"device_id": "   ", "structural_valid": True, "files_hex": write_parsed["files_hex"]},
        }
    )
    _require(v_bad_rep["status"] == "failed" and "invalid_replica_evidence" in v_bad_rep["rejections"], repr(v_bad_rep))

    # Honest primary that lost an acknowledged file CANNOT be masked by an independent replica!
    v_honest_masked = evaluate_bound_evidence(
        **{
            **clean_kw,
            "reader_obs": {**reader_w, "files_hex": {}},
            "replica": {"device_id": "dev-w4-replica-2", "structural_valid": True, "files_hex": write_parsed["files_hex"]},
        }
    )
    _require(
        v_honest_masked["status"] == "failed"
        and v_honest_masked["independent_recovery_credit"] is False
        and any(r.startswith("lost_acknowledged_write:") for r in v_honest_masked["rejections"]),
        repr(v_honest_masked),
    )

    # Concurrent partial-order fail-closed checks: inverted/bool intervals -> failed; hollow write / unseeded mv -> did_not_run.
    c_inv = evaluate_concurrent_partial_order(
        [{"client_id": "a", "op_id": "x1", "op_name": "write", "path": "/x", "expected_hex": b"x".hex(), "invoke_order": 5, "complete_order": 2}],
        {"/x": b"x".hex()},
    )
    _require(c_inv["status"] == "failed" and "invoke_order_after_complete_order" in str(c_inv["reason"]), repr(c_inv))
    c_bool = evaluate_concurrent_partial_order(
        [{"client_id": "a", "op_id": "x1", "op_name": "write", "path": "/x", "expected_hex": b"x".hex(), "invoke_order": True, "complete_order": 2}],
        {"/x": b"x".hex()},
    )
    _require(c_bool["status"] == "failed" and "non_integer_order" in str(c_bool["reason"]), repr(c_bool))
    c_hollow = evaluate_concurrent_partial_order(
        [{"client_id": "a", "op_id": "x1", "op_name": "write", "path": "/x", "invoke_order": 1, "complete_order": 2}],
        {},
    )
    _require(c_hollow["status"] == "did_not_run", repr(c_hollow))
    c_unseeded_mv = evaluate_concurrent_partial_order(
        [{"client_id": "a", "op_id": "m1", "op_name": "mv", "path": "/missing", "dst_path": "/dst", "invoke_order": 1, "complete_order": 2}],
        {},
    )
    _require(c_unseeded_mv["status"] == "did_not_run", repr(c_unseeded_mv))

    # S4: Negative/bool LBA, unknown event kind, tampered durable_prefix_digest, intra-span op_name conflict!
    for bad_ev in (
        {**evs_w[0], "lba": -1},
        {**evs_w[0], "lba": True},
        {**evs_w[0], "kind": "unknown_kind"},
    ):
        raised = False
        try:
            materialize_durable_cut_from_trace(base_bytes, [bad_ev], 1)
        except ValueError:
            raised = True
        _require(raised, f"expected ValueError for {bad_ev}")
        raised_all = False
        try:
            _durable_cut_sha256_all(base_bytes, [bad_ev])
        except ValueError:
            raised_all = True
        _require(raised_all, f"expected ValueError in _durable_cut_sha256_all for {bad_ev}")
    tampered_dur_ev = {**evs_w[-1], "durable_prefix_digest": "blake3:" + ("0" * 64)}
    raised_dur = False
    try:
        materialize_durable_cut_from_trace(base_bytes, [*evs_w[:-1], tampered_dur_ev], len(evs_w))
    except ValueError:
        raised_dur = True
    _require(raised_dur, "expected ValueError for tampered durable_prefix_digest")
    conflict_evs = [dict(e) for e in evs_w]
    conflict_evs[-1]["op_name"] = "rm"
    v_conf = evaluate_bound_evidence(**{**clean_kw, "trace_events": conflict_evs})
    _require(
        v_conf["status"] == "failed" and any(r.startswith("operation_kind_mismatch:") for r in v_conf["rejections"]),
        repr(v_conf),
    )

    # S6: Strict JSON loader rejects duplicate keys, NaN, duplicate headers, unknown record kinds!
    for bad_txt in ('{"a":1,"a":2}', '{"a":NaN}'):
        got_err = False
        try:
            _loads_strict(bad_txt)
        except ValueError:
            got_err = True
        _require(got_err, f"expected strict JSON failure on {bad_txt}")
    with tempfile.TemporaryDirectory(prefix="fos-sto-u-", dir=os.getenv("BIG_SCRATCH") or None) as td:
        dup_hdr = Path(td) / "dup_hdr.jsonl"
        dup_hdr.write_text('{"record":"header"}\n{"record":"header"}\n', encoding="utf-8")
        unk_rec = Path(td) / "unk_rec.jsonl"
        unk_rec.write_text('{"record":"header"}\n{"record":"bogus"}\n', encoding="utf-8")
        for p in (dup_hdr, unk_rec):
            got_err = False
            try:
                load_trace_jsonl(p)
            except ValueError:
                got_err = True
            _require(got_err, f"expected load_trace_jsonl failure on {p.name}")

    return {
        "passed": True,
        "cases_verified": [
            "clean_positive_control",
            "s1_reader_kind_allowlist_and_external_e2_gate",
            "s2_persistence_profile_allowlist",
            "s3_unchecked_operation_zero_credit_and_fallback_mv_and_replica_device_id",
            "s4_lba_kind_durable_prefix_and_intraspan_op_conflict",
            "s6_strict_json_and_trace_record_validation",
        ],
    }


def _select_socket_scratch_dir() -> str:
    big = os.getenv("BIG_SCRATCH")
    if big and Path(big).is_dir():
        probe = str(Path(big) / "fos-judge-xxxxxxxx/mid-sync-real-ext4/ten-call.sock")
        if len(probe.encode("utf-8")) < 100:
            return big
    return "/tmp"


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_obs = sub.add_parser("observe-image")
    p_obs.add_argument("--image", required=True)
    p_obs.add_argument("--source-revision", default="unknown")

    p_self = sub.add_parser("self-test")
    p_self.add_argument("--bin", required=True)

    sub.add_parser("unit-test")

    args = parser.parse_args()
    if args.cmd == "unit-test":
        builder_res = run_crash_state_builder_unit_tests()
        tiny_ok = run_tiny_journaled_control_py(remove_commit_flush=False)
        tiny_mut = run_tiny_journaled_control_py(remove_commit_flush=True)
        _require(tiny_ok["passed"] is True, repr(tiny_ok))
        _require(tiny_mut["passed"] is False, repr(tiny_mut))
        wave4_res = run_wave4_judge_hardening_unit_tests()
        print(
            json.dumps(
                {
                    "status": "passed",
                    "builder_units": builder_res,
                    "tiny_journaled_clean": tiny_ok,
                    "tiny_journaled_missing_flush": tiny_mut,
                    "wave4_hardening": wave4_res,
                },
                sort_keys=True,
            )
        )
        return 0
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
    root = Path(tempfile.mkdtemp(prefix="fos-judge-", dir=_select_socket_scratch_dir())).resolve()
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
