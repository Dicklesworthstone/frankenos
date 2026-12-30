#!/usr/bin/env python3
"""REL.01 G1 + G2 integrated E2E harness (`fos-h47gg` / `fos-y6wn`, `fos-d7m2e` / `fos-lax0`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-image` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_rel01_e2e.py --bin <path-to-fos-image>

Clean setup & teardown:
  Hosted checks use disposable 512 KiB GPT images. The optional guest run
  retains each attempt's generated disks and console in Frame scratch.

Evidence honesty (Doctrine C5):
  Default checks are Hosted. Supply --efi-x86_64 PATH --efi-aarch64 PATH for
  separate Native observations of the generated validation disks. Supply
  --program-x86_64 PATH and --program-aarch64 PATH for Linux program cases.
  The raw slot is verified on the host.

Landing lane (fos-h47gg.1):
  --arch ISA --efi PATH runs only that ISA's Native disk cases. Each disk's ESP
  loader must be the checked EFI byte for byte, and the static stack bound is
  recomputed on those bytes. Under FOS_FRAME_RUN each case prints one
  `row=rel01` line bound to the run, the tree, the EFI, the builder, the
  firmware and the variable-store template. After the firmware hands over, a
  guest whose serial output stays silent for --timeout seconds, or that runs past
  the 120 s cap, fails (fos-t9jbc); QEMU stopped by a signal the harness did not
  send did not run.
"""

from __future__ import annotations

import argparse
from collections import Counter
import base64
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from typing import Any, Callable, Iterator, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from check_frm01 import staging_inputs
from check_lab06 import host_held
import rel01_milestone_observer as milestones

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-p3h-generate-both-arches-and-reject-swapped-payloads", "fos-p3h"),
    ("fos-4877-overlapping-slot-extents-refused-before-mount", "fos-4877"),
    ("fos-01nn-deterministic-signed-sidecar-and-offset-tamper-refused", "fos-01nn"),
    ("fos-m521-layout-identity-mismatch-and-journal-trial-recovery", "fos-m521"),
    ("fos-y6wn-cli-disposable-loop-image-build-verify-and-swap-refusal", "fos-y6wn"),
    ("fos-lax0-cli-deterministic-rebuild-and-layout-mismatch-refusal", "fos-lax0"),
)


def _scratch_dir() -> str | None:
    return os.getenv("BIG_SCRATCH") or None


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def parse_json_object(raw: str) -> dict[str, Any]:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _text_leaks_canary(text: str, canary: str) -> bool:
    if not canary or not text:
        return False
    if canary in text:
        return True
    if "\\u" in text:
        unescaped = _UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
        if canary in unescaped:
            return True
    return False


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _eq_int(value: Any, expected: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value == expected


def _decode_partial(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def run_bin(
    bin_path: Path, args: list[str], canary: str
) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_REL01_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), *args],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        out = _decode_partial(exc.stdout)
        err = _decode_partial(exc.stderr)
        if _text_leaks_canary(out, canary) or _text_leaks_canary(err, canary):
            raise ValueError("canary leaked before timeout") from exc
        raise
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = _text_leaks_canary(out, canary) or _text_leaks_canary(err, canary)
    return proc.returncode, out, err, elapsed_ms, leaked


def partition_start(image: bytes, wanted: str) -> int:
    """The first byte of a partition, found independently in the primary GPT."""
    entry = 2 * 512
    if len(image) < entry + 128 * 128:
        raise ValueError(f"truncated GPT image while looking for {wanted}")
    for offset in range(entry, entry + 128 * 128, 128):
        try:
            name = image[offset + 56:offset + 128].decode("utf-16-le").rstrip("\0")
        except UnicodeDecodeError:
            continue
        if name == wanted:
            first = int.from_bytes(image[offset + 32:offset + 40], "little")
            last = int.from_bytes(image[offset + 40:offset + 48], "little")
            if first >= 32 and first + 16 <= last and (last + 1) * 512 <= len(image):
                return first * 512
    raise ValueError(f"missing or undersized {wanted} in built image")


def cold_partition_start(image: bytes) -> int:
    return partition_start(image, "COLD-JOURNAL")


# `MAX_ATTEMPT_LEN` of fos-boot's cfg.rs. An attempt is `rel01-`, 32 digits, the architecture and the case.
MAX_ATTEMPT = 64


def prepare_esp(root: Path, arch: str, efi: bytes, attempt: str, *, bad_mac: bool = False) -> bytes:
    """Use FRM's validation volume as a build input. Never boot the source disk."""
    import test_frm02_e2e as frame

    if len(attempt) > MAX_ATTEMPT:
        raise ValueError(f"the loader takes no attempt of {len(attempt)} characters: {attempt}")
    name = {"x86_64": b"BOOTX64 EFI", "aarch64": b"BOOTAA64EFI"}[arch]
    wire = frame.frm01.encode_boot_info(staging_inputs(arch)[0])
    cfg = f"attempt={attempt}\nprobe_boot_info=1\n".encode("ascii")
    serial = int.from_bytes(hashlib.sha256(efi + cfg).digest()[:4], "little")
    case = f"fos-n2tl3-{arch}-journal-mac" if bad_mac else "selected"
    source = frame.build_fat16_esp_image(
        root / "input.img", efi, name, cfg, frame.probe_inputs(arch, wire, case),
        disk_signature=serial, data=False,
    )
    first, length, _, _ = frame.boot_volume(source)
    return source.read_bytes()[first * 512:(first + length) * 512]


RAW_REFUSALS = {
    "raw-missing": "raw_missing",
    "raw-selector": "raw_selector",
    "raw-journal": "raw_mac",
    "raw-payload": "raw_digest",
}
# fos-n2tl3: every generated disk seals the loader's own init at /sbin/init. Only a release key the
# owner's dev root certified may run it. A selector whose certificate comes from the public fixture
# key or from any other signer is refused before firmware exit, on every machine.
AUTHORITY_REFUSALS = {
    "fixture-root": "raw_authority",
    "impostor-root": "raw_authority",
}
GUEST_ARCHES = ("x86_64", "aarch64")
GUEST_CASES = ("clean-1", "clean-2", "journal-mac", *RAW_REFUSALS, *AUTHORITY_REFUSALS)
# The owner's local dev root (§22.9, DEC-66). Agents sign with it through openssl alone and never
# read, copy or move it. Its cases are due only while the loader embeds its public half: the sealed
# init runs and exits 0, and a sealed init with its first data byte inverted exits 6 at check 6.
DEV_ROOT_KEY = Path.home() / ".config" / "frankenos" / "qemu-dev-root.pem"
# fos-nfxov: two more slots seal the loader's console service beside the client that calls it. Intact,
# every request is served. With the service's first data byte inverted the console refuses its request,
# so the client exits 6: the loader's own copy would have served it.
SERVED_CASES = ("dev-served", "dev-served-bad")
DEV_ROOT_CASES = ("dev-root", "dev-root-init", *SERVED_CASES)
# fos-a5chj: these slots seal no init. They pin a Linux program, built for *-unknown-linux-musl and
# otherwise unchanged, that the guest reads from its own ext4 volume. Under the grant it runs and
# exits 0; with one code byte inverted, or cut in half, it is refused before it starts; without the
# grant the same slot runs nothing from the volume.
# fos-7tr81.1: with the intact program, a volume whose features say that its journal has to be replayed,
# or that it is laid out as today's mkfs.ext4 does by default, is refused and left as it was.
# fos-9xdjs.1: `dev-linux-lost` runs the program's `lost` part, on a disk that fails every write to the
# blocks of two files.
# fos-gmu0o.17: `dev-linux-cut` runs its `cut` part. QEMU logs each write, and the harness looks at the disk
# as a power cut after any of them would leave it.
# fos-wzf29: `dev-linux-tree` runs its `tree` part, which makes directories in each other and removes them all.
# fos-gmu0o.3.10: then processes lock one file against each other, and the file goes too.
# fos-sqciw: `dev-linux-limited` runs its `limited` part in a slot whose signed limits count the changes to files
# and name no place to send to. Nothing in the guest keeps an intent through a crash, so each effect is refused.
# The machine then starts again from the disk it has written. `dev-linux-killed` runs its `killed` part, which kills
# a child that waits for an answer on the one connection that its slot allows.
# fos-no9pa: `dev-linux-udp` runs its `datagrams` part. The guest's card ends at `WholeNetwork` then.
# fos-gmu0o.3.3: `dev-linux-memory` runs its `exhaust` part, whose children use up the memory of the machine.
PROGRAM_PATH = "bin/hello"
PROGRAM_ARGS = ("two words",)
VOLUME_FEATURES = {"dev-linux-recover": (0x3C, 0x46, 0x2), "dev-linux-64bit": (0x3C, 0x2C2, 0x46B)}
PROGRAM_REFUSALS = {"dev-linux-code": "loaded_digest", "dev-linux-short": "loaded_elf",
                    "dev-linux-recover": "ext4_needs_recovery", "dev-linux-64bit": "ext4_64bit"}
PROGRAM_CASES = ("dev-linux", "dev-linux-files", "dev-linux-lost", "dev-linux-cut", "dev-linux-tree",
                 "dev-linux-limited", "dev-linux-killed", "dev-linux-udp", "dev-linux-memory", *PROGRAM_REFUSALS,
                 "linux-withheld")
RESTARTED = ("dev-linux-limited",)
GRANTED_CASES = (*DEV_ROOT_CASES, *PROGRAM_CASES[:-1])
# fos-9xdjs.3: with `files`, the program lists a directory of three blocks and removes some files on the way.
# These are its names and which file each belongs to: 200 names for 100 files, and in the second block
# two names of one more file, too long for a path in the guest. Of the names it removes, the last is the
# first of the third block. One file loses both of its names, and one keeps the other.
MANY = {name: 100 if name[0] == "n" else int(name[:3]) % 100
        for name in (*(f"{i:03}".ljust(43, "-") for i in range(100)), "n" * 65, "n" * 255,
                     *(f"{i:03}".ljust(43, "-") for i in range(100, 200)))}
MANY_REMOVED = tuple(number.ljust(43, "-") for number in ("050", "060", "150"))
MAGIC = b"\x7fELF"
# fos-p3cu: QEMU's network stays closed to the host and the internet, but for one service at the
# gateway's address. QEMU moves its own to the spare one and starts `tcp_peer` for a connection.
# fos-sqciw: the slot's signed limits name that service and the port next to it, where nobody listens.
TCP_UPLOAD = bytes(i % 251 for i in range(300_000))
TCP_SPARE_GATEWAY = "10.0.2.9"


def big_line() -> bytes:
    """fos-1njuo: what the program says of the more than 2 MiB of xorshift numbers its file holds, and
    of a heap of more than 2 MiB made from them; both of its heaps come all zero."""
    m32, m64 = (1 << 32) - 1, (1 << 64) - 1
    table, x = [], 0x9E3779B9
    for _ in range(528 * 1024):
        x ^= (x << 13) & m32
        x ^= x >> 17
        x ^= (x << 5) & m32
        table.append(x)
    heap = 0
    for i in range(270_000):
        heap = ((heap << 5 | heap >> 59) & m64) ^ (table[i % len(table)] * (i + 1))
    return f"big: table={sum(table)} heap={heap:016x} zero=true again=true\n".encode("ascii")


PROGRAM_OUTPUT = (
    b'hello from std: [("blue", 1), ("fish", 4), ("one", 1), ("red", 1), ("two", 1)] '
    + f"roots={sum(math.sqrt(n) for n in range(1, 65)):.6f} ".encode("ascii")
    # fos-6e1q9: its name is the path under which it finds itself, not the one from the volume's root.
    + f"args={json.dumps(['/data/' + PROGRAM_PATH, *PROGRAM_ARGS])}\n".encode("ascii")
    + b"heap sum=134209536 monotonic=true\n"
    + big_line()
    + f'own file: {json.dumps([PROGRAM_PATH.rpartition("/")[2]])} magic={list(MAGIC)} whole=true\n'.encode("ascii")
    # fos-mgrdz: the program's clock over a sleep of a second, as `tcp_peer` and the guest saw it.
    + f'tcp: "{len(TCP_UPLOAD)} bytes clock=true {hashlib.sha256(TCP_UPLOAD).hexdigest()}" '.encode("ascii")
    + b'slept=1 closed="connection refused" denied=["permission denied", "permission denied"]\n'
    # fos-tak1: the same file twice as a child, from `posix_spawn` and from `fork`.
    + b'children: [(Some(7), true), (Some(7), true)] missing="entity not found"\n')
FILES_OUTPUT = (b'many files: all=true right=3 long=[65, 255] still=199 rmdir="directory not empty"\n'
    # fos-mgrdz: a nap while a child sleeps. fos-m9w0: the next child is killed in its sleep.
    b"naps: woke first=true child=Some(7) later=true killed=Some(9)\n"
    # fos-3k4gv: a nap while a child computes for ever, then two at work at the same time.
    b"busy: woke first=true killed=Some(9) same=[true, true]\n"
    # fos-9xdjs.2: what /proc, /sys and /dev say about the program, against what it knows of itself. The
    # same file prints this line on Linux too, when it is started with `zone`.
    b"zone: right=41 wrong=[]\n")


def tcp_args(gateway: str, observer: milestones.LiveObserver | None = None) -> list[str]:
    """The QEMU arguments that put `tcp_peer` in the guest's reach, at `gateway`."""
    args = [sys.executable, "-IB", str(Path(__file__).resolve()), "--tcp-peer"]
    if observer is not None:
        args.extend([str(observer.path.parent), observer.binding.binding_digest])
    peer = shlex.join(args)
    return ["-set", f"netdev.n0.host={TCP_SPARE_GATEWAY}",
            "-set", f"netdev.n0.guestfwd=tcp:{gateway}:7-cmd:{peer}"]


# fos-sqciw: the signed limits of a slot, and where all that its machine sends goes. QEMU writes down every frame
# on the guest's wire. The ARP is the kernel's own, at boot, and shows that QEMU does.
SLOT_LIMITS = {"dev-linux": ("--net-sink", "10.0.2.2:7", "--net-sink", "10.0.2.2:8"),
               "dev-linux-limited": ("--fs-uses", "64"),
               "dev-linux-killed": ("--net-sink", "10.0.2.2:7", "--net-uses", "1"),
               "dev-linux-udp": tuple(word for place in ("10.0.2.3:53", "10.0.2.2:7", "10.0.2.2:8", "10.0.2.2:9")
                                      for word in ("--net-sink", place))}
SENT = {"dev-linux": ["arp", "tcp 10.0.2.2:7", "tcp 10.0.2.2:8"], "dev-linux-killed": ["arp", "tcp 10.0.2.2:7"],
        "dev-linux-udp": ["arp", "tcp 10.0.2.2:7", "tcp 10.0.2.2:8", "tcp 10.0.2.2:9",
                          "udp 10.0.2.2:7", "udp 10.0.2.2:8", "udp 10.0.2.2:9",
                          "udp 10.0.2.3:53"]}
HELD = b"held"


def captured_frames(dump: bytes) -> Iterator[bytes]:
    """Both directions from QEMU in capture order. Reject a truncated header, record or frame."""
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(dump[:4])
    if order is None or len(dump) < 24 or struct.unpack_from(f"{order}I", dump, 20) != (1,):
        raise ValueError("QEMU's capture of the guest's network is not one of Ethernet frames")
    at = 24
    while at < len(dump):
        kept, length = struct.unpack_from(f"{order}2I", dump, at + 8) if at + 16 <= len(dump) else (0, 0)
        frame, at = dump[at + 16:at + 16 + kept], at + 16 + kept
        if len(frame) != length or length < 14:
            raise ValueError("QEMU's capture of the guest's network is cut short")
        yield frame


def guest_frames(dump: bytes, mac: bytes) -> list[bytes]:
    """The frames in this capture that come from `mac`, in order. The firmware makes itself known to IPv6
    neighbours before the kernel runs, whose first frame is an ARP request. Those are left out."""
    sent = []
    for frame in captured_frames(dump):
        if frame[6:12] == mac and (sent or frame[12:14] != b"\x86\xdd"):
            sent.append(frame)
    return sent


def frames_sent(dump: bytes, mac: bytes) -> list[str]:
    """Where the guest's frames in this capture go: `tcp 10.0.2.2:7`, or `arp`, each once."""
    sent = set()
    for frame in guest_frames(dump, mac):
        kind, packet = frame[12:14], frame[14:]
        if kind == b"\x08\x06":
            sent.add("arp")
        elif kind == b"\x08\x00" and len(packet) >= 24 and packet[9] in (6, 17):
            port = int.from_bytes(packet[(packet[0] & 15) * 4 + 2:][:2])
            sent.add(f"{'tcp' if packet[9] == 6 else 'udp'} {'.'.join(map(str, packet[16:20]))}:{port}")
        else:
            sent.add(frame[12:].hex())
    return sorted(sent)


def killed_divergence(dump: bytes, mac: bytes) -> str | None:
    """What is wrong with the one connection of a program that was killed on it: the guest has to send `HELD`,
    all of it and never a byte more, and an end."""
    start, came, ended = None, {}, False
    for frame in guest_frames(dump, mac):
        packet = frame[14:]
        if frame[12:14] != b"\x08\x00":
            continue
        if len(packet) < 20:
            return "truncated IPv4 packet on killed connection"
        if packet[9] != 6:
            continue
        ihl = (packet[0] & 15) * 4
        total_len = int.from_bytes(packet[2:4], "big")
        if ihl < 20 or total_len < ihl + 20 or total_len > len(packet):
            return "malformed IPv4/TCP lengths on killed connection"
        segment = packet[ihl:total_len]
        data_off = (segment[12] >> 4) * 4
        if data_off < 20 or data_off > len(segment):
            return "malformed TCP data offset on killed connection"
        number, flags = int.from_bytes(segment[4:8], "big"), segment[13]
        if flags & 2:
            if start not in (None, number):
                return "a second connection"
            start = number
            continue
        if start is None:
            return "a segment before the connection"
        for place, byte in enumerate(segment[data_off:], (number - start - 1) % 2**32):
            if came.setdefault(place, byte) != byte:
                return "different bytes for one place in the stream"
        ended = ended or bool(flags & 5)
    if came != dict(enumerate(HELD)):
        return f"the killed program's connection carried {came}"
    return None if ended else "the killed program's connection has no end"


# fos-no9pa: what a program asks the name server, and what it hears. The questions of one lookup are for an IPv4
# address (1) and for an IPv6 one (28).
RESOLVED = b"\x07example\x04test\x00"
ADDRESSES = {1: bytes([192, 0, 2, 7]), 28: bytes.fromhex("20010db8000000000000000000000007")}
WRONG_ADDRESSES = {1: bytes([192, 0, 2, 66]), 28: bytes.fromhex("20010db8000000000000000000000066")}


def internet_sum(data: bytes) -> bytes:
    """The checksum of IPv4, ICMP and UDP over `data`, which has zeros in its place."""
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total & 0xFFFF).to_bytes(2, "big")


def tcp_reply(frame: bytes, number: int, ack: int, flags: int, window: int, payload: bytes = b"") -> bytes:
    """One Ethernet reply on a checked TCP connection, with a fresh IPv4 and TCP checksum."""
    packet = frame[14:]
    ip, target = packet[12:16], packet[16:20]
    client, port = struct.unpack_from(">HH", packet, (packet[0] & 15) * 4)
    body = struct.pack(">HHIIBBHHH", port, client, number, ack, 0x50, flags, window, 0, 0) + payload
    checksum = internet_sum(target + ip + struct.pack(">BBH", 0, 6, len(body)) + body)
    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, 6, 0) + target + ip
    header = header[:10] + internet_sum(header) + header[12:]
    return (frame[6:12] + frame[:6] + b"\x08\0" + header + body[:16] + checksum + body[18:]).ljust(60, b"\0")


class PairedTcp:
    """Two connections on one card. Hold the reply from port 9 until port 8 is waiting for its own."""

    def __init__(self) -> None:
        self.clients: dict[int, int] = {}
        self.next_byte: dict[int, int] = {}
        self.challenge: dict[int, bytes] = {}
        self.acked: set[int] = set()
        self.returned: set[int] = set()
        self.closed: set[int] = set()
        self.finished: set[int] = set()
        self.frames: list[bytes] = []
        self.pending: bytes | None = None

    def answer(self, frame: bytes, gateway: tuple[bytes, bytes]) -> list[bytes]:
        """Send each reply once. An acknowledgement alone cannot prove which bytes arrived."""
        packet = frame[14:]
        size = int.from_bytes(packet[2:4], "big")
        ip, target = packet[12:16], packet[16:20]
        head = (packet[0] & 15) * 4
        segment = packet[head:size]
        pseudo = ip + target + struct.pack(">BBH", 0, 6, len(segment))
        if (packet[0] >> 4 != 4 or head < 20 or size > len(packet) or packet[6:8] not in (b"\0\0", b"\x40\0")
                or (target, frame[:6]) != gateway or ip != bytes([10, 0, 2, 15])
                or internet_sum(packet[:head]) != bytes(2) or internet_sum(pseudo + segment) != bytes(2)):
            raise ValueError("invalid TCP packet")
        client, port, seq, ack, offset, flags, room = struct.unpack_from(">HHIIBBH", segment)
        start = (offset >> 4) * 4
        if not 20 <= start <= len(segment) or not client:
            raise ValueError("invalid TCP header")
        data = segment[start:]
        if port == 7:  # The child killed during connect never gets an answer.
            if flags != 2 or data:
                raise ValueError("traffic after unanswered connect")
            return []
        self.frames.append(frame[:14 + size])
        if port not in (8, 9) or flags not in (2, 16, 24, 17):
            raise ValueError("unexpected port or flags in paired TCP")
        first = port * 1000 + 1

        def reply(number: int, bits: int, payload: bytes = b"") -> bytes:
            return tcp_reply(frame, number, self.next_byte[port], bits, 4096, payload)

        if flags == 2:
            if port in self.clients or client in self.clients.values() or data or ack or self.closed:
                raise ValueError("extra opening in paired TCP")
            self.clients[port] = client
            self.next_byte[port] = (seq + 1) % 2**32
            return [reply(first - 1, 18)]
        if self.clients.get(port) != client or seq != self.next_byte[port]:
            raise ValueError("wrong connection or repeated bytes")
        if port in self.closed:
            if flags != 16 or ack != first + 9 or data:
                raise ValueError("wrong final acknowledgement")
            self.finished.add(port)
            return []
        if ack == first + 8 and len(self.challenge) == 2:
            self.acked.add(port)
        elif ack != first or port in self.acked:
            raise ValueError("wrong acknowledgement in paired TCP")
        self.next_byte[port] = (seq + len(data) + (flags & 1)) % 2**32
        if flags & 1:
            if data or port not in self.returned:
                raise ValueError("closed without returning the reply")
            self.closed.add(port)
            return [reply(first + 8, 17)]
        if not data:
            return []
        if port in self.challenge:
            if port not in self.acked or port in self.returned or data != self.challenge[port]:
                raise ValueError("wrong reply on paired TCP")
            self.returned.add(port)
            return [reply(first + 8, 16)]
        if len(self.clients) != 2 or data != bytes([port]) or room < 8 or (port == 9) != (self.pending is None):
            raise ValueError("requests did not overlap in the expected order")
        self.challenge[port] = hashlib.sha256(segment).digest()[:8]
        answer = reply(first, 24, self.challenge[port])
        if port == 9:
            self.pending = answer
            return [reply(first, 16)]
        other, self.pending = self.pending, None
        return [other, answer]

    def verify(self, dump: bytes, mac: bytes) -> list[dict[str, int | str]]:
        """Compare the peer's input with QEMU's separate capture, ignoring Ethernet padding."""
        seen = []
        for frame in guest_frames(dump, mac):
            if frame[12:14] == b"\x08\0" and len(frame) >= 34 and frame[23] == 6:
                start = 14 + (frame[14] & 15) * 4
                if int.from_bytes(frame[start + 2:start + 4], "big") in (8, 9):
                    seen.append(frame[:14 + int.from_bytes(frame[16:18], "big")])
        if seen != self.frames or self.finished != {8, 9} or len(set(self.challenge.values())) != 2:
            raise ValueError("incomplete paired TCP exchange or capture mismatch")
        # Retain the peer's challenge and the guest's answer on the wire
        # separately. A list of destinations alone would admit just two SYNs.
        echoes = []
        for frame in seen:
            start = 14 + (frame[14] & 15) * 4
            client, port = struct.unpack_from(">HH", frame, start)
            payload = frame[start + (frame[start + 12] >> 4) * 4:]
            if len(payload) == 8:
                echoes.append(dict(server=port, client=client,
                                   challenge_sha256=hashlib.sha256(self.challenge[port]).hexdigest(),
                                   echo_sha256=hashlib.sha256(payload).hexdigest()))
        if [entry["server"] for entry in echoes] != [8, 9]:
            raise ValueError("missing or out-of-order echoes on paired TCP")
        return echoes


class WholeNetwork:
    """All that the guest's card can reach: a gateway, a name server, and a stranger that nobody asked. QEMU's own
    user network hands port 53 on to this machine's name server, and answers in an order of its own.

    The gateway and the name server answer ARP. Port 7 of the gateway sends back what comes, after the stranger has
    sent something else, and its port 8 answers one datagram with three. The name server waits for both questions of
    a lookup and answers the second one first, after the stranger has answered both wrong. A question that comes once
    more it answers once more: a resolver on a busy machine repeats what it has asked. Of every other port both say
    that nobody listens there. TCP ports 8 and 9 answer in the other connection's turn. Port 7 never answers TCP.
    `heard` has each datagram once for every time that it came, whoever sent it."""

    GATEWAY = (bytes([10, 0, 2, 2]), bytes.fromhex("52550a000202"))
    NAMES = (bytes([10, 0, 2, 3]), bytes.fromhex("52550a000203"))
    STRANGER = (bytes([10, 0, 2, 66]), bytes.fromhex("52550a000242"))

    def __init__(self) -> None:
        self.heard: list[tuple[int, str, int, bytes]] = []
        self.pair = PairedTcp()
        self.fault: str | None = None
        self._asked: dict[tuple[bytes, int], list[bytes]] = {}

    def netdev(self) -> str:
        return (f"dgram,id=n0,local.type=unix,local.path={self._dir}/guest,"
                f"remote.type=unix,remote.path={self._dir}/net")

    def __enter__(self) -> "WholeNetwork":
        # A Unix socket's path has about 100 characters, and a case's own directory takes most of them.
        self._made = tempfile.TemporaryDirectory(prefix="fos-net-", dir="/tmp")
        self._dir = self._made.name
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sock.bind(f"{self._dir}/net")
            sock.settimeout(0.2)
            self._socket = sock
            self._stop = threading.Event()
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        except Exception:
            sock.close()
            self._made.cleanup()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        self._thread.join(timeout=5.0)
        if self._thread.is_alive():
            self.fault = self.fault or "the network did not stop"
        self._socket.close()
        self._made.cleanup()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                frame = self._socket.recv(65536)
            except socket.timeout:
                continue
            try:
                for answer in self.answers(frame):
                    self._socket.sendto(answer, f"{self._dir}/guest")
            except (OSError, ValueError, IndexError, struct.error) as error:
                self.fault = self.fault or f"the network failed: {error!r} at {frame.hex()}"

    def answers(self, frame: bytes) -> list[bytes]:
        """What the network sends back for one frame of the guest."""
        if len(frame) < 14:
            return []
        guest, kind, packet = frame[6:12], frame[12:14], frame[14:]
        hosts = dict((self.GATEWAY, self.NAMES))
        if kind == b"\x08\x06":
            if len(packet) < 28:
                return []
            mac = hosts.get(packet[24:28])
            if packet[:8] != bytes.fromhex("0001080006040001") or mac is None:
                return []
            reply = bytes.fromhex("0001080006040002") + mac + packet[24:28] + packet[8:18]
            return [(guest + mac + kind + reply).ljust(60, b"\0")]
        if kind != b"\x08\x00" or len(packet) < 20:
            return []
        # Whoever does not ask for the name server's hardware address reaches it through the gateway.
        if packet[9] == 6:
            return self.pair.answer(frame, self.GATEWAY)
        if frame[:6] not in hosts.values() or packet[9] != 17:
            return []
        head = (packet[0] & 15) * 4
        total_len = int.from_bytes(packet[2:4], "big")
        if head < 20 or total_len < head + 8 or total_len > len(packet):
            raise ValueError("a datagram that is not whole")
        source, target, body = packet[12:16], packet[16:20], packet[head:total_len]
        pseudo = source + target + struct.pack(">BBH", 0, 17, len(body))
        port, to, length = struct.unpack(">3H", body[:6])
        if length != len(body) or packet[6:8] not in (b"\0\0", b"\x40\0"):
            raise ValueError("a datagram that is not whole")
        if internet_sum(packet[:head]) != b"\0\0" or (body[6:8] != b"\0\0" and internet_sum(pseudo + body) != b"\0\0"):
            raise ValueError("a wrong checksum")
        data = body[8:]
        self.heard.append((port, ".".join(map(str, target)), to, data))
        if target not in hosts:
            return []
        host = (target, hosts[target])

        def udp(sender: tuple[bytes, bytes], out: bytes) -> bytes:
            head = struct.pack(">4H", to, port, 8 + len(out), 0)
            check = internet_sum(sender[0] + source + struct.pack(">BBH", 0, 17, 8 + len(out)) + head + out)
            return ip(sender, 17, head[:6] + (check if check != b"\0\0" else b"\xff\xff") + out)

        def ip(sender: tuple[bytes, bytes], protocol: int, out: bytes) -> bytes:
            head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(out), 0, 0, 64, protocol, 0) + sender[0] + source
            head = head[:10] + internet_sum(head) + head[12:]
            return (guest + sender[1] + b"\x08\x00" + head + out).ljust(60, b"\0")

        if (host, to) == (self.GATEWAY, 7):
            return [udp(self.STRANGER, b"stranger"), udp(host, data)]
        if (host, to) == (self.GATEWAY, 8):
            return [udp(host, data + bytes([number])) for number in b"123"]
        if (host, to) == (self.NAMES, 53):
            answer = udp(host, named(data, ADDRESSES))
            asked = self._asked.setdefault((source, port), [])
            if data in asked:
                return [answer] if len(asked) == 2 else []
            if len(asked) == 2:
                asked.clear()
            asked.append(data)
            if len(asked) < 2:
                return []
            return [*(udp(self.STRANGER, named(ask, WRONG_ADDRESSES)) for ask in asked),
                    *(udp(host, named(ask, ADDRESSES)) for ask in reversed(asked))]
        error = b"\x03\x03" + bytes(6) + packet[:head + 8]
        return [ip(host, 1, error[:2] + internet_sum(error) + error[4:])]


def named(ask: bytes, addresses: dict[int, bytes]) -> bytes:
    """The answer to one question of a lookup of `RESOLVED`."""
    kind = int.from_bytes(ask[-4:-2], "big")
    if ask[4:] != struct.pack(">4H", 1, 0, 0, 0) + RESOLVED + struct.pack(">2H", kind, 1) or kind not in addresses:
        raise ValueError("a question that no lookup asks")
    found = b"\xc0\x0c" + struct.pack(">2HIH", kind, 1, 60, len(addresses[kind])) + addresses[kind]
    return ask[:2] + struct.pack(">5H", 0x8180, 1, 1, 0, 0) + ask[12:] + found


def policy_digest(image: bytes) -> str:
    """SHA-256 of the one `/etc/os-release` that the disk's signed slot seals. It is the policy's revision."""
    at = partition_start(image, "SLOT-A")
    slot = image[at:partition_start(image, "SLOT-B")]
    head = b"NAME=FrankenOS\nID=frankenos\n"
    if slot.count(head) != 1:
        raise ValueError("the slot does not seal one /etc/os-release")
    text = slot[slot.index(head):]
    return hashlib.sha256(text[:text.index(0)]).hexdigest()


# The audit records of those connections: kind, decision, outcome, target. A permit is on the disk
# before its first packet leaves, so it cannot say how the connection ends. The second record is the
# program's label, raised by what it read from the network. The last two are denials, with their errno.
TCP_AUDIT = ((5, 1, 0, b"10.0.2.2:7"), (10, 1, 0, b"taint=net_raw"),
             (5, 1, 0, b"10.0.2.2:8"), (7, 2, 13, b"10.0.2.99:7"), (7, 2, 13, b"10.0.2.2:9"))
# Each file that goes leaves one too, with as much of its name as fits. fos-bsitw: so does each of the
# 70 times that the directory then gets other permissions, up to MANY_MODE.
FILES_AUDIT = (*((3, 1, 0, f"many/{name}".encode("ascii")[:16]) for name in MANY_REMOVED), *[(15, 1, 0, b"many")] * 70,
               # fos-9xdjs.2: the two files under /proc/self that the program asks for and nobody has yet.
               (16, 2, 2, b"proc/self/cgroup"), (16, 2, 2, b"proc/self/nothing"[:16]))
MANY_MODE = 0o40000 | 0o700 | 69 % 64
# The guest's clock starts at the same date with each boot (`calls::WALL_CLOCK_START`), in nanoseconds.
WALL_CLOCK_START = 1_766_000_000 * 10**9
# fos-9xdjs.1: the files in /data/many, those whose blocks the disk refuses, and what the program says of
# them. The first three records are there before it writes to those: a file with another name, one that is
# gone, and a new one that `fsync` of the directory put on the disk. The others name the lost bytes, of
# the one that it closes and the one that it leaves open, with the errno.
LOST = {"old": 0, "gone": 1, "bad": 2, "left": 3}
LOST_REFUSED = ("many/bad", "many/left")
LOST_OUTPUT = b"lost: first=5 again=5 other=0\n"
LOST_AUDIT = ((4, 1, 0, b"many/moved"), (3, 1, 0, b"many/gone"), (1, 1, 0, b"many/new"),
              (17, 2, 5, b"many/bad"), (17, 2, 5, b"0+4"), (1, 1, 0, b"many/new"),
              (17, 2, 5, b"many/left"), (17, 2, 5, b"0+9"))


def cut_name(name: str) -> str:
    """One of the program's long names: its record takes 48 bytes."""
    return "many/" + name.ljust(40, "-")


# fos-gmu0o.17: the files in /data/many. Their records fill 1004 bytes, so the first long name that the
# program adds lies on both sides of a sector's end, and the names it takes away are in the first sector.
CUT = {"old": 0, "kept": 1, **{f"{i:02}".ljust(36 if i == 2 else 40, "-"): i for i in range(2, 22)}}
# What each of its changes takes away and adds, None for a directory, and the audit record it leaves.
CUT_STEPS = (((), {cut_name("made"): b"made"}, 1),
             (("many/old",), {cut_name("moved"): b"000"}, 4),
             ((), {cut_name("saved"): b"saved"}, 1),
             ((cut_name("saved"),), {"many/kept": b"saved"}, 4),
             ((), {cut_name("dir"): None}, 2),
             ((cut_name("dir"),), {"bin/dir": None}, 4),
             (("bin/dir",), {}, 3),
             ((cut_name("moved"),), {}, 3))
# The guest records rmdir as an unlink with outcome 1.
CUT_AUDIT = tuple((kind, 1, int(gone == ("bin/dir",)), next(iter((*added, *gone))).encode("ascii")[:16])
                  for gone, added, kind in CUT_STEPS)
CUT_OUTPUT = b"cut: names=22 kept=saved\n"
# fos-wzf29: what the program makes in /data and takes away again, a directory after all that it holds.
TREE_OUTPUT = (b"tree: read=a/b/leaf gone=true\n"
               # fos-66wle: its working directory is renamed, and then removed and made again under its name.
               b"moved: follows=true path=Some(NotFound) old=true new=Some(2) out=true\n"
               # fos-4l01l: `ran` is this program, started through a link to a link. What it leaves is in LINKS.
               b'links: read=[Some("one"), Some("one")] ran=Some(7) names=1 none=Some(NotFound) one=new '
               b"real=/data/links/two\n"
               # fos-hs0yo.3: a file that was removed, one whose name `other` got, and one that got its bytes only
               # after it was removed.
               b"nameless: right=[true, true, true] other=other names=1\n"
               # A child exits with 7 if it got the lock and with 9 if it was refused. `true` says that it waited.
               b"locks: free=Some(7) refused=Some(9) unlocked=(true, Some(7)) closed=(true, Some(7)) "
               b"ended=(true, Some(7)) left=Some(7) kept=Some(9) wrote=lock\n"
               # fos-k2d41: seconds since 1970 and nanoseconds. The file stays for `dates_divergence`.
               b"dates: new=true read=-86400+1 written=4589934592+999999999 later=true same=true above=true\n")
TREE_AUDIT = ((2, 1, 0, b"tree"), (2, 1, 0, b"tree/a"), (2, 1, 0, b"tree/a/b"),
              (1, 1, 0, b"tree/leaf"), (1, 1, 0, b"tree/a/leaf"), (1, 1, 0, b"tree/a/b/leaf"),
              (3, 1, 0, b"tree/a/b/leaf"), (3, 1, 1, b"tree/a/b"), (3, 1, 0, b"tree/a/leaf"),
              (3, 1, 1, b"tree/a"), (3, 1, 0, b"tree/leaf"), (3, 1, 1, b"tree"),
              (2, 1, 0, b"here"), (2, 1, 0, b"here/in"), (1, 1, 0, b"here/in/note"), (4, 1, 0, b"there"),
              (3, 1, 0, b"there/in/note"), (3, 1, 1, b"there/in"), (2, 1, 0, b"there/in"),
              (1, 1, 0, b"there/in/other"), (3, 1, 0, b"there/in/other"), (3, 1, 1, b"there/in"), (3, 1, 1, b"there"),
              (2, 1, 0, b"links"), (1, 1, 0, b"links/one"), (21, 1, 0, b"links/two"), (20, 1, 0, b"links/short"),
              (20, 1, 0, b"links/long"), (20, 1, 0, b"links/bin"), (20, 1, 0, b"links/hello"), (3, 1, 0, b"links/one"),
              (1, 1, 0, b"links/one"), (4, 1, 0, b"links/moved"), (3, 1, 0, b"links/bin"), (20, 1, 0, b"links/gone"),
              (3, 1, 0, b"links/gone"),
              # A file longer than the kernel holds has one record as it outgrows that and one as it is closed. No
              # file has any after its name has gone.
              (2, 1, 0, b"gone"), *((1, 1, 0, b"gone/removed"),) * 2, *((1, 1, 0, b"gone/replaced"),) * 2,
              (1, 1, 0, b"gone/other"), (1, 1, 0, b"gone/new"), (3, 1, 0, b"gone/removed"),
              (4, 1, 0, b"gone/replaced"), (3, 1, 0, b"gone/new"), (3, 1, 0, b"gone/replaced"), (3, 1, 1, b"gone"),
              # Once when it is made, and once for what the child writes that outlives its parent.
              (1, 1, 0, b"locked"), (1, 1, 0, b"locked"), (3, 1, 0, b"locked"),
              (1, 1, 0, b"dated"), (19, 1, 0, b"dated"))
# What each name in /data/links has at the end: mode, names, blocks and bytes. Those of a link are what it says.
# With 60 bytes or more they have a block. Linux says the same after the same program.
LINKS = {"": (0o40755, 2, 1, None), "/one": (0o100644, 1, 1, b"new"), "/two": (0o100644, 1, 1, b"one"),
         "/short": (0o120777, 1, 0, b"one"), "/hello": (0o120777, 1, 0, b"bin/hello"),
         "/moved": (0o120777, 1, 1, b"../links/" * 8 + b"two")}
# fos-sqciw: the program may do none of this. Closing the file tries once more to write it, and names the bytes
# that are lost. Everything on the disk but these records stays as it was.
LIMITED = {"old": 0, "kept": 1}
LIMITED_OUTPUT = (b"limited: refused=[13, 13, 13, 13, 13, 13, 13] kept=001 "
                  b"intent_log=audit-volatile permits=0 intents=0 undurable_denies=8\n")
LIMITED_AUDIT = ((7, 2, 13, b"many/kept"), (7, 2, 13, b"many/kept"), (17, 2, 13, b"many/kept"), (17, 2, 13, b"0+3"),
                 (7, 2, 13, b"many/dir"), (7, 2, 13, b"many/moved"), (7, 2, 13, b"many/old"), (7, 2, 13, b"many"),
                 (7, 2, 13, b"10.0.2.2:7"), (7, 2, 13, b"accept:8080"))
# fos-sqciw: the child had its permit before it was killed. What it used stays used, and the next one is refused.
KILLED_OUTPUT = b"killed: sent=true signal=Some(9) uses=[1, 0, 0, 0] next=Some(Some(13))\n"
KILLED_AUDIT = ((5, 1, 0, b"10.0.2.2:7"), (7, 2, 13, b"10.0.2.2:7"))
# fos-no9pa: the lookup, then what the program sends on its other sockets and what it hears. Nobody but these is
# asked: the last place is one that the slot does not name. The same file prints this line on Linux too, where
# nobody denies it that one. fos-zqnn7: at the end it kills a child that waits in `connect`.
DATAGRAMS = ((7, b"open"), (7, b"peer"), (7, b"longer"), (8, b"late"), (9, b"nobody"))
DATAGRAMS_OUTPUT = (
    b'datagrams: found=[192.0.2.7:80, [2001:db8::7]:80] local=[127.0.0.1:80] '
    b'open=["stranger@10.0.2.66:7", "open@10.0.2.2:7"] own=10.0.2.15 port=true peer=peer@10.0.2.2:7 short=[108, 111, 110, 103] rest=Err(WouldBlock) '
    b'late=["late1@10.0.2.2:8", "late2@10.0.2.2:8", "late3@10.0.2.2:8"] '
    b'refused=Err(ConnectionRefused) again=Err(WouldBlock) denied=Err(PermissionDenied) '
    b'crossed=true peeked=true connects=true killed=Some(9)\n')
# fos-gmu0o.3.3: twice, more than six children live at a time and have all the memory there is. The next one gets a
# page too few and ends as by SIGKILL, which leaves a denial with ENOMEM. Nobody else ends, and no page is lost.
EXHAUST_OUTPUT = b"exhaust: many=true full=true last=runs killed=Some(9) same=true free=true\n"
EXHAUST_AUDIT = ((7, 2, 12, b"no_memory"),) * 2


def datagram_audit(heard: list[tuple[int, str, int, bytes]], after: bytes) -> tuple[tuple[int, int, int, bytes], ...]:
    """The audit records that belong to what `WholeNetwork` heard from the program: a permit for each datagram, in
    their order, then the denial and three permits for TCP. A resolver that waits too long asks again, so the number of its questions
    is not fixed, nor how many have left when the first answer raises the program's label."""
    questions = [(port, data) for port, where, to, data in heard if (where, to) == ("10.0.2.3", 53)]
    rest = heard[len(questions):]
    if (len(set(questions)) != 2 or len({port for port, _ in questions}) != 1 or questions[0] == questions[1]
            or {int.from_bytes(data[-4:-2], "big") for _, data in questions} != set(ADDRESSES)):
        raise ValueError(f"the program's lookup asked {questions}")
    if [(where, to, data) for _, where, to, data in rest] != [("10.0.2.2", to, data) for to, data in DATAGRAMS]:
        raise ValueError(f"the network heard {rest} after the lookup")
    ports = [port for port, *_ in rest]
    if ports[1] != ports[2] or len(set(ports)) != 4:
        raise ValueError(f"the program's sockets sent from the ports {ports}")
    labels = [number for number, line in enumerate(audit_log(after)) if " kind=10 " in line]
    if len(labels) != 1 or not 2 <= labels[0] <= len(questions):
        raise ValueError(f"the label was raised at the records {labels}, after {len(questions)} questions")
    sent = [(8, 1, 0, f"{where}:{to}".encode("ascii")) for _, where, to, _ in heard]
    return (*sent[:labels[0]], (10, 1, 0, b"taint=net_raw"), *sent[labels[0]:], (7, 2, 13, b"10.0.2.2:10"),
            (5, 1, 0, b"10.0.2.2:8"), (5, 1, 0, b"10.0.2.2:9"), (5, 1, 0, b"10.0.2.2:7"))


class ProgramRun(NamedTuple):
    args: tuple[str, ...]
    output: bytes
    audit: tuple[tuple[int, int, int, bytes], ...]


# A guest has one silence of 20 seconds for all that its program does. On a busy host that is too little
# for everything in the program, so guests share it.
PROGRAM_RUNS = {"dev-linux": ProgramRun(PROGRAM_ARGS, PROGRAM_OUTPUT, TCP_AUDIT),
                "dev-linux-files": ProgramRun(("files",), FILES_OUTPUT, FILES_AUDIT),
                "dev-linux-lost": ProgramRun(("lost",), LOST_OUTPUT, LOST_AUDIT),
                "dev-linux-cut": ProgramRun(("cut",), CUT_OUTPUT, CUT_AUDIT),
                "dev-linux-tree": ProgramRun(("tree",), TREE_OUTPUT, TREE_AUDIT),
                "dev-linux-limited": ProgramRun(("limited",), LIMITED_OUTPUT, LIMITED_AUDIT),
                "dev-linux-killed": ProgramRun(("killed",), KILLED_OUTPUT, KILLED_AUDIT),
                "dev-linux-memory": ProgramRun(("exhaust",), EXHAUST_OUTPUT, EXHAUST_AUDIT),
                # `datagram_audit` has its records.
                "dev-linux-udp": ProgramRun(("datagrams",), DATAGRAMS_OUTPUT, ())}


def audited(before: bytes, records: tuple[tuple[int, int, int, bytes], ...] = TCP_AUDIT) -> bytes:
    """The image with exactly those records in its audit log, which follows the genesis block of the
    WITNESS partition. A block is a head and seven records. The head has the number of the block's first
    record and the hash of what came before, at first zero. SHA-256 chains each record to the one before."""
    link = bytes(32)
    log = b""
    for number, (kind, decision, outcome, target) in enumerate(records, 1):
        if number % 7 == 1:
            log += struct.pack("<8sI20x", b"FOSWITS1", number) + link
        body = struct.pack("<8sIHBB16s", b"FOSWIT01", number, kind, decision, outcome, target)
        link = hashlib.sha256(link + body).digest()
        log += body + link
    at = partition_start(before, "WITNESS") + 512
    return before[:at] + log + before[at + len(log):]


def audit_log(image: bytes) -> list[str]:
    """What the audit log of this disk says, one record after the other, up to the first that is none."""
    at, said = partition_start(image, "WITNESS") + 512, []
    while len(said) < 512:
        number = len(said)
        record = image[at + number // 7 * 512 + (number % 7 + 1) * 64:][:32]
        if len(record) < 32:
            break
        magic, told, kind, decision, outcome, target = struct.unpack("<8sIHBB16s", record)
        if (magic, told) != (b"FOSWIT01", number + 1):
            break
        said.append(f"{told} kind={kind} decision={decision} outcome={outcome} "
                    + target.rstrip(b"\0").decode("ascii", "backslashreplace"))
    return said


def first_difference(expected: bytes, after: bytes) -> str:
    """The first sector in which two disks differ, by its partition, and for the audit log by its records."""
    if expected == after or len(expected) != len(after):
        return f"{len(after)} bytes instead of {len(expected)}"
    at = next(at for at in range(0, len(after), 512) if expected[at:at + 512] != after[at:at + 512])
    for entry in range(1024, 1024 + 128 * 128, 128):
        first, last = struct.unpack_from("<QQ", expected, entry + 32)
        if any(expected[entry:entry + 16]) and first * 512 <= at <= last * 512:
            name = expected[entry + 56:entry + 128].decode("utf-16-le").rstrip("\0")
            place = f"sector {at // 512 - first} of {name}"
            if name == "WITNESS":
                place += f": the log has {audit_log(after)} instead of {audit_log(expected)}"
            return place
    return f"sector {at // 512}, which is in no partition"


def disk_divergence(expected: bytes, after: bytes, event: dict[str, Any]) -> str | None:
    """Judge the whole disk, and keep in `event` what it had to be."""
    import test_frm02_e2e as frame
    wanted = expected if event["mode"] == "refuse" else frame.written_image(expected)
    event["expected_sha256"] = hashlib.sha256(wanted).hexdigest()
    problem = frame.image_divergence(expected, after, event["mode"])
    return problem and f"{problem}: {first_difference(wanted, after)}"


def clock_kept(began: int, ended: int, asked: int, told: int, reading: int) -> bool:
    """Whether the program slept its second and its clock ran as fast as this one, to one part in 100.

    The times are nanoseconds of this side's clock, from the moment it let the program start: the
    marks of the sleep's start and end as they came, the question, and the program's own reading from
    start to question as that came. The start lies before `began` and the question after `asked`, so
    the reading covers at least the time between these two. It covers at most all the time to `told`.
    A host that stops the guest for a while only moves the two limits apart. A limit on the time
    itself fails then, with nothing wrong in the guest."""
    return ended >= 1_000_000_000 and (asked - began) * 99 <= reading * 100 <= told * 101


def tcp_peer(directory: Path | None = None, binding: str | None = None) -> int:
    """One connection, on standard input and output: let the sender's window fill, say when all has
    come, and take the times of `clock_kept` up to the end of the stream. Answer in two parts with
    the count, the word on the clock and the digest of what came."""
    def take(size: int) -> tuple[bytes, int]:
        data = b""
        while len(data) < size and (piece := os.read(0, min(4096, size - len(data)))):
            data += piece
        return data, time.monotonic_ns()

    time.sleep(1.0)
    upload = take(len(TCP_UPLOAD))[0]
    start = time.monotonic_ns()
    os.write(1, b".")
    marks, times = b"", []
    for _ in range(2):
        mark, at = take(1)
        marks += mark
        times.append(at - start)
    times.append(time.monotonic_ns() - start)
    os.write(1, b".")
    reading, at = take(8)
    times += [at - start, int.from_bytes(reading, "little")]
    whole = marks == b"<>" and len(reading) == 8 and not take(1)[0]
    digest = hashlib.sha256(upload).hexdigest()
    os.write(1, f"{len(upload)} bytes clock={str(whole and clock_kept(*times)).lower()} ".encode("ascii"))
    time.sleep(0.3)
    sent = os.write(1, digest.encode("ascii"))
    if directory is not None and whole and sent == 64:
        # Never feed the receipt to the guest. One separate file per connection
        # makes a second completed exchange detectable without overwriting one.
        try:
            with (directory / f"tcp-{uuid.uuid4().hex}.obs").open("xb") as f:
                f.write(f"{binding} {len(upload)} {digest} {' '.join(map(str, times))}\n".encode("ascii"))
        except OSError:
            pass  # The parent will withhold the diagnostic if the observation is missing.
    return 0


def peer_observation(directory: Path, binding: str) -> bool | None:
    """Require a single, bound observation from the host peer, independently of console bytes."""
    try:
        observations = directory.glob("tcp-*.obs")
        first = next(observations, None)
        if first is None:
            return None
        if next(observations, None) is not None or first.is_symlink() or not first.is_file():
            return False
        with first.open("rb") as f:
            value = f.read(256)
    except OSError:
        return None
    if not value.endswith(b"\n"):
        return None
    head = f"{binding} {len(TCP_UPLOAD)} {hashlib.sha256(TCP_UPLOAD).hexdigest()} ".encode("ascii")
    times = value[len(head):-1].split(b" ")
    return (value.startswith(head) and len(times) == 5 and all(t.isdigit() for t in times)
            and clock_kept(*map(int, times)))


def planned_cases(source: Path = ROOT) -> tuple[str, ...]:
    import frame_evidence

    return GUEST_CASES + (DEV_ROOT_CASES + PROGRAM_CASES if frame_evidence.dev_root(source) is not None else ())


def authority_signer(case: str, scratch: Path) -> tuple[Path, bytes | None]:
    """The key that certifies this disk's release key, and its public half when it is a scratch key:
    the public fixture, a stranger made for this disk, or the owner's dev root, which is never read."""
    if case == "fixture-root":
        pem, _, public = scratch_key(scratch, "fixture", FIXTURE_SEED)
        return pem, public
    if case == "impostor-root":
        pem, _, public = scratch_key(scratch, "impostor")
        return pem, public
    if case in GRANTED_CASES:
        return DEV_ROOT_KEY, None
    raise ValueError(f"{case} is certified by no one")


def status_defect(elf: bytes) -> bytes:
    """The loaded program with the first byte of its first writable PT_LOAD inverted, as Nucleus's
    `LoadedDefect::Status` builds it: its own check 6 fails before either yield."""
    phoff, = struct.unpack_from("<Q", elf, 32)
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    for index in range(phnum):
        kind, flags, offset, _, _, filesz = struct.unpack_from("<IIQQQQ", elf, phoff + index * phentsize)
        if kind == 1 and flags & 2 and filesz:
            return elf[:offset] + bytes([elf[offset] ^ 0xFF]) + elf[offset + 1:]
    raise ValueError("no writable segment to invert")


def code_defect(elf: bytes) -> bytes:
    """The program with one byte of its entry point's instructions inverted."""
    entry, phoff = struct.unpack_from("<QQ", elf, 24)
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    for index in range(phnum):
        kind, _, offset, va, _, filesz = struct.unpack_from("<IIQQQQ", elf, phoff + index * phentsize)
        if kind == 1 and va <= entry < va + filesz:
            at = offset + entry - va
            return elf[:at] + bytes([elf[at] ^ 0xFF]) + elf[at + 1:]
    raise ValueError("the entry point is in no segment")


def program_facts(elf: bytes) -> str:
    """What Frame reports of this program's clean exit: the pages its image maps when it starts. Those
    are the whole pages of each of its segments, the stack's 32 and, on aarch64, the page of its signal
    trampoline. No page of the anonymous memory past its segments is mapped until `mmap` gives it out
    (fos-1njuo), so none of it counts."""
    phoff, = struct.unpack_from("<Q", elf, 32)
    machine, = struct.unpack_from("<H", elf, 18)
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    pages = 32 + (machine == 0xB7)
    for index in range(phnum):
        kind, _, _, va, _, _, memsz = struct.unpack_from("<IIQQQQQ", elf, phoff + index * phentsize)
        if kind == 1:
            pages += -(-(va + memsz) // 4096) - va // 4096
    return f"pages={pages} yields=0 status=0 personality=linux ok"


def dir_blocks(entries: list[tuple[int, int, str]]) -> bytes:
    """The blocks of an ext4 directory with these entries: inode, type and name. The last record of
    each block reaches to its end."""
    blocks, last = [bytearray()], 0
    for number, kind, name in entries:
        length = (8 + len(name) + 3) // 4 * 4
        if len(blocks[-1]) + length > 4096:
            struct.pack_into("<H", blocks[-1], last + 4, 4096 - last)
            blocks.append(bytearray())
        last = len(blocks[-1])
        blocks[-1] += struct.pack("<IHBB", number, length, len(name), kind) + name.encode("ascii")
        blocks[-1] += bytes(last + length - len(blocks[-1]))
    struct.pack_into("<H", blocks[-1], last + 4, 4096 - last)
    return b"".join(block.ljust(4096, b"\0") for block in blocks)


def ext4_volume(blocks: int, path: str, data: bytes, many: dict[str, int] | None = None) -> bytes:
    """A one-group ext4 volume of `blocks` 4 KiB blocks with the file `path`: the superblock, its
    group, both bitmaps and a 128-inode table, then each directory and file in one extent. If given,
    `many` is one more directory of the root: each name is a link to the file with that number, whose
    text is the number."""
    size, inodes, first = 4096, 128, 12
    # The root is inode 2; the rest follow the ten reserved ones.
    nodes, own, parent = [], 2, 2
    names = path.split("/")
    for depth, name in enumerate(names):
        kind, more = 1 if depth == len(names) - 1 else 2, bool(many) and depth == 0
        entries = [(own, 2, "."), (parent, 2, ".."), (11 + depth, kind, name)]
        if more:
            entries.append((11 + len(names), 2, "many"))
        nodes.append((own, 0o40755, 1 + kind + more, dir_blocks(entries)))
        own, parent = 11 + depth, own
    nodes.append((own, 0o100755, 1, data))
    if many:
        own += 1
        links = list(many.values())
        entries = [(own + 1 + number, 1, name) for name, number in many.items()]
        nodes.append((own, 0o40755, 2, dir_blocks([(own, 2, "."), (2, 2, ".."), *entries])))
        for number in range(max(links) + 1):
            own += 1
            nodes.append((own, 0o100644, links.count(number), b"%03d" % number))
    needs = [-(-len(content) // size) for *_, content in nodes]
    used = first + sum(needs)
    if not all(needs) or used > blocks or blocks > 32768 or own > inodes:
        raise ValueError(f"{used} blocks and {own} inodes do not fit an ext4 volume of {blocks} blocks")
    image = bytearray(blocks * size)
    free_inodes, dirs = inodes - own, sum(mode >> 12 == 4 for _, mode, *_ in nodes)
    sb = 1024
    for at, value in ((0, inodes), (4, blocks), (12, blocks - used), (16, free_inodes), (24, 2), (28, 2),
                      (32, 32768), (36, 32768), (40, inodes), (76, 1), (84, 11), (96, 0x42)):
        struct.pack_into("<I", image, sb + at, value)
    for at, value in ((54, 0xFFFF), (56, 0xEF53), (58, 1), (60, 1), (88, 256)):
        struct.pack_into("<H", image, sb + at, value)
    struct.pack_into("<IIIHHH", image, size, 2, 3, 4, blocks - used, free_inodes, dirs)
    for block, taken, real in ((2, used, blocks), (3, own, inodes)):
        for bit in (*range(taken), *range(real, size * 8)):
            image[block * size + bit // 8] |= 1 << bit % 8
    for (number, mode, links, content), need in zip(nodes, needs):
        at = 4 * size + (number - 1) * 256
        struct.pack_into("<H", image, at, mode)
        struct.pack_into("<I", image, at + 4, len(content))
        struct.pack_into("<HII", image, at + 26, links, need * 8, 0x80000)
        struct.pack_into("<HHHHIIHHI", image, at + 40, 0xF30A, 1, 4, 0, 0, 0, need, 0, first)
        struct.pack_into("<H", image, at + 128, 32)
        image[first * size:first * size + len(content)] = content
        first += need
    return bytes(image)


def emptied(before: bytes, after: bytes) -> bytes:
    """The image once the program has removed MANY_REMOVED, in their order, and changed the directory's
    permissions. A record joins the one before it in its block, and the first of a block loses its
    inode number. A file with no name left is all zero in the inode table; it and its block are free.
    Another one has one link less. Nothing else changes but the times that go with it, fos-k2d41: when
    that file lost a name, when the directory last lost one, and when it last got other permissions.
    Those are taken from `after`, and have to be times of this boot in this order."""
    import test_frm02_e2e as frame
    size, own = 4096, 12 + PROGRAM_PATH.count("/")
    volume = (frame.data_volume(before)[0] + 8) * 512
    image = bytearray(before)

    def block_of(number: int) -> tuple[int, int]:
        inode = volume + 4 * size + (number - 1) * 256
        return inode, *struct.unpack_from("<I", before, inode + 60)

    def date(inode: int, which: int, *fields: int) -> int:
        for at in fields:
            image[inode + at:inode + at + 4] = after[inode + at:inode + at + 4]
        return ext4_dates(image, inode)[which]

    inode, first = block_of(own)
    struct.pack_into("<H", image, inode, MANY_MODE)
    times = [date(inode, 1, 16, 136), date(inode, 2, 12, 132)]
    for start in range(volume + first * size, volume + (first + 3) * size, size):
        at = last = start
        while at < start + size:
            if at + 8 > start + size:
                raise ValueError("truncated ext4 directory entry")
            _, length, count = struct.unpack_from("<IHB", before, at)
            if length < 8 + count or length % 4 != 0 or at + length > start + size:
                raise ValueError(f"malformed ext4 directory entry length {length} at {at}")
            if before[at + 8:at + 8 + count].decode("ascii") not in MANY_REMOVED:
                last = at
            elif at == start:
                struct.pack_into("<I", image, at, 0)
            else:
                joined, = struct.unpack_from("<H", image, last + 4)
                struct.pack_into("<H", image, last + 4, joined + length)
            at += length
    files = [MANY[name] for name in MANY_REMOVED]
    gone = {file for file in files if files.count(file) == 2}
    for file in set(files):
        number = own + 1 + file
        inode, block = block_of(number)
        if file not in gone:
            struct.pack_into("<H", image, inode + 26, 1)
            times.insert(0, date(inode, 2, 12, 132))
            continue
        image[inode:inode + 256] = bytes(256)
        for bitmap, bit in ((2, block), (3, number - 1)):
            image[volume + bitmap * size + bit // 8] &= ~(1 << bit % 8)
    for form, at in (("<II", 1024 + 12), ("<HH", size + 12)):
        free = struct.unpack_from(form, before, volume + at)
        struct.pack_into(form, image, volume + at, *(count + len(gone) for count in free))
    lost, written, changed = times
    if not WALL_CLOCK_START <= lost < written < changed < WALL_CLOCK_START + 3600 * 10**9:
        raise ValueError(f"a name went at {lost}, the last one at {written}, and permissions changed at {changed}")
    return bytes(image)


class Ext4Node(NamedTuple):
    mode: int
    links: int
    blocks: list[int]
    data: bytes
    dates: tuple[int, ...]


def ext4_dates(volume: bytes | memoryview, at: int) -> tuple[int, ...]:
    """When the 256-byte inode at byte `at` was last read, written and changed, and when it was made, in
    nanoseconds since 1970. Each time has 32 signed bits of seconds and, elsewhere, two bits above them
    below 30 bits of nanoseconds."""
    if struct.unpack_from("<H", volume, at + 128)[0] < 24:
        raise ValueError(f"ext4 volume: no room for whole times in the inode at byte {at}")
    found = []
    for low, more in ((8, 140), (16, 136), (12, 132), (144, 148)):
        seconds, = struct.unpack_from("<i", volume, at + low)
        rest, = struct.unpack_from("<I", volume, at + more)
        found.append((seconds + ((rest & 3) << 32)) * 10**9 + (rest >> 2))
    return tuple(found)


def ext4_tree(volume: bytes | memoryview, cut: bool = False) -> dict[str, Ext4Node]:
    """Every name on a one-group ext4 volume, read without the kernel's code. Refuse a volume whose
    link counts, bitmaps or free counts are not those of exactly the files that its names reach. After
    a power `cut` they may say that more is in use than is, never less, and a directory that was moving
    may have two names or name the directory it came from as the one above it (fos-gmu0o.17)."""
    size, sb = 4096, 1024

    def require(true: bool, what: str) -> None:
        if not true:
            raise ValueError(f"ext4 volume: {what}")

    inodes, blocks = struct.unpack_from("<II", volume, sb)
    free_blocks, free_inodes = struct.unpack_from("<II", volume, sb + 12)
    first_inode, inode_size = struct.unpack_from("<IH", volume, sb + 84)
    require(
        struct.unpack_from("<H", volume, sb + 56) == (0xEF53,)
        and inodes > 0
        and blocks > 0
        and len(volume) == blocks * size
        and inode_size >= 128
        and (inodes * inode_size) % size == 0,
        "superblock",
    )
    block_bitmap, inode_bitmap, table, *group_free = struct.unpack_from("<IIIHH", volume, size)
    first_data = table + inodes * inode_size // size
    require(
        0 < block_bitmap < blocks
        and 0 < inode_bitmap < blocks
        and 0 < table < first_data <= blocks
        and blocks <= size * 8
        and inodes <= size * 8,
        "group descriptor",
    )

    def node(number: int) -> Ext4Node:
        require(0 < number <= inodes, f"inode {number}")
        at = table * size + (number - 1) * inode_size
        mode, = struct.unpack_from("<H", volume, at)
        length, = struct.unpack_from("<I", volume, at + 4)
        links, = struct.unpack_from("<H", volume, at + 26)
        if mode >> 12 == 10 and length < 60:
            # So short a link has what it says in the place of its extents.
            require(struct.unpack_from("<I", volume, at + 28) == (0,), f"blocks of inode {number}")
            return Ext4Node(mode, links, [], bytes(volume[at + 40:at + 40 + length]), ext4_dates(volume, at))
        magic, count, _, depth = struct.unpack_from("<HHHH", volume, at + 40)
        require(magic == 0xF30A and count <= 4 and depth == 0, f"extents of inode {number}")
        own: list[int] = []
        for extent in range(count):
            logical, run, high, start = struct.unpack_from("<IHHI", volume, at + 52 + 12 * extent)
            require(logical == len(own) and run > 0 and high == 0 and first_data <= start <= blocks - run,
                    f"extent {extent} of inode {number}")
            own += range(start, start + run)
        require(-(-length // size) <= len(own), f"length of inode {number}")
        return Ext4Node(mode, links, own, b"".join(volume[b * size:(b + 1) * size] for b in own)[:length],
                        ext4_dates(volume, at))

    names: dict[str, Ext4Node] = {}
    nodes, links = {2: node(2)}, Counter()
    todo: list[tuple[str, int, int, frozenset[int]]] = [("", 2, 2, frozenset({2}))]
    walked: set[int] = set()
    while todo:
        path, number, parent, ancestors = todo.pop()
        data, dots = nodes[number].data, {}
        again = number in walked
        walked.add(number)
        require(bool(data) and len(data) % size == 0, f"length of directory {path!r}")
        at = 0
        while at < len(data):
            entry, length, count, kind = struct.unpack_from("<IHBB", data, at)
            require(length >= 8 + count and length % 4 == 0 and at % size + length <= size, f"record in {path!r}")
            name = data[at + 8:at + 8 + count].decode("ascii")
            at += length
            if not entry:
                continue
            links[entry] += not again
            if name in (".", ".."):
                dots[name] = entry
                continue
            full = f"{path}/{name}".lstrip("/")
            require(full not in names, f"second {full!r}")
            if entry not in nodes:
                nodes[entry] = node(entry)
            names[full] = nodes[entry]
            require(nodes[entry].mode >> 12 == {1: 8, 2: 4, 7: 10}.get(kind), f"type of {full!r}")
            if kind == 2:
                require(entry not in ancestors, f"directory cycle at {full!r}")
                require(cut or entry not in walked, f"shared directory inode {entry} at {full!r}")
                todo.append((full, entry, number, ancestors | {entry}))
        above = dots.get("..") if cut else parent
        require(dots == {".": number, "..": above} and above in nodes, f"dots of {path!r}")
    require(all(links[number] <= one.links if cut else links[number] == one.links
                for number, one in nodes.items()), "link counts")
    used = [block for one in nodes.values() for block in one.blocks]
    require(len(used) == len(set(used)), "a block in two files")
    for bitmap, taken, real, counts in (
            (block_bitmap, {*range(first_data), *used}, blocks, (free_blocks, group_free[0])),
            (inode_bitmap, {*range(first_inode - 1), *(number - 1 for number in nodes)}, inodes,
             (free_inodes, group_free[1]))):
        bits = volume[bitmap * size:(bitmap + 1) * size]
        found = {bit for bit in range(real) if bits[bit // 8] >> bit % 8 & 1}
        wrong = taken - found if cut else found ^ taken
        require(not wrong, f"bitmap in block {bitmap} differs at {sorted(wrong)[:8]}")
        require(cut or counts == (real - len(taken),) * 2, f"free counts {counts}, not {real - len(taken)}")
    return names


def ext4_place(image: bytes) -> slice:
    """Where a disk image has its ext4 volume."""
    import test_frm02_e2e as frame
    start, length, _ = frame.data_volume(image)
    return slice((start + 8) * 512, (start + 8 + (length - 8) // 8 * 8) * 512)


def lost_divergence(what: str, before: bytes, image: bytes, records: int, new: bytes) -> str | None:
    """What is wrong with a disk of `dev-linux-lost` that has so many audit records and that text in
    the new file. The two files whose blocks it refuses still have theirs."""
    import test_frm02_e2e as frame
    volume = ext4_place(before)
    try:
        was, now = ({name: node.data for name, node in ext4_tree(disk[volume]).items() if node.mode >> 12 == 8}
                    for disk in (before, image))
    except (ValueError, struct.error) as error:
        return f"{what}: {error}"
    was["many/moved"] = was.pop("many/old")
    was["many/new"] = new
    del was["many/gone"]
    if now != was:
        wrong = sorted(name for name in now.keys() | was.keys() if now.get(name) != was.get(name))
        return f"{what}: wrong files {wrong}, new={now.get('many/new')!r}"
    expected = bytearray(audited(before, LOST_AUDIT[:records]))
    expected[volume] = image[volume]
    problem = frame.image_divergence(bytes(expected), image, "program")
    return problem and f"{what}: {problem}"


def dates_divergence(node: Ext4Node | None, top: tuple[int, ...]) -> str | None:
    """What is wrong with the file `dated` that the program left in the top directory, whose times are
    `top`."""
    if node is None:
        return "no file `dated`"
    if (node.mode, node.links, node.data) != (0o100644, 1, b""):
        return f"`dated` is {node}"
    read, written, changed, made = node.dates
    if (read, written) != (-86400 * 10**9 + 1, 4589934592 * 10**9 + 999_999_999):
        return f"`dated` was read at {read} and written at {written}"
    if not WALL_CLOCK_START <= made < changed < WALL_CLOCK_START + 3600 * 10**9:
        return f"`dated` was made at {made} and changed at {changed}"
    if top[1:3] != (made, made):
        return f"the directory that got `dated` at {made} has the times {top}"
    return None


def tree_divergence(before: bytes, after: bytes) -> str | None:
    """What is wrong with the volume that `dev-linux-tree` leaves: every file and directory from before
    is there with all that it had, its times too, and nothing else is there or in use but `dated` and
    what LINKS says."""
    volume = ext4_place(before)
    try:
        was, now = (ext4_tree(disk[volume]) for disk in (before, after))
        table, = struct.unpack_from("<I", after, volume.start + 4096 + 8)
        top = ext4_dates(after[volume], table * 4096 + 256)
    except (ValueError, struct.error) as error:
        return str(error)
    dated = now.pop("dated", None)
    linked = {name[5:]: now.pop(name) for name in sorted(now) if f"{name}/".startswith("links/")}
    wrong = sorted(name for name in was.keys() | now.keys() if was.get(name) != now.get(name))
    return f"wrong files {wrong}" if wrong else dates_divergence(dated, top) or links_divergence(linked)


def links_divergence(linked: dict[str, Ext4Node]) -> str | None:
    """What is wrong with /data/links, whose names the program left as LINKS says."""
    found = {name: (node.mode, node.links, len(node.blocks), None if node.mode >> 12 == 4 else node.data)
             for name, node in linked.items()}
    wrong = {name: found.get(name) for name in sorted(found.keys() | LINKS) if found.get(name) != LINKS.get(name)}
    return f"/data/links has {wrong}" if wrong else None


def cut_divergence(before: bytes, writes: list[tuple[int, bytes] | None], after: bytes,
                   steps: tuple = CUT_STEPS) -> tuple[str | None, list[list[int]]]:
    """What a power cut after some sector that `dev-linux-cut` writes would do wrong, and how many
    sectors and flushes each of its changes took. At any time every name has what it had before the
    change or what it has after it, and what gets another name has one of the two or both. A new file
    is empty until its first fsync."""
    absent = object()
    volume, disk = ext4_place(before), bytearray(before)
    log = partition_start(before, "WITNESS")

    def held(cut: bool = True) -> dict[str, bytes | None]:
        tree = ext4_tree(memoryview(disk)[volume], cut)
        return {name: node.data if node.mode >> 12 == 8 else None for name, node in tree.items()}

    def fault(now: dict[str, bytes | None], step: int) -> str | None:
        (gone, added, _), was, then = steps[step], states[step], states[step + 1]
        for old, (new, moved) in zip(gone, added.items()):
            if now.get(old, absent) != moved and now.get(new, absent) != moved:
                return f"{old} is lost under both names"
        for name in sorted(now.keys() | was.keys() | then.keys()):
            right = [was.get(name, absent), then.get(name, absent)]
            if added.get(name) and not gone:
                right.append(b"")
            if now.get(name, absent) not in right:
                return f"{name} is wrong"
        return None

    states = [held(False)]
    for gone, added, _ in steps:
        states.append({name: data for name, data in states[-1].items() if name not in gone} | added)
    costs, step, now, recorded = [[0, 0]], 0, states[0], False
    for number, write in enumerate(writes, 1):
        if write is None:
            # The flush behind a record of the audit log belongs to the record.
            costs[-1][1] += not recorded
            recorded = False
            continue
        place, data = write
        for at in range(0, len(data), 512):
            sector_off = place + at
            sector_inside = volume.start <= sector_off < volume.stop
            if not sector_inside and log < sector_off < log + 64 * 512:
                if not recorded:
                    costs.append([0, 0])
                    recorded = True
            disk[sector_off:sector_off + 512] = data[at:at + 512]
            if not sector_inside:
                continue
            costs[-1][0] += 1
            what = f"a power cut after entry {number} of {len(writes)}, change {step + 1}"
            try:
                last, now = now, held()
            except (ValueError, struct.error) as error:
                return f"{what}: {error}", costs
            problem = fault(now, step)
            if problem and last == states[step + 1] and step + 1 < len(steps):
                step += 1
                problem = fault(now, step)
            if problem:
                return f"{what}: {problem}", costs
    if step + 1 != len(steps) or now != states[-1]:
        return f"the program made {step} of {len(steps)} changes", costs
    if disk != after:
        return "the log of the writes does not lead to the disk", costs
    try:
        held(False)
    except (ValueError, struct.error) as error:
        return f"end: {error}", costs
    return None, costs


# The public REL.01 release seed (fos-image's default). Its key validates and is never a root.
FIXTURE_SEED = b"FOS-REL01-CHANNEL-SEED-V1\0" + bytes.fromhex("112233445566")
DEV_CERT_DOMAIN = b"FOS-QEMU-DEV-RELEASE-V1\0"
ED25519_PRIVATE_DER = bytes.fromhex("302e020100300506032b657004220420")


def dev_certificate_message(arch: str, release_key: bytes) -> bytes:
    """What the dev root signs: the domain, the ISA (1 x86_64, 2 aarch64) and the release key."""
    if len(release_key) != 32:
        raise ValueError("release key must be 32 bytes")
    return DEV_CERT_DOMAIN + {"x86_64": 1, "aarch64": 2}[arch].to_bytes(2, "little") + release_key


def openssl(args: list[str], data: bytes | None = None) -> bytes:
    p = subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=60, check=False)
    if p.returncode:
        raise ValueError(f"openssl {args[0]} exit {p.returncode}")
    return p.stdout


def scratch_key(root: Path, name: str, seed: bytes | None = None) -> tuple[Path, bytes, bytes]:
    """A scratch Ed25519 key for this run: its PEM path, raw seed and raw public key."""
    pem = root / f"{name}.pem"
    if seed is None:
        openssl(["genpkey", "-algorithm", "ed25519", "-out", str(pem)])
        der = openssl(["pkey", "-in", str(pem), "-outform", "DER"])
        if len(der) != 48 or der[:16] != ED25519_PRIVATE_DER:
            raise ValueError("unexpected Ed25519 key encoding")
        seed = der[16:]
    else:
        body = base64.encodebytes(ED25519_PRIVATE_DER + seed).decode("ascii")
        with pem.open("x") as out:
            out.write(f"-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\n")
    public = openssl(["pkey", "-in", str(pem), "-pubout", "-outform", "DER"])
    if len(public) != 44:
        raise ValueError("unexpected Ed25519 public key encoding")
    return pem, seed, public[12:]


def ed25519_sign(pem: Path, message: bytes, scratch: Path) -> bytes:
    """Sign through openssl alone, so a held key is used without being read (owner decision). The
    message goes to a new file in `scratch`, never beside the key."""
    path = scratch / f"message-{uuid.uuid4().hex}"
    with path.open("xb") as out:
        out.write(message)
    signature = openssl(["pkeyutl", "-sign", "-rawin", "-inkey", str(pem), "-in", str(path)])
    if len(signature) != 64:
        raise ValueError("unexpected Ed25519 signature length")
    return signature


def granted_selector(selector: bytes, arch: str, release_key: bytes, signer: Path, scratch: Path) -> bytes:
    """The dev form of a selector: the fixture fields, the release key and its certificate."""
    if len(selector) != 136 or not selector.startswith(b"FOSRAW01"):
        raise ValueError("expected a fixture selector")
    return (b"FOSRAW02" + selector[8:] + release_key
            + ed25519_sign(signer, dev_certificate_message(arch, release_key), scratch))


def initial_selector(reference: bytes, build: dict[str, Any]) -> bytes:
    """Provision the initial selection from the independently verified repeat build."""
    if hashlib.sha256(reference).hexdigest() != build["image_sha256"]:
        raise ValueError("reference changed after verification")
    offset = cold_partition_start(reference) + 8192
    sector = reference[offset:offset + 512]
    if (sector[:8] != b"FOSJRNL1" or int.from_bytes(sector[8:16], "little") != 1
            or sector[24:26] != b"\x01\0" or sector[32:64].hex() != build["payload_sha256"]):
        raise ValueError("expected the initial committed A publication")
    table = (len(reference) // 512).to_bytes(8, "little")
    table += b"".join(reference[i:i + 48] for i in range(1024, 1024 + 10 * 128, 128))
    return (b"FOSRAW01" + hashlib.sha256(sector).digest() + bytes.fromhex(build["envelope_sha256"])
            + bytes.fromhex(build["layout_identity"]) + hashlib.sha256(table).digest())


LOADER_PATH = {
    "x86_64": (b"EFI        ", b"BOOT       ", b"BOOTX64 EFI"),
    "aarch64": (b"EFI        ", b"BOOT       ", b"BOOTAA64EFI"),
}


def esp_file(esp: bytes, path: tuple[bytes, ...]) -> bytes:
    """A file as firmware reads it from a FAT16 volume: each directory entry in turn, then the
    file's cluster chain in the first FAT, cut to the size its entry records."""
    sector, spc, reserved, fats, root_entries, _, _, fat_size = struct.unpack_from("<HBHBHHBH", esp, 11)
    if sector != 512 or not spc or not fat_size:
        raise ValueError("ESP is not FAT16 with 512-byte sectors")
    root = reserved + fats * fat_size
    data = root + root_entries * 32 // 512

    def chain(cluster: int) -> bytes:
        blocks: list[bytes] = []
        while 2 <= cluster < 0xFFF8:
            if len(blocks) > 65536:
                raise ValueError("ESP cluster chain loops")
            blocks.append(esp[(data + (cluster - 2) * spc) * 512:(data + (cluster - 1) * spc) * 512])
            cluster = struct.unpack_from("<H", esp, reserved * 512 + cluster * 2)[0]
        return b"".join(blocks)

    blob, size = esp[root * 512:data * 512], 0
    for depth, name in enumerate(path):
        entry = b""
        for at in range(0, len(blob) - 31, 32):
            if blob[at] == 0:
                break
            if blob[at:at + 11] == name and not blob[at + 11] & 0x08:
                entry = blob[at:at + 32]
                break
        # Every component but the last is a directory, and the last is a file.
        if not entry or bool(entry[11] & 0x10) != (depth < len(path) - 1):
            raise ValueError(f"ESP has no {name.decode(errors='replace').strip()!r}")
        blob = chain(struct.unpack_from("<H", entry, 26)[0])
        size = struct.unpack_from("<I", entry, 28)[0]
    if size > len(blob):
        raise ValueError("ESP file is shorter than its directory entry")
    return blob[:size]


# With these somebody on the host ends QEMU. Any other signal is a crash of QEMU, and a guest can cause that.
HOST_SIGNALS = {-signal.SIGHUP, -signal.SIGINT, -signal.SIGTERM, -signal.SIGKILL}


def stop_kind(result: dict[str, Any]) -> str:
    """How QEMU ended: the harness's guest deadline elapsed, somebody else on the host stopped it, or by itself."""
    if result["timed_out"]:
        return "deadline"
    return "host" if result["returncode"] in HOST_SIGNALS else "exit"


def no_guest_ran(result: dict[str, Any], before: bytes, after: bytes) -> bool:
    """fos-zzfwd: the deadline passed before the firmware handed any boot option control, nothing of
    ours printed and the disk is exactly as built. No guest of ours ran, so the case did not run.
    fos-5fnm1: the same if QEMU ended with an error before the firmware printed one byte."""
    return result["unreached"] is True and after == before


def linux_observer(event: dict[str, Any], guest: Path) -> milestones.LiveObserver | None:
    """Only the authorized dev-linux attempt has an independent program and TCP exchange."""
    if event["case"] != "dev-linux" or not milestones.observer_enabled_from_env():
        return None
    import test_frm02_e2e as frame
    try:
        tree = frame.current_git_tree("scripts/test_rel01_e2e.py", "scripts/rel01_milestone_observer.py")
        binding = milestones.AttemptBinding(tree, event["efi_sha256"], event["program_sha256"],
                                            event["arch"], event["run"], event["attempt"])
        return milestones.LiveObserver(frame.console_path(guest), binding)
    except (OSError, ValueError, subprocess.SubprocessError):
        event["milestones"] = {"diagnosis_status": "did-not-run", "reason": "UnboundAttempt"}
        return None


def record_milestones(observer: milestones.LiveObserver, event: dict[str, Any], result: dict[str, Any],
                      linux: bytes, expected: bytes, after: bytes, slots: list[str]) -> None:
    """Consume observations after shutdown, separately from the REL.01 verdict and gate rows."""
    import test_frm02_e2e as frame
    try:
        tree = frame.current_git_tree("scripts/test_rel01_e2e.py", "scripts/rel01_milestone_observer.py")
        # The loader extracted from the ESP and bytes put on the unsigned data volume
        # must match the independent EFI and program inputs selected at launch.
        binding = milestones.AttemptBinding(tree, event["loader_sha256"], hashlib.sha256(linux).hexdigest(),
                                            event["arch"], event["run"], event["attempt"])
        binding.validate()
        facts = program_facts(linux)
        proc = frame.loaded_divergence(result["proc_lines"], binding.arch, binding.attempt, "program", facts)
        matches_isa = (linux[:6] == MAGIC + b"\x02\x01" and
                       int.from_bytes(linux[18:20], "little") == {"x86_64": 62, "aarch64": 183}[binding.arch])
        stop = result["stop"] or event["stop"]
        terminal = {"stop": stop, "returncode": result["returncode"], "decision_ns": observer.decision_ns}
        meta = dict(observer.meta, terminal_watchdog_state=terminal)
        captured = b"".join(row.data for row in observer.samples)
        if captured != (result["console"] or b""):
            if (result["console"] or b"").startswith(captured):
                meta.update(truncated=True, capture_reason="UnobservedTail")
            else:
                meta.update(capture_status="contradiction", capture_reason="ConsoleChangedAfterCapture")
        if observer.decision_ns is None:
            meta.update(clock_unordered=True)
        correlation = {
            "binding_digest": binding.binding_digest,
            "terminal_stop": stop, "terminal_returncode": result["returncode"],
            "proc_marker_ok": matches_isa and (proc is None if result["proc_lines"] or stop == "exit" else None),
            "serial_audit_ok": result["judged"]["verdict"] == "passed" and result["slot_lines"] == slots,
            "disk_audit_ok": frame.image_divergence(expected, after, "program") is None,
            "disk_before_sha256": event["before_sha256"], "disk_after_sha256": event["after_sha256"],
            "tcp_peer_ok": peer_observation(observer.path.parent, binding.binding_digest),
        }
        diag = milestones.decode_milestone_samples(observer.binding, PROGRAM_OUTPUT, observer.samples,
                                                  capture_meta=meta, correlation=correlation)
        # Host read completion is an upper bound. EOF and shutdown reads may
        # explain the final output but cannot be backdated to the stop.
        diag["verified_lines_by_stop"] = sum(
            1 for line in diag["milestones"] if observer.decision_ns is not None
            and line["timestamp_available"] and line["observed_interval_ns"][1] <= observer.decision_ns
            and line["watchdog_state"].get("phase") != "after-stop")
        diag["teardown_ns"] = meta.get("teardown_ns")
        diag["watchdog_samples"] = meta.get("ticks")
        diag["next_line_index"] = (diag["complete_lines"] + 1
                                   if diag["complete_lines"] < diag["expected_complete_lines"] else None)
        diag.pop("expected_byte")
        diag.pop("observed_byte")
    except (KeyError, OSError, ValueError, TypeError, struct.error, subprocess.SubprocessError):
        diag = {"diagnosis_status": "did-not-run", "reason": "ObservationUnavailable"}
    event["milestones"] = diag
    try:
        with (observer.path.parent / "milestones.json").open("x", encoding="utf-8") as f:
            json.dump(diag, f, sort_keys=True)
    except OSError:
        event["milestone_save_failed"] = True


class PreparedGuest(NamedTuple):
    qemu: str
    firmware: str
    machine: str
    cpu: str
    inventory: tuple[str, ...]
    image: Path
    selector: bytes | None
    before: bytes
    linux: bytes
    verify_after: Callable[..., None]


def prepare_guest(bin_path: Path, efi: bytes, event: dict[str, Any], canary: str,
                  program: Path | None, *, launch: tuple[str, tuple[str, ...]] | None = None) -> PreparedGuest:
    """Share the full signed disk checks with RUN.01 and the Tier 0 table, which `launch` another path with
    its arguments. No preparation earns a boot verdict."""
    import test_frm02_e2e as frame
    from test_frm03_e2e import VIRT_INVENTORY

    import check_frm01

    arch, attempt = event["arch"], event["attempt"]
    case = event["case"]
    if launch and case != "dev-linux":
        raise ValueError("another program requires a granted Linux disk")
    path, arguments = launch or (PROGRAM_PATH, PROGRAM_RUNS[case].args if case in PROGRAM_RUNS else PROGRAM_ARGS)
    qemu = shutil.which(f"qemu-system-{arch}")
    firmware = frame.lab06.find_edk2_firmware(arch)
    if not qemu or not firmware:
        raise FileNotFoundError(f"missing QEMU or EDK2 for {arch}")
    if arch == "x86_64":
        machine, cpu, inventory = "q35", "qemu64,+smep,+smap,+x2apic,+rdrand", frame.Q35_INVENTORY
        bound, store = frame.frame_evidence.stack_depth_x86, frame.FIRMWARE_VARS.get(Path(firmware).name)
    else:
        machine, cpu, inventory = "virt,gic-version=3", "max", VIRT_INVENTORY
        # Arm boots with a variable store only when REL.01 provisions its selection there.
        bound, store = frame.frame_evidence.stack_depth, "edk2-arm-vars.fd" if case != "raw-missing" else None
    template = Path(firmware).parent / store if store else None
    # Identify the firmware and the fresh store's template, so a stall names its inputs.
    event.update(machine=machine, cpu=cpu, firmware_sha256=hashlib.sha256(Path(firmware).read_bytes()).hexdigest(),
                 vars_template_sha256=hashlib.sha256(template.read_bytes()).hexdigest()
                 if template and template.is_file() else None)
    root = Path(tempfile.mkdtemp(prefix=f"{attempt}-", dir=frame.safe_scratch_base()))
    event.update(root=str(root), efi_sha256=hashlib.sha256(efi).hexdigest())
    esp = prepare_esp(root, arch, efi, attempt, bad_mac=case == "journal-mac")
    pin = hashlib.sha256(esp).hexdigest()
    volume = root / "stage.fat"
    with volume.open("xb") as out:
        out.write(esp)
    # The slot's bootfs seals the loader's own program at /sbin/init (fos-n2tl3).
    linked = check_frm01.linked_elfs_from_efi(efi, arch)
    init = linked["client" if case in SERVED_CASES else "init"]
    if case == "dev-root-init":
        init = status_defect(init)
    init_path = root / "init.elf"
    with init_path.open("xb") as out:
        out.write(init)
    event["init_sha256"] = hashlib.sha256(init).hexdigest()
    sealing = ["--init", str(init_path)]
    sealed = ["--expected-init", event["init_sha256"]]
    event["program_sha256"] = None
    linux = b""
    if case in PROGRAM_CASES:
        if program is None:
            raise FileNotFoundError("no Linux program for this architecture")
        linux = program.read_bytes()
        event.update(init_sha256=None, program_sha256=hashlib.sha256(linux).hexdigest())
        sealing = ["--program", f"{path}={program}",
                   *(word for arg in arguments for word in ("--program-arg", arg)), *SLOT_LIMITS.get(case, ())]
        sealed = []
    event["service_sha256"] = None
    if case in SERVED_CASES:
        service = status_defect(linked["service"]) if case == "dev-served-bad" else linked["service"]
        service_path = root / "service.elf"
        with service_path.open("xb") as out:
            out.write(service)
        event["service_sha256"] = hashlib.sha256(service).hexdigest()
        sealing += ["--service", str(service_path)]
        sealed += ["--expected-service", event["service_sha256"]]
    trust = []
    if case in GRANTED_CASES and not DEV_ROOT_KEY.is_file():
        raise FileNotFoundError("the owner's dev root key is not on this machine")
    if case in AUTHORITY_REFUSALS or case in GRANTED_CASES:
        # A throwaway release key for this disk, certified below by a key that is no root.
        _, seed, release_key = scratch_key(root, "release")
        seed_path = root / "release.seed"
        with seed_path.open("xb") as out:
            out.write(seed)
        sealing += ["--release-seed", str(seed_path)]
        trust = ["--release-key", release_key.hex()]

    def command(args: list[str], *, reject: bool = False) -> dict[str, Any]:
        rc, stdout, _, _, leak = run_bin(bin_path, [*args, "--arch", arch, "--expected-esp", pin], canary)
        if leak or rc != int(reject):
            raise ValueError(f"{args[0]} exit {rc}, expected {int(reject)}, canary leak={leak}")
        body = parse_json_object(stdout)
        expected = "failed" if reject else "passed"
        if body.get("command") != args[0] or body.get("arch") != arch or body.get("status") != expected:
            raise ValueError(f"wrong {args[0]} result")
        return body

    guest = root / "guest.img"
    repeat = root / "repeat.img"
    rc, _, err, _, leak = run_bin(
        bin_path, ["build", "--arch", arch, "--qemu-esp", str(volume), "--out", str(guest)], canary
    )
    if leak or rc != 1 or "--expected-esp" not in err or guest.exists():
        raise ValueError("missing ESP pin must name --expected-esp and leave no output")
    builds = [command(["build", "--qemu-esp", str(volume), *sealing, "--out", str(target)])
              for target in (guest, repeat)]
    pinned = (dict(path=path, sha256=event["program_sha256"], args=list(arguments))
              if case in PROGRAM_CASES else None)
    if (any(builds[0][key] != event[key] for key in ("init_sha256", "service_sha256"))
            or builds[0]["program"] != pinned):
        raise ValueError("generated image sealed a different init, service or program")
    before = guest.read_bytes()
    digest = hashlib.sha256(before).hexdigest()
    if (builds[0] != builds[1] or repeat.read_bytes() != before
            or builds[0]["image_sha256"] != digest or len(before) != 26 * 1024 * 1024):
        raise ValueError("generated image digest, size or repeat build differs")
    layout = builds[0]["layout_identity"]
    event.update(image_sha256=digest, layout_identity=layout, esp_sha256=pin, policy_sha256=policy_digest(before))
    verify = ["verify", *trust, *sealed, "--expected-layout", layout, "--image"]
    original = command([*verify, str(guest)])
    if original["payload_sha256"] != builds[0]["payload_sha256"] or original["program"] != pinned:
        raise ValueError("verification selected a different payload or program")
    wrong_pin = hashlib.sha256(esp + b"changed").hexdigest()
    rc, out, _, _, leak = run_bin(
        bin_path, [*verify, str(guest), "--arch", arch, "--expected-esp", wrong_pin], canary
    )
    # The fixture key does not verify a disk signed by this run's release key, nor the reverse.
    if trust or case == "clean-1":
        other = [] if trust else ["--release-key", scratch_key(root, "stranger")[2].hex()]
        rc_other, out_other, _, _, leak_other = run_bin(
            bin_path, ["verify", *other, "--image", str(guest), "--arch", arch, "--expected-esp", pin], canary
        )
        if leak_other or rc_other != 1 or parse_json_object(out_other).get("status") != "failed":
            raise ValueError("verification accepted a disk under another release key")
    if (leak or rc != 1 or parse_json_object(out).get("reason") != "QEMU ESP layout, loader or digest mismatch"):
        raise ValueError("verification did not enforce the external ESP pin")
    first, length, _, _ = frame.boot_volume(guest)
    if before[first * 512:(first + length) * 512] != esp or frame.data_volume(before) is None:
        raise ValueError("missing DATA or different ESP in generated disk")
    # The loader firmware will run is the file on the generated disk's ESP. It must be the checked
    # EFI byte for byte, and the static stack bound holds for those bytes, not for the input.
    loader = esp_file(before[first * 512:(first + length) * 512], LOADER_PATH[arch])
    event["loader_sha256"] = hashlib.sha256(loader).hexdigest()
    if loader != efi:
        raise ValueError("generated disk's ESP loader differs from the checked EFI")
    depth, _ = bound(loader)
    event["stack_depth"] = depth
    if depth > frame.frame_evidence.STACK_BUDGET:
        raise ValueError(f"ESP loader stack depth {depth} exceeds the Frame budget")
    # Damage a byte outside the FAT header. A valid GPT alone must not pass.
    altered = bytearray(before)
    altered[(first + length) * 512 - 1] ^= 1
    corrupt = root / "changed.img"
    with corrupt.open("xb") as out:
        out.write(altered)
    if command([*verify, str(corrupt)], reject=True)["reason"] != "QEMU ESP layout, loader or digest mismatch":
        raise ValueError("altered ESP did not trip its signed binding")
    event["host_checks"] = ["reject-missing-pin", "repeat-build", "verify",
                            "reject-wrong-pin", "reject-changed-esp"]

    if command([*verify, str(repeat)]) != original:
        raise ValueError("independent reference failed signed verification")
    selector = initial_selector(repeat.read_bytes(), builds[1])
    if case == "raw-selector":
        selector = selector[:8] + bytes([selector[8] ^ 1]) + selector[9:]
    if case == "raw-missing":
        selector = None
    if case in AUTHORITY_REFUSALS or case in GRANTED_CASES:
        selector = granted_selector(selector, arch, bytes.fromhex(trust[1]), authority_signer(case, root)[0], root)
    event["selector_sha256"] = hashlib.sha256(selector).hexdigest() if selector else None

    # Damage only a separate guest copy, after provisioning. Preserve the
    # signed build, reference, and external choice for independent inspection.
    expected_verify = original
    damaged = case in ("raw-journal", "raw-payload")
    if damaged:
        if case == "raw-journal":
            offset = cold_partition_start(before) + 8192 + 480
            reason = "initial cold journal check failed"
        else:
            entry = 1024 + 2 * 128
            start = int.from_bytes(before[entry + 32:entry + 40], "little") * 512
            offset = start + int.from_bytes(before[start + 40:start + 48], "little")
            reason = "slot payload SHA-256 mismatch"
        before = before[:offset] + bytes([before[offset] ^ 1]) + before[offset + 1:]
        guest = root / "fault.img"
        with guest.open("xb") as out:
            out.write(before)
        expected_verify = command([*verify, str(guest)], reject=True)
        if not expected_verify["reason"].startswith(reason):
            raise ValueError("wrong host refusal of damaged raw partition")
        event["fault_offset"] = offset
    if case in PROGRAM_CASES:
        # The slot and its signature never change. Only the unsigned data volume differs.
        content = {"dev-linux-code": code_defect(linux), "dev-linux-short": linux[:len(linux) // 2]}.get(case, linux)
        start, length, _ = frame.data_volume(before)
        volume_at, volume_blocks = (start + 8) * 512, (length - 8) // 8
        many = {"dev-linux-files": MANY, "dev-linux-lost": LOST, "dev-linux-cut": CUT,
                "dev-linux-limited": LIMITED}.get(case)
        volume = bytearray(ext4_volume(volume_blocks, path, content, many))
        if case in VOLUME_FEATURES:
            struct.pack_into("<III", volume, 1024 + 92, *VOLUME_FEATURES[case])
        before = before[:volume_at] + bytes(volume) + before[volume_at + volume_blocks * 4096:]
        guest = root / "program.img"
        with guest.open("xb") as out:
            out.write(before)
        if command([*verify, str(guest)]) != original:
            raise ValueError("the data volume changed the signed verification")
    event["before_sha256"] = hashlib.sha256(before).hexdigest()
    if guest.read_bytes() != before:
        raise ValueError("generated disk changed before boot")

    def verify_after(disk: Path = guest) -> None:
        if command([*verify, str(disk)], reject=damaged) != expected_verify:
            raise ValueError("signed verification changed after boot")
        event["host_checks"].append("verify-after-shutdown")

    return PreparedGuest(qemu, firmware, machine, cpu, inventory, guest, selector, before, linux, verify_after)


def boot_again(event: dict[str, Any], made: PreparedGuest, required: tuple[str, ...], expected_slot: list[str],
               timeout_s: float) -> bool:
    """Start the machine from the disk it has written. The program meets the same policy with all of its counts,
    and its records follow those of the first start in one chain. False if the host kept it from running."""
    import test_frm02_e2e as frame
    arch, attempt, case = event["arch"], event["attempt"], event["case"]
    run, written = PROGRAM_RUNS[case], made.image.read_bytes()
    again, wire = made.image.with_name("again.img"), made.image.with_name("again.pcap")
    with again.open("xb") as out:
        out.write(written)
    disk = frame.disk_facts(again)
    result = frame.run_qemu_case(arch, made.machine, made.qemu, made.firmware, again, made.cpu,
                                 ["-object", f"filter-dump,id=wire,netdev=n0,file={wire}"], attempt, timeout_s,
                                 rel01_selector=made.selector)
    after, stop = again.read_bytes(), stop_kind(result)
    event["boot1_held_ms"] = event["held_ms"]
    event["held_ms"] = result["held_ms"]
    event["again"] = dict(stop=stop, held_ms=result["held_ms"], markers=result["marker_lines"],
                          after_sha256=hashlib.sha256(after).hexdigest(),
                          audit=audit_log(after), mode=event["mode"], replay_argv=result["argv"])
    if stop == "host" or no_guest_ran(result, written, after):
        event["detail"] = "the host kept the machine from its second start"
        return False
    if result["returncode"] not in (0, None) and not wire.is_file():
        raise ValueError(f"second start: QEMU exited {result['returncode']} without writing wire.pcap")
    if not wire.is_file():
        raise ValueError("second start: QEMU did not write wire.pcap")
    sent = frames_sent(wire.read_bytes(), bytes.fromhex(frame.nic_mac(attempt).replace(":", "")))
    event["again"]["sent"] = sent
    printed = result.get("console") or b""
    if stop == "deadline" or sent != SENT.get(case, ["arp"]) or not printed.endswith(run.output):
        raise ValueError(f"second start: stop={stop} sent={sent} console={printed[-400:]!r}")
    result.update(console=printed.removesuffix(run.output), program_facts=program_facts(made.linux))
    problem = frame.case_divergence(result, arch, attempt, event["mode"], required,
                                    frame.case_inventory(made.inventory, []), disk)
    if not problem and result["slot_lines"] != expected_slot:
        problem = "wrong or missing raw slot verification marker"
    problem = problem or disk_divergence(audited(made.before, run.audit * 2), after, event["again"])
    if problem:
        raise ValueError(f"second start: {problem}")
    made.verify_after(again)
    return True


def boot_generated(bin_path: Path, efi: bytes, event: dict[str, Any], canary: str,
                   timeout_s: float = 20.0, program: Path | None = None) -> None:
    import test_frm02_e2e as frame
    arch, attempt, case = event["arch"], event["attempt"], event["case"]
    refuse = case == "journal-mac" or case in AUTHORITY_REFUSALS
    made = prepare_guest(bin_path, efi, event, canary, program)
    qemu, firmware, machine, cpu, inventory, guest, selector, before, linux, verify_after = made
    disk = frame.disk_facts(guest)
    observer = linux_observer(event, guest)
    wire = guest.parent / "wire.pcap"
    network = ["-object", f"filter-dump,id=wire,netdev=n0,file={wire}"] if case in PROGRAM_RUNS else []
    if case in ("dev-linux", "dev-linux-killed"):
        network += tcp_args(frame.LAB_GATEWAY, observer)
    failing = None
    if case == "dev-linux-lost":
        volume = ext4_place(before)
        files = ext4_tree(before[volume])
        starts = [volume.start + block * 4096 for name in LOST_REFUSED for block in files[name].blocks]
        failing = frame.FailingDisk([range(start, start + 4096) for start in starts])
    logged = frame.LoggedDisk(qemu) if case == "dev-linux-cut" else None
    net = WholeNetwork() if case == "dev-linux-udp" else None
    with net or contextlib.nullcontext():
        result = frame.run_qemu_case(arch, machine, qemu, firmware, guest, cpu, network, attempt, timeout_s,
                                     rel01_selector=selector, still=failing or logged, observer=observer,
                                     netdev=net.netdev() if net else frame.USER_NETWORK)
    loader_reason = "reason=journal_mac" if case == "journal-mac" else f"reason={AUTHORITY_REFUSALS.get(case)}"
    required = (("FOS_BOOT:loader", loader_reason, "fail") if refuse else
                ("elf=1", "bootfs=1", "file=1", "calls=8", "table=1", "retired=1", "reclaimed=64"))
    after = guest.read_bytes()
    lines = result["marker_lines"]
    event.update(markers=lines, slot_lines=result["slot_lines"], proc_lines=result.get("proc_lines"),
                 stages=result["judged"]["stages_passed"], returncode=result["returncode"],
                 stop=stop_kind(result), first_stage=lines[0][9:].split(" ", 1)[0] if lines else None,
                 held_ms=result["held_ms"],
                 # What a program may write is judged later, and a slow disk can keep a part of it from getting there.
                 spoiled=case not in PROGRAM_RUNS and frame.spoiled(before, after, event["mode"]),
                 after_sha256=hashlib.sha256(after).hexdigest(), replay_argv=result["argv"])
    grant = ("authority=validate init=withheld" if case not in GRANTED_CASES else
             "authority=execute init=pinned" if case in PROGRAM_CASES else
             "authority=execute init=sealed" + (" service=sealed" if case in SERVED_CASES else ""))
    expected_slot = ([f"FOS_SLOT:verified arch={arch} attempt={attempt} slot=1 generation=1 bootfs=1 file=1 "
                      f"{grant} ok"] if event["mode"] in ("pass", "loaded", "program", "service") else [])
    if case in PROGRAM_CASES and case in GRANTED_CASES:
        expected_slot.append(f"FOS_SLOT:program arch={arch} attempt={attempt} path={PROGRAM_PATH} "
                             f"sha256={event['program_sha256']} ok")
    expected = audited(before, PROGRAM_RUNS[case].audit) if case in PROGRAM_RUNS else before
    if observer is not None:
        record_milestones(observer, event, result, linux, expected, after, expected_slot)
    # A signal this harness did not send means the host stopped QEMU early: the guest was never
    # judged. Running past the deadline is the guest's own failure, kept as observed (fos-h47gg.1),
    # unless the firmware never handed over and the disk is untouched: then no guest ran (fos-zzfwd).
    if event["stop"] == "host":
        event["detail"] = f"host stopped QEMU with signal {-result['returncode']}"
        return
    if no_guest_ran(result, before, after):
        event["detail"] = ("deadline passed before the firmware handed over" if event["stop"] == "deadline" else
                           f"QEMU exit {result['returncode']}" + frame.first_words(result))
        return
    if event["stop"] == "deadline":
        why = {"quiet": "serial fell silent", "flood": "it asked for the disk without an end"}.get(
            result["stop"], "no shutdown within the cap")
        raise ValueError(f"guest deadline: {why}, first stage {event['first_stage']}")
    if case in PROGRAM_RUNS:
        # Asked before what the program says: it may say that it was refused, with the packet long gone.
        if result["returncode"] not in (0, None) and not wire.is_file():
            raise ValueError(f"QEMU exited {result['returncode']} without writing wire.pcap")
        if not wire.is_file():
            raise ValueError("QEMU did not write wire.pcap")
        mac = frame.nic_mac(attempt)
        dump, mac = wire.read_bytes(), bytes.fromhex(mac.replace(":", ""))
        event["sent"] = frames_sent(dump, mac)
        if event["sent"] != SENT.get(case, ["arp"]):
            raise ValueError(f"the guest sent {event['sent']}, expected {SENT.get(case, ['arp'])}")
        if case == "dev-linux-killed" and (problem := killed_divergence(dump, mac)):
            raise ValueError(problem)
        if net is not None:
            event["heard"] = [f"{port} {where}:{to} {data!r}" for port, where, to, data in net.heard]
            if net.fault:
                raise ValueError(net.fault)
            event["tcp_echoes"] = net.pair.verify(dump, mac)
            expected = audited(before, datagram_audit(net.heard, after))
        printed, output = result.get("console") or b"", PROGRAM_RUNS[case].output
        if not printed.endswith(output):
            raise ValueError(f"program transcript differs: console_bytes={len(printed)}, stages={len(lines)}")
        result.update(console=printed.removesuffix(output), program_facts=program_facts(linux))
    if case == "dev-root-init":
        # Only the sealed copy fails its own check 6: the loader's embedded program exits 0.
        problem = frame.case_divergence(result, arch, attempt, "loaded",
                                        ("reason=loaded_status", frame.LOADED["status"][1]))
    elif case == "dev-served-bad":
        problem = (frame.pair_divergence(result.pop("svc_lines"), result.pop("route_lines"), arch, attempt,
                                         "service", refused=True)
                   or frame.case_divergence(result, arch, attempt, "loaded",
                                            ("reason=loaded_status", "pages=35 yields=2 status=6 ok")))
        if b"pair " in (result.get("console") or b""):
            raise ValueError("a refused request reached the user console")
    elif case in PROGRAM_REFUSALS:
        problem = frame.case_divergence(result, arch, attempt, "loaded", (f"reason={PROGRAM_REFUSALS[case]}", None))
    elif case in RAW_REFUSALS:
        # A post-firmware refusal must end at ready, before either program.
        reason = f"reason={RAW_REFUSALS[case]}"
        problem = frame.case_divergence(result, arch, attempt, "loaded", (reason, None))
        if b"FOS_" in (result.get("console") or b""):
            raise ValueError("raw refusal reached the user console")
    else:
        problem = frame.case_divergence(result, arch, attempt, event["mode"], required,
                                        frame.case_inventory(inventory, []), disk)
    if not problem and result["slot_lines"] != expected_slot:
        problem = "wrong or missing raw slot verification marker"
    if logged is not None:
        # Judge this one even if the program found something wrong itself: the cut says why.
        wrong, event["cut_costs"] = cut_divergence(before, logged.writes(), after)
        problem = wrong or problem
    if case == "dev-linux-tree":
        problem = problem or tree_divergence(before, after)
    if case == "dev-linux-files":
        expected = emptied(expected, after)
    if case in ("dev-linux-cut", "dev-linux-tree"):
        # Its own judge has read the volume. Everything around it must still be exact.
        volume = ext4_place(before)
        expected = expected[:volume.start] + after[volume] + expected[volume.stop:]
    if failing is not None:
        problem = (problem or failing.fault or lost_divergence("power cut", before, failing.cut, 3, b"new")
                   or lost_divergence("end", before, after, len(LOST_AUDIT), b"newer"))
        if not problem and failing.kept != after:
            problem = "a power cut at the end loses writes"
    else:
        problem = problem or disk_divergence(expected, after, event)
    if case in PROGRAM_RUNS:
        event["audit"] = audit_log(after)
    if problem:
        raise ValueError(problem)
    verify_after()
    if case in RESTARTED and not boot_again(event, made, required, expected_slot, timeout_s):
        return
    event["status"] = "passed"


def guest_verdict(events: list[dict[str, Any]],
                  arches: tuple[str, ...] = GUEST_ARCHES) -> dict[str, Any]:
    cases = planned_cases()
    expected = Counter((arch, case) for arch in arches for case in cases)
    observed = Counter((row["arch"], row["case"]) for row in events)
    missing = sorted((expected - observed).elements())
    unexpected = sorted((observed - expected).elements())
    counts = Counter(row["status"] for row in events)
    if (missing or unexpected or set(counts) - {"passed", "did-not-run"}
            or set(arches) - set(GUEST_ARCHES) or any(n != 1 for n in expected.values())):
        status = "failed"
    else:
        status = "did-not-run" if not expected or counts["did-not-run"] else "passed"
    return {"status": status, "expected": len(expected), "passed": counts["passed"],
            "failed": counts["failed"], "unrun": counts["did-not-run"] + len(missing),
            "missing": missing, "unexpected": unexpected}


def run_guests(bin_path: Path, images: dict[str, Path], run: str, canary: str,
               timeout_s: float = 20.0, programs: dict[str, Path] | None = None) -> dict[str, Any]:
    events = []
    if images.keys() - set(GUEST_ARCHES) or (programs and programs.keys() - images.keys()):
        raise ValueError("REL.01 requires a matching supported guest image for each program")
    arches = tuple(arch for arch in GUEST_ARCHES if arch in images)
    for arch in arches:
        for case in planned_cases():
            started = time.monotonic()
            event = {"run": run, "arch": arch, "case": case, "step": len(events) + 1,
                     "attempt": f"{run}-{arch}-{case}", "status": "did-not-run",
                     "mode": "refuse" if case in (*RAW_REFUSALS, *AUTHORITY_REFUSALS, "journal-mac")
                     else "loaded" if case in ("dev-root-init", "dev-served-bad") or case in PROGRAM_REFUSALS
                     else "service" if case == "dev-served"
                     else "program" if case in PROGRAM_RUNS else "pass"}
            events.append(event)
            try:
                boot_generated(bin_path, images[arch].read_bytes(), event, canary, timeout_s,
                               (programs or {}).get(arch))
            except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
                event["detail"] = str(exc)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                # No slow disk explains a write that no such guest may make.
                held = None if event.get("spoiled") else host_held(event.get("held_ms"), event.get("returncode"))
                event.update(status="did-not-run" if held else "failed", detail=f"{held}: {exc}" if held else str(exc))
            event["elapsed_ms"] = int((time.monotonic() - started) * 1000)
            # A passed case's disks are spent (~75 MB each, ~15 per run on $BIG_SCRATCH). Keep the
            # scratch of a case that failed or did not run, for its replay_argv.
            if event["status"] == "passed" and event.get("root"):
                shutil.rmtree(event["root"], ignore_errors=True)
    return {"evidence_class": "Native", "scope": "fixed QEMU validation guests",
            "builder_sha256": hashlib.sha256(bin_path.read_bytes()).hexdigest(),
            **guest_verdict(events, arches), "events": events}


# The landing gate judges these fields of each guest case (frame_evidence.rel_observation).
ROW_KEYS = ("run", "tree", "arch", "case", "step", "attempt", "status", "machine", "cpu",
            "efi_sha256", "loader_sha256", "stack_depth", "firmware_sha256", "vars_template_sha256",
            "image_sha256", "init_sha256", "service_sha256", "program_sha256", "policy_sha256", "first_stage", "stop",
            "returncode", "slot_lines", "proc_lines", "sent")


def gate_rows(native: dict[str, Any], tree: str) -> list[str]:
    """One row per planned case, in order, failed or unrun ones included, bound to this run."""
    rows = []
    for event in native["events"]:
        row = {key: event.get(key) for key in ROW_KEYS}
        if event["case"] == "dev-linux-udp":
            row["tcp_echoes"] = event.get("tcp_echoes")
        row.update(tree=tree, embedding="Native", builder_sha256=native["builder_sha256"],
                   marker_lines=event.get("markers"))
        rows.append("row=rel01 " + json.dumps(row, sort_keys=True, allow_nan=False))
    return rows


def run_cli_disposable_suite(
    bin_path: Path, case_id: str, canary: str
) -> tuple[bool, dict[str, Any], str, int, bool]:
    tmp = Path(tempfile.mkdtemp(prefix="fos-rel01-", dir=_scratch_dir()))
    total_ms = 0
    leaked = False
    try:
        lock_file = ROOT / "constellation.lock"
        lock_args = ["--lock", str(lock_file)]
        x86_img = tmp / "guest-x86_64.img"
        arm_img = tmp / "guest-aarch64.img"

        if case_id == "fos-y6wn-cli-disposable-loop-image-build-verify-and-swap-refusal":
            rc1, out1, err1, ms1, lk1 = run_bin(
                bin_path, ["build", "--arch", "x86_64", "--out", str(x86_img), *lock_args], canary
            )
            rc2, out2, err2, ms2, lk2 = run_bin(
                bin_path, ["build", "--arch", "aarch64", "--out", str(arm_img), *lock_args], canary
            )
            total_ms += ms1 + ms2
            leaked = leaked or lk1 or lk2
            if rc1 != 0 or rc2 != 0:
                return False, {}, f"build failed rc1={rc1} err1={err1} rc2={rc2} err2={err2}", total_ms, leaked
            b_x86 = parse_json_object(out1)
            b_arm = parse_json_object(out2)

            # Verify both generated disposable images on disk.
            rc3, out3, err3, ms3, lk3 = run_bin(
                bin_path,
                ["verify", "--image", str(x86_img), "--arch", "x86_64", "--expected-layout", b_x86["layout_identity"]],
                canary,
            )
            rc4, out4, err4, ms4, lk4 = run_bin(
                bin_path,
                ["verify", "--image", str(arm_img), "--arch", "aarch64", "--expected-layout", b_arm["layout_identity"]],
                canary,
            )
            # Negative control: swap x86_64 image into aarch64 verifier and vice versa!
            rc5, out5, _, ms5, lk5 = run_bin(
                bin_path, ["verify", "--image", str(x86_img), "--arch", "aarch64"], canary
            )
            rc6, out6, _, ms6, lk6 = run_bin(
                bin_path, ["verify", "--image", str(arm_img), "--arch", "x86_64"], canary
            )
            total_ms += ms3 + ms4 + ms5 + ms6
            leaked = leaked or lk3 or lk4 or lk5 or lk6
            if rc3 != 0 or rc4 != 0:
                return False, {}, f"verify failed rc3={rc3} err3={err3} rc4={rc4} err4={err4}", total_ms, leaked
            for built, verified in [(b_x86, parse_json_object(out3)), (b_arm, parse_json_object(out4))]:
                root = built["bootfs_root_blake3"]
                if built["init_sha256"] is not None or verified["init_sha256"] is not None:
                    return False, {}, "default image unexpectedly names an init", total_ms, leaked
                if (not isinstance(root, str) or len(root) != 64 or root == "0" * 64
                        or any(c not in "0123456789abcdef" for c in root)
                        or root != verified["bootfs_root_blake3"] or not _eq_int(verified.get("bootfs_entries"), 9)):
                    return False, {}, "bootfs root or file count mismatch", total_ms, leaked
            if b_x86["bootfs_root_blake3"] == b_arm["bootfs_root_blake3"]:
                return False, {}, "expected architecture-specific bootfs roots", total_ms, leaked
            if rc5 == 0 or rc6 == 0:
                return False, {}, f"swapped arch verification unexpectedly succeeded rc5={rc5} rc6={rc6}", total_ms, leaked
            j5 = parse_json_object(out5)
            j6 = parse_json_object(out6)
            if "architecture mismatch" not in j5.get("reason", "") or "architecture mismatch" not in j6.get("reason", ""):
                return False, {}, f"unexpected refusal reasons j5={j5} j6={j6}", total_ms, leaked
            # Preserve both valid slot signatures. A transplanted journal is
            # well formed and carries a valid MAC under the same fixture key.
            x86, arm = x86_img.read_bytes(), arm_img.read_bytes()
            refused = 0
            for arch, image, other in [("x86_64", x86, arm), ("aarch64", arm, x86)]:
                start = cold_partition_start(image)
                active = start + 8192
                foreign = cold_partition_start(other) + 8192
                sector = image[active:active + 512]
                if sector[:8] != b"FOSJRNL1" or sector == other[foreign:foreign + 512]:
                    return False, {}, f"{arch} missing distinct cold records", total_ms, leaked
                for case, offset, replacement in [
                    ("lost", active, bytes(512)),
                    ("transplanted", active, other[foreign:foreign + 512]),
                    ("nonempty-spare", start, sector),
                ]:
                    path = tmp / f"{arch}-{case}.img"
                    path.write_bytes(image[:offset] + replacement + image[offset + 512:])
                    rc, out, _, ms, lk = run_bin(
                        bin_path, ["verify", "--image", str(path), "--arch", arch], canary
                    )
                    total_ms += ms
                    leaked = leaked or lk
                    result = parse_json_object(out) if out else {}
                    if (rc != 1 or result.get("status") != "failed"
                            or "initial cold journal" not in result.get("reason", "")):
                        return False, {}, f"{arch} {case} journal rc={rc} result={result}", total_ms, leaked
                    refused += 1
            # Use independently encoded, validation-only static PIE fixtures.
            # Never execute the input or give the image key boot authority.
            init_refusals = 0
            for arch, other, default in [("x86_64", "aarch64", x86_img), ("aarch64", "x86_64", arm_img)]:
                _, elf, _ = staging_inputs(arch)
                init = tmp / f"{arch}.elf"
                init.write_bytes(elf)
                digest = hashlib.sha256(elf).hexdigest()
                image_path = tmp / f"{arch}-init.img"
                build = ["build", "--init", str(init), "--out", str(image_path), *lock_args, "--arch"]
                rc, _, err, ms, lk = run_bin(bin_path, [*build, other], canary)
                total_ms += ms
                leaked = leaked or lk
                if rc != 1 or "e_machine" not in err or image_path.exists():
                    return False, {}, f"{arch} wrong-ISA init refusal rc={rc} {err}", total_ms, leaked
                init_refusals += 1
                rc, out, err, ms, lk = run_bin(bin_path, [*build, arch], canary)
                total_ms += ms
                leaked = leaked or lk
                if rc != 0 or parse_json_object(out)["init_sha256"] != digest:
                    return False, {}, f"{arch} init build rc={rc} {err}", total_ms, leaked
                verify = ["verify", "--arch", arch, "--expected-init"]
                rc, out, err, ms, lk = run_bin(bin_path, [*verify, digest, "--image", str(image_path)], canary)
                total_ms += ms
                leaked = leaked or lk
                result = parse_json_object(out) if out else {}
                if rc != 0 or result.get("init_sha256") != digest or not _eq_int(result.get("bootfs_entries"), 10):
                    return False, {}, f"{arch} init verification rc={rc} {err}", total_ms, leaked
                for path, pin in [(default, digest), (image_path, hashlib.sha256(elf + b"\0").hexdigest())]:
                    rc, out, _, ms, lk = run_bin(bin_path, [*verify, pin, "--image", str(path)], canary)
                    total_ms += ms
                    leaked = leaked or lk
                    result = parse_json_object(out) if out else {}
                    if (rc != 1 or result.get("status") != "failed"
                            or "sealed /sbin/init" not in result.get("reason", "")):
                        return False, {}, f"{arch} expected init refusal rc={rc} {result}", total_ms, leaked
                    init_refusals += 1
            payload = {
                "status": "passed",
                "unit": "fos-y6wn",
                "x86_sha256": b_x86["image_sha256"],
                "arm_sha256": b_arm["image_sha256"],
                "swapped_rejected": True,
                "journal_refusals": refused,
                "init_refusals": init_refusals,
                "image_bytes": x86_img.stat().st_size,
            }
            return True, payload, "ok", total_ms, leaked

        # fos-lax0: deterministic byte-identical rebuild + layout_identity mismatch refusal!
        img1 = tmp / "cand-1.img"
        img2 = tmp / "cand-2.img"
        rc1, out1, err1, ms1, lk1 = run_bin(
            bin_path, ["build", "--arch", "x86_64", "--out", str(img1), *lock_args], canary
        )
        rc2, out2, err2, ms2, lk2 = run_bin(
            bin_path, ["build", "--arch", "x86_64", "--out", str(img2), *lock_args], canary
        )
        total_ms += ms1 + ms2
        leaked = leaked or lk1 or lk2
        if rc1 != 0 or rc2 != 0:
            return False, {}, f"rebuild failed rc1={rc1} err1={err1} rc2={rc2} err2={err2}", total_ms, leaked
        b1 = parse_json_object(out1)
        b2 = parse_json_object(out2)
        if img1.read_bytes() != img2.read_bytes() or b1["image_sha256"] != b2["image_sha256"]:
            return False, {}, "rebuilds were not byte-for-byte identical", total_ms, leaked

        default_img = tmp / "default.raw"
        rc, _, _, ms, lk = run_bin(
            bin_path, ["build", "--arch", "x86_64", "--out", str(default_img)], canary
        )
        total_ms += ms
        leaked |= lk
        expected = img1.read_bytes()
        lock_hex = hashlib.sha256(lock_file.read_bytes()).hexdigest().encode()
        if rc != 0 or default_img.read_bytes() != expected or lock_hex not in expected:
            return False, {}, "default build did not use the repository lock", total_ms, leaked
        rc, _, err, ms, lk = run_bin(
            bin_path, ["build", "--arch", "aarch64", "--out", str(default_img)], canary
        )
        total_ms += ms
        leaked |= lk
        if rc != 1 or not err.strip() or default_img.read_bytes() != expected:
            return False, {}, f"build failed to preserve existing output rc={rc} err={err!r}", total_ms, leaked
        invalid = tmp / "invalid.txt"
        rc, _, err, ms, lk = run_bin(
            bin_path, ["build", "--arch", "x86_64", "--out", str(invalid)], canary
        )
        total_ms += ms
        leaked |= lk
        if rc != 1 or not err.strip() or invalid.exists():
            return False, {}, f"build accepted a non-image output rc={rc} err={err!r}", total_ms, leaked

        wrong_layout = "00" * 32
        rc3, out3, _, ms3, lk3 = run_bin(
            bin_path,
            ["verify", "--image", str(img1), "--arch", "x86_64", "--expected-layout", wrong_layout],
            canary,
        )
        total_ms += ms3
        leaked = leaked or lk3
        if rc3 == 0:
            return False, {}, "wrong layout_identity unexpectedly passed", total_ms, leaked
        j3 = parse_json_object(out3)
        if "layout_identity" not in j3.get("reason", ""):
            return False, {}, f"unexpected layout mismatch reason: {j3}", total_ms, leaked

        payload = {
            "status": "passed",
            "unit": "fos-lax0",
            "deterministic_rebuild": True,
            "image_sha256": b1["image_sha256"],
            "layout_identity": b1["layout_identity"],
            "layout_mismatch_refused": True,
        }
        return True, payload, "ok", total_ms, leaked
    except subprocess.TimeoutExpired:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        # Keep both attempts and every case in the report, including bad
        # JSON and missing outputs. Never echo potentially sensitive bytes.
        return False, {}, f"disposable image check failed ({type(exc).__name__})", total_ms, leaked
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if not isinstance(p, dict) or p.get("status") != "passed" or p.get("unit") != unit:
        return f"expected a passing result from {unit}"
    if unit == "fos-p3h":
        if not all(p.get(k) is True for k in ("x86_64_verified", "aarch64_verified",
                                               "swapped_x86_rejected", "swapped_arm_rejected")):
            return f"missing fos-p3h invariants: {p}"
    elif unit == "fos-4877":
        if not (p.get("clean_gpt_verified") is True and p.get("overlap_refused") is True):
            return f"missing fos-4877 invariants: {p}"
    elif unit == "fos-01nn":
        if not (p.get("deterministic_rebuild") is True and p.get("offset_tamper_refused") is True):
            return f"missing fos-01nn invariants: {p}"
    elif unit == "fos-m521":
        controls = ("layout_mismatch_refused", "invalid_k_refused", "single_segment_preserved_debit",
                    "selected_debit_loss_refused", "dual_segment_loss_refused")
        if any(p.get(field) is not True for field in controls):
            return f"missing fos-m521 invariants: {p}"
        # Initial generation 1, arm 2, first debit 3, healthy commit 4.
        generations = p.get("installed_b_generations")
        if (not isinstance(generations, dict)
                or generations != {"x86_64": 4, "aarch64": 4}
                or any(not _is_exact_int(v) for v in generations.values())):
            return "expected selected generation 4 after both installed slot B commits"
    elif unit == "fos-y6wn":
        if not (p.get("swapped_rejected") is True and _eq_int(p.get("image_bytes"), 524288)
                and _eq_int(p.get("journal_refusals"), 6) and _eq_int(p.get("init_refusals"), 6)):
            return f"missing fos-y6wn invariants: {p}"
    elif unit == "fos-lax0":
        if not (p.get("deterministic_rebuild") is True and p.get("layout_mismatch_refused") is True):
            return f"missing fos-lax0 invariants: {p}"
    else:
        return "unknown REL.01 unit"
    return None


class Rel01UnitTests(unittest.TestCase):
    def test_check_unit_invariants_positive_and_planted_type_bypasses(self) -> None:
        valid_m521 = {
            "status": "passed",
            "unit": "fos-m521",
            "layout_mismatch_refused": True,
            "invalid_k_refused": True,
            "single_segment_preserved_debit": True,
            "selected_debit_loss_refused": True,
            "dual_segment_loss_refused": True,
            "installed_b_generations": {"x86_64": 4, "aarch64": 4},
        }
        self.assertIsNone(check_unit_invariants("fos-m521", valid_m521))
        bad_m521 = dict(valid_m521, installed_b_generations={"x86_64": 4.0, "aarch64": 4})
        self.assertIsNotNone(check_unit_invariants("fos-m521", bad_m521))

        valid_y6wn = {
            "status": "passed",
            "unit": "fos-y6wn",
            "swapped_rejected": True,
            "image_bytes": 524288,
            "journal_refusals": 6,
            "init_refusals": 6,
        }
        self.assertIsNone(check_unit_invariants("fos-y6wn", valid_y6wn))
        for field, val in (("image_bytes", 524288.0), ("journal_refusals", 6.0), ("init_refusals", 6.0)):
            bad = dict(valid_y6wn)
            bad[field] = val
            self.assertIsNotNone(check_unit_invariants("fos-y6wn", bad))
        self.assertIsNotNone(check_unit_invariants("fos-unknown", {"status": "passed", "unit": "fos-unknown"}))

    def test_parse_json_object_rejects_duplicate_keys_nan_and_non_dict(self) -> None:
        self.assertEqual(parse_json_object('{"status":"passed"}'), {"status": "passed"})
        for bad in (
            '{"status":"passed","status":"failed"}',
            '{"image_bytes": NaN}',
            '{"image_bytes": Infinity}',
            '["not-a-dict"]',
            '{bad',
            "[" * 2000 + "]" * 2000,
        ):
            with self.assertRaises(ValueError):
                parse_json_object(bad)
        canary = "CANARY_REL01_deadbeef01"
        self.assertTrue(_text_leaks_canary(f'{{"msg":"{canary}"}}', canary))
        self.assertTrue(_text_leaks_canary('{"msg":"\\u0043ANARY_REL01_deadbeef01"}', canary))
        self.assertFalse(_text_leaks_canary('{"msg":"clean"}', canary))
        with self.assertRaises(ValueError):
            partition_start(b"\x00" * 1025, "WITNESS")
        fake_gpt = bytearray(64 * 512)
        entry_off = 2 * 512
        fake_gpt[entry_off:entry_off + 16] = b"\x01" * 16
        struct.pack_into("<QQ", fake_gpt, entry_off + 32, 0, 40)
        fake_gpt[entry_off + 56:entry_off + 70] = "WITNESS".encode("utf-16-le")
        with self.assertRaises(ValueError):
            partition_start(bytes(fake_gpt), "WITNESS")
        struct.pack_into("<QQ", fake_gpt, entry_off + 32, 34, 50)
        self.assertEqual(partition_start(bytes(fake_gpt), "WITNESS"), 34 * 512)
        # Fill 16 sectors (112 records) of a 17-sector WITNESS partition at the end of the image
        # so the 113th read hits EOF cleanly instead of crashing with struct.error.
        tight_gpt = bytearray(51 * 512)
        tight_gpt[:entry_off + 128] = fake_gpt[:entry_off + 128]
        for idx in range(112):
            off = 35 * 512 + (idx // 7) * 512 + ((idx % 7) + 1) * 64
            struct.pack_into("<8sIHBB16s", tight_gpt, off, b"FOSWIT01", idx + 1, 1, 1, 0, b"t")
        self.assertEqual(len(audit_log(bytes(tight_gpt))), 112)

    def test_whole_network_context_manager_opens_and_closes_cleanly(self) -> None:
        with WholeNetwork() as net:
            self.assertIsNone(net.fault)
            self.assertIn("dgram,id=n0,", net.netdev())
            self.assertEqual(net.answers(b"\x00" * 5), [])
            self.assertEqual(net.answers(b"\x00" * 12 + b"\x08\x06" + b"\x00" * 4), [])
            self.assertEqual(net.answers(b"\x00" * 12 + b"\x08\x00" + b"\x00" * 4), [])
            bad_ip = bytearray(14 + 20)
            bad_ip[0:6] = WholeNetwork.GATEWAY[1]
            bad_ip[12:14] = b"\x08\x00"
            bad_ip[14] = 0x45
            bad_ip[16:18] = (20).to_bytes(2, "big")
            bad_ip[23] = 17
            with self.assertRaises(ValueError):
                net.answers(bytes(bad_ip))
        self.assertEqual(net._socket.fileno(), -1)

        # killed_divergence must reject truncated IPv4/TCP frames cleanly without IndexError.
        mac = bytes.fromhex("525400123456")
        pcap_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        short_ip = b"\xff" * 6 + mac + b"\x08\x00" + b"\x45\x00\x00\x10"
        short_pcap = pcap_hdr + struct.pack("<IIII", 0, 0, len(short_ip), len(short_ip)) + short_ip
        self.assertEqual(killed_divergence(short_pcap, mac), "truncated IPv4 packet on killed connection")

        # ext4_tree must reject out-of-range bitmap pointers with ValueError (not IndexError).
        bad_vol = bytearray(8 * 4096)
        struct.pack_into("<II", bad_vol, 1024, 16, 8)
        struct.pack_into("<IH", bad_vol, 1024 + 84, 11, 256)
        struct.pack_into("<H", bad_vol, 1024 + 56, 0xEF53)
        struct.pack_into("<IIIHH", bad_vol, 4096, 99, 2, 3, 0, 0)
        with self.assertRaises(ValueError):
            ext4_tree(bytes(bad_vol))


def main() -> int:
    if sys.argv[1:] == ["--tcp-peer"]:
        return tcp_peer()
    if (len(sys.argv) == 4 and sys.argv[1] == "--tcp-peer"
            and milestones.HEX64_RE.fullmatch(sys.argv[3])):
        return tcp_peer(Path(sys.argv[2]), sys.argv[3])
    parser = argparse.ArgumentParser(description="REL.01 G1+G2 Image Builder & Candidate Verifier E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled fos-image binary")
    parser.add_argument("--efi-x86_64", type=Path)
    parser.add_argument("--efi-aarch64", type=Path)
    # The landing gate's per-ISA lane: only the Native generated-disk cases, one row each.
    parser.add_argument("--arch", choices=GUEST_ARCHES)
    parser.add_argument("--efi", type=Path)
    # The static PIE that the Linux cases put on the data volume (the fos-boot example linux_hello).
    # Without one, those cases do not run.
    parser.add_argument("--program", type=Path, help="Linux ELF for the selected --arch")
    parser.add_argument("--program-x86_64", type=Path, help="Linux ELF for --efi-x86_64")
    parser.add_argument("--program-aarch64", type=Path, help="Linux ELF for --efi-aarch64")
    parser.add_argument("--timeout", type=float, default=20.0,
                        help="Longest a guest's serial output may stay silent, in seconds; 120 s caps each boot")
    args = parser.parse_args()
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel01UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if not (math.isfinite(args.timeout) and args.timeout > 0):
        parser.error("--timeout must be a positive finite number")
    if not args.bin:
        parser.error("the following arguments are required: --bin")
    if bool(args.efi_x86_64) != bool(args.efi_aarch64):
        parser.error("provide both --efi-x86_64 and --efi-aarch64")
    if bool(args.arch) != bool(args.efi) or (args.arch and args.efi_x86_64):
        parser.error("use --arch with --efi, or --efi-x86_64 with --efi-aarch64")
    if args.program and not args.arch:
        parser.error("--program requires --arch and --efi")
    if (args.program_x86_64 or args.program_aarch64) and not args.efi_x86_64:
        parser.error("--program-x86_64 and --program-aarch64 require the two-guest EFI options")
    selected = ({args.arch: args.program} if args.arch else
                {"x86_64": args.program_x86_64, "aarch64": args.program_aarch64})
    programs = {arch: path for arch, path in selected.items() if path and path.is_file()}
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}, allow_nan=False))
        return 2

    landing = os.environ.get("FOS_FRAME_RUN")
    run_id = f"rel01-{uuid.UUID(landing).hex if landing else uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL01_{uuid.uuid4().hex[:10]}"
    if args.arch:
        import test_frm02_e2e as frame

        tree = frame.current_git_tree()
        if tree == "unbound" or not args.efi.is_file():
            print(json.dumps({"run": run_id, "tree": tree, "arch": args.arch, "status": "did-not-run",
                              "reason": "unbound tree" if tree == "unbound" else f"missing {args.efi}"}, allow_nan=False))
            return 2
        native = run_guests(bin_path, {args.arch: args.efi}, run_id, canary, args.timeout, programs)
        print(json.dumps({"status": native["status"], "tree": tree, "native": native}, indent=2, sort_keys=True, allow_nan=False))
        if landing:
            print("\n".join(gate_rows(native, tree)))
        return {"passed": 0, "failed": 1, "did-not-run": 2}[native["status"]]
    events: list[dict[str, Any]] = []
    step = 0
    failed = False
    unrun = 0

    for attempt_idx in (1, 2):
        attempt = f"attempt-{attempt_idx}"
        for case_id, unit in FROZEN_CASES:
            step += 1
            disposable = unit in ("fos-y6wn", "fos-lax0")
            replay = (f"python3 -IB scripts/test_rel01_e2e.py --bin {bin_path}" if disposable
                      else f"fos-image rel01 {case_id}")
            started = time.monotonic()
            payload = {}
            leaked = False
            status = "failed"
            try:
                if disposable:
                    ok, payload, detail, _, leaked = run_cli_disposable_suite(bin_path, case_id, canary)
                else:
                    rc, out, _, _, leaked = run_bin(bin_path, ["rel01", case_id], canary)
                    ok = rc == 0
                    detail = f"rc={rc}"
                    if ok and not leaked:
                        payload = parse_json_object(out)
                if ok and not leaked:
                    problem = check_unit_invariants(unit, payload)
                    if not problem and not disposable and payload.get("case") != case_id:
                        problem = "result belongs to another case"
                    status = "failed" if problem else "passed"
                    detail = problem or "ok"
            except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
                status, detail = "did-not-run", type(exc).__name__
            except (OSError, ValueError) as exc:
                detail = type(exc).__name__
            if leaked:
                status, detail = "failed", "canary leaked into stdout/stderr"
                payload = {}
            failed |= status == "failed"
            unrun += status == "did-not-run"
            fixture_digest = (
                "canary-leaked" if leaked else hashlib.sha256(
                    json.dumps(payload, sort_keys=True, allow_nan=False).encode("utf-8")
                ).hexdigest()[:16]
            )
            events.append(
                {
                    "run": run_id,
                    "attempt": attempt,
                    "step": step,
                    "unit": unit,
                    "case": case_id,
                    "status": status,
                    "detail": detail,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "leaked_canary": leaked,
                    "fixture_digest": fixture_digest,
                    "evidence_class": "Hosted",
                    "qualifies_qemu_boot": False,
                    "replay_cmd": replay,
                }
            )

    # Reconcile planned frozen cases across both attempts and verify deterministic replay.
    expected = {c for c, _ in FROZEN_CASES}
    counts_by_attempt: dict[str, Counter[str]] = {}
    digests_by_attempt: dict[str, dict[str, tuple[str, str]]] = {}
    for ev in events:
        counts_by_attempt.setdefault(ev["attempt"], Counter())[ev["case"]] += 1
        digests_by_attempt.setdefault(ev["attempt"], {})[ev["case"]] = (ev["status"], ev["fixture_digest"])

    missing: list[str] = []
    unexpected: list[str] = []
    for att in ("attempt-1", "attempt-2"):
        c = counts_by_attempt.get(att, Counter())
        for case_id in sorted(expected):
            if c.get(case_id, 0) != 1:
                missing.append(f"{att}:{case_id}(count={c.get(case_id, 0)})")
        for case_id in sorted(set(c.keys()) - expected):
            unexpected.append(f"{att}:{case_id}")

    nondeterministic: list[str] = []
    a1_map = digests_by_attempt.get("attempt-1", {})
    a2_map = digests_by_attempt.get("attempt-2", {})
    for case_id in sorted(expected):
        s1, d1 = a1_map.get(case_id, ("", ""))
        s2, d2 = a2_map.get(case_id, ("", ""))
        if s1 == "passed" and s2 == "passed" and d1 != d2:
            nondeterministic.append(case_id)

    if not expected or missing or unexpected or nondeterministic:
        failed = True

    summary = {
        "run": run_id,
        "status": "failed" if failed else "did-not-run" if unrun else "passed",
        "evidence_class": "Hosted",
        "qualifies_qemu_boot": False,
        "attempts": 2,
        "expected_cases_per_attempt": len(FROZEN_CASES),
        "total_events": len(events),
        "passed": sum(row["status"] == "passed" for row in events),
        "failed": sum(row["status"] == "failed" for row in events),
        "unrun": unrun,
        "missing": missing,
        "unexpected": unexpected,
        "events": events,
    }
    if args.efi_x86_64 and args.efi_aarch64:
        images = {"x86_64": args.efi_x86_64, "aarch64": args.efi_aarch64}
        native = run_guests(bin_path, images, run_id, canary, args.timeout, programs)
        status = next(s for s in ("failed", "did-not-run", "passed")
                      if s in (summary["status"], native["status"]))
        print(json.dumps({"status": status, "hosted": summary, "native": native}, indent=2, sort_keys=True, allow_nan=False))
        return {"passed": 0, "failed": 1, "did-not-run": 2}[status]
    print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
    return 1 if failed else 2 if unrun else 0


if __name__ == "__main__":
    sys.exit(main())
