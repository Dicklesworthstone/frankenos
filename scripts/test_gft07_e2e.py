#!/usr/bin/env python3
"""GFT.07 G1 (`fos-5del0` / `fos-kfre`) integrated E2E harness for Graft sockets & BusyBox TCP/HTTP:
- `fos-75pq`: half-close a connected socket with unread bytes -> match network byte order, EOF, and poll readiness
- `fos-p3cu`: fragment test peer's HTTP response and TCP echo -> complete BusyBox output & exit status 0

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_gft07_e2e.py --bin <path-to-fos-nucleus-region>

For signed QEMU guests set FOS_BUSYBOX_DIR as in docs/spec/graft-tier0.md.
  python3 -IB scripts/test_gft07_e2e.py --image-tool fos-image --efi-x86_64 x.efi --efi-aarch64 a.efi
Use either architecture alone to request only its six cases.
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
import shlex
import struct
import subprocess
import sys
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-75pq-half-close-unread-bytes-byte-order-eof-and-readiness", "fos-75pq"),
    ("fos-p3cu-fragmented-tcp-echo-and-http-fetch-complete-busybox-output", "fos-p3cu"),
)


def model_inputs(case: str, unit: str) -> dict[str, Any]:
    from test_tier0_e2e import linux_observations

    row = dict(case=case, unit=unit, status="passed")
    if unit == "fos-p3cu":
        return dict(row, echo_exact=True, http_200_exact=True, truncated_http_rejected=True,
                    exit_status=0, http_exit_status=0, echo_bytes=len(b"hello-from-busybox-echo-42"),
                    body_bytes=len(b"franken-os-ready"), echo_fragments=6, http_fragments=7)
    if unit != "fos-75pq":
        raise ValueError("unknown socket fixture")
    # Independent Linux observations request IN, OUT and RDHUP. HUP is
    # returned even when not requested. The model uses the common ABI.
    observed = linux_observations(ROOT / "registries/linux_abi_constants.json")
    poll = observed["x86_64"]["poll"]
    for entry in observed.values():
        if not isinstance(entry["poll"], dict) or any(type(bit) is not int for bit in entry["poll"].values()):
            raise ValueError("invalid poll bits")
    if poll != observed["aarch64"]["poll"]:
        raise ValueError("poll bits differ")
    ready = poll["POLLIN"] | poll["POLLOUT"]
    done = ready | poll["POLLHUP"] | poll["POLLRDHUP"]
    return dict(row, network_byte_order_exact=True, epipe_after_shut_wr=True,
                unread_drained_then_eof=True, poll_readiness_exact=True,
                poll_masks=[ready, ready, done, done], reads=[3, 11, 0])


# These are additional Native observations. The two model cases above
# still run against fos-nucleus-region and never acquire Native credit.
HTTP = b"GET /chunks HTTP/1.1\r\nHost: 10.0.2.2:7\r\nUser-Agent: Wget\r\nConnection: close\r\n\r\n"
DOWNLOAD = bytes(n % 251 for n in range(65_665))
UPLOAD = 70_001
WINDOW_TEXT = b"hello-window\n"
CLIENTS = {
    "fetch": "$b wget -q -O t0.out http://10.0.2.2:7/chunks",
    "echo": "$b head -c 70001 bin/busybox|$b nc 10.0.2.2 7 >t0.out",
    "short": "if $b wget -q -O t0.out http://10.0.2.2:7/chunks;then exit 77;else echo short=$?;fi",
    "deny": "if $b nc 10.0.2.99 7;then exit 77;else echo denied=$?;fi",
    "window": "printf 'hello-window\\n'|$b nc 10.0.2.2 7",
}
# SHA-256 of strace -f -qq -s 200 on Linux 6.12.121-0-virt, strace 6.13.
# The trace identifies the run. Scheduling affects the number of polls
# and reads. Judge the actual wire bytes, status, file and audit instead.
LINUX_TRACES = {
    "x86_64": {
        "fetch": "8b4ebfb647718f4d7cab8fbc3dd8ecef59f3347f3c33ed3f4684dad16b92f48e",
        "echo": "3f4c35caa81b4698d2caa78f8a9274e0bd624c46ee6dd6860a2782c1eb7f645e",
        "short": "5be94af79dba68d9ef131725a8f23b40529a3e28dc0fa679f7988222918cc792",
        "deny": "c6cba93a7bd2c41d1c69b068ea264b180522ed91fb4d90529e71fe8858b176e8",
        "window": "f675d0e4b6995e35281791b45981cbe54a525653fc0beac2ee34e0bfb73e02d3",
    },
    "aarch64": {
        "fetch": "0b1a72597423eedc589d6a58b5f877e8bba0c46146054695ef982e574bc6c497",
        "echo": "bed1d30b61a8b908ee867e289db46eb7d0a51dcd4a586b984541d7c4955295d8",
        "short": "ba99691db91682afc6d99d2ff1ec98bd4494f7b51aba74b35c6123c03fa57ef0",
        "deny": "2e810f92ffe4f75f6be7f5cdc661f964faf07e6c9f8e0ea3bf1f8c8aaf336069",
        "window": "61414f4cc9e5af09b192a6a6c5c9164681897986f1b7a7f3ae11e83b41a8fb37",
    },
}

# The five execve argument vectors recorded in the traces above are
# identical on the two architectures. Keep them independent of CLIENTS.
LINUX_BUSYBOX_ARGV = {
    "fetch": "748de6e8f973e3d92db87767cd21e4ed01a0f9013588d276ea540ad37c822db1",
    "echo": "f075f77bb81ecf5ff09e74a693999e8683b6dd0fb3381022a1208eb8a0c463e6",
    "short": "cd4927a126d6e7c8439b5b50775848bd8de535399eea7e9857cb3be940ba8eb5",
    "deny": "4cf2b81032a42d864a96548522e17cc09144306bf6fb98ef222b54ea94f30f33",
    "window": "4351a3f04bb7fa2a07b95e744a2835d7bcae13ba5c34e5468a1f2de0ef20e407",
}


def client_argv_sha256(case: str, argv: tuple[str, ...]) -> str:
    import test_tier0_e2e as tier

    actual = tier.argv_sha256(argv)
    if case != "half-close" and actual != LINUX_BUSYBOX_ARGV[case]:
        raise NetworkDivergence("command differs from Linux trace")
    return actual


def shell(case: str) -> tuple[str, ...]:
    check = "" if case in ("deny", "window") else "$b sha256sum t0.out;"
    script = f"cd /data;b=bin/busybox;{CLIENTS[case]};{check}echo t0 done"
    return "sh", "-ec", script


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def peer(case: str, read, send, pause) -> int:
    """One guestfwd stdio connection. No listening socket or external destination."""
    pause(0.21)
    if case == "echo":
        # No reply until the upload AND its write-side EOF have arrived.
        body = read(UPLOAD + 1)
        if len(body) != UPLOAD:
            return 1
    else:
        if read(len(HTTP)) != HTTP:
            return 1
        for piece in (b"HTTP/1.1 200 O", b"K\r\nContent-Len", b"gth: 65665\r\nConnection: close\r\n\r", b"\n"):
            send(piece)
            pause(0.03)
        body = DOWNLOAD if case == "fetch" else DOWNLOAD[:-129]
    start = 0
    for size in (1, 126, 2, 32102, 536, 1, 32654, 2060, 8192):
        send(body[start:start + size])
        pause(0.02)
        start += size
        if start >= len(body):
            return 0
    return 1


def peer_args(case: str) -> list[str]:
    import test_rel01_e2e as rel

    command = shlex.join([sys.executable, "-IB", str(Path(__file__).resolve()), "--peer", case])
    return ["-set", f"netdev.n0.host={rel.TCP_SPARE_GATEWAY}",
            "-set", f"netdev.n0.guestfwd=tcp:10.0.2.2:7-cmd:{command}"]


def expectation(case: str, elf: bytes) -> tuple[bytes, bytes]:
    """What the Linux invocation left on disk and printed on both console streams."""
    if case == "deny":
        return b"", b"denied=1\nt0 done\n"
    if case == "window":
        return WINDOW_TEXT, WINDOW_TEXT + b"t0 done\n"
    payload = elf[:UPLOAD] if case == "echo" else DOWNLOAD[:65536] if case == "short" else DOWNLOAD
    line = digest(payload).encode("ascii") + b"  t0.out\nt0 done\n"
    if case == "short":
        line = b"wget: connection closed prematurely\nshort=1\n" + line
    return payload, line


class NetworkDivergence(ValueError):
    """A fixed failure reason safe to include in a replay record."""


class ChangedInputs(NetworkDivergence):
    """The files are not those of this tree. No slow disk excuses that."""


class WindowEcho:
    """Advertise five bytes. Lose the first reopening until the blocked sender probes."""

    def __init__(self, *, writing):
        self.writing = writing
        self.opening = None
        self.refused = False
        self.port = self.first = None
        self.heard = b""
        self.reopened = self.closed = False
        self.replied = 0

    def answer(self, frame, gateway):
        import test_rel01_e2e as rel

        ip = frame[14:]
        _, self.port, seq, ack, flags, room, data = tcp_segment(frame, frame[6:12], self.port)
        tcp = ip[20:int.from_bytes(ip[2:4], "big")]
        pseudo = ip[12:20] + struct.pack(">BBH", 0, 6, len(tcp))
        if ((ip[16:20], frame[:6]) != gateway or rel.internet_sum(ip[:20]) != bytes(2)
                or rel.internet_sum(pseudo + tcp) != bytes(2)):
            raise NetworkDivergence("bad destination or checksum")
        if flags == 2:
            # IPv4 ID and checksum may change on retransmission. Every
            # TCP byte and both endpoints must still name the same SYN.
            opening = (frame[:12], tcp)
            if data or ack or self.heard or self.opening not in (None, opening):
                raise NetworkDivergence("unexpected connection")
            self.opening = opening
            self.first = (seq + 1) % 2**32
            return [rel.tcp_reply(frame, 7300, self.first, 18, 5)]
        if self.first is None or flags not in (16, 17, 24):
            raise NetworkDivergence("bad TCP transition")

        offset = (seq - self.first) % 2**32
        if not self.reopened and len(self.heard) == 5:
            if not self.writing and offset == 4 and not data and flags == 16:
                self.reopened = True
                return [rel.tcp_reply(frame, 7301, (self.first + 5) % 2**32, 16, 4096)]
            if self.writing and offset == 5 and data == b"-" and flags in (16, 24):
                # RFC 9293 §3.8.6.1. Pending writes probe with one new byte.
                # Decline it once and repeat ACK 5 with no credit. Only the
                # retransmission can be accepted after the reader drains.
                if not self.refused:
                    self.refused = True
                    return [rel.tcp_reply(frame, 7301, (self.first + 5) % 2**32, 16, 0)]
                self.reopened = True
        if data:
            end = offset + len(data)
            if (offset > len(self.heard) or self.closed or not self.reopened and end > 5
                    or data != WINDOW_TEXT[offset:end]):
                raise NetworkDivergence("wrong upload or exceeded peer window")
            # The acknowledgement can be lost. Count a prefix only once.
            self.heard += data[len(self.heard) - offset:]
        if flags & 1:
            if self.heard != WINDOW_TEXT or offset != len(self.heard):
                raise NetworkDivergence("early half-close")
            self.closed = True
        received = (self.first + len(self.heard) + self.closed) % 2**32
        if not self.closed:
            credit = 4096 if self.reopened else 5 - len(self.heard)
            return [rel.tcp_reply(frame, 7301, received, 16, credit)] if data else []
        # Keep the two fragments apart until the first has been acknowledged.
        if self.replied == 0 and room >= 5:
            self.replied = 5
            return [rel.tcp_reply(frame, 7301, received, 24, 4096, self.heard[:5])]
        if self.replied == 5 and ack == 7306 and room >= 9:
            self.replied = len(self.heard)
            return [rel.tcp_reply(frame, 7306, received, 25, 4096, self.heard[5:])]
        return [rel.tcp_reply(frame, 7301, received, 16, 4096)] if not self.replied and flags & 1 else []


def network_for(case):
    import test_rel01_e2e as rel

    if case != "window":
        return contextlib.nullcontext()
    network = rel.WholeNetwork()
    network.pair = WindowEcho(writing=True)
    return network


def check_write_probe(steps):
    """Five bytes, closed, one byte refused, same byte accepted, last seven."""
    closed = refused = repeated = opened = False
    probes = covered = 0
    for outgoing, offset, count, window, ack, flags in steps:
        if outgoing:
            if not count:
                continue
            if offset > covered:
                raise NetworkDivergence("gap in the upload")
            if offset + count > 5 and not opened:
                if not closed or (offset, count) != (5, 1) or flags not in (16, 24):
                    raise NetworkDivergence("unexpected data during a write probe")
                probes += 1
                repeated = refused
            covered = max(covered, offset + count)
        elif not opened:
            if ack > covered or not flags & 16:
                raise NetworkDivergence("invalid probe acknowledgement")
            if ack == 5 and not window:
                closed = True
                refused = probes > 0
            elif ack == 6 and window and repeated:
                opened = True
            elif ack >= 5:
                raise NetworkDivergence("probe granted before the refusal and retransmission")
    if not opened or covered != len(WINDOW_TEXT):
        raise NetworkDivergence("missing write probe, retransmission or tail")
    return probes


def check_window(steps):
    """Replay the capture independently of the live peer's state."""
    covered = 0
    held = probed = open_again = False
    for outgoing, offset, count, window, ack, flags in steps:
        if not outgoing and ack == 5:
            if covered < 5:
                raise NetworkDivergence("acknowledged unseen bytes")
            if window == 0:
                held = True
            elif not probed:
                raise NetworkDivergence("window opened before a probe")
            else:
                open_again = True
        if outgoing:
            if count and offset + count > 5 and not open_again:
                raise NetworkDivergence("data beyond closed window")
            if held and not open_again and (offset, count, flags) == (4, 0, 16):
                probed = True
            if count and offset <= covered:
                covered = max(covered, offset + count)
    if not open_again or covered != len(WINDOW_TEXT):
        raise NetworkDivergence("missing probe, reopening or tail")


def network_args(case: str, wire: Path) -> list[str]:
    if any(c in str(wire) for c in ",\r\n"):
        raise ValueError("invalid capture path")
    extra = [] if case in ("deny", "window", "half-close") else peer_args(case)
    return [*extra, "-object", f"filter-dump,id=wire,netdev=n0,file={wire}"]


def check_network_args(case, attempt, argv, wire, network=None):
    import test_frm02_e2e as frame
    import test_rel01_e2e as rel

    extra = network_args(case, wire)
    nic = frame.nic_args(attempt)
    devices = [nic[3], "virtio-serial-pci,id=vs0", frame.CONSOLE_DEVICE]

    def values(flag):
        return [v for k, v in zip(argv, argv[1:]) if k == flag]

    if (network is not None) != (case == "window"):
        raise NetworkDivergence("missing or unexpected isolated peer")
    if network is not None and (not isinstance(network, rel.WholeNetwork) or network.fault or network.heard):
        raise NetworkDivergence("isolated peer failed or received a datagram")
    netdev = network.netdev() if network is not None else "user,id=n0,restrict=on,ipv6=off"
    if (argv[-len(extra):] != extra or values("-set") != extra[:-2][1::2]
            or any(arg in ("-net", "-nic") for arg in argv)
            or values("-netdev") != [netdev]
            or values("-device") != devices or values("-object") != [extra[-1]]):
        raise NetworkDivergence("unexpected guest network")


def tcp_segment(frame, mac, port):
    """Only the one TCP connection between the guest and the restricted peer."""
    import test_rel01_e2e as rel

    ip = frame[14:]
    outgoing = frame[6:12] == mac
    guest, peer = b"\x0a\x00\x02\x0f", b"\x0a\x00\x02\x02"
    size = int.from_bytes(ip[2:4], "big")
    if (not 40 <= size <= len(ip) or ip[0] != 0x45 or ip[9] != 6 or ip[6] & 0x3f or ip[7]
            or ip[12:20] != (guest + peer if outgoing else peer + guest) or (not outgoing and frame[:6] != mac)):
        raise NetworkDivergence("unexpected IP packet")
    tcp = ip[20:size]
    pseudo = ip[12:20] + struct.pack(">BBH", 0, 6, len(tcp))
    if rel.internet_sum(ip[:20]) != bytes(2) or rel.internet_sum(pseudo + tcp) != bytes(2):
        raise NetworkDivergence("invalid IPv4 or TCP checksum")
    source, target, seq, ack, offset, flags, window = struct.unpack_from(">HHIIBBH", tcp)
    head = (offset >> 4) * 4
    client, server = (source, target) if outgoing else (target, source)
    if (not 20 <= head <= len(tcp) or not client or server != 7 or port not in (None, client)
            or flags & 4 or port is None and (not outgoing or not flags & 2)):
        raise NetworkDivergence("unexpected TCP endpoint, header or reset")
    return outgoing, client, seq, ack, flags, window, tcp[head:]


def check_wire(case, event, dump, payload):
    """Account for both byte streams by sequence number. Retransmits cannot fill a hole twice."""
    import test_frm02_e2e as frame
    import test_rel01_e2e as rel

    mac = bytes.fromhex(frame.nic_mac(event["attempt"]).replace(":", ""))
    event["wire_sha256"] = digest(dump)
    local_only = case in ("deny", "half-close")
    routes = ["arp"] if local_only else ["arp", "tcp 10.0.2.2:7"]
    if rel.frames_sent(dump, mac) != routes:
        raise NetworkDivergence("missing boot ARP or unexpected destination")
    event["destinations"] = routes
    header = b"HTTP/1.1 200 OK\r\nContent-Length: 65665\r\nConnection: close\r\n\r\n"
    echo = case in ("echo", "window")
    sent = payload if echo else HTTP
    reply = payload if echo else header + payload
    steps = []
    starts, ended = {}, set()
    seen = {True: bytearray(len(sent)), False: bytearray(len(reply))}
    contiguous = {True: 0, False: 0}
    request_fin_acked = response_fin_acked = False
    port = None
    chunks, closed_windows = Counter(), Counter()
    reply_fragments = 0
    for packet in rel.captured_frames(dump):
        if packet[12:14] == b"\x08\x06" and packet[6:12] == mac and packet[38:42] != b"\x0a\x00\x02\x02":
            raise NetworkDivergence("ARP outside the gateway")
        if packet[12:14] != b"\x08\x00":
            continue
        side, port, seq, ack, flags, window, part = tcp_segment(packet, mac, port)
        expected = sent if side else reply
        if flags & 2:
            if case == "window" and not side and window != 5:
                raise NetworkDivergence("wrong initial send window")
            if starts.setdefault(side, seq) != seq or part or flags != (2 if side else 18):
                raise NetworkDivergence("unexpected second stream or malformed SYN")
            if not side and ack != (starts[True] + 1) % 2**32:
                raise NetworkDivergence("SYN-ACK did not acknowledge guest SYN")
            continue
        if len(starts) != 2 or not flags & 16:
            raise NetworkDivergence("TCP segment before both SYNs or without ACK")
        # Normalize each ACK relative to the first byte of the other
        # stream. The peer can repeat an older ACK but cannot acknowledge
        # a hole. The FIN consumes one more position once it is on the wire.
        other = not side
        acknowledged = (ack - starts[other] - 1) % 2**32
        limit = contiguous[other] + int(other in ended)
        if acknowledged > limit:
            raise NetworkDivergence("TCP ACK beyond contiguous stream")
        if other in ended and acknowledged == limit:
            if side:
                response_fin_acked = True
            else:
                request_fin_acked = True
        offset = (seq - starts[side] - 1) % 2**32
        end = offset + len(part)
        if case == "window":
            steps.append((side, offset, len(part), window, acknowledged, flags))
        if part:
            if echo and not side and True not in ended:
                raise NetworkDivergence("echo before client half-close")
            if not side and not echo and not all(seen[True]):
                raise NetworkDivergence("HTTP response before complete request")
            if not side and acknowledged < len(sent) + int(echo):
                raise NetworkDivergence("reply did not acknowledge complete request")
            if part != expected[offset:end]:
                raise NetworkDivergence("unexpected bytes on the wire")
            if not side and seen[side].find(0, offset, end) >= 0:
                reply_fragments += 1
            seen[side][offset:end] = b"\x01" * len(part)
            if offset <= contiguous[side] < end:
                gap = seen[side].find(0, end)
                contiguous[side] = len(expected) if gap == -1 else gap
            chunks[side] += 1
        if flags & 1:
            if end != len(expected) or not all(seen[side]):
                raise NetworkDivergence("TCP FIN before all bytes")
            ended.add(side)
        elif not window:
            closed_windows[side] += 1
    if local_only:
        if port is not None:
            raise NetworkDivergence("unexpected external TCP packet")
        return
    if case == "window":
        if any(out and count == 1 and offset == 5 for out, offset, count, *_ in steps):
            event["write_probes"] = check_write_probe(steps)
        else:
            check_window(steps)
        event["reopened_after_probe"] = True
    event.update(request_sha256=digest(sent), response_sha256=digest(reply),
                 request_segments=chunks[True], response_segments=chunks[False],
                 response_fragments=reply_fragments,
                 request_fin_acked=request_fin_acked, response_fin_acked=response_fin_acked,
                 zero_windows=dict(guest=closed_windows[True], peer=closed_windows[False]))
    if len(ended) != 2 or reply_fragments < 2:
        raise NetworkDivergence("missing FIN or fragmented reply")
    if not response_fin_acked or (echo and not request_fin_acked):
        raise NetworkDivergence("missing FIN acknowledgement")


def check_network_disk(case, event, before, after, expected):
    import test_frm02_e2e as frame
    import test_rel01_e2e as rel

    data = None
    if case == "deny":
        # No data volume mutation, permit or information-flow label.
        records = ((7, 2, 13, b"10.0.2.99:7"),)
        disk = rel.audited(before, records)
    elif case == "window":
        records = rel.TCP_AUDIT[:2]
        disk = rel.audited(before, records)
    else:
        volume = rel.ext4_place(before)
        original = rel.ext4_tree(before[volume])
        files = rel.ext4_tree(after[volume])
        output = files.pop("t0.out", None)
        if files != original or output is None or output.mode != 0o100644 or output.links != 1:
            raise NetworkDivergence("unexpected changes to the program volume")
        data = output.data
        event.update(file_bytes=len(data), file_sha256=digest(data))
        sync = ((1, 1, 0, b"t0.out"),)
        if case == "half-close":
            # One short file, no traffic outside loopback. Its contents
            # are checked against Linux with the syscall table decoder.
            records = sync
        else:
            if data != expected:
                raise NetworkDivergence("wrong download on the volume")
            # Echo redirects before connecting. The output crosses the
            # small file boundary, then syncs again on the last close.
            records = (sync if case == "echo" else ()) + rel.TCP_AUDIT[:2] + sync * 2
        written = bytearray(rel.audited(before, records))
        written[volume] = after[volume]
        disk = bytes(written)
    wanted = frame.written_image(disk)
    event.update(expected_disk_sha256=digest(wanted), audit_count=len(rel.audit_log(after)))
    if after != wanted or event["audit_count"] != len(records):
        raise NetworkDivergence("disk changed outside the output volume or expected audit records")
    return data


def check_network(case, event, elf, plan, before, after, result, wire, network=None):
    import test_rel01_e2e as rel
    import test_tier0_e2e as tier

    if case == "half-close":
        program, expected, original = half_close_inputs(dict(arch=event["arch"]))
        if elf != program.elf or plan != original:
            raise NetworkDivergence("different Linux half-close program")
        path, payload, output = tier.PROGRAM_PATH, b"", tier.DONE
    else:
        path = tier.BUSYBOX_PATH
        payload, output = expectation(case, elf)
    event["expected_console_sha256"] = digest(output)
    if case not in ("window", "deny", "half-close"):
        event.update(expected_bytes=len(payload), expected_file_sha256=digest(payload))
    check_network_args(case, event["attempt"], result["argv"], wire, network)
    check_wire(case, event, wire.read_bytes(), payload)
    if case == "window" and event.get("write_probes", 0) < 2:
        raise NetworkDivergence("missing blocked BusyBox write")
    if (digest(before) != event["before_sha256"] or digest(after) != event["after_sha256"]
            or digest(before[rel.ext4_place(before)]) != plan["volume_sha256"]):
        raise NetworkDivergence("different disk at verification")
    console = tier.program_payload(event, result, rel.program_facts(elf), plan, path)
    event["console_sha256"] = digest(console)
    if console != output:
        raise NetworkDivergence("wrong client status, diagnostic or checksum")
    raw = check_network_disk(case, event, before, after, payload)
    if case == "half-close":
        check_half_close_answers(event, program, expected, raw)


# Linux 6.12.121-0-virt, same ELF and starting filesystem as the
# signed guest. Hash the decoded answers separately from the entire
# output table so a useful first difference survives a bad digest.
LINUX_HALF_CLOSE_ANSWERS = "5d9d8d8a80484228d03840255bb1f8af2a119b2a36eef63fbcecbb95553f2ba3"
# SHA-256 in order: ELF, ext4, first raw Linux file, file with the
# checked remaining ppoll interval zeroed. See docs/spec/graft-sockets.md.
LINUX_HALF_CLOSE = {
    "x86_64": (
        "481878fdd1f6348e9341d825c62b8c1f1dfdce554d7c257721416498976bb626",
        "d42aab4860832d4b61d04bc7177bc8a9692cad39788d3cc18236bbc6c50e7f8c",
        "c6231efc5a6cdef25af8ececcff603e732ca0ca9f0b4d4c7019a03e51a19bd32",
        "420362dce293c486176a77d82cefc5a4f99d2d0dd7fcabfcd3078a9469b106a5",
    ),
    "aarch64": (
        "f044fdfabfc47b78eb0263d10aa8a9f645e66b382cf6b025c6bea2240405657b",
        "ea5a105f6e74d88adf38e8a7e28b48f8fc9f5bc00ad385814f36b4166821804e",
        "b13b13560224dffa1db8ab4e4fe2748312cef139d8e4ad1de41bc32b6ceadbf7",
        "bd51e76c8dde6934b41a4065c1fc1eb8e99e4124b08f10099bf874a0364d4f70",
    ),
}


def half_close_program(arch, rows):
    """Build one Linux ELF for both kernels. Only the standard three fds are initially open."""
    import test_tier0_e2e as tier

    t = tier.Table(arch, rows)
    expected = {}
    upper = 1 << 32
    interest = t.POLLIN | t.POLLOUT | t.POLLRDHUP
    ready = t.POLLIN | t.POLLOUT
    done = ready | t.POLLRDHUP | t.POLLHUP

    def begin(name):
        t.row = t.rows[name] = ([], [])
        expected[name] = [[], []]
        return expected[name]

    def ask(result, call, *args):
        returns.append(result)
        return t.call(call, *args)

    def buffer(value, fill=None):
        outputs.append(value.rstrip(b"\0").hex())
        return t.out(len(value), fill=fill if fill is not None else b"\xa5" * len(value))

    def read(fd, count, data):
        ask(len(data), "read", fd, buffer(data.ljust(count, b"\xa5")), count)

    def send(fd, data, result=None):
        ask(len(data) if result is None else result, "sendto", fd, t.data(data), len(data), t.MSG_NOSIGNAL, 0, 0)

    def poll(number, events, want, seconds=0):
        layout = struct.Struct("<iHH")
        record = buffer(layout.pack(number, events, want), layout.pack(number, events, 0))
        ask(1, "ppoll", record, 1, t.data(struct.pack("<QQ", seconds, 0)), 0, 8)

    returns, outputs = begin("descriptor")
    pair = buffer(struct.pack("<ii", 3, 4))
    ask(0, "pipe2", pair, t.O_NONBLOCK)
    first, last = t.halves(pair)
    ask(-t.ENOTSOCK, "shutdown", first, -1)
    ask(0, "close", first)
    ask(-t.EBADF, "shutdown", first, -1)
    ask(0, "close", last)

    returns, outputs = begin("accepted")
    address = struct.pack("<H", t.AF_INET) + struct.pack(">H", 18080) + bytes((127, 0, 0, 1)) + bytes(8)
    server = ask(3, "socket", t.AF_INET, t.SOCK_STREAM, 0)
    ask(-t.EINVAL, "shutdown", server, upper | 3)
    ask(0, "bind", server, t.data(address), len(address))
    ask(0, "listen", server, 1)
    client = ask(4, "socket", t.AF_INET, t.SOCK_STREAM, 0)
    ask(0, "connect", client, t.data(address), len(address))
    peer = ask(5, "accept4", server, 0, 0, t.O_CLOEXEC)
    ask(0, "close", server)
    length = struct.pack("<I", len(address))
    ask(0, "getpeername", client, buffer(address), buffer(length, length))
    # A second exchange on the very same accepted descriptor catches a
    # server implementation that ends the connection on its first reply.
    for request, response in ((b"first", b"one"), (b"second", b"two")):
        send(client, request)
        read(peer, 16, request)
        send(peer, response)
        read(client, 16, response)
    payload = b"UNREAD_PAYLOAD"
    send(peer, payload)
    ask(len(payload), "recvfrom", client, buffer(payload), len(payload), t.MSG_PEEK | t.MSG_WAITALL, 0, 0)
    poll(4, interest, ready)
    ask(0, "shutdown", client, upper | t.SHUT_WR)
    send(client, b"NOPE", -t.EPIPE)
    poll(4, interest, ready)
    read(peer, 4, b"")
    ask(0, "shutdown", peer, t.SHUT_WR)
    poll(4, t.POLLRDHUP, t.POLLRDHUP | t.POLLHUP, 2)
    poll(4, interest, done)
    read(client, 3, b"UNR")
    read(client, 32, b"EAD_PAYLOAD")
    read(client, 32, b"")
    poll(4, interest, done)
    ask(0, "close", peer)
    ask(0, "close", client)

    for how, name in ((t.SHUT_RD, "read"), (t.SHUT_RDWR, "both")):
        returns, outputs = begin(name)
        pair = buffer(struct.pack("<ii", 3, 4))
        ask(0, "socketpair", t.AF_UNIX, t.SOCK_STREAM, 0, pair)
        client, peer = t.halves(pair)
        send(peer, b"abc")
        ask(-t.EINVAL, "shutdown", client, upper | 3)
        poll(3, interest, ready)
        ask(0, "shutdown", client, upper | how)
        mask = done if how == t.SHUT_RDWR else ready | t.POLLRDHUP
        poll(3, interest, mask)
        read(client, 1, b"a")
        read(client, 8, b"bc")
        read(client, 8, b"")
        poll(3, interest, mask)
        if how == t.SHUT_RD:
            send(client, b"ok")
            read(peer, 8, b"ok")
        else:
            send(client, b"x", -t.EPIPE)
            read(peer, 8, b"")
        ask(0, "close", client)
        ask(0, "close", peer)
    return tier.emit(t, tier.CODE[arch]), expected


def half_close_digest(answers):
    return digest(json.dumps(answers, sort_keys=True, separators=(",", ":")).encode("ascii"))


def half_close_inputs(event):
    import test_tier0_e2e as tier

    arch = event["arch"]
    program, expected = half_close_program(arch, tier.registry())
    elf_sha, volume_sha, linux_raw_sha, table_sha = LINUX_HALF_CLOSE[arch]
    if digest(program.elf) != elf_sha or half_close_digest(expected) != LINUX_HALF_CLOSE_ANSWERS:
        raise NetworkDivergence("changed Linux half-close fixture")
    plan = dict(program_sha256=elf_sha, volume_sha256=volume_sha)
    event.update(plan, launch=tier.PROGRAM_PATH, linux_raw_sha256=linux_raw_sha,
                 linux_answers_sha256=LINUX_HALF_CLOSE_ANSWERS, linux_table_sha256=table_sha)
    return program, expected, plan


def check_half_close_answers(event, program, expected, raw):
    import test_tier0_e2e as tier

    actual = tier.answers(program, raw)
    event.update(answers_sha256=half_close_digest(actual),
                 returns=sum(len(pair[0]) for pair in actual.values()),
                 buffers=sum(len(pair[1]) for pair in actual.values()))
    if (list(actual) != list(expected) or list(actual) != ["descriptor", "accepted", "read", "both"]
            or event["returns"] != 66 or event["buffers"] != 33
            or half_close_digest(expected) != LINUX_HALF_CLOSE_ANSWERS):
        raise NetworkDivergence("incomplete or changed Linux half-close fixture")
    for name, row in program.table.rows.items():
        # Never print a buffer or a guest-supplied number. Keep the
        # trusted row, call name or byte position for a targeted replay.
        if defect := tier.difference(row, expected[name], actual[name]):
            raise NetworkDivergence(f"{name} {defect.partition(':')[0]}")
    if event["answers_sha256"] != LINUX_HALF_CLOSE_ANSWERS:
        raise NetworkDivergence("unmatched Linux half-close result")
    # The raw Linux ppoll updates the remaining interval. Check the
    # whole timespec, then exclude only that value from the byte match.
    (timeout,) = (call.args[2].target for call in program.table.main
                  if call.name == "ppoll" and call.args[2].target.parts == (struct.pack("<QQ", 2, 0),))
    pos = timeout.at - tier.TABLE_AT
    seconds, nanos = struct.unpack_from("<qq", raw, pos)
    if not (0 <= nanos < 1_000_000_000 and (0, 0) <= (seconds, nanos) <= (2, 0)):
        raise NetworkDivergence("invalid ppoll remainder")
    normalized = raw[:pos] + bytes(16) + raw[pos + 16:]
    event["table_sha256"] = digest(normalized)
    if event["table_sha256"] != LINUX_HALF_CLOSE[program.table.arch][3]:
        raise NetworkDivergence("unexpected change to the syscall table")


def lost_download(case, after, records, limit):
    """Recognize the linked pair for this client's unsynced output, without printing targets."""
    import test_rel01_e2e as rel

    sync = ((1, 1, 0, b"t0.out"),)
    prefix = (sync if case == "echo" else ()) + rel.TCP_AUDIT[:2]
    if len(records) == len(prefix) + 3:
        prefix += sync  # The first whole-file write reached the disk.
    if len(records) != len(prefix) + 2:
        return None
    last = re.fullmatch(r"[0-9]+ kind=17 decision=2 outcome=([0-9]+) ([0-9]+)\+([0-9]+)", records[-1])
    if last is None:
        return None
    errno, offset, size = map(int, last.groups())
    if not size or offset + size > limit:
        return None
    span = f"{offset}+{size}".encode("ascii")
    wanted = (*prefix, (17, 2, errno, b"t0.out"), (17, 2, errno, span))
    if rel.audited(after, wanted) != after:
        return None
    return dict(offset=offset, bytes=size, last_sync_errno=errno)


def interrupted(case, elf, stopped, wire):
    """Partial observations stay outside all the fields checked by check_terminal."""
    import test_rel01_e2e as rel

    console = stopped.result.get("console") or b""
    markers = stopped.result["marker_lines"]
    detail = dict(console_bytes=len(console), console_sha256=digest(console), markers=len(markers))
    if markers:
        last = markers[-1]
        detail["last_marker_sha256"] = digest(last.encode())
        # Only report known kernel outcomes. Guest text may contain private data.
        reasons = {"clock", "no_clock", "clock_raw_back", "clock_range", "clock_source",
                   "clock_entry_back", "clock_stop", "clock_back", "clock_early",
                   "clock_user_ahead", "clock_user_back", "clock_turn_back", "clock_overcharge",
                   "loaded_net_stop", "loaded_signal", "loaded_accounting", "loaded_refused",
                   "loaded_gateway", "loaded_status", "loaded_process", "loaded_memory",
                   "loaded_unsaved"}
        if last.startswith("FOS_BOOT:ready ") and last.endswith(" fail"):
            codes = [word[7:] for word in last.split() if word.startswith("reason=")]
            detail["boot_reason"] = codes[0] if len(codes) == 1 and codes[0] in reasons else "other"
    if wire is not None:
        try:
            with wire.open("rb") as capture:
                data = capture.read(4 * 1024 * 1024 + 1)
            if len(data) <= 4 * 1024 * 1024:
                detail["wire_sha256"] = digest(data)
                detail["wire_packets"] = sum(1 for _ in rel.captured_frames(data))
            else:
                detail["wire_too_large"] = True
        except (OSError, ValueError, struct.error):
            detail["wire_unreadable"] = True
    after = stopped.after
    records = []
    try:
        records = rel.audit_log(after)
        detail["audit_count"] = len(records)
    except (ValueError, struct.error):
        detail["audit_unreadable"] = True
    if case in ("echo", "fetch", "short"):
        expected, _ = expectation(case, elf)
        detail["expected_bytes"] = len(expected)
        if lost := lost_download(case, after, records, len(expected)):
            detail["write_lost"] = lost
        try:
            output = rel.ext4_tree(after[rel.ext4_place(after)]).get("t0.out")
            if output is not None:
                data = output.data
                limit = min(len(data), len(expected))
                prefix = next((i for i in range(limit) if data[i] != expected[i]), limit)
                detail.update(file_bytes=len(data), file_sha256=digest(data), prefix_bytes=prefix)
        except (IndexError, TypeError, ValueError, struct.error):
            detail["volume_unreadable"] = True
    return detail


def client_case(case, tool, efi, timeout, event):
    import test_tier0_e2e as tier

    arch = event["arch"]
    program = None
    if case == "half-close":
        program, _, plan = half_close_inputs(event)
        path, args = tier.PROGRAM_PATH, ()
    else:
        plan = tier.planned(arch)["applet"]
        path, args = tier.BUSYBOX_PATH, shell(case)
        event.update(linux_trace_sha256=LINUX_TRACES[arch][case], volume_sha256=plan["volume_sha256"],
                     program_sha256=plan["program_sha256"], launch=plan["launch"])
    argv = (f"/data/{path}", *args)
    event["argv_sha256"] = client_argv_sha256(case, argv)
    if not tool.is_file() or efi is None or not efi.is_file():
        raise FileNotFoundError("missing image tool or EFI image")
    elf = program.elf if program is not None else tier.applet_program(arch)
    event["builder_sha256"] = digest(tool.read_bytes())
    # Keep local paths, firmware diagnostics and the signing invocation
    # out of the JSON transcript. The run is replayable from its inputs.
    sample = dict(arch=arch, attempt=event["attempt"], case="dev-linux")

    wire = None

    def capture(folder):
        nonlocal wire
        wire = folder / "wire.pcap"
        return network_args(case, wire)

    try:
        with network_for(case) as network:
            disk = tier.signed_guest(tool, efi, sample, elf, timeout, (path, args),
                                     capture, tier.DONE, plan["volume_sha256"], network=network)
    except tier.GuestStopped as exc:
        event["interrupted"] = interrupted(case, elf, exc, wire)
        if tier.DONE not in (exc.result.get("console") or b""):
            raise NetworkDivergence("missing client completion") from exc
        raise NetworkDivergence("missing successful boot marker") from exc
    finally:
        for key in ("efi_sha256", "program_sha256", "volume_sha256", "before_sha256", "after_sha256",
                    "stop", "returncode", "firmware_sha256", "vars_template_sha256", "selector_sha256",
                    "host_checks", "held_ms"):
            if key in sample:
                event[key] = sample[key]
    if disk is None:
        raise FileNotFoundError("guest did not start")
    if wire is None or not wire.is_file():
        raise NetworkDivergence("missing network capture")
    check_network(case, event, elf, plan, *disk, wire, network)


def check_terminal(arch, case, event):
    """Count a case only when all the observers left their results in this attempt."""
    import test_tier0_e2e as tier

    def require_hashes(*names):
        for name in names:
            value = event.get(name + "_sha256")
            if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value) or value == "0" * 64:
                raise NetworkDivergence(f"missing or invalid {name} digest")

    def count(key):
        value = event.get(key)
        if type(value) is not int or value < 0:
            raise NetworkDivergence(f"missing or invalid {key}")
        return value

    require_hashes("efi", "builder", "firmware", "vars_template", "selector", "program", "volume", "argv",
                   "before", "after", "wire", "console")
    if event.get("arch") != arch or event.get("case") != case:
        raise NetworkDivergence("wrong architecture or client case")
    if case == "half-close":
        argv = ("/data/" + tier.PROGRAM_PATH,)
        if event.get("launch") != tier.PROGRAM_PATH:
            raise NetworkDivergence("wrong half-close program path")
    else:
        argv = ("/data/" + tier.BUSYBOX_PATH, *shell(case))
        ref = tier.reference()[arch]["busybox"]
        if (event["program_sha256"] != tier.BUSYBOX[arch][1] or event["volume_sha256"] != ref["volume_sha256"]
                or not tier.busybox_launch(event.get("launch"))):
            raise NetworkDivergence("wrong client image or launch identity")
    if event["argv_sha256"] != client_argv_sha256(case, argv):
        raise NetworkDivergence("wrong client arguments")
    if (event.get("host_checks") != ["reject-missing-pin", "repeat-build", "verify", "reject-wrong-pin",
                                    "reject-changed-esp", "verify-after-shutdown"]
            or event.get("stop") != "exit" or count("returncode") != 0):
        raise NetworkDivergence("incomplete verified boot or shutdown")
    audits = {"deny": 1, "echo": 5, "fetch": 4, "short": 4, "window": 2, "half-close": 1}
    if (event["after_sha256"] != event.get("expected_disk_sha256") or count("audit_count") != audits[case]
            or event["console_sha256"] != event.get("expected_console_sha256")):
        raise NetworkDivergence("missing or conflicting disk, audit or console observation")

    local = case in ("deny", "half-close")
    if event.get("destinations") != (["arp"] if local else ["arp", "tcp 10.0.2.2:7"]):
        raise NetworkDivergence("missing or conflicting wire observation")
    if not local:
        require_hashes("request", "response")
        if (count("request_segments") < 1
                or not 2 <= count("response_fragments") <= count("response_segments")):
            raise NetworkDivergence("incomplete TCP stream")
        if (event.get("response_fin_acked") is not True or type(event.get("request_fin_acked")) is not bool
                or (case in ("echo", "window") and not event["request_fin_acked"])):
            raise NetworkDivergence("missing FIN acknowledgement evidence")
    if case == "half-close":
        elf, volume, raw, table = LINUX_HALF_CLOSE[arch]
        require_hashes("file")
        if (event["program_sha256"] != elf or event["volume_sha256"] != volume
                or event.get("linux_raw_sha256") != raw or event.get("linux_table_sha256") != table
                or event.get("table_sha256") != table or event.get("linux_answers_sha256") != LINUX_HALF_CLOSE_ANSWERS
                or event.get("answers_sha256") != LINUX_HALF_CLOSE_ANSWERS or count("file_bytes") != 11488
                or count("returns") != 66 or count("buffers") != 33):
            raise NetworkDivergence("incomplete Linux half-close comparison")
    elif event.get("linux_trace_sha256") != LINUX_TRACES[arch][case]:
        raise NetworkDivergence("missing Linux client observation")
    elif case == "window":
        if event.get("reopened_after_probe") is not True or count("write_probes") < 2:
            raise NetworkDivergence("missing blocked write observation")
    elif case != "deny":
        require_hashes("file")
        fixed_sizes = {"fetch": len(DOWNLOAD), "short": 65536, "echo": UPLOAD}
        if (count("file_bytes") != count("expected_bytes") or count("file_bytes") != fixed_sizes[case]
                or event["file_sha256"] != event.get("expected_file_sha256") or not event["file_bytes"]):
            raise NetworkDivergence("incomplete client output comparison")
        if case in ("fetch", "short"):
            want_sha = digest(DOWNLOAD if case == "fetch" else DOWNLOAD[:65536])
            if event["file_sha256"] != want_sha:
                raise NetworkDivergence("unexpected client output digest")


def native(tool: Path, images: dict[str, Path | None], timeout: float) -> int:
    from test_tier0_e2e import NativeInputs, wrong

    inputs = NativeInputs(tool, images, "scripts/test_gft03_e2e.py", "scripts/test_gft07_e2e.py")
    tree = inputs.tree
    run = f"gft07-{uuid.uuid4().hex[:10]}"
    events = []
    for arch, efi in images.items():
        replay = f"python3 -IB scripts/test_gft07_e2e.py --image-tool fos-image --efi-{arch} {arch}.efi --timeout {timeout}"
        for case in (*CLIENTS, "half-close"):
            unit = "fos-75pq" if case == "half-close" else "fos-p3cu"
            event = dict(arch=arch, unit=unit, case=case, run=run, step=len(events) + 1,
                         attempt=f"{run}-{arch}-{case}", evidence_class="Native", target="fos-boot",
                         replay_cmd=replay, status="failed", first_divergence=None)
            began, changed = time.monotonic(), False
            events.append(event)
            try:
                if tree == "unbound":
                    raise FileNotFoundError("missing source binding")
                client_case(case, tool, efi, timeout, event)
                check_terminal(arch, case, event)
                if not inputs.matches(arch, event):
                    raise ChangedInputs("source, builder or EFI changed during observation")
            except FileNotFoundError:
                event.update(status="did-not-run", first_divergence="missing verified input or guest")
            except NetworkDivergence as exc:
                event["first_divergence"], changed = str(exc), isinstance(exc, ChangedInputs)
            except subprocess.TimeoutExpired:
                event.update(status="did-not-run", first_divergence="timeout")
            except (OSError, KeyError, IndexError, TypeError, RuntimeError, ValueError, struct.error,
                    subprocess.SubprocessError) as exc:
                event["first_divergence"] = type(exc).__name__
            else:
                event["status"] = "passed"
            if event["status"] == "failed" and not changed:
                end = wrong(event, event["first_divergence"])
                event.update(status=end["status"], first_divergence=end["detail"])
            event["elapsed_ms"] = int((time.monotonic() - began) * 1000)
    counts = Counter(row["status"] for row in events)
    # Use a separate inventory so deleting a launch cannot shrink the denominator.
    cases = {"fetch", "echo", "short", "deny", "window", "half-close"}
    expected = {(arch, case) for arch in images for case in cases}
    seen = Counter((row["arch"], row["case"]) for row in events)
    missing = sorted(expected - seen.keys())
    unexpected = sorted(seen.keys() - expected)
    duplicates = sorted(key for key, n in seen.items() if n > 1)
    if missing or unexpected or duplicates or counts["failed"]:
        status = "failed"
    elif not expected or counts["passed"] != len(expected):
        status = "did-not-run"
    else:
        status = "passed"
    print(json.dumps(dict(run=run, tree=tree, evidence_class="Native", status=status, events=events,
                          missing=missing, unexpected=unexpected, duplicates=duplicates,
                          cases_total=len(expected), cases_passed=counts["passed"], cases_failed=counts["failed"],
                          cases_missing=counts["did-not-run"] + len(missing)), indent=2, sort_keys=True))
    return {"passed": 0, "failed": 1, "did-not-run": 2}[status]


def send_piece(data):
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _run_unit_tests() -> int:
    import io
    import unittest
    from unittest import mock

    sys.path.insert(0, str(ROOT / "scripts"))
    import test_tier0_e2e as tier

    class Gft07UnitTests(unittest.TestCase):
        def _sample_event(self, case: str) -> dict[str, Any]:
            arch = "aarch64"
            ref = tier.reference()[arch]["busybox"]
            argv = ("/data/" + tier.BUSYBOX_PATH, *shell(case))
            ev: dict[str, Any] = {
                k + "_sha256": "b" * 64
                for k in (
                    "efi", "builder", "firmware", "vars_template", "selector",
                    "before", "after", "expected_disk", "wire", "console", "expected_console",
                    "request", "response",
                )
            }
            ev.update(
                arch=arch,
                case=case,
                launch=ref["launch"],
                argv_sha256=client_argv_sha256(case, argv),
                program_sha256=ref["program_sha256"],
                volume_sha256=ref["volume_sha256"],
                linux_trace_sha256=LINUX_TRACES[arch][case],
                host_checks=[
                    "reject-missing-pin", "repeat-build", "verify",
                    "reject-wrong-pin", "reject-changed-esp", "verify-after-shutdown",
                ],
                stop="exit",
                returncode=0,
                audit_count={"fetch": 4, "short": 4, "echo": 5}[case],
                destinations=["arp", "tcp 10.0.2.2:7"],
                request_segments=2,
                response_segments=3,
                response_fragments=2,
                request_fin_acked=True,
                response_fin_acked=True,
            )
            if case == "fetch":
                payload = DOWNLOAD
            elif case == "short":
                payload = DOWNLOAD[:65536]
            else:
                payload = b"x" * UPLOAD
            ev.update(
                file_bytes=len(payload),
                expected_bytes=len(payload),
                file_sha256=digest(payload),
                expected_file_sha256=digest(payload),
            )
            return ev

        def test_check_terminal_pins_output_sizes_digests_and_rejects_all_zero_hashes(self) -> None:
            for case in ("fetch", "short", "echo"):
                ev = self._sample_event(case)
                check_terminal("aarch64", case, ev)
                # All-zero sentinel digest must be rejected.
                with self.assertRaises(NetworkDivergence):
                    check_terminal("aarch64", case, {**ev, "efi_sha256": "0" * 64})
                # Self-consistent forged size must be rejected against fixed independent size.
                with self.assertRaises(NetworkDivergence):
                    check_terminal("aarch64", case, {**ev, "file_bytes": 1, "expected_bytes": 1})
                if case in ("fetch", "short"):
                    # Self-consistent forged digest must be rejected against fixed DOWNLOAD digest.
                    forged = "c" * 64
                    with self.assertRaises(NetworkDivergence):
                        check_terminal("aarch64", case, {**ev, "file_sha256": forged, "expected_file_sha256": forged})

        def test_native_catches_struct_error_and_index_error_without_aborting_campaign(self) -> None:
            def boom(case, *_args, **_kwargs):
                if case == "fetch":
                    raise struct.error("corrupt header")
                if case == "echo":
                    raise IndexError("truncated bitmap")
                raise FileNotFoundError("not built")

            out = io.StringIO()
            with (
                mock.patch.object(tier, "source_tree", return_value="a" * 40),
                mock.patch.object(tier, "binary_digest", return_value="b" * 64),
                mock.patch(f"{__name__}.client_case", side_effect=boom),
                mock.patch.object(sys, "stdout", out),
            ):
                rc = native(Path("builder"), {"aarch64": Path("efi")}, 1.0)
            try:
                rep = json.loads(out.getvalue())
            except json.JSONDecodeError as exc:
                self.fail(f"invalid native JSON output: {exc}")
            self.assertEqual(rc, 1)
            self.assertEqual(rep["cases_total"], 6)
            self.assertEqual(rep["cases_failed"], 2)
            self.assertEqual(rep["cases_missing"], 4)
            by_case = {row["case"]: row for row in rep["events"]}
            self.assertEqual(by_case["fetch"]["first_divergence"], "error")
            self.assertEqual(by_case["echo"]["first_divergence"], "IndexError")

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gft07UnitTests)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if res.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="GFT.07 G1 Graft sockets & BusyBox TCP/HTTP E2E harness")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--bin", help="Path to compiled fos-nucleus-region binary (Simulated)")
    mode.add_argument("--image-tool", type=Path, help="Host fos-image for signed guest disks (Native)")
    mode.add_argument("--peer", choices=("fetch", "echo", "short"), help=argparse.SUPPRESS)
    mode.add_argument("--unit", action="store_true", help="Run offline unit tests for verifier controls")
    parser.add_argument("--timeout", type=float)
    parser.add_argument("--efi-x86_64", type=Path)
    parser.add_argument("--efi-aarch64", type=Path)
    args = parser.parse_args()
    if args.unit:
        return _run_unit_tests()
    if args.timeout is None:
        args.timeout = 30.0 if args.bin else 300.0
    if not 0 < args.timeout < math.inf:
        parser.error("timeout must be positive and finite")
    images = {"x86_64": args.efi_x86_64, "aarch64": args.efi_aarch64}
    supplied = {arch: path for arch, path in images.items() if path is not None}
    if not args.peer:
        sys.path.insert(0, str(ROOT / "scripts"))
    if args.image_tool:
        return native(args.image_tool.resolve(), supplied or images, args.timeout)
    if supplied:
        parser.error("--efi options require --image-tool")
    if args.peer:
        return peer(args.peer, sys.stdin.buffer.read, send_piece, time.sleep)
    from test_gft03_e2e import run_models

    return run_models(Path(args.bin).absolute(), args.timeout, "gft07", FROZEN_CASES,
                      {"fos-75pq", "fos-p3cu"}, model_inputs)


if __name__ == "__main__":
    sys.exit(main())
