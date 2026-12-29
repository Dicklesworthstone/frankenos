#!/usr/bin/env python3
"""Live QEMU SLIRP virtio-net TCP echo + HTTP/1.0 GET E2E verifier (Priority 5: NET.01–03, DRV.04).

Boots real freestanding `fos-boot.efi` (`x86_64-unknown-uefi` or `aarch64-unknown-uefi`)
in headless QEMU with a virtio-net-pci NIC attached to QEMU user-mode networking (SLIRP),
pointed at live ephemeral host TCP echo and HTTP/1.0 servers on `127.0.0.1` (reached by
the guest as `10.0.2.2:<port>` over real Ethernet II + IPv4 + RFC 9293 TCP frames).

Verifies BOTH positive and negative live controls:
  1. `nic-live-tcp-http`: real ARP -> real TCP echo of `frankenos-nic-echo-v1` -> real
     HTTP/1.0 `GET /os-release` carrying a fresh per-run random nonce, cross-checked on
     BOTH guest serial (`FOS_BOOT:ready` `tcp=ok:...`, `http=ok:200:<len>:<blake3_8>`,
     `heap=64 slab=1 reclaimed=64`) AND independent host server audit logs.
  2. `nic-live-rst-refusal`: real TCP connect to a closed host port returns a real SLIRP
     TCP RST; guest must report `tcp=err:net_tcp` without crashing or leaking heap frames.

Strict Doctrine C5 three-state exit codes:
  0 = passed (Native live QEMU + host server cross-check)
  1 = failed
  2 = did-not-run (missing QEMU, EDK2 firmware, or compiled `fos-boot.efi`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import secrets
import shutil
import socket
import struct
import sys
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import frame_evidence  # noqa: E402
from test_frm02_e2e import (  # noqa: E402
    build_fat16_esp_image,
    console_args,
    current_git_tree,
    firmware_vars,
    nic_mac,
    probe_inputs,
    safe_scratch_base,
    vector_args,
)

ECHO_PAYLOAD = b"frankenos-nic-echo-v1"
HTTP_PATH = "/os-release"

# ---------------------------------------------------------------------------
# Pure-Python BLAKE3-256 (single chunk, len <= 1024 bytes) for independent
# host verification of guest `blake3_hash(resp.body())[..8]`.
# ---------------------------------------------------------------------------

_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_ROOT = 8


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _b3_g(s: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_compress(cv: list[int], block_words: list[int], counter: int, block_len: int, flags: int) -> list[int]:
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, block_len, flags,
    ]
    m = list(block_words)
    for r in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1])
        _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5])
        _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9])
        _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13])
        _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _B3_MSG_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def blake3_256_small(data: bytes) -> bytes:
    """Exact BLAKE3-256 digest for single-chunk inputs (len <= 1024 bytes)."""
    if len(data) > 1024:
        raise ValueError("blake3_256_small supports inputs <= 1024 bytes")
    cv = list(_B3_IV)
    if not data:
        out = _b3_compress(cv, [0] * 16, 0, 0, _B3_CHUNK_START | _B3_CHUNK_END | _B3_ROOT)
        return struct.pack("<8I", *out[:8])
    blocks = [data[i : i + 64] for i in range(0, len(data), 64)]
    for idx, blk in enumerate(blocks):
        padded = blk.ljust(64, b"\x00")
        words = list(struct.unpack("<16I", padded))
        flags = 0
        if idx == 0:
            flags |= _B3_CHUNK_START
        is_last = idx == len(blocks) - 1
        if is_last:
            flags |= _B3_CHUNK_END | _B3_ROOT
        out = _b3_compress(cv, words, 0, len(blk), flags)
        cv = out[:8]
    return struct.pack("<8I", *cv)


def valid_tcp_marker(tcp_val: object, expected_len: int) -> bool:
    """Return True iff `tcp_val` has exact `ok:<len>:<tx>/<rx>` form matching frame_evidence (1..4 digits, tx>=3, rx>=2)."""
    if type(expected_len) is not int or expected_len < 0:
        return False
    prefix = f"ok:{expected_len}:"
    if not isinstance(tcp_val, str) or not tcp_val.startswith(prefix):
        return False
    counts = tcp_val[len(prefix):]
    parts = counts.split("/")
    if len(parts) != 2:
        return False
    for part in parts:
        if not (1 <= len(part) <= 4 and part.isascii() and part.isdigit()):
            return False
        if part != str(int(part)):
            return False
    return int(parts[0]) >= 3 and int(parts[1]) >= 2


def valid_arp_marker(pci_lines: list[str], arch: str, attempt: str, expected_mac: str) -> bool:
    """Return True iff `pci_lines` carries a real resolved ARP line for this arch, attempt, and NIC MAC."""
    prefix = f"FOS_PCI:arp arch={arch} attempt={attempt} "
    want_mac = f" mac={expected_mac} "
    for ln in pci_lines:
        if (
            ln.startswith(prefix)
            and ln.endswith(" ok")
            and " at=none " not in ln
            and want_mac in ln
            and " ip=" in ln
            and " gateway=" in ln
            and " gateway_mac=" in ln
        ):
            return True
    return False


def self_test() -> int:
    # Official BLAKE3 test vectors: empty string, "abc", and 65-byte multi-block 0..64 (matches fos-kernel-crypto).
    assert blake3_256_small(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    assert blake3_256_small(b"abc").hex() == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    assert blake3_256_small(bytes(range(65))).hex() == "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"
    # TCP marker parser must reject malformed / non-numeric / Unicode-digit / bool / >4-digit / leading-zero counts.
    assert valid_tcp_marker(f"ok:{len(ECHO_PAYLOAD)}:3/2", len(ECHO_PAYLOAD))
    assert not valid_tcp_marker(f"ok:{len(ECHO_PAYLOAD)}:abc/2", len(ECHO_PAYLOAD))
    assert not valid_tcp_marker(f"ok:{len(ECHO_PAYLOAD)}:²/2", len(ECHO_PAYLOAD))
    assert not valid_tcp_marker(f"ok:{len(ECHO_PAYLOAD)}:2/2", len(ECHO_PAYLOAD))
    assert not valid_tcp_marker(f"ok:{len(ECHO_PAYLOAD)}:3/1", len(ECHO_PAYLOAD))
    assert not valid_tcp_marker("ok:1:3/2", True)  # type: ignore[arg-type]
    assert not valid_tcp_marker(f"ok:{len(ECHO_PAYLOAD)}:10000/2", len(ECHO_PAYLOAD))
    assert not valid_tcp_marker(f"ok:{len(ECHO_PAYLOAD)}:03/2", len(ECHO_PAYLOAD))
    # Ready parser must fail closed on duplicate FOS_BOOT:ready lines AND duplicate keys on one line.
    assert parse_ready_fields(["FOS_BOOT:ready heap=64 tcp=ok:21:3/2 ok"]) == {"heap": "64", "tcp": "ok:21:3/2"}
    assert parse_ready_fields(["FOS_BOOT:ready heap=64 ok", "FOS_BOOT:ready heap=0 fail"]) == {}
    assert parse_ready_fields(["FOS_BOOT:ready heap=0 heap=64 tcp=ok:21:3/2 ok"]) == {}
    # ARP marker validator must accept real NIC ARP resolution and reject at=none / wrong arch / wrong attempt / wrong mac / fail.
    mac_ok = nic_mac("nic-live-x86")
    good_arp = (
        f"FOS_PCI:arp arch=x86_64 attempt=nic-live-x86 at=0000:00:03.0 "
        f"mac={mac_ok} ip=10.0.2.15 gateway=10.0.2.2 gateway_mac=52:55:0a:00:02:02 ok"
    )
    assert valid_arp_marker([good_arp], "x86_64", "nic-live-x86", mac_ok)
    assert not valid_arp_marker(["FOS_PCI:arp arch=x86_64 attempt=nic-live-x86 at=none ok"], "x86_64", "nic-live-x86", mac_ok)
    assert not valid_arp_marker([good_arp.replace("arch=x86_64", "arch=aarch64")], "x86_64", "nic-live-x86", mac_ok)
    assert not valid_arp_marker([good_arp.replace("attempt=nic-live-x86", "attempt=stale")], "x86_64", "nic-live-x86", mac_ok)
    assert not valid_arp_marker([good_arp.replace(mac_ok, "52:54:00:00:00:00")], "x86_64", "nic-live-x86", mac_ok)
    assert not valid_arp_marker([good_arp.removesuffix(" ok") + " fail"], "x86_64", "nic-live-x86", mac_ok)
    # Loopback EchoServer (including split TCP segments!) / HttpServer context managers and closed port picker.
    closed = pick_closed_port()
    assert 1 <= closed <= 65535
    test_body = b"hello-self-test\n"
    with EchoServer() as echo_srv, HttpServer(test_body) as http_srv:
        with socket.create_connection(("127.0.0.1", echo_srv.port), timeout=5.0) as cli:
            cli.sendall(ECHO_PAYLOAD[:7])
            time.sleep(0.02)
            cli.sendall(ECHO_PAYLOAD[7:])
            got = bytearray()
            while len(got) < len(ECHO_PAYLOAD):
                chunk = cli.recv(4096)
                if not chunk:
                    break
                got.extend(chunk)
            assert bytes(got) == ECHO_PAYLOAD
        with socket.create_connection(("127.0.0.1", http_srv.port), timeout=5.0) as cli:
            cli.sendall(f"GET {HTTP_PATH} HTTP/1.0\r\nHost: 10.0.2.2\r\n\r\n".encode("ascii"))
            resp = bytearray()
            while True:
                chunk = cli.recv(4096)
                if not chunk:
                    break
                resp.extend(chunk)
            assert b"HTTP/1.0 200 OK\r\n" in resp and resp.endswith(test_body)
    with echo_srv.lock:
        assert ECHO_PAYLOAD in echo_srv.received
    print(json.dumps({"self_test": "passed", "vectors": 3}, sort_keys=True))
    return 0


# ---------------------------------------------------------------------------
# Live Host TCP Echo & HTTP/1.0 Servers
# ---------------------------------------------------------------------------


class EchoServer:
    def __init__(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # ubs:ignore — closed on init error and in close()/__exit__
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(8)
            sock.settimeout(0.2)
            self.port: int = sock.getsockname()[1]
        except Exception:
            sock.close()
            raise
        self.sock = sock
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.received: list[bytes] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> EchoServer:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def start(self) -> None:
        self.thread.start()

    def _serve(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                deadline = time.monotonic() + 5.0
                buf = bytearray()
                while len(buf) < len(ECHO_PAYLOAD):
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    conn.settimeout(rem)
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    conn.sendall(chunk)
                if buf:
                    with self.lock:
                        self.received.append(bytes(buf))
                    # Wait briefly for client FIN so both sides complete clean 4-way teardown.
                    try:
                        conn.settimeout(2.0)
                        conn.recv(64)
                    except OSError:
                        pass
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2.0)


class HttpServer:
    def __init__(self, body: bytes) -> None:
        self.body = body
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # ubs:ignore — closed on init error and in close()/__exit__
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(8)
            sock.settimeout(0.2)
            self.port: int = sock.getsockname()[1]
        except Exception:
            sock.close()
            raise
        self.sock = sock
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.requests: list[bytes] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> HttpServer:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def start(self) -> None:
        self.thread.start()

    def _serve(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(5.0)
                buf = bytearray()
                while b"\r\n\r\n" not in buf and len(buf) < 4096:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    buf.extend(chunk)
                req = bytes(buf)
                with self.lock:
                    self.requests.append(req)
                if req.startswith(f"GET {HTTP_PATH} HTTP/1.0\r\n".encode("ascii")):
                    hdr = (
                        f"HTTP/1.0 200 OK\r\n"
                        f"Content-Type: text/plain\r\n"
                        f"Content-Length: {len(self.body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    conn.sendall(hdr + self.body)
                else:
                    conn.sendall(b"HTTP/1.0 404 Not Found\r\nConnection: close\r\n\r\nnot found\n")
            except OSError:
                pass
            finally:
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2.0)


def pick_closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def parse_ready_fields(marker_lines: list[str]) -> dict[str, str]:
    ready_lines = [line for line in marker_lines if line.startswith("FOS_BOOT:ready ")]
    if len(ready_lines) != 1:
        return {}
    fields: dict[str, str] = {}
    for tok in ready_lines[0].split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            if k in fields:
                return {}
            fields[k] = v
    return fields


def run_slirp_boot(
    *,
    arch: str,
    qemu_bin: str,
    firmware_path: str,
    efi_bytes: bytes,
    attempt: str,
    boot_cfg_text: str,
    scratch: Path,
    timeout_s: float,
) -> dict[str, object]:
    efi_83 = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    img_path = scratch / f"{attempt}.img"
    info, _, _ = frm01.staging_inputs(arch)
    wire = frm01.encode_boot_info(info)
    build_fat16_esp_image(
        img_path,
        efi_bytes,
        efi_83,
        (boot_cfg_text + "probe_boot_info=1\n").encode("utf-8"),
        probe=probe_inputs(arch, wire, "clean"),
        disk_signature=secrets.randbits(32) or 1,
    )
    machine = "q35" if arch == "x86_64" else "virt,gic-version=3"
    cpu_arg = "qemu64,+smep,+smap,+x2apic,+rdrand" if arch == "x86_64" else "max"
    # Unrestricted SLIRP (ipv6=off) allows guest 10.0.2.2:<port> -> host 127.0.0.1:<port>.
    argv = [
        qemu_bin,
        "-machine", machine,
        "-cpu", cpu_arg,
        "-m", "128M",
        "-nographic",
        "-serial", "stdio",
        "-monitor", "none",
        "-no-reboot",
        *vector_args(),
        "-netdev", "user,id=n0,ipv6=off",
        "-device", f"virtio-net-pci,netdev=n0,mac={nic_mac(attempt)},romfile=",
        *console_args(img_path),
        "-drive", f"if=pflash,format=raw,readonly=on,file={firmware_path}",
        *firmware_vars(arch, firmware_path, img_path),
        "-drive", f"if=virtio,format=raw,file={img_path}",
    ]
    t0 = time.monotonic()
    rc, raw_out, _ = lab06.watch_qemu_serial(argv, max(120.0, timeout_s), timeout_s)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    clean_out = lab06.serial_text(raw_out)
    judged = lab06.parse_and_judge_markers(clean_out, arch, attempt, frame_profile=False)
    marker_lines = [
        ln.removesuffix("\r").strip(" \t")
        for ln in clean_out.split("\n")
        if ln.lstrip(" \t").startswith("FOS_BOOT:")
    ]
    pci_lines = [
        ln.removesuffix("\r").strip(" \t")
        for ln in clean_out.split("\n")
        if ln.lstrip(" \t").startswith("FOS_PCI:")
    ]
    return {
        "timed_out": rc is None,
        "returncode": rc,
        "elapsed_ms": elapsed_ms,
        "judged": judged,
        "marker_lines": marker_lines,
        "pci_lines": pci_lines,
        "ready_fields": parse_ready_fields(marker_lines),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Live QEMU SLIRP virtio-net TCP/HTTP E2E test.")
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--efi", type=Path, default=None)
    parser.add_argument("--timeout", type=float, default=45.0,
                        help="Longest a guest's serial output may stay silent, in seconds; 120 s caps each boot")
    parser.add_argument("--self-test", "--unit", dest="self_test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if not (math.isfinite(args.timeout) and args.timeout > 0):
        parser.error("--timeout must be a positive finite number")

    arch = args.arch
    efi = args.efi or (ROOT / "target" / f"{arch}-unknown-uefi" / "release" / "fos-boot.efi")
    qemu_bin = shutil.which(f"qemu-system-{arch}")
    firmware_path = lab06.find_edk2_firmware(arch)

    missing = []
    if qemu_bin is None:
        missing.append(f"qemu-system-{arch}")
    if firmware_path is None:
        missing.append(f"edk2-{arch}-code.fd")
    if not efi.is_file():
        missing.append(str(efi))
    if missing:
        print(json.dumps({
            "arch": arch,
            "status": "did-not-run",
            "evidence_class": "Native",
            "missing_prerequisites": missing,
        }, indent=2, sort_keys=True))
        return 2

    try:
        efi_bytes = efi.read_bytes()
    except OSError as err:
        print(json.dumps({
            "arch": arch,
            "status": "did-not-run",
            "evidence_class": "Native",
            "missing_prerequisites": [f"{efi}: {err}"],
        }, indent=2, sort_keys=True))
        return 2

    stack_info: dict[str, object] = {}
    try:
        depth, _chain = (
            frame_evidence.stack_depth_x86(efi_bytes)
            if arch == "x86_64"
            else frame_evidence.stack_depth(efi_bytes)
        )
    except ValueError as err:
        print(json.dumps({
            "arch": arch,
            "status": "failed",
            "reason": f"{arch} static stack depth not bounded: {err}",
            "stack_depth": None,
            "stack_budget": frame_evidence.STACK_BUDGET,
        }, indent=2, sort_keys=True))
        return 1
    stack_info = {
        "stack_depth": depth,
        "stack_budget": frame_evidence.STACK_BUDGET,
    }
    if depth > frame_evidence.STACK_BUDGET:
        print(json.dumps({
            "arch": arch,
            "status": "failed",
            "reason": f"{arch} static stack depth {depth} exceeds {frame_evidence.STACK_BUDGET}",
            **stack_info,
        }, indent=2, sort_keys=True))
        return 1

    # The landing gate binds the closing row to its run (frame_evidence.nic_observation).
    # The attempts stay short: with tcp= and http= the guest's ready line is 370 of the
    # 384 bytes its marker buffer holds, and an overflow reports ready as failed. The
    # per-run nonce in the served body already makes each guest answer fresh.
    landing = os.environ.get("FOS_FRAME_RUN")
    try:
        run = "nic-" + (uuid.UUID(landing).hex if landing else secrets.token_hex(4))
    except ValueError as err:
        print(json.dumps({
            "arch": arch,
            "status": "failed",
            "reason": f"invalid FOS_FRAME_RUN: {err}",
        }, indent=2, sort_keys=True))
        return 1

    scratch = safe_scratch_base() / f"nic-live-{arch}-{secrets.token_hex(4)}"
    scratch.mkdir(parents=True, exist_ok=False)

    nonce = secrets.token_hex(8)
    http_body = (
        f'NAME="FrankenOS"\n'
        f"ID=frankenos\n"
        f"ARCH={arch}\n"
        f"NONCE={nonce}\n"
        f"TRANSPORT=qemu-slirp-virtio-net-rfc9293-tcp\n"
    ).encode("ascii")
    expected_hash8 = blake3_256_small(http_body)[:8].hex()

    with EchoServer() as echo_srv, HttpServer(http_body) as http_srv:
        # Case 1: Live TCP echo + HTTP/1.0 GET over real QEMU SLIRP virtio-net!
        live_attempt = f"nic-live-{arch[:3]}"
        live_cfg = (
            f"attempt={live_attempt}\n"
            f"net_tcp_port={echo_srv.port}\n"
            f"net_http_port={http_srv.port}\n"
        )
        live = run_slirp_boot(
            arch=arch,
            qemu_bin=qemu_bin,
            firmware_path=firmware_path,
            efi_bytes=efi_bytes,
            attempt=live_attempt,
            boot_cfg_text=live_cfg,
            scratch=scratch,
            timeout_s=args.timeout,
        )

        # Case 2: Live negative control — closed host port must yield SLIRP TCP RST -> tcp=err:net_tcp!
        closed_port = pick_closed_port()
        rst_attempt = f"nic-rst-{arch[:3]}"
        rst_cfg = (
            f"attempt={rst_attempt}\n"
            f"net_tcp_port={closed_port}\n"
        )
        rst = run_slirp_boot(
            arch=arch,
            qemu_bin=qemu_bin,
            firmware_path=firmware_path,
            efi_bytes=efi_bytes,
            attempt=rst_attempt,
            boot_cfg_text=rst_cfg,
            scratch=scratch,
            timeout_s=args.timeout,
        )

    with echo_srv.lock:
        echo_received = list(echo_srv.received)
    with http_srv.lock:
        http_requests = list(http_srv.requests)

    errors: list[str] = []
    # Validate Case 1 (live positive)
    rf = live["ready_fields"]
    if live["timed_out"] or live["returncode"] != 0:
        errors.append(f"live boot exit rc={live['returncode']} timed_out={live['timed_out']}")
    if live["judged"].get("verdict") != "passed":
        errors.append(f"live markers failed: {live['judged']}")
    for k, want in (("heap", "64"), ("slab", "1"), ("reclaimed", "64"), ("user", "1"), ("calls", "8"), ("retired", "1")):
        if rf.get(k) != want:
            errors.append(f"live ready field {k}={rf.get(k)!r} != {want!r}")
    tcp_val = rf.get("tcp", "")
    if not tcp_val.startswith(f"ok:{len(ECHO_PAYLOAD)}:"):
        errors.append(f"live tcp marker mismatch: {tcp_val!r}")
    elif not valid_tcp_marker(tcp_val, len(ECHO_PAYLOAD)):
        errors.append(f"live tcp frame counts unexpected: {tcp_val!r}")
    want_http = f"ok:200:{len(http_body)}:{expected_hash8}"
    if rf.get("http") != want_http:
        errors.append(f"live http marker {rf.get('http')!r} != {want_http!r}")
    if ECHO_PAYLOAD not in echo_received:
        errors.append(f"host TCP echo server did not observe payload; got={echo_received!r}")
    if not any(req.startswith(b"GET /os-release HTTP/1.0\r\nHost: 10.0.2.2\r\n") for req in http_requests):
        errors.append(f"host HTTP server did not observe GET /os-release; got={http_requests!r}")
    if not valid_arp_marker(live["pci_lines"], arch, live_attempt, nic_mac(live_attempt)):
        errors.append(f"missing passing FOS_PCI:arp line; pci={live['pci_lines']!r}")

    # Validate Case 2 (live RST negative control)
    rrf = rst["ready_fields"]
    if rst["timed_out"] or rst["returncode"] != 0:
        errors.append(f"rst boot exit rc={rst['returncode']} timed_out={rst['timed_out']}")
    if rst["judged"].get("verdict") != "passed":
        errors.append(f"rst markers failed: {rst['judged']}")
    for k, want in (("heap", "64"), ("slab", "1"), ("reclaimed", "64")):
        if rrf.get(k) != want:
            errors.append(f"rst ready field {k}={rrf.get(k)!r} != {want!r}")
    if rrf.get("tcp") != "err:net_tcp":
        errors.append(f"rst control expected tcp=err:net_tcp, got {rrf.get('tcp')!r}")
    if "http" in rrf and rrf["http"].startswith("ok:"):
        errors.append(f"rst control reported unexpected passing http marker: {rrf.get('http')!r}")

    report = {
        "arch": arch,
        "tree": current_git_tree(),
        "evidence_class": "Native",
        "status": "passed" if not errors else "failed",
        "cases": {
            "nic-live-tcp-http": {
                "elapsed_ms": live["elapsed_ms"],
                "tcp": rf.get("tcp"),
                "http": rf.get("http"),
                "expected_http": want_http,
                "host_echo_hits": len(echo_received),
                "host_http_hits": len(http_requests),
            },
            "nic-live-rst-refusal": {
                "elapsed_ms": rst["elapsed_ms"],
                "tcp": rrf.get("tcp"),
            },
        },
        "errors": errors,
        **stack_info,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    # The only line the landing gate keeps: public fields, no host paths or guest bytes.
    row = {
        "arch": arch,
        "run": run,
        "tree": report["tree"],
        "embedding": "Native",
        "efi_sha256": hashlib.sha256(efi_bytes).hexdigest(),
        "status": report["status"],
        "tcp": rf.get("tcp"),
        "http": rf.get("http"),
        "expected_http": want_http,
        "host_echo_hits": len(echo_received),
        "host_http_hits": len(http_requests),
        "rst_tcp": rrf.get("tcp"),
    }
    print("row=nic " + json.dumps(row, sort_keys=True))
    if not errors:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
