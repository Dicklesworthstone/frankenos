#!/usr/bin/env python3
"""NET.01 G1 (`fos-5cdmi` / `fos-s9u8` / `fos-gmu0o.10`) integrated E2E harness for the
Sans-IO Protocol Cores (Ethernet II through RFC 9293 TCP, RFC 6582 NewReno, RFC 8200
IPv6 fragment reassembly, RFC packet-script corpus, all-8-parser fuzzing with 3 seeded
defects, and independent black-box Linux kernel TCP peer verification).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)
  - Stored RFC packet scripts (`tests/fixtures/net01/scripts/`) and parser fuzz corpus
    (`tests/fixtures/net01/fuzz_corpus/seeds.txt`)
  - Live Linux kernel TCP stack (when running on Linux) or recorded black-box Linux peer
    observations (`tests/fixtures/net01/linux_traces/linux_peer_observations.json`)

Strict three-state exit contract (Doctrine C5):
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite or zero cases)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LINUX_TRACE_PATH = ROOT / "tests" / "fixtures" / "net01" / "linux_traces" / "linux_peer_observations.json"

RUST_BIN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-2s1j-truncated-oversized-packet-bounded-slot-returned-once", "fos-2s1j"),
    ("fos-ham0-truncated-arp-rejected-no-neighbor-no-release", "fos-ham0"),
    ("fos-pk5s-overlapping-v4-v6-fragments-rejected-charges-reconciled", "fos-pk5s"),
    ("fos-glut-icmp-quoted-flow-delivered-only-to-owner", "fos-glut"),
    ("fos-khii-corrupted-udp-dropped-next-boundary-intact", "fos-khii"),
    ("fos-rfua-virtual-clock-rto-retransmit-and-identical-replay", "fos-rfua"),
    ("fos-5ep4-drop-reorder-duplicate-tcp-recovers-exact-stream", "fos-5ep4"),
    ("fos-p53q-bidirectional-wire-stream-lossy-peer-exchange", "fos-p53q"),
    ("fos-gmu0o.10-packet-script-corpus-and-newreno-controls", "fos-gmu0o.10"),
    ("fos-gmu0o.10-parser-fuzz-corpus-and-three-seeded-defects", "fos-gmu0o.10"),
    ("fos-gmu0o.10-ipv4-ipv6-reassembly-limit-and-rfc8200-key", "fos-gmu0o.10"),
)
LINUX_PEER_CASE = ("fos-gmu0o.10-independent-linux-peer-comparison", "fos-gmu0o.10")
FROZEN_CASES: tuple[tuple[str, str], ...] = RUST_BIN_CASES + (LINUX_PEER_CASE,)


def current_source_tree() -> str:
    env_tree = os.environ.get("FOS_SOURCE_TREE")
    if env_tree:
        return env_tree
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "unknown"


def host_target_triple() -> str:
    arch = {"arm64": "aarch64", "AMD64": "x86_64"}.get(platform.machine(), platform.machine())
    sys_name = platform.system()
    if sys_name == "Linux":
        return f"{arch}-unknown-linux-gnu"
    if sys_name == "Darwin":
        return f"{arch}-apple-darwin"
    return f"{arch}-{sys_name.lower()}"


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NET01_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "net01", case_id],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=30,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def probe_live_linux_tcp_peer() -> dict[str, Any]:
    """Black-box TCP observation against the running Linux kernel TCP stack (`127.0.0.1`).

    Exercises the same RFC 9293 scenarios as our packet script corpus (handshake,
    ordered multi-chunk delivery, graceful FIN close, and RST abort via SO_LINGER(1,0))
    purely through POSIX sockets — never reading Linux source.
    """
    if platform.system() != "Linux":
        raise RuntimeError(f"live Linux peer requires Linux host, found {platform.system()}")

    uname = platform.uname()
    kernel_version = f"{uname.system} {uname.release} {uname.machine}"
    proc_ver = ""
    try:
        proc_ver = Path("/proc/version").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        proc_ver = kernel_version

    # 1. Handshake + multi-chunk ordered delivery + graceful FIN close against real Linux kernel.
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(4)
    host, port = srv_sock.getsockname()
    peer_addr = f"{host}:{port}"

    received_ordered = bytearray()
    server_graceful_eof = [False]
    server_err: list[str] = []

    def ordered_server() -> None:
        try:
            conn, _ = srv_sock.accept()
            with conn:
                conn.settimeout(5.0)
                while True:
                    chunk = conn.recv(64)
                    if not chunk:
                        server_graceful_eof[0] = True
                        break
                    received_ordered.extend(chunk)
        except Exception as exc:  # noqa: BLE001
            server_err.append(repr(exc))

    t1 = threading.Thread(target=ordered_server, daemon=True)
    t1.start()
    cli = socket.create_connection((host, port), timeout=5.0)
    cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    handshake_ok = cli.getpeername() == (host, port)
    for part in (b"ALPHA-", b"BETA-", b"GAMMA"):
        cli.sendall(part)
    cli.shutdown(socket.SHUT_WR)
    cli.close()
    t1.join(timeout=5.0)

    # 2. RST abort against real Linux kernel using SO_LINGER(1, 0) -> peer observes ECONNRESET.
    reset_observed = [False]

    def reset_server() -> None:
        try:
            conn, _ = srv_sock.accept()
            with conn:
                conn.settimeout(5.0)
                conn.sendall(b"READY")
                try:
                    data = conn.recv(64)
                    # Linux may deliver ECONNRESET either immediately or on next read.
                    if data == b"":
                        reset_observed[0] = False
                except ConnectionResetError:
                    reset_observed[0] = True
        except ConnectionResetError:
            reset_observed[0] = True
        except Exception as exc:  # noqa: BLE001
            server_err.append(repr(exc))

    t2 = threading.Thread(target=reset_server, daemon=True)
    t2.start()
    cli_rst = socket.create_connection((host, port), timeout=5.0)
    cli_rst.settimeout(5.0)
    _ = cli_rst.recv(16)
    cli_rst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    cli_rst.close()
    t2.join(timeout=5.0)
    srv_sock.close()

    if server_err:
        raise RuntimeError(f"Linux peer server error: {server_err}")

    return {
        "peer_impl": "linux-kernel-tcp",
        "evidence_origin": "HostedLinuxLive",
        "linux_kernel_version": kernel_version,
        "proc_version": proc_ver,
        "peer_address": peer_addr,
        "handshake_established": handshake_ok,
        "ordered_stream_bytes": len(received_ordered),
        "ordered_stream_ascii": received_ordered.decode("ascii"),
        "graceful_close_both_closed": server_graceful_eof[0],
        "reset_aborted_closed": reset_observed[0],
        "rfcs_exercised": [
            "RFC 9293 §3.5",
            "RFC 9293 §3.10.7",
            "RFC 9293 §3.6",
            "RFC 9293 §3.5.3",
        ],
    }


def validate_independent_peer_report(report: dict[str, Any]) -> str | None:
    """Refuse any peer observation produced by our own code on both ends (`fos-gmu0o.10`)."""
    peer_impl = str(report.get("peer_impl", ""))
    forbidden = ("fos-net-proto", "fos-nucleus-region", "self", "local-loopback-self", "fos-tcp")
    if not peer_impl or any(tag in peer_impl.lower() for tag in forbidden):
        return f"self_peer_refused: peer_impl={peer_impl!r} is not independent of our code"
    if peer_impl != "linux-kernel-tcp":
        return f"unsupported peer_impl={peer_impl!r}; expected 'linux-kernel-tcp'"
    kver = str(report.get("linux_kernel_version", ""))
    if not kver.startswith("Linux "):
        return f"missing real Linux kernel version: {kver!r}"
    addr = str(report.get("peer_address", ""))
    if ":" not in addr:
        return f"missing real peer address: {addr!r}"
    if not report.get("handshake_established"):
        return "Linux peer handshake failed"
    if report.get("ordered_stream_bytes") != 16 or report.get("ordered_stream_ascii") != "ALPHA-BETA-GAMMA":
        return f"Linux peer ordered stream mismatch: {report}"
    if not report.get("graceful_close_both_closed"):
        return "Linux peer graceful FIN close failed"
    if not report.get("reset_aborted_closed"):
        return "Linux peer RST abort failed"
    return None


def check_unit_invariants(unit: str, case_id: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-2s1j":
        if not (p.get("truncated_refused") and p.get("oversized_refused") and p.get("slots_owned_after") == 0):
            return f"missing fos-2s1j invariants: {p}"
    elif unit == "fos-ham0":
        if not (p.get("truncated_arp_refused") and p.get("neighbors_after_bad") == 0 and p.get("valid_arp_released") == 1):
            return f"missing fos-ham0 invariants: {p}"
    elif unit == "fos-pk5s":
        if not (p.get("v4_overlap_rejected") and p.get("v6_overlap_rejected") and p.get("budget_after_expiry") == 0):
            return f"missing fos-pk5s invariants: {p}"
    elif unit == "fos-glut":
        if not (p.get("owner_errors") == 1 and p.get("other_flow_errors") == 0 and p.get("wrong_route_rejected")):
            return f"missing fos-glut invariants: {p}"
    elif unit == "fos-khii":
        if not (p.get("corrupt_dropped") and p.get("next_valid_delivered")):
            return f"missing fos-khii invariants: {p}"
    elif unit == "fos-rfua":
        if not (p.get("retransmit_matched_range") and p.get("identical_timer_history")):
            return f"missing fos-rfua invariants: {p}"
    elif unit == "fos-5ep4":
        if not (p.get("exact_stream_recovered") and p.get("no_duplicate_delivery")):
            return f"missing fos-5ep4 invariants: {p}"
    elif unit == "fos-p53q":
        if not (p.get("c2s_exact") and p.get("s2c_exact") and p.get("both_closed")):
            return f"missing fos-p53q invariants: {p}"
    elif case_id == "fos-gmu0o.10-packet-script-corpus-and-newreno-controls":
        if not (
            p.get("scripts_passed", 0) >= 9
            and p.get("double_run_deterministic")
            and p.get("newreno_removed_fails_slow_link")
            and p.get("rfcs_cited", 0) >= 9
        ):
            return f"missing packet-script/NewReno invariants: {p}"
    elif case_id == "fos-gmu0o.10-parser-fuzz-corpus-and-three-seeded-defects":
        if not (
            p.get("parsers_covered") == 8
            and p.get("corpus_inputs", 0) >= 24
            and p.get("mutated_inputs", 0) >= 1000
            and p.get("seeded_defects_caught") == 3
        ):
            return f"missing parser-fuzz invariants: {p}"
    elif case_id == "fos-gmu0o.10-ipv4-ipv6-reassembly-limit-and-rfc8200-key":
        if not (
            p.get("max_reassembly_bytes", 0) >= 8192
            and p.get("v4_4096_reassembled")
            and p.get("v6_8192_reassembled")
            and p.get("v6_diff_proto_shared_key")
            and p.get("v6_diff_proto_overlap_rejected")
            and p.get("budget_after_expiry") == 0
        ):
            return f"missing reassembly/RFC8200 invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="NET.01 G1 Sans-IO Protocol Cores E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    parser.add_argument(
        "--capture-linux-peer",
        action="store_true",
        help="Run the live black-box Linux kernel TCP probe and print JSON observations",
    )
    args = parser.parse_args()

    if args.capture_linux_peer:
        if platform.system() != "Linux":
            print(json.dumps({"status": "did-not-run", "reason": "not running on Linux"}))
            return 2
        obs = probe_live_linux_tcp_peer()
        obs["evidence_origin"] = "RecordedLinuxObservation"
        print(json.dumps(obs, indent=2, sort_keys=True))
        return 0

    source_tree = current_source_tree()
    target = host_target_triple()
    if not args.bin:
        print(json.dumps({
            "status": "did-not-run",
            "source_tree": source_tree,
            "target": target,
            "embedding": "Simulated",
            "inputs_or_seed": "missing --bin",
            "expected": "compiled fos-nucleus-region binary",
            "observed": "no --bin supplied",
            "cases_total": 0,
            "cases_passed": 0,
            "cases_failed": 0,
            "first_divergence": "missing --bin",
            "replay_cmd": "python3 -IB scripts/test_net01_e2e.py --bin <path-to-fos-nucleus-region>",
        }))
        return 2

    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({
            "status": "did-not-run",
            "source_tree": source_tree,
            "target": target,
            "embedding": "Simulated",
            "inputs_or_seed": f"bin={bin_path.name}",
            "expected": "compiled fos-nucleus-region binary",
            "observed": "binary not found",
            "cases_total": 0,
            "cases_passed": 0,
            "cases_failed": 0,
            "first_divergence": f"missing binary {bin_path.name}",
            "replay_cmd": "python3 -IB scripts/test_net01_e2e.py --bin <path-to-fos-nucleus-region>",
        }))
        return 2

    if not FROZEN_CASES:
        print(json.dumps({"status": "did-not-run", "reason": "zero frozen cases"}))
        return 2

    run_id = f"net01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NET01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in RUST_BIN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region net01 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={err1[:200]!r}"
            elif p1 != p2:
                detail = "non-deterministic replay"
            elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                detail = f"unexpected payload: {p1}"
            else:
                inv_err = check_unit_invariants(unit, case_id, p1)
                if inv_err is not None:
                    detail = inv_err
                else:
                    ok = True
        except Exception as exc:  # noqa: BLE001
            detail = f"parse error: {exc}; stdout={out1[:200]!r}; stderr={err1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:net01".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else (None if ok else detail),
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "replay_cmd": replay,
        })

    # Independent Linux kernel peer case (`fos-gmu0o.10`):
    # - On Linux: run live black-box probe against the real Linux kernel TCP stack.
    # - On non-Linux: require recorded black-box Linux observation file (exit 2 if absent!).
    # - Always verify negative control refusing our own code on both ends!
    peer_case_id, peer_unit = LINUX_PEER_CASE
    t0 = time.monotonic()
    linux_peer_report: dict[str, Any] | None = None
    peer_missing = False
    peer_detail: str | None = None
    self_peer_refused = False

    # Negative control: our code on both ends MUST be refused as independent evidence.
    fake_self = {
        "peer_impl": "fos-net-proto",
        "linux_kernel_version": "Linux 6.0.0 x86_64",
        "peer_address": "127.0.0.1:443",
        "handshake_established": True,
        "ordered_stream_bytes": 16,
        "ordered_stream_ascii": "ALPHA-BETA-GAMMA",
        "graceful_close_both_closed": True,
        "reset_aborted_closed": True,
    }
    self_err = validate_independent_peer_report(fake_self)
    self_peer_refused = self_err is not None and "self_peer_refused" in self_err

    if platform.system() == "Linux":
        try:
            linux_peer_report = probe_live_linux_tcp_peer()
        except Exception as exc:  # noqa: BLE001
            peer_detail = f"live Linux peer probe failed: {exc}"
    else:
        if not LINUX_TRACE_PATH.is_file():
            peer_missing = True
            peer_detail = f"missing recorded Linux peer trace {LINUX_TRACE_PATH.name}"
        else:
            try:
                linux_peer_report = json.loads(LINUX_TRACE_PATH.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                peer_detail = f"invalid Linux trace JSON: {exc}"

    rc_exp, out_exp, err_exp, _, lk_exp = invoke(bin_path, "fos-gmu0o.10-net01-script-trace-export", canary)
    if peer_detail is None:
        if not self_peer_refused:
            peer_detail = "negative control failed: self-peer report was not refused"
        elif rc_exp != 0:
            peer_detail = f"fos-net-proto export failed rc={rc_exp} err={err_exp[:200]!r}"
        else:
            assert linux_peer_report is not None
            val_err = validate_independent_peer_report(linux_peer_report)
            if val_err is not None:
                peer_detail = val_err
            else:
                fos_obs = json.loads(out_exp)
                comparisons = [
                    ("handshake_established", fos_obs.get("handshake_established"), linux_peer_report.get("handshake_established")),
                    ("ordered_stream_bytes", fos_obs.get("ordered_stream_bytes"), linux_peer_report.get("ordered_stream_bytes")),
                    ("graceful_close_both_closed", fos_obs.get("graceful_close_both_closed"), linux_peer_report.get("graceful_close_both_closed")),
                    ("reset_aborted_closed", fos_obs.get("reset_aborted_closed"), linux_peer_report.get("reset_aborted_closed")),
                ]
                mismatches = [(k, f_v, l_v) for k, f_v, l_v in comparisons if f_v != l_v]
                if mismatches:
                    peer_detail = f"fos-net-proto vs Linux peer divergence: {mismatches}"

    peer_elapsed = int((time.monotonic() - t0) * 1000)
    peer_ev_class = "Hosted" if platform.system() == "Linux" else "Simulated"
    events.append({
        "run": run_id,
        "attempt": "attempt-1",
        "step": len(events) + 1,
        "case": peer_case_id,
        "unit": peer_unit,
        "evidence_class": peer_ev_class,
        "peer_impl": (linux_peer_report or {}).get("peer_impl"),
        "linux_kernel_version": (linux_peer_report or {}).get("linux_kernel_version"),
        "peer_address": (linux_peer_report or {}).get("peer_address"),
        "self_peer_refused": self_peer_refused,
        "fixture": hashlib.sha256(f"{peer_case_id}:net01".encode()).hexdigest()[:16],
        "first_divergence": "canary leaked" if lk_exp else peer_detail,
        "leaked_canary": lk_exp,
        "elapsed_ms": peer_elapsed,
        "replay_cmd": "python3 -IB scripts/test_net01_e2e.py --bin <path-to-fos-nucleus-region>",
    })

    if peer_missing:
        summary = {
            "run": run_id,
            "source_tree": source_tree,
            "target": target,
            "embedding": "Simulated",
            "inputs_or_seed": "seed=0xF0502026 scripts=9 parsers=8",
            "expected": f"{len(FROZEN_CASES)}/{len(FROZEN_CASES)} cases passed",
            "observed": "missing Linux peer observation prerequisite",
            "cases_total": len(FROZEN_CASES),
            "cases_passed": sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"]),
            "cases_failed": 0,
            "first_divergence": peer_detail,
            "replay_cmd": "python3 -IB scripts/test_net01_e2e.py --bin <path-to-fos-nucleus-region>",
            "status": "did-not-run",
            "events": events,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 2

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"])
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    first_div = next((e["first_divergence"] for e in events if e["first_divergence"] is not None), None)
    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(FROZEN_CASES)
    )

    summary = {
        "run": run_id,
        "source_tree": source_tree,
        "target": target,
        "embedding": "Simulated+HostedLinuxPeer" if platform.system() == "Linux" else "Simulated+RecordedLinuxPeer",
        "evidence_class": "Simulated",
        "inputs_or_seed": "seed=0xF0502026 scripts=9 parsers=8 mutations_per_seed=64",
        "expected": f"{len(FROZEN_CASES)}/{len(FROZEN_CASES)} cases passed, independent Linux peer aligned, self-peer refused",
        "observed": f"{passed}/{len(FROZEN_CASES)} passed, {failed} failed",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "first_divergence": first_div,
        "replay_cmd": "python3 -IB scripts/test_net01_e2e.py --bin <path-to-fos-nucleus-region>",
        "linux_peer_report": linux_peer_report,
        "self_peer_refused": self_peer_refused,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
