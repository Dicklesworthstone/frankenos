#!/usr/bin/env python3
"""LAB.09 G1 readiness unit + E2E harness (`fos-ulaq1`: `fos-pme1`, `fos-vc1d`, `fos-svtg`).

Exercises `fos-fuzz g1` independently on fixtures (no product integration credit):
  - `fos-pme1` (`ipc_abi`): Nerve/native IPC message and handle-transfer generator/parser.
    Mutating `declared_handle_count` (+1 or -1) without changing the payload MUST fail with
    `DeclaredHandleCountMismatch` BEFORE any ownership transfer or receiver budget charge.
  - `fos-vc1d` (`storage_extent`, `net_frame`): Storage extent-table and network TLV frame
    parsers. Truncating the last storage extent or the final network field independently MUST
    fail with `TruncatedStorageExtent` / `TruncatedNetworkField` and ZERO partial publication.
  - `fos-svtg`: Joins all 26 frozen cases with independent hand-packed Python vectors, explicit
    non-zero coverage denominators (`targets_total=3`, `branches_total=12`), `--omit-target`
    refusal for every target, defect minimization + fresh-process replay, seeded deterministic
    campaign replay, canary redaction, and structured JSONL reconciliation.

Prerequisites: compiled `fos-fuzz` CLI (`--bin PATH`), Python 3.11+.
Invocation:
  python3 -IB scripts/test_lab09_g1_e2e.py --unit [-v]
  python3 -IB scripts/test_lab09_g1_e2e.py --bin PATH [--tree HEX40] [--events PATH]

Strict Doctrine C5 three-state verdict contract:
  0 = passed (all 26 frozen cases reconciled with zero failures, gaps, duplicates or leaks)
  1 = failed (any case mismatch, undetected seeded fault, canary leak or invalid terminal)
  2 = did-not-run (missing `fos-fuzz` binary or unavailable subject)
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from lab_cases import check_fields, reconcile  # noqa: E402
from oracle_readiness import Invalid, Unavailable, decode, digest as sha256_bytes  # noqa: E402

DEFAULT_BIN = ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-fuzz"

CASES: tuple[str, ...] = (
    "g1-self-test-unit-and-seeded-faults",
    "g1-corpus-replay-all-three-targets",
    "g1-unfuzzed-target-rejected-ipc",
    "g1-unfuzzed-target-rejected-storage",
    "g1-unfuzzed-target-rejected-net",
    "g1-emit-deterministic-fixtures",
    "fos-pme1-valid-ipc-transfer",
    "fos-pme1-valid-ipc-cancel-point",
    "fos-pme1-mutated-handle-count-hi-rejected-zero-charge",
    "fos-pme1-mutated-handle-count-lo-rejected-zero-charge",
    "fos-pme1-invalid-rights-rejected-zero-charge",
    "fos-vc1d-valid-storage-table",
    "fos-vc1d-truncated-last-storage-extent-zero-publish",
    "fos-vc1d-overlapping-storage-extent-zero-publish",
    "fos-vc1d-valid-net-frame",
    "fos-vc1d-truncated-final-net-field-zero-publish",
    "fos-vc1d-trailing-net-bytes-zero-publish",
    "g1-minimize-padded-ipc-version",
    "g1-replay-minimized-ipc-version",
    "g1-minimize-padded-storage-version",
    "g1-replay-minimized-storage-version",
    "g1-minimize-padded-net-version",
    "g1-replay-minimized-net-version",
    "g1-seeded-campaign-run-a",
    "g1-seeded-campaign-determinism-b",
    "g1-clean-fixture-repeat-corpus-replay",
)


def sig(target: str, code: str, witness: str) -> dict[str, str]:
    return dict(
        target=target,
        error_code=code,
        semantic_witness=witness,
        replay_digest=sha256_bytes(f"{target}|{code}|{witness}".encode()),
    )


def pack_ipc(
    method_id: int,
    region_id: int,
    flags: int,
    declared_handles: int,
    handles: list[tuple[int, int, int, int]],
    payload: bytes,
    version: int = 1,
) -> bytes:
    hdr = struct.pack(
        "<8sHHIQHHI",
        b"FOSIPC01",
        version,
        flags,
        method_id,
        region_id,
        declared_handles,
        0,
        len(payload),
    )
    body = b"".join(struct.pack("<IQIQ", s, g, r, c) for s, g, r, c in handles)
    return hdr + body + payload


def pack_storage(
    generation: int,
    block_size: int,
    extents: list[tuple[int, int, int, bytes]],
    version: int = 1,
) -> bytes:
    hdr = struct.pack("<8sHHIQ", b"FOSSTO01", version, len(extents), block_size, generation)
    body = b"".join(struct.pack("<QII32s", lba, blk, flg, dig) for lba, blk, flg, dig in extents)
    return hdr + body


def pack_net(
    src_port: int,
    dst_port: int,
    flow_id: int,
    flags: int,
    fields: list[tuple[int, bytes]],
    version: int = 1,
) -> bytes:
    hdr = struct.pack("<8sHHHHII", b"FOSNET01", version, len(fields), src_port, dst_port, flow_id, flags)
    body = b"".join(struct.pack("<HH", tag, len(val)) + val for tag, val in fields)
    return hdr + body


def independent_fixtures() -> dict[str, bytes]:
    """Hand-packed G1 vectors independent of the Rust encoder."""
    ipc_handles = [(1, 1, 0x11, 2), (2, 3, 0x13, 3)]
    ipc_valid = pack_ipc(7, 42, 0, 2, ipc_handles, b"nerve:ping:v1")
    ipc_cancel = pack_ipc(9, 42, 1, 1, [(4, 2, 0x11, 4)], b"nerve:cancel")
    ipc_hi = bytearray(ipc_valid)
    struct.pack_into("<H", ipc_hi, 24, 3)
    ipc_lo = bytearray(ipc_valid)
    struct.pack_into("<H", ipc_lo, 24, 1)
    ipc_bad_rights = bytearray(ipc_valid)
    struct.pack_into("<I", ipc_bad_rights, 32 + 12, 0x8000)

    sto_extents = [
        (64, 16, 1, b"\x11" * 32),
        (128, 32, 3, b"\x22" * 32),
        (256, 8, 1, b"\x33" * 32),
    ]
    sto_valid = pack_storage(5, 4096, sto_extents)
    sto_trunc = sto_valid[:-1]
    sto_overlap = pack_storage(
        5,
        4096,
        [(64, 32, 1, b"\x11" * 32), (80, 16, 1, b"\x22" * 32)],
    )

    net_fields = [(1, b"ipv4:10.0.2.15"), (2, b"tcp:syn-ack"), (3, b"mss=1460")]
    net_valid = pack_net(44321, 8080, 0x00C0FFEE, 3, net_fields)
    net_trunc = net_valid[:-1]
    net_trailing = net_valid + b"\x00\xff"

    ipc_bad_ver = bytearray(ipc_valid)
    struct.pack_into("<H", ipc_bad_ver, 8, 99)
    sto_bad_ver = bytearray(sto_valid)
    struct.pack_into("<H", sto_bad_ver, 8, 99)
    net_bad_ver = bytearray(net_valid)
    struct.pack_into("<H", net_bad_ver, 8, 99)

    return {
        "ipc_valid.bin": ipc_valid,
        "ipc_cancel.bin": ipc_cancel,
        "ipc_mutated_count_hi.bin": bytes(ipc_hi),
        "ipc_mutated_count_lo.bin": bytes(ipc_lo),
        "ipc_bad_rights.bin": bytes(ipc_bad_rights),
        "storage_valid.bin": sto_valid,
        "storage_trunc_last.bin": sto_trunc,
        "storage_overlap.bin": sto_overlap,
        "net_valid.bin": net_valid,
        "net_trunc_final.bin": net_trunc,
        "net_trailing.bin": net_trailing,
        "ipc_bad_ver_padded.bin": bytes(ipc_bad_ver) + b"\xaa" * 48,
        "storage_bad_ver_padded.bin": bytes(sto_bad_ver) + b"\xbb" * 48,
        "net_bad_ver_padded.bin": bytes(net_bad_ver) + b"\xcc" * 48,
    }


def independent_ipc_oracle(wire: bytes) -> tuple[bool, str, int, int]:
    """Independent Python oracle for FOSIPC01: returns (ok, code, transferred, charge_delta)."""
    if len(wire) < 32:
        return False, "TruncatedIpcHeader", 0, 0
    magic, ver, flags, method, region, declared, res, plen = struct.unpack_from("<8sHHIQHHI", wire, 0)
    if magic != b"FOSIPC01":
        return False, "BadIpcMagic", 0, 0
    if ver != 1:
        return False, "UnsupportedVersion", 0, 0
    if flags & ~1 or res != 0:
        return False, "NonZeroReservedBits", 0, 0
    if method == 0 or method > 64 or region == 0:
        return False, "InvalidIpcTarget", 0, 0
    if declared > 8:
        return False, "HandleCountLimitExceeded", 0, 0
    if plen > 4096:
        return False, "PayloadLimitExceeded", 0, 0
    if len(wire) != 32 + declared * 24 + plen:
        return False, "DeclaredHandleCountMismatch", 0, 0
    seen_slots: set[int] = set()
    total_charge = 0
    for idx in range(declared):
        slot, gen, rights, charge = struct.unpack_from("<IQIQ", wire, 32 + idx * 24)
        if gen == 0 or charge == 0 or charge > 64:
            return False, "InvalidHandleDescriptor", 0, 0
        if rights & ~0x1F or not (rights & 0x10):
            return False, "InvalidRightsMask", 0, 0
        if slot in seen_slots:
            return False, "DuplicateHandleSlot", 0, 0
        seen_slots.add(slot)
        total_charge += charge
    if flags & 1:
        return True, "Cancelled", 0, 0
    return True, "Ok", declared, total_charge


def independent_storage_oracle(wire: bytes) -> tuple[bool, str, int]:
    """Independent Python oracle for FOSSTO01: returns (ok, code, published_extents)."""
    if len(wire) < 24:
        return False, "TruncatedStorageHeader", 0
    magic, ver, count, blk_sz, gen = struct.unpack_from("<8sHHIQ", wire, 0)
    if magic != b"FOSSTO01":
        return False, "BadStorageMagic", 0
    if ver != 1:
        return False, "UnsupportedStorageVersion", 0
    if count == 0:
        return False, "EmptyExtentTable", 0
    if count > 16:
        return False, "ExtentCountLimitExceeded", 0
    if blk_sz not in (4096, 16384) or gen == 0:
        return False, "InvalidStorageHeader", 0
    need = 24 + count * 48
    if len(wire) < need:
        return False, "TruncatedStorageExtent", 0
    if len(wire) > need:
        return False, "TrailingStorageBytes", 0
    ranges: list[tuple[int, int]] = []
    for idx in range(count):
        lba, blocks, flags, dig = struct.unpack_from("<QII32s", wire, 24 + idx * 48)
        if blocks == 0:
            return False, "EmptyStorageExtent", 0
        if flags & ~3 or dig == b"\x00" * 32:
            return False, "InvalidStorageExtent", 0
        end = lba + blocks
        if end >= 2**64:
            return False, "StorageExtentOverflow", 0
        if any(lba < e and s < end for s, e in ranges):
            return False, "OverlappingStorageExtent", 0
        ranges.append((lba, end))
    return True, "Ok", count


def independent_net_oracle(wire: bytes) -> tuple[bool, str, int]:
    """Independent Python oracle for FOSNET01: returns (ok, code, published_fields)."""
    if len(wire) < 24:
        return False, "TruncatedNetworkHeader", 0
    magic, ver, count, sport, dport, _, flags = struct.unpack_from("<8sHHHHII", wire, 0)
    if magic != b"FOSNET01":
        return False, "BadNetworkMagic", 0
    if ver != 1:
        return False, "UnsupportedNetworkVersion", 0
    if count == 0:
        return False, "EmptyFieldTable", 0
    if count > 16:
        return False, "FieldCountLimitExceeded", 0
    if sport == 0 or dport == 0 or flags & ~7:
        return False, "UnsupportedNetworkFlag", 0
    pos = 24
    seen: set[int] = set()
    for _ in range(count):
        if pos + 4 > len(wire):
            return False, "TruncatedNetworkField", 0
        tag, flen = struct.unpack_from("<HH", wire, pos)
        if tag == 0 or tag > 64:
            return False, "InvalidNetworkTag", 0
        if flen > 256:
            return False, "NetworkFieldLimitExceeded", 0
        end = pos + 4 + flen
        if end > len(wire):
            return False, "TruncatedNetworkField", 0
        if tag in seen:
            return False, "DuplicateNetworkTag", 0
        seen.add(tag)
        pos = end
    if pos != len(wire):
        return False, "TrailingNetworkBytes", 0
    return True, "Ok", count


def expected_corpus_result(omit: str | None = None) -> dict[str, object]:
    hi_d = sig("ipc_abi", "DeclaredHandleCountMismatch", "declared=3:payload_len=13:need=117:actual=93")["replay_digest"]
    lo_d = sig("ipc_abi", "DeclaredHandleCountMismatch", "declared=1:payload_len=13:need=69:actual=93")["replay_digest"]
    sto_d = sig("storage_extent", "TruncatedStorageExtent", "count=3:need=168:actual=167")["replay_digest"]
    net_d = sig("net_frame", "TruncatedNetworkField", "idx=2:need=69:actual=68")["replay_digest"]
    rows = [
        ("ipc_abi", "ipc_abi_valid_transfer:ok:tx=2:charge=5:cancel=false\n"),
        ("ipc_abi", "ipc_abi_valid_cancel_point:ok:tx=0:charge=0:cancel=true\n"),
        ("ipc_abi", f"ipc_abi_mutated_handle_count_hi:err:DeclaredHandleCountMismatch:{hi_d}\n"),
        ("ipc_abi", f"ipc_abi_mutated_handle_count_lo:err:DeclaredHandleCountMismatch:{lo_d}\n"),
        ("storage_extent", "storage_extent_valid_table:ok:ext=3:blk=56\n"),
        ("storage_extent", f"storage_extent_truncated_last:err:TruncatedStorageExtent:{sto_d}\n"),
        ("net_frame", "net_frame_valid_tlvs:ok:fields=3:bytes=33\n"),
        ("net_frame", f"net_frame_truncated_final_field:err:TruncatedNetworkField:{net_d}\n"),
    ]
    active = [line for target, line in rows if target != omit]
    fail_counts = {"ipc_abi": 2, "storage_extent": 1, "net_frame": 1}
    expected_failures = sum(v for k, v in fail_counts.items() if k != omit)
    return {
        "status": "failed" if omit else "passed",
        "evidence_class": "Simulated",
        "cases_run": len(active),
        "expected_failures": expected_failures,
        "mismatches": [],
        "trace_sha256": sha256_bytes("".join(active).encode()),
        "coverage": {
            "targets_total": 3,
            "targets_covered": 2 if omit else 3,
            "unfuzzed_targets": [omit] if omit else [],
            "ipc_abi": {"inputs": 0 if omit == "ipc_abi" else 4, "branches_hit": 0 if omit == "ipc_abi" else 2, "branches_total": 12},
            "storage_extent": {"inputs": 0 if omit == "storage_extent" else 2, "branches_hit": 0 if omit == "storage_extent" else 2, "branches_total": 12},
            "net_frame": {"inputs": 0 if omit == "net_frame" else 2, "branches_hit": 0 if omit == "net_frame" else 2, "branches_total": 12},
        },
    }


def git_tree() -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD^{tree}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unbound"
    t = proc.stdout.strip()
    return t if proc.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", t) else "unbound"


_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _bytes_leak_canary(data: bytes, canary: str) -> bool:
    if not canary or not data:
        return False
    if canary.encode("utf-8") in data:
        return True
    text = data.decode("utf-8", errors="replace")
    if canary in text:
        return True
    unescaped = _UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    return canary in unescaped


def _contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if canary in cur:
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _validate_minimized_payload(payload: dict, out_path: Path, orig_len: int) -> str | None:
    if out_path.is_symlink() or not out_path.is_file():
        return "missing or symlinked minimized output"
    data = out_path.read_bytes()
    if not 0 < len(data) < orig_len:
        return "minimized file did not shrink"
    min_len = payload.get("minimized_len")
    min_sha = payload.get("minimized_sha256")
    if (
        type(min_len) is not int
        or min_len != len(data)
        or not isinstance(min_sha, str)
        or min_sha == "0" * 64
        or min_sha != sha256_bytes(data)
    ):
        return "minimized metadata mismatch"
    return None


def _validate_campaign_payload(payload: dict, first_camp: dict | None) -> tuple[str | None, dict | None]:
    dig = payload.get("campaign_digest")
    if not isinstance(dig, str) or not re.fullmatch(r"[0-9a-f]{64}", dig) or dig == "0" * 64:
        return "invalid campaign_digest", first_camp
    for tgt, floor in (("ipc_abi", 260), ("storage_extent", 258), ("net_frame", 258)):
        row = payload.get(tgt)
        if (
            not isinstance(row, dict)
            or type(row.get("inputs")) is not int
            or row["inputs"] != floor
            or type(row.get("branches_hit")) is not int
            or type(row.get("branches_total")) is not int
            or row["branches_total"] != 12
            or not 0 < row["branches_hit"] <= 12
        ):
            return f"invalid {tgt} coverage: {row}", first_camp
    try:
        cur_canon = json.dumps(payload, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError):
        return "non-finite or non-serializable campaign payload", first_camp
    if first_camp is None:
        return None, payload
    try:
        prev_canon = json.dumps(first_camp, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError):
        return "non-finite or non-serializable campaign payload", first_camp
    if prev_canon != cur_canon:
        return "seeded campaign diverged on repeat", first_camp
    return None, first_camp


def run_e2e(bin_path: Path, tree: str, events_out: Path | None) -> int:
    run_id = f"lab09-g1-{uuid.uuid4().hex[:12]}"
    if not bin_path.is_file():
        print(
            json.dumps(
                dict(
                    status="did-not-run",
                    run=run_id,
                    tree=tree,
                    embedding="Simulated",
                    error=f"missing binary: {bin_path}",
                ),
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
        return 2

    binary = bin_path.resolve()
    try:
        scratch = Path(tempfile.mkdtemp(prefix="lab09-g1-e2e-", dir=os.getenv("BIG_SCRATCH") or None))
        meta = {
            "run": run_id,
            "tree": tree,
            "runner_sha256": sha256_bytes(Path(__file__).read_bytes()),
            "subject_sha256": sha256_bytes(binary.read_bytes()),
            "target": f"{platform.machine()}-{platform.system()}",
            "embedding": "Simulated",
        }
    except OSError as exc:
        print(
            json.dumps(
                dict(
                    status="did-not-run",
                    run=run_id,
                    tree=tree,
                    embedding="Simulated",
                    error=f"unavailable binary or scratch: {type(exc).__name__}",
                ),
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
        return 2
    events: list[dict[str, object]] = []

    def exec_case(
        name: str,
        cli_args: list[str],
        fixture: bytes,
        expected_exit: int,
        expected: dict[str, object],
        validate=None,
        *,
        attempt: int = 1,
    ) -> None:
        command = [str(binary), "g1", *cli_args]
        canary = f"CANARY_LAB09_G1_{uuid.uuid4().hex}"
        t0 = time.monotonic()
        observed: dict[str, object] = {}
        status, reason, leaked = "did-not-run", None, False
        try:
            proc = subprocess.run(
                command,
                cwd=ROOT,
                capture_output=True,
                timeout=60,
                check=False,
                env={**os.environ, "FOS_LAB09_G1_CANARY": canary},
            )
            observed = dict(exit=proc.returncode, stdout_sha256=sha256_bytes(proc.stdout))
            leaked = _bytes_leak_canary(proc.stdout, canary) or _bytes_leak_canary(proc.stderr, canary)
            if leaked:
                raise Invalid("canary leaked")
            if proc.returncode != expected_exit:
                if proc.returncode == 2 and not proc.stdout.strip():
                    raise Unavailable("subject unavailable")
                raise Invalid(f"expected exit {expected_exit}, observed {proc.returncode}")
            payload = decode(proc.stdout)
            if _contains_canary(payload, canary):
                leaked = True
                raise Invalid("canary leaked")
            if not isinstance(payload, dict):
                raise Invalid("expected JSON object")
            if payload.get("status") in ("passed", "failed", "unavailable"):
                observed["status"] = payload["status"]
            if validate:
                reason = validate(payload)
            reason = reason or check_fields(expected, payload)
            status = "failed" if reason else "passed"
        except Invalid as exc:
            status, reason = "failed", str(exc)
        except Unavailable as exc:
            reason = str(exc)
        except subprocess.TimeoutExpired as exc:
            out_b = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8", errors="replace")
            err_b = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8", errors="replace")
            leaked = _bytes_leak_canary(out_b, canary) or _bytes_leak_canary(err_b, canary)
            status = "failed"
            reason = "canary leaked" if leaked else "subject timed out"
        except OSError:
            reason = "subject or fixture unavailable"
        events.append(
            dict(
                meta,
                case=name,
                attempt=attempt,
                step=len(events) + 1,
                status=status,
                first_divergence=reason,
                leaked_canary=leaked,
                expected={"exit": expected_exit, **expected},
                observed=observed,
                fixture=sha256_bytes(fixture),
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                replay_cmd=shlex.join(command),
            )
        )

    fixtures = independent_fixtures()
    fix_dir = scratch / "fixtures"

    exec_case(
        "g1-self-test-unit-and-seeded-faults",
        ["self-test"],
        b"g1-self-test",
        0,
        {"status": "passed", "evidence_class": "Simulated", "unit_checks": 12, "seeded_faults_caught": 3},
    )
    exec_case("g1-corpus-replay-all-three-targets", ["corpus-replay"], b"g1-corpus", 0, expected_corpus_result(None))
    exec_case("g1-unfuzzed-target-rejected-ipc", ["corpus-replay", "--omit-target", "ipc_abi"], b"omit-ipc", 1, expected_corpus_result("ipc_abi"))
    exec_case("g1-unfuzzed-target-rejected-storage", ["corpus-replay", "--omit-target", "storage_extent"], b"omit-sto", 1, expected_corpus_result("storage_extent"))
    exec_case("g1-unfuzzed-target-rejected-net", ["corpus-replay", "--omit-target", "net_frame"], b"omit-net", 1, expected_corpus_result("net_frame"))

    emitted_names = (
        "ipc_valid.bin",
        "ipc_cancel.bin",
        "ipc_mutated_count_hi.bin",
        "ipc_mutated_count_lo.bin",
        "storage_valid.bin",
        "storage_trunc_last.bin",
        "net_valid.bin",
        "net_trunc_final.bin",
        "ipc_bad_ver_padded.bin",
        "storage_bad_ver_padded.bin",
        "net_bad_ver_padded.bin",
    )

    def check_emitted(_payload: dict) -> str | None:
        for fname in emitted_names:
            p = fix_dir / fname
            if p.is_symlink() or not p.is_file():
                return f"missing or symlinked emitted fixture {fname}"
            if p.read_bytes() != fixtures[fname]:
                return f"emitted fixture mismatch on {fname}"
        return None

    exec_case(
        "g1-emit-deterministic-fixtures",
        ["emit-fixtures", "--out", str(fix_dir)],
        b"g1-emit-fixtures",
        0,
        {"status": "passed", "written": len(emitted_names), "digests": {n: sha256_bytes(fixtures[n]) for n in emitted_names}},
        check_emitted,
    )

    # Write hand-packed additional boundary vectors (not emitted by Rust) to test independently.
    for extra_name in ("ipc_bad_rights.bin", "storage_overlap.bin", "net_trailing.bin"):
        (scratch / extra_name).write_bytes(fixtures[extra_name])

    # fos-pme1: IPC/ABI valid, cancel, mutated handle counts (+1/-1), invalid rights (all zero charge on refusal).
    exec_case(
        "fos-pme1-valid-ipc-transfer",
        ["route-seed", str(fix_dir / "ipc_valid.bin")],
        fixtures["ipc_valid.bin"],
        0,
        {
            "status": "passed",
            "target": "ipc_abi",
            "method_id": 7,
            "region_id": 42,
            "declared_handles": 2,
            "transferred_handles": 2,
            "sender_handles_remaining": 0,
            "receiver_charge_delta": 5,
            "cancelled": False,
            "input_len": len(fixtures["ipc_valid.bin"]),
            "input_sha256": sha256_bytes(fixtures["ipc_valid.bin"]),
        },
    )
    exec_case(
        "fos-pme1-valid-ipc-cancel-point",
        ["route-seed", str(fix_dir / "ipc_cancel.bin")],
        fixtures["ipc_cancel.bin"],
        0,
        {
            "status": "passed",
            "target": "ipc_abi",
            "method_id": 9,
            "region_id": 42,
            "declared_handles": 1,
            "transferred_handles": 0,
            "sender_handles_remaining": 1,
            "receiver_charge_delta": 0,
            "cancelled": True,
            "input_len": len(fixtures["ipc_cancel.bin"]),
            "input_sha256": sha256_bytes(fixtures["ipc_cancel.bin"]),
        },
    )
    exec_case(
        "fos-pme1-mutated-handle-count-hi-rejected-zero-charge",
        ["route-seed", str(fix_dir / "ipc_mutated_count_hi.bin")],
        fixtures["ipc_mutated_count_hi.bin"],
        1,
        {
            "status": "failed",
            **sig("ipc_abi", "DeclaredHandleCountMismatch", "declared=3:payload_len=13:need=117:actual=93"),
            "transferred_handles": 0,
            "receiver_charge_delta": 0,
            "published_items": 0,
            "input_len": len(fixtures["ipc_mutated_count_hi.bin"]),
            "input_sha256": sha256_bytes(fixtures["ipc_mutated_count_hi.bin"]),
        },
    )
    exec_case(
        "fos-pme1-mutated-handle-count-lo-rejected-zero-charge",
        ["route-seed", str(fix_dir / "ipc_mutated_count_lo.bin")],
        fixtures["ipc_mutated_count_lo.bin"],
        1,
        {
            "status": "failed",
            **sig("ipc_abi", "DeclaredHandleCountMismatch", "declared=1:payload_len=13:need=69:actual=93"),
            "transferred_handles": 0,
            "receiver_charge_delta": 0,
            "published_items": 0,
            "input_len": len(fixtures["ipc_mutated_count_lo.bin"]),
            "input_sha256": sha256_bytes(fixtures["ipc_mutated_count_lo.bin"]),
        },
    )
    exec_case(
        "fos-pme1-invalid-rights-rejected-zero-charge",
        ["route-seed", str(scratch / "ipc_bad_rights.bin")],
        fixtures["ipc_bad_rights.bin"],
        1,
        {
            "status": "failed",
            **sig("ipc_abi", "InvalidRightsMask", "idx=0:rights=0x8000"),
            "transferred_handles": 0,
            "receiver_charge_delta": 0,
            "published_items": 0,
            "input_len": len(fixtures["ipc_bad_rights.bin"]),
            "input_sha256": sha256_bytes(fixtures["ipc_bad_rights.bin"]),
        },
    )

    # fos-vc1d: storage & networking valid + truncated last extent/final field + boundary refusals (zero partial publish).
    exec_case(
        "fos-vc1d-valid-storage-table",
        ["route-seed", str(fix_dir / "storage_valid.bin")],
        fixtures["storage_valid.bin"],
        0,
        {
            "status": "passed",
            "target": "storage_extent",
            "generation": 5,
            "block_size": 4096,
            "published_extents": 3,
            "total_blocks": 56,
            "input_len": len(fixtures["storage_valid.bin"]),
            "input_sha256": sha256_bytes(fixtures["storage_valid.bin"]),
        },
    )
    exec_case(
        "fos-vc1d-truncated-last-storage-extent-zero-publish",
        ["route-seed", str(fix_dir / "storage_trunc_last.bin")],
        fixtures["storage_trunc_last.bin"],
        1,
        {
            "status": "failed",
            **sig("storage_extent", "TruncatedStorageExtent", "count=3:need=168:actual=167"),
            "published_items": 0,
            "input_len": len(fixtures["storage_trunc_last.bin"]),
            "input_sha256": sha256_bytes(fixtures["storage_trunc_last.bin"]),
        },
    )
    exec_case(
        "fos-vc1d-overlapping-storage-extent-zero-publish",
        ["route-seed", str(scratch / "storage_overlap.bin")],
        fixtures["storage_overlap.bin"],
        1,
        {
            "status": "failed",
            **sig("storage_extent", "OverlappingStorageExtent", "idx=1:lba=80:end=96"),
            "published_items": 0,
            "input_len": len(fixtures["storage_overlap.bin"]),
            "input_sha256": sha256_bytes(fixtures["storage_overlap.bin"]),
        },
    )
    exec_case(
        "fos-vc1d-valid-net-frame",
        ["route-seed", str(fix_dir / "net_valid.bin")],
        fixtures["net_valid.bin"],
        0,
        {
            "status": "passed",
            "target": "net_frame",
            "src_port": 44321,
            "dst_port": 8080,
            "flow_id": 0x00C0FFEE,
            "published_fields": 3,
            "total_value_bytes": 33,
            "input_len": len(fixtures["net_valid.bin"]),
            "input_sha256": sha256_bytes(fixtures["net_valid.bin"]),
        },
    )
    exec_case(
        "fos-vc1d-truncated-final-net-field-zero-publish",
        ["route-seed", str(fix_dir / "net_trunc_final.bin")],
        fixtures["net_trunc_final.bin"],
        1,
        {
            "status": "failed",
            **sig("net_frame", "TruncatedNetworkField", "idx=2:need=69:actual=68"),
            "published_items": 0,
            "input_len": len(fixtures["net_trunc_final.bin"]),
            "input_sha256": sha256_bytes(fixtures["net_trunc_final.bin"]),
        },
    )
    exec_case(
        "fos-vc1d-trailing-net-bytes-zero-publish",
        ["route-seed", str(scratch / "net_trailing.bin")],
        fixtures["net_trailing.bin"],
        1,
        {
            "status": "failed",
            **sig("net_frame", "TrailingNetworkBytes", "need=69:actual=71"),
            "published_items": 0,
            "input_len": len(fixtures["net_trailing.bin"]),
            "input_sha256": sha256_bytes(fixtures["net_trailing.bin"]),
        },
    )

    # Padded defect minimization + fresh-process minimized replay across all 3 targets.
    for short, target, fname, code in (
        ("ipc", "ipc_abi", "ipc_bad_ver_padded.bin", "UnsupportedVersion"),
        ("storage", "storage_extent", "storage_bad_ver_padded.bin", "UnsupportedStorageVersion"),
        ("net", "net_frame", "net_bad_ver_padded.bin", "UnsupportedNetworkVersion"),
    ):
        src = fix_dir / fname
        dst = scratch / f"{short}_minimized.bin"
        orig = fixtures[fname]
        expected_sig = sig(target, code, "version=99")

        def check_min(payload: dict, out_path: Path = dst, orig_len: int = len(orig)) -> str | None:
            return _validate_minimized_payload(payload, out_path, orig_len)

        exec_case(
            f"g1-minimize-padded-{short}-version",
            ["minimize", str(src), "--out", str(dst)],
            orig,
            0,
            {
                "status": "passed",
                **expected_sig,
                "original_len": len(orig),
                "original_sha256": sha256_bytes(orig),
            },
            check_min,
        )
        min_data = dst.read_bytes() if (dst.is_file() and not dst.is_symlink()) else b""
        exec_case(
            f"g1-replay-minimized-{short}-version",
            ["route-seed", str(dst)],
            min_data,
            1,
            {
                "status": "failed",
                **expected_sig,
                "published_items": 0,
                "input_len": len(min_data),
                "input_sha256": sha256_bytes(min_data),
            },
        )

    # Deterministic seeded fuzz campaign across all 3 targets (2 fresh runs must match byte-for-byte).
    first_camp: dict | None = None

    def check_campaign(payload: dict) -> str | None:
        nonlocal first_camp
        err, first_camp = _validate_campaign_payload(payload, first_camp)
        return err

    for attempt, cname in enumerate(("g1-seeded-campaign-run-a", "g1-seeded-campaign-determinism-b"), start=1):
        exec_case(
            cname,
            ["fuzz-campaign", "--seed", "20261219", "--iterations", "256"],
            b"seed=20261219 iterations=256",
            0,
            {
                "status": "passed",
                "evidence_class": "Simulated",
                "seed": 20261219,
                "iterations": 256,
                "zero_charge_violations": 0,
                "partial_publish_violations": 0,
            },
            check_campaign,
            attempt=attempt,
        )

    exec_case(
        "g1-clean-fixture-repeat-corpus-replay",
        ["corpus-replay"],
        b"g1-corpus-repeat",
        0,
        expected_corpus_result(None),
        attempt=2,
    )

    code, summary = reconcile(CASES, events)
    out_path = events_out or (scratch / "events.jsonl")
    if out_path.is_symlink():
        summary.update(
            meta,
            status="failed",
            events_path=str(out_path),
            qualifies_product_integration=False,
            write_error="refusing symlink output path",
        )
        print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
        return 1
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("x", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True, allow_nan=False) + "\n")
    except OSError:
        summary.update(meta, events_path=str(out_path), qualifies_product_integration=False, write_error="output unavailable")
        if code != 1:
            summary["status"] = "did-not-run"
            code = 2
        print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
        return code
    summary.update(meta, events_path=str(out_path), qualifies_product_integration=False)
    print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.09 G1 readiness unit + E2E harness (fos-ulaq1)")
    parser.add_argument("--unit", action="store_true", help="run independent oracle and reconciler unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--bin", type=Path, default=DEFAULT_BIN, help="compiled fos-fuzz CLI")
    parser.add_argument("--tree", default=None, help="exact 40-hex git tree")
    parser.add_argument("--events", type=Path, help="new JSONL file path for redacted events")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab09G1UnitTests)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    if args.tree is not None and not re.fullmatch(r"unbound|[0-9a-f]{40}|[0-9a-f]{64}", args.tree):
        parser.error("expected a valid tree ID")
    tree = args.tree or git_tree()
    return run_e2e(args.bin, tree, args.events)


class Lab09G1UnitTests(unittest.TestCase):
    def test_fos_pme1_independent_ipc_oracle_rejects_mutated_handle_count_without_charge(self) -> None:
        fx = independent_fixtures()
        self.assertEqual(independent_ipc_oracle(fx["ipc_valid.bin"]), (True, "Ok", 2, 5))
        self.assertEqual(independent_ipc_oracle(fx["ipc_cancel.bin"]), (True, "Cancelled", 0, 0))
        self.assertEqual(
            independent_ipc_oracle(fx["ipc_mutated_count_hi.bin"]),
            (False, "DeclaredHandleCountMismatch", 0, 0),
        )
        self.assertEqual(
            independent_ipc_oracle(fx["ipc_mutated_count_lo.bin"]),
            (False, "DeclaredHandleCountMismatch", 0, 0),
        )
        self.assertEqual(
            independent_ipc_oracle(fx["ipc_bad_rights.bin"]),
            (False, "InvalidRightsMask", 0, 0),
        )

    def test_fos_vc1d_independent_storage_and_net_oracles_refuse_truncation_with_zero_publish(self) -> None:
        fx = independent_fixtures()
        self.assertEqual(independent_storage_oracle(fx["storage_valid.bin"]), (True, "Ok", 3))
        self.assertEqual(
            independent_storage_oracle(fx["storage_trunc_last.bin"]),
            (False, "TruncatedStorageExtent", 0),
        )
        self.assertEqual(
            independent_storage_oracle(fx["storage_overlap.bin"]),
            (False, "OverlappingStorageExtent", 0),
        )
        self.assertEqual(independent_net_oracle(fx["net_valid.bin"]), (True, "Ok", 3))
        self.assertEqual(
            independent_net_oracle(fx["net_trunc_final.bin"]),
            (False, "TruncatedNetworkField", 0),
        )
        self.assertEqual(
            independent_net_oracle(fx["net_trailing.bin"]),
            (False, "TrailingNetworkBytes", 0),
        )

    def test_reconciler_rejects_missing_duplicate_foreign_and_failed_cases(self) -> None:
        good = [dict(case=c, status="passed", first_divergence=None) for c in CASES]
        code, summary = reconcile(CASES, good)
        self.assertEqual((code, summary["status"], summary["cases_passed"]), (0, "passed", len(CASES)))

        # Missing case -> did-not-run (exit 2)
        c_miss, s_miss = reconcile(CASES, good[:-1])
        self.assertEqual((c_miss, s_miss["status"], s_miss["cases_unrun"]), (2, "did-not-run", 1))

        # Duplicate case -> failed (exit 1)
        c_dup, s_dup = reconcile(CASES, [*good, good[0]])
        self.assertEqual((c_dup, s_dup["status"], s_dup["invalid_terminals"]), (1, "failed", True))

        # Foreign case -> failed (exit 1)
        c_for, s_for = reconcile(CASES, [*good[:-1], dict(case="foreign", status="passed", first_divergence=None)])
        self.assertEqual((c_for, s_for["status"], s_for["invalid_terminals"]), (1, "failed", True))

        # Failed negative control -> failed (exit 1)
        bad = list(good)
        bad[0] = dict(case=CASES[0], status="failed", first_divergence="unexpected success")
        c_fail, s_fail = reconcile(CASES, bad)
        self.assertEqual((c_fail, s_fail["status"], s_fail["cases_failed"]), (1, "failed", 1))

        # Contradictory passed row carrying non-None first_divergence -> failed (exit 1)
        contradictory = list(good)
        contradictory[0] = dict(case=CASES[0], status="passed", first_divergence="silently ignored mismatch")
        c_con, s_con = reconcile(CASES, contradictory)
        self.assertEqual((c_con, s_con["status"], s_con["cases_failed"], s_con["cases_passed"]), (1, "failed", 1, len(CASES) - 1))

        # Minimized & campaign validators reject bool/float coercion, zero digests, symlinks, and subtle type drift.
        with tempfile.TemporaryDirectory(prefix="fos-lab09-g1-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            out_p = Path(tmp) / "min.bin"
            out_p.write_bytes(b"\x01")
            sym_p = Path(tmp) / "min_sym.bin"
            sym_p.symlink_to(out_p)
            good_min = {"minimized_len": 1, "minimized_sha256": sha256_bytes(b"\x01")}
            self.assertIsNone(_validate_minimized_payload(good_min, out_p, 10))
            self.assertIsNotNone(_validate_minimized_payload(good_min, sym_p, 10))
            self.assertIsNotNone(_validate_minimized_payload(dict(good_min, minimized_len=True), out_p, 10))
            self.assertIsNotNone(_validate_minimized_payload(dict(good_min, minimized_len=1.0), out_p, 10))
            self.assertIsNotNone(_validate_minimized_payload(dict(good_min, minimized_sha256="0" * 64), out_p, 10))

        camp = {
            "campaign_digest": "a" * 64,
            "ipc_abi": {"inputs": 260, "branches_hit": 5, "branches_total": 12},
            "storage_extent": {"inputs": 258, "branches_hit": 4, "branches_total": 12},
            "net_frame": {"inputs": 258, "branches_hit": 4, "branches_total": 12},
            "extra": 1,
        }
        err1, saved = _validate_campaign_payload(camp, None)
        self.assertIsNone(err1)
        self.assertIsNone(_validate_campaign_payload(dict(camp), saved)[0])
        self.assertIsNotNone(_validate_campaign_payload(dict(camp, extra=True), saved)[0])
        self.assertIsNotNone(_validate_campaign_payload(dict(camp, extra=float("nan")), None)[0])
        self.assertIsNotNone(_validate_campaign_payload(dict(camp, campaign_digest="0" * 64), None)[0])
        float_branches = dict(camp, ipc_abi={"inputs": 260, "branches_hit": 5, "branches_total": 12.0})
        self.assertIsNotNone(_validate_campaign_payload(float_branches, None)[0])
        self.assertTrue(_contains_canary({"nested": ["ok", "CANARY_SECRET"]}, "CANARY_SECRET"))
        self.assertFalse(_contains_canary({"nested": ["ok"]}, "CANARY_SECRET"))
        self.assertTrue(_bytes_leak_canary(rb'{"err":"\u0043ANARY_SECRET"}', "CANARY_SECRET"))
        self.assertFalse(_bytes_leak_canary(b'{"err":"clean"}', "CANARY_SECRET"))
        deep: object = "CANARY_SECRET"
        for _ in range(1500):
            deep = [deep]
        self.assertTrue(_contains_canary(deep, "CANARY_SECRET"))


if __name__ == "__main__":
    sys.exit(main())
