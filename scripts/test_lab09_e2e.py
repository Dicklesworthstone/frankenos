#!/usr/bin/env python3
"""LAB.09 G0 readiness end-to-end verification harness (`fos-6f8` / `fos-4xmfd`).

Exercises `fos-fuzz` across:
- Frozen G0 corpus replay covering both `boot_info` (4 KiB + 16 KiB) and `handle_ops`
- Coverage accounting with explicit non-zero denominators + `UnfuzzedTarget` rejection
- `fos-4rf`: overflowing loader extent (`ExtentOverflow`) and stale handle generation
  (`StaleHandleGeneration`) routed independently to their distinct parsers
- `fos-2ii`: padded parser defects minimized while preserving exact classification
  and independent replay digest, then replayed in a fresh process
- Determinism verification across two identical seeded fuzz campaigns
- Clean-fixture repeat, canary redaction, and structured JSONL event logging.
"""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_cases import Cases, digest as sha256_bytes, main


CASES = (
    "corpus-replay-both-targets", "unfuzzed-target-rejected", "emit-deterministic-seed-fixtures",
    "fos-4rf-route-overflowing-loader-extent", "fos-4rf-route-stale-handle-generation",
    "fos-2ii-minimize-padded-boot-overflow", "fos-2ii-replay-minimized-boot-overflow",
    "fos-2ii-minimize-padded-stale-generation", "fos-2ii-replay-minimized-stale-generation",
    "seeded-fuzz-campaign-run-a", "seeded-fuzz-campaign-determinism-b",
    "clean-fixture-repeat-corpus-replay", "fos-4rf-valid-extent", "fos-4rf-current-generation",
    "fos-4rf-short-boot", "fos-4rf-short-handle", "fos-4rf-invalid-rights", "fos-4rf-wide-spend",
)


# Hand-packed v1 vectors, independent of the Rust encoder and its coverage
# counters. In particular the last field of each handle operation is a u64.
def seed_fixtures() -> dict[str, bytes]:
    cmd = b"console=serial0 log=info"
    boot = struct.pack("<8sHHI5Q2I32s", b"FOSBOOT1", 1, 4, 4096, 0x200000, 0x40000,
                       0x1000000, 0x80000, 1, 0, len(cmd), b"\x5a" * 32)
    boot += struct.pack("<QQII", 0x100000, 0x10000, 1, 0)
    boot += struct.pack("<QQII", 0x200000, 0x40000, 3, 1)
    boot += struct.pack("<QQII", 0x1000000, 0x80000, 4, 1)
    boot += struct.pack("<QQII", 2**64 - 4096, 8192, 1, 0) + cmd
    handles = struct.pack("<8sHHQ", b"FOSHOPS1", 1, 4, 12)
    for op, rights, generation in ((1, 31, 1), (6, 0, 1), (1, 31, 2), (3, 0, 1)):
        handles += struct.pack("<B3xIIQQ", op, 0, rights, generation, 0)
    return {
        "boot_overflow.bin": boot, "handle_stale_gen.bin": handles,
        "boot_overflow_padded.bin": boot + bytes.fromhex("deadbeef") * 16,
        "handle_stale_gen_padded.bin": handles + b"\xaa\x55" * 32,
    }


DEFECTS = {
    "boot_info": ("ExtentOverflow", "extent:0xfffffffffffff000+0x2000"),
    "handle_ops": ("StaleHandleGeneration", "slot=0:gen=1!=cur=2"),
}


def signature(target: str, defect: tuple[str, str] | None = None) -> dict[str, str]:
    code, witness = defect or DEFECTS[target]
    return {"target": target, "error_code": code,
            "replay_digest": sha256_bytes(f"{target}|{code}|{witness}".encode())}


def corpus_result(omit_handle: bool) -> dict[str, Any]:
    boot = signature("boot_info")["replay_digest"]
    handle = signature("handle_ops")["replay_digest"]
    trace = ("boot_info_valid_4k:ok:g=4096\nboot_info_valid_16k:ok:g=16384\n"
             f"boot_info_overflowing_extent:err:ExtentOverflow:{boot}\n")
    if not omit_handle:
        trace += ("handle_ops_valid:ok:ops=5\n"
                  f"handle_ops_stale_generation:err:StaleHandleGeneration:{handle}\n")
    count = 0 if omit_handle else 2
    return {
        "status": "failed" if omit_handle else "passed", "evidence_class": "Simulated",
        "cases_run": 3 + count, "expected_failures": 1 if omit_handle else 2,
        "mismatches": [], "trace_sha256": sha256_bytes(trace.encode()),
        "coverage": {
            "targets_total": 2, "targets_covered": 1 if omit_handle else 2,
            "unfuzzed_targets": ["handle_ops"] if omit_handle else [],
            "boot_info": {"inputs": 3, "branches_hit": 3, "branches_total": 12},
            "handle_ops": {"inputs": count, "branches_hit": count, "branches_total": 12},
        },
    }


def run_suite(run: Cases) -> None:
    scratch = run.scratch
    exec_case = run.case
    fixtures = seed_fixtures()
    fix_dir = scratch / "fixtures"

    exec_case("corpus-replay-both-targets", ["corpus-replay"], b"frozen-g0-corpus", 0,
              corpus_result(False))
    exec_case("unfuzzed-target-rejected", ["corpus-replay", "--omit-target", "handle_ops"],
              b"omit-handle-ops", 1, corpus_result(True))

    def check_files(_payload):
        for name, wanted in fixtures.items():
            path = fix_dir / name
            if not path.is_file():
                return f"missing fixture {name}"
            data = path.read_bytes()
            if data != wanted:
                offset = next((i for i, (a, b) in enumerate(zip(data, wanted)) if a != b),
                              min(len(data), len(wanted)))
                return f"{name} first differing byte {offset}"
        return None

    exec_case("emit-deterministic-seed-fixtures", ["emit-fixtures", "--out", str(fix_dir)],
              b"emit-fixtures", 0, {
                  "status": "passed", "written": 4,
                  "boot_overflow_sha256": sha256_bytes(fixtures["boot_overflow.bin"]),
                  "handle_stale_gen_sha256": sha256_bytes(fixtures["handle_stale_gen.bin"]),
              }, check_files)

    def route(case: str, target: str, path: Path, data: bytes) -> None:
        exec_case(case, ["route-seed", str(path)], data, 1, {
            "status": "failed", **signature(target), "semantic_witness": DEFECTS[target][1],
            "input_len": len(data), "input_sha256": sha256_bytes(data),
        })

    route("fos-4rf-route-overflowing-loader-extent", "boot_info",
          fix_dir / "boot_overflow.bin", fixtures["boot_overflow.bin"])
    route("fos-4rf-route-stale-handle-generation", "handle_ops",
          fix_dir / "handle_stale_gen.bin", fixtures["handle_stale_gen.bin"])

    def minimize(target: str, name: str, suffix: str) -> None:
        src = fix_dir / name
        dest = scratch / f"{target}_minimized.bin"
        original = fixtures[name]

        def check_reduction(payload):
            if not dest.is_file():
                return "missing minimized fixture"
            data = dest.read_bytes()
            if not 0 < len(data) < len(original):
                return "no reduction in fixture size"
            if (type(payload.get("minimized_len")) is not int or payload["minimized_len"] != len(data)
                    or payload.get("minimized_sha256") != sha256_bytes(data)):
                return "minimized fixture does not match receipt"
            return None

        exec_case(f"fos-2ii-minimize-padded-{suffix}", ["minimize", str(src), "--out", str(dest)],
                  original, 0, {"status": "passed", **signature(target),
                                "original_len": len(original), "original_sha256": sha256_bytes(original)},
                  check_reduction)
        route(f"fos-2ii-replay-minimized-{suffix}", target, dest,
              dest.read_bytes() if dest.is_file() else b"")

    minimize("boot_info", "boot_overflow_padded.bin", "boot-overflow")
    minimize("handle_ops", "handle_stale_gen_padded.bin", "stale-generation")

    first_campaign = None

    def campaign(payload):
        nonlocal first_campaign
        digest = payload.get("campaign_digest")
        if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
            return "missing campaign digest"
        for target, count in (("boot_info", 130), ("handle_ops", 129)):
            row = payload.get(target)
            if (not isinstance(row, dict) or type(row.get("inputs")) is not int
                    or row["inputs"] != count or type(row.get("branches_hit")) is not int
                    or type(row.get("branches_total")) is not int or row["branches_total"] != 12
                    or not 0 < row["branches_hit"] <= 12):
                return f"invalid {target} coverage"
        if first_campaign is None:
            first_campaign = payload
        elif first_campaign != payload:
            return "seeded campaign changed on repeat"
        return None

    for attempt, case in enumerate(("seeded-fuzz-campaign-run-a", "seeded-fuzz-campaign-determinism-b"), 1):
        exec_case(case, ["fuzz-campaign", "--seed", "133742", "--iterations", "128"],
                  b"seed=133742 iterations=128", 0, {
                      "status": "passed", "seed": 133742, "iterations": 128, "evidence_class": "Simulated",
                  }, campaign, attempt=attempt)
    exec_case("clean-fixture-repeat-corpus-replay", ["corpus-replay"], b"frozen-g0-corpus",
              0, corpus_result(False), attempt=2)

    # Correct only the bad extent or stale generation. Truncations and rights
    # mutations start from the corrected inputs so the first fault is unique.
    boot = bytearray(fixtures["boot_overflow.bin"])
    struct.pack_into("<Q", boot, 96 + 3 * 24, 0x2000000)
    handles = bytearray(fixtures["handle_stale_gen.bin"])
    struct.pack_into("<Q", handles, 20 + 3 * 28 + 12, 2)
    bad_rights = handles.copy()
    struct.pack_into("<I", bad_rights, 20 + 8, 0x20)
    spend = struct.pack("<8sHHQB3xIIQQ", b"FOSHOPS1", 1, 1, 12, 7, 0, 0, 0, 2**32 + 5)
    for name, target, data, defect in (
        ("valid-extent", "boot_info", boot, None),
        ("current-generation", "handle_ops", handles, None),
        ("short-boot", "boot_info", boot[:-1], ("TruncatedPayload", "need=216")),
        ("short-handle", "handle_ops", handles[:-1], ("TruncatedOp", "need=132")),
        ("invalid-rights", "handle_ops", bad_rights, ("InvalidRightsMask", "rights=0x20")),
        ("wide-spend", "handle_ops", spend, ("BudgetExhausted", "spend=4294967301:rem=12")),
    ):
        path = scratch / f"{name}.bin"
        path.write_bytes(data)
        expected = {"target": target, "input_len": len(data), "input_sha256": sha256_bytes(data),
                    "status": "failed" if defect else "passed"}
        if defect:
            expected.update(signature(target, defect), semantic_witness=defect[1])
        exec_case(f"fos-4rf-{name}", ["route-seed", str(path)], bytes(data), int(bool(defect)),
                  expected)


if __name__ == "__main__":
    sys.exit(main("lab09", __file__, "fos-fuzz", CASES, run_suite))
