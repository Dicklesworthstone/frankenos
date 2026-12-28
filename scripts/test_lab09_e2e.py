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

import hashlib
import json
import re
import struct
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_cases import Cases, digest as sha256_bytes, main
import check_frm01 as frm01
from test_frm01_e2e import probe_bit_inputs, probe_decision


LOADER_LAYOUTS = (("x86_64", 4096), ("aarch64", 4096), ("aarch64", 16384))
CASES = (
    "corpus-replay-both-targets", "unfuzzed-target-rejected", "emit-deterministic-seed-fixtures",
    "fos-4rf-route-overflowing-loader-extent", "fos-4rf-route-stale-handle-generation",
    "fos-2ii-minimize-padded-boot-overflow", "fos-2ii-replay-minimized-boot-overflow",
    "fos-2ii-minimize-padded-stale-generation", "fos-2ii-replay-minimized-stale-generation",
    "seeded-fuzz-campaign-run-a", "seeded-fuzz-campaign-determinism-b",
    "clean-fixture-repeat-corpus-replay", "fos-4rf-valid-extent", "fos-4rf-current-generation",
    "fos-4rf-short-boot", "fos-4rf-short-handle", "fos-4rf-invalid-rights", "fos-4rf-wide-spend",
    *(f"efi-{arch}-{page}-{attempt}" for arch, page in LOADER_LAYOUTS for attempt in (1, 2)),
    "efi-divergence", "efi-reduced-divergence", "efi-missing", "efi-truncated", "efi-trailing",
)


def loader_inputs(arch, page):
    info = frm01.make_valid_boot_info(arch, page)
    seed = frm01.encode_boot_info(info)
    yield from probe_bit_inputs(seed)
    for size in range(len(seed)):
        yield seed[:size]
    ext = info.extents
    for pivot in range(1, len(ext)):
        yield frm01.encode_boot_info(info._replace(extents=ext[pivot:] + ext[:pivot]))
    for i in range(len(ext)):
        yield frm01.encode_boot_info(info._replace(extents=ext[:i] + ext[i+1:]))
    # Grow up to the final legal sector and the first full extent beyond it.
    extra = ()
    for i in range(10):
        extra += (frm01.MemoryExtent(0x80000000 + i * page, page, frm01.KIND_RESERVED),)
        yield frm01.encode_boot_info(info._replace(extents=ext + extra))
    for pages in (1, 2):
        high = frm01.MemoryExtent(2**64 - page, pages * page, frm01.KIND_USABLE)
        yield frm01.encode_boot_info(info._replace(extents=ext + (high,)))
    for owner in (frm01.KIND_KERNEL, frm01.KIND_BOOTFS, frm01.KIND_LOADER_TRANSFER):
        duplicate = frm01.MemoryExtent(0x80000000, page, owner, frm01.FLAG_NO_DUMP)
        yield frm01.encode_boot_info(info._replace(extents=ext + (duplicate,)))
    # Reproducible multi-byte changes, with a fixed seed per layout and iteration.
    for i in range(256):
        mask = hashlib.sha256(f"fos-i9eez/{arch}/{page}/{i}".encode()).digest()
        wire = bytearray(seed)
        for pos in range(0, 12, 3):
            offset = int.from_bytes(mask[pos:pos+2], "little") % len(wire)
            wire[offset] ^= mask[pos+2] | 1
        yield bytes(wire)


def loader_corpus(rows):
    return (b"FOSLAB09" + struct.pack("<H", len(rows)) +
            b"".join(struct.pack("<HB", len(wire), expected) + wire for expected, wire in rows))


def replay_loader(run):
    for arch, page in LOADER_LAYOUTS:
        rows = [(probe_decision(arch, wire), wire) for wire in loader_inputs(arch, page)]
        trace = bytes(decision for decision, _ in rows)
        if len(rows) != 2947 or trace[0] != 1 or not 0 < sum(trace) < len(rows):
            raise ValueError("incomplete EFI corpus")
        data = loader_corpus(rows)
        path = run.scratch / f"{arch}-{page}.corpus"
        path.write_bytes(data)
        expected = dict(status="passed", target="fos-boot", arch=arch, cases_run=len(rows),
                        accepted=sum(trace), rejected=len(trace) - sum(trace),
                        trace_sha256=sha256_bytes(trace), corpus_sha256=sha256_bytes(data))
        for attempt in (1, 2):
            run.case(f"efi-{arch}-{page}-{attempt}", ["loader-replay", arch, str(path)],
                     data, 0, expected, attempt=attempt)

    # Substituting the old readiness grammar must be detectable even when a
    # later record is clean. Replay the disagreeing record on its own.
    seed = frm01.probe_files("x86_64")["BOOTINFOBIN"]
    legacy = valid_legacy_boot(seed_fixtures())
    divergence = dict(status="failed", code="LoaderDivergence", arch="x86_64",
                      expected=1, observed=0, reason="reason=invalid_boot_info_probe",
                      input_sha256=sha256_bytes(legacy))
    clean = loader_corpus([(1, seed)])
    bad = dict(status="failed", code="InvalidLoaderCorpus")
    for name, data, expected in (
        ("efi-divergence", loader_corpus([(1, seed), (1, legacy), (1, seed)]), dict(divergence, step=2)),
        ("efi-reduced-divergence", loader_corpus([(1, legacy)]), dict(divergence, step=1)),
        ("efi-missing", loader_corpus([]), bad),
        ("efi-truncated", clean[:-1], bad),
        ("efi-trailing", clean + b"\0", bad),
    ):
        path = run.scratch / f"{name}.corpus"
        path.write_bytes(data)
        run.case(name, ["loader-replay", "x86_64", str(path)], data, 1, expected)


def valid_legacy_boot(fixtures):
    boot = bytearray(fixtures["boot_overflow.bin"])
    struct.pack_into("<Q", boot, 96 + 3 * 24, 0x2000000)
    return bytes(boot)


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


def validate_campaign(payload: dict[str, Any], state: dict[str, str]) -> str | None:
    digest = payload.get("campaign_digest")
    if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest) or digest == "0" * 64:
        return "missing campaign digest"
    for target, count in (("boot_info", 130), ("handle_ops", 129)):
        row = payload.get(target)
        if (not isinstance(row, dict) or type(row.get("inputs")) is not int
                or row["inputs"] != count or type(row.get("branches_hit")) is not int
                or type(row.get("branches_total")) is not int or row["branches_total"] != 12
                or not 0 < row["branches_hit"] <= 12):
            return f"invalid {target} coverage"
    try:
        rendered = json.dumps(payload, sort_keys=True, allow_nan=False)
    except ValueError:
        return "non-finite campaign payload"
    if "first" not in state:
        state["first"] = rendered
    elif state["first"] != rendered:
        return "seeded campaign changed on repeat"
    return None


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

    campaign_state: dict[str, str] = {}

    def campaign(payload):
        return validate_campaign(payload, campaign_state)

    for attempt, case in enumerate(("seeded-fuzz-campaign-run-a", "seeded-fuzz-campaign-determinism-b"), 1):
        exec_case(case, ["fuzz-campaign", "--seed", "133742", "--iterations", "128"],
                  b"seed=133742 iterations=128", 0, {
                      "status": "passed", "seed": 133742, "iterations": 128, "evidence_class": "Simulated",
                  }, campaign, attempt=attempt)
    exec_case("clean-fixture-repeat-corpus-replay", ["corpus-replay"], b"frozen-g0-corpus",
              0, corpus_result(False), attempt=2)

    # Correct only the bad extent or stale generation. Truncations and rights
    # mutations start from the corrected inputs so the first fault is unique.
    boot = valid_legacy_boot(fixtures)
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
    replay_loader(run)


class Lab09UnitTests(unittest.TestCase):
    def test_validate_campaign_rejects_all_zero_digest_and_bool_int_repeat_drift(self) -> None:
        good = {
            "status": "passed",
            "seed": 133742,
            "iterations": 128,
            "campaign_digest": "a" * 64,
            "boot_info": {"inputs": 130, "branches_hit": 8, "branches_total": 12},
            "handle_ops": {"inputs": 129, "branches_hit": 9, "branches_total": 12},
            "extra": 1,
        }
        state: dict[str, str] = {}
        self.assertIsNone(validate_campaign(good, state))
        self.assertIsNone(validate_campaign(dict(good), state))
        # Repeat payload flipping int 1 to bool True must fail strict JSON parity.
        self.assertIsNotNone(validate_campaign(dict(good, extra=True), state))
        # All-zero placeholder digest must be rejected.
        self.assertIsNotNone(validate_campaign(dict(good, campaign_digest="0" * 64), {}))
        # Non-finite float must be rejected.
        self.assertIsNotNone(validate_campaign(dict(good, extra=float("nan")), {}))


if __name__ == "__main__":
    if "--unit" in sys.argv[1:]:
        verbose = "-v" in sys.argv[1:] or "--verbose" in sys.argv[1:]
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab09UnitTests)
        sys.exit(0 if unittest.TextTestRunner(verbosity=2 if verbose else 1).run(suite).wasSuccessful() else 1)
    sys.exit(main("lab09", __file__, "fos-fuzz", CASES, run_suite))
