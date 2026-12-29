#!/usr/bin/env python3
"""FRM.01 G0 readiness integrated unit + E2E harness (`fos-5qk` / `fos-hb9ap`).

Joins `fos-ytk` (`BootInfo` ownership, alignment, overflow, overlap, and round-trip controls)
and `fos-51l` (signed boot fixtures and 1-byte tamper matrix for both `x86_64` and `aarch64`).

Honest C5 three-state verdicts:
  - `--lane readiness-fixtures` (default) runs the positive and negative fixture controls
    across both ISAs, explicitly recording `evidence_class: "Simulated+Static"` and
    `qemu_native_integration: "did-not-run"`.
  - The full-qemu lane exits 2 until verified kernel entry and allocator isolation
    are exercised. The signed probes used in FRM.02 and FRM.03 never execute their payloads.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
from lab_cases import check_fields
from oracle_readiness import Invalid, Unavailable, decode

CHECKER_SCRIPT = ROOT / "scripts" / "check_frm01.py"
LAYOUTS = (("x86_64", 4096), ("aarch64", 4096), ("aarch64", 16384))
TRANSFER_ERRORS = {
    "dumpable-transfer": "DumpableLoaderTransfer",
    "oversized-transfer": "InvalidLoaderTransferSize",
    "duplicate-transfer": "InvalidLoaderTransferSize",
}
TAMPER_ERRORS = {
    "kernel-byte": "KernelTampered", "bootfs-byte": "BootfsTampered",
    "bootinfo-byte": "BootInfoTampered", "manifest-byte": "SignatureMismatch",
    "sig-byte": "SignatureMismatch", "wrong-arch": "ArchMismatch",
}
MARKERS = ["loader", "handoff", "mmu", "trap", "timer", "ready"]

FROZEN_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-ytk-bootinfo-x86_64-4k-valid", ["bootinfo-check", "--arch", "x86_64", "--granule", "4096"], 0),
    ("fos-ytk-bootinfo-aarch64-4k-valid", ["bootinfo-check", "--arch", "aarch64", "--granule", "4096"], 0),
    ("fos-ytk-bootinfo-aarch64-16k-valid", ["bootinfo-check", "--arch", "aarch64", "--granule", "16384"], 0),
    ("fos-ytk-bootinfo-x86_64-16k-refused", ["bootinfo-check", "--arch", "x86_64", "--granule", "16384"], 1),
    ("fos-ytk-bootinfo-overlap-reserved-usable-x86_64", ["bootinfo-check", "--arch", "x86_64", "--mutate", "overlap-reserved-usable"], 1),
    ("fos-ytk-bootinfo-overlap-reserved-usable-aarch64", ["bootinfo-check", "--arch", "aarch64", "--mutate", "overlap-reserved-usable"], 1),
    ("fos-ytk-bootinfo-truncated-refused", ["bootinfo-check", "--arch", "x86_64", "--mutate", "truncate"], 1),
    ("fos-ytk-bootinfo-overflow-refused", ["bootinfo-check", "--arch", "aarch64", "--mutate", "overflow"], 1),
    ("fos-ytk-bootinfo-unaligned-refused", ["bootinfo-check", "--arch", "aarch64", "--mutate", "unaligned"], 1),
    ("fos-ytk-bootinfo-missing-fw-ptr-refused", ["bootinfo-check", "--arch", "x86_64", "--mutate", "missing-fw-ptr"], 1),
    ("fos-ytk-bootinfo-fw-in-usable-refused", ["bootinfo-check", "--arch", "aarch64", "--mutate", "fw-in-usable"], 1),
    ("fos-ytk-bootinfo-unknown-flags-refused", ["bootinfo-check", "--arch", "x86_64", "--mutate", "unknown-extent-flags"], 1),
    *((f"fos-ytk-{arch}-{page}-{mutation}",
       ["bootinfo-check", "--arch", arch, "--granule", str(page), "--mutate", mutation], 1)
      for arch, page in LAYOUTS for mutation in TRANSFER_ERRORS),
    ("fos-51l-fixture-x86_64-valid", ["fixture-check", "--arch", "x86_64", "--tamper", "none"], 0),
    ("fos-51l-fixture-aarch64-valid", ["fixture-check", "--arch", "aarch64", "--tamper", "none"], 0),
    ("fos-51l-fixture-x86_64-kernel-tamper", ["fixture-check", "--arch", "x86_64", "--tamper", "kernel-byte"], 1),
    ("fos-51l-fixture-aarch64-bootfs-tamper", ["fixture-check", "--arch", "aarch64", "--tamper", "bootfs-byte"], 1),
    ("fos-51l-fixture-manifest-tamper", ["fixture-check", "--arch", "x86_64", "--tamper", "manifest-byte"], 1),
    ("fos-51l-fixture-sig-tamper", ["fixture-check", "--arch", "aarch64", "--tamper", "sig-byte"], 1),
    ("fos-51l-fixture-wrong-arch-refused", ["fixture-check", "--arch", "aarch64", "--tamper", "wrong-arch"], 1),
    *((f"fos-51l-{arch}-{mutation}", ["fixture-check", "--arch", arch, "--tamper", mutation], 1)
      for arch, mutations in (
          ("x86_64", ("bootfs-byte", "bootinfo-byte", "sig-byte", "wrong-arch")),
          ("aarch64", ("kernel-byte", "bootinfo-byte", "manifest-byte")),
      ) for mutation in mutations),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def _obj_contains_canary(obj: object, canary: str) -> bool:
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


def source_tree() -> str:
    if not (ROOT / ".git").exists():
        tree = os.environ.get("FOS_SOURCE_TREE", "")
        return tree if re.fullmatch("[a-f0-9]{40}", tree) else "unbound"
    tree = subprocess.check_output(["git", "write-tree"], cwd=ROOT, text=True, timeout=30).strip()
    paths = ["scripts/" + name for name in ("check_frm01.py", "test_frm01_e2e.py",
                                           "check_lab06.py", "lab_cases.py", "oracle_readiness.py")]
    matches = subprocess.run(["git", "diff", "--quiet", tree, "--", *paths], cwd=ROOT, timeout=30)
    return tree if matches.returncode == 0 else "unbound"


def make_scratch_dir() -> Path:
    base = os.environ.get("BIG_SCRATCH") or tempfile.gettempdir()
    path = Path(base) / f"frm01-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def reconcile_events(
    events: list[dict[str, object]],
    expected_run: str,
    tree: str,
) -> dict[str, object]:
    if any(not isinstance(row, dict) for row in events):
        raise Invalid("malformed event")
    expected_cases = [case for case, _, _ in FROZEN_CASES]
    subject = sha256_bytes(CHECKER_SCRIPT.read_bytes())
    seen = Counter(str(e.get("case", "")) for e in events)
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    foreign_runs = [str(e.get("run", "")) for e in events if e.get("run") != expected_run]
    unexpected = sorted(set(seen) - set(expected_cases))
    missing = sorted(set(expected_cases) - set(seen))
    failed, passed = [], []
    for step, (case, args, code) in enumerate(FROZEN_CASES, 1):
        if not seen[case]:
            continue
        meta = dict(run=expected_run, tree=tree, case=case, step=step, attempt="attempt-1",
                    first_divergence=None, leaked_canary=False, target=args[2], embedding="Simulated+Static",
                    fixture=sha256_bytes(f"{case}:{' '.join(args)}".encode())[:16],
                    checker_sha256=subject, expected={"exit": code},
                    replay_cmd=f"python3 -IB scripts/check_frm01.py {' '.join(args)}")
        row = events[step-1] if step <= len(events) else {}
        observed = row.get("observed")
        fields = {"exit", "stdout_sha256", "status", "unit", "evidence_class"}
        if code:
            fields.update(("error_code", "handoff_admitted"))
        else:
            fields.update(("arch", "bootinfo_sha256"))
            if case.startswith("fos-51l-"):
                fields.update(("kernel_sha256", "bootfs_sha256", "expected_marker_stages", "handoff_admitted"))
            else:
                fields.update(("roundtrip_exact", "page_granule"))
        if (seen[case] != 1 or row.keys() != meta.keys() | {"elapsed_ms", "observed"}
                or check_fields(meta, row)
                or type(row.get("elapsed_ms")) is not int or row["elapsed_ms"] < 0
                or not isinstance(observed, dict) or observed.keys() != fields
                or check_fields({"exit": code}, observed)
                or not isinstance(observed["stdout_sha256"], str)
                or not re.fullmatch("[a-f0-9]{64}", observed["stdout_sha256"])
                or observed["stdout_sha256"] == "0" * 64
                or validate_case(case, observed)):
            failed.append(case)
        else:
            passed.append(case)
    errors: list[str] = []
    if len(expected_cases) != 35 or len(set(expected_cases)) != 35:
        errors.append("incomplete or duplicate case inventory")
    if duplicates:
        errors.append(f"duplicate cases: {duplicates}")
    if foreign_runs:
        errors.append(f"foreign runs: {sorted(set(foreign_runs))}")
    if unexpected:
        errors.append(f"unexpected cases: {unexpected}")
    if missing:
        errors.append(f"missing cases: {missing}")
    if failed:
        errors.append(f"failed cases: {failed}")
    if len(passed) != len(expected_cases) and not errors:
        errors.append(f"passed {len(passed)} != expected {len(expected_cases)}")
    return {
        "ok": not errors,
        "expected": len(expected_cases),
        "passed": len(passed),
        "failed": len(failed),
        "unrun": len(missing),
        "errors": errors,
    }


def validate_case(case_id: str, payload: dict[str, object]) -> str | None:
    unit = "fos-ytk" if case_id.startswith("fos-ytk-") else "fos-51l"
    if payload.get("unit") != unit or payload.get("evidence_class") != "Simulated+Static":
        return "wrong unit or embedding"
    if not case_id.endswith("-valid") and (
        payload.get("status") != "failed" or payload.get("handoff_admitted") is not False
    ):
        return "expected refusal before handoff"
    for mutation, error in TRANSFER_ERRORS.items():
        if case_id.endswith("-" + mutation):
            return None if payload.get("error_code") == error else f"expected {error}"
    if case_id.endswith("-valid"):
        if payload.get("arch") != ("x86_64" if "x86_64" in case_id else "aarch64"):
            return "architecture mismatch"
        fields = ["bootinfo_sha256"]
        if unit == "fos-51l":
            if payload.get("expected_marker_stages") != MARKERS:
                return "incorrect marker order"
            fields.extend(("kernel_sha256", "bootfs_sha256"))
        for name in fields:
            value = payload.get(name)
            if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{64}", value) or value == "0" * 64:
                return f"missing or invalid {name}"
    for mutation, error in TAMPER_ERRORS.items():
        if case_id.endswith("-" + mutation):
            return None if payload.get("error_code") == error else f"expected {error}"
    checks: dict[str, Callable[[dict[str, object]], bool]] = {
        "fos-ytk-bootinfo-x86_64-4k-valid": lambda p: p.get("status") == "passed" and p.get("roundtrip_exact") is True and type(p.get("page_granule")) is int and p.get("page_granule") == 4096,
        "fos-ytk-bootinfo-aarch64-4k-valid": lambda p: p.get("status") == "passed" and p.get("roundtrip_exact") is True and type(p.get("page_granule")) is int and p.get("page_granule") == 4096,
        "fos-ytk-bootinfo-aarch64-16k-valid": lambda p: p.get("status") == "passed" and p.get("roundtrip_exact") is True and type(p.get("page_granule")) is int and p.get("page_granule") == 16384,
        "fos-ytk-bootinfo-x86_64-16k-refused": lambda p: p.get("error_code") == "UnsupportedGranule",
        "fos-ytk-bootinfo-overlap-reserved-usable-x86_64": lambda p: p.get("error_code") == "OverlappingReservedAndAllocatable",
        "fos-ytk-bootinfo-overlap-reserved-usable-aarch64": lambda p: p.get("error_code") == "OverlappingReservedAndAllocatable",
        "fos-ytk-bootinfo-truncated-refused": lambda p: p.get("error_code") == "TruncatedPayload",
        "fos-ytk-bootinfo-overflow-refused": lambda p: p.get("error_code") == "ExtentOverflow",
        "fos-ytk-bootinfo-unaligned-refused": lambda p: p.get("error_code") == "UnalignedExtent",
        "fos-ytk-bootinfo-missing-fw-ptr-refused": lambda p: p.get("error_code") == "MissingFirmwarePointer",
        "fos-ytk-bootinfo-fw-in-usable-refused": lambda p: p.get("error_code") == "FirmwarePointerNotProtected",
        "fos-ytk-bootinfo-unknown-flags-refused": lambda p: p.get("error_code") == "UnknownExtentFlags",
        "fos-51l-fixture-x86_64-valid": lambda p: p.get("status") == "passed" and p.get("handoff_admitted") is True and p.get("arch") == "x86_64",
        "fos-51l-fixture-aarch64-valid": lambda p: p.get("status") == "passed" and p.get("handoff_admitted") is True and p.get("arch") == "aarch64",
        "fos-51l-fixture-x86_64-kernel-tamper": lambda p: p.get("error_code") == "KernelTampered" and p.get("handoff_admitted") is False,
        "fos-51l-fixture-aarch64-bootfs-tamper": lambda p: p.get("error_code") == "BootfsTampered" and p.get("handoff_admitted") is False,
        "fos-51l-fixture-manifest-tamper": lambda p: p.get("error_code") == "SignatureMismatch" and p.get("handoff_admitted") is False,
        "fos-51l-fixture-sig-tamper": lambda p: p.get("error_code") == "SignatureMismatch" and p.get("handoff_admitted") is False,
        "fos-51l-fixture-wrong-arch-refused": lambda p: p.get("error_code") == "ArchMismatch" and p.get("handoff_admitted") is False,
    }
    fn = checks.get(case_id)
    if fn is None:
        return f"no validator for {case_id}"
    return None if fn(payload) else f"payload mismatch for {case_id}"


def run_e2e(events_path: Path | None, lane: str) -> int:
    if events_path is not None and events_path.is_symlink():
        raise Invalid("refusing symlink events path")
    run_id = f"frm01-{uuid.uuid4().hex[:8]}"
    attempt = "attempt-1"
    tree = source_tree()
    scratch = make_scratch_dir()
    canary = f"CANARY_FRM01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []

    for step, (case_id, cli_args, expected_exit) in enumerate(FROZEN_CASES, start=1):
        env = os.environ.copy()
        env["FOS_FRM01_ENTROPY_CANARY"] = canary
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER_SCRIPT), *cli_args],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
        except subprocess.TimeoutExpired as exc:
            out_b = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8", errors="replace")
            err_b = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8", errors="replace")
            if _bytes_leak_canary(out_b, canary) or _bytes_leak_canary(err_b, canary):
                raise Invalid("canary leaked") from exc
            raise
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = _bytes_leak_canary(proc.stdout, canary) or _bytes_leak_canary(proc.stderr, canary)
        payload: dict[str, object] | None = None
        try:
            parsed = decode(proc.stdout)
            if _obj_contains_canary(parsed, canary):
                leaked = True
            if isinstance(parsed, dict):
                payload = parsed
        except (Invalid, Unavailable):
            payload = None

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif proc.returncode != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
        elif payload is None:
            divergence = "expected a JSON object"
        else:
            divergence = validate_case(case_id, payload)

        observed = {"exit": proc.returncode, "stdout_sha256": sha256_bytes(proc.stdout)}
        if payload and not divergence:
            for key in ("status", "unit", "evidence_class"):
                observed[key] = payload[key]
            if expected_exit == 0:
                observed["arch"] = payload["arch"]
                observed["bootinfo_sha256"] = payload["bootinfo_sha256"]
                if case_id.startswith("fos-51l-"):
                    for key in ("kernel_sha256", "bootfs_sha256", "expected_marker_stages", "handoff_admitted"):
                        observed[key] = payload[key]
                else:
                    for key in ("roundtrip_exact", "page_granule"):
                        observed[key] = payload[key]
            else:
                observed["error_code"] = payload["error_code"]
                observed["handoff_admitted"] = payload["handoff_admitted"]
        events.append(
            {
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": case_id,
                "tree": tree,
                "target": cli_args[cli_args.index("--arch") + 1],
                "embedding": "Simulated+Static",
                "checker_sha256": sha256_bytes(CHECKER_SCRIPT.read_bytes()),
                "fixture": sha256_bytes(f"{case_id}:{' '.join(cli_args)}".encode())[:16],
                "expected": {"exit": expected_exit},
                "observed": observed,
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"python3 -IB scripts/check_frm01.py {' '.join(cli_args)}",
            }
        )

    out_events = events_path or (scratch / "events.jsonl")
    if out_events.is_symlink():
        raise Invalid("refusing symlink events path")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("x", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True, allow_nan=False) + "\n")
    with out_events.open("rb") as fh:
        saved = [decode(line) for line in fh]
    if json.dumps(saved, sort_keys=True, allow_nan=False) != json.dumps(events, sort_keys=True, allow_nan=False):
        raise Invalid("event log differs from child observations")
    reconciliation = reconcile_events(saved, run_id, tree)

    missing_lanes = ["qemu_native_integration"] if lane == "full-qemu" else []
    if not reconciliation["ok"]:
        overall_status = "failed"
        exit_code = 1
    elif missing_lanes:
        overall_status = "did-not-run"
        exit_code = 2
    else:
        overall_status = "passed"
        exit_code = 0

    summary = {
        "run": run_id,
        "attempt": attempt,
        "tree": tree,
        "lane": lane,
        "evidence_class": "Simulated+Static",
        "status": overall_status,
        "qemu_native_integration": "did-not-run",
        "qualifies_qemu_boot": False,
        "missing_lanes": missing_lanes,
        "reconciliation": reconciliation,
        "events_path": str(out_events),
    }
    print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
    return exit_code


class Frm01UnitTests(unittest.TestCase):
    def test_fos_5qk_signed_order_matches_lab06_judge(self) -> None:
        for arch, page in LAYOUTS:
            receipt = frm01.verify_signed_fixture(frm01.build_signed_fixture(arch, page), arch)
            attempt = f"fixture-{arch}-{page}"
            lines = [f"FOS_BOOT:{stage} arch={arch} attempt={attempt} ok"
                     for stage in receipt["expected_marker_stages"]]
            result = lab06.parse_and_judge_markers("\n".join(lines), arch, attempt)
            self.assertEqual(result["status"], "passed")
            self.assertEqual(result["stages_passed"], MARKERS)
            # Keep a successful last marker. A skipped handoff must still
            # be caught at the MMU marker, before the terminal result.
            skipped = lab06.parse_and_judge_markers("\n".join(lines[:1] + lines[2:]), arch, attempt)
            self.assertEqual(skipped["error_code"], "StageOutOfOrder")
            self.assertEqual(skipped["first_bad_line"], 2)
            foreign = lab06.parse_and_judge_markers("\n".join(lines), arch, "foreign")
            self.assertEqual(foreign["error_code"], "ForeignAttemptMarker")
            self.assertEqual(foreign["first_bad_line"], 1)

    def test_fos_5qk_accounts_for_every_case(self) -> None:
        names = [case for case, _, _ in FROZEN_CASES]
        self.assertEqual(len(set(names)), 35)
        self.assertFalse(reconcile_events([], "a", "t")["ok"])
        for malformed in (b'{"exit":0,"exit":1}', b'{"arch":"x86_64","arch":"aarch64"}'):
            with self.assertRaises(Invalid):
                decode(malformed)
        # Positive + planted-negative: exact int page_granule (reject float coercion), Unicode-escaped
        # and nested-object canary leak detection, and symlink events path refusal.
        valid_payload: dict[str, object] = {
            "unit": "fos-ytk",
            "evidence_class": "Simulated+Static",
            "arch": "x86_64",
            "bootinfo_sha256": "a" * 64,
            "status": "passed",
            "roundtrip_exact": True,
            "page_granule": 4096,
        }
        self.assertIsNone(validate_case("fos-ytk-bootinfo-x86_64-4k-valid", valid_payload))
        self.assertIsNotNone(
            validate_case("fos-ytk-bootinfo-x86_64-4k-valid", dict(valid_payload, page_granule=4096.0))
        )
        valid_16k = dict(valid_payload, arch="aarch64", page_granule=16384)
        self.assertIsNone(validate_case("fos-ytk-bootinfo-aarch64-16k-valid", valid_16k))
        self.assertIsNotNone(
            validate_case("fos-ytk-bootinfo-aarch64-16k-valid", dict(valid_16k, page_granule=16384.0))
        )
        canary = "CANARY_FRM01_abcdef1234"
        escaped_bytes = rb'{"note":"\u0043ANARY_FRM01_abcdef1234"}'
        self.assertTrue(_bytes_leak_canary(escaped_bytes, canary))
        self.assertFalse(_bytes_leak_canary(b'{"note":"clean"}', canary))
        self.assertTrue(_obj_contains_canary({"a": [1, {"k": canary}]}, canary))
        self.assertFalse(_obj_contains_canary({"a": [1, {"k": "clean"}]}, canary))
        with tempfile.TemporaryDirectory(prefix="frm01-sym-") as tmp:
            sym = Path(tmp) / "events.jsonl"
            sym.symlink_to(Path(tmp) / "target.jsonl")
            with self.assertRaises(Invalid):
                run_e2e(sym, "readiness-fixtures")

    def test_fos_ytk_single_protected_transfer_and_image_owners(self) -> None:
        for arch, granule in LAYOUTS:
            info = frm01.make_valid_boot_info(arch, granule)
            page, = (e for e in info.extents if e.kind == frm01.KIND_LOADER_TRANSFER)
            self.assertEqual((page.length, page.flags), (granule, frm01.FLAG_NO_DUMP))
            other = tuple(e for e in info.extents if e.kind != page.kind)
            extra = page._replace(base=page.base + granule)
            for code, extents in (
                ("MissingLoaderTransferPage", other),
                ("DumpableLoaderTransfer", (*other, page._replace(flags=0))),
                ("InvalidLoaderTransferSize", (*other, page._replace(length=granule * 2))),
                ("InvalidLoaderTransferSize", (*other, page, extra)),
                ("KernelNotCovered", (*info.extents, extra._replace(kind=frm01.KIND_KERNEL))),
                ("BootfsNotCovered", (*info.extents, extra._replace(kind=frm01.KIND_BOOTFS))),
            ):
                with self.subTest(arch=arch, granule=granule, code=code):
                    wire = frm01.encode_boot_info(info._replace(extents=extents))
                    with self.assertRaises(frm01.ValidationError) as failure:
                        frm01.decode_and_validate_boot_info(wire)
                    self.assertEqual(failure.exception.code, code)

    def test_fos_ytk_roundtrip_and_hostile_rejections(self) -> None:
        for arch, granule in (("x86_64", 4096), ("aarch64", 4096), ("aarch64", 16384)):
            bi = frm01.make_valid_boot_info(arch, granule=granule)
            wire = frm01.encode_boot_info(bi)
            decoded = frm01.decode_and_validate_boot_info(wire)
            self.assertEqual(decoded, bi)

        # Overlapping reserved & allocatable extents rejected before allocator handoff.
        bi = frm01.make_valid_boot_info("x86_64")
        overlap = bi._replace(extents=(*bi.extents, frm01.MemoryExtent(0x0001_0000, 0x0001_0000, frm01.KIND_USABLE)))
        with self.assertRaises(frm01.ValidationError) as ctx:
            frm01.decode_and_validate_boot_info(frm01.encode_boot_info(overlap))
        self.assertEqual(ctx.exception.code, "OverlappingReservedAndAllocatable")

        # Trailing garbage rejected.
        with self.assertRaises(frm01.ValidationError) as ctx2:
            frm01.decode_and_validate_boot_info(frm01.encode_boot_info(bi) + b"\x00")
        self.assertEqual(ctx2.exception.code, "TrailingBytes")

        # Firmware pointer inside Usable RAM rejected.
        with self.assertRaises(frm01.ValidationError) as ctx3:
            frm01.decode_and_validate_boot_info(frm01.encode_boot_info(bi._replace(firmware_ptr=0x0100_0000)))
        self.assertEqual(ctx3.exception.code, "FirmwarePointerNotProtected")

        # Bool-as-int version in fixture rejected (True == 1 trap).
        fx_bool = {**frm01.build_signed_fixture("x86_64"), "version": True}
        with self.assertRaises(frm01.ValidationError) as ctx4:
            frm01.verify_signed_fixture(fx_bool, "x86_64")
        self.assertEqual(ctx4.exception.code, "UnsupportedFixtureVersion")

    def test_fos_51l_signed_fixtures_and_one_byte_tamper_matrix(self) -> None:
        for arch in ("x86_64", "aarch64"):
            fx = frm01.build_signed_fixture(arch)
            res = frm01.verify_signed_fixture(fx, arch)
            self.assertEqual(res["status"], "passed")
            self.assertTrue(res["handoff_admitted"])
            self.assertEqual(res["expected_marker_stages"], MARKERS)
            for name in ("kernel", "bootfs", "bootinfo"):
                self.assertEqual(res[f"{name}_sha256"], sha256_bytes(fx[name]))

            changed = {**fx, "bootinfo": frm01.flip_byte(fx["bootinfo"], -1)}
            with self.assertRaises(frm01.ValidationError) as failure:
                frm01.verify_signed_fixture(changed, arch)
            self.assertEqual(failure.exception.code, "BootInfoTampered")

            # 1-byte kernel tamper -> KernelTampered
            fx_k = {**fx, "kernel": frm01.flip_byte(bytes(fx["kernel"]), 4)}
            with self.assertRaises(frm01.ValidationError) as ctx_k:
                frm01.verify_signed_fixture(fx_k, arch)
            self.assertEqual(ctx_k.exception.code, "KernelTampered")

            # 1-byte bootfs tamper -> BootfsTampered
            fx_b = {**fx, "bootfs": frm01.flip_byte(bytes(fx["bootfs"]), 0)}
            with self.assertRaises(frm01.ValidationError) as ctx_b:
                frm01.verify_signed_fixture(fx_b, arch)
            self.assertEqual(ctx_b.exception.code, "BootfsTampered")

            # 1-byte manifest tamper -> SignatureMismatch
            fx_m = {**fx, "manifest_bytes": frm01.flip_byte(bytes(fx["manifest_bytes"]), 1)}
            with self.assertRaises(frm01.ValidationError) as ctx_m:
                frm01.verify_signed_fixture(fx_m, arch)
            self.assertEqual(ctx_m.exception.code, "SignatureMismatch")

    def test_fos_51l_signature_does_not_override_structure(self) -> None:
        for arch, page in LAYOUTS:
            fx = frm01.build_signed_fixture(arch, page)
            info = frm01.decode_and_validate_boot_info(fx["bootinfo"])
            extents = tuple(e._replace(flags=0) if e.kind == frm01.KIND_LOADER_TRANSFER else e
                            for e in info.extents)
            wire = frm01.encode_boot_info(info._replace(extents=extents))
            manifest = json.loads(fx["manifest_bytes"])
            manifest["bootinfo_sha256"] = sha256_bytes(wire)
            updated = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
            duplicate = b'{"slot_id":1,' + fx["manifest_bytes"][1:]
            nan_manifest = b'{"nan_probe":NaN,' + fx["manifest_bytes"][1:]
            for code, record in (
                ("DumpableLoaderTransfer", dict(fx, bootinfo=wire, manifest_bytes=updated,
                                                signature=frm01.sign_manifest(updated))),
                ("MalformedManifest", dict(fx, manifest_bytes=duplicate,
                                           signature=frm01.sign_manifest(duplicate))),
                ("MalformedManifest", dict(fx, manifest_bytes=nan_manifest,
                                           signature=frm01.sign_manifest(nan_manifest))),
                ("MalformedFixture", []),
                ("SignatureMismatch", dict(fx, signature="é" * 64)),
            ):
                with self.subTest(arch=arch, page=page, code=code):
                    with self.assertRaises(frm01.ValidationError) as failure:
                        frm01.verify_signed_fixture(record, arch)
                    self.assertEqual(failure.exception.code, code)

    def test_fos_bx7y4_blake3_bootfs_builder_and_embedded_init(self) -> None:
        # Published BLAKE3 vectors, and the guest-independent page digest of a sealed file.
        for data, digest in (
            (b"", "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
            (b"abc", "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"),
            (bytes(range(65)), "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"),
            (b"NAME=FrankenOS\nID=frankenos\n".ljust(4096, b"\0"),
             "274ad2fca29fb496e70a9a0f247541e5792413e5a9011be939e8a0b0bfd6e706"),
        ):
            self.assertEqual(frm01.blake3(data).hex(), digest)
        # The builder reproduces the signed one-file fixture and its pinned root.
        release = b"NAME=FrankenOS\nID=frankenos\n"
        image, root = frm01.build_bootfs({"/etc/os-release": (frm01.BOOTFS_MODE_READ, release)})
        self.assertEqual(image, frm01.staging_inputs("x86_64")[2])
        self.assertEqual(root.hex(), "84e78e6afa30d7f8468f5512c63c6f430c1c72d4c226b09d33db26b6a50b00d7")
        # Several files: path order, one hash per page, a multi-page file hash over its page hashes.
        init = bytes(range(256)) * 33
        image, root = frm01.build_bootfs({"/sbin/init": (3, init), "/etc/os-release": (1, release)})
        magic, _, _, count, table, hashes, bodies, total = struct.unpack_from("<8sIIIIQQQ", image)
        self.assertEqual((magic, count, table, bodies, total, len(image)), (b"FOSBFS01", 2, 64, 4096, 4096 * 5, 4096 * 5))
        first = struct.unpack_from("<HHIIQQ32s", image, 64)
        second = struct.unpack_from("<HHIIQQ32s", image, 64 + 60 + first[0])
        pages = [init[i:i + 4096].ljust(4096, b"\0") for i in (0, 4096, 8192)]
        self.assertEqual(image[124:124 + first[0]], b"/etc/os-release")
        self.assertEqual(first[1:6], (1, 0, 1, 4096, len(release)))
        self.assertEqual(second[1:6], (3, 1, 3, 8192, len(init)))
        self.assertEqual(second[6], frm01.blake3(b"".join(frm01.blake3(p) for p in pages)))
        self.assertEqual(image[hashes + 32:hashes + 128], b"".join(frm01.blake3(p) for p in pages))
        self.assertEqual(image[8192:], b"".join(pages))
        self.assertEqual(root, frm01.blake3(image[:4096]))
        self.assertEqual(frm01.build_bootfs({"/etc/os-release": (1, release), "/sbin/init": (3, init)}),
                         (image, root))
        # The linked programs are copied out of the loader image: exactly three ELF64 ET_DYN for the
        # ISA, in link order, each cut at its last PT_LOAD's file end. Any other number is refused,
        # and so are another ISA's.
        def elf(machine: int, fill: bytes = b"\xcc") -> bytes:
            header = struct.pack("<4sBBBB8xHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 3, machine, 1, 0x1000,
                                 64, 0, 0, 64, 56, 2, 0, 0, 0)
            loads = struct.pack("<IIQQQQQQ", 1, 6, 0x1000, 0x1000, 0x1000, 0x20, 0x2000, 4096)
            loads += struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 16)
            return (header + loads).ljust(0x1020, fill)
        linked = [elf(62, fill) for fill in (b"\xcc", b"\xcd", b"\xce")]
        head = b"MZ" + bytes(4094)
        loader = head + bytes(12).join(linked) + b"tail"
        self.assertEqual(frm01.linked_elfs_from_efi(loader, "x86_64"),
                         dict(zip(("init", "client", "service"), linked)))
        self.assertEqual(frm01.init_elf_from_efi(loader, "x86_64"), linked[0])
        for image, arch, found in ((loader, "aarch64", 0), (loader + linked[0], "x86_64", 4),
                                   (head + linked[0], "x86_64", 1), (head + linked[0] + linked[1], "x86_64", 2),
                                   (head + linked[0] + linked[1] + elf(183), "x86_64", 2), (head, "x86_64", 0)):
            with self.assertRaisesRegex(ValueError, f"found {found}$"):
                frm01.init_elf_from_efi(image, arch)

    def test_fos_5qk_full_qemu_lane_exits_2_did_not_run(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--lane", "full-qemu"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout)
        try:
            summary = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"non-JSON summary: {exc}: {proc.stdout!r}")
        self.assertEqual(summary["status"], "did-not-run")
        self.assertEqual(summary["reconciliation"]["passed"], 35)
        self.assertEqual(summary["reconciliation"]["unrun"], 0)
        self.assertFalse(summary["qualifies_qemu_boot"])
        with Path(summary["events_path"]).open("rb") as fh:
            events = [decode(line) for line in fh]
        run, tree = summary["run"], summary["tree"]
        self.assertTrue(reconcile_events(events, run, tree)["ok"])
        for i, ev in enumerate(events):
            self.assertEqual(reconcile_events(events[:i] + events[i+1:], run, tree)["unrun"], 1)
            for change in (dict(run="foreign"), dict(case=events[i-1]["case"]), dict(step=True),
                           dict(tree="foreign"), dict(checker_sha256="0"*64), dict(leaked_canary=True),
                           dict(first_divergence="lost"), dict(private="CANARY"),
                           dict(observed=dict(ev["observed"], private="CANARY")),
                           dict(observed=dict(ev["observed"], stdout_sha256="0" * 64)),
                           dict(observed=dict(ev["observed"], status="unknown"))):
                rows = events[:i] + [dict(ev, **change)] + events[i+1:]
                self.assertFalse(reconcile_events(rows, run, tree)["ok"])

    def test_build_bootfs_validation_and_linked_elfs_skip_embedded_payload_magic(self) -> None:
        for bad_path in ("", "etc/os-release", "/", "/etc/../os-release", "/etc/./os-release",
                         "/etc//os-release", "/etc/os\x00release", "/" + "a" * 65536):
            with self.subTest(bad_path=bad_path[:32]):
                with self.assertRaises(ValueError):
                    frm01.build_bootfs({bad_path: (frm01.BOOTFS_MODE_READ, b"ok")})
        for bad_mode in (0, 4, True, "1"):
            with self.subTest(bad_mode=bad_mode):
                with self.assertRaises(ValueError):
                    frm01.build_bootfs({"/etc/os-release": (bad_mode, b"ok")})  # type: ignore[dict-item]
        with self.assertRaises(ValueError):
            frm01.build_bootfs({"/etc/os-release": (frm01.BOOTFS_MODE_READ, "not-bytes")})  # type: ignore[dict-item]

        # Valid modes 1, 2, 3 succeed.
        for mode in (1, 2, 3):
            img, root = frm01.build_bootfs({"/bin/probe": (mode, b"x")})
            self.assertEqual(len(root), 32)
            self.assertGreaterEqual(len(img), 8192)

        # Embedded ELF64 ET_DYN magic inside a linked ELF's PT_LOAD data section must not be
        # double-parsed as an extra linked ELF or crash extraction.
        def elf_with_payload(machine: int, payload: bytes) -> bytes:
            header = struct.pack("<4sBBBB8xHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 3, machine, 1, 0x1000,
                                 64, 0, 0, 64, 56, 1, 0, 0, 0)
            load = struct.pack("<IIQQQQQQ", 1, 6, 0x1000, 0x1000, 0x1000, len(payload), 0x2000, 4096)
            return (header + load).ljust(0x1000, b"\x00") + payload

        decoy_magic = struct.pack("<4sBBBB8xHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 3, 62, 1, 0,
                                  999999, 0, 0, 64, 56, 1, 0, 0, 0)
        linked = [
            elf_with_payload(62, b"HDR" + decoy_magic + b"END"),
            elf_with_payload(62, b"client-body"),
            elf_with_payload(62, b"service-body"),
        ]
        loader = b"MZ" + bytes(4094) + bytes(16).join(linked) + b"tail"
        extracted = frm01.linked_elfs_from_efi(loader, "x86_64")
        self.assertEqual(extracted, dict(zip(frm01.LINKED_PROGRAMS, linked)))


def probe_decision(arch: str, wire: bytes) -> bool:
    try:
        info = frm01.decode_and_validate_boot_info(wire)
        return (len(wire) <= 512 and info.arch == frm01.ARCH_BY_NAME[arch] and info.slot_id == 0
                and info.trial_counter == 0)
    except frm01.ValidationError:
        return False


def probe_bit_inputs(seed: bytes):
    yield seed
    for bit in range(8 * len(seed)):
        wire = bytearray(seed)
        wire[bit // 8] ^= 1 << (bit % 8)
        yield bytes(wire)


def emit_probe_corpus() -> None:
    """Fixed-size records for the host test of the exact no_std EFI parser."""
    for arch, page in LAYOUTS:
        seed = frm01.encode_boot_info(frm01.make_valid_boot_info(arch, page))
        for wire in probe_bit_inputs(seed):
            sys.stdout.buffer.write(bytes([probe_decision(arch, wire)]) + wire)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.01 G0 readiness harness (fos-5qk).")
    parser.add_argument("--unit", action="store_true", help="Run focused unittest suite")
    parser.add_argument("--probe-corpus", action="store_true", help="Emit binary FRM.01 differential inputs")
    parser.add_argument(
        "--lane",
        choices=("readiness-fixtures", "full-qemu"),
        default="readiness-fixtures",
        help="Run readiness fixtures or request full-qemu (exit 2 if unavailable)",
    )
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events path")
    args, rest = parser.parse_known_args(argv)
    if rest and not args.unit:
        parser.error("unexpected arguments")
    if args.probe_corpus:
        emit_probe_corpus()
        return 0
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Frm01UnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if "-v" in rest else 1)
        return 0 if runner.run(suite).wasSuccessful() else 1
    try:
        return run_e2e(args.events, args.lane)
    except (Invalid, Unavailable):
        print(json.dumps({"status": "failed", "reason": "invalid evidence", "qualifies_qemu_boot": False}, allow_nan=False))
        return 1
    except subprocess.TimeoutExpired:
        print(json.dumps({"status": "failed", "reason": "checker timed out", "qualifies_qemu_boot": False}, allow_nan=False))
        return 1
    except (OSError, subprocess.SubprocessError):
        print(json.dumps({"status": "did-not-run", "reason": "checker or new evidence path unavailable",
                          "qualifies_qemu_boot": False}, allow_nan=False))
        return 2


if __name__ == "__main__":
    sys.exit(main())
