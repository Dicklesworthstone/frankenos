#!/usr/bin/env python3
"""LAB.06 G0 readiness integrated unit + E2E harness (`fos-qd1` / `fos-3z000`).

Joins:
  - `fos-bf8`: Per-architecture `FOS_BOOT` ordered marker parser & malformed-success rejection
  - `fos-8cs`: Strict C5 three-state verdict classifier (exercised hang = failed exit 1,
    explicit boot refusal = failed exit 1, missing image / unavailable runner = did-not-run
    exit 2, mixed valid + unrun = did-not-run exit 2) + real host QEMU `--version` probes
  - `fos-2ir`: Synthetic `ReplayCapsule` importer preserving interior gaps and refusing
    `complete-replay` on any lost or tampered boundary event.

Honest C5 verdicts:
  - `--lane readiness-fixtures` (default): runs all positive & negative controls plus
    real host QEMU version probes, explicitly recording `qualifies_native_qemu_boot: false`.
  - `--lane full-native` also boots both supplied raw ESP images under QEMU.
    Missing guests or a missing stall control exit 2. A pass covers these images only.

Run with Python 3 from the repository root. Use a fresh output path per attempt.
  python3 -IB scripts/test_lab06_e2e.py --unit -v
  python3 -IB scripts/test_lab06_e2e.py --events "$BIG_SCRATCH/lab06-01.jsonl"
  python3 -IB scripts/test_lab06_e2e.py --lane full-native \
      --x86_64 x86.img x86-attempt --aarch64 arm.img arm-attempt \
      --stall-x86_64 stall.img stall-attempt
The third image exercises the LAB.06 deadline
against an ESP built with the separate fos-boot --features lab-stall binary.
Use the attempt IDs embedded in the images. The summary reports guest verdicts
and image and firmware digests separately from the fixture event stream.
Optional --lane qemu-smoke needs both QEMU system emulators and EDK2.
Every child is waited for or reaped on timeout. No writable guest disk is used.
The case prefixes name the marker, verdict and capsule unit controls below.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
import zlib

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402
from lab_cases import check_fields
from oracle_readiness import Invalid, Unavailable, decode

CHECKER_SCRIPT = ROOT / "scripts" / "check_lab06.py"

FROZEN_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-bf8-x86_64-markers-valid", ["marker-check", "--arch", "x86_64", "--case", "valid"], 0),
    ("fos-bf8-aarch64-markers-valid", ["marker-check", "--arch", "aarch64", "--case", "valid"], 0),
    ("fos-bf8-missing-stage-rejected", ["marker-check", "--arch", "x86_64", "--case", "missing-stage"], 1),
    ("fos-bf8-stale-attempt-rejected", ["marker-check", "--arch", "x86_64", "--case", "stale-attempt"], 1),
    ("fos-bf8-wrong-arch-rejected", ["marker-check", "--arch", "aarch64", "--case", "wrong-arch"], 1),
    ("fos-bf8-malformed-then-ok-rejected", ["marker-check", "--arch", "x86_64", "--case", "malformed-then-ok"], 1),
    ("fos-bf8-fail-then-ok-rejected", ["marker-check", "--arch", "aarch64", "--case", "fail-then-ok"], 1),
    ("fos-8cs-valid-fixture-passed", ["verdict-check", "--arch", "x86_64", "--case", "valid-fixture"], 0),
    ("fos-8cs-seeded-hang-is-failed", ["verdict-check", "--arch", "x86_64", "--case", "hang"], 1),
    ("fos-8cs-unobserved-is-did-not-run", ["verdict-check", "--arch", "aarch64", "--case", "unobserved"], 2),
    ("fos-8cs-explicit-fail-is-failed", ["verdict-check", "--arch", "aarch64", "--case", "explicit-fail"], 1),
    ("fos-8cs-missing-image-is-did-not-run", ["verdict-check", "--arch", "x86_64", "--case", "missing-image"], 2),
    ("fos-8cs-unavailable-runner-is-did-not-run", ["verdict-check", "--arch", "aarch64", "--case", "unavailable-runner"], 2),
    ("fos-8cs-mixed-pass-and-unrun-is-did-not-run", ["verdict-check", "--arch", "x86_64", "--case", "mixed-unrun-other-arch"], 2),
    ("fos-2ir-capsule-x86_64-complete", ["capsule-check", "--arch", "x86_64", "--case", "valid"], 0),
    ("fos-2ir-capsule-aarch64-complete", ["capsule-check", "--arch", "aarch64", "--case", "valid"], 0),
    ("fos-2ir-capsule-interior-gap-refuses-complete", ["capsule-check", "--arch", "x86_64", "--case", "drop-interior"], 1),
    ("fos-2ir-capsule-tail-gap-refused", ["capsule-check", "--arch", "aarch64", "--case", "drop-tail"], 1),
    ("fos-2ir-capsule-tamper-chain-refused", ["capsule-check", "--arch", "x86_64", "--case", "tamper-payload"], 1),
    ("fos-2ir-capsule-duplicate-seq-refused", ["capsule-check", "--arch", "aarch64", "--case", "duplicate-seq"], 1),
    ("fos-2ir-capsule-reordered", ["capsule-check", "--arch", "x86_64", "--case", "reorder"], 1),
    ("fos-2ir-capsule-foreign", ["capsule-check", "--arch", "aarch64", "--case", "foreign"], 1),
    ("fos-2ir-capsule-loss", ["capsule-check", "--arch", "x86_64", "--case", "loss-marker"], 1),
)


QEMU_SMOKE_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-8cs-live-qemu-x86_64-edk2-hang-is-failed", ["qemu-smoke", "--arch", "x86_64", "--timeout", "3.0"], 1),
    ("fos-8cs-live-qemu-aarch64-edk2-hang-is-failed", ["qemu-smoke", "--arch", "aarch64", "--timeout", "3.0"], 1),
    (
        "fos-8cs-live-qemu-missing-image-is-did-not-run",
        ["qemu-smoke", "--arch", "x86_64", "--image", "/nonexistent/fos-boot.img", "--require-image"],
        2,
    ),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_tree() -> str:
    tree = os.environ.get("FOS_SOURCE_TREE", "")
    paths = ["scripts/" + name for name in ("check_lab06.py", "test_lab06_e2e.py",
                                           "lab_cases.py", "oracle_readiness.py")]
    if not (ROOT / ".git").exists():
        return tree if re.fullmatch("[a-f0-9]{40}", tree) else "unbound"
    tree = subprocess.check_output(["git", "write-tree"], cwd=ROOT, text=True, timeout=30).strip()
    matches = subprocess.run(["git", "diff", "--quiet", tree, "--", *paths], cwd=ROOT, timeout=30)
    return tree if matches.returncode == 0 else "unbound"


def make_scratch_dir() -> Path:
    base = os.environ.get("BIG_SCRATCH") or tempfile.gettempdir()
    path = Path(base) / f"lab06-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def reconcile_events(
    events: list[dict[str, object]],
    expected_run: str,
    tree: str,
    smoke: bool = False,
) -> dict[str, object]:
    inventory = FROZEN_CASES + (QEMU_SMOKE_CASES if smoke else ())
    subject = sha256_bytes(CHECKER_SCRIPT.read_bytes())
    expected_cases = [case for case, _, _ in inventory]
    if any(not isinstance(row, dict) for row in events):
        raise Invalid("malformed event")
    seen = Counter(str(e.get("case", "")) for e in events)
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    foreign_runs = [str(e.get("run", "")) for e in events if e.get("run") != expected_run]
    unexpected = sorted(set(seen) - set(expected_cases))
    missing = sorted(set(expected_cases) - set(seen))
    failed, passed = [], []
    for step, ((case, args, code), row) in enumerate(zip(inventory, events), 1):
        expected = dict(expected_fields(args, code), exit=code)
        meta = dict(run=expected_run, tree=tree, step=step, case=case, target=args[2],
                    subject_sha256=subject, fixture=sha256_bytes(json.dumps([subject, args]).encode()),
                    embedding="HostQemuFirmwareProbe" if args[0] == "qemu-smoke" else "Simulated",
                    replay_cmd=f"python3 -IB scripts/check_lab06.py {' '.join(args)}",
                    attempt="attempt-1", expected=expected, first_divergence=None, leaked_canary=False)
        if (seen[case] != 1 or row.keys() != meta.keys() | {"elapsed_ms", "observed"}
                or check_fields(meta, row)
                or type(row.get("elapsed_ms")) is not int or row["elapsed_ms"] < 0
                or not isinstance(row.get("observed"), dict)
                or row["observed"].keys() != expected.keys()
                or check_fields(expected, row["observed"])):
            failed.append(case)
        else:
            passed.append(case)
    errors: list[str] = []
    if not expected_cases or len(expected_cases) != (26 if smoke else 23):
        errors.append("incomplete case inventory")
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


def expected_fields(args: list[str], code: int) -> dict[str, object]:
    """Freeze both the reason and the outcome, including negative controls."""
    command, _, arch, _, case = args[:5]
    stages = ["loader", "handoff", "mmu", "trap", "timer", "ready"]
    verdict = ("passed", "failed", "did-not-run")[code]
    if command == "marker-check":
        marker = dict(unit="fos-bf8", status=verdict, verdict=verdict)
        if case == "valid":
            return dict(marker, arch=arch, attempt="boot-att-001", stages_passed=stages,
                        stage_count=6, error_code=None, evidence_class="Simulated+Static")
        error, line = {
            "missing-stage": ("StageOutOfOrder", 3), "stale-attempt": ("ForeignAttemptMarker", 6),
            "wrong-arch": ("ArchMismatch", 3), "malformed-then-ok": ("MalformedMarker", 3),
            "fail-then-ok": ("SuccessAfterFailure", 2),
        }[case]
        return dict(marker, error_code=error, first_bad_line=line, stages_passed=stages[:line-1])
    if command == "capsule-check":
        capture = dict(unit="fos-2ir", status=verdict, complete_replay=code == 0, gaps=[])
        if case == "valid":
            # Independently encoded five-event boundary, capture cap-att-001.
            heads = {
                "x86_64": "0106a2e428e2e9eed788a6be8d80715340cacc760818b360c5e0919e55e41e96",
                "aarch64": "728c499e5b0c4a6daab60bde9956f6302744f5629f3e08cba0d6fe9223197c0b",
            }
            return dict(capture, arch=arch, attempt="cap-att-001", verdict="complete-replay",
                        head_sha256=heads[arch], imported_events=5, declared_total=5,
                        error_code=None, evidence_class="Simulated+Static")
        if case in ("drop-tail", "drop-interior"):
            seq = 5 if case == "drop-tail" else 3
            return dict(capture, verdict="lossy-gap-detected", imported_events=4, declared_total=5,
                        gaps=[dict(missing_seq=seq, after_seq=seq-1, before_seq=seq+1)],
                        error_code="TailEventGap" if seq == 5 else "InteriorEventGap")
        if case == "loss-marker":
            return dict(capture, verdict="lossy-gap-detected", error_code="ExplicitLoss", loss_markers=[3])
        if case == "reorder":
            capture["gaps"] = [dict(missing_seq=2, after_seq=1, before_seq=3)]
        if case == "tamper-payload":
            capture["first_bad_seq"] = 3
        error = {"tamper-payload": "CapsuleChainCorrupted", "duplicate-seq": "DuplicateEventSeq",
                 "reorder": "OutOfOrderEventSeq", "foreign": "ForeignCapture"}[case]
        return dict(capture, verdict="refused", error_code=error)
    boot = dict(unit="fos-8cs", exit_code=code, verdict=verdict)
    if command == "qemu-smoke":
        boot.update(arch=arch, attempt=f"qemu-smoke-{arch}")
        if "--require-image" in args:
            return dict(boot, error_code="MissingBootImage")
        return dict(boot, error_code="GuestTimeoutHang", evidence_class="HostQemuFirmwareProbe",
                    firmware_banner_seen=True, qualifies_native_qemu_boot=False)
    if case == "mixed-unrun-other-arch":
        return dict(boot, passed=["x86_64"], failed=[], unrun=["aarch64"])
    if case in ("valid-fixture", "hang", "unobserved", "explicit-fail"):
        prefix = {"valid-fixture": stages, "hang": ["loader"]}.get(case, [])
        boot.update(stages_passed=prefix, stage_count=len(prefix))
    error = {"valid-fixture": None, "hang": "GuestTimeoutHang", "unobserved": "NoGuestObservation",
             "explicit-fail": "BootStageFailed", "missing-image": "MissingBootImage",
             "unavailable-runner": "UnavailableRunner"}[case]
    return dict(boot, arch=arch, attempt="boot-verdict-001", error_code=error)


def validate_native(result: dict, arch: str, attempt: str, *, stall: bool = False) -> None:
    if (result.get("evidence_class") != "Native" or result.get("attempt") != attempt
            or result.get("arch") != arch or type(result.get("exit_code")) is not int
            or not all(isinstance(result.get(key), str) and re.fullmatch("[a-f0-9]{64}", result[key])
                       and result[key] != "0" * 64
                       for key in ("image_sha256", "firmware_sha256"))):
        raise Invalid("unbound native observation")
    if stall:
        if (result.get("qualifies_native_qemu_boot") is not False or "qemu_returncode" in result
                or result["exit_code"] != 1 or result.get("verdict") != "failed"
                or result.get("error_code") != "GuestTimeoutHang" or result.get("stall_observed") is not True
                or result.get("stages_passed") != ["loader"]):
            raise Invalid("expected an observed loader stall")
    elif (result.get("qualifies_native_qemu_boot") is not True or result["exit_code"] != 0
          or result.get("verdict") != "passed" or result.get("error_code") is not None
          or type(result.get("qemu_returncode")) is not int or result["qemu_returncode"] != 0
          or result.get("stages_passed") != list(lab06.REQUIRED_STAGES)):
        raise Invalid("incomplete native boot")


def native_boots(guests: dict[str, list[str] | None]) -> dict[str, object]:
    rows = {}
    for arch in ("x86_64", "aarch64"):
        spec = guests.get(arch)
        if spec is None:
            rows[arch] = dict(arch=arch, verdict="did-not-run", exit_code=2,
                              error_code="MissingBootImage", qualifies_native_qemu_boot=False)
            continue
        image, attempt = spec
        result = lab06.run_qemu_boot_attempt(arch, attempt, image, timeout_sec=20)
        if result.get("verdict") == "passed":
            validate_native(result, arch, attempt)
        rows[arch] = result
    return dict(lab06.aggregate_arch_verdicts(rows), per_arch=rows)


def run_e2e(events_path: Path | None, lane: str, guests: dict[str, list[str] | None]) -> int:
    run_id = f"lab06-{uuid.uuid4().hex[:8]}"
    attempt = "attempt-1"
    tree = source_tree()
    subject = sha256_bytes(CHECKER_SCRIPT.read_bytes())
    scratch = make_scratch_dir()
    canary = f"CANARY_LAB06_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []

    qemu_probes = {arch: lab06.probe_host_qemu(arch) for arch in ("x86_64", "aarch64")}
    edk2_present = {arch: lab06.find_edk2_firmware(arch) is not None for arch in ("x86_64", "aarch64")}
    active_cases = list(FROZEN_CASES)
    smoke_missing_prereq = False
    if lane == "qemu-smoke":
        if all(bool(p.get("available")) for p in qemu_probes.values()) and all(edk2_present.values()):
            active_cases.extend(QEMU_SMOKE_CASES)
        else:
            smoke_missing_prereq = True

    for step, (case_id, cli_args, expected_exit) in enumerate(active_cases, start=1):
        env = os.environ.copy()
        env["FOS_LAB06_CANARY_TOKEN"] = canary
        t0 = time.monotonic()
        expected = expected_fields(cli_args, expected_exit)
        observed = {}
        leaked = False
        divergence = None
        try:
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER_SCRIPT), *cli_args],
                cwd=str(ROOT), capture_output=True, env=env, check=False, timeout=30,
            )
            leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
            observed["exit"] = proc.returncode
            if leaked:
                raise Invalid("canary in child output")
            payload = decode(proc.stdout)
            if not isinstance(payload, dict):
                raise Invalid("expected JSON object")
            if expected.get("firmware_banner_seen"):
                size = payload.get("serial_bytes_captured")
                if type(size) is not int or size <= 0:
                    raise Invalid("missing firmware observation")
            divergence = check_fields(expected, payload)
            if not divergence:
                observed.update({key: payload[key] for key in expected})
            if proc.returncode != expected_exit:
                divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
        except (Invalid, Unavailable) as exc:
            divergence = str(exc)
        elapsed_ms = int((time.monotonic() - t0) * 1000)

        events.append(
            {
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": case_id,
                "tree": tree,
                "target": cli_args[2],
                "embedding": "HostQemuFirmwareProbe" if cli_args[0] == "qemu-smoke" else "Simulated",
                "subject_sha256": subject,
                "fixture": sha256_bytes(json.dumps([subject, cli_args]).encode()),
                "expected": dict(expected, exit=expected_exit),
                "observed": observed,
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"python3 -IB scripts/check_lab06.py {' '.join(cli_args)}",
            }
        )

    out_events = events_path or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("x", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")
    with out_events.open("rb") as fh:
        saved = [decode(line) for line in fh]
    if json.dumps(saved, sort_keys=True) != json.dumps(events, sort_keys=True):
        raise Invalid("event log differs from child observations")
    reconciliation = reconcile_events(saved, run_id, tree, lane == "qemu-smoke" and not smoke_missing_prereq)

    missing_lanes: list[str] = []
    native = native_boots(guests) if lane == "full-native" and reconciliation["ok"] else None
    stall = None
    stall_caught = False
    if native and guests.get("stall"):
        image, attempt_id = guests["stall"]
        stall = lab06.run_qemu_boot_attempt("x86_64", attempt_id, image, timeout_sec=10)
        if stall.get("exit_code") == 2:
            missing_lanes.append("stall_after_loader")
        else:
            baseline = native["per_arch"]["x86_64"]
            try:
                validate_native(stall, "x86_64", attempt_id, stall=True)
                stall_caught = (baseline["verdict"] != "passed" or (
                    baseline["attempt"] != attempt_id and baseline["image_sha256"] != stall["image_sha256"]
                    and baseline["firmware_sha256"] == stall["firmware_sha256"]))
            except Invalid:
                stall_caught = False
    elif native and not native["unrun"]:
        missing_lanes.append("stall_after_loader")
    if native and native["unrun"]:
        missing_lanes.append("native_qemu_guest_boot")
    if native and not native["unrun"] and (tree == "unbound" or source_tree() != tree):
        missing_lanes.append("stable_source_tree")
    if smoke_missing_prereq:
        missing_lanes.append("host_qemu_or_edk2_firmware")
    if (not reconciliation["ok"] or (native and native["failed"])
            or (stall and stall.get("exit_code") != 2 and not stall_caught)):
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
        "evidence_class": (
            "Simulated+Static+HostQemuFirmwareProbe"
            if lane == "qemu-smoke" and not smoke_missing_prereq
            else "Simulated+Static+HostToolProbe"
        ),
        "status": overall_status,
        "qualifies_native_qemu_boot": native is not None and exit_code == 0,
        "stall_control": stall,
        "qualifies_lab06_integration": stall_caught and exit_code == 0,
        "native_boots": native,
        "host_qemu_probes": qemu_probes,
        "host_edk2_firmware": edk2_present,
        "missing_lanes": missing_lanes,
        "reconciliation": reconciliation,
        "events_path": str(out_events),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return exit_code


class Lab06UnitTests(unittest.TestCase):
    def test_frame_suites_require_unique_current_results_and_precise_refusal(self) -> None:
        import test_frm02_e2e as x86
        import test_frm03_e2e as arm

        for arch, inventory, count in (("x86_64", x86.EXPECTED, 32), ("aarch64", arm.EXPECTED, 33)):
            self.assertEqual(len(inventory), count)
            events = [dict(case=cid, step=i, run="current", tree="t", attempt=f"{i}-current",
                           mode="pass", judged_verdict="passed", first_divergence=None)
                      for i, cid in enumerate(inventory, 1)]
            self.assertFalse(x86.reconcile(inventory, events, "current", "t")["failures"])
            for replacement in ([], events[1:], events + [events[0]],
                                [dict(events[0], step=True), *events[1:]],
                                [dict(events[0], case="other"), *events[1:]],
                                [dict(events[0], attempt="old"), *events[1:]],
                                [dict(events[0], tree="stale"), *events[1:]],
                                [dict(events[0], judged_verdict="failed"), *events[1:]]):
                self.assertTrue(x86.reconcile(inventory, replacement, "current", "t")["failures"])

            required = ("FOS_BOOT:handoff", "reason=no_entropy_source", "fail")
            loader = (f"FOS_BOOT:loader arch={arch} attempt=one slot=0 trial=0 exit_boot_services=1 "
                      "bootinfo_validated=1 probe_signature=1 probe_chain=1 probe_journal=1 ok")
            refusal = f"FOS_BOOT:handoff arch={arch} attempt=one reason=no_entropy_source fail"
            for lines, rc, good in (
                ([loader, refusal], 0, True), ([loader, refusal], 1, False),
                ([loader.replace(" bootinfo_validated=1", ""), refusal], 0, False),
                ([loader.replace(" probe_signature=1", ""), refusal], 0, False),
                ([loader.replace(" probe_chain=1", ""), refusal], 0, False),
                ([loader.replace(" probe_journal=1", ""), refusal], 0, False),
                ([loader, refusal.replace("one", "old")], 0, False),
                ([loader, refusal.replace("source", "source_extra")], 0, False),
                ([loader, refusal.replace("handoff", "timer")], 0, False),
                ([loader, refusal, refusal], 0, False), ([refusal], 0, False),
            ):
                judged = lab06.parse_and_judge_markers("\n".join(lines), arch, "one", frame_profile=True)
                result = dict(marker_lines=lines, returncode=rc, timed_out=False, judged=judged)
                self.assertEqual(x86.case_divergence(result, arch, "one", "refuse", required) is None, good)

        # A passing x86 boot also lists exactly the machine's PCI functions,
        # once each in address order, closed by a matching count, then shows
        # bus mastering off on every one of them, then claims the disk.
        head = "arch=x86_64 attempt=one "
        expected = x86.Q35_INVENTORY + (x86.VIRTIO_RNG,)
        rows = [("00:00.0", "8086:29c0 060000"), ("00:01.0", "1234:1111 030000"),
                ("00:02.0", "1af4:1005 00ff00"), ("00:03.0", "1af4:1001 010000"),
                ("00:04.0", "1af4:1000 020000"), ("00:1f.0", "8086:2918 060100"),
                ("00:1f.2", "8086:2922 010601"), ("00:1f.3", "8086:2930 0c0500")]

        bars = "bar1=0x81011000+0x1000@none bar4=0xc000000000+0x4000@0xc000000000"

        def claim(at: str = "00:03.0", rest: str = f"{bars} command=0x0003 ok") -> str:
            return f"FOS_PCI:claim {head}at=0000:{at} id=1af4:1001 {rest}"

        sector = (8192, 0x27C2_4D19_5E4E_3BE5)

        def read(at: str = "00:03.0", rest: str = "sector=0 capacity=8192 fnv1a64=27c24d195e4e3be5 ok") -> str:
            return f"FOS_PCI:read {head}at=0000:{at} {rest}"

        volume = (2048, 6144, 0x1122_3344_5566_7788, 2155)
        esp = "esp=2048+6144 fnv1a64=1122334455667788"

        def vol(at: str = "00:03.0", rest: str = f"{esp} beyond=out_of_range write=denied bootfs=2155 ok") -> str:
            return f"FOS_PCI:volume {head}at=0000:{at} {rest}"

        part = (8192, 1024, x86.DATA_MAGIC + bytes(range(1, 9)) + bytes(488))
        part_digest = x86.fnv1a64(part[2])
        written = (f"data=8192+1024 fnv1a64={part_digest:016x} flush=held_until_persisted readback=match "
                   "beyond=out_of_range ok")

        def wrote(at: str = "00:03.0", rest: str = written) -> str:
            return f"FOS_PCI:write {head}at=0000:{at} {rest}"

        # The network function, claimed after the disk, and QEMU's gateway resolved from the MAC
        # address the case's argv gave it.
        nic_bars = "bar1=0x81012000+0x1000@none bar4=0xc000004000+0x4000@0xc000004000"

        def nic_line(at: str = "00:04.0", rest: str = f"{nic_bars} command=0x0003 ok") -> str:
            return f"FOS_PCI:nic {head}at=0000:{at} id=1af4:1000 {rest}"

        mac = "52:54:00:ab:cd:ef"
        argv = ["qemu", "-netdev", "user,id=n0,restrict=on,ipv6=off",
                "-device", f"virtio-net-pci,netdev=n0,mac={mac},romfile="]
        resolved = f"mac={mac} ip=10.0.2.15 gateway=10.0.2.2 gateway_mac=52:55:0a:00:02:02 ok"

        def arp_line(at: str = "00:04.0", rest: str = resolved) -> str:
            return f"FOS_PCI:arp {head}at=0000:{at} {rest}"

        def pci(rows: list[tuple[str, str]], closing: str = "", quiet: str = "", claimed: str = "",
                got: str = "", found: str = "", put: str = "", nicd: str = "", arpd: str = "") -> list[str]:
            lines = [f"FOS_PCI:function {head}at=0000:{at} id={ident.replace(' ', ' class=')} ok"
                     for at, ident in rows]
            disk = next((at for at, ident in rows if ident.startswith("1af4:1001 ")), "")
            net = next((at for at, ident in rows if ident.startswith("1af4:1000 ")), "")
            return lines + [closing or f"FOS_PCI:inventory {head}windows=1 functions={len(rows)} ok",
                            quiet or f"FOS_PCI:quiesce {head}functions={len(rows)} bus_master=0 ok",
                            claimed or (claim(disk) if disk else f"FOS_PCI:claim {head}at=none ok"),
                            nicd or (nic_line(net) if net else f"FOS_PCI:nic {head}at=none ok"),
                            got or (read(disk) if disk else f"FOS_PCI:read {head}at=none ok"),
                            found or (vol(disk) if disk else f"FOS_PCI:volume {head}at=none ok"),
                            put or (wrote(disk) if disk else f"FOS_PCI:write {head}at=none ok"),
                            arpd or (arp_line(net) if net else f"FOS_PCI:arp {head}at=none ok")]

        def judge(lines: list[str], inventory: tuple[str, ...] | None = expected,
                  disk: tuple | None = (sector, volume, part), qemu: list[str] | None = None) -> str | None:
            result = dict(timed_out=False, returncode=0, marker_lines=[], pci_lines=lines,
                          judged=dict(verdict="passed", stages_passed=[]),
                          argv=argv if qemu is None else qemu)
            return x86.case_divergence(result, "x86_64", "one", "pass", (), inventory, disk)

        # The image's own sector 0, read the way the guest must.
        with tempfile.TemporaryDirectory() as scratch:
            image = Path(scratch) / "disk.img"
            image.write_bytes(bytes(510) + b"\x55\xaa" + bytes(1024))
            self.assertEqual(x86.first_sector(image), (3, x86.fnv1a64(bytes(510) + b"\x55\xaa")))
            image.write_bytes(bytes(513))
            with self.assertRaises(ValueError):
                x86.first_sector(image)
            # Each case's GPT disk: its signature varies sector 0 and the partition's first block.
            archive = bytes(range(256)) * 32
            disks = [x86.build_fat16_esp_image(Path(scratch) / f"esp{n}.img", b"MZ", b"BOOTX64 EFI",
                                               b"attempt=x\n", {"BOOTFS  BIN": archive}, disk_signature=n)
                     for n in (1, 2)]
            facts = [x86.disk_facts(disk) for disk in disks]
            # Directories in clusters 2 to 4, the EFI file in 5, BOOT.CFG in 6, then the archive:
            # its byte 4096 in cluster 15, volume block 81 + 13.
            self.assertEqual([(n, v[:2] + v[3:]) for (n, _), v, _ in facts], [(10240, (2048, 6144, 94))] * 2)
            # The empty data partition follows the ESP. The record the guest must write there names
            # the ESP's first block, so it differs per case.
            self.assertEqual([d[:2] for _, _, d in facts], [(8192, 1024)] * 2)
            for _, v, d in facts:
                self.assertEqual(d[2], x86.DATA_MAGIC + struct.pack("<Q", v[2]) + bytes(488))
            self.assertNotEqual(facts[0][2][2], facts[1][2][2])
            self.assertNotEqual(facts[0][0][1], facts[1][0][1])
            self.assertNotEqual(facts[0][1][2], facts[1][1][2])
            data = disks[0].read_bytes()
            self.assertEqual(data[440:444], (1).to_bytes(4, "little"))
            self.assertEqual((data[446 + 4], struct.unpack_from("<I", data, 446 + 8)[0]), (0xEE, 1))
            self.assertEqual(facts[0][1][2], x86.fnv1a64(data[2048 * 512 : 2049 * 512]))
            self.assertEqual(data[(2048 + 94) * 512 : (2048 + 95) * 512], archive[4096:4608])
            self.assertEqual(data[8192 * 512 : 9216 * 512], bytes(1024 * 512))
            # After poweroff: exactly the record in the partition's first block, nothing else; and a
            # refused boot writes nothing.
            after = x86.written_image(data)
            self.assertEqual(after[8192 * 512 : 8193 * 512], facts[0][2][2])
            self.assertEqual(after[: 8192 * 512] + after[8193 * 512 :], data[: 8192 * 512] + data[8193 * 512 :])
            self.assertIsNone(x86.image_divergence(data, after, "pass"))
            self.assertIsNone(x86.image_divergence(data, data, "refuse"))
            stray = bytearray(after)
            stray[9215 * 512] ^= 1
            foreign = after[: 8192 * 512] + facts[1][2][2] + after[8193 * 512 :]
            for got, mode in ((data, "pass"), (bytes(stray), "pass"), (foreign, "pass"), (after[:-512], "pass"),
                              (after, "refuse")):
                self.assertIsNotNone(x86.image_divergence(data, got, mode))
            # Without a data partition the guest must write nothing.
            no_data = x86.build_fat16_esp_image(Path(scratch) / "nodata.img", b"MZ", b"BOOTX64 EFI",
                                                b"attempt=x\n", {"BOOTFS  BIN": archive}, disk_signature=1,
                                                data=False).read_bytes()
            self.assertIsNone(x86.data_volume(no_data))
            self.assertEqual(x86.written_image(no_data), no_data)
            self.assertEqual(no_data[1024 + 128 : 1024 + 256], bytes(128))
            entry = data[1024 + 128 : 1024 + 256]
            self.assertEqual(entry[:16], x86.DATA_TYPE)
            self.assertEqual(struct.unpack_from("<QQQ", entry, 32), (8192, 9215, 0))
            self.assertEqual(entry[56:72], "DATA".encode("utf-16-le") + bytes(8))
            self.assertNotEqual(entry[16:32], disks[1].read_bytes()[1024 + 128 + 16 : 1024 + 128 + 32])
            # The guest writes the first data partition in table order, as the judge expects.
            second = bytearray(data)
            second[1024 + 256 : 1024 + 384] = entry
            struct.pack_into("<QQ", second, 1024 + 256 + 32, 9216, 9727)
            self.assertEqual(x86.data_volume(bytes(second)), facts[0][2])
            # The judge follows the FAT: the same bytes in another cluster, relinked.
            esp = bytearray(data[2048 * 512 : (2048 + 6144) * 512])
            for fat in (1, 25):
                struct.pack_into("<HH", esp, fat * 512 + 14 * 2, 100, 16)
                struct.pack_into("<H", esp, fat * 512 + 100 * 2, 16)
            esp[(81 + 98) * 512 : (81 + 99) * 512] = archive[4096:4608]
            self.assertEqual(x86.esp_file_block(bytes(esp), x86.BOOTFS_PATH, 4096), 81 + 98)
            self.assertEqual(x86.esp_file_block(bytes(esp), x86.BOOTFS_PATH, 4608), 81 + 14)
            with self.assertRaises(ValueError):
                x86.esp_file_block(bytes(esp), x86.BOOTFS_PATH, 8192)
            with self.assertRaises(ValueError):
                x86.esp_file_block(bytes(esp), (b"EFI        ", b"FOS        ", b"BOOTFS  BAK"), 0)
            no_bootfs = x86.build_fat16_esp_image(Path(scratch) / "bare.img", b"MZ", b"BOOTX64 EFI",
                                                  b"attempt=x\n", disk_signature=3)
            with self.assertRaises(ValueError):
                x86.boot_volume(no_bootfs)
            # Primary and backup headers name each other and the same entries, CRCs intact.
            entries = data[2 * 512 : 2 * 512 + 128 * 128]
            for at, own, other, entry_lba in ((512, 1, 10239, 2), (10239 * 512, 10239, 1, 10207)):
                header = bytearray(data[at : at + 92])
                fields = struct.unpack_from("<8sIIIIQQQQ16sQIII", header)
                self.assertEqual(fields[:3] + fields[5:9] + fields[10:13],
                                 (b"EFI PART", 0x0001_0000, 92, own, other, 34, 10206, entry_lba, 128, 128))
                self.assertEqual(data[entry_lba * 512 : entry_lba * 512 + len(entries)], entries)
                self.assertEqual(fields[13], zlib.crc32(entries))
                header[16:20] = bytes(4)
                self.assertEqual(fields[3], zlib.crc32(header))
            # The EFI System Partition by its type, not its place in the table.
            other = bytearray(data)
            other[1024 + 128 : 1024 + 256] = data[1024 : 1024 + 128]
            other[1024 : 1024 + 16] = bytes(range(1, 17))
            struct.pack_into("<QQ", other, 1024 + 32, 40, 2047)
            image.write_bytes(other)
            self.assertEqual(x86.boot_volume(image), facts[0][1])
            # A disk without a GPT, or without an EFI System Partition, has no boot volume.
            image.write_bytes(data[:512] + bytes(512) + data[1024:])
            with self.assertRaises(ValueError):
                x86.boot_volume(image)
            image.write_bytes(data[:1024] + bytes(16) + data[1040:])
            with self.assertRaises(ValueError):
                x86.boot_volume(image)
        self.assertEqual(x86.fnv1a64(b"a"), 0xAF63_DC4C_8601_EC8C)

        self.assertIsNone(judge(pci(rows)))
        self.assertIsNone(judge([], None))
        # A run that expects an inventory must say which disk it attached.
        self.assertEqual(judge(pci(rows), expected, None), "invalid expectation")
        good = pci(rows)
        # With no disk on the machine nothing is claimed or read.
        no_disk = [r for r in rows if not r[1].startswith("1af4:1001 ")]
        self.assertIsNone(judge(pci(no_disk), tuple(i for _, i in no_disk)))
        self.assertIsNotNone(judge(pci(no_disk, claimed=claim()), tuple(i for _, i in no_disk)))
        self.assertIsNotNone(judge(pci(no_disk, got=read()), tuple(i for _, i in no_disk)))
        # Another case's image, or a disk of another size or layout, reads differently.
        self.assertIsNotNone(judge(good, expected, ((8192, sector[1] ^ 1), volume, part)))
        self.assertIsNotNone(judge(good, expected, ((8191, sector[1]), volume, part)))
        for other in ((2048, 6144, volume[2] ^ 1, 2155), (2049, 6144, volume[2], 2155),
                      (2048, 6143, volume[2], 2155), (2048, 6144, volume[2], 2156)):
            self.assertIsNotNone(judge(good, expected, (sector, other, part)))
        for elsewhere in ((8193, 1024, part[2]), (8192, 1023, part[2]), (8192, 1024, part[2][:-1] + b"\1"), None):
            self.assertIsNotNone(judge(good, expected, (sector, volume, elsewhere)))
        # A disk without a data partition is not written.
        self.assertIsNone(judge(pci(rows, put=wrote(rest="data=none ok")), expected, (sector, volume, None)))
        self.assertIsNotNone(judge(pci(rows, put=wrote(rest="data=none ok"))))
        self.assertIsNotNone(judge(pci(no_disk, found=vol()), tuple(i for _, i in no_disk)))
        self.assertIsNotNone(judge(pci(no_disk, put=wrote()), tuple(i for _, i in no_disk)))
        # With no network function nothing is claimed or resolved, and no MAC is needed.
        no_nic = [r for r in rows if not r[1].startswith("1af4:1000 ")]
        self.assertIsNone(judge(pci(no_nic), tuple(i for _, i in no_nic), qemu=[]))
        self.assertIsNotNone(judge(pci(no_nic, nicd=nic_line()), tuple(i for _, i in no_nic)))
        self.assertIsNotNone(judge(pci(no_nic, arpd=arp_line()), tuple(i for _, i in no_nic)))
        # The MAC address is the one QEMU's argv gave the case's one network function.
        self.assertEqual(judge(good, qemu=[]), "network function without the MAC address the case gave it")
        self.assertIsNotNone(judge(good, qemu=[*argv, argv[-1]]))
        self.assertIsNotNone(judge(good, qemu=[a.replace(mac, "52:54:00:ab:cd:ee") for a in argv]))
        self.assertIsNotNone(judge(good, qemu=[a.replace(",romfile=", "") for a in argv]))
        self.assertEqual(x86.argv_mac(argv), mac)
        case_argv = ["qemu", *x86.nic_args("one-run")]
        self.assertEqual(x86.argv_mac(case_argv), x86.nic_mac("one-run"))
        self.assertIn("user,id=n0,restrict=on,ipv6=off", case_argv)
        self.assertRegex(x86.nic_mac("one-run"), r"^52:54:00(:[0-9a-f]{2}){3}$")
        self.assertNotEqual(x86.nic_mac("one-run"), x86.nic_mac("two-run"))
        # A case that adds virtio-rng gets no network function, and expects none.
        rng = ["-device", "virtio-rng-pci"]
        self.assertEqual(x86.nic_args("one-run", rng), ["-nic", "none"])
        self.assertEqual(x86.nic_args("one-run", ["-device", "virtio-gpu-pci"]), x86.nic_args("one-run"))
        self.assertEqual(x86.case_inventory(x86.Q35_INVENTORY, rng),
                         (*(f for f in x86.Q35_INVENTORY if f != x86.VIRTIO_NET), x86.VIRTIO_RNG))
        self.assertEqual(x86.case_inventory(x86.Q35_INVENTORY, []), x86.Q35_INVENTORY)
        self.assertIn(x86.VIRTIO_NET, x86.Q35_INVENTORY)
        for damaged in (
            [], good[:-1], [*good[:-2], good[-1]], [*good[:-3], good[-1]], [*good[:-4], good[-1]],
            [*good[:-3], *good[-2:]], [*good[:-4], *good[-2:]],
            [*good[:-4], *good[-3:]], [*good[:-4], good[-3], good[-4], *good[-2:]],
            [*good[:-3], good[-2], good[-3], good[-1]], [*good[:-6], *good[-5:]], [*good[:-7], *good[-6:]],
            pci(rows, got=f"FOS_PCI:read {head}reason=probe_timeout fail"),
            pci(rows, got=f"FOS_PCI:read {head}reason=pages_poisoned fail"),
            pci(rows, got=f"FOS_PCI:read {head}at=none ok"),
            pci(rows, got=read("00:02.0")),
            pci(rows, got=read(rest="sector=1 capacity=8192 fnv1a64=27c24d195e4e3be5 ok")),
            pci(rows, got=read(rest="sector=0 capacity=8191 fnv1a64=27c24d195e4e3be5 ok")),
            pci(rows, got=read(rest="sector=0 capacity=8192 fnv1a64=27c24d195e4e3be4 ok")),
            pci(rows, got=read(rest="sector=0 capacity=8192 fnv1a64=27C24D195E4E3BE5 ok")),
            pci(rows, got=read(rest="sector=0 capacity=8192 fnv1a64=7c24d195e4e3be5 ok")),
            pci(rows, got=read(rest="sector=0 capacity=08192 fnv1a64=27c24d195e4e3be5 ok")),
            pci(rows, got=read(rest="sector=0 capacity=8192 fnv1a64=27c24d195e4e3be5 private=CANARY ok")),
            pci(rows, got=read(rest="sector=0 capacity=8192 fnv1a64=27c24d195e4e3be5 fail")),
            pci(rows, got=read(rest="sector=0 capacity=8192 fnv1a64=27c24d195e4e3be5 ok trailing")),
            [*good[:-4], good[-3], good[-4], *good[-2:]],
            pci(rows, found=f"FOS_PCI:volume {head}reason=volume_no_esp fail"),
            pci(rows, found=f"FOS_PCI:volume {head}reason=volume_gpt fail"),
            pci(rows, found=f"FOS_PCI:volume {head}reason=pages_poisoned fail"),
            pci(rows, found=f"FOS_PCI:volume {head}at=none ok"),
            pci(rows, found=vol("00:02.0")),
            pci(rows, found=vol(rest="esp=2049+6144 fnv1a64=1122334455667788 beyond=out_of_range write=denied bootfs=2155 ok")),
            pci(rows, found=vol(rest="esp=2048+6143 fnv1a64=1122334455667788 beyond=out_of_range write=denied bootfs=2155 ok")),
            pci(rows, found=vol(rest="esp=2048+6144 fnv1a64=1122334455667789 beyond=out_of_range write=denied bootfs=2155 ok")),
            pci(rows, found=vol(rest="esp=2048+6144 fnv1a64=1122334455667788 beyond=ok write=denied bootfs=2155 ok")),
            pci(rows, found=vol(rest="esp=2048+6144 fnv1a64=1122334455667788 beyond=out_of_range write=ok bootfs=2155 ok")),
            pci(rows, found=vol(rest="esp=2048+6144 fnv1a64=1122334455667788 write=denied bootfs=2155 ok")),
            pci(rows, found=vol(rest="esp=2048+6144 fnv1a64=1122334455667788 beyond=out_of_range bootfs=2155 ok")),
            pci(rows, found=vol(rest=f"{esp} beyond=out_of_range write=denied bootfs=2155 fail")),
            pci(rows, found=vol(rest=f"{esp} beyond=out_of_range write=denied bootfs=2155 ok trailing")),
            pci(rows, found=vol(rest=f"{esp} beyond=out_of_range write=denied bootfs=2155 private=CANARY ok")),
            pci(rows, found=vol(rest=f"{esp.upper()} beyond=out_of_range write=denied bootfs=2155 ok")),
            pci(rows, found=vol(rest=f"{esp} beyond=out_of_range write=denied ok")),
            pci(rows, found=vol(rest=f"{esp} beyond=out_of_range write=denied bootfs=2156 ok")),
            pci(rows, found=vol(rest=f"{esp} beyond=out_of_range write=denied bootfs=02155 ok")),
            pci(rows, found=vol(rest=f"{esp} beyond=out_of_range write=denied bootfs=unsealed ok")),
            pci(rows, found=vol(rest=f"{esp} beyond=out_of_range bootfs=2155 write=denied ok")),
            pci(rows, found=f"FOS_PCI:volume {head}reason=reread_hash fail"),
            pci(rows, put=f"FOS_PCI:write {head}reason=data_flush fail"),
            pci(rows, put=f"FOS_PCI:write {head}reason=data_read_only fail"),
            pci(rows, put=f"FOS_PCI:write {head}at=none ok"),
            pci(rows, put=wrote(rest="data=none ok")),
            pci(rows, put=wrote("00:02.0")),
            pci(rows, put=wrote(rest=written.replace("8192+", "8193+"))),
            pci(rows, put=wrote(rest=written.replace("+1024", "+1023"))),
            pci(rows, put=wrote(rest=written.replace(f"{part_digest:016x}", f"{part_digest ^ 1:016x}"))),
            pci(rows, put=wrote(rest=written.replace(f"{part_digest:016x}", f"{part_digest:016X}"))),
            pci(rows, put=wrote(rest=written.replace(" flush=held_until_persisted", ""))),
            pci(rows, put=wrote(rest=written.replace("held_until_persisted", "ok"))),
            pci(rows, put=wrote(rest=written.replace("readback=match", "readback=skipped"))),
            pci(rows, put=wrote(rest=written.replace(" beyond=out_of_range", ""))),
            pci(rows, put=wrote(rest=written.replace(" ok", " fail"))),
            pci(rows, put=wrote(rest=written + " trailing")),
            pci(rows, put=wrote(rest=written.replace(" ok", " private=CANARY ok"))),
            [*good[:-2], good[-2].replace("FOS_PCI:write", "FOS_PCI:volume"), good[-1]],
            pci(rows, claimed=f"FOS_PCI:claim {head}reason=bars_unmapped fail"),
            pci(rows, claimed=f"FOS_PCI:claim {head}reason=not_quiesced fail"),
            pci(rows, claimed=f"FOS_PCI:claim {head}at=none ok"),
            pci(rows, claimed=claim("00:02.0")),
            pci(rows, claimed=claim().replace("id=1af4:1001", "id=1af4:1005")),
            pci(rows, claimed=claim(rest=f"{bars} command=0x0007 ok")),
            pci(rows, claimed=claim(rest=f"{bars} command=0x0001 ok")),
            pci(rows, claimed=claim(rest=f"{bars.replace('@0xc000000000', '@none')} command=0x0003 ok")),
            pci(rows, claimed=claim(rest=f"{bars.replace('@0xc000000000', '@0x7fc0000000')} command=0x0003 ok")),
            pci(rows, claimed=claim(rest=f"{bars.replace('0xc000000000+', '0xc000001000+')} command=0x0003 ok")),
            pci(rows, claimed=claim(rest=f"{bars.replace('+0x4000', '+0x3000')} command=0x0003 ok")),
            pci(rows, claimed=claim(rest=f"{bars} {bars.split()[1]} command=0x0003 ok")),
            pci(rows, claimed=claim(rest="command=0x0003 ok")),
            pci(rows, claimed=claim(rest=f"{bars} command=0x0003 private=CANARY ok")),
            [*good, good[-1]], [*good[:-1], good[-1].replace("attempt=one", "attempt=old")],
            pci(rows, quiet=f"FOS_PCI:quiesce {head}reason=bus_master_stuck fail"),
            pci(rows, quiet=f"FOS_PCI:quiesce {head}functions=7 bus_master=0 ok"),
            pci(rows, quiet=f"FOS_PCI:quiesce {head}functions=8 bus_master=1 ok"),
            pci(rows, f"FOS_PCI:inventory {head}reason=window_unmapped fail"),
            pci(rows, f"FOS_PCI:inventory {head}windows=1 functions=7 ok"),
            pci(rows, f"FOS_PCI:inventory {head}windows=2 functions=8 ok"),
            pci(rows[:-1]), pci([*rows, ("00:05.0", "8086:10d3 020000")]),
            pci([rows[1], rows[0], *rows[2:]]), pci([*rows[:-1], rows[-2]]),
            pci([*rows[:3], ("00:03.0", "1af4:1001 010802"), *rows[4:]]),
            pci([*rows[:3], ("01:03.0", "1af4:1001 010000"), *rows[4:]]),
            [good[0].replace("attempt=one", "attempt=old"), *good[1:]],
            [good[0].replace(" ok", " private=CANARY ok"), *good[1:]],
            pci(rows, nicd=f"FOS_PCI:nic {head}reason=bars_unmapped fail"),
            pci(rows, nicd=f"FOS_PCI:nic {head}at=none ok"),
            pci(rows, nicd=nic_line("00:03.0")),
            pci(rows, nicd=nic_line().replace("id=1af4:1000", "id=1af4:1001")),
            pci(rows, nicd=nic_line().replace("FOS_PCI:nic", "FOS_PCI:claim")),
            pci(rows, nicd=nic_line(rest=f"{nic_bars} command=0x0007 ok")),
            pci(rows, nicd=nic_line(rest=f"{nic_bars} command=0x0001 ok")),
            pci(rows, nicd=nic_line(rest=f"{nic_bars.replace('@0xc000004000', '@none')} command=0x0003 ok")),
            pci(rows, nicd=nic_line(rest=f"{nic_bars.replace('@0xc000004000', '@0xc000005000')} command=0x0003 ok")),
            pci(rows, nicd=nic_line(rest=f"{nic_bars} command=0x0003 private=CANARY ok")),
            pci(rows, arpd=f"FOS_PCI:arp {head}reason=net_reply fail"),
            pci(rows, arpd=f"FOS_PCI:arp {head}reason=probe_timeout fail"),
            pci(rows, arpd=f"FOS_PCI:arp {head}at=none ok"),
            pci(rows, arpd=arp_line("00:03.0")),
            pci(rows, arpd=arp_line(rest=resolved.replace(mac, "52:54:00:ab:cd:ee"))),
            pci(rows, arpd=arp_line(rest=resolved.replace(mac, mac.upper()))),
            pci(rows, arpd=arp_line(rest=resolved.replace("ip=10.0.2.15", "ip=10.0.2.16"))),
            pci(rows, arpd=arp_line(rest=resolved.replace("gateway=10.0.2.2", "gateway=10.0.2.3"))),
            pci(rows, arpd=arp_line(rest=resolved.replace("02:02 ok", "02:03 ok"))),
            pci(rows, arpd=arp_line(rest=resolved.replace(" ip=10.0.2.15", ""))),
            pci(rows, arpd=arp_line(rest=resolved.replace(" ok", " fail"))),
            pci(rows, arpd=arp_line(rest=resolved + " trailing")),
            pci(rows, arpd=arp_line(rest=resolved.replace(" ok", " private=CANARY ok"))),
            [*good[:-1], good[-2]], [*good[:-2], good[-1], good[-2]],
            [*good[:-6], good[-5], good[-6], *good[-4:]], [*good[:-5], *good[-4:]],
            # A malformed line counted in an otherwise exact list.
            [*good[:-8], good[0].replace("00:00.0 id", "00:00.0 bad id"),
             f"FOS_PCI:inventory {head}windows=1 functions=9 ok",
             f"FOS_PCI:quiesce {head}functions=9 bus_master=0 ok", *good[-6:]],
        ):
            self.assertIsNotNone(judge(damaged))

        # Arm's virt boots list the host bridge and the disk under its own head.
        # A BAR past Arm's 39-bit identity map is reached in the last gigabyte.
        arm_rows = [("00:00.0", "1b36:0008 060000"), ("00:01.0", "1af4:1001 010000"),
                    ("00:02.0", "1af4:1000 020000")]
        arm_bars = "bar1=0x10000000+0x1000@0x10000000 bar4=0x8000000000+0x4000@0x7fc0000000"
        arm_nic_bars = "bar1=0x10001000+0x1000@0x10001000 bar4=0x8000004000+0x4000@0x7fc0004000"
        arm_good = [line.replace("arch=x86_64", "arch=aarch64")
                    for line in pci(arm_rows, claimed=claim("00:01.0", f"{arm_bars} command=0x0003 ok"),
                                    nicd=nic_line("00:02.0", f"{arm_nic_bars} command=0x0003 ok"))]
        low_remap = arm_good[-6].replace("0x8000000000+", "0x4000000000+")
        far_remap = arm_good[-6].replace("@0x7fc0000000", "@0x8000000000")
        # The network function's BAR4 too is reached only through the remap gigabyte.
        nic_in_place = arm_good[-5].replace("@0x7fc0004000", "@0x8000004000")
        for lines, inventory, arch, verdict in (
            (arm_good, arm.VIRT_INVENTORY, "aarch64", True),
            ([*arm_good[:-6], low_remap, *arm_good[-5:]], arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-6], far_remap, *arm_good[-5:]], arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-5], nic_in_place, *arm_good[-4:]], arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-4], arm_good[-4].replace("at=0000:00:01.0", "at=0000:00:03.0"), *arm_good[-3:]],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-3], arm_good[-3].replace("at=0000:00:01.0", "at=0000:00:03.0"), *arm_good[-2:]],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-2], arm_good[-2].replace("at=0000:00:01.0", "at=0000:00:03.0"), arm_good[-1]],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-1], arm_good[-1].replace("at=0000:00:02.0", "at=0000:00:03.0")], arm.VIRT_INVENTORY,
             "aarch64", False),
            ([line.replace("arch=aarch64", "arch=x86_64") for line in arm_good], arm.VIRT_INVENTORY,
             "x86_64", False),
            (pci(arm_rows), arm.VIRT_INVENTORY, "aarch64", False),
            (arm_good, arm.VIRT_INVENTORY, "x86_64", False),
            (arm_good, expected, "aarch64", False),
            (arm_good[1:], arm.VIRT_INVENTORY, "aarch64", False),
            (arm_good[:-1], arm.VIRT_INVENTORY, "aarch64", False),
        ):
            result = dict(timed_out=False, returncode=0, marker_lines=[], pci_lines=lines,
                          judged=dict(verdict="passed", stages_passed=[]), argv=argv)
            self.assertEqual(arm.case_divergence(result, arch, "one", "pass", (), inventory, (sector, volume, part))
                             is None, verdict)

    def test_fixed_stage_grammar_and_first_failure_on_both_targets(self) -> None:
        for arch in ("x86_64", "aarch64"):
            fields = f"arch={arch} attempt=serial.1"
            stages = ["loader", "handoff", "mmu", "trap", "timer", "ready"]
            lines = [f"FOS_BOOT:{s} {fields} token=CANARY ok" for s in stages]

            def judge(records: list[str]) -> dict[str, object]:
                result = lab06.parse_and_judge_markers(
                    "firmware\r\n" + "\r\n".join(records), arch, "serial.1"
                )
                self.assertNotIn("CANARY", json.dumps(result))
                return result

            good = judge(lines)
            self.assertEqual(good["verdict"], "passed")
            self.assertEqual(good["stages_passed"], stages)
            self.assertEqual([r["line"] for r in good["records"]], list(range(2, 8)))
            for index, line in enumerate(lines):
                for invalid in (
                    line.replace(fields, f"attempt=serial.1 arch={arch}"),
                    line.replace("token=", "arch="),
                    line.replace(" ok", "\u3000ok"),
                    line + "\vhidden",
                    line.replace("token=", "broken"),
                ):
                    bad = judge(lines[:index] + [invalid] + lines[index:])
                    self.assertEqual((bad["error_code"], bad["first_bad_line"]),
                                     ("MalformedMarker", index + 2))
                    self.assertEqual(bad["stages_passed"], stages[:index])
                bad = judge(lines[:index] + [line[:-2] + "fail", "FOS_BOOT:bad"] + lines[index:])
                self.assertEqual((bad["error_code"], bad["first_bad_line"]),
                                 ("SuccessAfterFailure", index + 2))
                self.assertEqual(judge(lines[:index])["missing_stages"], stages[index:])

    def test_fos_bf8_markers_valid_and_malformed_after_ok_rejected(self) -> None:
        for arch in ("x86_64", "aarch64"):
            stream = lab06.make_valid_marker_stream(arch, "att-1")
            res = lab06.parse_and_judge_markers(stream, arch, "att-1")
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["stage_count"], 6)

        # Malformed mandatory stage followed by apparent valid `ready ... ok` MUST fail!
        lines = lab06.make_valid_marker_stream("x86_64", "att-1").splitlines()
        lines[1] = "FOS_BOOT:handoff arch=x86_64 attempt=att-1 corrupted_token ok"
        res_bad = lab06.parse_and_judge_markers("\n".join(lines) + "\n", "x86_64", "att-1")
        self.assertEqual(res_bad["verdict"], "failed")
        self.assertEqual(res_bad["error_code"], "MalformedMarker")

    def test_fos_8cs_three_state_classification_and_aggregation(self) -> None:
        hang = lab06.classify_boot_outcome("x86_64", "att-2", "hang", timeout_sec=0.1)
        self.assertEqual((hang["verdict"], hang["exit_code"]), ("failed", 1))
        self.assertEqual((hang["error_code"], hang["stages_passed"]), ("GuestTimeoutHang", ["loader"]))
        missing = lab06.classify_boot_outcome("x86_64", "att-2", "valid-fixture", image_exists=False)
        self.assertEqual((missing["verdict"], missing["exit_code"]), ("did-not-run", 2))
        unavail = lab06.classify_boot_outcome("aarch64", "att-2", "valid-fixture", runner_available=False)
        self.assertEqual((unavail["verdict"], unavail["exit_code"]), ("did-not-run", 2))
        agg = lab06.aggregate_arch_verdicts({"x86_64": hang, "aarch64": missing})
        self.assertEqual((agg["verdict"], agg["exit_code"]), ("failed", 1))
        # NaN timeout and QEMU drive option comma injection must fail closed.
        nan_res = lab06.run_qemu_boot_attempt("x86_64", "att-2", timeout_sec=float("nan"), require_image=False)
        self.assertEqual((nan_res["verdict"], nan_res["error_code"]), ("failed", "InvalidTimeout"))
        comma_res = lab06.run_qemu_boot_attempt("x86_64", "att-2", image_path="/tmp/a,format=qcow2", require_image=False)
        self.assertEqual((comma_res["verdict"], comma_res["error_code"]), ("failed", "InvalidImagePath"))

    def test_serial_deadline_requires_observation_and_two_distinct_targets(self) -> None:
        good = {}
        for arch in ("x86_64", "aarch64"):
            start = f"FOS_BOOT:loader arch={arch} attempt=observe ".encode()
            for raw, code, error in (
                (b"", 2, "NoGuestObservation"),
                (b"UEFI started\n", 2, "NoGuestObservation"),
                (start + b"ok\n", 1, "GuestTimeoutHang"),
                (start + b"fail\n", 1, "BootStageFailed"),
                (start.replace(b"observe", b"other") + b"ok\n", 1, "ForeignAttemptMarker"),
            ):
                row = lab06.judge_serial(arch, "observe", raw, timed_out=True)
                self.assertEqual((row["exit_code"], row["error_code"]), (code, error))
            good[arch] = lab06.classify_boot_outcome(arch, "observe", "valid-fixture")
            with self.assertRaises(Invalid):
                validate_native(good[arch], arch, "observe")
            injected = start + b"slot=0 trial=0 exit_boot_services=1 fault=stall_after_loader ok\n"
            for serial, caught in ((start + b"ok\n", False), (injected, True)):
                self.assertIs(lab06.judge_serial(arch, "observe", serial, timed_out=True)["stall_observed"], caught)
            self.assertFalse(lab06.judge_serial(arch, "observe", injected + injected,
                                                timed_out=True, frame_profile=True)["stall_observed"])
        self.assertEqual(lab06.aggregate_arch_verdicts(good)["verdict"], "passed")
        self.assertEqual(lab06.aggregate_arch_verdicts({})["exit_code"], 2)
        for replacement in (good["x86_64"], dict(good["aarch64"], stages_passed=[]),
                            dict(good["aarch64"], exit_code=False)):
            self.assertEqual(lab06.aggregate_arch_verdicts({**good, "aarch64": replacement})["exit_code"], 1)

    def test_native_profile_requires_real_stage_fields(self) -> None:
        profiles = {
            "x86_64": (
                "granule=4096 nx=1 smep=1 smap=1 x2apic=1 tsc_deadline=0 invtsc=0 entropy_sources=2 acpi=1 transfer_wiped=1",
                "granule=4096 levels=4 wx=enforced smep=1 smap=1 guard=unmapped stack_mapped=1 handoff_mapped=1 bootinfo_bytes=0 bootinfo_ro=1",
                "bp_vector=3 bp_count=1 pf_vector=14 pf_count=1 pf_err=0 cr2_matched=1 "
                "info_write_fault=1 info_err=3 info_unchanged=1 protected=4",
                "source=x2apic_oneshot irqs=1 deferred_while_masked=1 tsc_monotonic=1",
            ),
            "aarch64": (
                "el=1 granule=4096 desc=acpi pan=1 lse=1 gic=3 entropy_sources=2 transfer_wiped=1",
                "granule=4096 levels=3 pan=1 wx=enforced wxn=1 guard=unmapped pl011=9000000 gicd=8000000 gicr=80a0000 hvc=1 "
                "stack_mapped=1 handoff_mapped=1 bootinfo_bytes=0 bootinfo_ro=1",
                "vectors_mapped=1 brk_ec=0x3c brk_count=1 abort_ec=0x25 abort_count=1 dfsc=7 far_matched=1 "
                "info_write_fault=1 info_dfsc=15 info_unchanged=1 protected=4",
                "source=gicv3_generic_timer ppi=30 irqs=1 deferred_while_masked=1",
            ),
        }
        for arch, details in profiles.items():
            user = ("user=1", "isolated=1", "table=1", "calls=8", "dup=1", "replace=1", "closed=2", "stale=2", "returned=1", "exited=1", "retired=1")
            def judge(stream: str) -> dict[str, object]:
                return lab06.judge_serial(arch, "profile", stream.encode(), timed_out=False,
                                          frame_profile=True)

            stages = ("loader", "handoff", "mmu", "trap", "timer", "ready")
            fields = ("slot=0 trial=0 exit_boot_services=1", *details,
                      "granule=4096 status=brought_up frames=7153 restored=7153 passes=2 "
                      "root=1 workers=2 turns=4 resumes=2 idle=1 " + " ".join(user)
                      + " heap=64 slab=1 reclaimed=64 ticks=4 guards=2")
            stream = "\n".join(f"FOS_BOOT:{stage} arch={arch} attempt=profile {data} ok"
                               for stage, data in zip(stages, fields, strict=True))
            self.assertEqual(judge(stream)["verdict"], "passed")
            for bad in ("calls=4 closed=1", "calls=6 dup=1 closed=2", "calls=8 dup=0 replace=1 closed=2",
                        "calls=8 dup=1 replace=0 closed=2", "calls=8 dup=1 replace=1 closed=1"):
                self.assertEqual(judge(stream.replace("calls=8 dup=1 replace=1 closed=2", bad))["verdict"], "failed")
            self.assertEqual(judge(stream.replace("stale=2", "stale=1"))["verdict"], "failed")
            syndrome = "info_err=3" if arch == "x86_64" else "info_dfsc=15"
            for field in ("info_write_fault=1", syndrome, "info_unchanged=1", "protected=4"):
                for damaged in (stream.replace(" " + field, ""), stream.replace(field, field.split("=")[0] + "=0")):
                    result = judge(damaged)
                    self.assertEqual((result["error_code"], result["first_bad_line"]), ("FrameObservationMismatch", 4))
            for field in ("root=1", "workers=2", "turns=4", "resumes=2", "idle=1", *user,
                          "heap=64", "slab=1", "reclaimed=64", "ticks=4", "guards=2"):
                for damaged in (stream.replace(" " + field, ""), stream.replace(field, field[:-1] + "0")):
                    result = judge(damaged)
                    self.assertEqual((result["error_code"], result["first_bad_line"]), ("FrameObservationMismatch", 6))
            for damaged in (stream.replace(" restored=7153", ""), stream.replace("restored=7153", "restored=7152"),
                            stream.replace("7153", "0"), stream.replace("7153", "07153"),
                            stream.replace("7153", "32768"), stream.replace("7153", "64"),
                            stream.replace("passes=2", "passes=1")):
                result = judge(damaged)
                self.assertEqual((result["error_code"], result["first_bad_line"]), ("FrameObservationMismatch", 6))
            for damaged in (
                stream.replace("wx=enforced", "wx=enforced private=CANARY"),
                stream.replace("entropy_sources=2", "entropy_sources=10000"),
                stream.replace("exit_boot_services=1", "exit_boot_services=1 fault=stall_after_loader"),
                stream.replace("status=brought_up", "status=brought_\x1b[31mup"),
                "noise\rFOS_BOOT:loader arch=x86_64 attempt=foreign fail\n" + stream,
            ):
                result = judge(damaged)
                self.assertEqual(result["verdict"], "failed")
                self.assertNotIn("CANARY", json.dumps(result))
            self.assertEqual(lab06.judge_serial(arch, "profile", stream.encode(), timed_out=False,
                                                frame_profile=True, returncode=1)["error_code"],
                             "GuestAbnormalExit")
            self.assertEqual(judge(lab06.make_valid_marker_stream(arch, "profile"))["verdict"], "failed")
            for line, token in enumerate(("exit_boot_services", "transfer_wiped", "guard",
                                          "bp_count" if arch == "x86_64" else "brk_count",
                                          "deferred_while_masked", "status"), 1):
                bad = judge(stream.replace(token + "=", "other="))
                self.assertEqual((bad["first_bad_line"], bad["error_code"]), (line, "FrameObservationMismatch"))
            signed = stream.replace("exit_boot_services=1",
                                    "exit_boot_services=1 bootinfo_validated=1 probe_signature=1 probe_chain=1 probe_journal=1")
            self.assertEqual(judge(signed)["first_bad_line"], 3)
            signed = signed.replace("bootinfo_bytes=0", "bootinfo_bytes=296")
            self.assertEqual(judge(signed)["first_bad_line"], 6)
            mounted = signed.replace("passes=2", "passes=2 elf=1 bootfs=1 file=1")
            self.assertEqual(judge(mounted)["verdict"], "passed")
            for field in (" probe_chain=", " probe_journal="):
                for replacement in ("", field + "0", (field + "1") * 2):
                    self.assertEqual(judge(mounted.replace(field + "1", replacement))["first_bad_line"], 1)
            for count in ("1", "3", "5"):
                self.assertEqual(judge(mounted.replace("protected=4", "protected=" + count))["first_bad_line"], 4)
            for token in ("elf=1", "bootfs=1", "file=1"):
                self.assertEqual(judge(mounted.replace(token, token[:-1] + "0"))["first_bad_line"], 6)
                self.assertEqual(judge(mounted.replace(" " + token, ""))["first_bad_line"], 6)
            self.assertEqual(judge(stream.replace("bootinfo_bytes=0", "bootinfo_bytes=296"))["first_bad_line"], 3)
            for field in ("bootinfo_ro=1", "bootinfo_bytes=0", "stack_mapped=1", "handoff_mapped=1"):
                for damaged in (stream.replace(" " + field, ""), stream.replace(field, field + "1")):
                    rejected = judge(damaged)
                    self.assertEqual((rejected["error_code"], rejected["first_bad_line"]),
                                     ("FrameObservationMismatch", 3))
            for field in ("deferred_while_masked=0", "irqs=0", "irqs=2"):
                key = field.split("=")[0]
                bad = judge(stream.replace(key + "=1", field))
                self.assertEqual((bad["error_code"], bad["first_bad_line"]), ("FrameObservationMismatch", 5))
            if arch == "aarch64":
                self.assertEqual(judge(stream.replace("desc=acpi", "desc=dtb"))["verdict"], "passed")
                self.assertEqual(judge(stream.replace("gic=3", "gic=2"))["first_bad_line"], 2)
                for key in ("vectors_mapped", "gicr", "gicd", "pl011", "hvc", "dfsc"):
                    self.assertEqual(judge(stream.replace(key + "=", "other="))["error_code"],
                                     "FrameObservationMismatch")
            else:
                for field in ("tsc_deadline=0", "invtsc=0", "acpi=1"):
                    self.assertEqual(judge(stream.replace(" " + field, ""))["error_code"], "FrameObservationMismatch")
                self.assertEqual(judge(stream.replace("pf_err=0", "pf_err=01"))["error_code"],
                                 "FrameObservationMismatch")

    def test_fos_2ir_replay_capsule_interior_gap_refuses_complete(self) -> None:
        cap = lab06.build_synthetic_replay_capsule("aarch64", "att-3")
        expected = lab06.ExpectedCapture("aarch64", "att-3", 5, cap["head_sha256"])
        ok = lab06.import_replay_capsule(cap, expected)
        self.assertEqual(ok["verdict"], "complete-replay")
        self.assertTrue(ok["complete_replay"])

        # Remove interior seq 3 -> MUST preserve gap and refuse complete-replay!
        gapped = {**cap, "events": [e for e in list(cap["events"]) if e["seq"] != 3]}
        res = lab06.import_replay_capsule(gapped, expected)
        self.assertEqual(res["verdict"], "lossy-gap-detected")
        self.assertFalse(res["complete_replay"])
        self.assertEqual(res["error_code"], "InteriorEventGap")
        self.assertEqual(res["gaps"], [{"missing_seq": 3, "after_seq": 2, "before_seq": 4}])

        # Extra event past declared total_events -> MUST refuse!
        over = {**cap, "total_events": 4}
        res_over = lab06.import_replay_capsule(over, expected)
        self.assertEqual(res_over["error_code"], "SeqExceedsDeclaredTotal")
        self.assertFalse(res_over["complete_replay"])

        # Bool-as-int schema (True == 1 trap) -> MUST refuse!
        res_bool = lab06.import_replay_capsule({**cap, "schema": True}, expected)
        self.assertEqual(res_bool["error_code"], "UnsupportedCapsuleSchema")

        # Extra unknown arch target in aggregation -> MUST fail closed!
        agg_extra = lab06.aggregate_arch_verdicts(
            {
                "x86_64": {"verdict": "passed"},
                "aarch64": {"verdict": "passed"},
                "riscv64": {"verdict": "passed"},
            }
        )
        self.assertEqual((agg_extra["verdict"], agg_extra["exit_code"]), ("failed", 1))

    def test_capture_identity_order_and_declared_losses(self) -> None:
        for arch in ("aarch64", "x86_64"):
            cap = lab06.build_synthetic_replay_capsule(arch, "original")
            expected = lab06.ExpectedCapture(arch, "original", 5, cap["head_sha256"])
            other = lab06.build_synthetic_replay_capsule(arch, "other")
            events = cap["events"]
            for bad, error in (
                (other, "ForeignCapture"),
                ({**other, "attempt": "original"}, "CapsuleChainCorrupted"),
                ({**cap, "events": [events[1], events[0], *events[2:]]}, "OutOfOrderEventSeq"),
                ({**cap, "total_events": 2**63}, "CaptureLengthMismatch"),
                ({**cap, "events": events[:-1], "total_events": 4,
                  "head_sha256": events[3]["sha256"]}, "CaptureLengthMismatch"),
                ({**cap, "events": [dict(events[0], loss=True), *events[1:]]}, "MalformedEvent"),
            ):
                got = lab06.import_replay_capsule(bad, expected)
                self.assertIs(got["complete_replay"], False)
                self.assertEqual(got["error_code"], error)

            # A correctly chained loss is still a gap in the observations.
            events[2].update(kind="loss", payload="excluded")
            prev = events[1]["sha256"]
            for ev in events[2:]:
                encoded = json.dumps([prev, ev["seq"], ev["kind"], ev["payload"]], separators=(",", ":"))
                ev.update(prev_sha256=prev, sha256=sha256_bytes(encoded.encode()))
                prev = ev["sha256"]
            cap["head_sha256"] = prev
            loss = lab06.import_replay_capsule(cap, lab06.ExpectedCapture(arch, "original", 5, prev))
            self.assertIs(loss["complete_replay"], False)
            self.assertEqual((loss["loss_markers"], loss["chain_broken_at"]), ([3], None))

    def test_fos_qd1_full_native_lane_exits_2_did_not_run(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--lane", "full-native"],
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
        self.assertFalse(summary["qualifies_native_qemu_boot"])
        self.assertEqual(summary["missing_lanes"], ["native_qemu_guest_boot"])
        self.assertEqual(summary["native_boots"]["unrun"], ["x86_64", "aarch64"])
        self.assertEqual(summary["reconciliation"], dict(ok=True, expected=23, passed=23,
                                                        failed=0, unrun=0, errors=[]))
        with Path(summary["events_path"]).open("rb") as fh:
            rows = [decode(line) for line in fh]
        run, tree = summary["run"], summary["tree"]
        self.assertTrue(reconcile_events(rows, run, tree)["ok"])
        for bad in ([], rows[:-1], rows + rows[:1], rows[::-1],
                    [dict(rows[0], run="foreign"), *rows[1:]],
                    [dict(rows[0], private="CANARY"), *rows[1:]],
                    [dict(rows[0], observed=dict(rows[0]["observed"], private="CANARY")), *rows[1:]],
                    [dict(rows[0], step=True), *rows[1:]],
                    [dict(rows[0], subject_sha256="0"*64), *rows[1:]]):
            self.assertFalse(reconcile_events(bad, run, tree)["ok"])
        for i, row in enumerate(rows):
            changed = dict(row["observed"], verdict="passed" if row["observed"]["exit"] else "failed")
            mutated = rows[:i] + [dict(row, observed=changed, expected=changed)] + rows[i+1:]
            self.assertFalse(reconcile_events(mutated, run, tree)["ok"], row["case"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.06 G0 readiness harness (fos-qd1).")
    parser.add_argument("--unit", action="store_true", help="Run focused unittest suite")
    parser.add_argument(
        "--lane",
        choices=("readiness-fixtures", "qemu-smoke", "full-native"),
        default="readiness-fixtures",
        help="Run fixtures, add QEMU EDK2 probes, or boot both supplied ESP images",
    )
    for arch in ("x86_64", "aarch64"):
        parser.add_argument("--" + arch, nargs=2, metavar=("IMAGE", "ATTEMPT"),
                            help=f"Read-only {arch} raw ESP image and expected boot attempt")
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events path")
    parser.add_argument("--stall-x86_64", nargs=2, metavar=("IMAGE", "ATTEMPT"),
                        help="Separate lab-stall EFI image that must hang after the loader marker")
    args, rest = parser.parse_known_args(argv)
    guests = {"x86_64": args.x86_64, "aarch64": args.aarch64, "stall": args.stall_x86_64}
    if any(guests.values()) and (args.unit or args.lane != "full-native"):
        parser.error("guest images require --lane full-native")
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab06UnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if "-v" in rest else 1)
        return 0 if runner.run(suite).wasSuccessful() else 1
    if rest:
        parser.error("unexpected arguments")
    try:
        return run_e2e(args.events, args.lane, guests)
    except (OSError, subprocess.SubprocessError):
        print(json.dumps(dict(status="did-not-run", lane=args.lane, qualifies_native_qemu_boot=False,
                              reason="runner, source tree or fresh output unavailable")))
        return 2
    except (Invalid, Unavailable):
        print(json.dumps(dict(status="failed", lane=args.lane, qualifies_native_qemu_boot=False,
                              reason="unreadable case record")))
        return 1


if __name__ == "__main__":
    sys.exit(main())
