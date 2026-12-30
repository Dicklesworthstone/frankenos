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
import io
import json
import math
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
        except subprocess.TimeoutExpired as exc:
            needle = canary.encode()
            for blob in (exc.stdout, exc.stderr):
                if isinstance(blob, bytes) and needle in blob:
                    leaked = True
                elif isinstance(blob, str) and canary in blob:
                    leaked = True
            observed["exit"] = None
            divergence = "canary in child output" if leaked else f"timed out after {exc.timeout}s"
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


# What a boot that ran its kernel threads prints, for each number of processors: the workers, what they
# did in eight rounds, and every processor's part. Written by hand, so that it checks the judge's sums.
THREADS_GOOD = {
    1: "listed=1 cpus=1 online=0x1 workers=2 rounds=8 seed=1 done=16/16 count=16 moved=0 timed=0 "
       "objects=3 calls=128 first=none regions=3/3 sliced=7 late=0 dirty=0 unpaid=0 helped=0 "
       "lives=16/16 left=0 reached=0 dispatched=9 worked=34 "
       "cleaned=24 domains=0 nodes=0 spare=50 ok",
    4: "listed=4 cpus=4 online=0xf workers=8 rounds=8 seed=1 done=64/64 count=64 moved=7 timed=9 "
       "objects=6 calls=530 first=none regions=3/3 sliced=5 late=0 dirty=0 unpaid=0 helped=6 "
       "lives=64/64 left=0 reached=5,1,30,34 dispatched=20,18,1,15 worked=70,40,1,30 cleaned=9,3,0,8 domains=0,0,0,0 nodes=0,0,0,0 spare=40 ok",
    8: "listed=8 cpus=8 online=0xff workers=12 rounds=8 seed=1 done=96/96 count=96 moved=11 timed=20 "
       "objects=8 calls=800 first=none regions=3/3 sliced=2 late=0 dirty=0 unpaid=0 helped=1 "
       "lives=96/96 left=0 reached=5,1,30,34,20,20,20,20 "
       "dispatched=20,18,1,15,9,9,9,9 worked=60,50,1,25,20,20,20,20 cleaned=5,0,0,0,0,1,0,0 "
       "domains=0,0,0,0,4,4,4,4 nodes=0,0,0,0,4,4,4,4 spare=25 ok",
    12: "listed=12 cpus=12 online=0xfff workers=16 rounds=8 seed=1 done=128/128 count=128 moved=15 timed=30 "
        "objects=10 calls=1000 first=none regions=3/3 sliced=2 late=0 dirty=0 unpaid=0 helped=4 "
        "lives=128/128 left=0 reached=5,1,30,34,20,20,20,20,20,20,20,20 dispatched=20,18,1,15,9,9,9,9,9,9,9,9 "
        "worked=60,30,1,25,20,20,20,20,20,20,20,20 cleaned=3,4,0,0,0,0,0,0,0,0,0,0 "
        "domains=0,0,0,0,0,0,6,6,6,6,6,6 nodes=0,0,0,0,0,0,6,6,6,6,6,6 spare=9 ok",
}


def threads_good(arch: str, cpus: int, attempt: str = "one") -> str:
    return f"FOS_SCHED:threads arch={arch} attempt={attempt} {THREADS_GOOD[cpus]}"


# The same for the programs that they run, with seed 1 and two rounds.
PROGRAMS_GOOD = {
    1: "cpus=1 workers=2 families=1 rounds=2 seed=1 steps=101 digest=0xf7e18b61dcd687cd together=0 turns=14 "
       "first=none tables=0 memory=0 left=0 refused=0 missing=0 spare=40 runs=16 ok",
    4: "cpus=4 workers=8 families=4 rounds=2 seed=1 steps=272 digest=0x8c43768c06efcc17 together=300 turns=64 "
       "first=none tables=0 memory=0 left=0 refused=0 missing=0 spare=30 runs=16 ok",
    8: "cpus=8 workers=12 families=4 rounds=2 seed=1 steps=368 digest=0x749305dff67388b3 together=571 turns=162 "
       "first=none tables=0 memory=0 left=0 refused=0 missing=0 spare=20 runs=16 ok",
    12: "cpus=12 workers=16 families=4 rounds=2 seed=1 steps=464 digest=0xbcbb1b03a5a04618 together=873 turns=230 "
        "first=none tables=0 memory=0 left=0 refused=0 missing=0 spare=9 runs=16 ok",
}


def programs_good(arch: str, cpus: int, attempt: str = "one") -> str:
    return f"FOS_VM:programs arch={arch} attempt={attempt} {PROGRAMS_GOOD[cpus]}"


class Lab06UnitTests(unittest.TestCase):
    def test_frm03_bounds_the_loader_stack_from_its_entry_point(self) -> None:
        import struct

        import frame_evidence as frame

        def pe(words: list[int], machine: int = 0xAA64) -> bytes:
            """One executable section at RVA 0x1000 holding `words`; the entry is its first word."""
            text = b"".join(struct.pack("<I", w) for w in words)
            head = bytearray(0x200)
            head[:2], head[0x40:0x44] = b"MZ", b"PE\0\0"
            struct.pack_into("<I", head, 0x3C, 0x40)
            struct.pack_into("<HH", head, 0x44, machine, 1)
            struct.pack_into("<H", head, 0x54, 0xF0)
            struct.pack_into("<HxxxxxxxxxxxxxxI", head, 0x58, 0x20B, 0x1000)
            struct.pack_into("<8sIIII", head, 0x148, b".text", len(text), 0x1000, len(text), 0x200)
            struct.pack_into("<I", head, 0x148 + 36, 0x60000020)
            return bytes(head) + text

        def bl(at: int, to: int) -> int:
            return 0x94000000 | ((to - at) & 0x3FFFFFF)

        push_pair, push_lr, ret = 0xA9BF7BFD, 0xF81F0FFE, 0xD65F03C0  # STP X29, X30 / STR X30, [SP, #-16]!

        def program(frame_words: list[int], tail: int = ret) -> list[int]:
            """entry (16 bytes) calls `big` and `small`; `big` is `frame_words`, then a __chkstk
            stub; `small` pushes 16, subtracts 64 and makes one indirect call."""
            big = 4
            chkstk = big + len(frame_words) + 1
            small = chkstk + 1
            words = [push_pair, bl(1, big), bl(2, small), ret]
            words += [w if w != "chkstk" else bl(big + i, chkstk) for i, w in enumerate(frame_words)]
            words += [tail, ret, push_lr, 0xD10103FF, 0xD63F0100, ret]  # SUB SP, SP, #64; BLR X8
            return words

        def probe(units: int) -> list:  # MOVZ X15, #units; BL __chkstk; SUB SP, SP, X15, UXTX #4
            return [0xD280000F | (units << 5), "chkstk", 0xCB2F73FF]

        self.assertEqual(frame.stack_depth(pe(program(probe(0x80)))), (16 + 0x800, [(0x1000, 16), (0x1010, 0x800)]))
        # The small branch wins once the probed frame is smaller than its 80 bytes.
        self.assertEqual(frame.stack_depth(pe(program(probe(1))))[0], 16 + 80)
        # A 96 KiB frame below the entry exceeds the budget; one 16 bytes smaller does not.
        big = pe(program([0xD14063FF]))  # SUB SP, SP, #0x18, LSL #12
        self.assertEqual(frame.stack_depth(big)[0], 16 + 96 * 1024)
        self.assertGreater(frame.stack_depth(big)[0], frame.STACK_BUDGET)
        fits = pe(program(probe(96 * 64 - 1)))
        self.assertEqual(frame.stack_depth(fits)[0], frame.STACK_BUDGET)
        # A tail call (B into another function) counts as a call, and ends the prologue: the
        # 96 KiB subtracted after it is not counted.
        self.assertEqual(frame.stack_depth(pe(program([push_lr, 0x14000004, 0xD14063FF])))[0], 16 + 16 + 80)
        # The entry calls a function of one frame that ends at word 6. A function that only a pointer
        # reaches may stand behind it: that one is no part of it, whatever it calls.
        deep = [0xD14063FF, ret]  # SUB SP, SP, #0x18, LSL #12

        def behind(second: int, *words: int) -> int:
            return frame.stack_depth(pe([push_pair, bl(1, 4), ret, 0, push_lr, second, ret, *words]))[0]

        nop, cbz, br = 0xD503201F, 0xB4000048, 0xD61F0100  # CBZ X8, two words on; BR X8
        self.assertEqual(behind(nop, bl(7, 4), ret), 16 + 16)
        self.assertEqual(behind(nop, bl(7, 9), ret, *deep), 16 + 16)
        # It is part of it if a branch leads there, or if a BR, whose targets the code does not show, may.
        self.assertEqual(behind(cbz, bl(7, 9), ret, *deep), 16 + 16 + 96 * 1024)
        self.assertEqual(behind(br, bl(7, 9), ret, *deep), 16 + 16 + 96 * 1024)
        adr, to_x9, push_64, pop_64 = 0x1000000A, 0x9100013F, 0xD10103FF, 0x910103FF  # ADR X10, .; MOV SP, X9

        def body(*words: int) -> int:
            """The entry calls a function that pushes 16 and goes on with `words`, from word 5."""
            return frame.stack_depth(pe([push_pair, bl(1, 4), ret, 0, push_lr, *words, ret]))[0] - 16

        # What is pushed after a call counts too, and what one way pops is still pushed on the other one.
        self.assertEqual(body(bl(5, 7), push_64), 16 + 64)
        self.assertEqual(body(push_64, 0xB4000068, pop_64, ret, push_64), 16 + 64 + 64)  # CBZ X8, three words on
        # Each load or store that writes SP back moves it, up or down, before the access or after it.
        for word, moved in (
            (0xF84107FE, -16), (0xF80107FE, -16),  # LDR and STR X30, [SP], #16
            (0x3CC107E0, -16), (0x3C8107E0, -16),  # LDR and STR Q0, [SP], #16
            (0xA8C17BFD, -16), (0xA8817BFD, -16),  # LDP and STP X29, X30, [SP], #16
            (0xF81F07FE, 16), (0xF85F07FE, 16),  # STR and LDR X30, [SP], #-16
            (0xF81F0FFE, 16), (0xF85F0FFE, 16), (0x3C9F0FE0, 16),  # STR and LDR X30, STR Q0, [SP, #-16]!
            (0xA9BF7BFD, 16), (0xADBF07E0, 32), (0xA8BF7BFD, 16),  # STP X29, X30 and Q0, Q1 before, STP after
            (0xF94003FE, 0), (0xA9407BFD, 0),  # LDR X30, [SP] and LDP X29, X30, [SP] leave it
        ):
            with self.subTest(word=hex(word)):
                self.assertEqual(body(word, push_64), 16 + moved + 64)
        # Nothing goes on behind an ERET, so what a pointer reaches there is a function of its own.
        eret = 0xD69F03E0
        self.assertEqual(frame.stack_depth(pe([push_pair, bl(1, 4), ret, 0, push_lr, eret, push_64, ret]))[0] - 16, 16)
        # Behind a BR without an ADR each place that no branch leads to starts with nothing pushed.
        self.assertEqual(body(br, push_64, br, push_64), 64)
        self.assertEqual(body(br, push_64, ret, push_64), 64)
        self.assertEqual(body(push_64, cbz, br, push_64), 16 + 64 + 64)
        self.assertEqual(body(push_64, 0x14000002, br, push_64), 16 + 64 + 64)  # B two words on
        self.assertEqual(body(adr, br, push_64), 16 + 64)
        # Such a place may go to another stack. All other code may not, also behind a call or a jump table.
        self.assertEqual(body(br, to_x9), 16)
        self.assertEqual(body(br, 0xCB2963FF), 16)  # SUB SP, SP, X9
        self.assertEqual(body(br, adr, br, to_x9), 16)
        for words in ((nop, to_x9), (bl(5, 7), to_x9), (adr, br, to_x9), (adr, br, br, to_x9)):
            with self.assertRaisesRegex(ValueError, "register-sized"):
                body(*words)
        # What the bound cannot cover is refused, never undercounted.
        for words, message in (
            (program([push_lr, 0xCB2963FF]), "register-sized"),  # SUB SP, SP, X9
            (program([push_lr, 0x9100013F]), "register-sized"),  # MOV SP, X9
            ([push_pair, bl(1, 0), ret], "recursion"),
        ):
            with self.assertRaisesRegex(ValueError, message):
                frame.stack_depth(pe(words))
        for image in (pe(program([ret]), machine=0x8664), pe(program([ret]))[:0x100], b"MZ" + bytes(62)):
            with self.assertRaises(ValueError):
                frame.stack_depth(image)

    def test_frm02_bounds_the_loader_stack_from_its_entry_point(self) -> None:
        import struct

        import frame_evidence as frame

        def pe(text: bytes, machine: int = 0x8664) -> bytes:
            """One executable section at RVA 0x1000 holding `text`; the entry is its first byte."""
            head = bytearray(0x200)
            head[:2], head[0x40:0x44] = b"MZ", b"PE\0\0"
            struct.pack_into("<I", head, 0x3C, 0x40)
            struct.pack_into("<HH", head, 0x44, machine, 1)
            struct.pack_into("<H", head, 0x54, 0xF0)
            struct.pack_into("<HxxxxxxxxxxxxxxI", head, 0x58, 0x20B, 0x1000)
            struct.pack_into("<8sIIII", head, 0x148, b".text", len(text), 0x1000, len(text), 0x200)
            struct.pack_into("<I", head, 0x148 + 36, 0x60000020)
            return bytes(head) + text

        def link(*funcs: tuple[str, list]) -> bytes:
            """The functions in order from RVA 0x1000, each followed by INT3 up to the next 16
            bytes unless it ends in None (it then runs on into the next). An item is bytes, or
            (opcode, name) for a branch with a 32-bit displacement to that function."""
            def size(items: list) -> int:
                return sum(len(i) if isinstance(i, bytes) else len(i[0]) + 4 for i in items if i is not None)
            addr, end, at = {}, {}, 0x1000
            for name, items in funcs:
                addr[name] = at
                at = end[name] = at + (size(items) if items[-1] is None else (size(items) // 16 + 1) * 16)
            text = bytearray()
            for name, items in funcs:
                for item in items:
                    if isinstance(item, bytes):
                        text += item
                    elif item is not None:
                        text += item[0] + struct.pack("<i", addr[item[1]] - (0x1000 + len(text) + len(item[0]) + 4))
                text += b"\xCC" * (end[name] - 0x1000 - len(text))
            return pe(bytes(text))

        call, jmp, jne = b"\xE8", b"\xE9", b"\x0F\x85"
        push_rbp, push_rbx, pop_rbx, pop_rbp, ret = b"\x55", b"\x53", b"\x5B", b"\x5D", b"\xC3"

        def sub_rsp(n: int) -> bytes:
            return b"\x48\x81\xEC" + struct.pack("<i", n)

        def probe(n: int) -> list:  # MOV EAX, n; CALL __chkstk; SUB RSP, RAX
            return [b"\xB8" + struct.pack("<I", n), (call, "chkstk"), b"\x48\x29\xC4"]

        def program(big: list) -> bytes:
            """entry (16 bytes) calls `big` and `small`; `big` is the items, then RET; `small`
            pushes 8, subtracts 64 and calls through RAX: 80 bytes."""
            return link(
                ("entry", [push_rbp, (call, "big"), (call, "small"), pop_rbp, ret]),
                ("big", [*big, ret]),
                ("chkstk", [ret]),
                ("small", [push_rbx, b"\x48\x83\xEC\x40", b"\xFF\xD0", b"\x48\x83\xC4\x40", pop_rbx, ret]),
            )

        self.assertEqual(frame.stack_depth_x86(program(probe(0x800))), (16 + 8 + 0x800, [(0x1000, 16), (0x1010, 8 + 0x800)]))
        # The small branch wins once the probed frame is smaller than its 80 bytes.
        self.assertEqual(frame.stack_depth_x86(program(probe(16))), (16 + 80, [(0x1000, 16), (0x1030, 80)]))
        # A 96 KiB frame below the entry exceeds the budget; one 24 bytes smaller fits it exactly.
        self.assertEqual(frame.stack_depth_x86(program([sub_rsp(96 * 1024)]))[0], 24 + 96 * 1024)
        self.assertEqual(frame.stack_depth_x86(program(probe(frame.STACK_BUDGET - 24)))[0], frame.STACK_BUDGET)
        # Realigning RSP may cost align - 8 more; RSP restored from RBP comes back to where RBP was set.
        realign = [push_rbp, b"\x48\x89\xE5", b"\x48\x81\xE4\x00\xF0\xFF\xFF", sub_rsp(0x40), b"\x48\x89\xEC", pop_rbp]
        self.assertEqual(frame.stack_depth_x86(program(realign))[0], 16 + 16 + 0xFF8 + 0x40)
        # Code after a RET is reached by a branch from the body, so it starts from the deepest
        # point; a prologue after an early return still counts.
        after_ret = [push_rbx, b"\x75\x02", pop_rbx, ret, sub_rsp(0x100), pop_rbx]
        self.assertEqual(frame.stack_depth_x86(program(after_ret))[0], 16 + 16 + 0x100)
        shrink_wrapped = [b"\x48\x85\xC9", b"\x75\x01", ret, push_rbx, sub_rsp(0x300), pop_rbx]
        self.assertEqual(frame.stack_depth_x86(program(shrink_wrapped))[0], 16 + 16 + 0x300)
        # A tail call, plain or conditional, counts as a call.
        for tail in ([push_rbx, pop_rbx, (jmp, "small")], [push_rbx, (jne, "small"), pop_rbx]):
            self.assertEqual(frame.stack_depth_x86(program(tail)), (16 + 16 + 80, [(0x1000, 16), (0x1010, 16), (0x1030, 80)]))
        # Code that runs on into the next function calls it.
        through = link(
            ("entry", [push_rbp, (call, "a"), (call, "b"), pop_rbp, ret]),
            ("a", [push_rbx, None]),
            ("b", [sub_rsp(0x50), ret]),
        )
        self.assertEqual(frame.stack_depth_x86(through)[0], 16 + 16 + 8 + 0x50)
        # A function whose length is a multiple of 16 bytes ending in UD2 leaves zero INT3
        # padding before an adjacent unreached function (e.g., panic_fmt followed by
        # panic_bounds_check calling panic_fmt); scanning stops at UD2 when no interior
        # branch or indirect jump reaches past it, while a real branch or indirect jump
        # past the terminator is still scanned and catches recursion.
        ud2 = b"\x0F\x0B"
        zero_pad_adjacent = link(
            ("entry", [push_rbp, (call, "leaf"), pop_rbp, ret]),
            ("leaf", [push_rbx, pop_rbx, ud2, None]),
            ("unreached", [push_rbx, (call, "leaf"), ud2]),
        )
        self.assertEqual(frame.stack_depth_x86(zero_pad_adjacent), (16 + 16, [(0x1000, 16), (0x1010, 16)]))
        branch_past_ud2 = link(
            ("entry", [push_rbp, (call, "loop"), pop_rbp, ret]),
            ("loop", [b"\x75\x02", ud2, (call, "loop"), ret]),
        )
        indirect_past_ret = link(
            ("entry", [push_rbp, (call, "ind"), pop_rbp, ret]),
            ("ind", [b"\xFF\xE0", ret, None]),
            ("table_target", [(call, "ind"), ret]),
        )
        # What the bound cannot cover is refused, never undercounted.
        for image, message in (
            (program([push_rbx, b"\x48\x29\xCC"]), "unbounded"),  # SUB RSP, RCX
            (program([push_rbx, b"\x48\x89\xCC"]), "unbounded"),  # MOV RSP, RCX
            (program([b"\xB8\x00\x10\x00\x00", b"\x48\x29\xC4"]), "unbounded"),  # SUB RSP, RAX, no probe
            (program([b"\x83\xEC\x10"]), "unbounded"),  # SUB ESP, 16
            (program([b"\x48\x8D\x65\x08"]), "unbounded"),  # LEA RSP, [RBP + 8] with no frame pointer
            (program([b"\xC5\xF8\x77"]), "unknown opcode"),  # VZEROUPPER (VEX)
            (link(("entry", [push_rbp, (call, "entry"), pop_rbp, ret])), "recursion"),
            (branch_past_ud2, "recursion"),
            (indirect_past_ret, "recursion"),
            (pe(b"\xE8\x00\x00\x10\x00\xC3"), "outside the image's code"),
            (pe(b"\xE8\xFD\xFF\xFF\xFF\xC3"), "runs into"),  # a call into its own middle
            (pe(b"\x48\x81\xEC\x00"), "cut short"),
        ):
            with self.assertRaisesRegex(ValueError, message, msg=image[0x200:].hex()):
                frame.stack_depth_x86(image)
        for image in (pe(b"\xC3", machine=0xAA64), pe(b"\xC3")[:0x100], b"MZ" + bytes(62)):
            with self.assertRaises(ValueError):
                frame.stack_depth_x86(image)
        # Lengths where the encoding decides them.
        for code, length in (
            (b"\x48\x8B\x04\x25" + bytes(4), 8),  # MOV RAX, [disp32]: SIB without a base
            (b"\x48\x8D\x05" + bytes(4), 7),  # LEA RAX, [RIP + disp32]
            (b"\x44\x8B\x44\x24\x08", 5),  # MOV R8D, [RSP + 8]
            (b"\x48\xB8" + bytes(8), 10),  # MOVABS RAX, imm64
            (b"\x66\x81\xC1\x34\x12", 5),  # ADD CX, imm16
            (b"\xF7\xC1" + bytes(4), 6),  # TEST ECX, imm32
            (b"\xF7\xD1", 2),  # NOT ECX
            (b"\x66\x0F\x3A\x0F\xC1\x08", 6),  # PALIGNR XMM0, XMM1, 8
            (b"\xC8\x10\x00\x00", 4),  # ENTER 16, 0
            (b"\x0F\x01\xCA", 3),  # CLAC
            (b"\xA1" + bytes(8), 9),  # MOV EAX, [moffs64]
            (b"\x0F\x84" + bytes(4), 6),  # JE rel32
        ):
            self.assertEqual(frame._x86_decode(code, 0).length, length, code.hex())

    def test_a_threads_stack_holds_its_deepest_call_and_an_interrupt(self) -> None:
        from unittest import mock

        import frame_evidence as frame

        boot, base, data = "8fos_boot7threads", 0x140000000, 0x20000

        def threads(isa: str, table: tuple = (), unnamed: tuple = (), labels: tuple = (), **changed) -> tuple[bytes, dict]:
            """An image with the ways of a kernel thread, and its public names. An item of a function is
            ("frame", bytes), ("call", name), ("take", name) for the address of a function or of the table,
            "pointer" for a call through a register, or bytes. "name+8" is a place in a function. `changed`
            replaces functions or adds some, with a public name as (name, items). `labels` names places."""
            arm = isa == "aarch64"
            hw = "17fos_frame_aarch642hw7threads" if arm else "16fos_frame_x86_642hw7threads"
            hook = f"_RNvXs4_Nt{boot}INtB5_6KernelE5Hooks"
            ret = b"\xC0\x03\x5F\xD6" if arm else b"\xC3"
            code = {
                "entry": ("efi_main", [ret]),
                "begin": (f"fos_{isa}_thread_main", [("frame", 48), "pointer", ret]),
                "arrived": (hook + "7arrivedB7_", [("frame", 16), ret]),
                "ended": (hook + "5endedB7_", [("frame", 32), ret]),
                "main": (hook + "4mainB7_", [("frame", 400), ("call", "page"), ("call", "wide"), ("call", "work"), ret]),
                "work": (None, [("frame", 1008), ("call", "switch_to"), ("call", "hold"), ("call", "stop"), ret]),
                "page": (f"_RINvNt{boot}4pageNCNvE", [("frame", 4000), ret]),
                "wide": (f"_RNvNt{boot}4wide", [("frame", 16384), ret]),
                "switch_to": (f"_RNvNtNt{hw}9switch_to", [("frame", 96), ("call", "switch"), "pointer", ret]),
                "switch": (f"fos_{isa}_thread_switch", [("frame", 208), ret]),
                "hold": (f"_RNvNtNt{hw}4keep", [("frame", 24), ("take", "between"), ("call", "keep"), ret]),
                "keep": (f"fos_{isa}_keep", [("frame", 96), "pointer", ret]),
                "between": (None, [("frame", 40), "pointer", ret]),
                "slept": (f"_RNSNvYNCNvMsb_Nt{boot}INtB7_6KernelE5sleep0INtNt4core3ops9call_once", [("call", "sleep"), ret]),
                "sleep": (f"_RNCNvMsb_Nt{boot}INtB7_6KernelE5sleep0B9_", [("frame", 304), ("call", "act"), ret]),
                "act": ("_RINvMs_Nt17fos_nucleus_sched7threadsNtB5_13KernelThreads3act", [("frame", 3008), ("call", "pick"), ret]),
                "pick": (None, [("frame", 496), ret]),
                "look": (hook + "4lookB7_", [("frame", 208), ("call", "act"), ret]),
                "stop": (f"_RNvNtNt{hw}4stop", [("frame", 112), ("call", "write"), ret]),
                "write": ("_RNvNtNt4core3fmt5write", [("frame", 9008), ret]),
            }
            if arm:
                code |= {
                    "vectors": ("fos_aarch64_entry_text", [ret + bytes(124)]),
                    "vector": (None, [("frame", 720), b"\xC0\x03\x1F\xD6"]),  # BR X30
                    "gone_on": ("fos_aarch64_irq_spx", [("call", "handler"), ret]),
                    "handler": ("fos_aarch64_irq_handler", [("frame", 16), "pointer", ret]),
                }
            else:
                code |= {
                    "stub": ("fos_x86_turn_kept", [b"\x50\x51\x52\x56\x57\x41\x50\x41\x51\x41\x52", ("call", "handler"), ret]),
                    "handler": (f"_RNvNtNt{hw}22fos_x86_look_handler", [("frame", 40), "pointer", ret]),
                    "user": ("fos_x86_user_enter", [("frame", 64), ret]),
                }
            for name, items in changed.items():
                public, items = items if isinstance(items, tuple) else (code[name][0] if name in code else None, items)
                code[name] = (public, [*items, ret])

            def size(item) -> int:
                if isinstance(item, bytes):
                    return len(item)
                kind = item if isinstance(item, str) else item[0]
                return {"frame": 8, "call": 4, "take": 8, "stale": 12, "pointer": 4}[kind] if arm else {"frame": 7, "call": 5, "take": 7, "pointer": 2}[kind]

            def place(name: str) -> int:
                return at[name.partition("+")[0]] + int(name.partition("+")[2] or 0)

            at, rva = {"table": data}, 0x1000
            for name, (_, items) in code.items():
                at[name] = rva
                rva += (sum(map(size, items)) // 16 + 1) * 16 if name != "vectors" else 128
            text = bytearray()
            for name, (_, items) in code.items():
                text += (bytes(1) if arm else b"\xCC") * (at[name] - 0x1000 - len(text))
                for item in items:
                    pc = 0x1000 + len(text)
                    if isinstance(item, bytes):
                        text += item
                    elif item == "pointer":
                        text += b"\x00\x00\x3F\xD6" if arm else b"\xFF\xD0"  # BLR X0; CALL RAX
                    elif item[0] == "frame" and arm:  # SUB SP, SP, #imm, LSL #12, then without the shift
                        text += struct.pack("<II", 0xD14003FF | (item[1] >> 12) << 10, 0xD10003FF | (item[1] & 0xFFF) << 10)
                    elif item[0] == "frame":
                        text += b"\x48\x81\xEC" + struct.pack("<i", item[1])
                    elif item[0] == "call":
                        to = at[item[1]]
                        text += struct.pack("<I", 0x94000000 | (to - pc) // 4 & 0x3FFFFFF) if arm else b"\xE8" + struct.pack("<i", to - pc - 5)
                    elif arm:  # ADRP X8; ADD X0, X8, #imm. X8 is another value by then if the item is "stale".
                        pages = (place(item[1]) >> 12) - (pc >> 12)
                        text += struct.pack("<I", 0x90000008 | (pages & 3) << 29 | (pages >> 2 & 0x7FFFF) << 5)
                        text += struct.pack("<I", 0xAA0103E8) if item[0] == "stale" else b""  # MOV X8, X1
                        text += struct.pack("<I", 0x91000100 | (place(item[1]) & 0xFFF) << 10)
                    else:  # LEA RAX, [RIP + d]
                        text += b"\x48\x8D\x05" + struct.pack("<i", place(item[1]) - pc - 7)

            # The table at `data`, the identifier of the PDB, and the places of the pointers.
            words = b"".join(struct.pack("<Q", word if isinstance(word, int) else base + place(word)) for word in table).ljust(256, b"\0")
            view = b"RSDS" + b"i" * 16 + struct.pack("<I", 1) + b"fos_boot.pdb\0"
            debug = struct.pack("<12xIIII", 2, len(view), data + 512, 0x200 + len(text) + 512)
            rdata = (words.ljust(256, b"\0") + debug).ljust(512, b"\0") + view.ljust(64, b"\0")
            entries = [0xA000 | 8 * n for n, word in enumerate(table) if not isinstance(word, int)]
            reloc = struct.pack(f"<II{len(entries)}H", data, 8 + 2 * len(entries), *entries)
            head = bytearray(0x200)
            head[:2], head[0x40:0x44] = b"MZ", b"PE\0\0"
            struct.pack_into("<I", head, 0x3C, 0x40)
            struct.pack_into("<HH", head, 0x44, 0xAA64 if arm else 0x8664, 3)
            struct.pack_into("<H", head, 0x54, 0xF0)
            struct.pack_into("<HxxxxxxxxxxxxxxI", head, 0x58, 0x20B, 0x1000)
            struct.pack_into("<Q", head, 0x70, base)
            struct.pack_into("<IIII", head, 0x40 + 136 + 8 * 5, data + 0x1000, len(reloc), data + 256, len(debug))
            raw = 0x200
            for n, (name, part, where, flags) in enumerate([(b".text", text, 0x1000, 0x60000020), (b".rdata", rdata, data, 0x40000040),
                                                            (b".reloc", reloc, data + 0x1000, 0x42000040)]):
                struct.pack_into("<8sIIII12xI", head, 0x148 + 40 * n, name, len(part), where, len(part), raw, flags)
                raw += len(part)
            public = {at[key]: [name] for key, (name, _) in code.items() if name and key not in unnamed}
            return bytes(head + text) + rdata + reloc, public | {place(where): [name] for where, name in labels}

        def pdb(names: dict, stamp: bytes = b"i" * 16, age: int = 1) -> bytes:
            """What `pdb_names` reads of a PDB, with blocks of 512 bytes."""
            symbols = b""
            for rva, some in names.items():
                for name in some:
                    body = struct.pack("<HIIH", 0x110E, 2, rva - 0x1000, 1) + name.encode() + b"\0"
                    body += bytes(-(len(body) + 2) % 4)
                    symbols += struct.pack("<H", len(body)) + body
            streams = [b"", struct.pack("<III", 20000404, 7, age) + stamp, b"", struct.pack("<iII8xH42x", -1, 0, age, 4), symbols]
            blocks, lists = [b"", b"", b""], []
            for stream in streams:
                parts = [stream[k:k + 512] for k in range(0, len(stream), 512)]
                lists += range(len(blocks), len(blocks) + len(parts))
                blocks += parts
            table = struct.pack(f"<{1 + len(streams) + len(lists)}I", len(streams), *map(len, streams), *lists)
            where = len(blocks)
            blocks += [table[k:k + 512] for k in range(0, len(table), 512)]
            blocks[2] = struct.pack(f"<{len(blocks) - where}I", *range(where, len(blocks)))
            blocks[0] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" + struct.pack("<6I", 512, 1, len(blocks), len(table), 0, 2)
            return b"".join(block.ljust(512, b"\0") for block in blocks)

        for isa, call in (("x86", 8), ("aarch64", 0)):  # what a call pushes
            with self.subTest(isa=isa):
                def need(*args, **kwargs) -> dict:
                    return frame.thread_stack(*threads(isa, *args, **kwargs))

                def over(problem: str, *args, **kwargs) -> None:
                    record, found = frame.thread_stack_record(*threads(isa, *args, **kwargs))
                    self.assertIsNotNone(found)
                    self.assertRegex(found, problem)
                    self.assertEqual(record["thread_stack_budget"], 16384)

                # Begin, main, work, the way into `keep`, and what this calls: a function that calls a closure
                # through its table. With interrupts off the scheduler comes on top, and so it does in an interrupt.
                on = 48 + 400 + 1008 + 24 + 96 + 40 + 0 + 304 + 8 * call
                act = 3008 + 496 + 2 * call
                interrupt = (120 + 40 if isa == "x86" else 720 + 0 + 16) + 208 + 2 * call + act
                good = need()
                self.assertEqual({key: good[key] for key in ("need", "on", "off", "interrupt", "pointer")},
                                 {"need": on + interrupt, "on": on, "off": on + act, "interrupt": interrupt, "pointer": 0})
                self.assertEqual([size for _, size in good["chains"]["on"]][:3], [48 + call, 400 + call, 1008 + call])
                record, problem = frame.thread_stack_record(*threads(isa))
                self.assertIsNone(problem)
                self.assertEqual(record["thread_stack_need"], on + interrupt)
                self.assertIn("KernelThreads", " ".join(record["thread_stack_chains"]["interrupt"]))

                def added(record: dict) -> dict:
                    return {part: sum(int(one.split(":")[1].split()[0]) for one in chain)
                            for part, chain in record["thread_stack_chains"].items()}

                # Each chain of the record adds up to its figure, but for what the processor pushes itself.
                pushed = 120 if isa == "x86" else 0
                self.assertEqual(added(record), {"on": on, "off": on + act, "interrupt": interrupt - pushed, "pointer": 0})

                rest = [("call", "switch_to"), ("call", "hold"), ("call", "stop")]
                # One frame that is too large. The largest one that fits is accepted.
                most = 1008 + 16384 - on - interrupt
                self.assertEqual(need(work=[("frame", most), *rest])["need"], 16384)
                self.assertIsNone(frame.thread_stack_record(*threads(isa, work=[("frame", most), *rest]))[1])
                over("can need 16392 bytes", work=[("frame", most + 8), *rest])
                # Many small ones in a row.
                chain = {f"deep{n}": [("frame", 400), ("call", f"deep{n + 1}")] for n in range(30)}
                over("can need", work=[("frame", 1008), *rest, ("call", "deep0")], deep30=[], **chain)
                # A way of the interrupt that alone would fit.
                deeper = need(look=[("frame", 208 + 11008), ("call", "act")])
                self.assertEqual((deeper["on"], deeper["off"]), (on, on + act))
                self.assertLess(deeper["interrupt"], 16384)
                over("can need", look=[("frame", 208 + 11008), ("call", "act")])
                # Only with interrupts off.
                rests = ("_RINvMs_Nt17fos_nucleus_sched7threadsNtB5_13KernelThreads4rest", [("frame", 15008)])
                sleep = [("frame", 304), ("call", "act"), ("call", "rests")]
                self.assertEqual({key: need(sleep=sleep, rests=rests)[key] for key in ("on", "interrupt")}, {"on": on, "interrupt": interrupt})
                over(f"can need {on + 15008 + call} bytes", sleep=sleep, rests=rests)
                # A name that is left out or counted in a way of its own is gone.
                for name in ("page", "wide", "stop", "switch_to", "switch", "hold", "keep", "sleep", "main", "look", "arrived", "ended", "begin"):
                    over("no function has the name", unnamed=(name,))
                # On x86_64 the entry of an interrupt calls the handler, which need not have a public name.
                if isa == "x86":
                    self.assertEqual(need(unnamed=("handler",)), good)
                else:
                    over("no function has the name", unnamed=("handler",))
                # A new call through a pointer, to a function and to one in a trait object's table.
                far = {"far": [("frame", 2000), ("call", "farther")], "farther": [("frame", 3008)]}
                # The last two are records of a text and a function, and a trait object in a static that
                # also leads back to itself.
                for table, name in (([], "far"), ([0, 16, 8, "pick", "far"], "table"), (["pick", "far"], "table"),
                                    (["table+96", 4, "pick", "table+96", 3, "far"], "table"),
                                    (["table+96", "table+56", "table", 0, 0, 0, 0, 0, 16, 8, "far"], "table")):
                    sleep = [("frame", 304), ("call", "act"), ("take", name), "pointer"]
                    found = need(table=table, sleep=sleep, **far)
                    self.assertEqual((found["pointer"], found["on"]), (5008 + 2 * call, on + 5008 + 2 * call))
                    over("can need", table=table, sleep=sleep, **(far | {"farther": [("frame", 9008)]}))
                # What lies further on is another table.
                sleep = [("frame", 304), ("call", "act"), ("take", "table"), "pointer"]
                self.assertEqual(need(table=["pick", 0, 0, 0, "far"], sleep=sleep, **far)["pointer"], 496 + call)
                # So is the table of another trait object, if somebody names it and it is one.
                for align, entry, pointed in ((8, [("take", "table+16")], 496 + call), (8, [], 5008 + 2 * call),
                                              (3, [("take", "table+16")], 5008 + 2 * call)):
                    table = ["pick", 4, "pick", 16, align, "far"]
                    self.assertEqual(need(table=table, sleep=sleep, entry=entry, **far)["pointer"], pointed)
                # The boot code installs the hooks even when it runs through a pointer of its
                # own. Only that code names the table. A thread takes a string whose first byte
                # lies 24 bytes before the table. The drop pointer is the first relocation.
                hooks = [0, 0, 0, "drop", 1936, 16, "part", "arrived", "look", "main", "ended"]
                callback = [("frame", 304), ("call", "act"), ("take", "table"), "pointer"]
                bodies = {"drop": [], "part": [("frame", 15008)]}
                for module in ("7threads", "8programs"):
                    launcher = f"_RNvNtNtCs123_8fos_boot{module}5guest3run"
                    installer = (launcher, [("take", "table+24")])
                    with self.subTest(launcher=launcher):
                        found = need(table=hooks, sleep=callback, install=installer, **bodies)
                        self.assertEqual((found["pointer"], found["need"]), (0, on + interrupt))
                        # No boundary without the independent reference, or with invalid
                        # alignment. Taking the table itself always counts every callback.
                        over("can need", table=hooks, sleep=callback, **bodies)
                        over("can need", table=hooks, sleep=callback, install=(launcher, []), **bodies)
                        over("can need", table=hooks[:5] + [3] + hooks[6:], sleep=callback, install=installer, **bodies)
                        over("can need", table=hooks, sleep=[*callback, ("take", "table+24")], install=installer, **bodies)
                        # An expensive pointer in the first record still counts.
                        over("can need", table=["part", *hooks[1:]], sleep=callback, install=installer, **bodies)
                # What is called through a pointer calls through one itself.
                sleep = [("frame", 304), ("call", "act"), ("take", "far"), ("take", "farther"), "pointer"]
                self.assertEqual(need(sleep=sleep, **(far | {"far": [("frame", 2000), "pointer"]}))["pointer"], 5008 + 2 * call)
                # So may the next one, and nothing says in which order. Each counts, with a name or without one, itself
                # or by what it calls. The deepest comes last. That is one that calls on too, but not on its deepest way.
                for size, fits in ((304, True), (2200, False)):
                    row = {"next0": [("frame", size), "pointer"], "next1": ("a_public_name", [("frame", size), "pointer"]),
                           "next2": [("frame", size), "pointer"], "next3": [("frame", size), ("call", "below")],
                           "next4": [("frame", size)], "next5": [("frame", 96), "pointer", ("call", "deep")]}
                    several = [("frame", 304), ("call", "act"), *(("take", name) for name in row)]
                    row |= {"below": [("frame", 104), "pointer"], "deep": [("frame", 3000)]}
                    most = 4 * size + 104 + 96 + 3000 + 7 * call
                    # A worker calls them with interrupts on, and the scheduler with interrupts off and in an interrupt.
                    for ways, more in (({"sleep": [*several, "pointer"]}, {"on": most}),
                                       ({"sleep": several, "pick": [("frame", 496), "pointer"]}, {"off": most, "interrupt": most})):
                        record, found = frame.thread_stack_record(*threads(isa, **ways, **row))
                        expected = {"on": on, "off": on + act, "interrupt": interrupt, "pointer": most}
                        expected |= {part: expected[part] + size for part, size in more.items()}
                        expected["off"] = max(expected["off"], expected["on"])
                        # What stands behind `keep` calls through a pointer itself, and so does the handler, before the look.
                        expected["on"] = max(expected["on"], on - 304 - 2 * call + most)
                        expected["interrupt"] = max(expected["interrupt"], interrupt - 208 - call - act + most)
                        self.assertEqual(record["thread_stack_parts"], expected)
                        self.assertEqual(added(record)["pointer"], most)
                        self.assertEqual(record["thread_stack_need"], max(expected["off"], expected["on"] + expected["interrupt"]))
                        self.assertEqual(found is None, fits)
                # Between `keep` and the closure stands a function that nobody else calls.
                self.assertEqual(need(between=[("frame", 2000), "pointer"])["on"], on + 1960)
                over("no function of its own", hold=[("frame", 24), ("call", "keep")])
                over("no function of its own", work=[("frame", 1008), ("take", "between"), *rest])
                # The scan has to know each function that is found this way.
                scan = "_x86_code" if isa == "x86" else "_arm64_code"
                known = getattr(frame, scan)

                def forgets(efi: bytes, roots=()) -> tuple:
                    found = known(efi, roots)
                    return found[0], {f: size for f, size in found[1].items() if size != 2000 + call}, *found[2:]

                with mock.patch.object(frame, scan, forgets):
                    over("no function at", sleep=sleep, **far)
                if isa == "x86":
                    over("does not call the look", stub=[b"\x50", ("call", "act")])
                    # Without its name the handler is still what the entry calls, and calls the hook itself.
                    # `keep` calls through a pointer too, but has a name of its own.
                    for stub, unnamed in (("act", ("handler",)), ("keep", ()), ("keep", ("handler",)), ("far", ()), ("far", ("handler",))):
                        over("does not call the look", stub=[b"\x50", ("call", stub)], unnamed=unnamed, far=[("call", "handler")])
                else:
                    # A sum that the code never makes, and one that ends within a function, are no addresses of
                    # functions, unless there is a name.
                    for item in (("stale", "far"), ("take", "far+8"), ("take", "far+2")):
                        self.assertEqual(need(sleep=[("frame", 304), ("call", "act"), item, "pointer"], **far)["on"], on)
                    sleep = [("frame", 304), ("call", "act"), ("take", "far+8"), "pointer"]
                    self.assertEqual(need(sleep=sleep, labels=(("far+8", "a_label"),), **far)["pointer"], 3008)
                    sleep = [("frame", 304), ("call", "act"), ("take", "far+2"), "pointer"]
                    self.assertEqual(need(sleep=sleep, labels=(("far+2", "some_bytes"),), **far)["on"], on)
                # The two walks of a page table are three calls deep at the most. A third one is unknown.
                walks = {f"walk{n}": [("frame", 208), ("call", f"walk{n}")] for n in range(3)}
                self.assertEqual(need(work=[("frame", 1008), *rest, ("call", "walk0"), ("call", "walk1")], **walks)["on"],
                                 48 + 400 + 1008 + 3 * 208 + 6 * call)
                over("recursion", work=[("frame", 1008), *rest, *(("call", name) for name in walks)], **walks)
                over("recursion", work=[("frame", 1008), *rest, ("call", "to")], to=[("call", "fro")], fro=[("call", "to")])
                # Text is made by `stop` alone, on whatever way.
                over("formats text", work=[("frame", 1008), *rest, ("call", "write")])
                over("formats text", work=[("frame", 1008), *rest, ("call", "says")], says=[("call", "write")])
                # What is only handed to it, with a name or without one, does not count.
                for name in ("write", "says"):
                    self.assertEqual(need(work=[("frame", 1008), ("take", name), *rest], says=[("call", "write")])["need"], on + interrupt)

                image, names = threads(isa)
                self.assertEqual(frame.pdb_names(image, pdb(names)), names)
                for foreign in (pdb(names, stamp=b"j" * 16), pdb(names, age=2), pdb(names)[:2048], b"", b"not a PDB"):
                    with self.assertRaises(ValueError):
                        frame.pdb_names(image, foreign)

    def test_frame_case_stopped_before_the_firmware_handoff_did_not_run(self) -> None:
        # fos-zzfwd: a deadline in firmware leaves the case unrun; any trace of the guest keeps it a failure.
        # A comment, not a docstring: `unittest -v` prints a docstring between the method's name and its
        # status, and boot-judge then cannot read the result (fos-zmhox).
        from unittest import mock

        import test_frm02_e2e as x86

        chatter = "Tpm2SubmitCommand - Tcg2 - Not Found\r\n"
        handoff = 'BdsDxe: loading Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x4,0x0)\r\n'
        self.assertTrue(x86.unreached(True, "", None))
        self.assertTrue(x86.unreached(True, chatter, b"firmware\r\n"))
        for timed_out, serial, console in ((True, chatter + handoff, None), (True, "FOS_BOOT:loader x\r\n", None),
                                           (True, chatter, b"FOS_CONSOLE:x\n"), (False, chatter, None)):
            self.assertFalse(x86.unreached(timed_out, serial, console))
        with mock.patch.object(lab06, "host_crowding", return_value=1.0), tempfile.TemporaryDirectory() as scratch:
            # Through the harness: a QEMU that stalls in firmware, then one that stalls after the handoff.
            # The deadline leaves a loaded host ample time to start the fake and print.
            for name, printed, pause, stalled in (("firmware", chatter, 30, True), ("handed", chatter + handoff, 30, False),
                                                  ("exited", chatter, 0, False)):
                fake = Path(scratch) / f"qemu-{name}"
                fake.write_text("#!/usr/bin/env python3\nimport sys, time\n"
                                f"sys.stdout.write({printed!r}); sys.stdout.flush(); time.sleep({pause})\n")
                fake.chmod(0o755)
                res = x86.run_qemu_case("aarch64", "virt", str(fake), "fw.fd", Path(scratch) / f"{name}.img",
                                        "max", [], "one", timeout_s=5.0)
                self.assertEqual(res["timed_out"], pause > 0)
                self.assertEqual(res["stop"], "quiet" if pause else None)
                self.assertIs(res["unreached"], stalled)
                if pause:
                    self.assertEqual(x86.case_divergence(res, "aarch64", "one", "pass", ()),
                                     "guest fell silent before shutdown")
            # fos-t9jbc: a loaded host stretches a guest's wall time, not its silences. A guest that keeps
            # printing past the silence limit and exits is judged on its output; the cap still ends a
            # guest that never stops, which is exactly what the old fixed deadline did to this one.
            fake = Path(scratch) / "qemu-slowed"
            fake.write_text("#!/usr/bin/env python3\nimport os, time\n"
                            f"os.write(1, {(chatter + handoff).encode()!r})\n"
                            "for _ in range(8):\n    time.sleep(1); os.write(1, b'FOS_BOOT:loader arch=aarch64\\r\\n')\n")
            fake.chmod(0o755)
            res = x86.run_qemu_case("aarch64", "virt", str(fake), "fw.fd", Path(scratch) / "slowed.img",
                                    "max", [], "one", timeout_s=5.0)
            self.assertEqual((res["timed_out"], res["stop"], res["returncode"], res["unreached"]), (False, None, 0, False))
            self.assertGreater(res["elapsed_ms"], 5000)
            self.assertNotIn(x86.case_divergence(res, "aarch64", "one", "pass", ()),
                             ("guest fell silent before shutdown", "guest shutdown timed out"))
            res = x86.run_qemu_case("aarch64", "virt", str(fake), "fw.fd", Path(scratch) / "capped.img",
                                    "max", [], "one", timeout_s=5.0, cap_s=5.0)
            self.assertEqual((res["timed_out"], res["stop"], res["unreached"]), (True, "cap", False))
            self.assertEqual(x86.case_divergence(res, "aarch64", "one", "pass", ()), "guest shutdown timed out")
            for timeout_s, cap_s in ((5.0, 4.0), (5.0, math.inf), (math.nan, 120.0), (0.0, 120.0)):
                with self.assertRaises(ValueError):
                    x86.run_qemu_case("aarch64", "virt", str(fake), "fw.fd", Path(scratch) / "limits.img",
                                      "max", [], "one", timeout_s=timeout_s, cap_s=cap_s)

            # fos-w6o81 / fos-se9p4: StillDisk serves the image over NBD and holds the guest's
            # own first request after mmu by cause (not by polling timer). Pre-mmu firmware reads
            # pass immediately; a guest that never asks or prints ready before the hold finishes fails.
            fake = Path(scratch) / "qemu-still"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import os, re, socket, struct, sys, time\n"
                "how = [a for a in sys.argv if a.startswith('how=')][0][4:]\n"
                "sock_path = re.search(r'file\\.server\\.path=([^,\\s]+)', ' '.join(sys.argv))[1]\n"
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "s.connect(sock_path)\n"
                "def rx(n):\n"
                "    out = bytearray()\n"
                "    while len(out) < n:\n"
                "        c = s.recv(n - len(out))\n"
                "        assert c, 'unexpected eof'\n"
                "        out.extend(c)\n"
                "    return bytes(out)\n"
                "magic, opt, hflags = struct.unpack('>8s8sH', rx(18))\n"
                "assert (magic, opt) == (b'NBDMAGIC', b'IHAVEOPT'), (magic, opt)\n"
                "if how == 'bad':\n"
                "    s.sendall(struct.pack('>I', 0))\n"
                "    s.close()\n"
                "    sys.exit(0)\n"
                "s.sendall(struct.pack('>I', 3))\n"
                "s.sendall(struct.pack('>8sIIIH', b'IHAVEOPT', 7, 6, 0, 0))\n"
                "while True:\n"
                "    rm, ro, rt, rl = struct.unpack('>QIII', rx(20))\n"
                "    assert rm == 0x0003e889045565a9\n"
                "    if rl:\n"
                "        rx(rl)\n"
                "    if rt == 1:\n"
                "        break\n"
                "def read_blk(handle, off, n):\n"
                "    s.sendall(struct.pack('>IHHQQI', 0x25609513, 0, 0, handle, off, n))\n"
                "    rm, err, rh = struct.unpack('>IIQ', rx(16))\n"
                "    assert (rm, err, rh) == (0x67446698, 0, handle)\n"
                "    return rx(n)\n"
                "def write_blk(handle, off, data):\n"
                "    s.sendall(struct.pack('>IHHQQI', 0x25609513, 1, 1, handle, off, len(data)) + data)\n"
                "    rm, err, rh = struct.unpack('>IIQ', rx(16))\n"
                "    assert (rm, err, rh) == (0x67446698, 0, handle)\n"
                "# Pre-mmu firmware read must not be held.\n"
                "t0 = time.monotonic()\n"
                "assert read_blk(1, 0, 16) == b'FIRMWARE-SECTOR!' \n"
                "assert time.monotonic() - t0 < 0.5\n"
                "if how == 'slow':\n"
                "    # fos-viy14: a busy host takes its time with a large answer.\n"
                "    s.sendall(struct.pack('>IHHQQI', 0x25609513, 0, 0, 8, 2048, 1 << 21))\n"
                "    time.sleep(0.7)\n"
                "    assert struct.unpack('>IIQ', rx(16)) == (0x67446698, 0, 8)\n"
                "    assert rx(1 << 21) == b'7' * (1 << 21)\n"
                "os.write(1, b'FOS_BOOT:mmu x\\r\\n')\n"
                "if how == 'silent':\n"
                "    os.write(1, b'FOS_BOOT:ready x\\r\\n')\n"
                "    s.sendall(struct.pack('>IHHQQI', 0x25609513, 0, 2, 2, 0, 0))\n"
                "    sys.exit(0)\n"
                "if how == 'hasty':\n"
                "    s.sendall(struct.pack('>IHHQQI', 0x25609513, 0, 0, 3, 512, 16))\n"
                "    os.write(1, b'FOS_BOOT:ready x\\r\\n')\n"
                "    sys.exit(0)\n"
                "t1 = time.monotonic()\n"
                "assert read_blk(4, 512, 16) == b'GUEST-SECTOR-OK!'\n"
                "assert time.monotonic() - t1 >= 0.9\n"
                "write_blk(5, 1024, b'WRITTEN-VIA-NBD!')\n"
                "s.sendall(struct.pack('>IHHQQI', 0x25609513, 0, 3, 6, 0, 0))\n"
                "assert struct.unpack('>IIQ', rx(16)) == (0x67446698, 0, 6)\n"
                "os.write(1, b'FOS_BOOT:ready x\\r\\n')\n"
                "s.sendall(struct.pack('>IHHQQI', 0x25609513, 0, 2, 7, 0, 0))\n"
            )
            fake.chmod(0o755)
            for how, fault in (("waits", None), ("slow", None), ("hasty", "the guest did not wait for its disk"),
                               ("silent", "the disk was never held still and let go"),
                               ("bad", "the disk server failed: NBD client did not negotiate fixed newstyle")):
                img = Path(scratch) / f"still-{how}.img"
                raw_img = bytearray(4096)
                raw_img[0:16] = b"FIRMWARE-SECTOR!"
                raw_img[512:528] = b"GUEST-SECTOR-OK!"
                if how == "slow":
                    raw_img[2048:] = b"7" * (1 << 21)
                img.write_bytes(raw_img)
                still = x86.StillDisk()
                still.SECONDS = 1.0
                res = x86.run_qemu_case("aarch64", "virt", str(fake), "fw.fd", img,
                                        "max", ["how=" + how], "one", timeout_s=20.0, still=still)
                self.assertEqual((res["returncode"], res["still"]), (0, fault), how)
                if how == "waits":
                    self.assertEqual(img.read_bytes()[1024:1040], b"WRITTEN-VIA-NBD!")
                told = x86.case_divergence(res, "aarch64", "one", "pass", ())
                (self.assertNotEqual if fault is None else self.assertEqual)(told, fault)

        # A case that never reached its guest must leave its disk exactly as built, whatever its mode.
        image = bytes(range(256)) * 64
        self.assertIsNone(x86.image_divergence(image, image, "unreached"))
        self.assertEqual(x86.image_divergence(image, image[:-1] + b"\0", "unreached"),
                         "disk changed before the firmware handed over")

        inventory = x86.EXPECTED
        clean = inventory.index("fos-64e-721-clean-boot-rdrand")
        events = [dict(case=cid, step=i, run="current", tree="t", mode="pass", judged_verdict="passed",
                       attempt="frm02-clean-1-current" if i == clean + 1 else f"{i}-current", first_divergence=None)
                  for i, cid in enumerate(inventory, 1)]
        self.assertEqual(x86.suite_status(x86.reconcile(inventory, events, "current", "t")), ("passed", 0))
        stalled = dict(events[0], unreached=True, judged_verdict="failed")
        counts = x86.reconcile(inventory, [stalled, *events[1:]], "current", "t")
        self.assertEqual((counts["failures"], counts["cases_unrun"], counts["cases_failed"], counts["unreached"]),
                         ([], 1, 0, [inventory[0]]))
        self.assertEqual(x86.suite_status(counts), ("did-not-run", 2))
        for damaged in (
            [dict(stalled, first_divergence="disk changed"), *events[1:]],  # its disk changed: a failure
            [stalled, dict(events[1], judged_verdict="failed"), *events[2:]],  # another case failed
            [dict(stalled, unreached=1), *events[1:]],  # only a True flag counts
            [dict(stalled, step=2), *events[1:]],  # an unrun case is still bound to its place
        ):
            self.assertEqual(x86.suite_status(x86.reconcile(inventory, damaged, "current", "t"))[1], 1)

        # The replay controls reuse the clean case's capture. If that case stalled in firmware, they did not run.
        native = len(inventory) - 3
        with tempfile.TemporaryDirectory() as scratch, mock.patch.object(x86, "current_git_tree", return_value="t"), \
                mock.patch.dict(os.environ, {"FOS_FRAME_RUN": ""}):
            # Another case's stall leaves the replays failing for want of the clean capture.
            for stalled_at, expect, unrun in ((clean, ("did-not-run", 2), 3), (None, ("failed", 1), 0),
                                              (clean + 1, ("failed", 1), 1)):
                rows = [dict(ev) for ev in events[:native]]
                if stalled_at is not None:
                    rows[stalled_at]["unreached"] = True
                counts = x86.finish_suite(Path(scratch) / f"events-{stalled_at}.jsonl", rows, inventory, "current",
                                          "t", "x86_64", "frm02-clean-1-current", [], "trap")
                self.assertEqual(x86.suite_status(counts), expect)
                self.assertEqual(counts["cases_unrun"], unrun)

    def test_a_case_whose_qemu_ended_before_the_firmware_did_not_run(self) -> None:
        # fos-5fnm1: the host or the command line can stop QEMU at once. Its own words say why, and no guest ran.
        from unittest import mock

        import test_frm02_e2e as x86

        why = "qemu-system-aarch64: unsupported machine type 'none'\nUse -machine help to list supported machines\n"
        flood = "x" * 300_000 + "\n"  # more than a pipe holds: nobody reading it would stop QEMU
        # fos-5fnm1: what is over the limit is dropped, and goes to no file.
        with lab06.FirstWords() as words, mock.patch.object(tempfile, "TemporaryFile", side_effect=AssertionError):
            with open(os.dup(words.sink), "wb", buffering=0) as sink:
                for _ in range(64):
                    sink.write(b"y" * 65536)
            self.assertEqual(words.text(), "y" * lab06.QEMU_SAID_BYTES)
        with mock.patch.object(lab06, "host_crowding", return_value=1.0), tempfile.TemporaryDirectory() as scratch:
            for name, serial, console, errors, code, unrun in (
                ("refused", "", "", why, 1, True), ("silent", "", "", "", 1, True), ("floods", "", "", flood, 1, True),
                ("printed", "BdsDxe: starting\r\n", "", why, 1, False), ("console", "", "hello\n", why, 1, False),
                ("fine", "", "", why, 0, False),
            ):
                fake, img = Path(scratch) / f"qemu-{name}", Path(scratch) / f"{name}.img"
                fake.write_text("#!/usr/bin/env python3\nimport sys\n"
                                f"sys.stderr.write({errors!r}); sys.stdout.write({serial!r})\n"
                                f"if {console!r}: open({str(x86.console_path(img))!r}, 'w').write({console!r})\n"
                                f"sys.stdout.flush(); sys.exit({code})\n")
                fake.chmod(0o755)
                heard = io.StringIO()
                with self.subTest(name), mock.patch.object(sys, "stderr", heard):
                    res = x86.run_qemu_case("aarch64", "virt", str(fake), "fw.fd", img, "max", [], "one", timeout_s=5.0)
                    self.assertEqual((res["returncode"], res["timed_out"], res["unreached"]), (code, False, unrun))
                    self.assertEqual(res["qemu_said"], errors[:lab06.QEMU_SAID_BYTES].strip())
                    first = (errors.splitlines() or [""])[0]
                    if code:
                        self.assertEqual(x86.case_divergence(res, "aarch64", "one", "pass", ()),
                                         "QEMU exit 1" + (f": {first[:300]}" if first else ""))
                    self.assertEqual(heard.getvalue(), f"qemu-{name} ended with 1: {res['qemu_said'] or 'no reason given'}\n"
                                     if code else "")

    def test_a_case_whose_disk_the_host_held_for_too_long_did_not_run(self) -> None:
        # fos-viy14: the times come from QEMU's trace. The stand-in writes its lines as QEMU 11.1 does.
        from concurrent.futures import ThreadPoolExecutor
        from unittest import mock

        import frame_evidence as frame
        import test_frm02_e2e as x86

        source = (ROOT / "crates/nucleus/fos-nucleus-region/src/virtio_ring_io.rs").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"pub const WAIT_NS: u64 = ([0-9_]+);", source), ["30_000_000_000"])
        self.assertEqual((lab06.DISK_WAIT_MS, frame.DISK_WAIT_MS), (30_000, 30_000))
        for held_ms in (None, 0, 30_000, 31_000.0, True, "31000"):
            self.assertIsNone(lab06.host_held(held_ms))
        self.assertEqual(lab06.host_held(31_249), "the host held a disk request for 31.2 s, the kernel waits 30 s")
        # A QEMU that crashed or gave up did not wait for the kernel.
        self.assertEqual([lab06.host_held(31_000, code) is None for code in (None, 0, 1, -11)], [False, False, True, True])

        script = (
            "#!/usr/bin/env python3\n"
            "import sys, time\n"
            "from datetime import datetime, timezone\n"
            "how = [a for a in sys.argv if a.startswith('how=')][0][4:]\n"
            "trace = open(sys.argv[sys.argv.index('-D') + 1], 'w', buffering=1)\n"
            "def line(event, request, ago=0.0):\n"
            "    at = datetime.fromtimestamp(time.time() - ago, timezone.utc)\n"
            "    return f'{at:%Y-%m-%dT%H:%M:%S.%f}Z {event} vdev 0x1 req {request} sector 0 nsectors 8\\n'\n"
            "def say(*what):\n"
            "    trace.write(line(*what))\n"
            "READ, WRITE, DONE = 'virtio_blk_handle_read', 'virtio_blk_handle_write', 'virtio_blk_req_complete'\n"
            "FILE, FILED = 'thread_pool_submit_aio', 'thread_pool_complete_aio'\n"
            "if how in ('firmware', 'earlier', 'silent'): say(READ, '0xa', 31); say(DONE, '0xa'); say(FILE, '0xb', 31)\n"
            "if how == 'earlier': time.sleep(2)\n"
            "if how in ('firmware', 'earlier'): print('BdsDxe: loading Boot0001\\nFOS_BOOT:loader x fail'); sys.exit()\n"
            "if how == 'pieces': say(READ, '0xa', 31); print('BdsDxe: loading Boot0001\\nFO', end='', flush=True); time.sleep(1)\n"
            "print('S_BOOT:loader x' if how == 'pieces' else 'BdsDxe: loading Boot0001' if how == 'silent' else\n"
            "      'BdsDxe: loading Boot0001\\nFOS_BOOT:loader x', flush=True)\n"
            "if how == 'pieces': time.sleep(1); say(DONE, '0xa')\n"
            "if how == 'stalled': say(READ, '0xa'); time.sleep(3); say(DONE, '0xa')\n"
            "if how == 'read': say(READ, '0xa'); say(READ, '0xb'); say(DONE, '0xb'); say(DONE, '0xa', -60)\n"
            "if how == 'write': say(WRITE, '0xa'); say(DONE, '0xa', -60)\n"
            "if how == 'flush': say(FILE, '0xa'); say(READ, '0xa', -60); say(DONE, '0xa', -60); say(FILED, '0xa', -60); say(DONE, '0xa', -60)\n"
            "if how == 'split':\n"
            "    text = line(READ, '0xa')\n"
            "    trace.write(text[:40]); trace.flush(); time.sleep(1); trace.write(text[40:]); say(DONE, '0xa', -60)\n"
            "if how == 'below': say(READ, '0xa'); say(DONE, '0xa', -29)\n"
            "if how == 'again': say(READ, '0xa'); say(READ, '0xa', -60); say(DONE, '0xa', -60)\n"
            "if how == 'noise':\n"
            "    trace.write('yesterdayZ virtio_blk_handle_read vdev 0x1 req 0xa sector 0\\nqemu: a word\\n')\n"
            "    say('virtio_blk_reset', '0xa'); say(DONE, '0xa', -60)\n"
            "    trace.write('2026-12-26T03:58:23.814850Z virtio_blk_handle_read vdev 0x1 req 0xa')\n"
            "if how == 'flood': say(READ, '0xb'); say(DONE, '0xb', -60)\n"
            "while how == 'flood': say(READ, '0xa'); say(DONE, '0xa')\n"
            "if how == 'open': say(FILE, '0xa'); time.sleep(60)\n"
            "if how == 'late':\n"
            "    say(FILE, '0xa'); time.sleep(13); say(FILED, '0xa'); print('FOS_BOOT:handoff x', flush=True); time.sleep(3)\n"
            "while how == 'busy': say(READ, '0xa'); say(DONE, '0xa'); time.sleep(0.05)\n"
        )
        with mock.patch.object(lab06, "host_crowding", return_value=1.0), tempfile.TemporaryDirectory() as scratch, \
                ThreadPoolExecutor() as pool:
            fake = Path(scratch) / "qemu-held"
            fake.write_text(script)
            fake.chmod(0o755)

            def boot(how):
                # `late` runs for 16 s, one more than it has, and 13 of them do not count. A loaded host has 11 s to start Python.
                return x86.run_qemu_case("aarch64", "virt", str(fake), "fw.fd", Path(scratch) / f"{how}.img", "max",
                                         ["how=" + how], "one", timeout_s=5.0, cap_s={"late": 15.0, "flood": 60.0}.get(how, 10.0))

            long, short = (None, 55_000), (None, 0)
            ends = {"read": long, "write": long, "flush": long, "split": long, "below": (None, 24_000), "again": short, "noise": short,
                    # The firmware waited. That excuses no fault that our loader then reports, whether the watcher had read of
                    # it before or not. It does if the loader never said a word. A request that lasts until after the first
                    # word counts from that word on.
                    "firmware": short, "earlier": short, "silent": (None, 31_000), "pieces": (None, 900),
                    # The host stopped the watcher too. It heard the first word late, and the request after it still counts.
                    "stalled": (None, 2_900),
                    # Such a trace is not read to its end, so it excuses nothing.
                    "flood": ("flood", 0),
                    # While the host has a request, neither the guest's silence nor its time counts, up to as much again.
                    # A guest that asks and asks without a word is silent.
                    "open": ("cap", 10_000), "late": (None, 12_900), "busy": ("quiet", 0)}
            class Child(subprocess.Popen):
                """The watcher of two of the guests gets no processor from its first look until the guest has gone."""

                def wait(self, timeout=None):
                    return super().wait(None if {"how=firmware", "how=stalled"} & set(self.args) else timeout)

            with mock.patch.object(lab06, "DISK_TRACE_BYTES", 1 << 20), mock.patch.object(lab06.subprocess, "Popen", Child):
                results = list(pool.map(boot, ends))
            for (how, (stop, least)), res in zip(ends.items(), results, strict=True):
                with self.subTest(how=how):
                    self.assertEqual((res["stop"], res["returncode"]), (stop, None if stop else 0))
                    self.assertGreaterEqual(res["held_ms"], least - 1)
                    self.assertLess(res["held_ms"], least + 10_000 if how != "below" else 29_500)
                    self.assertIs(lab06.host_held(res["held_ms"]) is None,
                                  how not in ("read", "write", "flush", "split", "silent"))
                    if stop:
                        self.assertEqual(x86.case_divergence(res, "aarch64", "one", "pass", ()), {
                            "cap": "guest shutdown timed out", "quiet": "guest fell silent before shutdown",
                            "flood": "guest asked for the disk without an end"}[stop])
        # What a test holds itself has to end before the kernel gives up, or its own hold would excuse a wrong guest.
        self.assertLess(x86.StillDisk.SECONDS * 1000, lab06.DISK_WAIT_MS)

        inventory = x86.EXPECTED
        clean = inventory.index("fos-64e-721-clean-boot-rdrand")
        events = [dict(case=cid, step=i, run="current", tree="t", mode="pass", judged_verdict="passed", held_ms=31_000,
                       attempt="frm02-clean-1-current" if i == clean + 1 else f"{i}-current", first_divergence=None)
                  for i, cid in enumerate(inventory, 1)]
        # A guest that did all it should stays passed, however long it waited.
        self.assertEqual(x86.suite_status(x86.reconcile(inventory, events, "current", "t")), ("passed", 0))
        held = dict(events[0], judged_verdict="failed", first_divergence="guest fell silent before shutdown", spoiled=False)
        for other, held_ms, code, expect, unrun in (
            (events[1], 31_000, None, ("did-not-run", 2), [inventory[0]]), (events[1], 30_000, None, ("failed", 1), []),
            (events[1], None, None, ("failed", 1), []), (events[1], 31_000, -11, ("failed", 1), []),
            (dict(events[1], judged_verdict="failed"), 31_000, 0, ("failed", 1), [inventory[0]]),
        ):
            counts = x86.reconcile(inventory, [dict(held, held_ms=held_ms, returncode=code), other, *events[2:]], "current", "t")
            self.assertEqual((x86.suite_status(counts), list(counts["held"]), counts["cases_unrun"]), (expect, unrun, len(unrun)))
        # Without the clean case's capture its two replays did not run either.
        with tempfile.TemporaryDirectory() as scratch, mock.patch.object(x86, "current_git_tree", return_value="t"), \
                mock.patch.dict(os.environ, {"FOS_FRAME_RUN": ""}):
            rows = [dict(ev) for ev in events[:-3]]
            rows[clean].update(judged_verdict="failed", first_divergence="guest fell silent before shutdown", spoiled=False)
            counts = x86.finish_suite(Path(scratch) / "events.jsonl", rows, inventory, "current", "t", "x86_64",
                                      "frm02-clean-1-current", [], "trap")
            self.assertEqual((x86.suite_status(counts), counts["cases_unrun"]), (("did-not-run", 2), 3))

    def test_what_the_firmware_waited_for_is_told_from_what_the_kernel_waited_for(self) -> None:
        # fos-viy14: orders of the events, with a clock of this test. One turn of the watcher is "hear" and then "read",
        # and the host can stop the watcher before each of them.
        from datetime import datetime, timezone
        from unittest import mock

        base, word = 1_798_000_000.0, b"BdsDxe: loading Boot0001\nFOS_BOOT:loader x\n"
        lines = {"ask": "virtio_blk_handle_read vdev 0x1 req 0xa sector 0 nsectors 8",
                 "done": "virtio_blk_req_complete vdev 0x1 req 0xa status 0", "error": "virtio_blk_req_complete vdev 0x1 req 0xa status 1",
                 "more": "x" * 2_000}
        slow = ((1, "read"), (2, "ask"), (39, "hear"), (39, "read"))
        for name, held_ms, events in (
            ("the kernel's ends between the two", 38_000, ((1, "hear"), (2, word), (3, "ask"), (41, "done"), (41, "read"), (42, "hear"))),
            ("the kernel's is read a turn later", 38_000, ((1, "hear"), (2, word), (3, "ask"), (41, "read"), (41, "done"), (42, "hear"))),
            ("the firmware's", 0, (*slow, (40, "done"), (41, "hear"), (41, "read"), (42, word), (43, "hear"))),
            ("the firmware's ends with an error", 38_000, (*slow, (40, "error"), (41, "hear"), (41, "read"), (42, word), (43, "hear"))),
            ("the kernel's ends with an error", 1_500, ((1, "ask"), (4, "done"), (5, "read"), (6, "hear"), (7, word), (7.5, "hear"),
                                                        (8, "ask"), (9.5, "error"), (10, "read"))),
            ("it lasts beyond the first word", 40_000, ((2, "ask"), (30, "hear"), (31, word), (32, "hear"), (70, "done"))),
            # The slow request was read. After it the trace grew too long to be read to its end.
            ("a part was not read", 0, ((1, word), (2, "hear"), (3, "ask"), (50, "done"), (51, "read"), (52, "more"))),
        ):
            clock = [base]
            with (self.subTest(name), tempfile.TemporaryDirectory() as home, tempfile.TemporaryFile() as serial,
                  mock.patch.object(lab06.time, "time", side_effect=lambda now=clock: now[0]),
                  mock.patch.object(lab06, "DISK_TRACE_BYTES", 2_000)):
                disk = lab06.DiskTrace(Path(home) / "one.trace")
                for at, what in (*events, (100, "hear"), (100, "read")):
                    clock[0] = base + at
                    if what == "hear":
                        disk.hear(serial.fileno())
                    elif what == "read":
                        disk.held()
                    elif what in lines:
                        with disk.path.open("a", encoding="utf-8") as trace:
                            trace.write(f"{datetime.fromtimestamp(clock[0], timezone.utc):%Y-%m-%dT%H:%M:%S.%f}Z {lines[what]}\n")
                    else:
                        os.write(serial.fileno(), what)
                disk.end()
                self.assertEqual(disk.longest_ms, held_ms)

    def test_both_boot_lanes_write_down_what_the_run_measured(self) -> None:
        # fos-viy14: their own `main` with a stand-in for each guest. Nothing else reads what they take from the run.
        import contextlib
        from unittest import mock

        import frame_evidence as frame
        import test_frm02_e2e as x86
        import test_frm03_e2e as arm

        disk = bytes(512)

        def image(path, *_rest, **_options):
            path.write_bytes(disk)
            return path

        def lane(suite, held_ms, after):
            def guest(_arch, _machine, _qemu, _firmware, img, *_rest, **_options):
                img.write_bytes(after)
                # A guest that ran for longer than the kernel waits is no sign of a slow disk.
                return dict(argv=[], returncode=None, timed_out=True, stop="quiet", unreached=False, qemu_said="", held_ms=held_ms,
                            elapsed_ms=99_000, marker_lines=[], component_trace=[], judged={}, console=None)

            out = io.StringIO()
            with tempfile.TemporaryDirectory() as home, contextlib.ExitStack() as patches:
                efi, kept = Path(home) / "fos-boot.efi", Path(home) / "events.jsonl"
                efi.write_bytes(b"MZ")
                for patch in (
                    mock.patch.object(x86.shutil, "which", return_value="qemu"), mock.patch.object(suite, "current_git_tree", return_value="t"),
                    mock.patch.object(x86, "data_volume", return_value=None),
                    mock.patch.object(x86, "current_git_tree", return_value="t"),
                    mock.patch.object(lab06, "find_edk2_firmware", return_value="fw.fd"),
                    mock.patch.multiple(frame, image_names=mock.Mock(return_value={}), stack_depth_x86=mock.Mock(return_value=(1, [])),
                                        stack_depth=mock.Mock(return_value=(1, [])), thread_stack_record=mock.Mock(return_value=({}, None))),
                    mock.patch.multiple(suite, build_fat16_esp_image=image, run_qemu_case=guest, disk_facts=mock.Mock(return_value=None),
                                        safe_scratch_base=mock.Mock(return_value=Path(home))),
                    mock.patch.dict(os.environ, {"FOS_FRAME_RUN": ""}), mock.patch.object(sys, "stdout", out),
                    mock.patch.object(sys, "argv", ["lane", "--efi", str(efi), "--events", str(kept)]),
                ):
                    patches.enter_context(patch)
                code = suite.main()
                rows = [json.loads(line) for line in kept.read_text(encoding="utf-8").splitlines()]
            return code, json.loads(out.getvalue()), rows[:-3]

        # A guest that wrote its one record and was then held did nothing wrong. One that was to refuse did.
        with mock.patch.object(x86, "data_volume", return_value=(1, 1, b"r" * 512)):
            before, right = bytes(1024), bytes(512) + b"r" * 512
            self.assertEqual([x86.spoiled(before, after, mode) for after, mode in (
                (right, "pass"), (before, "pass"), (right, "refuse"), (before, "refuse"), (right[:-1] + b"x", "pass"))],
                [False, False, True, False, True])
        for suite in (x86, arm):
            guests = len(suite.EXPECTED) - 3
            for held_ms, after, code, held in ((7, disk, 1, 0), (31_000, disk, 2, guests), (31_000, disk[:-1] + b"x", 1, 0)):
                with self.subTest(suite=suite.__name__, held_ms=held_ms, wrote=after != disk):
                    got, summary, rows = lane(suite, held_ms, after)
                    self.assertEqual((got, len(rows), len(summary["held"])), (code, guests, held))
                    self.assertEqual({(row["held_ms"], row["elapsed_ms"], row["spoiled"]) for row in rows}, {(held_ms, 99_000, after != disk)})
                    # Whoever reads the output learns what went wrong and how long the disk took.
                    self.assertEqual(set(summary["held"].values()), {
                        "the host held a disk request for 31.0 s, the kernel waits 30 s: guest fell silent before shutdown"} if held else set())

    def test_frame_suites_require_unique_current_results_and_precise_refusal(self) -> None:
        import test_frm02_e2e as x86
        import test_frm03_e2e as arm

        for arch, inventory, count in (("x86_64", x86.EXPECTED, 46), ("aarch64", arm.EXPECTED, 49)):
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
            # fos-lbmwn: the supervised restart passes like any passing boot, and fails like one.
            restart = f"fos-lbmwn-{arch}-kill-restart"
            supervised = [dict(ev, mode="restart") if ev["case"] == restart else ev for ev in events]
            self.assertFalse(x86.reconcile(inventory, supervised, "current", "t")["failures"])
            failed = [dict(ev, judged_verdict="failed") if ev["case"] == restart else ev for ev in supervised]
            self.assertEqual(x86.reconcile(inventory, failed, "current", "t")["failures"],
                             [f"unexpected terminal verdict for {restart}"])
            # fos-nfxov: so does each boot of the client and its supervised service.
            for mode in x86.PAIR_MODES:
                pair = f"fos-nfxov-{arch}-{mode}"
                served = [dict(ev, mode=mode) if ev["case"] == pair else ev for ev in events]
                self.assertFalse(x86.reconcile(inventory, served, "current", "t")["failures"])
                failed = [dict(ev, judged_verdict="failed") if ev["case"] == pair else ev for ev in served]
                self.assertEqual(x86.reconcile(inventory, failed, "current", "t")["failures"],
                                 [f"unexpected terminal verdict for {pair}"])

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
            # A refused boot leaves only the firmware's text on the console.
            judged = lab06.parse_and_judge_markers(f"{loader}\n{refusal}", arch, "one", frame_profile=True)
            result = dict(marker_lines=[loader, refusal], returncode=0, timed_out=False, judged=judged)
            firmware = b"BdsDxe: starting Boot0001\r\n"
            self.assertIsNone(x86.case_divergence(dict(result, console=firmware), arch, "one", "refuse",
                                                  required))
            self.assertEqual(x86.case_divergence(dict(result, console=firmware + x86.console_line(arch, "one")),
                                                 arch, "one", "refuse", required),
                             "refused boot printed on the console")
            self.assertIsNotNone(x86.case_divergence(
                dict(result, smp=[("FOS_BOOT:timer", "FOS_SMP:start")]), arch, "one", "refuse", required))
            proc = f"FOS_PROC:exit arch={arch} attempt=one {x86.LOADED_FACTS}"
            self.assertEqual(x86.case_divergence(dict(result, console=firmware, proc_lines=[proc]), arch, "one",
                                                 "refuse", required), "refused boot reported a loaded program")

            # fos-bx7y4: a loaded-program control passes every stage before ready and fails there with
            # its own reason. Only a program that exited prints its line.
            stages = list(lab06.REQUIRED_STAGES[:-1])
            head = f"arch={arch} attempt=one"
            ran = [loader, f"FOS_BOOT:handoff {head} ok", f"FOS_BOOT:mmu {head} bootinfo_bytes=296 ok",
                   f"FOS_BOOT:trap {head} ok", f"FOS_BOOT:timer {head} ok"]
            elf = f"FOS_BOOT:ready {head} reason=loaded_elf fail"
            status = f"FOS_BOOT:ready {head} reason=loaded_status fail"
            exited = f"FOS_PROC:exit {head} pages=335 yields=0 status=6 ok"
            elf_required = ("reason=loaded_elf", None)
            status_required = ("reason=loaded_status", "pages=335 yields=0 status=6 ok")

            def loaded(lines, proc, required, passed=stages, error="BootStageFailed", rc=0):
                result = dict(marker_lines=lines, returncode=rc, timed_out=False, proc_lines=proc,
                              judged=dict(verdict="failed", error_code=error, stages_passed=passed))
                return x86.case_divergence(result, arch, "one", "loaded", required)

            self.assertIsNone(loaded([*ran, elf], [], elf_required))
            self.assertIsNone(loaded([*ran, status], [exited], status_required))
            for args in (
                ([*ran, elf], [exited], elf_required),
                ([*ran, status], [], status_required),
                ([*ran, status], [exited, exited], status_required),
                ([*ran, status], [exited.replace("status=6", "status=0")], status_required),
                ([*ran, status], [exited], elf_required),
                ([*ran, elf.replace("one", "old")], [], elf_required),
                ([*ran, elf.replace(" fail", " ok")], [], elf_required),
                ([*ran[:-1], elf], [], elf_required),
                ([*ran, elf, elf], [], elf_required),
                ([*ran, elf], [], ("reason=loaded_elf",)),
            ):
                self.assertIsNotNone(loaded(*args), args)
            self.assertIsNotNone(loaded([*ran, elf], [], elf_required, passed=stages[:-1]))
            self.assertIsNotNone(loaded([*ran, elf], [], elf_required, error="MissingMandatoryStages"))
            self.assertIsNotNone(loaded([*ran, elf], [], elf_required, rc=1))

        # A passing x86 boot also lists exactly the machine's PCI functions,
        # once each in address order, closed by a matching count, then shows
        # bus mastering off on every one of them, then claims the disk.
        head = "arch=x86_64 attempt=one "
        expected = x86.Q35_INVENTORY + (x86.VIRTIO_RNG,)
        rows = [("00:00.0", "8086:29c0 060000"), ("00:01.0", "1234:1111 030000"),
                ("00:02.0", "1af4:1005 00ff00"), ("00:03.0", "1af4:1001 010000"),
                ("00:04.0", "1af4:1000 020000"), ("00:05.0", "1af4:1003 078000"), ("00:1f.0", "8086:2918 060100"),
                ("00:1f.2", "8086:2922 010601"), ("00:1f.3", "8086:2930 0c0500")]

        bars = "bar1=0x81011000+0x1000@none bar4=0xc000000000+0x4000@0xc000000000"

        def claim(at: str = "00:03.0", rest: str = f"{bars} command=0x0003 ok") -> str:
            return f"FOS_PCI:claim {head}at=0000:{at} id=1af4:1001 {rest}"

        sector = (8192, 0x27C2_4D19_5E4E_3BE5)

        def read(at: str = "00:03.0", rest: str = "sector=0 capacity=8192 fnv1a64=27c24d195e4e3be5 ok") -> str:
            return f"FOS_PCI:read {head}at=0000:{at} {rest}"

        # The read completed by the disk's MSI-X entry 0, routed to vector 0x40, which delivered once.
        def irq_line(at: str = "00:03.0", rest: str = "entry=0 vector=0x40 deliveries=1 ok") -> str:
            return f"FOS_PCI:irq {head}at=0000:{at} {rest}"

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
        # Each claimed function's MSI-X table size, which QEMU's argv sets by device type.
        vectors = ["-global", "virtio-blk-pci.vectors=5", "-global", "virtio-net-pci.vectors=6",
                   "-global", "virtio-serial-pci.vectors=7"]
        argv = ["qemu", *vectors, "-netdev", "user,id=n0,restrict=on,ipv6=off",
                "-device", f"virtio-net-pci,netdev=n0,mac={mac},romfile="]
        resolved = f"mac={mac} ip=10.0.2.15 gateway=10.0.2.2 gateway_mac=52:55:0a:00:02:02 ok"

        def arp_line(at: str = "00:04.0", rest: str = resolved) -> str:
            return f"FOS_PCI:arp {head}at=0000:{at} {rest}"

        # The console, claimed after the network function, and the one line the guest printed on
        # it, which QEMU's file holds last, after the firmware's own text.
        con_bars = "bar1=0x81013000+0x1000@none bar4=0xc000008000+0x4000@0xc000008000"

        def con_line(at: str = "00:05.0", rest: str = f"{con_bars} command=0x0003 ok") -> str:
            return f"FOS_PCI:console {head}at=0000:{at} id=1af4:1003 {rest}"

        line_bytes = x86.console_line("x86_64", "one")
        self.assertEqual(line_bytes, b"FOS_CONSOLE:line arch=x86_64 attempt=one ok\n")
        shown = f"bytes={len(line_bytes)} fnv1a64={x86.fnv1a64(line_bytes):016x} ok"

        def printed_line(at: str = "00:05.0", rest: str = shown) -> str:
            return f"FOS_PCI:printed {head}at=0000:{at} {rest}"

        console_file = b"\x1b[2J\x1b[01;01HBdsDxe: starting Boot0001 \"UEFI QEMU HARDDISK\"\r\n" + line_bytes

        # After each claim line: the function's capability IDs and where its MSI-X table and
        # pending bits lie, as many vectors as the argv gave its device type.
        def caps_line(at: str, count: int, rest: str = "") -> str:
            return (f"FOS_PCI:caps {head}at=0000:{at} "
                    + (rest or f"caps=11,09,09,09,09,09 msix={count} table=bar1+0x0 pba=bar1+0x800 ok"))

        def capped(at: str, rest: str) -> str:
            return caps_line(at, 5, f"caps=11,09,09,09,09,09 msix=5 {rest}")

        def pci(rows: list[tuple[str, str]], closing: str = "", quiet: str = "", claimed: str = "",
                got: str = "", found: str = "", put: str = "", nicd: str = "", arpd: str = "",
                cond: str = "", printedd: str = "", capd: str = "", nic_capd: str = "",
                con_capd: str = "", irqd: str = "") -> list[str]:
            lines = [f"FOS_PCI:function {head}at=0000:{at} id={ident.replace(' ', ' class=')} ok"
                     for at, ident in rows]
            disk = next((at for at, ident in rows if ident.startswith("1af4:1001 ")), "")
            net = next((at for at, ident in rows if ident.startswith("1af4:1000 ")), "")
            con = next((at for at, ident in rows if ident.startswith("1af4:1003 ")), "")
            return lines + [closing or f"FOS_PCI:inventory {head}windows=1 functions={len(rows)} ok",
                            quiet or f"FOS_PCI:quiesce {head}functions={len(rows)} bus_master=0 ok",
                            claimed or (claim(disk) if disk else f"FOS_PCI:claim {head}at=none ok"),
                            capd or (caps_line(disk, 5) if disk else f"FOS_PCI:caps {head}at=none ok"),
                            nicd or (nic_line(net) if net else f"FOS_PCI:nic {head}at=none ok"),
                            nic_capd or (caps_line(net, 6) if net else f"FOS_PCI:caps {head}at=none ok"),
                            cond or (con_line(con) if con else f"FOS_PCI:console {head}at=none ok"),
                            con_capd or (caps_line(con, 7) if con else f"FOS_PCI:caps {head}at=none ok"),
                            got or (read(disk) if disk else f"FOS_PCI:read {head}at=none ok"),
                            irqd or (irq_line(disk) if disk else f"FOS_PCI:irq {head}at=none ok"),
                            found or (vol(disk) if disk else f"FOS_PCI:volume {head}at=none ok"),
                            put or (wrote(disk) if disk else f"FOS_PCI:write {head}at=none ok"),
                            arpd or (arp_line(net) if net else f"FOS_PCI:arp {head}at=none ok"),
                            printedd or (printed_line(con) if con else f"FOS_PCI:printed {head}at=none ok")]

        acpi_good = [f"FOS_ACPI:{name} arch=x86_64 attempt=one {facts}" for name, facts in x86.Q35_ACPI]
        topo_good = [f"FOS_TOPO:{name} arch=x86_64 attempt=one {facts}" for name, facts in x86.Q35_TOPOLOGY]
        proc_good = [f"FOS_PROC:exit arch=x86_64 attempt=one {x86.LOADED_FACTS}"]
        svc_good = [f"FOS_SVC:{event} arch=x86_64 attempt=one seq={seq} tick={tick} service=3 region={region} "
                    "pool=ordinary ok" for seq, (event, tick, region) in enumerate((
                        ("start", 16000000, 2), ("ready", 16000000, 2), ("fault", 16000000, 2),
                        ("closed", 16000000, 2), ("grant", 20999999, 3), ("restart", 20999999, 3),
                        ("ready", 20999999, 3), ("stop", 20999999, 3)), 1)]
        one_cpu = "FOS_SMP:start arch=x86_64 attempt=one listed=1 started=0 online=1 ok"
        twelve_cpus = "FOS_SMP:start arch=x86_64 attempt=one listed=12 started=11 online=12 ok"
        smp_good = [("FOS_BOOT:timer", one_cpu)]
        smp_numa = [("FOS_BOOT:timer", twelve_cpus)]
        # fos-n9k1f: every passing boot reports once when its real timer woke three deadlines.
        timer_good = ["FOS_TIMER:deadlines arch=x86_64 attempt=one source=X86CalibratedLapicAcpiPm "
                      "wakes=1:2000000:2000400,2:4000000:4000300,0:6000000:6000200 irqs=3 early_ppm=12 tries=1 ok"]
        arm_timer = [timer_good[0].replace("x86_64", "aarch64").replace("X86CalibratedLapicAcpiPm", "Arm64GenericTimer")]
        self.assertEqual(x86.deadline_lines(f"noise {timer_good[0]}\n {timer_good[0]}\r\n"), timer_good)

        def wrong_timers(good: str, other: str) -> tuple[tuple[list[str], str], ...]:
            first, second, third = "1:2000000:2000400", "2:4000000:4000300", "0:6000000:6000200"
            return tuple((lines, f"timer deadlines: {reason} in {lines}") for lines, reason in (
                ([], "DeadlineLineCount"),
                ([good, good], "DeadlineLineCount"),
                ([good.replace(" ok", " fail")], "DeadlinesRefused"),
                ([good.replace(" tries=1", " tries=9")], "DeadlinesRefused"),
                ([good.partition("source=")[0] + "reason=not_pending fail"], "DeadlinesRefused"),
                ([good.replace("attempt=one", "attempt=old")], "ForeignDeadlines"),
                ([other], "ForeignDeadlines"),
                ([good.replace("," + third, "")], "WrongDeadlines"),
                ([good.replace(first, "1:2000000:1999999")], "EarlyWake"),
                ([good.replace(f"{first},{second}", f"{second},{first}")], "WakesOutOfOrder"),
                ([good.replace(second, "2:4000000:6000300")], "WakesOutOfOrder"),
                ([good.replace("early_ppm=12", "early_ppm=5001")], "EarlyInterrupt"),
            ))
        timer = "FOS_BOOT:timer arch=x86_64 attempt=one"
        ready = "FOS_BOOT:ready arch=x86_64 attempt=one"
        stream = f"noise {one_cpu}\n{timer}\r\n {one_cpu}\r\n{ready}\n"
        self.assertEqual(x86.smp_observations(stream.encode()), smp_good)
        for invalid in (f"{one_cpu}\n{timer}\n{ready}", f"{timer}\n{ready}\n{one_cpu}",
                        stream.replace("online=1", "online=\x1b[0m1"), stream + one_cpu):
            self.assertIsNotNone(x86.smp_divergence(x86.smp_observations(invalid.encode()),
                                                     "x86_64", "one", argv))

        refused_good = [f"FOS_IPC:refused arch=x86_64 attempt=one region={region} made=32 call={call} error={error} ok"
                        for region in (2, 3) for call, error in (("channel_send", 1), ("channel_receive", 3))]

        def judge(lines: list[str], inventory: tuple[str, ...] | None = expected,
                  disk: tuple | None = (sector, volume, part), qemu: list[str] | None = None,
                  console: bytes | None = console_file, acpi: list[str] | None = None,
                  topo: list[str] | None = None, smp: list[tuple[str, str]] | None = None,
                  proc: list[str] | None = None, mode: str = "pass", svc: list[str] | None = None,
                  route: list[str] | None = None, timer: list[str] | None = None,
                  threads: list[str] | None = None, programs: list[str] | None = None,
                  refused: list[str] | None = None) -> str | None:
            if refused is None:
                refused = refused_good[:{"pass": 2, "restart": 4}.get(mode, 0)]
            if threads is None:
                threads = [threads_good("x86_64", 12 if smp is smp_numa else 1)]
            if programs is None:
                programs = [programs_good("x86_64", 12 if smp is smp_numa else 1)]
            result = dict(timed_out=False, returncode=0, marker_lines=[], pci_lines=lines, threads_lines=threads,
                          programs_lines=programs,
                          timer_lines=timer_good if timer is None else timer,
                          svc_lines=(svc_good if mode in x86.SUPERVISED_MODES else []) if svc is None else svc,
                          route_lines=[] if route is None else route, refused_lines=refused,
                          acpi_lines=acpi_good if acpi is None else acpi,
                          topology_lines=topo_good if topo is None else topo,
                          proc_lines=proc_good if proc is None else proc,
                          smp=smp_good if smp is None else smp,
                          judged=dict(verdict="passed", stages_passed=[]),
                          argv=argv if qemu is None else qemu, console=console)
            return x86.case_divergence(result, "x86_64", "one", mode, (), inventory, disk)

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
            # its byte 4096 in cluster 15, volume block 161 + 13.
            self.assertEqual([(n, v[:2] + v[3:]) for (n, _), v, _ in facts], [(20480, (2048, 16384, 174))] * 2)
            # The empty data partition follows the ESP. The record the guest must write there names
            # the ESP's first block, so it differs per case.
            self.assertEqual([d[:2] for _, _, d in facts], [(18432, 1024)] * 2)
            for _, v, d in facts:
                self.assertEqual(d[2], x86.DATA_MAGIC + struct.pack("<Q", v[2]) + bytes(488))
            self.assertNotEqual(facts[0][2][2], facts[1][2][2])
            self.assertNotEqual(facts[0][0][1], facts[1][0][1])
            self.assertNotEqual(facts[0][1][2], facts[1][1][2])
            data = disks[0].read_bytes()
            self.assertEqual(len(data), 20480 * 512)
            self.assertEqual(data[34 * 512 : 2048 * 512], bytes((2048 - 34) * 512))
            self.assertEqual(data[18432 * 512 : 19456 * 512], bytes(1024 * 512))
            self.assertEqual(data[-512:-504], b"EFI PART")
            self.assertEqual(data[440:444], (1).to_bytes(4, "little"))
            self.assertEqual((data[446 + 4], struct.unpack_from("<I", data, 446 + 8)[0]), (0xEE, 1))
            self.assertEqual(facts[0][1][2], x86.fnv1a64(data[2048 * 512 : 2049 * 512]))
            self.assertEqual(data[(2048 + 174) * 512 : (2048 + 175) * 512], archive[4096:4608])
            self.assertEqual(data[18432 * 512 : 19456 * 512], bytes(1024 * 512))
            # After poweroff: exactly the record in the partition's first block, nothing else; and a
            # refused boot writes nothing.
            after = x86.written_image(data)
            self.assertEqual(after[18432 * 512 : 18433 * 512], facts[0][2][2])
            self.assertEqual(after[: 18432 * 512] + after[18433 * 512 :], data[: 18432 * 512] + data[18433 * 512 :])
            self.assertIsNone(x86.image_divergence(data, after, "pass"))
            self.assertIsNone(x86.image_divergence(data, data, "refuse"))
            # fos-lbmwn: a supervised restart writes its record like any passing boot.
            self.assertIsNone(x86.image_divergence(data, after, "restart"))
            self.assertIsNotNone(x86.image_divergence(data, data, "restart"))
            # A loaded-program control fails only at ready, after the guest wrote its record.
            self.assertIsNone(x86.image_divergence(data, after, "loaded"))
            self.assertIsNotNone(x86.image_divergence(data, data, "loaded"))
            stray = bytearray(after)
            stray[19455 * 512] ^= 1
            foreign = after[: 18432 * 512] + facts[1][2][2] + after[18433 * 512 :]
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
            self.assertEqual(struct.unpack_from("<QQQ", entry, 32), (18432, 19455, 0))
            self.assertEqual(entry[56:72], "DATA".encode("utf-16-le") + bytes(8))
            self.assertNotEqual(entry[16:32], disks[1].read_bytes()[1024 + 128 + 16 : 1024 + 128 + 32])
            # The guest writes the first data partition in table order, as the judge expects.
            second = bytearray(data)
            second[1024 + 256 : 1024 + 384] = entry
            struct.pack_into("<QQ", second, 1024 + 256 + 32, 19456, 19967)
            self.assertEqual(x86.data_volume(bytes(second)), facts[0][2])
            # The judge follows the FAT: the same bytes in another cluster, relinked.
            esp = bytearray(data[2048 * 512 : (2048 + 16384) * 512])
            for fat in (1, 65):
                struct.pack_into("<HH", esp, fat * 512 + 14 * 2, 100, 16)
                struct.pack_into("<H", esp, fat * 512 + 100 * 2, 16)
            esp[(161 + 98) * 512 : (161 + 99) * 512] = archive[4096:4608]
            self.assertEqual(x86.esp_file_block(bytes(esp), x86.BOOTFS_PATH, 4096), 161 + 98)
            self.assertEqual(x86.esp_file_block(bytes(esp), x86.BOOTFS_PATH, 4608), 161 + 14)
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
            for at, own, other, entry_lba in ((512, 1, 20479, 2), (20479 * 512, 20479, 1, 20447)):
                header = bytearray(data[at : at + 92])
                fields = struct.unpack_from("<8sIIIIQQQQ16sQIII", header)
                self.assertEqual(fields[:3] + fields[5:9] + fields[10:13],
                                 (b"EFI PART", 0x0001_0000, 92, own, other, 34, 20446, entry_lba, 128, 128))
                self.assertEqual(data[entry_lba * 512 : entry_lba * 512 + len(entries)], entries)
                self.assertEqual(fields[13], zlib.crc32(entries))
                header[16:20] = bytes(4)
                self.assertEqual(fields[3], zlib.crc32(header))
            # fos-ourhk: files that fill the partition to the last sector fit. One byte more is
            # refused with both sizes, in the other formatter too, and ends the suite without a traceback.
            room = (16384 - 161 - 3 - 1) * 512
            full = x86.build_fat16_esp_image(Path(scratch) / "full.img", bytes([7]) * room, b"BOOTX64 EFI",
                                             b"attempt=x\n", disk_signature=4, data=False).read_bytes()
            self.assertEqual(full[(2048 + 16384 - 1 - 1) * 512 : (2048 + 16384 - 1) * 512], bytes([7]) * 512)
            self.assertEqual(full[(2048 + 16384 - 1) * 512 : (2048 + 16384) * 512], b"attempt=x\n".ljust(512, b"\0"))
            sizes = "^status=failed the boot files need 8306688 bytes and the boot partition has 8306176$"
            for n, build in enumerate((x86.build_fat16_esp_image, lab06.build_lab05_esp_image)):
                with self.assertRaisesRegex(SystemExit, sizes):
                    build(Path(scratch) / f"over{n}.img", bytes(room + 1), b"BOOTX64 EFI", b"attempt=x\n", disk_signature=5)
                self.assertFalse((Path(scratch) / f"over{n}.img").exists())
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
        # Then the MADT, FADT and HPET as QEMU describes q35, once each and in that order.
        for acpi in ([], acpi_good[:2], [*acpi_good, acpi_good[-1]]):
            self.assertEqual(judge(good, acpi=acpi), "ACPI platform lines missing or repeated")
        swapped = [acpi_good[1], acpi_good[0], acpi_good[2]]
        self.assertEqual(judge(good, acpi=swapped), "ACPI madt differs from q35")
        for index, (old, new) in enumerate((("cpus=1", "cpus=2"), ("/24", "/32"), ("comparators=3", "comparators=2"))):
            damaged = list(acpi_good)
            damaged[index] = damaged[index].replace(old, new)
            self.assertNotEqual(damaged, acpi_good)
            self.assertEqual(judge(good, acpi=damaged), f"ACPI {x86.Q35_ACPI[index][0]} differs from q35")
        refused = [*acpi_good[:2], acpi_good[2].split(" at=")[0] + " reason=checksum fail"]
        self.assertEqual(judge(good, acpi=refused), "ACPI hpet differs from q35")
        stale = [line.replace("attempt=one", "attempt=old") for line in acpi_good]
        self.assertEqual(judge(good, acpi=stale), "ACPI madt differs from q35")
        # FRM.07: q35's one processor and no NUMA, once each and in order, for this attempt.
        for topo in ([], topo_good[:1], [*topo_good, topo_good[-1]]):
            self.assertEqual(judge(good, topo=topo), "topology lines missing or repeated")
        self.assertEqual(judge(good, topo=topo_good[::-1]), "topology cpus differs from q35")
        for index, field in ((0, "cpus=1"), (0, "packages=1"), (0, "tiers=uniform"), (1, "nodes=1")):
            damaged = list(topo_good)
            damaged[index] = damaged[index].replace(field, field[:-1] + ("2" if field[-1] == "1" else "x"), 1)
            self.assertNotEqual(damaged, topo_good)
            self.assertEqual(judge(good, topo=damaged), f"topology {x86.Q35_TOPOLOGY[index][0]} differs from q35")
        refused = [topo_good[0].split(" leaf=")[0] + " reason=cpuid_no_leaf fail", topo_good[1]]
        self.assertEqual(judge(good, topo=refused), "topology cpus differs from q35")
        stale = [line.replace("attempt=one", "attempt=old") for line in topo_good]
        self.assertEqual(judge(good, topo=stale), "topology cpus differs from q35")
        # fos-jotdz: exactly one exit line from the loaded program, with its pages, both yields and a
        # zero status, under this boot's attempt and architecture.
        self.assertIsNone(judge(good, proc=proc_good))
        for bad in ([], proc_good * 2, [proc_good[0].replace("status=0", "status=9")],
                    [proc_good[0].replace("yields=2", "yields=1")], [proc_good[0].replace("pages=335", "pages=334")],
                    [proc_good[0].replace("attempt=one", "attempt=old")],
                    [proc_good[0].replace("arch=x86_64", "arch=aarch64")], [proc_good[0].replace(" ok", " fail")],
                    [proc_good[0] + " extra"]):
            self.assertEqual(judge(good, proc=bad), "loaded program line missing, repeated or different")
        # fos-lbmwn: a supervised boot reports the run it killed at its first yield, then the restart's exit,
        # in that order; any other boot reports no kill.
        kill = f"FOS_PROC:kill arch=x86_64 attempt=one {x86.KILLED_FACTS}"
        self.assertEqual(x86.KILLED_FACTS, "pages=335 yields=1 ok")
        self.assertIsNone(judge(good, proc=[kill, *proc_good], mode="restart"))
        for bad in (proc_good, [kill], [*proc_good, kill], [kill, kill, *proc_good],
                    [kill.replace("yields=1", "yields=2"), *proc_good], [kill.replace("pages=335", "pages=334"), *proc_good],
                    [kill.replace("attempt=one", "attempt=old"), *proc_good], [kill.replace(" ok", " fail"), *proc_good],
                    [kill.replace(":kill", ":exit"), *proc_good], [kill + " extra", *proc_good]):
            self.assertEqual(judge(good, proc=bad, mode="restart"), "loaded program line missing, repeated or different")
        self.assertEqual(judge(good, proc=[kill, *proc_good]), "loaded program line missing, repeated or different")
        for lines, problem in wrong_timers(timer_good[0], arm_timer[0]):
            self.assertEqual(judge(good, timer=lines), problem)
            self.assertEqual(judge(good, proc=[kill, *proc_good], mode="restart", timer=lines), problem)
        # A host that stopped the guest for 6 ms leaves nothing to arm. That is no defect of the guest.
        for fine in ("irqs=0 early_ppm=0 tries=1", "irqs=3 early_ppm=5000 tries=8"):
            self.assertIsNone(judge(good, timer=[timer_good[0].replace("irqs=3 early_ppm=12 tries=1", fine)]))
        # fos-lsuqz: a Linux boot says so in both lines, and no other boot does.
        # fos-1njuo: its pages are the native program's, as none of its mmap pool is mapped yet; on aarch64
        # one more holds its signal trampoline.
        self.assertEqual(x86.LINUX_PAGES, {"x86_64": 335, "aarch64": 336})
        linux = [line.replace(" ok", " personality=linux ok") for line in (kill, *proc_good)]
        # fos-4954o: then each of its two instances prints what randomness it got, never the same.
        drawn = b"".join(b"rand=%032x at=%016x\n" % (n, n + 2) for n in (1, 2))
        ends = "console does not end with 2 random lines"
        same = "two instances got the same random bytes"
        self.assertIsNone(judge(good, proc=linux, mode="linux", console=console_file + drawn))
        self.assertEqual(judge(good, proc=[line.replace("pages=335", "pages=336") for line in linux], mode="linux",
                               console=console_file + drawn), "loaded program line missing, repeated or different")
        for bad, want in ((b"", ends), (drawn[:58], ends), (drawn.replace(b"rand=0", b"rand=G", 1), ends),
                          (drawn + b"x", ends), (drawn[:58] * 2, same),
                          (drawn.replace(b"%032x" % 2, b"%032x" % 1), same),
                          (drawn.replace(b"%016x" % 4, b"%016x" % 3), same),
                          (drawn + drawn, "console file does not end with exactly the guest's line")):
            self.assertEqual(judge(good, proc=linux, mode="linux", console=console_file + bad), want, bad)
        self.assertIsNotNone(judge(good, console=console_file + drawn))
        for proc, mode in (([kill, *proc_good], "linux"), ([linux[0], *proc_good], "linux"), ([kill, linux[1]], "linux"),
                           (linux[1:], "linux"), (linux, "restart"), (linux[1:], "pass")):
            printed = console_file + drawn * (mode == "linux")
            self.assertEqual(judge(good, proc=proc, mode=mode, console=printed),
                             "loaded program line missing, repeated or different")
        # fos-skwl8: each run of the native program reports its two refused calls, in a region of its own.
        first, second = refused_good[:2]
        for lines, mode, want in (
            ([], "pass", "refused call 1 (channel_send) missing or different"),
            ([second, first], "pass", "refused call 1 (channel_send) missing or different"),
            ([first], "pass", "refused call 2 (channel_receive) missing or different"),
            ([first, first], "pass", "refused call 2 (channel_receive) missing or different"),
            ([first, refused_good[3]], "pass", "refused call 2 (channel_receive) missing or different"),
            ([first.replace("error=1", "error=3"), second], "pass", "refused call 1 (channel_send) missing or different"),
            ([first.replace("made=32", "made=1"), second], "pass", "refused call 1 (channel_send) missing or different"),
            ([first, second.replace("made=32", "made=33")], "pass",
             "refused call 2 (channel_receive) missing or different"),
            ([first.replace("attempt=one", "attempt=old"), second], "pass",
             "refused call 1 (channel_send) missing or different"),
            ([first, second.replace(" ok", " fail")], "pass", "refused call 2 (channel_receive) missing or different"),
            ([first, second, second], "pass", "extra refused call"),
            (refused_good, "pass", "extra refused call"),
            ([first, second], "restart", "refused call 3 (channel_send) missing or different"),
            ([first, second] * 2, "restart", "restarted program kept its region"),
            ([first, second], "linux", "extra refused call"),
        ):
            printed = dict(restart=([kill, *proc_good], console_file), linux=(linux, console_file + drawn))
            proc, console = printed.get(mode, (proc_good, console_file))
            self.assertEqual(judge(good, proc=proc, mode=mode, console=console, refused=lines), want, lines)
        # fos-u1uu5: its supervisor's eight records, in order, with the back-off between the two regions;
        # the judge names the first that differs. Any other boot reports none.
        def supervised(svc: list[str]) -> str | None:
            return judge(good, proc=[kill, *proc_good], mode="restart", svc=svc)

        def changed(old: str, new: str, *rows: int) -> list[str]:
            return [line.replace(old, new) if n in rows else line for n, line in enumerate(svc_good)]

        self.assertIsNone(supervised(changed("tick=20999999", "tick=20000000", 4, 5, 6, 7)))
        for svc, first in (
            ([], "1 (start)"), (svc_good[1:], "1 (start)"), (svc_good[:-1], "8 (stop)"),
            # No ready, no closure, the replacement before the closure.
            ([*svc_good[:1], *svc_good[2:]], "2 (ready)"), ([*svc_good[:3], *svc_good[4:]], "4 (closed)"),
            ([*svc_good[:3], svc_good[4], svc_good[3], *svc_good[5:]], "4 (closed)"),
            # No back-off, one too long, and a replacement in the same region.
            (changed("tick=20999999", "tick=19999999", 4, 5, 6, 7), "5 (grant)"),
            (changed("tick=20999999", "tick=21000000", 4, 5, 6, 7), "5 (grant)"),
            (changed("region=3", "region=2", 4, 5, 6, 7), "5 (grant)"),
            (changed("region=3", "region=4", 6), "7 (ready)"), (changed("region=2", "region=none", 0), "1 (start)"),
            (changed("tick=16000000", "tick=16000001", 3), "4 (closed)"), (changed("seq=6", "seq=5", 5), "6 (restart)"),
            (changed("attempt=one", "attempt=old", 2), "3 (fault)"), (changed("x86_64", "aarch64", 7), "8 (stop)"),
            (changed("pool=ordinary", "pool=reserve", 6), "7 (ready)"), (changed("service=3", "service=2", 1), "2 (ready)"),
        ):
            self.assertEqual(supervised(svc), f"supervision record {first} missing or different")
        self.assertEqual(supervised([*svc_good, svc_good[-1]]), "extra supervision record")
        self.assertEqual(judge(good, svc=svc_good[:1]), "supervision record in an unsupervised boot")
        # fos-nfxov: a client beside its supervised console service. Both streams, in order and numbered
        # from 1, name the same region for each run, and a replacement has one of its own. Each request
        # reaches the console once, and the client's exit says how often it gave way.
        def pair_lines(mode: str) -> tuple[list[str], list[str], list[str]]:
            restarted = mode in x86.PAIR_RESTARTS
            events = x86.SUPERVISION if restarted else ("start", "ready", "stop")
            svc = [f"FOS_SVC:{event} arch=x86_64 attempt=one seq={n} tick=16000000 service=3 "
                   f"region={3 if restarted and n > 4 else 2} pool=ordinary ok" for n, event in enumerate(events, 1)]
            route = [f"FOS_ROUTE:{event} arch=x86_64 attempt=one seq={n} generation={generation} "
                     f"region={generation + 1} request={request} ok"
                     for n, (event, generation, request) in enumerate(x86.pair_route(mode), 1)]
            yields = x86.PAIR_MODES[mode][1]
            return svc, route, [f"FOS_PROC:exit arch=x86_64 attempt=one pages=35 yields={yields} status=0 ok"]

        def paired(mode: str, svc: list[str] | None = None, route: list[str] | None = None,
                   proc: list[str] | None = None, console: bytes = console_file + x86.REQUESTS) -> str | None:
            want = pair_lines(mode)
            return judge(good, mode=mode, svc=want[0] if svc is None else svc,
                         route=want[1] if route is None else route, proc=want[2] if proc is None else proc,
                         console=console)

        for mode in x86.PAIR_MODES:
            self.assertIsNone(paired(mode), mode)
        svc, route, proc = pair_lines("service-dispatched")
        self.assertEqual([line.split()[0].removeprefix("FOS_ROUTE:") for line in route], [
            "start", "ready", "submit", "receive", "dispatch", "stop", "uncertain", "closed", "start", "ready",
            *("submit", "receive", "dispatch", "replied") * 2, "stop", "closed"])
        requests = "console does not end with each of the client's requests once"
        for changes, want in (
            # The uncertain request told as nothing done, never told, or made again by the replacement.
            (dict(route=[line.replace("uncertain", "not_performed") for line in route]),
             "route event 7 (uncertain) missing or different"),
            (dict(route=[*route[:6], *route[7:]]), "route event 7 (uncertain) missing or different"),
            (dict(route=[*route[:10], *(line.replace("request=2", "request=1") for line in route[10:14]),
                         *route[14:]]),
             "route event 11 (submit) missing or different"),
            # The replacement before the close, or in a region its supervisor did not name.
            (dict(route=[*route[:7], route[8], route[7], *route[9:]]),
             "route event 8 (closed) missing or different"),
            (dict(route=[line.replace("region=3", "region=4") for line in route]),
             "route event 9 (start) missing or different"),
            (dict(svc=[line.replace("region=3", "region=2") for line in svc]),
             "replacement ran in its predecessor's region"),
            # A gap in the numbering, an event too many, and a supervisor that never saw the close.
            (dict(route=[line.replace("seq=5 ", "seq=6 ") for line in route]),
             "route event 5 (dispatch) missing or different"),
            (dict(route=[*route, route[-1]]), "extra route event"),
            (dict(svc=svc[:3]), "supervision record 4 (closed) missing or different"),
            # The client gave way another number of times, or a request reached the console twice or never.
            (dict(proc=[proc[0].replace("yields=5", "yields=4")]), "loaded program line missing, repeated or different"),
            (dict(console=console_file + b"pair 1\n" + x86.REQUESTS), requests),
            (dict(console=console_file + x86.REQUESTS[7:]), requests),
        ):
            self.assertEqual(paired("service-dispatched", **changes), want, changes)
        self.assertEqual(paired("service", route=pair_lines("service-received")[1]),
                         "route event 5 (dispatch) missing or different")
        # A suspended run's request reaches the console after the resume, not before, and the client
        # waits meanwhile.
        _, route_held, proc = pair_lines("service-suspended")
        self.assertEqual([line.split()[0].removeprefix("FOS_ROUTE:") for line in route_held], [
            "start", "ready", "submit", "receive", "pause", "resume", "dispatch", "replied",
            *("submit", "receive", "dispatch", "replied") * 2, "stop", "closed"])

        def reordered(*order: int) -> list[str]:
            return [re.sub(r"seq=\d+", f"seq={n}", route_held[at]) for n, at in enumerate(order, 1)]

        for changes, want in (
            (dict(route=reordered(0, 1, 2, 3, 4, 6, 5, *range(7, 18))),
             "route event 6 (resume) missing or different"),
            (dict(route=reordered(*range(5), *range(6, 18))), "route event 6 (resume) missing or different"),
            (dict(route=reordered(*range(4), *range(6, 18))), "route event 5 (pause) missing or different"),
            (dict(proc=[proc[0].replace("yields=7", "yields=4")]), "loaded program line missing, repeated or different"),
        ):
            self.assertEqual(paired("service-suspended", **changes), want, changes)
        self.assertEqual(judge(good, route=route), "route event in a boot without a service")
        # A boot that stops itself is reported with its own reason, not only a line number.
        refusal = "FOS_BOOT:ready arch=x86_64 attempt=one reason=loaded_supervise fail"
        stopped = dict(timed_out=False, returncode=0, marker_lines=[refusal], judged=dict(
            verdict="failed", error_code="BootStageFailed", first_bad_line=40, stages_passed=[]))
        self.assertEqual(x86.case_divergence(stopped, "x86_64", "one", "pass", ()),
                         "BootStageFailed at line 40: " + refusal)
        # Its kill line is judged with the inventory, so a restart case without one is refused.
        self.assertEqual(judge(good, proc=[kill, *proc_good], mode="restart", inventory=None), "invalid expectation")
        # The q35 expectation holds only for the machine it describes.
        for extra in (["-smp", "2"], ["-numa", "node"]):
            self.assertEqual(x86.topology_divergence(topo_good, "x86_64", "one", [*argv, *extra]),
                             "invalid expectation")
        # FRM.07's NUMA machine: exactly its arguments, last, with its own MADT and topology.
        numa_argv = [*argv, *x86.NUMA_ARGS]
        numa_acpi = [acpi_good[0].replace(x86.Q35_ACPI[0][1], x86.NUMA_MADT), *acpi_good[1:]]
        numa_topo = [f"FOS_TOPO:{name} arch=x86_64 attempt=one {facts}" for name, facts in x86.NUMA_TOPOLOGY]
        self.assertNotEqual(numa_acpi, acpi_good)
        for report in ([], smp_good * 2, smp_numa, [("FOS_BOOT:ready", one_cpu)],
                       [("FOS_BOOT:timer", one_cpu.replace("one ", "old "))]):
            self.assertIsNotNone(judge(good, smp=report))
        self.assertIsNone(judge(good, qemu=numa_argv, acpi=numa_acpi, topo=numa_topo, smp=smp_numa))
        # fos-gmu0o.3.2: threads ran on each processor that QEMU's arguments give, not on those of the line.
        self.assertEqual(judge(good, qemu=numa_argv, acpi=numa_acpi, topo=numa_topo, smp=smp_numa,
                               threads=[threads_good("x86_64", 4)]), "threads listed=4, not 12")
        self.assertEqual(judge(good, threads=[]), "0 threads lines")
        # fos-gmu0o.3.3: so do the programs.
        self.assertEqual(judge(good, qemu=numa_argv, acpi=numa_acpi, topo=numa_topo, smp=smp_numa,
                               programs=[programs_good("x86_64", 4)]), "programs cpus=4, not 12")
        self.assertEqual(judge(good, programs=[]), "0 programs lines")
        for bad in (one_cpu, twelve_cpus.replace("listed=12", "listed=11"),
                    twelve_cpus.replace("started=11", "started=10"),
                    twelve_cpus.replace("online=12", "online=11"),
                    twelve_cpus.replace("ok", "missing=1 first_missing=3 fail"),
                    twelve_cpus.replace("ok", "mismatched=1 first_mismatched=5 fail")):
            self.assertEqual(judge(good, qemu=numa_argv, acpi=numa_acpi, topo=numa_topo,
                                   smp=[("FOS_BOOT:timer", bad)]), "SMP start differs from numa")
        self.assertEqual(judge(good, qemu=numa_argv, topo=numa_topo), "ACPI madt differs from numa")
        self.assertEqual(judge(good, qemu=numa_argv, acpi=numa_acpi), "topology cpus differs from numa")
        self.assertEqual(judge(good, qemu=numa_argv, acpi=numa_acpi, topo=[numa_topo[0], topo_good[1]]),
                         "topology numa differs from numa")
        self.assertEqual(judge(good, acpi=numa_acpi, topo=numa_topo), "ACPI madt differs from q35")
        for other in ([*argv, *x86.NUMA_ARGS[:-2]], [*argv, *x86.NUMA_ARGS[2:]],
                      [*argv, *x86.NUMA_ARGS, "-smp", "2"], [*argv, *x86.NUMA_ARGS, "-numa", "node"],
                      [*argv, "-smp", "2", *x86.NUMA_ARGS], [*argv, "-numa", "node", *x86.NUMA_ARGS],
                      [*argv, *x86.NUMA_ARGS[2:], *x86.NUMA_ARGS[:2]]):
            self.assertEqual(judge(good, qemu=other, acpi=numa_acpi, topo=numa_topo), "invalid expectation")
        self.assertEqual(judge(good, qemu=[*argv, "-smp", "2"]), "invalid expectation")
        # With no disk on the machine nothing is claimed or read.
        no_disk = [r for r in rows if not r[1].startswith("1af4:1001 ")]
        self.assertIsNone(judge(pci(no_disk), tuple(i for _, i in no_disk)))
        self.assertIsNotNone(judge(pci(no_disk, claimed=claim()), tuple(i for _, i in no_disk)))
        self.assertIsNotNone(judge(pci(no_disk, got=read()), tuple(i for _, i in no_disk)))
        self.assertIsNotNone(judge(pci(no_disk, irqd=irq_line()), tuple(i for _, i in no_disk)))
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
        self.assertIsNone(judge(pci(no_nic), tuple(i for _, i in no_nic), qemu=["qemu", *vectors]))
        self.assertIsNotNone(judge(pci(no_nic, nicd=nic_line()), tuple(i for _, i in no_nic)))
        self.assertIsNotNone(judge(pci(no_nic, arpd=arp_line()), tuple(i for _, i in no_nic)))
        self.assertIsNotNone(judge(pci(no_nic, nic_capd=caps_line("00:04.0", 6)), tuple(i for _, i in no_nic),
                                   qemu=["qemu", *vectors]))
        # The MAC address is the one QEMU's argv gave the case's one network function.
        self.assertEqual(judge(good, qemu=[]), "network function without the MAC address the case gave it")
        self.assertIsNotNone(judge(good, qemu=[*argv, argv[-1]]))
        self.assertIsNotNone(judge(good, qemu=[a.replace(mac, "52:54:00:ab:cd:ee") for a in argv]))
        self.assertIsNotNone(judge(good, qemu=[a.replace(",romfile=", "") for a in argv]))
        self.assertEqual(x86.argv_mac(argv), mac)
        # Each MSI-X table size is the one QEMU's argv gave the function's device type: none of
        # them QEMU's default, and a type given twice counts as not given.
        self.assertEqual(x86.vector_args(), vectors)
        self.assertEqual(x86.argv_vectors(argv), x86.MSIX_VECTORS)
        self.assertEqual(x86.MSIX_VECTORS, {"virtio-blk-pci": 5, "virtio-net-pci": 6, "virtio-serial-pci": 7})
        self.assertEqual(x86.argv_vectors([*argv, "-global", "virtio-blk-pci.vectors=5"]),
                         {"virtio-net-pci": 6, "virtio-serial-pci": 7})
        for other in ([a for a in argv if a != "virtio-blk-pci.vectors=5"],
                      [a.replace("blk-pci.vectors=5", "blk-pci.vectors=4") for a in argv],
                      [*argv, "-global", "virtio-blk-pci.vectors=5"],
                      [a.replace("net-pci.vectors=6", "net-pci.vectors=7") for a in argv],
                      [a.replace("serial-pci.vectors=7", "serial-pci.vectors=6") for a in argv],
                      [a.replace("-global", "-set") for a in argv]):
            self.assertIsNotNone(judge(good, qemu=other))
        # The capability IDs in another order, the table in another listed BAR, and pending bits
        # ending at their BAR's last byte pass.
        self.assertIsNone(judge(pci(rows, capd=capped("00:03.0", "table=bar1+0x0 pba=bar1+0xff8 ok"))))
        self.assertIsNone(judge(pci(rows, capd=capped("00:03.0", "table=bar4+0x0 pba=bar1+0x800 ok")
                                    .replace("caps=11,09,09,09,09,09", "caps=09,09,09,09,09,11"))))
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
        # Every case gets the console, its file beside the case's image; QEMU's file must end with
        # exactly the guest's line, once, after only the firmware's text.
        self.assertEqual((x86.VIRTIO_CONSOLE, x86.VIRTIO_CONSOLE in x86.Q35_INVENTORY,
                          x86.VIRTIO_CONSOLE in arm.VIRT_INVENTORY), ("1af4:1003 078000", True, True))
        self.assertEqual(x86.case_inventory(x86.Q35_INVENTORY, rng).count(x86.VIRTIO_CONSOLE), 1)
        self.assertIsNone(judge(good, console=line_bytes))
        for damaged_file in (None, b"", line_bytes[:-1], line_bytes + b"\r\n", line_bytes * 2,
                             b"FOS_CONSOLE:early\r\n" + line_bytes, line_bytes.replace(b"one", b"old"),
                             x86.console_line("aarch64", "one"), console_file + b"x"):
            self.assertEqual(judge(good, console=damaged_file),
                             "console file does not end with exactly the guest's line", damaged_file)
        # With no console nothing is claimed or printed, and no file is read.
        no_con = [r for r in rows if not r[1].startswith("1af4:1003 ")]
        self.assertIsNone(judge(pci(no_con), tuple(i for _, i in no_con), console=None))
        self.assertIsNotNone(judge(pci(no_con, cond=con_line()), tuple(i for _, i in no_con), console=None))
        self.assertIsNotNone(judge(pci(no_con, printedd=printed_line()), tuple(i for _, i in no_con),
                                   console=None))
        with tempfile.TemporaryDirectory() as scratch:
            image = Path(scratch) / "case.img"
            code = image.parent / "OVMF_CODE.fd"
            # Construct a minimal fresh EDK2 authenticated-format variable store + FTW working block.
            store_body = 512
            ftw_queue = 64
            fv_len = 100 + store_body + 32 + ftw_queue
            fresh_hdr = bytearray(100)
            fresh_hdr[32:40] = fv_len.to_bytes(8, "little")
            fresh_hdr[40:44] = b"_FVH"
            fresh_hdr[48:50] = b"H\0"
            fresh_hdr[72:88] = x86.EDK2_AUTH_VAR_STORE_GUID
            fresh_hdr[88:92] = (store_body + 28).to_bytes(4, "little")
            fresh_hdr[92:94] = b"\x5a\xfe"
            fresh_ftw = bytearray(32)
            fresh_ftw[0:16] = x86.EDK2_FTW_WORKING_GUID
            fresh_ftw[20] = 0xfe
            fresh_ftw[24:32] = ftw_queue.to_bytes(8, "little")
            fresh_store = bytes(fresh_hdr) + b"\xff" * store_body + bytes(fresh_ftw) + b"\xff" * ftw_queue
            vars_tpl = image.parent / "OVMF_VARS.fd"
            vars_tpl.write_bytes(fresh_store)
            vars_drive = x86.firmware_vars("x86_64", str(code), image)
            variables = image.with_suffix(".vars")
            self.assertEqual(vars_drive, ["-drive", f"if=pflash,format=raw,snapshot=on,file={variables}"])
            self.assertEqual(variables.read_bytes(), fresh_store)
            # Refuses overwrite if the case's .vars file already exists.
            with self.assertRaises(FileExistsError):
                x86.firmware_vars("x86_64", str(code), image)
            self.assertEqual(variables.read_bytes(), fresh_store)
            # Explicit persist=True omits snapshot=on (used only when harness inspects NVRAM output).
            persist_img = image.parent / "persist.img"
            self.assertEqual(
                x86.firmware_vars("x86_64", str(code), persist_img, persist=True),
                ["-drive", f"if=pflash,format=raw,file={persist_img.with_suffix('.vars')}"],
            )
            # fos-zzfwd seeded controls: torn variable header, corrupt header, or dirty FTW queue
            # must be refused BEFORE QEMU starts without creating any .vars copy.
            torn_store = bytearray(fresh_store)
            torn_store[100:160] = struct.pack("<HBBI28xII16s", 0x55aa, 0x3f, 0, 7, 0, 0, bytes(16))
            vars_tpl.write_bytes(bytes(torn_store))
            bad_img = image.parent / "bad-torn.img"
            with self.assertRaisesRegex(ValueError, "fresh EDK2 variable store"):
                x86.firmware_vars("x86_64", str(code), bad_img)
            self.assertFalse(bad_img.with_suffix(".vars").exists())
            dirty_ftw = bytearray(fresh_store)
            dirty_ftw[100 + store_body + 32] = 0x55
            vars_tpl.write_bytes(bytes(dirty_ftw))
            bad_ftw_img = image.parent / "bad-ftw.img"
            with self.assertRaisesRegex(ValueError, "dirty EDK2 FTW working block"):
                x86.firmware_vars("x86_64", str(code), bad_ftw_img)
            self.assertFalse(bad_ftw_img.with_suffix(".vars").exists())
            bad_ftw_state = bytearray(fresh_store)
            bad_ftw_state[100 + store_body + 20] = 0xfc
            vars_tpl.write_bytes(bytes(bad_ftw_state))
            with self.assertRaisesRegex(ValueError, "corrupted EDK2 FTW working block"):
                x86.firmware_vars("x86_64", str(code), image.parent / "bad-ftw-state.img")
            vars_tpl.write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "unsupported EDK2 variable store"):
                x86.firmware_vars("x86_64", str(code), image.parent / "bad-hdr.img")
            self.assertEqual(x86.console_args(image),
                             ["-device", "virtio-serial-pci,id=vs0", "-chardev",
                              f"file,id=vcon0,path={image}.console", "-device", "virtconsole,bus=vs0.0,chardev=vcon0"])
            # A file already there is refused before QEMU starts.
            Path(f"{image}.console").write_bytes(line_bytes)
            with self.assertRaisesRegex(ValueError, "console file already exists"):
                x86.run_qemu_case("x86_64", "q35", "/nonexistent/qemu", "fw.fd", image, "qemu64", [], "one")
            # QEMU gets the console, and the file it writes is what the judge reads.
            fake = Path(scratch) / "fake-qemu"
            fake.write_text("#!/usr/bin/env python3\nimport sys\n"
                            "path = [a for a in sys.argv if a.startswith('file,id=vcon0,path=')][0][19:]\n"
                            "open(path, 'wb').write(b'firmware\\r\\nguest\\n')\n"
                            "sys.stdout.write('FOS_PCI:caps x\\r\\n FOS_ACPI:madt y\\r\\nnoise FOS_ACPI:z\\n'\n"
                            "                 'FOS_TOPO:cpus t\\r\\nnoise FOS_TOPO:u\\n')\n")
            fake.chmod(0o755)
            other = Path(scratch) / "other.img"
            res = x86.run_qemu_case("aarch64", "virt", str(fake), "fw.fd", other, "max", [], "one")
            self.assertEqual(res["console"], b"firmware\r\nguest\n")
            # Serial lines are sorted by prefix; one inside other text is not a line of its own.
            self.assertEqual((res["pci_lines"], res["acpi_lines"], res["topology_lines"]),
                             (["FOS_PCI:caps x"], ["FOS_ACPI:madt y"], ["FOS_TOPO:cpus t"]))
            self.assertEqual(x86.argv_vectors(res["argv"]), x86.MSIX_VECTORS)
            at = res["argv"].index("virtio-serial-pci,id=vs0") - 1
            self.assertEqual(res["argv"][at:at + 6], x86.console_args(other))
        for damaged in (
            [], good[:-1], [*good[:-2], good[-1]], [*good[:-3], good[-1]], [*good[:-4], good[-1]],
            [*good[:-3], *good[-2:]], [*good[:-4], *good[-2:]],
            [*good[:-4], *good[-3:]], [*good[:-4], good[-3], good[-4], *good[-2:]],
            [*good[:-3], good[-2], good[-3], good[-1]], [*good[:-7], *good[-6:]], [*good[:-8], *good[-7:]],
            [*good[:-9], *good[-8:]], [*good[:-10], *good[-9:]], [*good[:-11], *good[-10:]],
            [*good[:-12], *good[-11:]], [*good[:-12], good[-11], good[-12], *good[-10:]],
            [*good[:-10], good[-9], good[-10], *good[-8:]], [*good[:-8], good[-7], good[-8], *good[-6:]],
            # The MSI-X line follows the read: missing, or swapped with either neighbour.
            [*good[:-5], *good[-4:]], [*good[:-6], good[-5], good[-6], *good[-4:]],
            [*good[:-5], good[-4], good[-5], *good[-3:]],
            pci(rows, irqd=f"FOS_PCI:irq {head}at=none ok"),
            pci(rows, irqd=f"FOS_PCI:irq {head}reason=msix_unmapped fail"),
            pci(rows, irqd=f"FOS_PCI:irq {head}reason=probe_no_interrupt fail"),
            pci(rows, irqd=irq_line("00:02.0")),
            pci(rows, irqd=irq_line(rest="entry=1 vector=0x40 deliveries=1 ok")),
            pci(rows, irqd=irq_line(rest="entry=0 vector=0x41 deliveries=1 ok")),
            pci(rows, irqd=irq_line(rest="entry=0 vector=64 deliveries=1 ok")),
            pci(rows, irqd=irq_line(rest="entry=0 vector=0x40 deliveries=0 ok")),
            pci(rows, irqd=irq_line(rest="entry=0 vector=0x40 deliveries=2 ok")),
            pci(rows, irqd=irq_line(rest="entry=0 vector=0x40 deliveries=01 ok")),
            pci(rows, irqd=irq_line(rest="entry=0 vector=0x40 ok")),
            pci(rows, irqd=irq_line(rest="entry=0 vector=0x40 deliveries=1 fail")),
            pci(rows, irqd=irq_line(rest="entry=0 vector=0x40 deliveries=1 private=CANARY ok")),
            pci(rows, irqd=irq_line() + " trailing"),
            pci(rows, irqd=irq_line().replace("FOS_PCI:irq", "FOS_PCI:read")),
            # Each claim line is followed by its function's capabilities and MSI-X placement.
            pci(rows, capd=f"FOS_PCI:caps {head}at=none ok"),
            pci(rows, capd=f"FOS_PCI:caps {head}reason=caps_loop fail"),
            pci(rows, capd=caps_line("00:04.0", 5)),
            pci(rows, capd=caps_line("00:03.0", 6)),
            pci(rows, capd=caps_line("00:03.0", 5, "caps=09,09,09,09,09 msix=none ok")),
            pci(rows, capd=caps_line("00:03.0", 5, "caps=none msix=none ok")),
            pci(rows, capd=caps_line("00:03.0", 5, "caps=09,09,09,09,09 msix=5 table=bar1+0x0 pba=bar1+0x800 ok")),
            pci(rows, capd=caps_line("00:03.0", 5).replace("caps=11,", "caps=11,10,")),
            pci(rows, capd=caps_line("00:03.0", 5).replace("caps=11,09,", "caps=11,11,")),
            pci(rows, capd=capped("00:03.0", "table=bar0+0x0 pba=bar1+0x800 ok")),
            pci(rows, capd=capped("00:03.0", "table=bar1+0x0 pba=bar2+0x800 ok")),
            pci(rows, capd=capped("00:03.0", "table=bar1+0xfb8 pba=bar1+0x800 ok")),
            pci(rows, capd=capped("00:03.0", "table=bar1+0x0 pba=bar1+0x1000 ok")),
            pci(rows, capd=capped("00:03.0", "table=bar1+0x0 pba=bar1+0x48 ok")),
            pci(rows, capd=capped("00:03.0", "table=bar1+0x4 pba=bar1+0x800 ok")),
            pci(rows, capd=capped("00:03.0", "table=bar1+0x0 pba=bar1+0x800 fail")),
            pci(rows, capd=capped("00:03.0", "table=bar1+0x0 pba=bar1+0x800 private=CANARY ok")),
            pci(rows, capd=capped("00:03.0", "table=bar1+0x0 pba=bar1+0X800 ok")),
            pci(rows, capd=caps_line("00:03.0", 5).replace("msix=5", "msix=05")),
            pci(rows, capd=caps_line("00:03.0", 5) + " trailing"),
            pci(rows, capd=caps_line("00:03.0", 5).replace("FOS_PCI:caps", "FOS_PCI:claim")),
            pci(rows, nic_capd=caps_line("00:04.0", 5)),
            pci(rows, nic_capd=f"FOS_PCI:caps {head}at=none ok"),
            pci(rows, con_capd=caps_line("00:05.0", 6)),
            pci(rows, con_capd=caps_line("00:04.0", 7)),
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
            [*good[:-3], good[-3].replace("FOS_PCI:write", "FOS_PCI:volume"), *good[-2:]],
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
            pci(rows, quiet=f"FOS_PCI:quiesce {head}functions=8 bus_master=0 ok"),
            pci(rows, quiet=f"FOS_PCI:quiesce {head}functions=9 bus_master=1 ok"),
            pci(rows, f"FOS_PCI:inventory {head}reason=window_unmapped fail"),
            pci(rows, f"FOS_PCI:inventory {head}windows=1 functions=8 ok"),
            pci(rows, f"FOS_PCI:inventory {head}windows=2 functions=9 ok"),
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
            pci(rows, cond=f"FOS_PCI:console {head}reason=bars_unmapped fail"),
            pci(rows, cond=f"FOS_PCI:console {head}at=none ok"),
            pci(rows, cond=con_line("00:04.0")),
            pci(rows, cond=con_line().replace("id=1af4:1003", "id=1af4:1000")),
            pci(rows, cond=con_line().replace("FOS_PCI:console", "FOS_PCI:nic")),
            pci(rows, cond=con_line(rest=f"{con_bars} command=0x0007 ok")),
            pci(rows, cond=con_line(rest=f"{con_bars.replace('@0xc000008000', '@none')} command=0x0003 ok")),
            pci(rows, cond=con_line(rest=f"{con_bars} command=0x0003 private=CANARY ok")),
            pci(rows, printedd=f"FOS_PCI:printed {head}reason=probe_timeout fail"),
            pci(rows, printedd=f"FOS_PCI:printed {head}reason=console_bus_master fail"),
            pci(rows, printedd=f"FOS_PCI:printed {head}at=none ok"),
            pci(rows, printedd=printed_line("00:04.0")),
            pci(rows, printedd=printed_line(rest=shown.replace(f"bytes={len(line_bytes)}",
                                                               f"bytes={len(line_bytes) - 1}"))),
            pci(rows, printedd=printed_line(rest=shown.replace(f"{x86.fnv1a64(line_bytes):016x}",
                                                               f"{x86.fnv1a64(line_bytes) ^ 1:016x}"))),
            pci(rows, printedd=printed_line(rest=shown.replace(" ok", " fail"))),
            pci(rows, printedd=printed_line(rest=shown + " trailing")),
            pci(rows, printedd=printed_line(rest=shown.replace(" ok", " private=CANARY ok"))),
            [*good[:-3], good[-1], *good[-3:-1]],
            [*good[:-1], good[-2]], [*good[:-2], good[-1], good[-2]],
            [*good[:-7], good[-6], good[-7], *good[-5:]], [*good[:-6], *good[-5:]],
            # A malformed line counted in an otherwise exact list.
            [*good[:-14], good[0].replace("00:00.0 id", "00:00.0 bad id"),
             f"FOS_PCI:inventory {head}windows=1 functions=10 ok",
             f"FOS_PCI:quiesce {head}functions=10 bus_master=0 ok", *good[-12:]],
        ):
            self.assertIsNotNone(judge(damaged))

        # Arm's virt boots list the host bridge and the disk under its own head.
        # A BAR past Arm's 39-bit identity map is reached in the last gigabyte.
        arm_rows = [("00:00.0", "1b36:0008 060000"), ("00:01.0", "1af4:1001 010000"),
                    ("00:02.0", "1af4:1000 020000"), ("00:03.0", "1af4:1003 078000")]
        arm_bars = "bar1=0x10000000+0x1000@0x10000000 bar4=0x8000000000+0x4000@0x7fc0000000"
        arm_nic_bars = "bar1=0x10001000+0x1000@0x10001000 bar4=0x8000004000+0x4000@0x7fc0004000"
        arm_con_bars = "bar1=0x10002000+0x1000@0x10002000 bar4=0x8000008000+0x4000@0x7fc0008000"
        arm_line = x86.console_line("aarch64", "one")
        arm_shown = f"bytes={len(arm_line)} fnv1a64={x86.fnv1a64(arm_line):016x} ok"
        # Arm routes no MSI-X yet: its line says so.
        arm_good = [line.replace("arch=x86_64", "arch=aarch64")
                    for line in pci(arm_rows, claimed=claim("00:01.0", f"{arm_bars} command=0x0003 ok"),
                                    nicd=nic_line("00:02.0", f"{arm_nic_bars} command=0x0003 ok"),
                                    cond=con_line("00:03.0", f"{arm_con_bars} command=0x0003 ok"),
                                    printedd=printed_line("00:03.0", arm_shown),
                                    irqd=f"FOS_PCI:irq {head}at=none ok")]
        low_remap = arm_good[-12].replace("0x8000000000+", "0x4000000000+")
        far_remap = arm_good[-12].replace("@0x7fc0000000", "@0x8000000000")
        # The network function's and the console's BAR4 too are reached only through the remap
        # gigabyte.
        nic_in_place = arm_good[-10].replace("@0x7fc0004000", "@0x8000004000")
        con_in_place = arm_good[-8].replace("@0x7fc0008000", "@0x8000008000")
        arm_routed = irq_line("00:01.0").replace("arch=x86_64", "arch=aarch64")
        # FRM.07: virt's one processor, placed from its PPTT with no SRAT, and reported just after
        # the timer stage. Its argv names the machine, as the harness's does.
        arm_argv = ["qemu", "-machine", "virt,gic-version=3", *argv[1:]]
        arm_topo = ["FOS_TOPO:cpus arch=aarch64 attempt=one source=pptt cpus=1 packages=1 clusters=1 cores=1 "
                    "boot=0x0 tiers=unread ok", "FOS_TOPO:numa arch=aarch64 attempt=one nodes=1 srat=none ok"]
        arm_one = "FOS_SMP:start arch=aarch64 attempt=one listed=1 started=0 online=1 ok"
        arm_smp = [("FOS_BOOT:timer", arm_one)]
        for lines, inventory, arch, verdict in (
            (arm_good, arm.VIRT_INVENTORY, "aarch64", True),
            ([*arm_good[:-12], low_remap, *arm_good[-11:]], arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-12], far_remap, *arm_good[-11:]], arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-10], nic_in_place, *arm_good[-9:]], arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-8], con_in_place, *arm_good[-7:]], arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-11], arm_good[-11].replace("at=0000:00:01.0", "at=0000:00:02.0"), *arm_good[-10:]],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-7], arm_good[-7].replace("msix=7", "msix=6"), *arm_good[-6:]],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-6], arm_good[-6].replace("at=0000:00:01.0", "at=0000:00:04.0"), *arm_good[-5:]],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-5], arm_routed, *arm_good[-4:]], arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-5], *arm_good[-4:]], arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-4], arm_good[-4].replace("at=0000:00:01.0", "at=0000:00:04.0"), *arm_good[-3:]],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-3], arm_good[-3].replace("at=0000:00:01.0", "at=0000:00:04.0"), *arm_good[-2:]],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-2], arm_good[-2].replace("at=0000:00:02.0", "at=0000:00:04.0"), arm_good[-1]],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([*arm_good[:-1], arm_good[-1].replace("at=0000:00:03.0", "at=0000:00:02.0")], arm.VIRT_INVENTORY,
             "aarch64", False),
            ([*arm_good[:-1], printed_line("00:03.0", shown).replace("arch=x86_64", "arch=aarch64")],
             arm.VIRT_INVENTORY, "aarch64", False),
            ([line.replace("arch=aarch64", "arch=x86_64") for line in arm_good], arm.VIRT_INVENTORY,
             "x86_64", False),
            (pci(arm_rows), arm.VIRT_INVENTORY, "aarch64", False),
            (arm_good, arm.VIRT_INVENTORY, "x86_64", False),
            (arm_good, expected, "aarch64", False),
            (arm_good[1:], arm.VIRT_INVENTORY, "aarch64", False),
            (arm_good[:-1], arm.VIRT_INVENTORY, "aarch64", False),
        ):
            result = dict(timed_out=False, returncode=0, marker_lines=[], pci_lines=lines,
                          judged=dict(verdict="passed", stages_passed=[]), argv=arm_argv, smp=arm_smp,
                          topology_lines=arm_topo, timer_lines=arm_timer if arch == "aarch64" else timer_good,
                          threads_lines=[threads_good(arch, 1)], programs_lines=[programs_good(arch, 1)],
                          proc_lines=[f"FOS_PROC:exit arch={arch} attempt=one {x86.LOADED_FACTS}"],
                          refused_lines=[line.replace("arch=x86_64", f"arch={arch}") for line in refused_good[:2]],
                          console=b"BdsDxe: starting Boot0001\r\n" + x86.console_line(arch, "one"))
            self.assertEqual(arm.case_divergence(result, arch, "one", "pass", (), inventory, (sector, volume, part))
                             is None, verdict)
        # aarch64 reports its ACPI through FOS_OQ60 probes only: a FOS_ACPI line there is a defect.
        stray = dict(timed_out=False, returncode=0, marker_lines=[], pci_lines=arm_good,
                     acpi_lines=["FOS_ACPI:madt arch=aarch64 attempt=one at=none ok"],
                     judged=dict(verdict="passed", stages_passed=[]), argv=arm_argv, topology_lines=arm_topo,
                     proc_lines=[f"FOS_PROC:exit arch=aarch64 attempt=one {x86.LOADED_FACTS}"],
                     refused_lines=[line.replace("arch=x86_64", "arch=aarch64") for line in refused_good[:2]],
                     console=b"BdsDxe: starting Boot0001\r\n" + x86.console_line("aarch64", "one"))
        self.assertEqual(arm.case_divergence(stray, "aarch64", "one", "pass", (), arm.VIRT_INVENTORY,
                                             (sector, volume, part)), "ACPI platform line on aarch64")
        # FRM.07 on virt: one start of every processor the case configured, just after the timer
        # stage, under aarch64's own name.
        stray = dict(stray, acpi_lines=[], smp=arm_smp, timer_lines=arm_timer,
                     threads_lines=[threads_good("aarch64", 1)], programs_lines=[programs_good("aarch64", 1)])
        self.assertIsNone(arm.case_divergence(stray, "aarch64", "one", "pass", (), arm.VIRT_INVENTORY,
                                              (sector, volume, part)))
        for lines, problem in wrong_timers(arm_timer[0], timer_good[0]):
            self.assertEqual(arm.case_divergence(dict(stray, timer_lines=lines), "aarch64", "one", "pass", (),
                                                 arm.VIRT_INVENTORY, (sector, volume, part)), problem)
        for proc in ([], [stray["proc_lines"][0].replace("arch=aarch64", "arch=x86_64")],
                     [stray["proc_lines"][0].replace("status=0", "status=1")]):
            self.assertEqual(arm.case_divergence(dict(stray, proc_lines=proc), "aarch64", "one", "pass", (),
                                                 arm.VIRT_INVENTORY, (sector, volume, part)),
                             "loaded program line missing, repeated or different")
        four = arm_one.replace("listed=1 started=0 online=1", "listed=4 started=3 online=4")
        smp_argv = [*arm_argv, *x86.VIRT_SMP_ARGS]
        four_topo = [arm_topo[0].replace("cpus=1 packages=1 clusters=1 cores=1",
                                         "cpus=4 packages=1 clusters=1 cores=4"), arm_topo[1]]
        self.assertNotEqual(four_topo, arm_topo)
        self.assertIsNone(arm.case_divergence(dict(stray, argv=smp_argv, smp=[("FOS_BOOT:timer", four)],
                                                   topology_lines=four_topo,
                                                   threads_lines=[threads_good("aarch64", 4)],
                                                   programs_lines=[programs_good("aarch64", 4)]),
                                              "aarch64", "one", "pass", (), arm.VIRT_INVENTORY,
                                              (sector, volume, part)))
        # FRM.07 on virt: its processors and nodes, once each and in order, as the description the
        # boot took gives them: the PPTT and SRAT under ACPI, the cpu-map and numa-node-id with
        # acpi=off. Two sockets of one cluster of two cores of two threads, over two nodes, give
        # eight processors in four cores.
        tree_argv = ["qemu", "-machine", "virt,gic-version=3,acpi=off", *argv[1:]]
        tree_topo = [arm_topo[0].replace("source=pptt", "source=cpu-map"),
                     arm_topo[1].replace("srat=none", "numa-node-id=none")]
        eight = arm_one.replace("listed=1 started=0 online=1", "listed=8 started=7 online=8")
        eight_topo = [arm_topo[0].replace("cpus=1 packages=1 clusters=1 cores=1",
                                          "cpus=8 packages=2 clusters=2 cores=4"),
                      "FOS_TOPO:numa arch=aarch64 attempt=one nodes=2 ids=0,1 cpus=4,4 "
                      "memory=0x8000000,0x1000000 distances=10,21/21,10 ok"]
        eight_tree = [eight_topo[0].replace("source=pptt", "source=cpu-map"), eight_topo[1]]
        for qemu, topo, smp in (
            (tree_argv, tree_topo, arm_smp),
            (["qemu", "-machine", "virt", *argv[1:]], arm_topo, arm_smp),
            ([*tree_argv, *x86.VIRT_SMP_ARGS], [four_topo[0].replace("source=pptt", "source=cpu-map"),
                                                tree_topo[1]], [("FOS_BOOT:timer", four)]),
            ([*arm_argv, *x86.VIRT_NUMA_ARGS], eight_topo, [("FOS_BOOT:timer", eight)]),
            ([*tree_argv, *x86.VIRT_NUMA_ARGS], eight_tree, [("FOS_BOOT:timer", eight)]),
        ):
            cpus = {arm_one: 1, four: 4, eight: 8}[smp[0][1]]
            self.assertIsNone(arm.case_divergence(dict(stray, argv=qemu, topology_lines=topo, smp=smp,
                                                       threads_lines=[threads_good("aarch64", cpus)],
                                                       programs_lines=[programs_good("aarch64", cpus)]),
                                                  "aarch64", "one", "pass", (), arm.VIRT_INVENTORY,
                                                  (sector, volume, part)), qemu)
        numa_arm = [*arm_argv, *x86.VIRT_NUMA_ARGS]
        for qemu, topo, problem in (
            (arm_argv, [], "topology lines missing or repeated"),
            (arm_argv, arm_topo[:1], "topology lines missing or repeated"),
            (arm_argv, [*arm_topo, arm_topo[1]], "topology lines missing or repeated"),
            (arm_argv, arm_topo[::-1], "topology cpus differs from virt"),
            (arm_argv, tree_topo, "topology cpus differs from virt"),
            (tree_argv, arm_topo, "topology cpus differs from virt"),
            (arm_argv, [arm_topo[0], tree_topo[1]], "topology numa differs from virt"),
            (tree_argv, [tree_topo[0], arm_topo[1]], "topology numa differs from virt"),
            (arm_argv, [line.replace("attempt=one", "attempt=old") for line in arm_topo],
             "topology cpus differs from virt"),
            (arm_argv, [arm_topo[0].replace("arch=aarch64", "arch=x86_64"), arm_topo[1]],
             "topology cpus differs from virt"),
            (arm_argv, [arm_topo[0].replace("boot=0x0", "boot=0x1"), arm_topo[1]],
             "topology cpus differs from virt"),
            (arm_argv, [arm_topo[0].replace("tiers=unread", "tiers=uniform"), arm_topo[1]],
             "topology cpus differs from virt"),
            (arm_argv, [arm_topo[0].split(" cpus=")[0] + " reason=absent fail", arm_topo[1]],
             "topology cpus differs from virt"),
            (arm_argv, [arm_topo[0], arm_topo[1].replace("nodes=1 srat=none ok", "reason=srat_length fail")],
             "topology numa differs from virt"),
            (smp_argv, arm_topo, "topology cpus differs from virt"),
            (numa_arm, four_topo, "topology cpus differs from virt"),
            (numa_arm, [eight_topo[0], arm_topo[1]], "topology numa differs from virt"),
            (numa_arm, [eight_topo[0], eight_topo[1].replace("distances=10,21/21,10", "distances=none")],
             "topology numa differs from virt"),
            # The expectation holds only for the machines it describes.
            (["qemu", *argv[1:]], arm_topo, "invalid expectation"),
            (["qemu", "-machine", "virt", "-machine", "virt", *argv[1:]], arm_topo, "invalid expectation"),
            ([*arm_argv, "-smp", "8"], arm_topo, "invalid expectation"),
            ([*arm_argv, *x86.VIRT_NUMA_ARGS[:-2]], eight_topo, "invalid expectation"),
            ([*numa_arm, "-numa", "node"], eight_topo, "invalid expectation"),
            ([*x86.VIRT_NUMA_ARGS, *arm_argv], eight_topo, "invalid expectation"),
        ):
            self.assertEqual(arm.case_divergence(dict(stray, argv=qemu, topology_lines=topo, smp=arm_smp),
                                                 "aarch64", "one", "pass", (), arm.VIRT_INVENTORY,
                                                 (sector, volume, part)), problem, (qemu, topo))
        for qemu, report, problem in (
            (arm_argv, smp_good, "SMP start differs from virt/1"),
            (arm_argv, [], "SMP start differs from virt/1"),
            (arm_argv, arm_smp * 2, "SMP start differs from virt/1"),
            (arm_argv, [("FOS_BOOT:ready", arm_one)], "SMP start differs from virt/1"),
            (arm_argv, [("FOS_BOOT:timer", four)], "SMP start differs from virt/1"),
            (smp_argv, arm_smp, "SMP start differs from virt/4"),
            (smp_argv, [("FOS_BOOT:timer", four.replace("ok", "missing=1 first_missing=3 fail"))],
             "SMP start differs from virt/4"),
            (smp_argv, [("FOS_BOOT:timer", four.replace("started=3 online=4", "started=2 online=3"))],
             "SMP start differs from virt/4"),
            (smp_argv, [("FOS_BOOT:timer", four.replace("one ", "old "))], "SMP start differs from virt/4"),
            (numa_arm, [("FOS_BOOT:timer", four)], "SMP start differs from virt/8"),
            (numa_arm, [("FOS_BOOT:timer", eight.replace("started=7", "started=6"))],
             "SMP start differs from virt/8"),
            ([*arm_argv, "-smp", "2"], arm_smp, "invalid expectation"),
            ([*smp_argv, *x86.VIRT_SMP_ARGS], [("FOS_BOOT:timer", four)], "invalid expectation"),
            ([*x86.VIRT_SMP_ARGS, *arm_argv], arm_smp, "invalid expectation"),
            ([*smp_argv, "-numa", "node"], [("FOS_BOOT:timer", four)], "invalid expectation"),
        ):
            topo = four_topo if qemu == smp_argv else eight_topo if qemu == numa_arm else arm_topo
            self.assertEqual(arm.case_divergence(dict(stray, argv=qemu, smp=report, topology_lines=topo),
                                                 "aarch64", "one", "pass", (), arm.VIRT_INVENTORY,
                                                 (sector, volume, part)), problem)

    def test_kernel_threads_are_judged_by_what_the_boot_was_given(self) -> None:
        # fos-gmu0o.3.2: each altered line is one way in which the guest's threads can have gone wrong.
        import test_frm02_e2e as x86

        for arch in ("x86_64", "aarch64"):
            for cpus in THREADS_GOOD:
                line = threads_good(arch, cpus)
                sockets = 2 if cpus >= 8 else 1
                self.assertIsNone(x86.threads_divergence([line], arch, "one", cpus, sockets=sockets), (arch, cpus))
                if sockets == 2:
                    # A scheduler that takes both sockets for one, in either way.
                    sides = ",".join(str(cpu - cpu % (cpus // 2)) for cpu in range(cpus))
                    for name in ("domains", "nodes"):
                        flat = ",".join("0" * cpus)
                        self.assertEqual(x86.threads_divergence([line.replace(f"{name}={sides}", f"{name}={flat}")],
                                                                arch, "one", cpus, sockets=2),
                                         f"threads {name}={flat}, not {sides}")
        good = threads_good("x86_64", 4)
        self.assertEqual(x86.threads_lines(f"noise {good}\n {good}\r\nFOS_SCHED:smp x\n"), [good])
        # A processor that hears no calls can also keep every thread where it is.
        deaf = good.replace("moved=7", "moved=0").replace("reached=5,1,30,34", "reached=5,1,30,0")
        self.assertEqual(x86.threads_divergence([deaf], "x86_64", "one", 4),
                         "threads reached=5,1,30,0 with 4 of 4 processors")
        for old, new, problem in (
            ("arch=x86_64", "arch=aarch64", "threads arch=aarch64, not x86_64"),
            ("attempt=one", "attempt=old", "threads attempt=old, not one"),
            ("listed=4", "listed=5", "threads listed=5, not 4"),
            (" cpus=4", " cpus=3", "threads cpus=3, not 4"),
            ("online=0xf", "online=0x7", "threads online=0x7, not 0xf"),
            ("workers=8", "workers=2", "threads workers=2, not 8"),
            ("rounds=8", "rounds=1", "threads rounds=1, not 8"),
            ("seed=1", "seed=2", "threads seed=2, not 1"),
            ("done=64/64", "done=63/64", "threads done=63, not 64"),
            ("done=64/64", "done=63/63", "threads done=63, not 64"),
            ("done=64/64", "done=65/65", "threads done=65, not 64"),
            ("count=64", "count=63", "threads count=63, not 64"),
            ("moved=7", "moved=0", "threads moved=0 timed=9 on 4 processors"),
            ("timed=9", "timed=0", "threads moved=7 timed=0 on 4 processors"),
            ("reached=5,1,30,34", "reached=5,1,30,0", "threads reached=5,1,30,0 with 4 of 4 processors"),
            ("objects=6", "objects=5", "threads objects=5 calls=530 for 8 workers and 8 rounds"),
            ("calls=530", "calls=385", "threads objects=6 calls=385 for 8 workers and 8 rounds"),
            ("calls=530", "calls=641", "threads objects=6 calls=641 for 8 workers and 8 rounds"),
            ("first=none", "first=3/7/0x1/0x2/0x3", "threads object differs from its model at 3/7/0x1/0x2/0x3"),
            ("first=none", "first=0/1/0x1/0x2/late", "threads object differs from its model at 0/1/0x1/0x2/late"),
            ("dispatched=20,18,1,15", "dispatched=20,18,0,15", "threads dispatched=20,18,0,15 with 4 of 4 processors"),
            ("dispatched=20,18,1,15", "dispatched=20,18,1", "threads dispatched=20,18,1 with 4 of 4 processors"),
            ("worked=70,40,1,30", "worked=70,40,31,0", "threads worked=70,40,31,0 with 4 of 4 processors"),
            ("worked=70,40,1,30", "worked=70,40,1,20", "threads worked=70,40,1,20 for 8 workers and 8 rounds"),
            ("regions=3/3", "regions=2/3", "threads regions=2/3, not 3"),
            ("regions=3/3", "regions=2/2", "threads regions=2/2, not 3"),
            ("sliced=5", "sliced=1", "threads sliced=1 cleaned=9,3,0,8 with 4 of 4 processors"),
            ("cleaned=9,3,0,8", "cleaned=9,3,8", "threads sliced=5 cleaned=9,3,8 with 4 of 4 processors"),
            ("cleaned=9,3,0,8", "cleaned=9,3,0,2", "threads sliced=5 cleaned=9,3,0,2 with 4 of 4 processors"),
            ("late=0", "late=4", "threads late=4"),
            ("dirty=0", "dirty=1", "threads dirty=1"),
            ("left=0", "left=1", "threads left=1"),
            ("lives=64/64", "lives=63/64", "threads lives=63/64, not 64"),
            ("lives=64/64", "lives=63/63", "threads lives=63/63, not 64"),
            ("unpaid=0", "unpaid=2", "threads unpaid=2"),
            ("helped=6", "helped=0", "threads helped=0 on 4 processors"),
            ("helped=6", "helped=21", "threads helped=21 on 4 processors"),
            ("domains=0,0,0,0", "domains=0,0,2,2", "threads domains=0,0,2,2, not 0,0,0,0"),
            ("nodes=0,0,0,0", "nodes=0,0,0,3", "threads nodes=0,0,0,3, not 0,0,0,0"),
            ("spare=40", "spare=3", "threads spare=3, fewer than 4 pages of the boot heap"),
            (" ok", " fail", "threads line ends in fail"),
        ):
            self.assertEqual(good.count(old), 1, old)
            self.assertEqual(x86.threads_divergence([good.replace(old, new)], "x86_64", "one", 4), problem)
        # A machine that had to stop, a run that could not begin, a line cut short and one with more.
        head = "FOS_SCHED:threads arch=x86_64 "
        for line in (head + 'cpu=2 attempt=one reason=Work("registers") fail', head + "attempt=one listed=4 reason=clock fail",
                     good.partition(" worked=")[0], good + " ok", good.replace("moved=7", "moved=-7")):
            self.assertEqual(x86.threads_divergence([line], "x86_64", "one", 4), f"threads stopped or malformed: {line}")
        self.assertEqual(x86.threads_divergence([], "x86_64", "one", 4), "0 threads lines")
        self.assertEqual(x86.threads_divergence([good, good], "x86_64", "one", 4), "2 threads lines")
        # One processor cannot move anything. Another plan from BOOT.CFG asks for other work.
        alone = threads_good("aarch64", 1)
        self.assertEqual(x86.threads_divergence([alone.replace("moved=0", "moved=1")], "aarch64", "one", 1),
                         "threads moved=1 on one processor")
        self.assertEqual(x86.threads_divergence([alone.replace("helped=0", "helped=1")], "aarch64", "one", 1),
                         "threads helped=1 on 1 processors")
        self.assertEqual(x86.threads_divergence([alone], "aarch64", "one", 1, plan=(1, 9)), "threads rounds=8, not 9")
        self.assertEqual(x86.threads_divergence([alone], "aarch64", "one", 1, plan=(9, 8)), "threads seed=1, not 9")
        # Two of four listed processors never started: the others do the work, and the line says so.
        two = (good.replace("online=0xf", "online=0x3").replace("dispatched=20,18,1,15", "dispatched=30,28,0,0")
               .replace("worked=70,40,1,30", "worked=100,41,0,0").replace("reached=5,1,30,34", "reached=6,2,0,0")
               .replace("cleaned=9,3,0,8", "cleaned=12,8,0,0"))
        self.assertIsNone(x86.threads_divergence([two], "x86_64", "one", 4, 0b11))
        self.assertEqual(x86.threads_divergence([two], "x86_64", "one", 4), "threads online=0x3, not 0xf")
        self.assertEqual(x86.threads_divergence([good], "x86_64", "one", 4, 0b11), "threads online=0xf, not 0x3")
        self.assertEqual(x86.threads_divergence([two.replace("28,0,0", "27,1,0")], "x86_64", "one", 4, 0b11),
                         "threads dispatched=30,27,1,0 with 2 of 4 processors")
        # One in the middle is missing, and the others keep their numbers.
        gap = (good.replace("online=0xf", "online=0xb").replace("dispatched=20,18,1,15", "dispatched=20,18,0,16")
               .replace("worked=70,40,1,30", "worked=70,40,0,31").replace("reached=5,1,30,34", "reached=5,1,0,34"))
        self.assertIsNone(x86.threads_divergence([gap], "x86_64", "one", 4, 0b1011))
        for line, problem in (
            (gap.replace("5,1,0,34", "5,1,34,0"), "threads reached=5,1,34,0 with 3 of 4 processors"),
            (gap.replace("70,40,0,31", "70,40,31,0"), "threads worked=70,40,31,0 with 3 of 4 processors"),
            (gap.replace("cleaned=9,3,0,8", "cleaned=9,3,8,0"), "threads sliced=5 cleaned=9,3,8,0 with 3 of 4 processors"),
            (gap.replace("online=0xb", "online=0x7"), "threads online=0x7, not 0xb"),
        ):
            self.assertEqual(x86.threads_divergence([line], "x86_64", "one", 4, 0b1011), problem)

    def test_programs_are_judged_by_the_answers_of_the_lab(self) -> None:
        # fos-gmu0o.3.3: each altered line is one way in which programs in address spaces can have gone wrong.
        import test_frm02_e2e as x86

        for arch in ("x86_64", "aarch64"):
            for cpus in PROGRAMS_GOOD:
                self.assertIsNone(x86.programs_divergence([programs_good(arch, cpus)], arch, "one", cpus), (arch, cpus))
        good = programs_good("x86_64", 4)
        self.assertEqual(x86.programs_lines(f"noise {good}\n {good}\r\nFOS_SCHED:smp x\n"), [good])
        for old, new, problem in (
            ("arch=x86_64", "arch=aarch64", "programs arch=aarch64, not x86_64"),
            ("attempt=one", "attempt=old", "programs attempt=old, not one"),
            ("cpus=4", "cpus=3", "programs cpus=3, not 4"),
            ("workers=8", "workers=4", "programs workers=4, not 8"),
            ("families=4", "families=1", "programs families=1, not 4"),
            ("rounds=2", "rounds=1", "programs rounds=1, not 2"),
            ("seed=1", "seed=2", "programs seed=2, not 1"),
            ("steps=272", "steps=271", "programs steps=271, not 272"),
            ("0x8c43768c06efcc17", "0x8c43768c06efcc16", "programs digest=0x8c43768c06efcc16, not 0x8c43768c06efcc17"),
            ("together=300", "together=0", "programs together=0 on 4 processors with 4 families"),
            ("turns=64", "turns=0", "programs turns=0"),
            ("first=none", "first=3/own-again/0x1/0x2", "programs answer differs at 3/own-again/0x1/0x2"),
            ("first=none", "first=records-a-page-too-many", "programs answer differs at records-a-page-too-many"),
            ("tables=0", "tables=1", "programs tables=1, not 0"),
            ("memory=0", "memory=1", "programs memory=1, not 0"),
            ("left=0", "left=1", "programs left=1, not 0"),
            ("refused=0", "refused=1", "programs refused=1, not 0"),
            ("missing=0", "missing=1", "programs missing=1, not 0"),
            ("spare=30", "spare=3", "programs spare=3, fewer than 4 pages of the boot heap"),
            # fos-7pojb: the heap never grows, or beyond its limit.
            ("runs=16", "runs=1", "programs runs=1, not 16"),
            ("runs=16", "runs=17", "programs runs=17, not 16"),
            (" ok", " fail", "programs line ends in fail"),
        ):
            self.assertEqual(good.count(old), 1, old)
            self.assertEqual(x86.programs_divergence([good.replace(old, new)], "x86_64", "one", 4), problem)
        for line in ("FOS_VM:programs arch=x86_64 attempt=one reason=page_records fail", good.partition(" left=")[0],
                     good + " ok", good.replace("turns=64", "turns=-64")):
            self.assertEqual(x86.programs_divergence([line], "x86_64", "one", 4), f"programs stopped or malformed: {line}")
        self.assertEqual(x86.programs_divergence([], "x86_64", "one", 4), "0 programs lines")
        self.assertEqual(x86.programs_divergence([good, good], "x86_64", "one", 4), "2 programs lines")
        alone = programs_good("aarch64", 1)
        self.assertEqual(x86.programs_divergence([alone.replace("together=0", "together=1")], "aarch64", "one", 1),
                         "programs together=1 on 1 processors with 1 families")
        # Two of four listed processors never started: as many workers do the same work.
        two = good.replace("cpus=4", "cpus=2")
        self.assertIsNone(x86.programs_divergence([two], "x86_64", "one", 4, 0b11))
        self.assertEqual(x86.programs_divergence([two], "x86_64", "one", 4), "programs cpus=2, not 4")
        # Nobody knows the answers to another seed beforehand, only how many there are.
        other = good.replace("seed=1", "seed=77").replace("0x8c43768c06efcc17", "0x0123456789abcdef")
        self.assertIsNone(x86.programs_divergence([other], "x86_64", "one", 4, seed=77))
        self.assertEqual(x86.programs_divergence([other.replace("steps=272", "steps=273")], "x86_64", "one", 4, seed=77),
                         "programs steps=273, not 272")
        self.assertEqual(x86.programs_divergence([other], "x86_64", "one", 4), "programs seed=77, not 1")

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

    def test_console_poll_limits_cover_the_entire_read_and_unchanged_polls(self) -> None:
        """fos-55nt7. Bound both ends of real, read-only file operations with a virtual clock."""
        from unittest.mock import patch

        import rel01_milestone_observer as console

        binding = console.AttemptBinding("a" * 40, "b" * 64, "c" * 64, "aarch64", "run", "poll")
        path = Path(__file__)
        stop = {"stop": "quiet", "returncode": None}

        def capture(ticks, count=1, *, source=path):
            reader = console.ConsoleSampleRecorder(source, binding, enabled=True, cap_ns=10,
                                                    clock_ns=iter(ticks).__next__, max_sample_bytes=1)
            try:
                for _ in range(count):
                    reader.poll({"stop": None})
            finally:
                reader.finalize(stop)
            self.assertIsNone(reader._fd)
            self.assertEqual(reader.terminal_watchdog_state, stop)
            return reader

        for at, records, status in ((9, 1, "ok"), (10, 1, "ok"), (11, 0, "did-not-run")):
            with self.subTest(end=at):
                rec = capture((100, 100 + at))
                self.assertEqual((len(rec.records), rec.capture_status), (records, status))
                self.assertEqual(rec.total_poll_overhead_ns, at)
                self.assertEqual(rec.truncated, at > 10)
        with self.subTest(prior="retained"):
            rec = capture((100, 102, 109, 111), 2)
            self.assertEqual(rec.capture_reason, "AbsoluteCeilingExceeded")
            self.assertEqual([r.data for r in rec.records], [path.read_bytes()[:1]])
            self.assertEqual(rec.total_poll_overhead_ns, 4)
        with self.subTest(unchanged="missing"):
            with patch.object(console.os, "stat", side_effect=FileNotFoundError):
                rec = capture((100, 108, 109, 110), 2)
            self.assertEqual((rec.unchanged_polls, rec.total_poll_overhead_ns), (2, 9))
            self.assertEqual((rec.prev_unchanged_poll["observed_ns"], rec.last_unchanged_poll["observed_ns"]),
                             (100, 109))
        with self.subTest(identity="first open"):
            other = Path(console.__file__).stat()
            self.assertFalse(path.samefile(console.__file__))
            with patch.object(console.os, "stat", return_value=other):
                rec = capture((100, 108))
            self.assertEqual((rec.capture_reason, rec.records), ("ConsoleFileReplaced", []))
            self.assertEqual(rec.total_poll_overhead_ns, 8)
        with self.subTest(source="directory"):
            rec = capture((100, 101), source=path.parent)
            self.assertEqual((rec.capture_reason, rec.records), ("ConsoleNotRegular", []))
        for effect, value, reason in ((OSError, None, "ConsoleReadError"),
                                      (None, b"", "ConsoleReadIncomplete")):
            with self.subTest(read=reason):
                with patch.object(console.os, "pread", side_effect=effect, return_value=value):
                    rec = capture((100, 105))
                self.assertEqual((rec.capture_reason, rec.records, rec.unchanged_polls), (reason, [], 0))
                self.assertEqual(rec.total_poll_overhead_ns, 5)
        for invalid in (False, 1.0, "1", None):
            with self.subTest(clock=invalid):
                rec = capture((invalid, 2))
                self.assertTrue(rec.clock_unordered)
                self.assertEqual((rec.capture_status, rec.records), ("did-not-run", []))
        for field, limit in (("cap_ns", console.DEFAULT_CAP_NS), ("max_sample_bytes", console.MAX_SAMPLE_BYTES),
                             ("max_observations", console.MAX_OBSERVATIONS)):
            for invalid in (True, 1.5, 0, limit + 1):
                with self.subTest(field=field, invalid=invalid), self.assertRaises(ValueError):
                    console.ConsoleSampleRecorder(path, binding, **{field: invalid})

    def test_console_progress_cannot_buy_time_from_the_serial_watchdog(self) -> None:
        """fos-g7zzo. Drive the real wait loop and recorder with independent virtual inputs."""
        import io
        import stat
        from types import SimpleNamespace
        from unittest.mock import patch

        import rel01_milestone_observer as console
        import test_rel01_e2e as rel

        binding = console.AttemptBinding("a" * 40, "b" * 64, "c" * 64, "x86_64", "run", "watch")
        content = binding.expected_handoff + rel.PROGRAM_OUTPUT

        def observe(growth, exit_tick, code, reveal, crowding=lambda tick: 1.0):
            # Each tick is one 100 ms wait. Only fstat of the serial descriptor
            # feeds the primary clock. Pread sees a separate console file.
            tick = 0
            killed = False
            closed = []
            serial_fd, console_fd = 10, 11

            def wait(timeout=None):
                nonlocal tick
                if timeout is None:
                    self.assertTrue(killed)
                    return -9
                self.assertTrue(0 < timeout <= 0.1 and tick < 3600)
                tick += 1
                if tick == exit_tick:
                    return code
                raise subprocess.TimeoutExpired(["virtual"], timeout)

            def kill():
                nonlocal killed
                self.assertFalse(killed)
                killed = True

            child = SimpleNamespace(wait=wait, kill=kill)
            proc = SimpleNamespace(DEVNULL=-1, TimeoutExpired=subprocess.TimeoutExpired,
                                   Popen=lambda *args, **kw: child)
            reader = console.ConsoleSampleRecorder(Path("virtual-console"), binding,
                                                    enabled=reveal is not None,
                                                    clock_ns=lambda: tick * 100_000_000)

            def serial_bytes():
                return bytes(sum(t <= tick for t in growth))

            class Serial(io.BytesIO):
                def fileno(self):
                    return serial_fd

                def read(self):
                    return serial_bytes()

            def serial_stat(fd):
                self.assertEqual(fd, serial_fd)
                size = len(serial_bytes())
                return SimpleNamespace(st_size=size)

            class Observer:
                def publish(self, start, now, last, limit, kind, size):
                    self_test.assertEqual((start, now, size), (0, tick / 10, len(serial_bytes())))
                    self_test.assertEqual(last, max((i for i in growth if i <= tick), default=0) / 10)
                    self_test.assertEqual(limit, min(120, last + 20))
                    self_test.assertEqual(kind, "quiet" if last + 20 < 120 else "cap")
                    reader.poll({"tick": tick, "serial_seen": size})

            self_test = self
            observer = Observer() if reveal is not None else None

            def console_stat(_):
                size = len(content) if tick >= reveal else len(binding.expected_handoff)
                return SimpleNamespace(st_dev=1, st_ino=2, st_size=size, st_mode=stat.S_IFREG)

            def pread(fd, count, offset):
                self.assertEqual(fd, console_fd)
                return content[offset:offset + count]

            file_api = SimpleNamespace(stat=console_stat, fstat=console_stat, O_RDONLY=0,
                                       O_NONBLOCK=os.O_NONBLOCK, O_NOFOLLOW=os.O_NOFOLLOW,
                                       open=lambda *_: console_fd, pread=pread, close=closed.append)
            with (
                patch.object(console, "os", file_api),
                patch.multiple(lab06, os=SimpleNamespace(fstat=serial_stat, pipe=os.pipe, close=os.close),
                               time=SimpleNamespace(monotonic=lambda: tick / 10),
                               tempfile=SimpleNamespace(TemporaryFile=Serial), subprocess=proc,
                               host_crowding=lambda: crowding(tick)),
            ):
                rc, raw, stop = lab06.watch_qemu_serial(["virtual"], 120, 20, observer=observer)
                reader.finalize({"stop": stop, "returncode": rc})
            self.assertEqual(closed, [console_fd] if reveal is not None else [])
            self.assertEqual(killed, rc is None)
            self.assertEqual(raw, serial_bytes())
            kind = rel.stop_kind({"timed_out": stop is not None, "returncode": rc})
            diag = console.decode_milestone_samples(binding, rel.PROGRAM_OUTPUT, reader.records,
                                                    capture_meta=reader.capture_meta())
            self.assertEqual(diag["terminal_watchdog_state"], {"stop": stop, "returncode": rc})
            for field in ("qualifies_deadline_pass", "extends_deadline", "resets_watchdog"):
                self.assertIs(diag[field], False)
            if reveal is None:
                self.assertEqual(diag["diagnosis_status"], "disabled")
                self.assertEqual(reader.records, [])
            else:
                self.assertEqual(diag["diagnosis_status"], "observed")
                self.assertEqual(diag["complete_lines"], rel.PROGRAM_OUTPUT.count(b"\n"))
                self.assertEqual(diag["milestones"][-1]["observed_interval_ns"][1], reveal * 100_000_000)
                self.assertEqual(len(reader.records), 1 if reveal == 0 else 2)
                polls = tick + int(rc is None)
                self.assertEqual(reader.unchanged_polls + len(reader.records), polls)
                if polls == 1201 and reveal == 0:
                    self.assertEqual(reader.unchanged_polls, 1200)
                    self.assertEqual(reader.prev_unchanged_poll["poll_seq"], 1200)
                    self.assertEqual(reader.last_unchanged_poll["poll_seq"], 1201)
            return tick, rc, stop, kind, raw

        busy = tuple(range(190, 1200, 190))
        for growth, at, code, expected in (
            ((), None, 0, (200, None, "quiet", "deadline")),
            ((199,), None, 0, (399, None, "quiet", "deadline")),
            ((200,), None, 0, (400, None, "quiet", "deadline")),
            ((201,), None, 0, (200, None, "quiet", "deadline")),
            ((), 199, 0, (199, 0, None, "exit")),
            ((200,), 200, 7, (200, 7, None, "exit")),
            ((), 201, 0, (200, None, "quiet", "deadline")),
            ((), 199, -9, (199, -9, None, "host")),
            (tuple(range(200, 1200, 200)), None, 0, (1200, None, "cap", "deadline")),
            (busy + (1200,), None, 0, (1200, None, "cap", "deadline")),
            (busy, 1199, 0, (1199, 0, None, "exit")),
            (busy, 1200, 0, (1200, 0, None, "exit")),
            (busy, 1201, 0, (1200, None, "cap", "deadline")),
        ):
            with self.subTest(growth=growth, at=at, code=code):
                baseline = observe(growth, at, code, None)
                self.assertEqual(baseline[:4], expected)
                for reveal in (0, 1, expected[0] - 1):
                    self.assertEqual(observe(growth, at, code, reveal), baseline)

        # fos-ay93u: with three threads for each processor a guest gets three times as long, also when
        # the crowd comes later or has left again. A silent guest is still given up, and stays a hang.
        always, later, before = (lambda tick: 3.0), (lambda tick: 3.0 if tick >= 150 else 1.0), \
            (lambda tick: 3.0 if tick < 150 else 1.0)
        for crowding in (always, later, before):
            for growth, at, code, expected in (
                ((), 599, 0, (599, 0, None, "exit")),
                ((), None, 0, (600, None, "quiet", "deadline")),
                ((599,), None, 0, (1199, None, "quiet", "deadline")),
                (tuple(range(500, 3600, 500)), 3599, 0, (3599, 0, None, "exit")),
                (tuple(range(500, 3600, 500)), None, 0, (3600, None, "cap", "deadline")),
            ):
                with self.subTest(growth=growth, at=at):
                    self.assertEqual(observe(growth, at, code, None, crowding)[:4], expected)
        with patch.object(lab06, "os", SimpleNamespace(getloadavg=lambda: (load, 0, 0), cpu_count=lambda: 4)):
            for load, crowded in ((0.0, 1.0), (4.0, 1.0), (12.0, 3.0)):
                self.assertEqual(lab06.host_crowding(), crowded)

    def test_rel01_reader_on_real_files_is_bounded_and_disposable(self) -> None:
        """fos-55nt7. Exercise the live pipe and host reader without credit for a guest."""
        from unittest.mock import patch
        import rel01_milestone_observer as console
        import test_rel01_e2e as rel

        root = Path(tempfile.mkdtemp(prefix="rel01-reader-", dir=os.environ.get("BIG_SCRATCH")))
        owner = console.AttemptBinding("a" * 40, "b" * 64, "c" * 64, "aarch64", "run", "run-aarch64-dev-linux")
        source = root / "console"
        content = owner.expected_handoff + rel.PROGRAM_OUTPUT
        with source.open("xb") as log:
            log.write(content)
        with console.LiveObserver(source, owner) as observer:
            start = time.monotonic()
            observer.publish(start, start, start, start + 20, "quiet", 27)
            observer.decision_ns = time.monotonic_ns()
        self.assertEqual(observer.process.returncode, 0)
        self.assertEqual(b"".join(s.data for s in observer.samples), content)
        self.assertEqual(observer.samples[0].watchdog_state["serial_bytes"], 27)
        self.assertEqual(observer.meta["capture_status"], "ok")
        self.assertEqual(observer.meta["captured_records"], 1)
        self.assertIn("teardown_ns", observer.meta)
        # Closing the pipe early and saturating it both lose observation only.
        for reason in ("closed", "full"):
            with self.subTest(reason=reason), console.LiveObserver(source, owner) as failed:
                with patch.object(console.os, "write", side_effect=BrokenPipeError if reason == "closed"
                                  else BlockingIOError):
                    failed.publish(start, start, start, start + 20, "quiet", 0)
            self.assertEqual(failed.meta["capture_status"], "did-not-run")
            self.assertIsNotNone(failed.process.poll())
        # A stalled collector must be killed and reaped without a second guest attempt.
        with patch.object(console.LiveObserver, "command", return_value=[
                sys.executable, "-IB", "-c", "import time; time.sleep(30)"]):
            with console.LiveObserver(source, owner, reap_seconds=0.2) as stalled:
                stalled.publish(start, start, start, start + 20, "quiet", 0)
            self.assertEqual(stalled.meta["capture_reason"], "ReaderTimeout")
            self.assertIsNotNone(stalled.process.returncode)

    def test_rel01_terminal_join_never_changes_guest_credit(self) -> None:
        """fos-g7zzo. Exercise the final consumer with independent serial, disk and peer inputs."""
        from unittest.mock import patch
        import rel01_milestone_observer as console
        import test_rel01_e2e as rel
        import test_frm02_e2e as frame

        def sha(data):
            return hashlib.sha256(data).hexdigest()

        # A small synthetic GPT with independent WITNESS and DATA slots.
        image = bytearray(96 * 512)
        image[512:520] = b"EFI PART"
        struct.pack_into("<QII", image, 512 + 72, 2, 3, 128)
        for idx, (kind, name, sector) in enumerate(((frame.ESP_TYPE, "ESP", 32),
                                                     (frame.DATA_TYPE, "DATA", 52),
                                                     (bytes(16), "WITNESS", 72))):
            off = 1024 + idx * 128
            struct.pack_into("<16s16xQQ8x72s", image, off, kind, sector, sector + 16, name.encode("utf-16-le"))
        before = bytes(image)
        written = frame.written_image(rel.audited(before))
        self.assertNotEqual(before, written)
        base = Path(tempfile.mkdtemp(prefix="rel01-join-", dir=os.environ.get("BIG_SCRATCH")))
        # The peer's five times, in milliseconds. A stalled host leaves a good clock good; the run of
        # 2026-12-22 that a limit of two seconds refused looked like that.
        times = {"stalled": (900, 2050, 2051, 2400, 1990), "slow-clock": (20, 1050, 1051, 1080, 520),
                 "fast-clock": (20, 1050, 1051, 1080, 2080), "short-sleep": (20, 520, 521, 540, 530)}
        for fault in ("none", *times, "peer", "extra", "missing", "disk", "serial", "slot", "process", "signal",
                      "deadline", "late", "changed", "program", "wrong-isa", "unbound", "disabled"):
            with self.subTest(control=fault), patch.object(
                frame, "current_git_tree", return_value="unbound" if fault == "unbound" else "1" * 40
            ), patch.dict(os.environ, {console.OFF_SWITCH_ENV: "0" if fault == "disabled" else "1"}):
                root = base / fault
                root.mkdir()
                linux = bytearray(64)
                linux[:6] = b"\x7fELF\x02\x01"
                struct.pack_into("<H", linux, 18, 183 if fault == "wrong-isa" else 62)
                after = before if fault == "disk" else written
                event = dict(run="run", arch="x86_64", attempt="run-x86_64-dev-linux",
                             case="dev-linux", step=1, status="failed", stop="exit",
                             loader_sha256="d" * 64, efi_sha256="d" * 64, program_sha256=sha(linux),
                             before_sha256=sha(before), after_sha256=sha(after))
                observer = rel.linux_observer(event, root / "disk")
                if fault in ("disabled", "unbound"):
                    self.assertIsNone(observer)
                    self.assertEqual("milestones" in event, fault == "unbound")
                    continue
                self.assertIsNone(rel.linux_observer(dict(event, case="dev-linux-short"), root / "disk"))
                b = observer.binding
                data = b.expected_handoff + rel.PROGRAM_OUTPUT
                observer.samples = [console.ConsoleSample(1, 0, data, 1, 10, True, {}, b.binding_digest)]
                observer.decision_ns = 9 if fault == "late" else 10
                observer.meta = {"capture_status": "ok", "captured_records": 1}
                if fault != "missing":
                    digest = "f" * 64 if fault == "peer" else b.binding_digest
                    taken = " ".join(f"{ms}000000" for ms in times.get(fault, (20, 1050, 1051, 1080, 1040)))
                    response = f"{digest} 300000 {sha(rel.TCP_UPLOAD)} {taken}\n"
                    for i in range(2 if fault == "extra" else 1):
                        with (root / f"tcp-{i}.obs").open("x") as out:
                            out.write(response)
                if fault == "program":
                    linux[30] = 1
                marker = f"FOS_PROC:exit arch={b.arch} attempt={b.attempt} {rel.program_facts(linux)}"
                result = dict(console=data + (b"private-probe" if fault == "changed" else b""),
                              proc_lines=[] if fault == "process" else [marker],
                              judged={"verdict": "failed" if fault == "serial" else "passed"},
                              slot_lines=[] if fault == "slot" else ["verified"], returncode=0, stop=None)
                if fault == "deadline":
                    event["stop"] = "deadline"
                    result.update(stop="quiet", returncode=None)
                if fault == "signal":
                    event["stop"] = "host"
                    result.update(returncode=-9)
                native = dict(events=[event], builder_sha256="0" * 64)
                prior = rel.gate_rows(native, b.tree)
                rel.record_milestones(observer, event, result, linux, rel.audited(before), after, ["verified"])
                self.assertEqual(rel.gate_rows(native, b.tree), prior)
                diag = event["milestones"]
                self.assertEqual(json.loads((root / "milestones.json").read_text()), diag)
                self.assertNotIn("private-probe", json.dumps(diag))
                self.assertNotIn("observed_byte", diag)
                self.assertIs(diag["qualifies_deadline_pass"], False)
                self.assertIs(diag["correlation"]["all_correlated_passed"], fault in ("none", "stalled", "late"))
                self.assertEqual(diag["verified_lines_by_stop"],
                                 0 if fault == "late" else rel.PROGRAM_OUTPUT.count(b"\n"))

    def test_console_advance_requires_the_next_complete_line_from_this_attempt(self) -> None:
        """fos-g7zzo. Compare four insufficient signals with the bound decoder."""
        import rel01_milestone_observer as console
        import test_rel01_e2e as rel

        lines = rel.PROGRAM_OUTPUT.splitlines(keepends=True)
        self.assertGreater(len(lines), 1)
        for arch, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            owner = console.AttemptBinding("a" * 40, "b" * 64, "c" * 64, arch, "run", "mine")
            foreign = console.AttemptBinding("a" * 40, "b" * 64, "c" * 64, arch, "run", "other")
            wrong = console.AttemptBinding("a" * 40, "b" * 64, "c" * 64, other, "run", "mine")
            wrong_start = console.ConsoleSample(1, 0, wrong.expected_handoff + lines[0], 0, 1,
                                               True, {}, owner.binding_digest)
            out = console.decode_milestone_samples(owner, rel.PROGRAM_OUTPUT, [wrong_start])
            self.assertEqual((out["reason"], out["complete_lines"]), ("ForeignConsoleHandoff", 0))
            accepted, spurious = [0] * 5, [0] * 5
            for i in range(1, len(lines)):
                start = owner.expected_handoff + b"".join(lines[:i])
                first = console.ConsoleSample(1, 0, start, 0, 1, True, {}, owner.binding_digest)
                for data, source, advance in (
                    (lines[i], owner, True),
                    (lines[i-1], owner, False),
                    (lines[i][:-1], owner, False),
                    (lines[i], foreign, False),
                    (b"unrelated\n", owner, False),
                ):
                    following = console.ConsoleSample(2, len(start), data, 1, 2, True, {}, source.binding_digest)
                    out = console.decode_milestone_samples(owner, rel.PROGRAM_OUTPUT, [first, following])
                    self.assertEqual(out["complete_lines"], i + int(advance))
                    self.assertIs(out["qualifies_deadline_pass"], False)
                    if source is foreign:
                        self.assertEqual(out["reason"], "MixedBuildOrForeignSample")
                    signals = (bool(data), b"\n" in data, data in lines, data == lines[i],
                               out["complete_lines"] > i)
                    counts = accepted if advance else spurious
                    for index, signal in enumerate(signals):
                        counts[index] += int(signal)
            transitions = len(lines) - 1
            self.assertEqual(accepted, [transitions] * 5)
            self.assertEqual(spurious, [multiplier * transitions for multiplier in (4, 3, 2, 1, 0)])

    def test_serial_deadline_requires_observation_and_two_distinct_targets(self) -> None:
        # A guest must be able to write a burst without a scheduled pipe reader.
        # Keep binary data intact, and never judge the emulator's diagnostics.
        child = [sys.executable, "-IB", "-c"]
        burst = (
            "import os, stat, sys\n"
            "assert stat.S_ISREG(os.fstat(1).st_mode)\n"
            "sys.stdout.buffer.write(bytes(range(256)) * 8192)\n"
            "print('FOS_BOOT:ready ok', file=sys.stderr)\n"
            "sys.exit(7)\n"
        )
        self.assertEqual(lab06.capture_qemu_serial([*child, burst], 10),
                         (7, bytes(range(256)) * 8192))
        partial = b"FOS_BOOT:loader arch=x86_64 attempt=observe ok\r\n"
        stall = f"import os, time\nos.write(1, {partial!r})\ntime.sleep(600)\n"
        self.assertEqual(lab06.capture_qemu_serial([*child, stall], 2), (None, partial))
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
            # fos-u1uu5: only a supervised boot takes a fifth delivery, and it must take one.
            for text, supervised in ((stream, False), (stream.replace("ticks=4", "ticks=5"), True)):
                for flag in (False, True):
                    self.assertEqual(lab06.parse_and_judge_markers(
                        text, arch, "profile", frame_profile=True, supervised=flag)["verdict"],
                        "passed" if flag == supervised else "failed")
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
                from test_frm06_e2e import validate_timer_trace

                for bit, expected in (("0", "FeatureMaskMismatch"), ("1", "ok"),
                                      ("x", "Lab06Rejected:FrameObservationMismatch"),
                                      ("", "Lab06Rejected:FrameObservationMismatch")):
                    trace = stream.replace(" tsc_deadline=0", f" tsc_deadline={bit}" if bit else "")
                    valid, reason, _ = validate_timer_trace(arch, "profile", trace, expected_tsc_deadline=1)
                    self.assertEqual((valid, reason), (bit == "1", expected))
                for field in ("tsc_deadline=0", "invtsc=0", "acpi=1"):
                    self.assertEqual(judge(stream.replace(" " + field, ""))["error_code"], "FrameObservationMismatch")
                self.assertEqual(judge(stream.replace("pf_err=0", "pf_err=01"))["error_code"],
                                 "FrameObservationMismatch")

    def test_frame_timer_observations_must_match_both_reference_cases(self) -> None:
        from test_frm06_e2e import parse_timer_observations, run_simulated_reference_controls

        calibration = "FRM06 calibration 99999860 2 400000 4000005 4000089 23 3999949 12699"
        wake = "FRM06 wake 0 0 1 1 2000000 6000000"

        def verdicts(*lines: str) -> list[str]:
            actual, error = parse_timer_observations(list(lines))
            rows, _ = run_simulated_reference_controls(actual, error, "test", "fixture", 1, "")
            return [row["status"] for row in rows[:2]]

        self.assertEqual(verdicts(wake, calibration), ["passed", "passed"])
        for lines in ([wake], [calibration], [wake, calibration, wake], [wake, calibration + " 1"],
                      [calibration, wake.replace("6000000", "unknown")]):
            self.assertEqual(verdicts(*lines), ["failed", "failed"])
        for case, line in enumerate((calibration, wake)):
            for field in range(2, len(line.split())):
                values = line.split()
                values[field] = str(int(values[field]) + 1)
                changed = [calibration, wake]
                changed[case] = " ".join(values)
                expected = ["passed", "passed"]
                expected[case] = "failed"
                self.assertEqual(verdicts(*changed), expected, (case, field))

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
