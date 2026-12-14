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
  - `--lane readiness-fixtures` (default): runs all 19 positive & negative controls plus
    real host QEMU version probes, explicitly recording `qualifies_native_qemu_boot: false`.
  - `--lane full-native`: exits `2` (`did-not-run`) until real `FRM.02`/`FRM.03` guest
    images boot under QEMU (`fos-v3yem`).
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402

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


def current_git_head() -> str:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def make_scratch_dir() -> Path:
    base = os.environ.get("BIG_SCRATCH") or tempfile.gettempdir()
    path = Path(base) / f"lab06-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def reconcile_events(
    events: list[dict[str, object]],
    expected_cases: list[str],
    expected_run: str,
) -> dict[str, object]:
    seen = Counter(str(e.get("case", "")) for e in events)
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    foreign_runs = [str(e.get("run", "")) for e in events if e.get("run") != expected_run]
    unexpected = sorted(set(seen) - set(expected_cases))
    missing = sorted(set(expected_cases) - set(seen))
    failed = [
        str(e.get("case", ""))
        for e in events
        if e.get("first_divergence") is not None or e.get("leaked_canary") is not False
    ]
    passed = [
        str(e.get("case", ""))
        for e in events
        if e.get("first_divergence") is None
        and e.get("leaked_canary") is False
        and e.get("run") == expected_run
        and str(e.get("case", "")) in expected_cases
    ]
    errors: list[str] = []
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
    checks: dict[str, Callable[[dict[str, object]], bool]] = {
        "fos-bf8-x86_64-markers-valid": lambda p: p.get("verdict") == "passed" and p.get("stage_count") == 6,
        "fos-bf8-aarch64-markers-valid": lambda p: p.get("verdict") == "passed" and p.get("stage_count") == 6,
        "fos-bf8-missing-stage-rejected": lambda p: p.get("error_code") == "StageOutOfOrder",
        "fos-bf8-stale-attempt-rejected": lambda p: p.get("error_code") == "ForeignAttemptMarker",
        "fos-bf8-wrong-arch-rejected": lambda p: p.get("error_code") == "ArchMismatch",
        "fos-bf8-malformed-then-ok-rejected": lambda p: p.get("error_code") == "MalformedMarker",
        "fos-bf8-fail-then-ok-rejected": lambda p: p.get("error_code") == "SuccessAfterFailure",
        "fos-8cs-valid-fixture-passed": lambda p: p.get("verdict") == "passed",
        "fos-8cs-seeded-hang-is-failed": lambda p: p.get("verdict") == "failed" and p.get("error_code") == "GuestTimeoutHang",
        "fos-8cs-explicit-fail-is-failed": lambda p: p.get("verdict") == "failed" and p.get("error_code") == "BootStageFailed",
        "fos-8cs-missing-image-is-did-not-run": lambda p: p.get("verdict") == "did-not-run" and p.get("error_code") == "MissingBootImage",
        "fos-8cs-unavailable-runner-is-did-not-run": lambda p: p.get("verdict") == "did-not-run" and p.get("error_code") == "UnavailableRunner",
        "fos-8cs-mixed-pass-and-unrun-is-did-not-run": lambda p: p.get("verdict") == "did-not-run" and p.get("unrun") == ["aarch64"],
        "fos-2ir-capsule-x86_64-complete": lambda p: p.get("verdict") == "complete-replay" and p.get("complete_replay") is True and p.get("gaps") == [],
        "fos-2ir-capsule-aarch64-complete": lambda p: p.get("verdict") == "complete-replay" and p.get("complete_replay") is True and p.get("gaps") == [],
        "fos-2ir-capsule-interior-gap-refuses-complete": lambda p: (
            p.get("verdict") == "lossy-gap-detected"
            and p.get("complete_replay") is False
            and p.get("error_code") == "InteriorEventGap"
            and isinstance(p.get("gaps"), list)
            and any(isinstance(g, dict) and g.get("missing_seq") == 3 for g in p["gaps"])
        ),
        "fos-2ir-capsule-tail-gap-refused": lambda p: p.get("error_code") == "TailEventGap" and p.get("complete_replay") is False,
        "fos-2ir-capsule-tamper-chain-refused": lambda p: p.get("error_code") == "CapsuleChainCorrupted" and p.get("complete_replay") is False,
        "fos-2ir-capsule-duplicate-seq-refused": lambda p: p.get("error_code") == "DuplicateEventSeq",
        "fos-8cs-live-qemu-x86_64-edk2-hang-is-failed": lambda p: (
            p.get("verdict") == "failed"
            and p.get("error_code") == "GuestTimeoutHang"
            and p.get("evidence_class") == "HostQemuFirmwareProbe"
            and p.get("firmware_banner_seen") is True
            and isinstance(p.get("serial_bytes_captured"), int)
            and p["serial_bytes_captured"] > 0
            and p.get("qualifies_native_qemu_boot") is False
        ),
        "fos-8cs-live-qemu-aarch64-edk2-hang-is-failed": lambda p: (
            p.get("verdict") == "failed"
            and p.get("error_code") == "GuestTimeoutHang"
            and p.get("evidence_class") == "HostQemuFirmwareProbe"
            and p.get("firmware_banner_seen") is True
            and isinstance(p.get("serial_bytes_captured"), int)
            and p["serial_bytes_captured"] > 0
            and p.get("qualifies_native_qemu_boot") is False
        ),
        "fos-8cs-live-qemu-missing-image-is-did-not-run": lambda p: (
            p.get("verdict") == "did-not-run"
            and p.get("error_code") == "MissingBootImage"
        ),
    }
    fn = checks.get(case_id)
    if fn is None:
        return f"no validator for {case_id}"
    return None if fn(payload) else f"payload mismatch for {case_id}: {payload}"


def run_e2e(events_path: Path | None, lane: str) -> int:
    run_id = f"lab06-{uuid.uuid4().hex[:8]}"
    attempt = "attempt-1"
    tree = current_git_head()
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
        proc = subprocess.run(
            [sys.executable, "-IB", str(CHECKER_SCRIPT), *cli_args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = (canary in proc.stdout) or (canary in proc.stderr)
        payload: dict[str, object] | None = None
        try:
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = None

        divergence: str | None = None
        if proc.returncode != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
        elif payload is None:
            divergence = f"non-JSON stdout: {proc.stdout[:200]!r}"
        else:
            divergence = validate_case(case_id, payload)

        events.append(
            {
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": case_id,
                "tree": tree,
                "fixture": sha256_bytes(f"{case_id}:{' '.join(cli_args)}".encode())[:16],
                "expected": {"exit": expected_exit},
                "observed": {
                    "exit": proc.returncode,
                    "verdict": payload.get("verdict") if payload else None,
                },
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"python3 -IB scripts/check_lab06.py {' '.join(cli_args)}",
            }
        )

    reconciliation = reconcile_events(events, [c[0] for c in active_cases], run_id)

    out_events = events_path or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    missing_lanes: list[str] = []
    if lane == "full-native":
        missing_lanes.append("native_qemu_guest_boot")
    if smoke_missing_prereq:
        missing_lanes.append("host_qemu_or_edk2_firmware")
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
        "evidence_class": (
            "Simulated+Static+HostQemuFirmwareProbe"
            if lane == "qemu-smoke" and not smoke_missing_prereq
            else "Simulated+Static+HostToolProbe"
        ),
        "status": overall_status,
        "qualifies_native_qemu_boot": False,
        "host_qemu_probes": qemu_probes,
        "host_edk2_firmware": edk2_present,
        "missing_lanes": missing_lanes,
        "reconciliation": reconciliation,
        "events_path": str(out_events),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return exit_code


class Lab06UnitTests(unittest.TestCase):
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

    def test_fos_2ir_replay_capsule_interior_gap_refuses_complete(self) -> None:
        cap = lab06.build_synthetic_replay_capsule("aarch64", "att-3")
        ok = lab06.import_replay_capsule(cap)
        self.assertEqual(ok["verdict"], "complete-replay")
        self.assertTrue(ok["complete_replay"])

        # Remove interior seq 3 -> MUST preserve gap and refuse complete-replay!
        gapped = {**cap, "events": [e for e in list(cap["events"]) if e["seq"] != 3]}
        res = lab06.import_replay_capsule(gapped)
        self.assertEqual(res["verdict"], "lossy-gap-detected")
        self.assertFalse(res["complete_replay"])
        self.assertEqual(res["error_code"], "InteriorEventGap")
        self.assertEqual(res["gaps"], [{"missing_seq": 3, "after_seq": 2, "before_seq": 4}])

        # Extra event past declared total_events -> MUST refuse!
        over = {**cap, "total_events": 4}
        res_over = lab06.import_replay_capsule(over)
        self.assertEqual(res_over["error_code"], "SeqExceedsDeclaredTotal")
        self.assertFalse(res_over["complete_replay"])

        # Bool-as-int schema (True == 1 trap) -> MUST refuse!
        res_bool = lab06.import_replay_capsule({**cap, "schema": True})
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.06 G0 readiness harness (fos-qd1).")
    parser.add_argument("--unit", action="store_true", help="Run focused unittest suite")
    parser.add_argument(
        "--lane",
        choices=("readiness-fixtures", "qemu-smoke", "full-native"),
        default="readiness-fixtures",
        help="Execution lane: readiness-fixtures (19 controls), qemu-smoke (19 + live x86_64/aarch64 QEMU EDK2 probes), or full-native (exit 2 did-not-run)",
    )
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events path")
    args, rest = parser.parse_known_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab06UnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if "-v" in rest else 1)
        return 0 if runner.run(suite).wasSuccessful() else 1
    return run_e2e(args.events, args.lane)


if __name__ == "__main__":
    sys.exit(main())
