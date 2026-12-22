#!/usr/bin/env python3
r"""FRM.06 G1 interrupts, timers, and `IrqCx` end-to-end verification harness (`fos-qhr`: `fos-1kc`, `fos-dan`).

Exercises:
1. Standalone `rustc` compile-fail and positive controls against `fos-frame-api::time::IrqCx`
   proving `IrqCx` cannot allocate, cannot block, and is strictly `!Send` and `!Sync` (`Static`).
2. Compare the real safe Frame timer tests against independent calibration, tolerance
   and masked wake expectations. Exercise tickless idle and reconciliation controls (`Simulated`).
3. Real headless dual-ISA QEMU execution of `fos-boot.efi` (`Native`) covering:
   - `x86_64` with `CPUID.01H:ECX[24]` explicitly MASKED (`-tsc-deadline`, `fos-1kc`),
     verifying `handoff` reports `tsc_deadline=0`, `timer` reports `source=x2apic_oneshot
     irqs=1 deferred_while_masked=1 tsc_monotonic=1`, and `ready` reports `ticks=4`.
   - A static control checks that the same masked trace cannot support a claim
     of `tsc_deadline=1`. The enabled route still needs a capable host.
   - `aarch64` (`-machine virt,gic-version=3 -cpu max`), verifying `timer` reports
     `source=gicv3_generic_timer ppi=30 irqs=1 deferred_while_masked=1` and `ready` reports `ticks=4`.
   - Teardown and fresh-attempt repeat boots on both architectures.
4. Seeded marker, feature-mask, monotonicity, duplicate-wake, and missing-image controls
   (failing closed on unexpected success and returning exit 2 `did-not-run` on missing inputs).

Strict Doctrine C5 three-state exit contract:
  0 = passed (every frozen case in the active suite passed)
  1 = failed (at least one case failed, mismatch, duplicate, foreign, or negative control passed)
  2 = did-not-run (missing prerequisite binary, firmware, `rustc`, or QEMU runner)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"
FRAME_API_LIB = ROOT / "crates" / "frame" / "fos-frame-api" / "src" / "lib.rs"
FRAME_TESTS = FRAME_API_LIB.parents[1] / "tests" / "frm04_frm08.rs"

UNIT_CASES: tuple[str, ...] = (
    "fos-dan-compile-irqcx-valid-handler",
    "fos-dan-compilefail-irqcx-alloc",
    "fos-dan-compilefail-irqcx-block",
    "fos-dan-compilefail-irqcx-not-send",
    "fos-dan-compilefail-irqcx-not-sync",
    "fos-1kc-sim-lapic-hpet-tolerance",
    "fos-dan-sim-masked-due-wake-once",
    "fos-qhr-reconcile-missing-duplicate-foreign",
)

NATIVE_CASES: tuple[str, ...] = (
    "fos-1kc-x86-masked-tsc-deadline-live",
    "fos-1kc-x86-tcg-feature-honesty",
    "fos-dan-aarch64-generic-timer-live",
    "fos-qhr-x86-repeat-fresh-attempt",
    "fos-qhr-aarch64-repeat-fresh-attempt",
    "fos-1kc-neg-tsc-deadline-mask-mismatch",
    "fos-1kc-neg-non-monotonic-tsc",
    "fos-dan-neg-duplicate-masked-irq",
    "fos-dan-neg-not-deferred-while-masked",
    "fos-qhr-neg-missing-timer-marker",
    "fos-5530c-x86-deadlines-live",
    "fos-5530c-aarch64-deadlines-live",
    "fos-5530c-neg-altered-deadlines",
    "fos-qhr-neg-missing-efi-did-not-run",
)

ALL_CASES: tuple[str, ...] = UNIT_CASES + NATIVE_CASES
SAFE_ATTEMPT_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def safe_scratch_base() -> Path:
    if raw := os.environ.get("BIG_SCRATCH"):
        p = Path(raw).resolve()
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    fallback = Path(tempfile.gettempdir()).resolve()
    return Path("/tmp") if fallback == ROOT or ROOT in fallback.parents else fallback


def current_git_tree() -> str:
    if not (ROOT / ".git").exists():
        return os.environ.get("FOS_SOURCE_TREE", "unbound")
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "write-tree"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unbound"


def parse_kv_marker(serial_text: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    prefix = f"FOS_BOOT:{stage} "
    for raw in serial_text.splitlines():
        line = raw.strip()
        if not line.startswith(prefix):
            continue
        tokens = line[len(prefix) :].split()
        if not tokens or tokens[-1] != "ok":
            continue
        kv: dict[str, str] = {}
        for tok in tokens[:-1]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
        if kv.get("arch") == arch and kv.get("attempt") == attempt:
            return kv
    return None


def validate_timer_trace(
    arch: str,
    attempt: str,
    serial_text: str,
    *,
    expected_tsc_deadline: int | None = None,
    min_ready_ticks: int = 4,
) -> tuple[bool, str, dict[str, object]]:
    """Independent FRM.06 timer/feature validator over a captured serial log."""
    judged = lab06.judge_serial(
        arch, attempt, serial_text.encode("utf-8"), timed_out=False, frame_profile=True, returncode=0
    )
    handoff = parse_kv_marker(serial_text, "handoff", arch, attempt)
    timer = parse_kv_marker(serial_text, "timer", arch, attempt)
    ready = parse_kv_marker(serial_text, "ready", arch, attempt)

    obs: dict[str, object] = {
        "lab06_verdict": judged.get("verdict"),
        "handoff": handoff,
        "timer": timer,
        "ready_ticks": ready.get("ticks") if ready else None,
        "granule": handoff.get("granule") if handoff else None,
    }
    if handoff is None:
        return False, "MissingHandoffMarker", obs
    if timer is None:
        return False, "MissingTimerMarker", obs
    if timer.get("deferred_while_masked") != "1":
        return False, "SpuriousMaskedDelivery", obs
    if timer.get("irqs") != "1":
        return False, "DuplicateTimerWake", obs

    if arch == "x86_64":
        if expected_tsc_deadline is not None:
            got_td = handoff.get("tsc_deadline")
            # Only a valid handoff can contradict a feature claim. A missing
            # or corrupt field must fail the serial judge instead.
            if got_td != str(expected_tsc_deadline) and judged.get("verdict") == "passed":
                return False, "FeatureMaskMismatch", obs
        if timer.get("source") != "x2apic_oneshot":
            return False, "UnexpectedTimerSource", obs
        if timer.get("tsc_monotonic") != "1":
            return False, "NonMonotonicClock", obs
    elif arch == "aarch64":
        if timer.get("source") != "gicv3_generic_timer" or timer.get("ppi") != "30":
            return False, "UnexpectedTimerSource", obs
    else:
        return False, "UnsupportedArch", obs

    if judged.get("verdict") != "passed":
        return False, f"Lab06Rejected:{judged.get('error_code', 'unknown')}", obs

    if ready is None:
        return False, "MissingReadyMarker", obs
    try:
        ticks = int(ready.get("ticks", "0"))
    except ValueError:
        return False, "MalformedTicks", obs
    if ticks < min_ready_ticks:
        return False, "InsufficientWorkerTicks", obs

    return True, "ok", obs


# What Frame arms at boot (`BOOT_DELAYS_NS`), and how early in ppm an interrupt
# may come (`OQ-TIME-01`). An early interrupt must not wake anybody.
DEADLINES_NS = (6_000_000, 2_000_000, 4_000_000)
MAX_EARLY_PPM = 5_000
DEADLINE_LINE = re.compile(
    r"FOS_TIMER:deadlines arch=(\S+) attempt=(\S+) source=(\w+) "
    r"wakes=(\d+:\d+:\d+(?:,\d+:\d+:\d+)*) irqs=(\d+) early_ppm=(\d+) ok"
)


def judge_deadlines(arch: str, attempt: str, serial_text: str) -> tuple[str, dict[str, object]]:
    """Judge the times at which a guest's real timer woke its three deadlines."""
    lines = [ln.strip() for ln in serial_text.splitlines() if ln.lstrip().startswith("FOS_TIMER:")]
    obs: dict[str, object] = {"line": lines}
    if len(lines) != 1:
        return "DeadlineLineCount", obs
    match = DEADLINE_LINE.fullmatch(lines[0])
    if match is None:
        return "DeadlinesRefused", obs
    source = {"x86_64": "X86CalibratedLapicAcpiPm", "aarch64": "Arm64GenericTimer"}.get(arch)
    if match.group(1, 2, 3) != (arch, attempt, source):
        return "ForeignDeadlines", obs
    wakes = [tuple(int(n) for n in wake.split(":")) for wake in match[4].split(",")]
    if sorted((ident, due) for ident, due, _ in wakes) != list(enumerate(DEADLINES_NS)):
        return "WrongDeadlines", obs
    if any(at < due for _, due, at in wakes):
        return "EarlyWake", obs
    if wakes != sorted(wakes, key=lambda wake: wake[1]) or wakes != sorted(wakes, key=lambda wake: wake[2]):
        return "WakesOutOfOrder", obs
    if int(match[5]) < 1 or int(match[6]) > MAX_EARLY_PPM:
        return "EarlyInterrupt", obs
    obs["late_ns"] = {ident: at - due for ident, due, at in wakes}
    return "ok", obs


def altered_deadlines(serial_text: str) -> dict[str, str]:
    """The same capture with one thing wrong, by the reason that must refuse it."""
    line = next((ln for ln in serial_text.splitlines() if ln.startswith("FOS_TIMER:")), "")
    match = DEADLINE_LINE.fullmatch(line.strip())
    if match is None:
        return {}
    first, second, third = match[4].split(",")
    ident, due, _ = second.split(":")
    altered = {
        "EarlyWake": line.replace(second, f"{ident}:{due}:{int(due) - 1}"),
        "WakesOutOfOrder": line.replace(match[4], ",".join((second, first, third))),
        "WrongDeadlines": line.replace(f",{third}", ""),
        "EarlyInterrupt": line.replace(f"early_ppm={match[6]} ", f"early_ppm={MAX_EARLY_PPM + 1} "),
        "DeadlinesRefused": line.replace(" ok", " fail"),
        "ForeignDeadlines": line.replace(f"attempt={match[2]} ", "attempt=another "),
        "DeadlineLineCount": "",
    }
    return {reason: serial_text.replace(line, new, 1) for reason, new in altered.items()}


def reconcile_events(expected: tuple[str, ...], rows: list[dict[str, object]]) -> dict[str, object]:
    """Independently reconcile emitted terminal events against the frozen inventory."""
    counts = Counter(str(r["case"]) for r in rows)
    duplicates = sorted(name for name, c in counts.items() if c > 1)
    foreign = sorted(name for name in counts if name not in expected)
    unrun = [name for name in expected if name not in counts]
    failed = [str(r["case"]) for r in rows if r.get("status") != "passed"]
    passed = [str(r["case"]) for r in rows if r.get("status") == "passed" and r["case"] in expected]
    ok = (
        len(expected) > 0
        and not duplicates
        and not foreign
        and not unrun
        and not failed
        and len(passed) == len(expected)
    )
    return {
        "ok": ok,
        "expected": len(expected),
        "passed": len(passed),
        "failed": failed,
        "unrun": unrun,
        "duplicates": duplicates,
        "foreign": foreign,
    }


def run_compile_fail_controls(
    work_dir: Path,
    rustc_bin: str,
    run_id: str,
    tree: str,
    step_start: int,
    replay_base: str,
) -> tuple[list[dict[str, object]], int]:
    """Compile `fos-frame-api` to an isolated `.rlib` and verify `IrqCx` compile-fail rules."""
    rlib_path = work_dir / "libfos_frame_api.rlib"
    build = subprocess.run(
        [
            rustc_bin,
            "--edition=2024",
            "--crate-name",
            "fos_frame_api",
            "--crate-type=lib",
            str(FRAME_API_LIB),
            "-o",
            str(rlib_path),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    rows: list[dict[str, object]] = []
    step = step_start
    if build.returncode != 0 or not rlib_path.is_file():
        for case_name in UNIT_CASES[:5]:
            rows.append(
                {
                    "run": run_id,
                    "attempt": f"{run_id}-static",
                    "case": case_name,
                    "unit": "fos-dan",
                    "step": step,
                    "embedding": "Static",
                    "isa": "host-compiler",
                    "cpu_feature_mask": "n/a",
                    "granule": 0,
                    "boot_id": "none",
                    "fixture_digest": sha256_file(FRAME_API_LIB),
                    "expected": {"compile_rlib": 0},
                    "observed": {"compile_rlib": build.returncode},
                    "first_mismatch": build.stderr.strip()[:240],
                    "status": "failed",
                    "elapsed_ms": 0,
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1
        return rows, step

    probes: list[tuple[str, str, int, str | None]] = [
        (
            "fos-dan-compile-irqcx-valid-handler",
            (
                "#![no_std]\n"
                "#![forbid(unsafe_code)]\n"
                "extern crate fos_frame_api;\n"
                "use fos_frame_api::time::IrqCx;\n"
                "pub fn valid_handler(cx: &mut IrqCx<'_>) {\n"
                "    let _ = cx.enqueue_deferred(u64::from(cx.vector()));\n"
                "    cx.acknowledge();\n"
                "    cx.mask_line();\n"
                "}\n"
            ),
            0,
            None,
        ),
        (
            "fos-dan-compilefail-irqcx-alloc",
            (
                "#![no_std]\n"
                "#![forbid(unsafe_code)]\n"
                "extern crate fos_frame_api;\n"
                "use fos_frame_api::time::IrqCx;\n"
                "pub fn bad_alloc(cx: &mut IrqCx<'_>) {\n"
                "    let _ = cx.alloc(64);\n"
                "}\n"
            ),
            1,
            "E0599",
        ),
        (
            "fos-dan-compilefail-irqcx-block",
            (
                "#![no_std]\n"
                "#![forbid(unsafe_code)]\n"
                "extern crate fos_frame_api;\n"
                "use fos_frame_api::time::IrqCx;\n"
                "pub fn bad_block(cx: &mut IrqCx<'_>) {\n"
                "    cx.block_until_ready();\n"
                "}\n"
            ),
            1,
            "E0599",
        ),
        (
            "fos-dan-compilefail-irqcx-not-send",
            (
                "#![no_std]\n"
                "#![forbid(unsafe_code)]\n"
                "extern crate fos_frame_api;\n"
                "use fos_frame_api::time::IrqCx;\n"
                "fn require_send<T: Send>() {}\n"
                "pub fn check() { require_send::<IrqCx<'static>>(); }\n"
            ),
            1,
            "E0277",
        ),
        (
            "fos-dan-compilefail-irqcx-not-sync",
            (
                "#![no_std]\n"
                "#![forbid(unsafe_code)]\n"
                "extern crate fos_frame_api;\n"
                "use fos_frame_api::time::IrqCx;\n"
                "fn require_sync<T: Sync>() {}\n"
                "pub fn check() { require_sync::<IrqCx<'static>>(); }\n"
            ),
            1,
            "E0277",
        ),
    ]

    for case_name, src, expected_rc, expected_err in probes:
        t0 = time.monotonic()
        src_path = work_dir / f"{case_name}.rs"
        out_path = work_dir / f"lib{case_name.replace('-', '_')}.rlib"
        src_path.write_text(src, encoding="utf-8")
        proc = subprocess.run(
            [
                rustc_bin,
                "--edition=2024",
                "--crate-type=lib",
                "--extern",
                f"fos_frame_api={rlib_path}",
                str(src_path),
                "-o",
                str(out_path),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        rc_ok = proc.returncode == expected_rc and (expected_rc != 0 or out_path.is_file())
        err_ok = expected_err is None or f"error[{expected_err}]" in proc.stderr
        matched = rc_ok and err_ok
        first_mismatch = None
        if not matched:
            first_mismatch = (
                f"expected rc={expected_rc} err={expected_err}; "
                f"observed rc={proc.returncode} stderr={proc.stderr.strip()[:200]}"
            )
        rows.append(
            {
                "run": run_id,
                "attempt": f"{run_id}-static",
                "case": case_name,
                "unit": "fos-dan",
                "step": step,
                "embedding": "Static",
                "isa": "host-compiler",
                "cpu_feature_mask": "irqcx-type-proof",
                "granule": 4096,
                "boot_id": "none",
                "fixture_digest": sha256_bytes(src.encode("utf-8")),
                "expected": {"rc": expected_rc, "error_code": expected_err},
                "observed": {
                    "rc": proc.returncode,
                    "has_expected_error": err_ok,
                    "register_class": "IrqCx(!Send,!Sync,no-alloc,no-block)",
                },
                "first_mismatch": first_mismatch,
                "status": "passed" if matched else "failed",
                "elapsed_ms": elapsed_ms,
                "replay_cmd": replay_base,
                "tree": tree,
            }
        )
        step += 1
    return rows, step


def frame_observations(work_dir: Path, rustc_bin: str) -> tuple[dict[str, list[int]], str | None]:
    """Run both timer cases against the same Frame library as the IrqCx probes."""
    rlib = work_dir / "libfos_frame_api.rlib"
    if not rlib.is_file():
        return {}, "missing compiled Frame library"
    tests = work_dir / "frame_timer_tests"
    build = subprocess.run(
        [rustc_bin, "--edition=2024", "--test", str(FRAME_TESTS), "--extern",
         f"fos_frame_api={rlib}", "-o", str(tests)],
        capture_output=True, text=True, timeout=60, check=False,
    )
    if build.returncode or not tests.is_file() or tests.is_symlink():
        return {}, f"Frame timer test build exited {build.returncode}: {build.stderr[:240]}"
    cases = (
        "fos_1kc_masked_tsc_deadline_lapic_calibration_and_monotonic_clock",
        "fos_dan_masked_already_due_exact_one_wake_wheel_and_irq_cx",
    )
    result = subprocess.run(
        ["./frame_timer_tests", "--exact", *cases, "--show-output", "--test-threads=1", "--color=never"],
        cwd=work_dir, capture_output=True, text=True, timeout=30, check=False,
    )
    lines = result.stdout.splitlines()
    if result.returncode or any(lines.count(f"test {case} ... ok") != 1 for case in cases):
        return {}, f"missing or failed Frame timer test (exit {result.returncode}): {result.stdout[-240:]}"
    return parse_timer_observations(lines)


def parse_timer_observations(lines: list[str]) -> tuple[dict[str, list[int]], str | None]:
    observations = {}
    widths = {"calibration": 8, "wake": 6}
    for line in lines:
        if not line.startswith("FRM06 "):
            continue
        _, key, *fields = line.split(" ")
        if len(fields) != widths.get(key) or key in observations or not all(
            re.fullmatch(r"[0-9]{1,20}", field) for field in fields
        ):
            return {}, "invalid or duplicate Frame observation"
        observations[key] = [int(field) for field in fields]
    if observations.keys() != widths.keys():
        return {}, "missing Frame timer observations"
    return observations, None


def run_simulated_reference_controls(
    actual: dict[str, list[int]],
    error: str | None,
    run_id: str,
    tree: str,
    step_start: int,
    replay_base: str,
) -> tuple[list[dict[str, object]], int]:
    """Independent Python arithmetic & oracle controls for `fos-1kc`, `fos-dan`, `fos-qhr`."""
    rows: list[dict[str, object]] = []
    step = step_start

    # 1. fos-1kc independent HPET -> LAPIC calibration + one-shot tolerance + seeded failures
    t0 = time.monotonic()
    hpet_hz = 14_318_180
    ref_ticks = 143_182
    local_ticks = 1_000_000
    expected_lapic_hz = 100_000_000
    max_ppm = 5_000
    measured_hz = (local_ticks * hpet_hz) // ref_ticks
    cal_diff = abs(measured_hz - expected_lapic_hz) * 1_000_000
    cal_ppm = (cal_diff + expected_lapic_hz - 1) // expected_lapic_hz
    target_delta_ns = 4_000_000
    programmed_ticks = (target_delta_ns * measured_hz + 999_999_999) // 1_000_000_000
    expected_timer_ns = (programmed_ticks * 1_000_000_000) // measured_hz
    obs_ok_ns = (57_274 * 1_000_000_000) // hpet_hz

    def drift_ppm(ticks: int) -> int:
        target = target_delta_ns * hpet_hz
        diff = ticks * 1_000_000_000 - target
        return -(-diff * 1_000_000 // target)

    obs_ok_ppm = drift_ppm(57_274)
    obs_early_ns = (57_272 * 1_000_000_000) // hpet_hz
    obs_drift_ppm = drift_ppm(58_000)
    reference = {
        "measured_lapic_hz": measured_hz, "cal_ppm": cal_ppm, "programmed_ticks": programmed_ticks,
        "expected_timer_ns": expected_timer_ns, "obs_ok_ns": obs_ok_ns, "obs_ok_ppm": obs_ok_ppm,
        "obs_early_ns": obs_early_ns, "obs_drift_ppm": obs_drift_ppm,
    }
    sim1_ok = (
        error is None
        and actual.get("calibration") == list(reference.values())
        and cal_ppm <= 100
        and expected_timer_ns >= target_delta_ns
        and obs_ok_ns >= target_delta_ns
        and obs_ok_ppm <= max_ppm
        and obs_early_ns < target_delta_ns
        and obs_drift_ppm > max_ppm
    )
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-1kc-sim-lapic-hpet-tolerance",
            "unit": "fos-1kc",
            "step": step,
            "embedding": "Simulated",
            "isa": "x86_64",
            "cpu_feature_mask": "cpuid.01h.ecx[24]=0,invtsc=1,hpet=14318180Hz",
            "granule": 4096,
            "boot_id": "sim-1kc",
            "fixture_digest": sha256_bytes(
                f"fos-1kc|{hpet_hz}|{ref_ticks}|{local_ticks}|{target_delta_ns}".encode("ascii")
            ),
            "expected": {
                "cal_ppm_le": 100,
                "obs_ok_ge_target": True,
                "early_rejected": True,
                "drift_rejected": True,
                "reference": reference,
            },
            "observed": {
                **dict(zip(reference, actual.get("calibration", []))),
                "register_class": "LAPIC-LVT-OneShot+HPET",
            },
            "first_mismatch": None if sim1_ok else error or "calibration_or_tolerance_mismatch",
            "status": "passed" if sim1_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1

    # 2. fos-dan independent masked already-due exact-one-wake + seeded spurious wake check
    t0 = time.monotonic()
    expected_wake = {"masked_wakes": 0, "after_advance_masked": 0, "unmask_wakes": 1,
                     "repeat_wakes": 1, "deadline_ns": 2_000_000, "fired_at_ns": 6_000_000}
    sim2_ok = error is None and actual.get("wake") == list(expected_wake.values())
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-dan-sim-masked-due-wake-once",
            "unit": "fos-dan",
            "step": step,
            "embedding": "Simulated",
            "isa": "x86_64+aarch64",
            "cpu_feature_mask": "irq_masked=1->0",
            "granule": 4096,
            "boot_id": "sim-dan",
            "fixture_digest": sha256_bytes(b"fos-dan|due=2000000|now=5000000|unmask=6000000"),
            "expected": expected_wake,
            "observed": {
                **dict(zip(expected_wake, actual.get("wake", []))),
                "register_class": "DeadlineTimer+IrqMask",
            },
            "first_mismatch": None if sim2_ok else error or "masked_delivery_count_mismatch",
            "status": "passed" if sim2_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1

    # 3. fos-qhr reconciliation negative control: missing, duplicate, and foreign rows MUST fail
    t0 = time.monotonic()
    frozen = ("c1", "c2")
    r_missing = reconcile_events(frozen, [{"case": "c1", "status": "passed"}])
    r_dup = reconcile_events(
        frozen,
        [
            {"case": "c1", "status": "passed"},
            {"case": "c1", "status": "passed"},
            {"case": "c2", "status": "passed"},
        ],
    )
    r_foreign = reconcile_events(
        frozen,
        [
            {"case": "c1", "status": "passed"},
            {"case": "c2", "status": "passed"},
            {"case": "c_extra", "status": "passed"},
        ],
    )
    r_clean = reconcile_events(
        frozen,
        [{"case": "c1", "status": "passed"}, {"case": "c2", "status": "passed"}],
    )
    rec_ok = (
        not r_missing["ok"]
        and r_missing["unrun"] == ["c2"]
        and not r_dup["ok"]
        and r_dup["duplicates"] == ["c1"]
        and not r_foreign["ok"]
        and r_foreign["foreign"] == ["c_extra"]
        and bool(r_clean["ok"])
    )
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-qhr-reconcile-missing-duplicate-foreign",
            "unit": "fos-qhr",
            "step": step,
            "embedding": "Simulated",
            "isa": "host-python",
            "cpu_feature_mask": "inventory-reconciler",
            "granule": 0,
            "boot_id": "none",
            "fixture_digest": sha256_bytes(b"fos-qhr-reconcile-v1"),
            "expected": {"missing_rejected": True, "dup_rejected": True, "foreign_rejected": True},
            "observed": {
                "missing_unrun": r_missing["unrun"],
                "duplicates": r_dup["duplicates"],
                "foreign": r_foreign["foreign"],
                "clean_ok": r_clean["ok"],
            },
            "first_mismatch": None if rec_ok else "reconciler_accepted_invalid_inventory",
            "status": "passed" if rec_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1
    return rows, step


def boot_qemu_capture_serial(
    work_dir: Path,
    arch: str,
    efi_path: Path,
    attempt: str,
    *,
    cpu_override: str | None = None,
    timeout_sec: float = 45.0,
) -> tuple[int, str, str, str, list[str]]:
    """Run one real headless QEMU boot and return `(rc, serial_text, img_sha256, efi_sha256, argv)`."""
    qemu_bin = shutil.which(lab06.QEMU_BINARIES[arch])
    fw_path = lab06.find_edk2_firmware(arch)
    assert qemu_bin is not None and fw_path is not None
    efi_bytes = efi_path.read_bytes()
    efi_sha = sha256_bytes(efi_bytes)
    efi_name_83 = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    cfg_bytes = f"attempt={attempt}\n".encode("ascii")
    disk_sig = int.from_bytes(hashlib.sha256(f"frm06|{arch}|{attempt}".encode()).digest()[:4], "little")
    img_path = work_dir / f"{attempt}.img"
    lab06.build_lab05_esp_image(img_path, efi_bytes, efi_name_83, cfg_bytes, None, disk_signature=disk_sig)
    img_sha = sha256_file(img_path)
    argv = lab06.build_qemu_argv(
        arch, qemu_bin, fw_path, image_path=str(img_path.resolve()), cpu_override=cpu_override
    )
    rc, raw = lab06.capture_qemu_serial(argv, timeout_sec)
    return rc if rc is not None else -1, lab06.serial_text(raw), img_sha, efi_sha, argv


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.06 G1 interrupts/timers dual-ISA E2E verifier (`fos-qhr`)")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--unit-only", action="store_true", help="Run Static compile-fail + Simulated controls only")
    parser.add_argument("--events-out", type=Path, default=None)
    args = parser.parse_args(argv)

    run_id = f"frm06-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    replay_base = (
        f"python3 -IB scripts/test_frm06_e2e.py"
        + (" --unit-only" if args.unit_only else f" --x86-efi {args.x86_efi} --arm-efi {args.arm_efi}")
    )

    missing_prereqs: list[str] = []
    rustc_bin = shutil.which("rustc")
    if rustc_bin is None:
        missing_prereqs.append("rustc")
    if not FRAME_API_LIB.is_file():
        missing_prereqs.append(str(FRAME_API_LIB))
    if not FRAME_TESTS.is_file():
        missing_prereqs.append(str(FRAME_TESTS))
    if not args.unit_only:
        for arch, efi_path in (("x86_64", args.x86_efi), ("aarch64", args.arm_efi)):
            if shutil.which(lab06.QEMU_BINARIES[arch]) is None:
                missing_prereqs.append(lab06.QEMU_BINARIES[arch])
            if lab06.find_edk2_firmware(arch) is None:
                missing_prereqs.append(f"edk2-{arch}-code.fd")
            if not efi_path.is_file():
                missing_prereqs.append(str(efi_path))

    if missing_prereqs:
        summary = {
            "status": "did-not-run",
            "exit_code": 2,
            "run": run_id,
            "tree": tree,
            "missing_prerequisites": missing_prereqs,
            "qualifies_smp_cross_cpu_native": False,
            "qualifies_bare_metal_jitter": False,
            "replay_cmd": replay_base,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 2

    assert rustc_bin is not None
    scratch_root = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=str(scratch_root)))
    events_path = args.events_out or (work_dir / "events.jsonl")

    rows: list[dict[str, object]] = []
    step = 1
    try:
        c_rows, step = run_compile_fail_controls(work_dir, rustc_bin, run_id, tree, step, replay_base)
        rows.extend(c_rows)
        actual, error = frame_observations(work_dir, rustc_bin)
        s_rows, step = run_simulated_reference_controls(actual, error, run_id, tree, step, replay_base)
        rows.extend(s_rows)

        if not args.unit_only:
            # 1. x86_64 with CPUID.01H:ECX[24] explicitly MASKED (`-tsc-deadline`, `fos-1kc`)
            att_x86_masked = f"frm06-x86-masked-{secrets.token_hex(3)}"
            cpu_x86_masked = "qemu64,+smep,+smap,+x2apic,+rdrand,-tsc-deadline"
            t0 = time.monotonic()
            rc, serial_x86_masked, img_sha, efi_x86_sha, _ = boot_qemu_capture_serial(
                work_dir, "x86_64", args.x86_efi, att_x86_masked,
                cpu_override=cpu_x86_masked, timeout_sec=args.timeout,
            )
            ok, reason, obs = validate_timer_trace(
                "x86_64", att_x86_masked, serial_x86_masked, expected_tsc_deadline=0
            )
            if ok and rc != 0:
                reason = f"masked boot exited with rc={rc}"
            ok = ok and rc == 0
            rows.append(
                {
                    "run": run_id,
                    "attempt": att_x86_masked,
                    "case": "fos-1kc-x86-masked-tsc-deadline-live",
                    "unit": "fos-1kc",
                    "step": step,
                    "embedding": "Native",
                    "isa": "x86_64",
                    "cpu_feature_mask": cpu_x86_masked,
                    "granule": 4096,
                    "boot_id": att_x86_masked,
                    "fixture_digest": img_sha,
                    "efi_sha256": efi_x86_sha,
                    "expected": {
                        "rc": 0,
                        "tsc_deadline": "0",
                        "source": "x2apic_oneshot",
                        "irqs": "1",
                        "deferred_while_masked": "1",
                        "tsc_monotonic": "1",
                    },
                    "observed": dict(obs, rc=rc, reason=reason, register_class="x2APIC-MSR+TSC"),
                    "first_mismatch": None if ok else reason,
                    "status": "passed" if ok else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1

            # 2. x86_64 TCG feature-honesty check: verify validator refuses claiming tsc_deadline=1
            # on a real TCG capture where CPUID[01h].ECX[24] is absent (Doctrine C5).
            t0 = time.monotonic()
            ok_claim, reason_claim, obs_claim = validate_timer_trace(
                "x86_64", att_x86_masked, serial_x86_masked, expected_tsc_deadline=1
            )
            mismatch = None
            if not ok:
                mismatch = f"invalid masked boot: {reason}"
            elif ok_claim or reason_claim != "FeatureMaskMismatch":
                mismatch = f"expected FeatureMaskMismatch, got {reason_claim}"
            rows.append(
                {
                    "run": run_id,
                    "attempt": att_x86_masked,
                    "case": "fos-1kc-x86-tcg-feature-honesty",
                    "unit": "fos-1kc",
                    "step": step,
                    "embedding": "Static",
                    "isa": "x86_64",
                    "cpu_feature_mask": cpu_x86_masked,
                    "granule": 4096,
                    "boot_id": att_x86_masked,
                    "fixture_digest": sha256_bytes(serial_x86_masked.encode("utf-8")),
                    "efi_sha256": efi_x86_sha,
                    "expected": {
                        "reject_unbacked_tsc_deadline_claim": True,
                        "reason": "FeatureMaskMismatch",
                    },
                    "observed": {
                        "valid": ok_claim,
                        "reason": reason_claim,
                        "observed_tsc_deadline": (obs_claim.get("handoff") or {}).get("tsc_deadline")
                        if isinstance(obs_claim.get("handoff"), dict)
                        else None,
                        "observed_invtsc": (obs_claim.get("handoff") or {}).get("invtsc")
                        if isinstance(obs_claim.get("handoff"), dict)
                        else None,
                    },
                    "first_mismatch": mismatch,
                    "status": "passed" if mismatch is None else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1

            # 3. aarch64 GICv3 generic timer live boot (`fos-dan`)
            att_arm = f"frm06-arm-{secrets.token_hex(3)}"
            t0 = time.monotonic()
            rc, serial_arm, img_sha, efi_arm_sha, _ = boot_qemu_capture_serial(
                work_dir, "aarch64", args.arm_efi, att_arm, timeout_sec=args.timeout
            )
            ok, reason, obs = validate_timer_trace("aarch64", att_arm, serial_arm)
            ok = ok and rc == 0
            rows.append(
                {
                    "run": run_id,
                    "attempt": att_arm,
                    "case": "fos-dan-aarch64-generic-timer-live",
                    "unit": "fos-dan",
                    "step": step,
                    "embedding": "Native",
                    "isa": "aarch64",
                    "cpu_feature_mask": "virt,gic-version=3,cpu=max",
                    "granule": 4096,
                    "boot_id": att_arm,
                    "fixture_digest": img_sha,
                    "efi_sha256": efi_arm_sha,
                    "expected": {
                        "rc": 0,
                        "source": "gicv3_generic_timer",
                        "ppi": "30",
                        "irqs": "1",
                        "deferred_while_masked": "1",
                    },
                    "observed": dict(obs, rc=rc, reason=reason, register_class="CNTP_CTL_EL0+GICv3"),
                    "first_mismatch": None if ok else reason,
                    "status": "passed" if ok else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1

            # 4 & 5. Fresh teardown + repeat runs on BOTH ISAs (`fos-qhr`)
            boots = {"x86_64": [(att_x86_masked, serial_x86_masked)], "aarch64": [(att_arm, serial_arm)]}
            for arch, efi_path, case_name, cpu_ovr, exp_td, reg_cls in (
                (
                    "x86_64",
                    args.x86_efi,
                    "fos-qhr-x86-repeat-fresh-attempt",
                    cpu_x86_masked,
                    0,
                    "x2APIC-MSR+TSC",
                ),
                (
                    "aarch64",
                    args.arm_efi,
                    "fos-qhr-aarch64-repeat-fresh-attempt",
                    None,
                    None,
                    "CNTP_CTL_EL0+GICv3",
                ),
            ):
                att_rep = f"frm06-rep-{arch[:3]}-{secrets.token_hex(3)}"
                t0 = time.monotonic()
                rc, serial_rep, img_sha, efi_sha, _ = boot_qemu_capture_serial(
                    work_dir, arch, efi_path, att_rep, cpu_override=cpu_ovr, timeout_sec=args.timeout
                )
                boots[arch].append((att_rep, serial_rep))
                ok, reason, obs = validate_timer_trace(
                    arch, att_rep, serial_rep, expected_tsc_deadline=exp_td
                )
                ok = ok and rc == 0
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att_rep,
                        "case": case_name,
                        "unit": "fos-qhr",
                        "step": step,
                        "embedding": "Native",
                        "isa": arch,
                        "cpu_feature_mask": cpu_ovr or "virt,gic-version=3,cpu=max",
                        "granule": 4096,
                        "boot_id": att_rep,
                        "fixture_digest": img_sha,
                        "efi_sha256": efi_sha,
                        "expected": {"rc": 0, "fresh_repeat": True},
                        "observed": dict(obs, rc=rc, reason=reason, register_class=reg_cls),
                        "first_mismatch": None if ok else reason,
                        "status": "passed" if ok else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # 6..10. Seeded negative controls over REAL captured serial logs (unexpected pass FAILS!)
            neg_specs: list[tuple[str, str, str, str, str, int | None, str]] = [
                (
                    "fos-1kc-neg-tsc-deadline-mask-mismatch",
                    "fos-1kc",
                    "x86_64",
                    att_x86_masked,
                    serial_x86_masked.replace("tsc_deadline=0", "tsc_deadline=1", 1),
                    0,  # expect masked 0, mutated trace claims tsc_deadline=1!
                    "FeatureMaskMismatch",
                ),
                (
                    "fos-1kc-neg-non-monotonic-tsc",
                    "fos-1kc",
                    "x86_64",
                    att_x86_masked,
                    serial_x86_masked.replace("tsc_monotonic=1", "tsc_monotonic=0", 1),
                    0,
                    "NonMonotonicClock",
                ),
                (
                    "fos-dan-neg-duplicate-masked-irq",
                    "fos-dan",
                    "aarch64",
                    att_arm,
                    serial_arm.replace("irqs=1 deferred_while_masked=1", "irqs=2 deferred_while_masked=1", 1),
                    None,
                    "DuplicateTimerWake",
                ),
                (
                    "fos-dan-neg-not-deferred-while-masked",
                    "fos-dan",
                    "aarch64",
                    att_arm,
                    serial_arm.replace("deferred_while_masked=1", "deferred_while_masked=0", 1),
                    None,
                    "SpuriousMaskedDelivery",
                ),
                (
                    "fos-qhr-neg-missing-timer-marker",
                    "fos-qhr",
                    "x86_64",
                    att_x86_masked,
                    "\n".join(
                        ln for ln in serial_x86_masked.splitlines() if not ln.startswith("FOS_BOOT:timer ")
                    ) + "\n",
                    0,
                    "MissingTimerMarker",
                ),
            ]
            for case_name, unit, arch, att, mutated_serial, exp_td, expected_reason in neg_specs:
                t0 = time.monotonic()
                ok_trace, reason, obs = validate_timer_trace(
                    arch, att, mutated_serial, expected_tsc_deadline=exp_td
                )
                matched = (not ok_trace) and (reason == expected_reason)
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": unit,
                        "step": step,
                        "embedding": "Static",
                        "isa": arch,
                        "cpu_feature_mask": f"seeded-fault:{expected_reason}",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": sha256_bytes(mutated_serial.encode("utf-8")),
                        "expected": {"valid": False, "reason": expected_reason},
                        "observed": {"valid": ok_trace, "reason": reason},
                        "first_mismatch": None if matched else f"expected {expected_reason}, got valid={ok_trace} reason={reason}",
                        "status": "passed" if matched else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # Every boot above armed three deadlines out of order on its real timer (`fos-5530c`).
            deadline_cases: list[tuple[str, str, str, dict[str, object], dict[str, object]]] = []
            for case_name, arch in (
                ("fos-5530c-x86-deadlines-live", "x86_64"),
                ("fos-5530c-aarch64-deadlines-live", "aarch64"),
            ):
                verdicts = {att: judge_deadlines(arch, att, text) for att, text in boots[arch]}
                deadline_cases.append(
                    (
                        case_name, arch, "Native",
                        {att: "ok" for att in verdicts},
                        {att: reason for att, (reason, _) in verdicts.items()},
                    )
                )
                for att, (_, obs) in verdicts.items():
                    print(f"{case_name} {att}: {obs}", file=sys.stderr)
            wrong = {
                f"{arch}:{expected}": (expected, judge_deadlines(arch, boots[arch][0][0], text)[0])
                for arch in boots
                for expected, text in altered_deadlines(boots[arch][0][1]).items()
            }
            deadline_cases.append(
                (
                    "fos-5530c-neg-altered-deadlines", "x86_64+aarch64", "Static",
                    {"altered": 14, **{name: expected for name, (expected, _) in wrong.items()}},
                    {"altered": len(wrong), **{name: got for name, (_, got) in wrong.items()}},
                )
            )
            for case_name, arch, embedding, expected, observed in deadline_cases:
                rows.append(
                    {
                        "run": run_id,
                        "attempt": f"{run_id}-deadlines",
                        "case": case_name,
                        "unit": "fos-5530c",
                        "step": step,
                        "embedding": embedding,
                        "isa": arch,
                        "cpu_feature_mask": "one-shot-deadlines",
                        "granule": 4096,
                        "boot_id": ",".join(att for att, _ in boots.get(arch, [])) or "none",
                        "fixture_digest": sha256_bytes(
                            "".join(text for att_text in boots.values() for _, text in att_text).encode("utf-8")
                        ),
                        "expected": expected,
                        "observed": observed,
                        "first_mismatch": None if expected == observed else f"expected {expected}, got {observed}",
                        "status": "passed" if expected == observed else "failed",
                        "elapsed_ms": 0,
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # 11. Missing EFI image MUST return did-not-run (exit 2), NEVER pass!
            t0 = time.monotonic()
            missing_img = work_dir / "does-not-exist.img"
            dnr = lab06.run_qemu_boot_attempt(
                "x86_64",
                "frm06-missing-img",
                image_path=str(missing_img),
                timeout_sec=5.0,
                require_image=True,
            )
            dnr_ok = dnr.get("verdict") == "did-not-run" and dnr.get("exit_code") == 2
            rows.append(
                {
                    "run": run_id,
                    "attempt": "frm06-missing-img",
                    "case": "fos-qhr-neg-missing-efi-did-not-run",
                    "unit": "fos-qhr",
                    "step": step,
                    "embedding": "Static",
                    "isa": "x86_64",
                    "cpu_feature_mask": "missing-boot-image",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(b"missing-boot-image"),
                    "expected": {"verdict": "did-not-run", "exit_code": 2},
                    "observed": {
                        "verdict": dnr.get("verdict"),
                        "exit_code": dnr.get("exit_code"),
                        "error_code": dnr.get("error_code"),
                    },
                    "first_mismatch": None if dnr_ok else f"unexpected outcome: {dnr}",
                    "status": "passed" if dnr_ok else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1

        events_path.parent.mkdir(parents=True, exist_ok=True)
        with events_path.open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True) + "\n")

        expected_cases = UNIT_CASES if args.unit_only else ALL_CASES
        rec = reconcile_events(expected_cases, rows)
        summary = {
            "status": "passed" if rec["ok"] else "failed",
            "exit_code": 0 if rec["ok"] else 1,
            "run": run_id,
            "tree": tree,
            "mode": "unit-only" if args.unit_only else "full-dual-isa",
            "embeddings_exercised": sorted({str(r["embedding"]) for r in rows}),
            "cases_expected": rec["expected"],
            "cases_passed": rec["passed"],
            "cases_failed": len(rec["failed"]),
            "cases_unrun": len(rec["unrun"]),
            "failed_cases": rec["failed"],
            "unrun_cases": rec["unrun"],
            "duplicates": rec["duplicates"],
            "foreign": rec["foreign"],
            "events_jsonl": str(events_path),
            "qualifies_smp_cross_cpu_native": False,
            "qualifies_x86_tsc_deadline_invtsc_native": False,
            "qualifies_bare_metal_jitter": False,
            "non_claim_boundary": "single-bsp-qemu-tcg-native(x86_64-masked-tsc-deadline+aarch64-gicv3)+safe-frame-api-simulated+rustc-irqcx-static;x86-tsc-deadline-invtsc-requires-kvm-or-hw;smp-monotonicity-awaits-FRM.07;hw-jitter-awaits-LAB.12",
            "replay_cmd": replay_base,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0 if rec["ok"] else 1
    finally:
        # Clean teardown of temporary disk images and probe artifacts while preserving `events.jsonl`!
        for item in work_dir.iterdir():
            if item.resolve() == events_path.resolve():
                continue
            if item.is_file():
                item.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
