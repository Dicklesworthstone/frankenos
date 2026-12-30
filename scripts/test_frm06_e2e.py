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
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402
from test_frm02_e2e import DEADLINE_LINE, MAX_EARLY_PPM, deadline_lines, judge_deadlines  # noqa: E402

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
UNSIGNED_DEC_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")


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


def _is_exact_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _raw_contains_canary(data: bytes | str | None, canary: str) -> bool:
    if data is None or not canary:
        return False
    if isinstance(data, bytes):
        return canary.encode("utf-8") in data
    return canary in data


def _redact_canary(obj: object, canary: str) -> object:
    if not canary:
        return obj
    if isinstance(obj, str):
        return obj.replace(canary, "<redacted-canary>")
    if isinstance(obj, list):
        return [_redact_canary(item, canary) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_canary(v, canary) for k, v in obj.items()}
    return obj


def redact_path(p: Path) -> str:
    try:
        return str(p.resolve().relative_to(ROOT.resolve()))
    except (OSError, ValueError):
        return f"<external>/{p.name}"


def safe_scratch_base() -> Path:
    for cand in (
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
        Path("/tmp"),
    ):
        try:
            p = cand.resolve()
        except OSError:
            continue
        if (
            p.is_dir()
            and p != ROOT
            and ROOT not in p.parents
            and os.access(p, os.W_OK | os.X_OK)
        ):
            return p
    return Path("/tmp")


def _cleanup_work_dir(work_dir: Path, events_path: Path) -> None:
    if not work_dir.exists():
        return
    try:
        events_resolved = events_path.resolve()
        work_resolved = work_dir.resolve()
    except OSError:
        shutil.rmtree(work_dir, ignore_errors=True)
        return
    events_inside = work_resolved in events_resolved.parents and events_path.is_file()
    if not events_inside:
        shutil.rmtree(work_dir, ignore_errors=True)
        return
    for item in work_dir.iterdir():
        try:
            if item.resolve() == events_resolved:
                continue
        except OSError:
            pass
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item, ignore_errors=True)
        else:
            try:
                item.unlink()
            except OSError:
                pass


def current_git_tree() -> str:
    if not (ROOT / ".git").exists():
        return "unbound"
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "write-tree"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15,
        )
        tree = proc.stdout.strip() if proc.returncode == 0 else ""
        if not tree:
            return "unbound"
        dirty = subprocess.run(
            ["git", "-C", str(ROOT), "diff", "--quiet"],
            capture_output=True,
            check=False,
            timeout=15,
        )
        return f"{tree}-dirty" if dirty.returncode != 0 else tree
    except (OSError, subprocess.TimeoutExpired):
        return "unbound"


def parse_kv_marker(serial_text: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    tag = f"FOS_BOOT:{stage}"
    prefix = f"{tag} "
    matched: list[dict[str, str]] = []
    for raw in serial_text.split("\n"):
        line = raw.rstrip("\r").strip(" \t")
        if line != tag and not line.startswith(prefix):
            continue
        if line == tag:
            return None
        tokens = line[len(prefix) :].split(" ")
        if not tokens or any(tok == "" or "\t" in tok for tok in tokens):
            return None
        if tokens[-1] != "ok":
            return None
        kv: dict[str, str] = {}
        for tok in tokens[:-1]:
            if "=" not in tok:
                return None
            k, v = tok.split("=", 1)
            if not k or not v or k == "_ok" or k in kv:
                return None
            kv[k] = v
        if kv.get("arch") == arch and kv.get("attempt") == attempt:
            matched.append(kv)
        else:
            return None
    return matched[0] if len(matched) == 1 else None


def validate_timer_trace(
    arch: str,
    attempt: str,
    serial_text: str,
    *,
    expected_tsc_deadline: int | None = None,
    min_ready_ticks: int = 4,
    timed_out: bool = False,
    returncode: int = 0,
) -> tuple[bool, str, dict[str, object]]:
    """Independent FRM.06 timer/feature validator over a captured serial log."""
    judged = lab06.judge_serial(
        arch,
        attempt,
        serial_text.encode("utf-8"),
        timed_out=timed_out,
        frame_profile=True,
        returncode=returncode,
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
    if timed_out:
        return False, "QemuTimedOut", obs
    if returncode != 0:
        return False, f"QemuExit:{returncode}", obs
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
    raw_ticks = ready.get("ticks")
    if raw_ticks is None or UNSIGNED_DEC_RE.fullmatch(raw_ticks) is None:
        return False, "MalformedTicks", obs
    ticks = int(raw_ticks)
    if ticks < min_ready_ticks:
        return False, "InsufficientWorkerTicks", obs

    return True, "ok", obs


def judge_interrupts(
    arch: str, attempt: str, serial_text: str, source: str | None = None
) -> tuple[str, dict[str, object]]:
    """The judge of every gated boot, and here the timer must also have interrupted.

    `source` is the route the guest must have taken, by default that of an emulated processor.
    """
    reason, obs = judge_deadlines(deadline_lines(serial_text), arch, attempt, source)
    return ("NoInterrupt", obs) if reason == "ok" and obs["irqs"] == 0 else (reason, obs)


def altered_deadlines(serial_text: str) -> dict[str, str]:
    """The same capture with one thing wrong, by the reason that must refuse it."""
    dlines = deadline_lines(serial_text)
    if len(dlines) != 1:
        return {}
    line = dlines[0]
    match = DEADLINE_LINE.fullmatch(line)
    if match is None:
        return {}
    wake_parts = match[4].split(",")
    if len(wake_parts) != 3:
        return {}
    first, second, third = wake_parts
    ident, due, _ = second.split(":")
    raw_lines = serial_text.split("\n")
    hit_idx = next(
        (i for i, raw in enumerate(raw_lines) if raw.rstrip("\r").strip(" \t") == line),
        None,
    )
    if hit_idx is None:
        return {}
    altered: dict[str, str] = {
        "EarlyWake": line.replace(second, f"{ident}:{due}:{int(due) - 1}", 1),
        "WakesOutOfOrder": line.replace(match[4], ",".join((second, first, third)), 1),
        "WrongDeadlines": line.replace(f",{third}", "", 1),
        "EarlyInterrupt": line.replace(f"early_ppm={match[6]} ", f"early_ppm={MAX_EARLY_PPM + 1} ", 1),
        "DeadlinesRefused": f"{line[:-3]} fail" if line.endswith(" ok") else line,
        "ForeignDeadlines": line.replace(f"attempt={match[2]} ", "attempt=another ", 1),
        "DeadlineLineCount": "",
    }
    if int(match[5]) > 0:
        altered["NoInterrupt"] = line.replace(f" irqs={match[5]} ", " irqs=0 ", 1)

    out: dict[str, str] = {}
    for reason, new_line in altered.items():
        if new_line == line:
            continue
        mutated_lines = list(raw_lines)
        mutated_lines[hit_idx] = new_line
        out[reason] = "\n".join(mutated_lines)
    return out


def reconcile_events(expected: tuple[str, ...], rows: list[dict[str, object]]) -> dict[str, object]:
    """Independently reconcile emitted terminal events against the frozen inventory."""
    expected_unique = len(set(expected)) == len(expected)
    expected_set = set(expected)
    valid_rows: list[tuple[str, dict[str, object]]] = []
    malformed = 0
    for r in rows:
        if not isinstance(r, dict):
            malformed += 1
            continue
        cid = r.get("case")
        if not isinstance(cid, str) or not cid:
            malformed += 1
            continue
        valid_rows.append((cid, r))
    counts = Counter(cid for cid, _ in valid_rows)
    duplicates = sorted(name for name, c in counts.items() if c > 1)
    foreign = sorted(name for name in counts if name not in expected_set)
    unrun = [name for name in expected if name not in counts] + [
        cid for cid, r in valid_rows if r.get("status") == "did-not-run" and cid in expected_set
    ]
    failed: list[str] = []
    passed: list[str] = []
    for cid, r in valid_rows:
        st = r.get("status")
        leaked_bad = "leaked_canary" in r and r["leaked_canary"] is not False
        has_div = r.get("first_divergence") is not None or r.get("first_mismatch") is not None
        if st not in ("passed", "did-not-run") or leaked_bad or (st == "passed" and has_div):
            failed.append(cid)
        elif st == "passed" and cid in expected_set:
            passed.append(cid)
    if malformed:
        failed.append(f"<malformed-rows:{malformed}>")
    if not expected_unique:
        failed.append("<duplicate-expected-inventory>")
    ok = (
        expected_unique
        and len(expected) > 0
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


def classify_verdict(rec: dict[str, object]) -> tuple[str, int]:
    if rec["failed"] or rec["duplicates"] or rec["foreign"]:
        return "failed", 1
    if rec["unrun"] or rec["expected"] == 0:
        return "did-not-run", 2
    return ("passed", 0) if rec["ok"] else ("failed", 1)


def run_compile_fail_controls(
    work_dir: Path,
    rustc_bin: str,
    run_id: str,
    tree: str,
    step_start: int,
    replay_base: str,
    canary: str = "",
) -> tuple[list[dict[str, object]], int, bool]:
    """Compile `fos-frame-api` to an isolated `.rlib` and verify `IrqCx` compile-fail rules."""
    rlib_path = work_dir / "libfos_frame_api.rlib"
    env = {**os.environ, "FOS_FRM06_CANARY": canary} if canary else os.environ.copy()
    leaked_any = False
    try:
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
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=60,
        )
        build_rc: int | None = build.returncode
        build_err = build.stderr.strip()[:240]
        if _raw_contains_canary(build.stdout, canary) or _raw_contains_canary(build.stderr, canary):
            leaked_any = True
    except subprocess.TimeoutExpired as exc:
        leaked_any = leaked_any or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        build_rc, build_err = None, "rustc timeout compiling fos-frame-api"
    except OSError as exc:
        build_rc, build_err = -1, f"rustc exec error: {exc.strerror or type(exc).__name__}"

    rows: list[dict[str, object]] = []
    step = step_start
    if build_rc != 0 or not rlib_path.is_file():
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
                    "observed": {"compile_rlib": build_rc},
                    "first_mismatch": build_err,
                    "status": "failed",
                    "elapsed_ms": 0,
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1
        return rows, step, leaked_any

    probes: list[tuple[str, str, int, str | None, str | None]] = [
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
            "alloc",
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
            "block_until_ready",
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
            "Send",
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
            "Sync",
        ),
    ]

    for case_name, src, expected_rc, expected_err, expected_trait in probes:
        t0 = time.monotonic()
        src_path = work_dir / f"{case_name}.rs"
        out_path = work_dir / f"lib{case_name.replace('-', '_')}.rlib"
        src_path.write_text(src, encoding="utf-8")
        try:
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
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=30,
            )
            p_rc: int | None = proc.returncode
            p_stderr = proc.stderr
            if _raw_contains_canary(proc.stdout, canary) or _raw_contains_canary(proc.stderr, canary):
                leaked_any = True
        except subprocess.TimeoutExpired as exc:
            leaked_any = leaked_any or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
            p_rc, p_stderr = None, "timeout"
        except OSError as exc:
            p_rc, p_stderr = -1, f"exec error: {exc.strerror or type(exc).__name__}"

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        rc_ok = p_rc == expected_rc and (expected_rc != 0 or out_path.is_file())
        err_ok = expected_err is None or f"error[{expected_err}]" in p_stderr
        trait_ok = expected_trait is None or expected_trait in p_stderr
        matched = rc_ok and err_ok and trait_ok and not leaked_any
        first_mismatch = None
        if not matched:
            first_mismatch = (
                f"expected rc={expected_rc} err={expected_err} token={expected_trait}; "
                f"observed rc={p_rc} stderr={p_stderr.strip()[:200]}"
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
                "expected": {"rc": expected_rc, "error_code": expected_err, "diagnostic_token": expected_trait},
                "observed": {
                    "rc": p_rc,
                    "has_expected_error": err_ok and trait_ok,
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
    return rows, step, leaked_any


def frame_observations(
    work_dir: Path, rustc_bin: str, canary: str = ""
) -> tuple[dict[str, list[int]], str | None]:
    """Run both timer cases against the same Frame library as the IrqCx probes."""
    rlib = work_dir / "libfos_frame_api.rlib"
    if not rlib.is_file():
        return {}, "missing compiled Frame library"
    tests = work_dir / "frame_timer_tests"
    env = {**os.environ, "FOS_FRM06_CANARY": canary} if canary else os.environ.copy()
    try:
        build = subprocess.run(
            [
                rustc_bin,
                "--edition=2024",
                "--test",
                str(FRAME_TESTS),
                "--extern",
                f"fos_frame_api={rlib}",
                "-o",
                str(tests),
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {}, "Frame timer test build timed out"
    except OSError as exc:
        return {}, f"Frame timer test build exec error: {exc.strerror or type(exc).__name__}"
    if build.returncode or not tests.is_file() or tests.is_symlink():
        return {}, f"Frame timer test build exited {build.returncode}: {build.stderr[:240]}"
    cases = (
        "fos_1kc_masked_tsc_deadline_lapic_calibration_and_monotonic_clock",
        "fos_dan_masked_already_due_exact_one_wake_wheel_and_irq_cx",
    )
    try:
        result = subprocess.run(
            ["./frame_timer_tests", "--exact", *cases, "--show-output", "--test-threads=1", "--color=never"],
            cwd=work_dir,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {}, "Frame timer test execution timed out"
    except OSError as exc:
        return {}, f"Frame timer test exec error: {exc.strerror or type(exc).__name__}"
    if _raw_contains_canary(result.stdout, canary) or _raw_contains_canary(result.stderr, canary):
        return {}, "canary leaked in Frame timer test output"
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
        "measured_lapic_hz": measured_hz,
        "cal_ppm": cal_ppm,
        "programmed_ticks": programmed_ticks,
        "expected_timer_ns": expected_timer_ns,
        "obs_ok_ns": obs_ok_ns,
        "obs_ok_ppm": obs_ok_ppm,
        "obs_early_ns": obs_early_ns,
        "obs_drift_ppm": obs_drift_ppm,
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
    expected_wake = {
        "masked_wakes": 0,
        "after_advance_masked": 0,
        "unmask_wakes": 1,
        "repeat_wakes": 1,
        "deadline_ns": 2_000_000,
        "fired_at_ns": 6_000_000,
    }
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
    r_dnr = reconcile_events(
        frozen,
        [{"case": "c1", "status": "passed"}, {"case": "c2", "status": "did-not-run"}],
    )
    rec_ok = (
        not r_missing["ok"]
        and r_missing["unrun"] == ["c2"]
        and not r_dup["ok"]
        and r_dup["duplicates"] == ["c1"]
        and not r_foreign["ok"]
        and r_foreign["foreign"] == ["c_extra"]
        and bool(r_clean["ok"])
        and classify_verdict(r_dnr) == ("did-not-run", 2)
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
            "fixture_digest": sha256_bytes(b"fos-qhr-reconcile-v2"),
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
) -> tuple[int | None, str, str, str, list[str]]:
    """Run one real headless QEMU boot and return `(rc, serial_text, img_sha256, efi_sha256, argv)`."""
    qemu_bin = shutil.which(lab06.QEMU_BINARIES[arch])
    fw_path = lab06.find_edk2_firmware(arch)
    if qemu_bin is None or fw_path is None:
        raise RuntimeError(f"missing QEMU/firmware prerequisite for {arch}")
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
    return rc, lab06.serial_text(raw), img_sha, efi_sha, argv


def _mutate_stage_token(serial: str, stage: str, old: str, new: str) -> str:
    prefix = f"FOS_BOOT:{stage} "
    lines = serial.split("\n")
    for idx, raw in enumerate(lines):
        stripped = raw.rstrip("\r").strip(" \t")
        if not stripped.startswith(prefix):
            continue
        tokens = stripped.split(" ")
        if tokens.count(old) == 1:
            tokens[tokens.index(old)] = new
            lines[idx] = " ".join(tokens)
            return "\n".join(lines)
    return serial


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.06 G1 interrupts/timers dual-ISA E2E verifier (`fos-qhr`)")
    parser.add_argument("--unit", action="store_true", help="Run offline pure-Python parser/judge unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--unit-only", action="store_true", help="Run Static compile-fail + Simulated controls only")
    parser.add_argument("--events-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestFrm06Harness)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a finite positive number")

    run_id = f"frm06-{uuid.uuid4().hex[:8]}"
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    tree = current_git_tree()
    replay_base = (
        f"python3 -IB scripts/test_frm06_e2e.py --timeout {args.timeout}"
        + (
            " --unit-only"
            if args.unit_only
            else f" --x86-efi {redact_path(args.x86_efi)} --arm-efi {redact_path(args.arm_efi)}"
        )
    )

    missing_prereqs: list[str] = []
    rustc_bin = shutil.which("rustc")
    if rustc_bin is None:
        missing_prereqs.append("rustc")
    if not FRAME_API_LIB.is_file():
        missing_prereqs.append(redact_path(FRAME_API_LIB))
    if not FRAME_TESTS.is_file():
        missing_prereqs.append(redact_path(FRAME_TESTS))
    if not args.unit_only:
        for arch, efi_path in (("x86_64", args.x86_efi), ("aarch64", args.arm_efi)):
            if shutil.which(lab06.QEMU_BINARIES[arch]) is None:
                missing_prereqs.append(lab06.QEMU_BINARIES[arch])
            if lab06.find_edk2_firmware(arch) is None:
                missing_prereqs.append(f"edk2-{arch}-code.fd")
            if not efi_path.is_file():
                missing_prereqs.append(redact_path(efi_path))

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
        print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
        return 2

    if rustc_bin is None:
        raise RuntimeError("missing rustc escaped preflight")

    scratch_root = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=str(scratch_root)))
    events_path = args.events_out or (work_dir / "events.jsonl")

    rows: list[dict[str, object]] = []
    step = 1
    canary_leaked = False
    try:
        c_rows, step, c_leaked = run_compile_fail_controls(
            work_dir, rustc_bin, run_id, tree, step, replay_base, canary
        )
        canary_leaked = canary_leaked or c_leaked
        rows.extend(c_rows)
        actual, error = frame_observations(work_dir, rustc_bin, canary)
        s_rows, step = run_simulated_reference_controls(actual, error, run_id, tree, step, replay_base)
        rows.extend(s_rows)

        if not args.unit_only:
            # 1. x86_64 with CPUID.01H:ECX[24] explicitly MASKED (`-tsc-deadline`, `fos-1kc`)
            att_x86_masked = f"frm06-x86-masked-{secrets.token_hex(3)}"
            cpu_x86_masked = "qemu64,+smep,+smap,+x2apic,+rdrand,-tsc-deadline"
            t0 = time.monotonic()
            rc_x86, serial_x86_masked, img_sha, efi_x86_sha, _ = boot_qemu_capture_serial(
                work_dir, "x86_64", args.x86_efi, att_x86_masked,
                cpu_override=cpu_x86_masked, timeout_sec=args.timeout,
            )
            ok_x86, reason_x86, obs_x86 = validate_timer_trace(
                "x86_64",
                att_x86_masked,
                serial_x86_masked,
                expected_tsc_deadline=0,
                timed_out=(rc_x86 is None),
                returncode=rc_x86 if rc_x86 is not None else -1,
            )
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
                    "observed": dict(obs_x86, rc=rc_x86, reason=reason_x86, register_class="x2APIC-MSR+TSC"),
                    "first_mismatch": None if ok_x86 else reason_x86,
                    "status": "passed" if ok_x86 else "failed",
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
            if not ok_x86:
                mismatch = f"invalid masked boot: {reason_x86}"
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
            rc_arm, serial_arm, img_sha, efi_arm_sha, _ = boot_qemu_capture_serial(
                work_dir, "aarch64", args.arm_efi, att_arm, timeout_sec=args.timeout
            )
            ok_arm, reason_arm, obs_arm = validate_timer_trace(
                "aarch64",
                att_arm,
                serial_arm,
                timed_out=(rc_arm is None),
                returncode=rc_arm if rc_arm is not None else -1,
            )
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
                    "observed": dict(obs_arm, rc=rc_arm, reason=reason_arm, register_class="CNTP_CTL_EL0+GICv3"),
                    "first_mismatch": None if ok_arm else reason_arm,
                    "status": "passed" if ok_arm else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1

            # 4 & 5. Fresh teardown + repeat runs on BOTH ISAs (`fos-qhr`)
            boots: dict[str, list[tuple[str, str, int | None]]] = {
                "x86_64": [(att_x86_masked, serial_x86_masked, rc_x86)],
                "aarch64": [(att_arm, serial_arm, rc_arm)],
            }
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
                rc_rep, serial_rep, img_sha, efi_sha, _ = boot_qemu_capture_serial(
                    work_dir, arch, efi_path, att_rep, cpu_override=cpu_ovr, timeout_sec=args.timeout
                )
                boots[arch].append((att_rep, serial_rep, rc_rep))
                ok_rep, reason_rep, obs_rep = validate_timer_trace(
                    arch,
                    att_rep,
                    serial_rep,
                    expected_tsc_deadline=exp_td,
                    timed_out=(rc_rep is None),
                    returncode=rc_rep if rc_rep is not None else -1,
                )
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
                        "observed": dict(obs_rep, rc=rc_rep, reason=reason_rep, register_class=reg_cls),
                        "first_mismatch": None if ok_rep else reason_rep,
                        "status": "passed" if ok_rep else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # 6..10. Seeded negative controls over REAL captured serial logs (unexpected pass FAILS!)
            neg_specs: list[tuple[str, str, str, str, bool, str, str, int | None, str]] = [
                (
                    "fos-1kc-neg-tsc-deadline-mask-mismatch",
                    "fos-1kc",
                    "x86_64",
                    att_x86_masked,
                    ok_x86,
                    serial_x86_masked,
                    _mutate_stage_token(serial_x86_masked, "handoff", "tsc_deadline=0", "tsc_deadline=1"),
                    0,
                    "FeatureMaskMismatch",
                ),
                (
                    "fos-1kc-neg-non-monotonic-tsc",
                    "fos-1kc",
                    "x86_64",
                    att_x86_masked,
                    ok_x86,
                    serial_x86_masked,
                    _mutate_stage_token(serial_x86_masked, "timer", "tsc_monotonic=1", "tsc_monotonic=0"),
                    0,
                    "NonMonotonicClock",
                ),
                (
                    "fos-dan-neg-duplicate-masked-irq",
                    "fos-dan",
                    "aarch64",
                    att_arm,
                    ok_arm,
                    serial_arm,
                    _mutate_stage_token(serial_arm, "timer", "irqs=1", "irqs=2"),
                    None,
                    "DuplicateTimerWake",
                ),
                (
                    "fos-dan-neg-not-deferred-while-masked",
                    "fos-dan",
                    "aarch64",
                    att_arm,
                    ok_arm,
                    serial_arm,
                    _mutate_stage_token(serial_arm, "timer", "deferred_while_masked=1", "deferred_while_masked=0"),
                    None,
                    "SpuriousMaskedDelivery",
                ),
                (
                    "fos-qhr-neg-missing-timer-marker",
                    "fos-qhr",
                    "x86_64",
                    att_x86_masked,
                    ok_x86,
                    serial_x86_masked,
                    "\n".join(
                        ln
                        for ln in serial_x86_masked.split("\n")
                        if not ln.rstrip("\r").strip(" \t").startswith("FOS_BOOT:timer ")
                    ),
                    0,
                    "MissingTimerMarker",
                ),
            ]
            for case_name, unit, arch, att, base_ok, baseline, mutated_serial, exp_td, expected_reason in neg_specs:
                t0 = time.monotonic()
                if not base_ok:
                    matched, ok_trace, reason = False, False, "BaselineBootFailed"
                elif mutated_serial == baseline:
                    matched, ok_trace, reason = False, False, "MutationNoOp"
                else:
                    ok_trace, reason, _obs = validate_timer_trace(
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
                        "first_mismatch": None
                        if matched
                        else f"expected {expected_reason}, got valid={ok_trace} reason={reason}",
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
                verdicts: dict[str, tuple[str, dict[str, object]]] = {}
                for att, text, boot_rc in boots[arch]:
                    d_reason, d_obs = judge_interrupts(arch, att, text)
                    if d_reason == "ok" and boot_rc != 0:
                        d_reason = "QemuTimedOut" if boot_rc is None else f"QemuExit:{boot_rc}"
                    verdicts[att] = (d_reason, d_obs)
                deadline_cases.append(
                    (
                        case_name,
                        arch,
                        "Native",
                        {att: "ok" for att in verdicts},
                        {att: reason for att, (reason, _) in verdicts.items()},
                    )
                )
                for att, (_, obs) in verdicts.items():
                    print(f"{case_name} {att}: {obs}", file=sys.stderr)
            wrong = {
                f"{arch}:{expected}": (expected, judge_interrupts(arch, boots[arch][0][0], text)[0])
                for arch in boots
                for expected, text in altered_deadlines(boots[arch][0][1]).items()
            }
            deadline_cases.append(
                (
                    "fos-5530c-neg-altered-deadlines",
                    "x86_64+aarch64",
                    "Static",
                    {"altered": 16, **{name: expected for name, (expected, _) in wrong.items()}},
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
                        "boot_id": ",".join(att for att, _t, _r in boots.get(arch, [])) or "none",
                        "fixture_digest": sha256_bytes(
                            "".join(text for att_text in boots.values() for _, text, _ in att_text).encode("utf-8")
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
            dnr_ok = (
                dnr.get("verdict") == "did-not-run"
                and _is_exact_int(dnr.get("exit_code"))
                and dnr.get("exit_code") == 2
                and dnr.get("error_code") == "MissingBootImage"
            )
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
                    "expected": {"verdict": "did-not-run", "exit_code": 2, "error_code": "MissingBootImage"},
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
        serialized: list[str] = []
        for row in rows:
            line = json.dumps(row, sort_keys=True, allow_nan=False)
            if canary in line:
                canary_leaked = True
                line = json.dumps(_redact_canary(row, canary), sort_keys=True, allow_nan=False)
            serialized.append(line)
        with events_path.open("w", encoding="utf-8") as fh:
            for line in serialized:
                fh.write(f"{line}\n")

        expected_cases = UNIT_CASES if args.unit_only else ALL_CASES
        rec = reconcile_events(expected_cases, rows)
        verdict, exit_code = classify_verdict(rec)
        if canary_leaked:
            verdict, exit_code = "failed", 1
        summary = {
            "status": verdict,
            "exit_code": exit_code,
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
            "leaked_canary": canary_leaked,
            "events_jsonl": str(events_path),
            "qualifies_smp_cross_cpu_native": False,
            "qualifies_x86_tsc_deadline_invtsc_native": False,
            "qualifies_bare_metal_jitter": False,
            "non_claim_boundary": "single-bsp-qemu-tcg-native(x86_64-masked-tsc-deadline+aarch64-gicv3)+safe-frame-api-simulated+rustc-irqcx-static;x86-tsc-deadline-invtsc-requires-kvm-or-hw;smp-monotonicity-awaits-FRM.07;hw-jitter-awaits-LAB.12",
            "replay_cmd": replay_base,
        }
        out_json = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
        if canary in out_json:
            summary = _redact_canary(summary, canary)  # type: ignore[assignment]
            summary["status"] = "failed"
            summary["exit_code"] = 1
            summary["leaked_canary"] = True
            exit_code = 1
            out_json = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
        print(out_json)
        return exit_code
    finally:
        _cleanup_work_dir(work_dir, events_path)


class TestFrm06Harness(unittest.TestCase):
    def _valid_x86_serial(self, attempt: str = "a1", td: str = "0") -> str:
        return "\n".join(
            [
                f"FOS_BOOT:loader arch=x86_64 attempt={attempt} slot=0 trial=0 exit_boot_services=1 ok",
                f"FOS_BOOT:handoff arch=x86_64 attempt={attempt} granule=4096 transfer_wiped=1 nx=1 smep=1 smap=1 x2apic=1 tsc_deadline={td} invtsc=0 acpi=1 entropy_sources=1 ok",
                f"FOS_BOOT:mmu arch=x86_64 attempt={attempt} granule=4096 wx=enforced guard=unmapped stack_mapped=1 handoff_mapped=1 bootinfo_ro=1 levels=4 smep=1 smap=1 bootinfo_bytes=0 ok",
                f"FOS_BOOT:trap arch=x86_64 attempt={attempt} protected=4 bp_vector=3 bp_count=1 pf_vector=14 pf_count=1 pf_err=0 cr2_matched=1 info_write_fault=1 info_err=3 info_unchanged=1 ok",
                f"FOS_BOOT:timer arch=x86_64 attempt={attempt} irqs=1 deferred_while_masked=1 source=x2apic_oneshot tsc_monotonic=1 ok",
                f"FOS_BOOT:ready arch=x86_64 attempt={attempt} granule=4096 status=brought_up passes=2 root=1 workers=2 turns=4 resumes=2 idle=1 ticks=4 guards=2 user=1 isolated=1 table=1 calls=8 dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1 heap=64 slab=1 reclaimed=64 frames=20000 restored=20000 ok",
            ]
        ) + "\n"

    def test_validate_timer_trace_positive_and_timeout_rc_negatives(self) -> None:
        ser = self._valid_x86_serial("a1", td="0")
        ok, reason, _ = validate_timer_trace("x86_64", "a1", ser, expected_tsc_deadline=0)
        self.assertTrue(ok, reason)

        # Compatibility with test_lab06_e2e: missing/corrupt tsc_deadline reports Lab06Rejected.
        no_td = ser.replace(" tsc_deadline=0", "")
        self.assertEqual(
            validate_timer_trace("x86_64", "a1", no_td, expected_tsc_deadline=1)[:2],
            (False, "Lab06Rejected:FrameObservationMismatch"),
        )
        bad_td = ser.replace(" tsc_deadline=0", " tsc_deadline=x")
        self.assertEqual(
            validate_timer_trace("x86_64", "a1", bad_td, expected_tsc_deadline=1)[:2],
            (False, "Lab06Rejected:FrameObservationMismatch"),
        )
        # Timeout and nonzero exit never report reason == "ok".
        self.assertEqual(validate_timer_trace("x86_64", "a1", ser, timed_out=True)[:2], (False, "QemuTimedOut"))
        self.assertEqual(validate_timer_trace("x86_64", "a1", ser, returncode=1)[:2], (False, "QemuExit:1"))

    def test_altered_deadlines_and_judge_interrupts(self) -> None:
        wakes = "1:2000000:2000100,2:4000000:4000100,0:6000000:6000100"
        line = f"  FOS_TIMER:deadlines arch=x86_64 attempt=a1 source=X86CalibratedLapicAcpiPm wakes={wakes} irqs=3 early_ppm=0 tries=1 ok"
        self.assertEqual(judge_interrupts("x86_64", "a1", line)[0], "ok")
        self.assertEqual(judge_interrupts("x86_64", "a1", line.replace("irqs=3", "irqs=0"))[0], "NoInterrupt")

        altered = altered_deadlines(line)
        self.assertEqual(len(altered), 8)
        for want, mutated in altered.items():
            self.assertEqual(judge_interrupts("x86_64", "a1", mutated)[0], want)

        # Non-3 wake list returns {} without crashing with ValueError!
        two_wakes = line.replace(wakes, "1:2000000:2000100,2:4000000:4000100")
        self.assertEqual(altered_deadlines(two_wakes), {})
        # irqs=0 never emits a no-op NoInterrupt entry!
        zero_irqs = altered_deadlines(line.replace("irqs=3", "irqs=0"))
        self.assertNotIn("NoInterrupt", zero_irqs)

    def test_reconcile_events_and_timeout_validation(self) -> None:
        r_dnr = reconcile_events(("a", "b"), [{"case": "a", "status": "passed"}, {"case": "b", "status": "did-not-run"}])
        self.assertEqual(classify_verdict(r_dnr), ("did-not-run", 2))
        r_dup_exp = reconcile_events(("a", "a"), [{"case": "a", "status": "passed"}])
        self.assertEqual(classify_verdict(r_dup_exp), ("failed", 1))
        self.assertEqual(classify_verdict(reconcile_events((), [])), ("did-not-run", 2))
        self.assertEqual(classify_verdict(reconcile_events(("a",), [{"case": ["a"], "status": "passed"}])), ("failed", 1))
        self.assertEqual(classify_verdict(reconcile_events(("a",), [{"case": "a", "status": "passed", "leaked_canary": True}])), ("failed", 1))
        self.assertEqual(classify_verdict(reconcile_events(("a",), [{"case": "a", "status": "passed", "first_divergence": "bad"}])), ("failed", 1))

        for bad_t in ("nan", "0", "-1"):
            with self.assertRaises(SystemExit) as cm:
                main(["--timeout", bad_t, "--unit-only"])
            self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    raise SystemExit(main())
