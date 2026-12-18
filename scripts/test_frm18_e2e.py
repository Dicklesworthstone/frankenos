#!/usr/bin/env python3
"""FRM.18 G0 integrated verification harness (`fos-xvq` / `fos-4moud`).

Exercises `fos-frame-sync` across:
  - `--lane cli-controls`: 18 positive & negative CLI controls covering Release/Acquire
    publication + Relaxed mutant refusal (`fos-3s1`/`fos-lmq`), lock-free `MpscInbox`
    conservation (`fos-3s1`), epoch reclamation oracle with paused reader (`fos-tv9`),
    `docs/spec/locking.md` lock-order/IRQ/NMI/wait/leaked-guard controls (`fos-e4g`),
    the spec's lock graph with exact refused edges and unchanged state (`fos-d00`),
    and priority inheritance / allocation failure / cancellation controls (`fos-pkf`).
  - `--lane miri`: runs all 18 CLI controls PLUS live pinned Miri (`cargo miri test
    --test frm18`) with `-Zmiri-weak-memory-emulation` on seeds 42 and 1337, PLUS a
    real live Miri data-race negative control that MUST fail under Miri (`fos-lmq`).
  - `--lane full`: exits `2` (`did-not-run`) because bare-metal ARM64/x86_64 SMP stress
    belongs to hardware-in-the-loop qualification (`LAB.12`).
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
CRATE_DIR = ROOT / "crates" / "frame" / "fos-frame-sync"
TOOLCHAIN_FILE = ROOT / "rust-toolchain.toml"

CLI_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-3s1-pub-release-acquire-valid", ["pub-check"], 0),
    ("fos-lmq-pub-relaxed-mutant-refused", ["pub-check", "--mutant", "relaxed"], 1),
    ("fos-3s1-mpsc-inbox-conservation", ["inbox-check", "--producers", "4", "--items", "64"], 0),
    ("fos-tv9-epoch-paused-reader-safe", ["epoch-check"], 0),
    ("fos-tv9-epoch-use-after-reclaim-caught", ["epoch-check", "--seed-uaf"], 1),
    ("fos-e4g-lock-hierarchy-valid", ["lock-order-check", "--case", "valid"], 0),
    ("fos-tv9-lock-inversion-refused", ["lock-order-check", "--case", "inversion"], 1),
    ("fos-tv9-reclaim-leaf-refused", ["lock-order-check", "--case", "reclaim-leaf"], 1),
    ("fos-e4g-irq-nested-release-refused", ["lock-order-check", "--case", "irq-nested"], 1),
    ("fos-e4g-nmi-lock-refused", ["lock-order-check", "--case", "nmi-refused"], 1),
    ("fos-e4g-leaked-guard-caught", ["lock-order-check", "--case", "leaked-guard"], 1),
    ("fos-e4g-wait-while-pinned-refused", ["lock-order-check", "--case", "wait-pinned"], 1),
    ("fos-d00-lock-graph-legal-nested", ["lock-graph-check", "--case", "legal-nested"], 0),
    ("fos-d00-lock-graph-reversed-pair-refused", ["lock-graph-check", "--case", "reversed-pair"], 1),
    ("fos-d00-lock-graph-ipi-under-spin-refused", ["lock-graph-check", "--case", "ipi-under-spin"], 1),
    ("fos-pkf-pi-donate-and-grant", ["pi-check", "--case", "donate-and-grant"], 0),
    ("fos-pkf-pi-cancel-exact-once", ["pi-check", "--case", "cancel-once"], 1),
    ("fos-pkf-pi-alloc-fail-rollback", ["pi-check", "--case", "alloc-fail"], 1),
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
    path = Path(base) / f"frm18-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def validate_cli(case_id: str, payload: dict[str, object]) -> str | None:
    checks: dict[str, Callable[[dict[str, object]], bool]] = {
        "fos-3s1-pub-release-acquire-valid": lambda p: p.get("status") == "passed" and p.get("ordering") == "release_acquire" and p.get("payload_matched") is True,
        "fos-lmq-pub-relaxed-mutant-refused": lambda p: p.get("status") == "failed" and p.get("ordering") == "relaxed_mutant_refused",
        "fos-3s1-mpsc-inbox-conservation": lambda p: p.get("status") == "passed" and p.get("conservation_exact") is True and p.get("items_total") == 256,
        "fos-tv9-epoch-paused-reader-safe": lambda p: p.get("status") == "passed" and p.get("reclaimed_while_pinned") == 0 and p.get("reclaimed_after_unpin") == 1 and p.get("generation_advanced") is True and p.get("stale_read_caught") is True,
        "fos-tv9-epoch-use-after-reclaim-caught": lambda p: p.get("status") == "failed" and p.get("error_code") == "UseAfterReclaim" and p.get("oracle_caught") is True,
        "fos-e4g-lock-hierarchy-valid": lambda p: p.get("status") == "passed",
        "fos-tv9-lock-inversion-refused": lambda p: p.get("status") == "failed" and "LockOrderViolation" in str(p.get("error", "")),
        "fos-tv9-reclaim-leaf-refused": lambda p: p.get("status") == "failed" and "LockOrderViolation" in str(p.get("error", "")),
        "fos-e4g-irq-nested-release-refused": lambda p: p.get("status") == "failed" and "ReleaseWrongFrame" in str(p.get("error", "")),
        "fos-e4g-nmi-lock-refused": lambda p: p.get("status") == "failed" and "LockContextRefused" in str(p.get("error", "")),
        "fos-e4g-leaked-guard-caught": lambda p: p.get("status") == "failed" and "LeakedGuard" in str(p.get("error", "")),
        "fos-e4g-wait-while-pinned-refused": lambda p: p.get("status") == "failed" and "WouldBlock" in str(p.get("error", "")),
        # Edges and depths fixed by docs/spec/locking.md (keys 2 and 5, list 7), not by the binary.
        "fos-d00-lock-graph-legal-nested": lambda p: p == {
            "unit": "fos-d00", "case": "legal-nested", "status": "passed",
            "holds_before": 3, "holds_after": 0, "preempt_before": 3, "preempt_after": 0},
        "fos-d00-lock-graph-reversed-pair-refused": lambda p: p == {
            "unit": "fos-d00", "case": "reversed-pair", "status": "failed", "state_unchanged": True,
            "error": "LockOrderViolation { held: PageTable(5), requested: PageTable(2) }",
            "holds_before": 1, "holds_after": 1, "preempt_before": 1, "preempt_after": 1},
        "fos-d00-lock-graph-ipi-under-spin-refused": lambda p: p == {
            "unit": "fos-d00", "case": "ipi-under-spin", "status": "failed", "state_unchanged": True,
            "error": "WouldBlock { wait: Ipi, blocker: Some(IrqShared(9)) }",
            "holds_before": 2, "holds_after": 2, "preempt_before": 1, "preempt_after": 1},
        "fos-pkf-pi-donate-and-grant": lambda p: p.get("status") == "passed",
        "fos-pkf-pi-cancel-exact-once": lambda p: p.get("status") == "failed" and "NotWaiting" in str(p.get("error", "")),
        "fos-pkf-pi-alloc-fail-rollback": lambda p: p.get("status") == "failed" and "AllocFailed" in str(p.get("error", "")),
    }
    fn = checks.get(case_id)
    if fn is None:
        return f"missing validator for {case_id}"
    return None if fn(payload) else f"payload mismatch for {case_id}: {payload}"


def miri_available() -> bool:
    proc = subprocess.run(
        ["cargo", "miri", "--version"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.returncode == 0


def miri_tmpdir() -> str:
    """TMPDIR for `cargo miri`, outside this repository.

    `cargo miri` builds its sysroot in a scratch Cargo project under TMPDIR.
    When TMPDIR sits inside the checkout (RCH workers put it there), the root
    [workspace] claims that project and every Miri case fails before running.
    """
    base = Path(tempfile.gettempdir()).resolve()
    if base == ROOT or ROOT in base.parents:
        base = Path("/tmp")
    return str(base)


# A cold Miri sysroot build can outlast this budget. A case that does not
# finish did not run: it is never counted as passed or as a subject failure.
MIRI_TIMEOUT_S = 180


def run_miri_weak_memory_seed(seed: int, target_dir: Path) -> tuple[bool, int | None, str]:
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["MIRIFLAGS"] = f"-Zmiri-preemption-rate=0.2 -Zmiri-seed={seed}"
    try:
        proc = subprocess.run(
            [
                "cargo",
                "miri",
                "test",
                "--manifest-path",
                "Cargo.toml",
                "--test",
                "frm18",
                "--offline",
                "-j",
                "1",
            ],
            cwd=str(CRATE_DIR),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return False, None, f"did not finish within {MIRI_TIMEOUT_S}s"
    combined = proc.stdout + "\n" + proc.stderr
    ok = proc.returncode == 0 and "5 passed; 0 failed" in combined
    return ok, proc.returncode, combined[-400:]


def run_miri_ordering_negative_control(scratch: Path, target_dir: Path) -> tuple[bool, int | None, str]:
    """Seed an unsynchronized Relaxed-only publication data race (`fos-lmq`) and prove Miri rejects it."""
    crate_dir = scratch / "miri-neg-ordering"
    src_dir = crate_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    if TOOLCHAIN_FILE.is_file():
        shutil.copy2(TOOLCHAIN_FILE, crate_dir / "rust-toolchain.toml")
    (crate_dir / "Cargo.toml").write_text(
        '[workspace]\n[package]\nname = "miri-neg-ordering"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (src_dir / "lib.rs").write_text(
        """use std::cell::UnsafeCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

struct BrokenCell {
    data: UnsafeCell<u64>,
    ready: AtomicBool,
}
unsafe impl Sync for BrokenCell {}

#[test]
fn seeded_relaxed_publication_fails_under_miri() {
    let cell = Arc::new(BrokenCell {
        data: UnsafeCell::new(0),
        ready: AtomicBool::new(false),
    });
    let c2 = Arc::clone(&cell);
    let t = thread::spawn(move || {
        unsafe { *c2.data.get() = 42; }
        // Deliberate defect: Relaxed instead of Release fails to synchronize-with reader!
        c2.ready.store(true, Ordering::Relaxed);
    });
    while !cell.ready.load(Ordering::Relaxed) {
        thread::yield_now();
    }
    let _v = unsafe { *cell.data.get() };
    t.join().unwrap();
}
""",
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["MIRIFLAGS"] = "-Zmiri-preemption-rate=0.2 -Zmiri-seed=42"
    try:
        proc = subprocess.run(
            ["cargo", "miri", "test", "--manifest-path", "Cargo.toml", "--offline", "-j", "1"],
            cwd=str(crate_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return False, None, f"did not finish within {MIRI_TIMEOUT_S}s"
    combined = proc.stdout + "\n" + proc.stderr
    caught = proc.returncode != 0 and ("Data race detected" in combined or "Undefined Behavior" in combined)
    return caught, proc.returncode, combined[-400:]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.18 G0 integrated harness (fos-xvq).")
    parser.add_argument("--bin", type=Path, required=True, help="Path to compiled fos-frame-sync binary")
    parser.add_argument(
        "--lane",
        choices=("cli-controls", "miri", "full"),
        default="cli-controls",
    )
    parser.add_argument("--events", type=Path, default=None)
    args = parser.parse_args(argv)

    binary = args.bin.resolve()
    if not binary.is_file():
        print(json.dumps({"status": "did-not-run", "error": f"binary not found: {binary}"}))
        return 2

    run_id = f"frm18-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_FRM18_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []
    failures: list[str] = []

    step = 0
    for case_id, cli_args, expected_exit in CLI_CASES:
        step += 1
        env = os.environ.copy()
        env["FOS_FRM18_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(binary), *cli_args],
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
            divergence = validate_cli(case_id, payload)
        if leaked:
            divergence = "canary leaked"
        if divergence is not None:
            failures.append(f"{case_id}: {divergence}")

        events.append(
            {
                "run": run_id,
                "step": step,
                "case": case_id,
                "tree": tree,
                "expected": {"exit": expected_exit},
                "observed": {"exit": proc.returncode},
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
            }
        )

    miri_lane_status = "did-not-run"
    missing_lanes: list[str] = []
    if args.lane in ("miri", "full"):
        if not miri_available():
            missing_lanes.append("live_miri_weak_memory")
        else:
            miri_target = scratch / "miri-target"
            miri_all_ok = True
            miri_timed_out = False  # once Miri cannot finish, the rest of the lane did not run
            for seed in (42, 1337):
                step += 1
                t0 = time.monotonic()
                if miri_timed_out:
                    ok, rc, tail = False, None, "skipped after an earlier Miri timeout"
                else:
                    ok, rc, tail = run_miri_weak_memory_seed(seed, miri_target)
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                case_id = f"fos-lmq-miri-weak-memory-seed-{seed}"
                if rc is None:
                    miri_timed_out = True
                    div = f"did-not-run: {tail}"
                else:
                    div = None if ok else f"miri seed {seed} failed (rc={rc}): {tail}"
                    if div:
                        miri_all_ok = False
                        failures.append(f"{case_id}: {div}")
                events.append(
                    {
                        "run": run_id,
                        "step": step,
                        "case": case_id,
                        "tree": tree,
                        "expected": {"exit": 0},
                        "observed": {"exit": rc},
                        "first_divergence": div,
                        "leaked_canary": False,
                        "elapsed_ms": elapsed_ms,
                    }
                )
            step += 1
            t0 = time.monotonic()
            if miri_timed_out:
                caught, rc, tail = False, None, "skipped after an earlier Miri timeout"
            else:
                caught, rc, tail = run_miri_ordering_negative_control(scratch, miri_target)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            neg_case = "fos-lmq-miri-relaxed-ordering-data-race-caught"
            if rc is None:
                miri_timed_out = True
                div = f"did-not-run: {tail}"
            else:
                div = None if caught else f"miri negative control was not caught (rc={rc}): {tail}"
                if div:
                    miri_all_ok = False
                    failures.append(f"{neg_case}: {div}")
            events.append(
                {
                    "run": run_id,
                    "step": step,
                    "case": neg_case,
                    "tree": tree,
                    "expected": {"miri_ub_caught": True},
                    "observed": {"exit": rc, "caught": caught},
                    "first_divergence": div,
                    "leaked_canary": False,
                    "elapsed_ms": elapsed_ms,
                }
            )
            if miri_timed_out:
                missing_lanes.append("live_miri_weak_memory")
            miri_lane_status = ("failed" if not miri_all_ok
                                else "did-not-run" if miri_timed_out else "passed")

    if args.lane == "full":
        missing_lanes.append("hardware_smp_stress")

    out_events = args.events or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    seen = Counter(str(e["case"]) for e in events)
    if any(n > 1 for n in seen.values()):
        failures.append("duplicate cases recorded")

    passed = sum(1 for e in events if e["first_divergence"] is None and e["leaked_canary"] is False)
    if failures:
        status = "failed"
        exit_code = 1
    elif missing_lanes:
        status = "did-not-run"
        exit_code = 2
    else:
        status = "passed"
        exit_code = 0

    summary = {
        "run": run_id,
        "tree": tree,
        "lane": args.lane,
        "evidence_class": "Simulated+MiriWeakMemory" if miri_lane_status == "passed" else "Simulated",
        "status": status,
        "live_miri_weak_memory": miri_lane_status,
        "qualifies_miri_weak_memory": miri_lane_status == "passed",
        "qualifies_hardware_smp": False,
        "missing_lanes": missing_lanes,
        "cases_total": len(events),
        "cases_passed": passed,
        "cases_failed": len(failures),
        "failures": failures,
        "events_path": str(out_events),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
