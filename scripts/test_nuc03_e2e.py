#!/usr/bin/env python3
"""NUC.03 G1 (`fos-8jmrg` / `fos-4r2k`) integrated E2E harness for Threads and
Scheduler v1 (`FOS-INV-01`, `FOS-INV-07`, `FOS-INV-08`, `FOS-INV-09`,
`FOS-INV-25`, `FOS-INV-34`, `DEC-19`, `DEC-33`, `DEC-55`, `DEC-60`):

Covers every frozen work-unit row for `fos-8jmrg` plus companion contract suites:
  - `fos-7dr8`: per-CPU runnable state, lock-free `MpscInbox` remote wake raced
    with queue removal & idle entry, lease checks, and duplicate/lost oracle
  - `fos-dej1`: effective priority with PI boost, three-lane `Cancel -> Timed
    (EDF) -> Ready` order, and `CANCEL_STREAK_LIMIT` streak breaking
  - `fos-htx4`: capped-demand weight-division fairness under skewed `(97,1,1,1)`
    vs `(1,1,1,1)` thread populations across 4 CPUs
  - `fos-lwt2`: CPU spend accounting, finalizer floor (10%) and contention
    ceiling (`C_max` = 60%), overcommit refusal, and single protected-ticket debit
  - `fos-5gru`: virtual-CPU concurrency-slot caps across migration and direct
    switch with delayed relinquishment rejecting simultaneous/stale handoffs
  - `fos-2pri`: one-slot cancel storm behind a PI-boosted lock holder preserving
    holder progress and bounded service of the frozen original cancel cohort
  - `fos-inv-34`: donated-budget caller exhaustion cancels call & records caller
    debt without throttling server (with seeded server-throttle oracle fault)
  - `nuc03-core`: two-thread timer preemption & tickless deadlines, topology
    work-stealing, and fallible-allocation + double-runqueue lock-order refusals

Prerequisites:
  - Python 3.11+
  - Compiled `nuc03` integration test binary from `crates/nucleus/fos-nucleus-sched` (`--bin PATH`)
  - Optional: compiled `fos_nucleus_sched` lib test binary (`--lib-bin PATH`) to verify
    the frozen 0-test lib target invariant of `scripts/landing_gate.py`

Invocation:
  python3 -IB scripts/test_nuc03_e2e.py --bin <path-to-nuc03-binary>
  python3 -IB scripts/test_nuc03_e2e.py --self-test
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
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CRATE_DIR = ROOT / "crates" / "nucleus" / "fos-nucleus-sched"

# Frozen integration test roster matching `scripts/landing_gate.py` for `fos-nucleus-sched`.
FROZEN_NUC03_TESTS: tuple[str, ...] = (
    "two_thread_timer_driven_preemption_and_tickless_deadlines",
    "fos_7dr8_remote_wake_queue_removal_idle_race_and_duplicate_oracle",
    "fos_dej1_effective_priority_pi_boost_cancel_timed_edf_ready_order",
    "fos_htx4_capped_demand_weight_division_fairness_under_skewed_threads",
    "fos_lwt2_finalizer_floor_ceiling_and_single_ticket_debit",
    "fos_5gru_delayed_slot_relinquishment_rejects_simultaneous_and_stale_handoff",
    "fos_2pri_one_slot_cancel_storm_holder_progress_and_frozen_cohort",
    "fos_inv_34_donated_budget_never_throttles_server_and_records_caller_debt",
    "work_stealing_respects_topology_cancel_first_and_unstealable_flags",
    "fallible_allocation_failure_and_double_runqueue_lock_order_refusals",
)

# Frozen fos-4r2k row table mapping every NUC.03 work unit and invariant contract
# to its focused integration tests and negative controls inside `tests/nuc03.rs`.
FROZEN_ROWS: tuple[dict[str, Any], ...] = (
    {
        "case": "fos-7dr8-remote-wake-queue-removal-idle-race-and-duplicate-oracle",
        "unit": "fos-7dr8",
        "tests": ("fos_7dr8_remote_wake_queue_removal_idle_race_and_duplicate_oracle",),
        "seeded_controls": (
            "OracleFault::RunningThreadStillQueued",
            "OracleFault::LeaseMismatch",
            "OracleFault::LostRunnableInstance",
            "SchedError::InboxFull",
        ),
        "expected": "one runnable instance across remote wake/removal/idle races, lease enforcement, and duplicate/lost oracle detection",
    },
    {
        "case": "fos-dej1-effective-priority-pi-boost-cancel-timed-edf-ready",
        "unit": "fos-dej1",
        "tests": ("fos_dej1_effective_priority_pi_boost_cancel_timed_edf_ready_order",),
        "seeded_controls": ("CANCEL_STREAK_LIMIT_break", "FIFO_return_order"),
        "expected": "PI-boosted effective priority first, then Cancel -> Timed EDF -> Ready, with streak break after CANCEL_STREAK_LIMIT",
    },
    {
        "case": "fos-htx4-capped-demand-weight-division-fairness-skewed-groups",
        "unit": "fos-htx4",
        "tests": ("fos_htx4_capped_demand_weight_division_fairness_under_skewed_threads",),
        "seeded_controls": ("SchedError::OutOfMemory",),
        "expected": "equal-weight groups with skewed (97,1,1,1) vs (1,1,1,1) threads maintain bounded machine-wide service lag",
    },
    {
        "case": "fos-lwt2-finalizer-floor-ceiling-and-single-ticket-debit",
        "unit": "fos-lwt2",
        "tests": ("fos_lwt2_finalizer_floor_ceiling_and_single_ticket_debit",),
        "seeded_controls": (
            "SchedError::DuplicateTicketDebit",
            "SchedError::FinalizerOvercommitted",
            "SchedError::BudgetExhausted",
        ),
        "expected": "finalizer 10% floor and 60% contention ceiling enforced under saturation with exact single debit per protected ticket",
    },
    {
        "case": "fos-5gru-delayed-slot-relinquishment-and-stale-handoff-refusal",
        "unit": "fos-5gru",
        "tests": ("fos_5gru_delayed_slot_relinquishment_rejects_simultaneous_and_stale_handoff",),
        "seeded_controls": (
            "SchedError::SlotBusy",
            "SchedError::StaleSlotHandoff",
            "SchedError::QueueBusy",
            "OracleFault::LeaseMismatch",
        ),
        "expected": "simultaneous dispatch into relinquishing slot and stale handoff generations refused until relinquishment ack",
    },
    {
        "case": "fos-2pri-one-slot-cancel-storm-holder-progress-and-frozen-cohort",
        "unit": "fos-2pri",
        "tests": ("fos_2pri_one_slot_cancel_storm_holder_progress_and_frozen_cohort",),
        "seeded_controls": ("occupied_slot_storm_refusal",),
        "expected": "PI-boosted lock holder runs first on 1-slot queue and frozen original cancel cohort drains before new storm arrivals",
    },
    {
        "case": "fos-inv-34-donated-budget-no-server-throttle-and-caller-debt",
        "unit": "fos-8jmrg",
        "tests": ("fos_inv_34_donated_budget_never_throttles_server_and_records_caller_debt",),
        "seeded_controls": (
            "OracleFault::DonatedBudgetThrottled",
            "SchedError::BudgetExhausted",
        ),
        "expected": "donated-budget exhaustion cancels call and records caller debt without throttling server",
    },
    {
        "case": "nuc03-preemption-work-stealing-timers-and-lock-order-refusals",
        "unit": "fos-4r2k",
        "tests": (
            "two_thread_timer_driven_preemption_and_tickless_deadlines",
            "work_stealing_respects_topology_cancel_first_and_unstealable_flags",
            "fallible_allocation_failure_and_double_runqueue_lock_order_refusals",
        ),
        "seeded_controls": (
            "SchedError::LockOrder",
            "SchedError::OutOfMemory",
            "TimerError::StaleHandle",
            "TimerError::SequenceExhausted",
        ),
        "expected": "timer preemption, topology-ordered try-lock stealing, zero double run-queue locks, and fallible-alloc rollback",
    },
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_tree_short() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=str(ROOT),
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return out.decode("utf-8", errors="replace").strip()
    except Exception:
        return "unknown"


def check_unsafe_hygiene(crate_dir: Path) -> list[str]:
    """Static FOS-INV-01 check: `fos-nucleus-sched` must remain `#![no_std]` and
    `#![forbid(unsafe_code)]` with zero `unsafe` blocks or fns in `src/`."""
    errors: list[str] = []
    lib_rs = crate_dir / "src" / "lib.rs"
    if not lib_rs.is_file():
        return [f"missing {lib_rs}"]
    lib_text = lib_rs.read_text(encoding="utf-8")
    if "#![no_std]" not in lib_text:
        errors.append("src/lib.rs missing #![no_std]")
    if "#![forbid(unsafe_code)]" not in lib_text:
        errors.append("src/lib.rs missing #![forbid(unsafe_code)]")
    unsafe_re = re.compile(r"\bunsafe\b")
    for rs in sorted((crate_dir / "src").glob("*.rs")):
        for lineno, line in enumerate(rs.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("//"):
                continue
            code = stripped.split("//", 1)[0].replace("#![forbid(unsafe_code)]", "")
            if unsafe_re.search(code):
                errors.append(f"{rs.name}:{lineno}: unexpected unsafe token")
    return errors


def list_binary_tests(bin_path: Path) -> tuple[int, list[str], str]:
    proc = subprocess.run(
        [str(bin_path), "--list"],
        cwd=str(ROOT),
        capture_output=True,
        check=False,
        timeout=30,
    )
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    names: list[str] = []
    for line in out.splitlines():
        if line.endswith(": test"):
            names.append(line[: -len(": test")].strip())
    return proc.returncode, names, err


def run_single_test(
    bin_path: Path, test_name: str, canary: str
) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC03_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "--exact", test_name, "--nocapture"],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=60,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def parse_passed_one(stdout: str, test_name: str) -> bool:
    return (
        f"test {test_name} ... ok" in stdout
        and "1 passed; 0 failed; 0 ignored" in stdout
    )


def evaluate(
    bin_path: Path,
    lib_bin: Path | None = None,
    events_out: Path | None = None,
    crate_dir: Path = CRATE_DIR,
) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {
            "status": "did-not-run",
            "reason": f"missing nuc03 test binary: {bin_path}",
            "embedding": "Simulated",
            "evidence_class": "Simulated+Static",
            "cases_expected": len(FROZEN_ROWS),
            "cases_passed": 0,
            "cases_failed": 0,
            "cases_unrun": len(FROZEN_ROWS),
        }

    run_id = f"nuc03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC03_{uuid.uuid4().hex[:10]}"
    hygiene_errors = check_unsafe_hygiene(crate_dir)
    gaps: list[str] = []

    list_rc, discovered_tests, list_err = list_binary_tests(bin_path)
    if list_rc != 0:
        gaps.append(f"nuc03 --list exited {list_rc}: {list_err[:160]}")
    seen_discovered = Counter(discovered_tests)
    missing_tests = sorted(set(FROZEN_NUC03_TESTS) - set(seen_discovered))
    unexpected_tests = sorted(set(seen_discovered) - set(FROZEN_NUC03_TESTS))
    duplicate_tests = sorted(name for name, cnt in seen_discovered.items() if cnt > 1)
    if missing_tests:
        gaps.append(f"missing frozen tests: {missing_tests}")
    if unexpected_tests:
        gaps.append(f"unexpected foreign tests: {unexpected_tests}")
    if duplicate_tests:
        gaps.append(f"duplicate tests: {duplicate_tests}")

    lib_check = "skipped"
    if lib_bin is not None:
        if not lib_bin.is_file():
            gaps.append(f"missing lib test binary: {lib_bin}")
            lib_check = "missing"
        else:
            lrc, lnames, lerr = list_binary_tests(lib_bin)
            if lrc != 0 or lnames:
                gaps.append(f"lib target must report 0 tests (rc={lrc}, tests={lnames}, err={lerr[:120]})")
                lib_check = "failed"
            else:
                lib_check = "passed"

    test_results: dict[str, dict[str, Any]] = {}
    for test_name in FROZEN_NUC03_TESTS:
        if test_name not in seen_discovered:
            test_results[test_name] = {
                "ok": False,
                "unrun": True,
                "leaked": False,
                "elapsed_ms": 0,
                "divergence": f"missing test in binary: {test_name}",
            }
            continue
        rc1, out1, err1, ms1, lk1 = run_single_test(bin_path, test_name, canary)
        rc2, out2, err2, ms2, lk2 = run_single_test(bin_path, test_name, canary)
        leaked = lk1 or lk2
        ok1 = rc1 == 0 and parse_passed_one(out1, test_name)
        ok2 = rc2 == 0 and parse_passed_one(out2, test_name)
        divergence: str | None = None
        if leaked:
            divergence = "redaction canary leaked in output"
        elif not ok1 or not ok2:
            divergence = (
                f"rc1={rc1} ok1={ok1} rc2={rc2} ok2={ok2} "
                f"err={err1[:180]!r} out={out1[-180:]!r}"
            )
        test_results[test_name] = {
            "ok": divergence is None,
            "unrun": False,
            "leaked": leaked,
            "elapsed_ms": ms1 + ms2,
            "divergence": divergence,
        }

    fixture_digest = (
        sha256_file(crate_dir / "tests" / "nuc03.rs")
        if (crate_dir / "tests" / "nuc03.rs").is_file()
        else "missing"
    )
    events: list[dict[str, Any]] = []
    for step, row in enumerate(FROZEN_ROWS, start=1):
        unit_tests = list(row["tests"])
        sub = [test_results[t] for t in unit_tests]
        any_unrun = any(r["unrun"] for r in sub)
        any_leaked = any(r["leaked"] for r in sub)
        any_failed = any((not r["unrun"]) and (not r["ok"] or r["leaked"]) for r in sub)
        first_div = next(
            (r["divergence"] for r in sub if (not r["unrun"]) and r["divergence"] is not None),
            next((r["divergence"] for r in sub if r["divergence"] is not None), None),
        )
        elapsed_ms = sum(r["elapsed_ms"] for r in sub)
        row_status = "failed" if any_failed else ("did-not-run" if any_unrun else "passed")
        replay_cmd = " && ".join(
            f"{bin_path.name} --exact {t} --nocapture" for t in unit_tests
        )
        events.append({
            "run": run_id,
            "attempt": 1,
            "step": step,
            "case": row["case"],
            "unit": row["unit"],
            "unit_tests": unit_tests,
            "seeded_controls": list(row["seeded_controls"]),
            "evidence_class": "Simulated",
            "fixture_sha256": fixture_digest[:16],
            "expected": row["expected"],
            "observed": "all mapped unit/property/negative-control assertions passed on clean replay"
            if row_status == "passed"
            else (first_div or "unrun"),
            "status": row_status,
            "first_divergence": first_div,
            "leaked_canary": any_leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": replay_cmd,
        })

    if events_out is not None:
        events_out.parent.mkdir(parents=True, exist_ok=True)
        with events_out.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

    expected_cases = tuple(r["case"] for r in FROZEN_ROWS)
    seen_cases = Counter(ev["case"] for ev in events)
    missing_cases = sorted(set(expected_cases) - set(seen_cases))
    unexpected_cases = sorted(set(seen_cases) - set(expected_cases))
    duplicate_cases = sorted(c for c, n in seen_cases.items() if n > 1)

    passed = sum(1 for ev in events if ev["status"] == "passed")
    failed = sum(1 for ev in events if ev["status"] == "failed")
    unrun = sum(1 for ev in events if ev["status"] == "did-not-run")
    negative_controls = sum(len(r["seeded_controls"]) for r in FROZEN_ROWS)

    hard_errors = (
        failed > 0
        or list_rc != 0
        or bool(hygiene_errors)
        or bool(unexpected_tests)
        or bool(duplicate_tests)
        or bool(unexpected_cases)
        or bool(duplicate_cases)
        or lib_check == "failed"
    )
    incomplete = unrun > 0 or bool(missing_tests) or bool(missing_cases) or lib_check == "missing"

    if hard_errors:
        status = "failed"
        rc = 1
    elif incomplete or passed != len(FROZEN_ROWS):
        status = "did-not-run"
        rc = 2
    else:
        status = "passed"
        rc = 0

    summary = {
        "run": run_id,
        "tree": git_tree_short(),
        "target": f"{platform.machine()}-{platform.system().lower()}",
        "embedding": "Simulated",
        "evidence_class": "Simulated+Static",
        "binary_sha256": sha256_file(bin_path),
        "fixture_sha256": fixture_digest,
        "cases_expected": len(FROZEN_ROWS),
        "cases_total": len(events),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "frozen_tests_expected": len(FROZEN_NUC03_TESTS),
        "frozen_tests_discovered": len(discovered_tests),
        "missing": missing_cases,
        "unexpected": unexpected_cases,
        "duplicates": duplicate_cases,
        "missing_tests": missing_tests,
        "unexpected_tests": unexpected_tests,
        "duplicate_tests": duplicate_tests,
        "negative_controls": negative_controls,
        "unsafe_hygiene": "clean" if not hygiene_errors else "failed",
        "hygiene_errors": hygiene_errors,
        "lib_target_zero_tests": lib_check,
        "gaps": gaps,
        "qualifies_simulated_nuc03_g1": status == "passed",
        "qualifies_native_qemu": False,
        "status": status,
        "events": events,
    }
    return rc, summary


def make_mock_bin(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def run_self_test() -> int:
    """Negative-control verification of the harness itself using temp mock binaries."""
    with tempfile.TemporaryDirectory(prefix="nuc03-selftest-") as td:
        tmp = Path(td)
        rc, s = evaluate(tmp / "does-not-exist")
        assert rc == 2 and s["status"] == "did-not-run", f"expected rc=2: {rc}, {s}"

        missing_bin = make_mock_bin(
            tmp / "mock_missing",
            f"""import sys
tests = {list(FROZEN_NUC03_TESTS[:-1])!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(missing_bin)
        assert rc == 2 and s["status"] == "did-not-run" and s["missing_tests"], s

        foreign_bin = make_mock_bin(
            tmp / "mock_foreign",
            f"""import sys
tests = {list(FROZEN_NUC03_TESTS) + ["foreign_sched_test"]!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(foreign_bin)
        assert rc == 1 and s["status"] == "failed" and s["unexpected_tests"], s

        fail_bin = make_mock_bin(
            tmp / "mock_fail",
            f"""import sys
tests = {list(FROZEN_NUC03_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "fos_dej1_effective_priority_pi_boost_cancel_timed_edf_ready_order":
    print(f"test {{t}} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
    sys.exit(101)
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(fail_bin)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s

        leak_bin = make_mock_bin(
            tmp / "mock_leak",
            f"""import os, sys
tests = {list(FROZEN_NUC03_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "fos_5gru_delayed_slot_relinquishment_rejects_simultaneous_and_stale_handoff":
    print("LEAKED:", os.environ.get("FOS_NUC03_CANARY", ""))
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(leak_bin)
        assert rc == 1 and s["status"] == "failed", s
        assert any(e["leaked_canary"] for e in s["events"]), s

        mixed_bin = make_mock_bin(
            tmp / "mock_mixed_fail_unrun",
            f"""import sys
tests = {list(FROZEN_NUC03_TESTS[:-1])!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "two_thread_timer_driven_preemption_and_tickless_deadlines":
    print(f"test {{t}} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
    sys.exit(101)
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(mixed_bin)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s

        list_crash = make_mock_bin(tmp / "mock_list_crash", "import sys\nsys.exit(1)\n")
        rc, s = evaluate(list_crash)
        assert rc == 1 and s["status"] == "failed", s

    print(json.dumps({"self_test": "passed", "negative_controls_verified": 7}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="NUC.03 G1 (`fos-4r2k`) Threads & Scheduler v1 E2E harness"
    )
    parser.add_argument(
        "--bin",
        help="Path to compiled `nuc03` integration test binary from fos-nucleus-sched",
    )
    parser.add_argument(
        "--lib-bin",
        help="Optional path to compiled `fos_nucleus_sched` lib test binary (checks 0 lib tests)",
    )
    parser.add_argument(
        "--events-out",
        help="Optional path to write newline-delimited JSONL event log",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run negative-control self-tests verifying the harness rejects missing/foreign/failing/leaking cases",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.bin:
        parser.error("--bin is required unless --self-test is set")

    rc, summary = evaluate(
        bin_path=Path(args.bin).resolve(),
        lib_bin=Path(args.lib_bin).resolve() if args.lib_bin else None,
        events_out=Path(args.events_out).resolve() if args.events_out else None,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
