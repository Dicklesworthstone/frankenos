#!/usr/bin/env python3
"""NUC.05 G1 (`fos-rsvl8` / `fos-pcex`) integrated E2E harness for Address Spaces
and Virtual Memory v1 (`FOS-INV-01`, `FOS-INV-02`, `FOS-INV-04`, `FOS-INV-07`,
`FOS-INV-11`, `FOS-INV-27`, `DEC-20`, `DEC-25`):

Covers every frozen work-unit row for `fos-rsvl8`:
  - `fos-ovzy`: area & object ownership, W^X mapping rules, foreign-VMO map-limit
    refusal without adding reverse entries or changing home charges
  - `fos-r0w8`: atomic multi-root range edits, disjoint root-slot locks, last-slot
    preallocation failure rollback preserving slot 0 and reverse index, same-leaf
    and overlapping `vm_move`
  - `fos-i2be`: sparse page-table companions (zero leaf table before access) and
    single committed page charge on first touch
  - `fos-5z37`: lock-order-safe reverse walks outside mapping locks with monotonic
    generation revalidation preserving same-address replacements
  - `fos-urkl`: safe cloning of pinned private frames (`BUSY` under external writes,
    eager private copy once stabilized keeping parent's pinned frame intact),
    `WIPE_ON_CLONE`, `Sharing::Shared` preservation, and monotone `NO_DUMP`
  - `fos-molk`: `FrameEpoch` COW freeze with delayed writer shootdown, competing-fault
    parking, late store captured in frozen image, stale-generation ACK refusal,
    and unreferenced frozen frame reclamation
  - `fos-bjud`: separate per-CPU execute publication (`sync_icache_for_exec`),
    parked-CPU exclusion and re-entry barriers, and PTE-change generation bumps
  - `fos-71g2`: interleaved protect, unmap, move, fault, region-close, and teardown
    histories at both 4 KiB and 16 KiB granules verified against an independent
    flat page reference with zero surviving translations or tables

Prerequisites:
  - Python 3.11+
  - Compiled `nuc05` integration test binary from `crates/nucleus/fos-nucleus-vm` (`--bin PATH`)
  - Optional: compiled `fos_nucleus_vm` lib test binary (`--lib-bin PATH`) to verify
    the frozen 0-test lib target invariant of `scripts/landing_gate.py`

Invocation:
  python3 -IB scripts/test_nuc05_e2e.py --bin <path-to-nuc05-binary>
  python3 -IB scripts/test_nuc05_e2e.py --self-test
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
CRATE_DIR = ROOT / "crates" / "nucleus" / "fos-nucleus-vm"

# Frozen integration test roster matching `scripts/landing_gate.py` for `fos-nucleus-vm`.
FROZEN_NUC05_TESTS: tuple[str, ...] = (
    "nuc05_tree_attenuation_and_destroy",
    "nuc05_map_checks_refuse_without_state_change",
    "nuc05_wx_rules_and_per_page_census",
    "nuc05_region_close_removes_exactly_its_mappings",
    "nuc05_limits_budget_and_allocation_failure",
    "nuc05_sequential_reference_differential",
    "nuc05_fault_commits_on_first_touch_and_invalidates_on_change",
    "nuc05_sparse_companions_split_only_on_fault",
    "nuc05_pinned_backing_models_the_boot_user_image",
    "nuc05_a_refused_allocation_leaves_no_trace",
    "nuc05_a_refused_request_changes_nothing",
    "nuc05_clones_pins_and_copies_are_paid_for_first",
    "nuc05_a_refused_clone_changes_nothing_at_all",
    "nuc05_a_clone_has_the_same_areas_and_a_move_changes_its_area",
    "nuc05_each_operation_takes_exactly_its_locks",
    "nuc05_the_lock_record_says_when_it_is_full",
    "nuc05_generations_never_repeat_and_a_parked_cpu_proves_nothing",
    "nuc05_a_reverse_walk_takes_translations_away",
)

# Frozen fos-pcex row table mapping every NUC.05 work unit to its focused test,
# expected invariant contract, and seeded negative controls inside `tests/nuc05.rs`.
FROZEN_ROWS: tuple[dict[str, Any], ...] = (
    {
        "case": "fos-ovzy-area-ownership-wx-and-foreign-vmo-map-limit",
        "unit": "fos-ovzy",
        "tests": (
            "nuc05_tree_attenuation_and_destroy",
            "nuc05_map_checks_refuse_without_state_change",
            "nuc05_a_refused_request_changes_nothing",
            "nuc05_limits_budget_and_allocation_failure",
        ),
        "seeded_controls": ("Seed::SkipSubset", "Seed::AcceptOverlap", "Seed::ProtectAllowsRx"),
        "expected": "attenuated areas, strict W^X, foreign-VMO Limit refusal with 0 reverse entries and unchanged home charge",
    },
    {
        "case": "fos-r0w8-multi-root-atomicity-and-disjoint-slot-locks",
        "unit": "fos-r0w8",
        "tests": (
            "nuc05_limits_budget_and_allocation_failure",
            "nuc05_each_operation_takes_exactly_its_locks",
            "nuc05_the_lock_record_says_when_it_is_full",
        ),
        "seeded_controls": ("Seed::PartialMultiRootCommit",),
        "expected": "disjoint RootSlot locks, full rollback on last-slot exhaustion, atomic cross-root & overlapping vm_move",
    },
    {
        "case": "fos-i2be-sparse-companions-and-first-touch-commit",
        "unit": "fos-i2be",
        "tests": ("nuc05_sparse_companions_split_only_on_fault",),
        "seeded_controls": ("Seed::SkipTableClear",),
        "expected": "zero leaf tables before access, single committed page charge on first touch, full rollback on split refusal",
    },
    {
        "case": "fos-5z37-reverse-walks-outside-mapping-locks",
        "unit": "fos-5z37",
        "tests": (
            "nuc05_region_close_removes_exactly_its_mappings",
            "nuc05_a_reverse_walk_takes_translations_away",
        ),
        "seeded_controls": (
            "Seed::ForgetUnlink",
            "Seed::ForgetReverseUnlink",
            "Seed::ForgetMappingCount",
            "Seed::ReverseWalkLockInversion",
            "Seed::SkipReverseGenerationCheck",
        ),
        "expected": "ObjectReverse released before RootSlot, stale same-address replacement preserved, zero lock inversion",
    },
    {
        "case": "fos-bjud-separate-execute-publication-from-mapping-perm",
        "unit": "fos-bjud",
        "tests": (
            "nuc05_wx_rules_and_per_page_census",
            "nuc05_generations_never_repeat_and_a_parked_cpu_proves_nothing",
        ),
        "seeded_controls": ("Seed::SkipExecSyncCheck",),
        "expected": "unsynced CPU blocked with ExecNotPublished, per-CPU sync isolation, parked-CPU re-entry and PTE-change bump",
    },
    {
        "case": "fos-urkl-safe-clone-pinned-and-unpinned-memory",
        "unit": "fos-urkl",
        "tests": (
            "nuc05_pinned_backing_models_the_boot_user_image",
            "nuc05_a_refused_allocation_leaves_no_trace",
            "nuc05_clones_pins_and_copies_are_paid_for_first",
            "nuc05_a_refused_clone_changes_nothing_at_all",
            "nuc05_a_clone_has_the_same_areas_and_a_move_changes_its_area",
        ),
        "seeded_controls": (
            "Seed::AcceptPinnedOverlap",
            "Seed::AllowUnstabilizedPinnedClone",
            "Seed::RedirectParentPinnedFrame",
        ),
        "expected": "BUSY on unstabilized pinned clone, eager private copy keeping parent pinned frame, WIPE_ON_CLONE and monotone NO_DUMP",
    },
    {
        "case": "fos-molk-cow-freeze-delayed-writer-shootdown-and-reclaim",
        "unit": "fos-molk",
        "tests": ("nuc05_fault_commits_on_first_touch_and_invalidates_on_change",),
        "seeded_controls": ("Seed::KeepTranslations", "Seed::SkipFreezeFence"),
        "expected": "competing COW fault parks while Freezing, late store captured in Frozen image, stale ACK refused, unreferenced frozen frame reclaimed",
    },
    {
        "case": "fos-71g2-interleaved-protect-unmap-close-both-granules",
        "unit": "fos-71g2",
        "tests": ("nuc05_sequential_reference_differential",),
        "seeded_controls": ("Seed::AcceptOverlap",),
        "expected": "legal history matching flat reference at 4 KiB and 16 KiB granules with zero surviving translations or tables",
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
    """Static FOS-INV-01 check: `fos-nucleus-vm` must remain `#![no_std]` and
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
    env["FOS_NUC05_CANARY"] = canary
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
            "reason": f"missing nuc05 test binary: {bin_path}",
            "embedding": "Simulated",
            "evidence_class": "Simulated+Static",
            "cases_expected": len(FROZEN_ROWS),
            "cases_passed": 0,
            "cases_failed": 0,
            "cases_unrun": len(FROZEN_ROWS),
        }

    run_id = f"nuc05-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC05_{uuid.uuid4().hex[:10]}"
    hygiene_errors = check_unsafe_hygiene(crate_dir)
    gaps: list[str] = []

    # 1. Verify frozen test roster on the compiled `nuc05` binary.
    list_rc, discovered_tests, list_err = list_binary_tests(bin_path)
    if list_rc != 0:
        gaps.append(f"nuc05 --list exited {list_rc}: {list_err[:160]}")
    seen_discovered = Counter(discovered_tests)
    missing_tests = sorted(set(FROZEN_NUC05_TESTS) - set(seen_discovered))
    unexpected_tests = sorted(set(seen_discovered) - set(FROZEN_NUC05_TESTS))
    duplicate_tests = sorted(name for name, cnt in seen_discovered.items() if cnt > 1)
    if missing_tests:
        gaps.append(f"missing frozen tests: {missing_tests}")
    if unexpected_tests:
        gaps.append(f"unexpected foreign tests: {unexpected_tests}")
    if duplicate_tests:
        gaps.append(f"duplicate tests: {duplicate_tests}")

    # Optional: verify lib target has 0 unit tests (matches `landing_gate.py` `suite=None`).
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

    # 2. Execute every frozen integration test TWICE (deterministic replay + canary redaction).
    test_results: dict[str, dict[str, Any]] = {}
    for test_name in FROZEN_NUC05_TESTS:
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

    # 3. Reconcile all 8 frozen `fos-pcex` unit rows into ordered machine-readable events.
    fixture_digest = (
        sha256_file(crate_dir / "tests" / "nuc05.rs")
        if (crate_dir / "tests" / "nuc05.rs").is_file()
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
        "frozen_tests_expected": len(FROZEN_NUC05_TESTS),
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
        "qualifies_simulated_nuc05_g1": status == "passed",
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
    with tempfile.TemporaryDirectory(prefix="nuc05-selftest-") as td:
        tmp = Path(td)
        # 1. Missing binary -> did-not-run (rc=2)
        rc, s = evaluate(tmp / "does-not-exist")
        assert rc == 2 and s["status"] == "did-not-run", f"expected rc=2: {rc}, {s}"

        # 2. Missing frozen test -> did-not-run (rc=2)
        missing_bin = make_mock_bin(
            tmp / "mock_missing",
            f"""import sys
tests = {list(FROZEN_NUC05_TESTS[:-1])!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(missing_bin)
        assert rc == 2 and s["status"] == "did-not-run" and s["missing_tests"], s

        # 3. Unexpected foreign test -> failed (rc=1)
        foreign_bin = make_mock_bin(
            tmp / "mock_foreign",
            f"""import sys
tests = {list(FROZEN_NUC05_TESTS) + ["foreign_untracked_test"]!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(foreign_bin)
        assert rc == 1 and s["status"] == "failed" and s["unexpected_tests"], s

        # 4. Failing test -> failed (rc=1)
        fail_bin = make_mock_bin(
            tmp / "mock_fail",
            f"""import sys
tests = {list(FROZEN_NUC05_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "nuc05_wx_rules_and_per_page_census":
    print(f"test {{t}} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
    sys.exit(101)
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(fail_bin)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s

        # 5. Leaked redaction canary -> failed (rc=1)
        leak_bin = make_mock_bin(
            tmp / "mock_leak",
            f"""import os, sys
tests = {list(FROZEN_NUC05_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "nuc05_pinned_backing_models_the_boot_user_image":
    print("LEAKED:", os.environ.get("FOS_NUC05_CANARY", ""))
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(leak_bin)
        assert rc == 1 and s["status"] == "failed", s
        assert any(e["leaked_canary"] for e in s["events"]), s

        # 6. Mixed missing sibling + failing test in same row -> failed (rc=1, never did-not-run)
        mixed_bin = make_mock_bin(
            tmp / "mock_mixed_fail_unrun",
            f"""import sys
tests = [t for t in {list(FROZEN_NUC05_TESTS)!r} if t != "nuc05_map_checks_refuse_without_state_change"]
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "nuc05_tree_attenuation_and_destroy":
    print(f"test {{t}} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
    sys.exit(101)
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(mixed_bin)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s

        # 7. Crashing --list -> failed (rc=1, never did-not-run)
        list_crash = make_mock_bin(tmp / "mock_list_crash", "import sys\nsys.exit(1)\n")
        rc, s = evaluate(list_crash)
        assert rc == 1 and s["status"] == "failed", s

    print(json.dumps({"self_test": "passed", "negative_controls_verified": 7}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="NUC.05 G1 (`fos-pcex`) Address Spaces & Virtual Memory E2E harness"
    )
    parser.add_argument(
        "--bin",
        help="Path to compiled `nuc05` integration test binary from fos-nucleus-vm",
    )
    parser.add_argument(
        "--lib-bin",
        help="Optional path to compiled `fos_nucleus_vm` lib test binary (checks 0 lib tests)",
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
