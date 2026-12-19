#!/usr/bin/env python3
"""DRV.02 G1 (`fos-9yzc9` / `fos-5asq`) integrated E2E harness for virtio core,
split virtqueues, virtio-console, and uncredited post-boot virtio-rng entropy
(`FOS-INV-01`, `FOS-INV-13`):

Covers every frozen work-unit row for `fos-9yzc9`:
  - `fos-qyv5`: guarded/translated split-ring geometry, out-of-order completion
    without live descriptor reuse, hostile used-ring quarantine, refusal no-op,
    wraparound differential, disk-over-split-ring E2E, monotonic post-reset tokens,
    and slot census negative control (`slots_census_sees_duplicates_and_strays`)
  - `fos-41qd`: virtio-console RX/TX round-trip, uncredited post-boot virtio-rng
    entropy (never substituted for boot seeding), hostile peer quarantine, and
    refusal no-op across both devices

Prerequisites:
  - Python 3.11+
  - Compiled `drv02` integration test binary (`--bin PATH`)
  - Compiled `drv02_console` integration test binary (`--console-bin PATH`)
  - Optional: compiled `fos_drv_virtio` lib test binary (`--lib-bin PATH`)

Invocation:
  python3 -IB scripts/test_drv02_e2e.py --bin <drv02> --console-bin <drv02_console> [--lib-bin <fos_drv_virtio>]
  python3 -IB scripts/test_drv02_e2e.py --self-test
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
CRATE_DIR = ROOT / "crates" / "drivers" / "fos-drv-virtio"

FROZEN_DRV02_TESTS: tuple[str, ...] = (
    "drv02_ring_geometry_and_round_trip",
    "drv02_out_of_order_completion_never_reuses_live_descriptors",
    "drv02_hostile_used_ring_stops_the_queue",
    "drv02_refused_submissions_publish_nothing",
    "drv02_wraparound_differential",
    "drv02_disk_over_split_ring_end_to_end",
    "drv02_reset_forgets_chains_but_never_reuses_tokens",
)

FROZEN_CONSOLE_TESTS: tuple[str, ...] = (
    "drv02_console_round_trip",
    "drv02_entropy_is_exact_and_uncredited",
    "drv02_console_and_entropy_hostile_peers_stop",
    "drv02_console_and_entropy_refusals_change_nothing",
)

FROZEN_LIB_TESTS: tuple[str, ...] = (
    "tests::slots_census_sees_duplicates_and_strays",
)

FROZEN_ROWS: tuple[dict[str, Any], ...] = (
    {
        "case": "fos-qyv5-split-ring-geometry-out-of-order-wraparound-and-disk-e2e",
        "unit": "fos-qyv5",
        "target": "drv02",
        "tests": (
            "drv02_ring_geometry_and_round_trip",
            "drv02_out_of_order_completion_never_reuses_live_descriptors",
            "drv02_wraparound_differential",
            "drv02_disk_over_split_ring_end_to_end",
        ),
        "seeded_controls": ("RingError::Geometry", "QueueError::Full", "QueueError::Refused"),
        "expected": "valid split-ring geometry, oldest-first descriptor reuse, wraparound parity, and end-to-end block over split ring",
    },
    {
        "case": "fos-qyv5-hostile-used-ring-refusal-noop-and-monotonic-reset-tokens",
        "unit": "fos-qyv5",
        "target": "drv02",
        "tests": (
            "drv02_hostile_used_ring_stops_the_queue",
            "drv02_refused_submissions_publish_nothing",
            "drv02_reset_forgets_chains_but_never_reuses_tokens",
        ),
        "seeded_controls": (
            "RingAnomaly::IndexJump",
            "RingAnomaly::BadId",
            "RingAnomaly::NotHead",
            "RingAnomaly::Overlong",
            "RingAnomaly::Memory",
        ),
        "expected": "hostile used rings quarantine queue without freeing descriptors, refusals publish nothing, reset preserves monotonic tokens",
    },
    {
        "case": "fos-41qd-console-round-trip-and-uncredited-post-boot-entropy",
        "unit": "fos-41qd",
        "target": "drv02_console",
        "tests": (
            "drv02_console_round_trip",
            "drv02_entropy_is_exact_and_uncredited",
        ),
        "seeded_controls": ("Uncredited_newtype_isolation", "CONSOLE_F_MULTIPORT_masked"),
        "expected": "single-port console RX/TX round-trip and exact uncredited post-boot entropy never substituted for boot seeding",
    },
    {
        "case": "fos-41qd-console-and-entropy-hostile-peers-and-refusal-noop",
        "unit": "fos-41qd",
        "target": "drv02_console",
        "tests": (
            "drv02_console_and_entropy_hostile_peers_stop",
            "drv02_console_and_entropy_refusals_change_nothing",
        ),
        "seeded_controls": (
            "StreamAnomaly::UnknownToken",
            "StreamAnomaly::Overlong",
            "StreamAnomaly::TxWritten",
            "StreamError::Unsupported",
        ),
        "expected": "hostile console/entropy completions quarantine devices and all refusals leave slot/census state unchanged",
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
    names = [line[: -len(": test")].strip() for line in out.splitlines() if line.endswith(": test")]
    return proc.returncode, names, err


def run_single_test(bin_path: Path, test_name: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_DRV02_CANARY"] = canary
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
    return f"test {test_name} ... ok" in stdout and "1 passed; 0 failed; 0 ignored" in stdout


def verify_roster(
    label: str, bin_path: Path, expected: tuple[str, ...], canary: str
) -> tuple[dict[str, dict[str, Any]], list[str], list[str], list[str], list[str]]:
    gaps: list[str] = []
    lrc, discovered, lerr = list_binary_tests(bin_path)
    if lrc != 0:
        gaps.append(f"{label} --list exited {lrc}: {lerr[:140]}")
    seen = Counter(discovered)
    missing = sorted(set(expected) - set(seen))
    unexpected = sorted(set(seen) - set(expected))
    duplicates = sorted(name for name, cnt in seen.items() if cnt > 1)
    if missing:
        gaps.append(f"{label} missing tests: {missing}")
    if unexpected:
        gaps.append(f"{label} unexpected tests: {unexpected}")
    if duplicates:
        gaps.append(f"{label} duplicate tests: {duplicates}")

    results: dict[str, dict[str, Any]] = {}
    for test_name in expected:
        if test_name not in seen:
            results[test_name] = {
                "ok": False,
                "unrun": True,
                "leaked": False,
                "elapsed_ms": 0,
                "divergence": f"missing test in {label}: {test_name}",
            }
            continue
        rc1, out1, err1, ms1, lk1 = run_single_test(bin_path, test_name, canary)
        rc2, out2, _, ms2, lk2 = run_single_test(bin_path, test_name, canary)
        leaked = lk1 or lk2
        ok1 = rc1 == 0 and parse_passed_one(out1, test_name)
        ok2 = rc2 == 0 and parse_passed_one(out2, test_name)
        divergence: str | None = None
        if leaked:
            divergence = "redaction canary leaked in output"
        elif not ok1 or not ok2:
            divergence = f"rc1={rc1} ok1={ok1} rc2={rc2} ok2={ok2} err={err1[:160]!r}"
        results[test_name] = {
            "ok": divergence is None,
            "unrun": False,
            "leaked": leaked,
            "elapsed_ms": ms1 + ms2,
            "divergence": divergence,
        }
    return results, gaps, missing, unexpected, duplicates


def evaluate(
    bin_path: Path,
    console_bin: Path,
    lib_bin: Path | None = None,
    events_out: Path | None = None,
    crate_dir: Path = CRATE_DIR,
) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file() or not console_bin.is_file():
        return 2, {
            "status": "did-not-run",
            "reason": f"missing binary (drv02={bin_path.is_file()}, drv02_console={console_bin.is_file()})",
            "embedding": "Simulated",
            "evidence_class": "Simulated+Static",
            "cases_expected": len(FROZEN_ROWS),
            "cases_passed": 0,
            "cases_failed": 0,
            "cases_unrun": len(FROZEN_ROWS),
        }

    run_id = f"drv02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_DRV02_{uuid.uuid4().hex[:10]}"
    hygiene_errors = check_unsafe_hygiene(crate_dir)

    res_drv02, gaps0, miss0, unexp0, dup0 = verify_roster("drv02", bin_path, FROZEN_DRV02_TESTS, canary)
    res_con, gaps1, miss1, unexp1, dup1 = verify_roster(
        "drv02_console", console_bin, FROZEN_CONSOLE_TESTS, canary
    )
    gaps = gaps0 + gaps1
    missing_tests = miss0 + miss1
    unexpected_tests = unexp0 + unexp1
    duplicate_tests = dup0 + dup1

    lib_check = "skipped"
    if lib_bin is not None:
        if not lib_bin.is_file():
            gaps.append(f"missing lib test binary: {lib_bin}")
            lib_check = "missing"
        else:
            res_lib, gl, ml, ul, dl = verify_roster("fos_drv_virtio", lib_bin, FROZEN_LIB_TESTS, canary)
            gaps += gl
            missing_tests += ml
            unexpected_tests += ul
            duplicate_tests += dl
            lib_ok = all(r["ok"] and not r["leaked"] for r in res_lib.values()) and not gl
            lib_check = "passed" if lib_ok else "failed"

    all_res = {"drv02": res_drv02, "drv02_console": res_con}
    bins = {"drv02": bin_path, "drv02_console": console_bin}
    fixture_digest = hashlib.sha256(
        (
            (crate_dir / "tests" / "drv02.rs").read_bytes()
            + (crate_dir / "tests" / "drv02_console.rs").read_bytes()
        )
    ).hexdigest()

    events: list[dict[str, Any]] = []
    for step, row in enumerate(FROZEN_ROWS, start=1):
        tgt = row["target"]
        unit_tests = list(row["tests"])
        sub = [all_res[tgt][t] for t in unit_tests]
        any_unrun = any(r["unrun"] for r in sub)
        any_leaked = any(r["leaked"] for r in sub)
        any_failed = any((not r["unrun"]) and (not r["ok"] or r["leaked"]) for r in sub)
        first_div = next(
            (r["divergence"] for r in sub if (not r["unrun"]) and r["divergence"] is not None),
            next((r["divergence"] for r in sub if r["divergence"] is not None), None),
        )
        elapsed_ms = sum(r["elapsed_ms"] for r in sub)
        row_status = "failed" if any_failed else ("did-not-run" if any_unrun else "passed")
        replay_cmd = " && ".join(f"{bins[tgt].name} --exact {t} --nocapture" for t in unit_tests)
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

    passed = sum(1 for ev in events if ev["status"] == "passed")
    failed = sum(1 for ev in events if ev["status"] == "failed")
    unrun = sum(1 for ev in events if ev["status"] == "did-not-run")
    negative_controls = sum(len(r["seeded_controls"]) for r in FROZEN_ROWS)

    hard_errors = (
        failed > 0
        or bool(hygiene_errors)
        or bool(unexpected_tests)
        or bool(duplicate_tests)
        or any(" --list exited " in g for g in gaps)
        or lib_check == "failed"
    )
    incomplete = unrun > 0 or bool(missing_tests) or lib_check == "missing"

    if hard_errors:
        status, rc = "failed", 1
    elif incomplete or passed != len(FROZEN_ROWS):
        status, rc = "did-not-run", 2
    else:
        status, rc = "passed", 0

    summary = {
        "run": run_id,
        "tree": git_tree_short(),
        "target": f"{platform.machine()}-{platform.system().lower()}",
        "embedding": "Simulated",
        "evidence_class": "Simulated+Static",
        "binary_sha256": {
            "drv02": sha256_file(bin_path),
            "drv02_console": sha256_file(console_bin),
        },
        "fixture_sha256": fixture_digest,
        "cases_expected": len(FROZEN_ROWS),
        "cases_total": len(events),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "missing_tests": missing_tests,
        "unexpected_tests": unexpected_tests,
        "duplicate_tests": duplicate_tests,
        "negative_controls": negative_controls,
        "unsafe_hygiene": "clean" if not hygiene_errors else "failed",
        "hygiene_errors": hygiene_errors,
        "lib_census_test": lib_check,
        "gaps": gaps,
        "qualifies_simulated_drv02_g1": status == "passed",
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
    with tempfile.TemporaryDirectory(prefix="drv02-selftest-") as td:
        tmp = Path(td)
        ok_con = make_mock_bin(
            tmp / "ok_con",
            f"""import sys
tests = {list(FROZEN_CONSOLE_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(tmp / "missing", ok_con)
        assert rc == 2 and s["status"] == "did-not-run", s

        miss = make_mock_bin(
            tmp / "miss",
            f"""import sys
tests = {list(FROZEN_DRV02_TESTS[:-1])!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(miss, ok_con)
        assert rc == 2 and s["status"] == "did-not-run" and s["missing_tests"], s

        foreign = make_mock_bin(
            tmp / "foreign",
            f"""import sys
tests = {list(FROZEN_DRV02_TESTS) + ["foreign_virtio_test"]!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(foreign, ok_con)
        assert rc == 1 and s["status"] == "failed" and s["unexpected_tests"], s

        fail = make_mock_bin(
            tmp / "fail",
            f"""import sys
tests = {list(FROZEN_DRV02_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "drv02_hostile_used_ring_stops_the_queue":
    print(f"test {{t}} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
    sys.exit(101)
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(fail, ok_con)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s

        leak = make_mock_bin(
            tmp / "leak",
            f"""import os, sys
tests = {list(FROZEN_DRV02_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "drv02_ring_geometry_and_round_trip":
    print("LEAK:", os.environ.get("FOS_DRV02_CANARY", ""))
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(leak, ok_con)
        assert rc == 1 and s["status"] == "failed" and any(e["leaked_canary"] for e in s["events"]), s

        mixed = make_mock_bin(
            tmp / "mixed_fail_unrun",
            f"""import sys
tests = {list(FROZEN_DRV02_TESTS[:-1])!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "drv02_hostile_used_ring_stops_the_queue":
    print(f"test {{t}} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
    sys.exit(101)
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(mixed, ok_con)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s

        list_crash = make_mock_bin(tmp / "list_crash", "import sys\nsys.exit(1)\n")
        rc, s = evaluate(list_crash, ok_con)
        assert rc == 1 and s["status"] == "failed", s

    print(json.dumps({"self_test": "passed", "negative_controls_verified": 7}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="DRV.02 G1 (`fos-5asq`) virtio core/console/entropy E2E harness")
    parser.add_argument("--bin", help="Path to compiled `drv02` test binary")
    parser.add_argument("--console-bin", help="Path to compiled `drv02_console` test binary")
    parser.add_argument("--lib-bin", help="Optional path to compiled `fos_drv_virtio` lib test binary")
    parser.add_argument("--events-out", help="Optional path to write JSONL event log")
    parser.add_argument("--self-test", action="store_true", help="Run negative-control harness self-tests")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.bin or not args.console_bin:
        parser.error("--bin and --console-bin are required unless --self-test is set")
    rc, summary = evaluate(
        bin_path=Path(args.bin).resolve(),
        console_bin=Path(args.console_bin).resolve(),
        lib_bin=Path(args.lib_bin).resolve() if args.lib_bin else None,
        events_out=Path(args.events_out).resolve() if args.events_out else None,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
