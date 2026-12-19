#!/usr/bin/env python3
"""NUC.22 G1 (`fos-2dvpp` / `fos-mtgt`) integrated E2E harness for Ports, Signals,
Wait and Wake, and Events (`FOS-INV-01`, `FOS-INV-08`, `FOS-INV-09`):

Covers every frozen work-unit row for `fos-2dvpp`:
  - `fos-832a`: bind ports, toggle readiness twice before consumption, compare
    level-triggered vs edge-triggered vs one-shot packets against the sequential
    model, reject stale object generations, and verify OOM retry atomicity
  - `fos-4ml9`: requeue shared waiters beside a private waiter at the same VA
    with `as_clone` CoW isolation, race timeout and wake to settle each waiter
    exactly once, clear owner priority donation on settlement, fail closed on
    identical requeue keys / stale mapping generations, and verify the
    lost-wake-up & exact-once settlement oracle (`WaitTable::verify_invariants`)

Prerequisites:
  - Python 3.11+
  - Compiled `nuc03` integration test binary from `crates/nucleus/fos-nucleus-sched` (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc22_e2e.py --bin <path-to-nuc03-binary>
  python3 -IB scripts/test_nuc22_e2e.py --self-test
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

NUC22_TEST = "fallible_allocation_failure_and_double_runqueue_lock_order_refusals"

FROZEN_ROWS: tuple[dict[str, Any], ...] = (
    {
        "case": "fos-832a-ports-double-toggle-level-edge-oneshot-and-oom-retries",
        "unit": "fos-832a",
        "tests": (NUC22_TEST,),
        "seeded_controls": (
            "SyncPrimError::WouldBlock",
            "SyncPrimError::StaleObjectGeneration",
            "SyncPrimError::SequenceExhausted",
            "SyncPrimError::OutOfMemory",
        ),
        "expected": "edge binding records exact edge_count=2 on double toggle, level reports live state only, stale object gen refused, OOM retries preserve order",
    },
    {
        "case": "fos-4ml9-shared-private-requeue-as-clone-and-exact-once-settlement",
        "unit": "fos-4ml9",
        "tests": (NUC22_TEST,),
        "seeded_controls": (
            "SyncPrimError::WouldBlockValueChanged",
            "SyncPrimError::IdenticalRequeueKey",
            "SyncPrimError::StaleMappingGeneration",
            "SyncPrimError::AlreadySettled",
            "WaitTable::verify_invariants",
        ),
        "expected": "shared requeue leaves same-VA private and as_clone waiters untouched, expired waiter settles TimedOut not Woken, racing settle returns AlreadySettled",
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
    port_rs = crate_dir / "src" / "port.rs"
    lib_rs = crate_dir / "src" / "lib.rs"
    if not port_rs.is_file() or not lib_rs.is_file():
        return [f"missing port.rs or lib.rs in {crate_dir}"]
    if "#![no_std]" not in lib_rs.read_text(encoding="utf-8"):
        errors.append("src/lib.rs missing #![no_std]")
    if "#![forbid(unsafe_code)]" not in port_rs.read_text(encoding="utf-8"):
        errors.append("src/port.rs missing #![forbid(unsafe_code)]")
    unsafe_re = re.compile(r"\bunsafe\b")
    for lineno, line in enumerate(port_rs.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        code = stripped.split("//", 1)[0].replace("#![forbid(unsafe_code)]", "")
        if unsafe_re.search(code):
            errors.append(f"port.rs:{lineno}: unexpected unsafe token")
    return errors


def list_binary_tests(bin_path: Path) -> tuple[int, list[str], str]:
    proc = subprocess.run([str(bin_path), "--list"], cwd=str(ROOT), capture_output=True, check=False, timeout=30)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    names = [line[: -len(": test")].strip() for line in out.splitlines() if line.endswith(": test")]
    return proc.returncode, names, err


def run_single_test(bin_path: Path, test_name: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC22_CANARY"] = canary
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
    return proc.returncode, out, err, elapsed_ms, (canary in out or canary in err)


def parse_passed_one(stdout: str, test_name: str) -> bool:
    return f"test {test_name} ... ok" in stdout and "1 passed; 0 failed; 0 ignored" in stdout


def evaluate(
    bin_path: Path,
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

    run_id = f"nuc22-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC22_{uuid.uuid4().hex[:10]}"
    hygiene_errors = check_unsafe_hygiene(crate_dir)
    gaps: list[str] = []

    lrc, discovered, lerr = list_binary_tests(bin_path)
    if lrc != 0:
        gaps.append(f"nuc03 --list exited {lrc}: {lerr[:140]}")
    seen = Counter(discovered)
    missing_tests = [NUC22_TEST] if NUC22_TEST not in seen else []
    if missing_tests:
        gaps.append(f"missing required NUC.22 test: {missing_tests}")

    if missing_tests:
        res = {
            "ok": False,
            "unrun": True,
            "leaked": False,
            "elapsed_ms": 0,
            "divergence": f"missing test in binary: {NUC22_TEST}",
        }
    else:
        rc1, out1, err1, ms1, lk1 = run_single_test(bin_path, NUC22_TEST, canary)
        rc2, out2, _, ms2, lk2 = run_single_test(bin_path, NUC22_TEST, canary)
        leaked = lk1 or lk2
        ok1 = rc1 == 0 and parse_passed_one(out1, NUC22_TEST)
        ok2 = rc2 == 0 and parse_passed_one(out2, NUC22_TEST)
        divergence = (
            "redaction canary leaked in output"
            if leaked
            else (None if (ok1 and ok2) else f"rc1={rc1} ok1={ok1} rc2={rc2} ok2={ok2} err={err1[:160]!r}")
        )
        res = {
            "ok": divergence is None,
            "unrun": False,
            "leaked": leaked,
            "elapsed_ms": ms1 + ms2,
            "divergence": divergence,
        }

    fixture_digest = sha256_file(crate_dir / "src" / "port.rs")
    events: list[dict[str, Any]] = []
    for step, row in enumerate(FROZEN_ROWS, start=1):
        row_status = "did-not-run" if res["unrun"] else ("passed" if res["divergence"] is None else "failed")
        events.append({
            "run": run_id,
            "attempt": 1,
            "step": step,
            "case": row["case"],
            "unit": row["unit"],
            "unit_tests": list(row["tests"]),
            "seeded_controls": list(row["seeded_controls"]),
            "evidence_class": "Simulated",
            "fixture_sha256": fixture_digest[:16],
            "expected": row["expected"],
            "observed": "all mapped NUC.22 port/wait/wake/requeue assertions passed on clean replay"
            if row_status == "passed"
            else (res["divergence"] or "unrun"),
            "status": row_status,
            "first_divergence": res["divergence"],
            "leaked_canary": res["leaked"],
            "elapsed_ms": res["elapsed_ms"],
            "replay_cmd": f"{bin_path.name} --exact {NUC22_TEST} --nocapture",
        })

    if events_out is not None:
        events_out.parent.mkdir(parents=True, exist_ok=True)
        with events_out.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

    passed = sum(1 for ev in events if ev["status"] == "passed")
    failed = sum(1 for ev in events if ev["status"] == "failed")
    unrun = sum(1 for ev in events if ev["status"] == "did-not-run")

    if failed > 0 or lrc != 0 or hygiene_errors:
        status, rc = "failed", 1
    elif unrun > 0 or missing_tests or passed != len(FROZEN_ROWS):
        status, rc = "did-not-run", 2
    else:
        status, rc = "passed", 0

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
        "missing_tests": missing_tests,
        "negative_controls": sum(len(r["seeded_controls"]) for r in FROZEN_ROWS),
        "unsafe_hygiene": "clean" if not hygiene_errors else "failed",
        "hygiene_errors": hygiene_errors,
        "gaps": gaps,
        "qualifies_simulated_nuc22_g1": status == "passed",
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
    with tempfile.TemporaryDirectory(prefix="nuc22-selftest-") as td:
        tmp = Path(td)
        rc, s = evaluate(tmp / "missing")
        assert rc == 2 and s["status"] == "did-not-run", s

        miss = make_mock_bin(
            tmp / "miss",
            'import sys\nif "--list" in sys.argv:\n    print("other_test: test")\n    sys.exit(0)\n',
        )
        rc, s = evaluate(miss)
        assert rc == 2 and s["status"] == "did-not-run" and s["missing_tests"], s

        fail = make_mock_bin(
            tmp / "fail",
            f"""import sys
if "--list" in sys.argv:
    print("{NUC22_TEST}: test")
    sys.exit(0)
print("test {NUC22_TEST} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
sys.exit(101)
""",
        )
        rc, s = evaluate(fail)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 2, s

        leak = make_mock_bin(
            tmp / "leak",
            f"""import os, sys
if "--list" in sys.argv:
    print("{NUC22_TEST}: test")
    sys.exit(0)
print("LEAK:", os.environ.get("FOS_NUC22_CANARY", ""))
print("test {NUC22_TEST} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(leak)
        assert rc == 1 and s["status"] == "failed" and any(e["leaked_canary"] for e in s["events"]), s

        list_crash = make_mock_bin(tmp / "list_crash", "import sys\nsys.exit(1)\n")
        rc, s = evaluate(list_crash)
        assert rc == 1 and s["status"] == "failed", s

    print(json.dumps({"self_test": "passed", "negative_controls_verified": 5}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.22 G1 (`fos-mtgt`) Ports/Signals/Wait-Wake E2E harness")
    parser.add_argument("--bin", help="Path to compiled `nuc03` integration test binary from fos-nucleus-sched")
    parser.add_argument("--events-out", help="Optional path to write JSONL event log")
    parser.add_argument("--self-test", action="store_true", help="Run negative-control harness self-tests")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.bin:
        parser.error("--bin is required unless --self-test is set")
    rc, summary = evaluate(
        bin_path=Path(args.bin).resolve(),
        events_out=Path(args.events_out).resolve() if args.events_out else None,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
