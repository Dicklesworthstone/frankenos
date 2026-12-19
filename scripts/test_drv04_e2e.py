#!/usr/bin/env python3
"""DRV.04 G1 (`fos-64e31` / `fos-hkqeg`) E2E readiness harness for virtio-net
(`FOS-INV-01`, `FOS-INV-13`):

Reconciles all 10 frozen `drv04` integration tests of `crates/drivers/fos-drv-virtio`:
  - feature selection (CTRL_VQ + MQ paired or neither) and NIC config parsing
  - multiqueue pair/control queue index layout
  - control queue `MQ_VQ_PAIRS_SET` activation and fail-closed validation
  - RX/TX Ethernet frame exchange with test peer (including 10-byte QEMU header compat)
  - hostile peer quarantine (short/overlong frame, merged buffers, GSO/flags, tx written, unknown token)
  - mid-transfer reset returns every posted buffer once and rejects late post-reset completions
  - refusal paths (link down, undersized RX buffer, invalid MTU/frame size) leave state unchanged

Prerequisites:
  - Python 3.11+
  - Compiled `drv04` integration test binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_drv04_e2e.py --bin <path-to-drv04-binary>
  python3 -IB scripts/test_drv04_e2e.py --self-test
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

FROZEN_DRV04_TESTS: tuple[str, ...] = (
    "drv04_features_and_configuration",
    "drv04_multiqueue_layout",
    "drv04_control_queue_sets_pairs",
    "drv04_control_queue_fails_closed",
    "drv04_frames_exchange_with_test_peer",
    "drv04_receive_takes_a_count_the_device_left_alone",
    "drv04_hostile_peer_stops_the_device",
    "drv04_reset_returns_every_buffer_once",
    "drv04_refusals_change_nothing",
    "drv04_late_completion_after_reset_frees_nothing",
)

FROZEN_ROWS: tuple[dict[str, Any], ...] = (
    {
        "case": "fos-64e31-features-config-and-multiqueue-control-plane",
        "unit": "fos-64e31",
        "tests": (
            "drv04_features_and_configuration",
            "drv04_multiqueue_layout",
            "drv04_control_queue_sets_pairs",
            "drv04_control_queue_fails_closed",
        ),
        "seeded_controls": (
            "NetError::Unsupported",
            "NetError::Config",
            "NetError::Refused",
            "NetAnomaly::CtrlWritten",
            "NetAnomaly::CtrlAck",
        ),
        "expected": "CTRL_VQ+MQ paired negotiation, valid queue indices, and fail-closed control-queue pair updates",
    },
    {
        "case": "fos-64e31-frame-exchange-and-unwritten-rx-num-buffers-compat",
        "unit": "fos-64e31",
        "tests": (
            "drv04_frames_exchange_with_test_peer",
            "drv04_receive_takes_a_count_the_device_left_alone",
        ),
        "seeded_controls": ("cleared_rx_header_zero_buffers_compat",),
        "expected": "full-checksum Ethernet frame exchange and safe handling when device leaves num_buffers unwritten",
    },
    {
        "case": "fos-64e31-hostile-peer-quarantine-and-refusal-noop",
        "unit": "fos-64e31",
        "tests": (
            "drv04_hostile_peer_stops_the_device",
            "drv04_refusals_change_nothing",
        ),
        "seeded_controls": (
            "NetAnomaly::ShortFrame",
            "NetAnomaly::Overlong",
            "NetAnomaly::MergedBuffers",
            "NetAnomaly::Segmented",
            "NetAnomaly::Flags",
            "NetAnomaly::TxWritten",
            "NetError::LinkDown",
        ),
        "expected": "hostile RX/TX completions quarantine NIC without freeing buffers; refusals leave slot state untouched",
    },
    {
        "case": "fos-hkqeg-reset-buffer-recovery-and-late-completion-safety",
        "unit": "fos-hkqeg",
        "tests": (
            "drv04_reset_returns_every_buffer_once",
            "drv04_late_completion_after_reset_frees_nothing",
        ),
        "seeded_controls": ("NetAnomaly::UnknownToken_post_reset",),
        "expected": "mid-transfer reset returns every posted buffer exactly once and late post-reset completions free nothing",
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
    proc = subprocess.run([str(bin_path), "--list"], cwd=str(ROOT), capture_output=True, check=False, timeout=30)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    names = [line[: -len(": test")].strip() for line in out.splitlines() if line.endswith(": test")]
    return proc.returncode, names, err


def run_single_test(bin_path: Path, test_name: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_DRV04_CANARY"] = canary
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
            "reason": f"missing drv04 test binary: {bin_path}",
            "embedding": "Simulated",
            "evidence_class": "Simulated+Static",
            "cases_expected": len(FROZEN_ROWS),
            "cases_passed": 0,
            "cases_failed": 0,
            "cases_unrun": len(FROZEN_ROWS),
        }

    run_id = f"drv04-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_DRV04_{uuid.uuid4().hex[:10]}"
    hygiene_errors = check_unsafe_hygiene(crate_dir)
    gaps: list[str] = []

    lrc, discovered, lerr = list_binary_tests(bin_path)
    if lrc != 0:
        gaps.append(f"drv04 --list exited {lrc}: {lerr[:140]}")
    seen = Counter(discovered)
    missing_tests = sorted(set(FROZEN_DRV04_TESTS) - set(seen))
    unexpected_tests = sorted(set(seen) - set(FROZEN_DRV04_TESTS))
    duplicate_tests = sorted(name for name, cnt in seen.items() if cnt > 1)
    if missing_tests:
        gaps.append(f"missing frozen tests: {missing_tests}")
    if unexpected_tests:
        gaps.append(f"unexpected foreign tests: {unexpected_tests}")
    if duplicate_tests:
        gaps.append(f"duplicate tests: {duplicate_tests}")

    results: dict[str, dict[str, Any]] = {}
    for test_name in FROZEN_DRV04_TESTS:
        if test_name not in seen:
            results[test_name] = {
                "ok": False,
                "unrun": True,
                "leaked": False,
                "elapsed_ms": 0,
                "divergence": f"missing test in drv04: {test_name}",
            }
            continue
        rc1, out1, err1, ms1, lk1 = run_single_test(bin_path, test_name, canary)
        rc2, out2, _, ms2, lk2 = run_single_test(bin_path, test_name, canary)
        leaked = lk1 or lk2
        ok1 = rc1 == 0 and parse_passed_one(out1, test_name)
        ok2 = rc2 == 0 and parse_passed_one(out2, test_name)
        divergence = (
            "redaction canary leaked in output"
            if leaked
            else (None if (ok1 and ok2) else f"rc1={rc1} ok1={ok1} rc2={rc2} ok2={ok2} err={err1[:160]!r}")
        )
        results[test_name] = {
            "ok": divergence is None,
            "unrun": False,
            "leaked": leaked,
            "elapsed_ms": ms1 + ms2,
            "divergence": divergence,
        }

    fixture_digest = sha256_file(crate_dir / "tests" / "drv04.rs")
    events: list[dict[str, Any]] = []
    for step, row in enumerate(FROZEN_ROWS, start=1):
        unit_tests = list(row["tests"])
        sub = [results[t] for t in unit_tests]
        any_unrun = any(r["unrun"] for r in sub)
        any_leaked = any(r["leaked"] for r in sub)
        any_failed = any((not r["unrun"]) and (not r["ok"] or r["leaked"]) for r in sub)
        first_div = next(
            (r["divergence"] for r in sub if (not r["unrun"]) and r["divergence"] is not None),
            next((r["divergence"] for r in sub if r["divergence"] is not None), None),
        )
        row_status = "failed" if any_failed else ("did-not-run" if any_unrun else "passed")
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
            "elapsed_ms": sum(r["elapsed_ms"] for r in sub),
            "replay_cmd": " && ".join(f"{bin_path.name} --exact {t} --nocapture" for t in unit_tests),
        })

    if events_out is not None:
        events_out.parent.mkdir(parents=True, exist_ok=True)
        with events_out.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

    passed = sum(1 for ev in events if ev["status"] == "passed")
    failed = sum(1 for ev in events if ev["status"] == "failed")
    unrun = sum(1 for ev in events if ev["status"] == "did-not-run")
    hard_errors = (
        failed > 0
        or lrc != 0
        or bool(hygiene_errors)
        or bool(unexpected_tests)
        or bool(duplicate_tests)
    )
    incomplete = unrun > 0 or bool(missing_tests)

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
        "binary_sha256": sha256_file(bin_path),
        "fixture_sha256": fixture_digest,
        "cases_expected": len(FROZEN_ROWS),
        "cases_total": len(events),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "frozen_tests_expected": len(FROZEN_DRV04_TESTS),
        "frozen_tests_discovered": len(discovered),
        "missing_tests": missing_tests,
        "unexpected_tests": unexpected_tests,
        "duplicate_tests": duplicate_tests,
        "negative_controls": sum(len(r["seeded_controls"]) for r in FROZEN_ROWS),
        "unsafe_hygiene": "clean" if not hygiene_errors else "failed",
        "hygiene_errors": hygiene_errors,
        "gaps": gaps,
        "qualifies_simulated_drv04_g1": status == "passed",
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
    with tempfile.TemporaryDirectory(prefix="drv04-selftest-") as td:
        tmp = Path(td)
        rc, s = evaluate(tmp / "missing")
        assert rc == 2 and s["status"] == "did-not-run", s

        miss = make_mock_bin(
            tmp / "miss",
            f"""import sys
tests = {list(FROZEN_DRV04_TESTS[:-1])!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(miss)
        assert rc == 2 and s["status"] == "did-not-run" and s["missing_tests"], s

        foreign = make_mock_bin(
            tmp / "foreign",
            f"""import sys
tests = {list(FROZEN_DRV04_TESTS) + ["foreign_net_test"]!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(foreign)
        assert rc == 1 and s["status"] == "failed" and s["unexpected_tests"], s

        fail = make_mock_bin(
            tmp / "fail",
            f"""import sys
tests = {list(FROZEN_DRV04_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "drv04_late_completion_after_reset_frees_nothing":
    print(f"test {{t}} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
    sys.exit(101)
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(fail)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s

        leak = make_mock_bin(
            tmp / "leak",
            f"""import os, sys
tests = {list(FROZEN_DRV04_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "drv04_multiqueue_layout":
    print("LEAK:", os.environ.get("FOS_DRV04_CANARY", ""))
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(leak)
        assert rc == 1 and s["status"] == "failed" and any(e["leaked_canary"] for e in s["events"]), s

        mixed = make_mock_bin(
            tmp / "mixed_fail_unrun",
            f"""import sys
tests = {list(FROZEN_DRV04_TESTS[:-1])!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "drv04_reset_returns_every_buffer_once":
    print(f"test {{t}} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
    sys.exit(101)
print(f"test {{t}} ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
""",
        )
        rc, s = evaluate(mixed)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s

        list_crash = make_mock_bin(tmp / "list_crash", "import sys\nsys.exit(1)\n")
        rc, s = evaluate(list_crash)
        assert rc == 1 and s["status"] == "failed", s

    print(json.dumps({"self_test": "passed", "negative_controls_verified": 7}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="DRV.04 G1 (`fos-64e31`/`fos-hkqeg`) virtio-net E2E harness")
    parser.add_argument("--bin", help="Path to compiled `drv04` test binary")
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
