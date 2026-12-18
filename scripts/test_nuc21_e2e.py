#!/usr/bin/env python3
"""NUC.21 G0 integrated verification harness (`fos-ee4` / `fos-4sup2`).

Exercises `fos-nucleus-collections` across:
  - `--lane cli-controls`: 4 CLI property/OOM/concurrent-radix checks PLUS the static
    infallible-allocation lint audit over `crates/nucleus/fos-nucleus-collections/src/lib.rs`
    (verifying `#![forbid(unsafe_code)]`, `#![no_std]`, zero `vec![` / `Box::new` /
    `Vec::with_capacity` / unguarded allocations).
  - `--lane miri`: runs all 5 `cli-controls` checks PLUS live pinned Miri (`cargo miri test
    --test nuc21`) on weak-memory seeds 42 and 1337.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
CRATE_DIR = ROOT / "crates" / "nucleus" / "fos-nucleus-collections"
LIB_RS = CRATE_DIR / "src" / "lib.rs"

FORBIDDEN_INFALLIBLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("vec_macro", re.compile(r"\bvec!")),
    ("box_new", re.compile(r"\bBox::new\s*\(")),
    ("vec_with_capacity", re.compile(r"\bVec::with_capacity\s*\(")),
    ("to_vec", re.compile(r"\.to_vec\s*\(")),
    ("to_owned", re.compile(r"\.to_owned\s*\(")),
    ("unsafe_keyword", re.compile(r"\bunsafe\b")),
)

CLI_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-c6l-fallible-vec-model", ["vec-check"], 0),
    ("fos-c6l-fallible-map-btree-model", ["map-check"], 0),
    ("fos-c6l-alloc-failure-rollback-sweep", ["alloc-fail-sweep"], 0),
    ("fos-e6n-radix-concurrent-reclamation", ["radix-check"], 0),
)


def current_git_head() -> str:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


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


def make_scratch_dir() -> Path:
    base_str = os.environ.get("BIG_SCRATCH") or miri_tmpdir()
    base = Path(base_str).resolve()
    if base == ROOT or ROOT in base.parents:
        base = Path("/tmp")
    path = base / f"nuc21-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def strip_comments_and_strings(text: str) -> str:
    """Strip Rust // line comments, /* */ block comments (nested), and string literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == "'" and i + 2 < n and (text[i + 2] == "'" or (text[i + 1] == "\\" and i + 3 < n and text[i + 3] == "'")):
            i += 4 if text[i + 1] == "\\" else 3
            continue
        if ch == '"':
            in_str = True
            out.append('"')
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_infallible_alloc_lint(path: Path) -> tuple[bool, list[str]]:
    raw = path.read_text(encoding="utf-8")
    code = strip_comments_and_strings(raw)
    violations: list[str] = []
    if "#![no_std]" not in code:
        violations.append("missing #![no_std]")
    if "#![forbid(unsafe_code)]" not in code:
        violations.append("missing #![forbid(unsafe_code)]")
    for label, pat in FORBIDDEN_INFALLIBLE_PATTERNS:
        if pat.search(code):
            violations.append(f"forbidden pattern `{label}` in {path.name}")
    return not violations, violations


def validate_cli(case_id: str, payload: dict[str, object]) -> str | None:
    checks: dict[str, Callable[[dict[str, object]], bool]] = {
        "fos-c6l-fallible-vec-model": lambda p: p.get("status") == "passed" and p.get("model_equal") is True and p.get("oob_refused") is True,
        "fos-c6l-fallible-map-btree-model": lambda p: p.get("status") == "passed" and p.get("btree_model_equal") is True,
        "fos-c6l-alloc-failure-rollback-sweep": lambda p: (
            p.get("status") == "passed"
            and isinstance(p.get("vec_rollbacks"), int)
            and p["vec_rollbacks"] > 0
            and isinstance(p.get("map_rollbacks"), int)
            and p["map_rollbacks"] > 0
            and p.get("update_zero_alloc") is True
        ),
        "fos-e6n-radix-concurrent-reclamation": lambda p: (
            p.get("status") == "passed"
            and p.get("model_equal") is True
            and p.get("pending_reclaim") == 0
        ),
    }
    fn = checks.get(case_id)
    if fn is None:
        return f"missing validator for {case_id}"
    return None if fn(payload) else f"payload mismatch for {case_id}: {payload}"


MIRI_TIMEOUT_S = 180
# Every test in tests/nuc21.rs; a run with fewer passing never counts.
NUC21_TESTS = 4


def miri_available() -> bool:
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    try:
        proc = subprocess.run(
            ["cargo", "miri", "--version"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def run_miri_seed(seed: int, target_dir: Path) -> tuple[bool, int | None, str]:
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
                "nuc21",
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
    ok = proc.returncode == 0 and f"{NUC21_TESTS} passed; 0 failed" in combined
    return ok, proc.returncode, combined[-400:]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NUC.21 G0 integrated harness (fos-ee4).")
    parser.add_argument("--bin", type=Path, required=True, help="Path to compiled fos-nucleus-collections binary")
    parser.add_argument("--lane", choices=("cli-controls", "miri"), default="cli-controls")
    parser.add_argument("--events", type=Path, default=None)
    args = parser.parse_args(argv)

    binary = args.bin.resolve()
    if not binary.is_file():
        print(json.dumps({"status": "did-not-run", "error": f"binary not found: {binary}"}))
        return 2

    run_id = f"nuc21-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_NUC21_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []
    failures: list[str] = []

    step = 0
    for case_id, cli_args, expected_exit in CLI_CASES:
        step += 1
        env = os.environ.copy()
        env["FOS_NUC21_CANARY"] = canary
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

    # Static infallible-allocation lint check over lib.rs (`fos-4sup2`).
    step += 1
    t0 = time.monotonic()
    lint_ok, lint_violations = check_infallible_alloc_lint(LIB_RS)
    lint_div = None if lint_ok else f"infallible-allocation lint violations: {lint_violations}"
    if lint_div:
        failures.append(f"fos-4sup2-infallible-alloc-lint: {lint_div}")
    events.append(
        {
            "run": run_id,
            "step": step,
            "case": "fos-4sup2-infallible-alloc-lint",
            "tree": tree,
            "expected": {"clean": True},
            "observed": {"clean": lint_ok, "violations": lint_violations},
            "first_divergence": lint_div,
            "leaked_canary": False,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }
    )

    miri_status = "did-not-run"
    missing_lanes: list[str] = []
    if args.lane == "miri":
        if not miri_available():
            missing_lanes.append("live_miri_weak_memory")
        else:
            miri_target = scratch / "miri-target"
            miri_ok = True
            miri_incomplete = False
            for seed in (42, 1337):
                step += 1
                t0 = time.monotonic()
                ok, rc, tail = run_miri_seed(seed, miri_target)
                cid = f"fos-e6n-miri-radix-seed-{seed}"
                if rc is None:
                    miri_incomplete = True
                    missing_lanes.append(cid)
                    div = f"miri seed {seed} did-not-run: {tail}"
                else:
                    div = None if ok else f"miri seed {seed} failed (rc={rc}): {tail}"
                    if div:
                        miri_ok = False
                        failures.append(f"{cid}: {div}")
                events.append(
                    {
                        "run": run_id,
                        "step": step,
                        "case": cid,
                        "tree": tree,
                        "expected": {"exit": 0},
                        "observed": {"exit": rc},
                        "first_divergence": div,
                        "leaked_canary": False,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            if not miri_ok:
                miri_status = "failed"
            elif miri_incomplete:
                miri_status = "did-not-run"
            else:
                miri_status = "passed"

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
        "evidence_class": "Simulated+Static+MiriWeakMemory" if miri_status == "passed" else "Simulated+Static",
        "status": status,
        "infallible_alloc_lint": "clean" if lint_ok else "failed",
        "live_miri_weak_memory": miri_status,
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
