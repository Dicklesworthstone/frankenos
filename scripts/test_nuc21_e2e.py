#!/usr/bin/env python3
"""NUC.21 G0 integrated verification harness (`fos-ee4` / `fos-4sup2`).

Exercises `fos-nucleus-collections` across:
  - `--lane cli-controls`: 4 CLI property/OOM/concurrent-radix checks, each compared
    with an exact payload computed here, a negative control (`refusal-check`) whose
    must-refuse operations are judged against a hand-written table, PLUS the static
    infallible-allocation lint audit over `crates/nucleus/fos-nucleus-collections/src/lib.rs`
    (verifying `#![forbid(unsafe_code)]`, `#![no_std]`, zero `vec![` / `Box::new` /
    `Vec::with_capacity` / unguarded allocations).
  - `--lane miri`: runs every `cli-controls` check PLUS live pinned Miri (`cargo miri test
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
    ("fos-ee4-refusals-negative-control", ["refusal-check"], 0),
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


def map_check_entries() -> int:
    """Replay `map-check`'s generator over a dict, independent of FallibleMap."""
    mask = (1 << 64) - 1
    state = 0x5EED_CAFE_1234_5678
    model: dict[int, int] = {}
    for _ in range(300):
        state = (state * 6364136223846793005 + 1442695040888963407) & mask
        key = (state >> 32) % 64
        if (state >> 60) % 3 in (0, 1):
            model[key] = state & 0xFFFF_FFFF
        else:
            model.pop(key, None)
    return len(model)


def growth_charges(items: int) -> int:
    """std's Vec grows from 4 slots by doubling; each growth charges the budget once."""
    charges, capacity = 0, 0
    for n in range(1, items + 1):
        if n > capacity:
            capacity = max(4, capacity * 2)
            charges += 1
    return charges


RADIX_KEYS = (*range(8), *range(192, 200))
RADIX_FANOUT = 64

# `refusal-check` (`fos-ee4`): what each operation that must be refused returns,
# written from the contract, not from a run. An accepted refusal fails the row.
REFUSALS = {
    "radix_key_out_of_range": "Err(KeyOutOfRange)",
    "radix_foreign_directory_insert": "Err(DirectoryMismatch)",
    "radix_first_insert": "Ok(None)",
    "radix_foreign_directory_lookup": "Err(DirectoryMismatch)",
    "radix_replace_while_pinned": f"Ok(Some({0x11}))",
    "radix_reclaim_while_pinned": "0",
    "radix_new_key_while_slot_held": "Err(SlotsExhausted)",
    "radix_pinned_lookup": f"Ok(Some({0x12}))",
    "radix_reclaim_after_unpin": "1",
    "radix_new_key_after_reclaim": "Ok(None)",
    "vec_insert_past_end": "Err(Refused { error: IndexOutOfBounds, value: 42 })",
    "vec_push_refused": "Err(Refused { error: AllocFailed, value: 7 })",
    "vec_len_unchanged": "true",
    "map_insert_refused": "Err(Refused { error: AllocFailed, value: (900, 90) })",
}


def expected_payload(case_id: str) -> dict[str, object] | None:
    sweep = growth_charges(40)
    return {
        # 128 pushes and a 3-item extend, less one pop and one swap_remove.
        "fos-c6l-fallible-vec-model": {
            "unit": "fos-c6l", "status": "passed", "len": 128 + 3 - 2,
            "model_equal": True, "oob_refused": True,
        },
        "fos-c6l-fallible-map-btree-model": {
            "unit": "fos-c6l", "status": "passed", "entries": map_check_entries(),
            "btree_model_equal": True,
        },
        "fos-c6l-alloc-failure-rollback-sweep": {
            "unit": "fos-c6l", "status": "passed", "vec_rollbacks": sweep,
            "map_rollbacks": sweep, "update_zero_alloc": True,
        },
        # Reads by the two threads vary by schedule; validate_cli checks them apart.
        "fos-e6n-radix-concurrent-reclamation": {
            "unit": "fos-e6n", "status": "passed", "pending_reclaim": 0,
            "allocated_leaves": len({k // RADIX_FANOUT for k in RADIX_KEYS}),
            "model_equal": True,
        },
        "fos-ee4-refusals-negative-control": {"unit": "fos-ee4", "observed": REFUSALS},
    }.get(case_id)


def first_difference(expected: object, observed: object, path: str = "") -> str | None:
    if isinstance(expected, dict) and isinstance(observed, dict):
        for key in [*expected, *(k for k in observed if k not in expected)]:
            found = first_difference(expected.get(key), observed.get(key), f"{path}.{key}")
            if found:
                return found
        return None
    if expected == observed and type(expected) is type(observed):
        return None
    return f"{path or '.'}: expected {expected!r}, observed {observed!r}"


def validate_cli(case_id: str, payload: dict[str, object]) -> str | None:
    expected = expected_payload(case_id)
    if expected is None:
        return f"missing validator for {case_id}"
    observed = dict(payload)
    if case_id == "fos-e6n-radix-concurrent-reclamation":
        reads = observed.pop("concurrent_reads", None)
        if not isinstance(reads, int) or isinstance(reads, bool) or reads <= 0:
            return f"no concurrent reads observed: {reads!r}"
    return first_difference(expected, observed)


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
                "expected": {"exit": expected_exit, "payload": expected_payload(case_id)},
                "observed": {"exit": proc.returncode, "payload": payload},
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
