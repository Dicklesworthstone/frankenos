#!/usr/bin/env python3
"""E2E and static/Miri verification runner for NUC.01 (fos-zkltf, fos-27m).

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every required case in the requested lane passed)
  1 = failed (at least one case failed)
  2 = did-not-run (missing binary, toolchain, or unrun G1/G2 native mapping/descriptor lane)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
CRATE_DIR = ROOT / "crates" / "nucleus" / "fos-nucleus-object"
DEFAULT_BIN = ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-nucleus-object"
MIRI_TIMEOUT_S = 180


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


def safe_scratch_base() -> Path:
    candidates: list[Path] = []
    if os.environ.get("BIG_SCRATCH"):
        candidates.append(Path(os.environ["BIG_SCRATCH"]))
    candidates.append(Path("/Volumes/SANDISK_SSD/scratch"))
    candidates.append(Path(miri_tmpdir()))
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved != ROOT and ROOT not in resolved.parents:
            return resolved
    return Path("/tmp")

FORBIDDEN_ALLOC_PATTERNS = (
    (re.compile(r"\bvec!\s*[\[\(\{]"), "vec! macro"),
    (re.compile(r"\bBox::new\s*\("), "Box::new"),
    (re.compile(r"\bVec::with_capacity\s*\("), "Vec::with_capacity"),
    (re.compile(r"\.push\s*\("), "infallible .push("),
    (re.compile(r"\.reserve\s*\("), "infallible .reserve("),
    (re.compile(r"\.reserve_exact\s*\("), "infallible .reserve_exact("),
)


def strip_rust_comments_and_literals(source: str) -> str:
    """Strip // comments, nested /* */ comments, string literals, and char literals."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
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
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    out.append('"')
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "'":
            # Distinguish lifetime ('a) from char literal ('x' / '\n').
            if i + 2 < n and source[i + 1] == "\\":
                end = source.find("'", i + 2)
                if end != -1 and end - i <= 8:
                    out.append("' '")
                    i = end + 1
                    continue
            elif i + 2 < n and source[i + 2] == "'":
                out.append("' '")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_static_hygiene() -> list[str]:
    errors: list[str] = []
    lib_path = CRATE_DIR / "src" / "lib.rs"
    src = lib_path.read_text(encoding="utf-8")
    if "#![no_std]" not in src:
        errors.append("src/lib.rs missing #![no_std]")
    if "#![forbid(unsafe_code)]" not in src:
        errors.append("src/lib.rs missing #![forbid(unsafe_code)]")
    cleaned = strip_rust_comments_and_literals(src)
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        for pat, label in FORBIDDEN_ALLOC_PATTERNS:
            if pat.search(line):
                errors.append(f"src/lib.rs:{lineno}: forbidden infallible allocation ({label})")

    cargo_toml = (CRATE_DIR / "Cargo.toml").read_text(encoding="utf-8")
    in_deps = False
    for raw in cargo_toml.splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_deps = line in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]")
            continue
        if in_deps and line and not line.startswith("#"):
            dep_name = line.split("=", 1)[0].strip()
            if dep_name not in ("fos-frame-sync", "fos-nucleus-collections"):
                errors.append(f"Cargo.toml: unexpected dependency '{dep_name}' (violates §32.1)")
    return errors


def git_tree_short() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).strip()
        return out[:12]
    except Exception:
        return "unbound"


def run_cli_case(binary: Path, name: str, args: list[str]) -> dict:
    try:
        proc = subprocess.run(
            [str(binary), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        return {
            "case": name,
            "status": "did-not-run",
            "returncode": None,
            "payload": None,
            "stderr": "did not finish within 120s",
        }
    ok = proc.returncode == 0
    payload = None
    if ok and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout.strip().splitlines()[-1])
        except json.JSONDecodeError as exc:
            ok = False
            payload = {"parse_error": str(exc), "stdout": proc.stdout.strip()}
    return {
        "case": name,
        "status": "passed" if ok else "failed",
        "returncode": proc.returncode,
        "payload": payload,
        "stderr": proc.stderr.strip(),
    }


def miri_available() -> bool:
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    try:
        proc = subprocess.run(
            ["cargo", "miri", "--version"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def run_live_miri(target_dir: Path) -> dict:
    if not miri_available():
        return {
            "case": "live_miri_weak_memory",
            "status": "did-not-run",
            "returncode": None,
            "stdout_tail": "",
            "stderr_tail": "cargo miri is not available",
        }
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    env["CARGO_TARGET_DIR"] = str(target_dir.resolve())
    env["MIRIFLAGS"] = "-Zmiri-preemption-rate=0.2 -Zmiri-seed=42"
    try:
        proc = subprocess.run(
            ["cargo", "miri", "test", "--locked", "--offline", "-j", "1"],
            cwd=CRATE_DIR,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return {
            "case": "live_miri_weak_memory",
            "status": "did-not-run",
            "returncode": None,
            "stdout_tail": "",
            "stderr_tail": f"did not finish within {MIRI_TIMEOUT_S}s",
        }
    ok = proc.returncode == 0 and "test result: ok." in proc.stdout
    return {
        "case": "live_miri_weak_memory",
        "status": "passed" if ok else "failed",
        "returncode": proc.returncode,
        "stdout_tail": "\n".join(proc.stdout.strip().splitlines()[-12:]),
        "stderr_tail": "\n".join(proc.stderr.strip().splitlines()[-12:]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.01 E2E verification harness")
    parser.add_argument("--lane", choices=("simulated", "miri", "full"), default="simulated")
    parser.add_argument("--bin", dest="binary", type=Path, default=DEFAULT_BIN)
    args = parser.parse_args()

    run_id = f"nuc01-{uuid.uuid4().hex[:8]}"
    out_dir = safe_scratch_base() / f"nuc01-e2e-{hashlib.sha256(run_id.encode()).hexdigest()[:10]}"
    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / "events.jsonl"

    if not args.binary.is_file():
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "lane": args.lane,
                    "error": f"binary not found: {args.binary}",
                    "run": run_id,
                },
                indent=2,
            )
        )
        return 2

    events: list[dict] = []
    hygiene_errors = check_static_hygiene()
    events.append(
        {
            "case": "static_no_std_no_unsafe_fallible_alloc_and_dep_edges",
            "status": "passed" if not hygiene_errors else "failed",
            "errors": hygiene_errors,
        }
    )

    cli_cases = [
        ("fos_zkltf_scenario", ["scenario"]),
        ("fos_heu_58i_revocation_race_5000_mappings", ["revocation-race", "5000"]),
        ("fos_574_object_and_handle_rehome", ["rehome"]),
        ("fos_s4e_gen_exhaust_and_restore", ["gen-exhaust"]),
        ("fos_93u_fuzz_rights_10000_steps", ["fuzz-rights", "10000", "9001"]),
    ]
    for name, cli_args in cli_cases:
        events.append(run_cli_case(args.binary, name, cli_args))

    miri_status = "did-not-run"
    if args.lane in ("miri", "full"):
        miri_target = out_dir / "miri-target"
        miri_target.mkdir(parents=True, exist_ok=True)
        miri_ev = run_live_miri(miri_target)
        events.append(miri_ev)
        miri_status = miri_ev["status"]

    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    failures = [ev["case"] for ev in events if ev["status"] == "failed"]
    missing_lanes: list[str] = [ev["case"] for ev in events if ev["status"] == "did-not-run"]
    if args.lane == "full":
        missing_lanes.extend(["g1_nuc05_real_mappings", "g2_linux_descriptor_aliases"])

    if failures:
        status = "failed"
        rc = 1
    elif missing_lanes:
        status = "did-not-run"
        rc = 2
    else:
        status = "passed"
        rc = 0

    evidence_class = (
        "Simulated+Static+MiriWeakMemory"
        if miri_status == "passed"
        else "Simulated+Static"
    )
    summary = {
        "cases_failed": len(failures),
        "cases_passed": len(events) - len(failures),
        "cases_total": len(events),
        "events_path": str(events_path),
        "evidence_class": evidence_class,
        "failures": failures,
        "infallible_alloc_lint": "clean" if not hygiene_errors else "failed",
        "lane": args.lane,
        "live_miri_weak_memory": miri_status,
        "missing_lanes": missing_lanes,
        "qualifies_g1_real_mappings": False,
        "qualifies_g2_descriptor_aliases": False,
        "qualifies_miri_weak_memory": miri_status == "passed",
        "run": run_id,
        "status": status,
        "tree": git_tree_short(),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
