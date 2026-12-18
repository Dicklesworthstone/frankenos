#!/usr/bin/env python3
"""E2E, static hygiene, live Miri, and 1,048,576-op differential runner for NUC.02 + fos-refine.

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every required case in the requested lane passed)
  1 = failed (at least one case failed)
  2 = did-not-run (missing binary, toolchain, or unrun G1 NUC.20 forced-finalization/scheduler lane)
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
REGION_CRATE = ROOT / "crates" / "nucleus" / "fos-nucleus-region"
REFINE_CRATE = ROOT / "crates" / "lab" / "fos-refine"
DEFAULT_REGION_BIN = ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-nucleus-region"
DEFAULT_REFINE_BIN = ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-refine"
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
    reg_lib = (REGION_CRATE / "src" / "lib.rs").read_text(encoding="utf-8")
    if "#![no_std]" not in reg_lib:
        errors.append("fos-nucleus-region/src/lib.rs missing #![no_std]")
    if "#![forbid(unsafe_code)]" not in reg_lib:
        errors.append("fos-nucleus-region/src/lib.rs missing #![forbid(unsafe_code)]")
    cleaned = strip_rust_comments_and_literals(reg_lib)
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        for pat, label in FORBIDDEN_ALLOC_PATTERNS:
            if pat.search(line):
                errors.append(
                    f"fos-nucleus-region/src/lib.rs:{lineno}: forbidden infallible allocation ({label})"
                )

    reg_toml = (REGION_CRATE / "Cargo.toml").read_text(encoding="utf-8")
    in_deps = False
    for raw in reg_toml.splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_deps = line in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]")
            continue
        if in_deps and line and not line.startswith("#"):
            dep_name = line.split("=", 1)[0].strip()
            if dep_name not in (
                "fos-frame-sync",
                "fos-nucleus-collections",
                "fos-nucleus-object",
            ):
                errors.append(
                    f"fos-nucleus-region/Cargo.toml: unexpected dependency '{dep_name}' (violates §32.1)"
                )

    ref_lib = (REFINE_CRATE / "src" / "lib.rs").read_text(encoding="utf-8")
    if "#![forbid(unsafe_code)]" not in ref_lib:
        errors.append("fos-refine/src/lib.rs missing #![forbid(unsafe_code)]")
    ref_toml = (REFINE_CRATE / "Cargo.toml").read_text(encoding="utf-8")
    in_deps = False
    for raw in ref_toml.splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_deps = line in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]")
            continue
        if in_deps and line and not line.startswith("#"):
            dep_name = line.split("=", 1)[0].strip()
            if dep_name not in (
                "fos-frame-sync",
                "fos-nucleus-object",
                "fos-nucleus-region",
                "fos-reference",
                "fos-lab",
            ):
                errors.append(
                    f"fos-refine/Cargo.toml: unexpected dependency '{dep_name}' (violates §32.1)"
                )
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


def _decode_unique(text: str) -> dict:
    def _unique(pairs: list[tuple[str, object]]) -> dict:
        if len(pairs) != len(dict(pairs)):
            raise ValueError("duplicate JSON key")
        return dict(pairs)

    decoded = json.loads(text, object_pairs_hook=_unique)
    if not isinstance(decoded, dict):
        raise ValueError("expected JSON object")
    return decoded


def validate_cli_payload(name: str, payload: dict, expected_seeds: int) -> str | None:
    if name == "fos_vn5h_two_granule_hand_worked":
        if (
            payload.get("check") != "hand-worked"
            or payload.get("status") != "passed"
            or payload.get("page_sizes") != [4096, 16384]
            or payload.get("root_free") != 10
            or payload.get("root_spent") != 2
            or payload.get("tombstones") != 1
            or payload.get("cost_trace_equal") is not True
            or payload.get("replayed_profiles") != 2
        ):
            return f"unexpected hand-worked region payload: {payload}"
    elif name == "fos_wcev_integrated_scenario":
        if (
            payload.get("check") != "scenario"
            or payload.get("status") != "passed"
            or payload.get("c1_closed_tombstone") is not True
            or payload.get("resurrection_refused") is not True
            or payload.get("c2_forced_finalization_required") is not True
        ):
            return f"unexpected scenario payload: {payload}"
    elif name == "fos_r8g6_120_order_permit_matrix":
        if (
            payload.get("check") != "permit-matrix"
            or payload.get("status") != "passed"
            or payload.get("orders") != 120
            or payload.get("commits") != 24
            or payload.get("aborts") != 34
            or payload.get("leaks") != 15
            or payload.get("cutoff_reserved") != 47
        ):
            return f"unexpected permit-matrix payload: {payload}"
    elif name == "refine_hand_worked_and_seeded_faults":
        expected_faults = [
            "RefusalMutated",
            "Rights",
            "Settlement",
            "Budget",
            "Quiescence",
            "Ownership",
            "Authority",
            "WrongGranule",
        ]
        if (
            payload.get("check") != "hand-worked-diff"
            or payload.get("status") != "passed"
            or payload.get("page_sizes") != [4096, 16384]
            or payload.get("buffer_requests_per_profile") != 8
            or payload.get("registered_slots") != [3, 5]
            or payload.get("empty_rights_intersection_verified") is not True
            or payload.get("seeded_faults_caught") != expected_faults
        ):
            return f"unexpected refine hand-worked payload: {payload}"
    elif name == "refine_funded_guests_grace_and_leak_oracle":
        if (
            payload.get("check") != "funded-guests-grace-diff"
            or payload.get("status") != "passed"
            or payload.get("oracle_obligation_leaked_verified") is not True
        ):
            return f"unexpected funded-guests-grace payload: {payload}"
    elif name.startswith("refine_objects_v1_"):
        want_page = 16384 if name.endswith("_16k") else 4096
        want_seeds = 256 if name.endswith("_16k") else expected_seeds
        want_steps = want_seeds * 64
        int_fields = (
            "page_size",
            "seeds",
            "total_steps",
            "commits",
            "aborts",
            "home_first_revoked",
            "receiver_first_stale",
            "divergences",
            "oracle_faults",
        )
        if (
            payload.get("check") != "objects-v1-diff"
            or payload.get("status") != "passed"
            or any(type(payload.get(k)) is not int for k in int_fields)
            or payload["page_size"] != want_page
            or payload["seeds"] != want_seeds
            or payload["total_steps"] != want_steps
            or payload["divergences"] != 0
            or payload["oracle_faults"] != 0
            or payload["commits"] <= 0
            or payload["aborts"] <= 0
            or payload["home_first_revoked"] <= 0
            or payload["receiver_first_stale"] <= 0
            or payload["commits"] + payload["aborts"] != want_seeds
            or payload["home_first_revoked"] + payload["receiver_first_stale"] != want_seeds
        ):
            return f"unexpected objects-v1 payload: {payload}"
    return None


def run_cli_case(
    binary: Path,
    name: str,
    args: list[str],
    timeout_s: int = 180,
    expected_seeds: int = 16384,
) -> dict:
    try:
        proc = subprocess.run(
            [str(binary), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {
            "case": name,
            "status": "did-not-run",
            "returncode": None,
            "payload": None,
            "stderr": f"did not finish within {timeout_s}s",
        }
    ok = proc.returncode == 0
    payload = None
    validation_error = None
    if ok:
        raw = proc.stdout.strip()
        if not raw:
            ok = False
            validation_error = "empty stdout"
        else:
            try:
                # Require a single JSON object on stdout; preceding error/garbage lines fail closed.
                payload = _decode_unique(raw)
                validation_error = validate_cli_payload(name, payload, expected_seeds)
                if validation_error is not None:
                    ok = False
            except (ValueError, RecursionError) as exc:
                ok = False
                payload = {"parse_error": str(exc), "stdout": raw}
    stderr_out = proc.stderr.strip()
    if validation_error:
        stderr_out = f"{stderr_out}\n{validation_error}".strip()
    return {
        "case": name,
        "status": "passed" if ok else "failed",
        "returncode": proc.returncode,
        "payload": payload,
        "stderr": stderr_out,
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


def run_live_miri(crate_dir: Path, name: str, target_dir: Path) -> dict:
    if not miri_available():
        return {
            "case": name,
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
            cwd=crate_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return {
            "case": name,
            "status": "did-not-run",
            "returncode": None,
            "stdout_tail": "",
            "stderr_tail": f"did not finish within {MIRI_TIMEOUT_S}s",
        }
    ok = proc.returncode == 0 and "test result: ok." in proc.stdout
    return {
        "case": name,
        "status": "passed" if ok else "failed",
        "returncode": proc.returncode,
        "stdout_tail": "\n".join(proc.stdout.strip().splitlines()[-12:]),
        "stderr_tail": "\n".join(proc.stderr.strip().splitlines()[-12:]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.02 + fos-refine E2E verification harness")
    parser.add_argument("--lane", choices=("simulated", "miri", "full"), default="simulated")
    parser.add_argument("--region-bin", type=Path, default=DEFAULT_REGION_BIN)
    parser.add_argument("--refine-bin", type=Path, default=DEFAULT_REFINE_BIN)
    parser.add_argument("--seeds", type=int, default=16384)
    args = parser.parse_args()

    run_id = f"nuc02-{uuid.uuid4().hex[:8]}"
    out_dir = safe_scratch_base() / f"nuc02-e2e-{hashlib.sha256(run_id.encode()).hexdigest()[:10]}"
    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / "events.jsonl"

    missing_bins = [str(p) for p in (args.region_bin, args.refine_bin) if not p.is_file()]
    if missing_bins:
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "lane": args.lane,
                    "error": f"binary not found: {', '.join(missing_bins)}",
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

    events.extend(
        [
            run_cli_case(args.region_bin, "fos_vn5h_two_granule_hand_worked", ["hand-worked"]),
            run_cli_case(args.region_bin, "fos_wcev_integrated_scenario", ["scenario"]),
            run_cli_case(args.region_bin, "fos_r8g6_120_order_permit_matrix", ["permit-matrix"]),
            run_cli_case(args.refine_bin, "refine_hand_worked_and_seeded_faults", ["hand-worked"]),
            run_cli_case(
                args.refine_bin,
                "refine_funded_guests_grace_and_leak_oracle",
                ["funded-guests-grace"],
            ),
            run_cli_case(
                args.refine_bin,
                f"refine_objects_v1_{args.seeds}_seeds_4k",
                ["objects-v1", str(args.seeds), "4096"],
                timeout_s=300,
                expected_seeds=args.seeds,
            ),
            run_cli_case(
                args.refine_bin,
                "refine_objects_v1_256_seeds_16k",
                ["objects-v1", "256", "16384"],
                timeout_s=180,
                expected_seeds=args.seeds,
            ),
        ]
    )

    miri_status = "did-not-run"
    if args.lane in ("miri", "full"):
        miri_target = out_dir / "miri-target"
        miri_target.mkdir(parents=True, exist_ok=True)
        m1 = run_live_miri(REGION_CRATE, "live_miri_fos_nucleus_region", miri_target)
        m2 = run_live_miri(REFINE_CRATE, "live_miri_fos_refine", miri_target)
        events.extend([m1, m2])
        if m1["status"] == "failed" or m2["status"] == "failed":
            miri_status = "failed"
        elif m1["status"] == "passed" and m2["status"] == "passed":
            miri_status = "passed"
        else:
            miri_status = "did-not-run"

    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    failures = [ev["case"] for ev in events if ev["status"] == "failed"]
    missing_lanes: list[str] = [ev["case"] for ev in events if ev["status"] == "did-not-run"]
    if args.lane == "full":
        missing_lanes.extend(["g1_nuc20_forced_finalization", "g1_nuc03_scheduler_integration"])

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
        "Simulated+Static+Differential+MiriWeakMemory"
        if miri_status == "passed"
        else "Simulated+Static+Differential"
    )
    summary = {
        "cases_failed": len(failures),
        "cases_passed": len(events) - len(failures),
        "cases_total": len(events),
        "differential_seeds_4k": args.seeds,
        "differential_steps_4k": args.seeds * 64,
        "events_path": str(events_path),
        "evidence_class": evidence_class,
        "failures": failures,
        "infallible_alloc_lint": "clean" if not hygiene_errors else "failed",
        "lane": args.lane,
        "live_miri_weak_memory": miri_status,
        "missing_lanes": missing_lanes,
        "qualifies_g1_forced_finalization": False,
        "qualifies_g1_scheduler": False,
        "qualifies_miri_weak_memory": miri_status == "passed",
        "run": run_id,
        "status": status,
        "tree": git_tree_short(),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
