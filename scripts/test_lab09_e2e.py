#!/usr/bin/env python3
"""LAB.09 G0 readiness end-to-end verification harness (`fos-6f8` / `fos-4xmfd`).

Exercises `fos-fuzz` across:
- Frozen G0 corpus replay covering both `boot_info` (4 KiB + 16 KiB) and `handle_ops`
- Coverage accounting with explicit non-zero denominators + `UnfuzzedTarget` rejection
- `fos-4rf`: overflowing loader extent (`ExtentOverflow`) and stale handle generation
  (`StaleHandleGeneration`) routed independently to their distinct parsers
- `fos-2ii`: padded parser defects minimized while preserving exact classification
  and independent replay digest, then replayed in a fresh process
- Determinism verification across two identical seeded fuzz campaigns
- Clean-fixture repeat, canary redaction, and structured JSONL event logging.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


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
    path = Path(base) / f"lab09-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def run_fuzz(
    bin_path: Path, args: list[str], canary: str
) -> tuple[int, str, str, dict[str, Any] | None]:
    env = os.environ.copy()
    env["FOS_LAB09_CANARY_TOKEN"] = canary
    proc = subprocess.run(
        [str(bin_path), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=30,
    )
    parsed: dict[str, Any] | None = None
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        parsed = None
    return proc.returncode, proc.stdout, proc.stderr, parsed


def run_suite(bin_path: Path, events_path: Path | None) -> int:
    if not bin_path.is_file():
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "reason": f"Missing fos-fuzz binary at {bin_path}",
                },
                indent=2,
            )
        )
        return 2

    run_id = f"lab09-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_LAB09_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    failures: list[str] = []

    def exec_case(
        step: int,
        case_id: str,
        args: list[str],
        fixture_bytes: bytes,
        expected_exit: int,
        validator: Any,
    ) -> dict[str, Any] | None:
        t0 = time.monotonic()
        rc, stdout, stderr, payload = run_fuzz(bin_path, args, canary)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = (canary in stdout) or (canary in stderr)
        divergence: str | None = None
        if rc != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {rc} (stdout={stdout[:200]!r})"
        elif payload is None:
            divergence = f"non-JSON stdout: {stdout[:200]!r}"
        else:
            divergence = validator(payload)

        events.append(
            {
                "run": run_id,
                "step": step,
                "case": case_id,
                "tree": tree,
                "fixture": sha256_bytes(fixture_bytes)[:16],
                "expected": {"exit": expected_exit},
                "observed": {
                    "exit": rc,
                    "status": payload.get("status") if isinstance(payload, dict) else None,
                },
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": " ".join([str(bin_path), *args]),
            }
        )
        if divergence is not None or leaked:
            failures.append(f"{case_id}: {divergence or 'canary leaked'}")
        return payload

    # 1. Clean frozen G0 corpus replay covering both targets with non-zero denominators.
    p1 = exec_case(
        1,
        "corpus-replay-both-targets",
        ["corpus-replay"],
        b"frozen-g0-corpus",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and p.get("evidence_class") == "Simulated"
                and p.get("cases_run") == 5
                and p.get("expected_failures") == 2
                and p.get("coverage", {}).get("targets_covered") == 2
                and p.get("coverage", {}).get("unfuzzed_targets") == []
            )
            else f"unexpected corpus-replay report: {p}"
        ),
    )

    # 2. Negative control: omitting a target from corpus fails coverage gate (never clean when unfuzzed).
    exec_case(
        2,
        "unfuzzed-target-rejected",
        ["corpus-replay", "--omit-target", "handle_ops"],
        b"omit-handle-ops",
        1,
        lambda p: (
            None
            if (
                p.get("status") == "failed"
                and p.get("coverage", {}).get("unfuzzed_targets") == ["handle_ops"]
            )
            else f"expected handle_ops reported unfuzzed: {p}"
        ),
    )

    # 3. Emit deterministic binary seed fixtures into isolated scratch dir.
    fix_dir = scratch / "fixtures"
    exec_case(
        3,
        "emit-deterministic-seed-fixtures",
        ["emit-fixtures", "--out", str(fix_dir)],
        b"emit-fixtures",
        0,
        lambda p: None if p.get("written") == 4 else f"expected 4 fixture files: {p}",
    )

    boot_ovf = fix_dir / "boot_overflow.bin"
    handle_stale = fix_dir / "handle_stale_gen.bin"
    boot_padded = fix_dir / "boot_overflow_padded.bin"
    handle_padded = fix_dir / "handle_stale_gen_padded.bin"

    # 4. fos-4rf: overflowing loader extent routes to boot_info parser and fails ExtentOverflow.
    p4 = exec_case(
        4,
        "fos-4rf-route-overflowing-loader-extent",
        ["route-seed", str(boot_ovf)],
        boot_ovf.read_bytes(),
        1,
        lambda p: (
            None
            if (p.get("target") == "boot_info" and p.get("error_code") == "ExtentOverflow")
            else f"expected boot_info/ExtentOverflow: {p}"
        ),
    )

    # 5. fos-4rf: stale handle generation routes to handle_ops parser and fails StaleHandleGeneration.
    p5 = exec_case(
        5,
        "fos-4rf-route-stale-handle-generation",
        ["route-seed", str(handle_stale)],
        handle_stale.read_bytes(),
        1,
        lambda p: (
            None
            if (
                p.get("target") == "handle_ops"
                and p.get("error_code") == "StaleHandleGeneration"
            )
            else f"expected handle_ops/StaleHandleGeneration: {p}"
        ),
    )

    # 6. fos-2ii: minimize padded overflowing loader extent -> smaller, same classification & replay digest!
    min_boot_path = scratch / "boot_minimized.bin"
    p6 = exec_case(
        6,
        "fos-2ii-minimize-padded-boot-overflow",
        ["minimize", str(boot_padded), "--out", str(min_boot_path)],
        boot_padded.read_bytes(),
        0,
        lambda p: (
            None
            if (
                p.get("target") == "boot_info"
                and p.get("error_code") == "ExtentOverflow"
                and int(p.get("minimized_len", 999999)) < int(p.get("original_len", 0))
                and p4 is not None
                and p.get("replay_digest") == p4.get("replay_digest")
            )
            else f"boot minimization failed or digest drifted: {p} vs {p4}"
        ),
    )

    # 7. fos-2ii: replay minimized boot crashpack in fresh process -> identical failure & digest.
    exec_case(
        7,
        "fos-2ii-replay-minimized-boot-overflow",
        ["route-seed", str(min_boot_path)],
        min_boot_path.read_bytes() if min_boot_path.is_file() else b"",
        1,
        lambda p: (
            None
            if (
                p.get("target") == "boot_info"
                and p.get("error_code") == "ExtentOverflow"
                and p6 is not None
                and p.get("replay_digest") == p6.get("replay_digest")
            )
            else f"minimized boot replay drifted: {p} vs {p6}"
        ),
    )

    # 8. fos-2ii: minimize padded stale handle generation -> smaller, same classification & replay digest!
    min_handle_path = scratch / "handle_minimized.bin"
    p8 = exec_case(
        8,
        "fos-2ii-minimize-padded-stale-generation",
        ["minimize", str(handle_padded), "--out", str(min_handle_path)],
        handle_padded.read_bytes(),
        0,
        lambda p: (
            None
            if (
                p.get("target") == "handle_ops"
                and p.get("error_code") == "StaleHandleGeneration"
                and int(p.get("minimized_len", 999999)) < int(p.get("original_len", 0))
                and p5 is not None
                and p.get("replay_digest") == p5.get("replay_digest")
            )
            else f"handle minimization failed or digest drifted: {p} vs {p5}"
        ),
    )

    # 9. fos-2ii: replay minimized handle crashpack in fresh process -> identical failure & digest.
    exec_case(
        9,
        "fos-2ii-replay-minimized-stale-generation",
        ["route-seed", str(min_handle_path)],
        min_handle_path.read_bytes() if min_handle_path.is_file() else b"",
        1,
        lambda p: (
            None
            if (
                p.get("target") == "handle_ops"
                and p.get("error_code") == "StaleHandleGeneration"
                and p8 is not None
                and p.get("replay_digest") == p8.get("replay_digest")
            )
            else f"minimized handle replay drifted: {p} vs {p8}"
        ),
    )

    # 10-11. Seeded fuzz campaign determinism: identical seed -> bit-for-bit identical campaign_digest!
    p10 = exec_case(
        10,
        "seeded-fuzz-campaign-run-a",
        ["fuzz-campaign", "--seed", "133742", "--iterations", "128"],
        b"seed-133742-a",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and p.get("boot_info", {}).get("inputs", 0) >= 130
                and p.get("handle_ops", {}).get("inputs", 0) >= 129
            )
            else f"unexpected fuzz campaign A: {p}"
        ),
    )
    exec_case(
        11,
        "seeded-fuzz-campaign-determinism-b",
        ["fuzz-campaign", "--seed", "133742", "--iterations", "128"],
        b"seed-133742-b",
        0,
        lambda p: (
            None
            if (
                p10 is not None
                and p.get("campaign_digest") == p10.get("campaign_digest")
                and p.get("boot_info") == p10.get("boot_info")
                and p.get("handle_ops") == p10.get("handle_ops")
            )
            else f"non-deterministic fuzz campaign: {p} vs {p10}"
        ),
    )

    # 12. Clean-fixture repeat of corpus-replay verifying identical trace_sha256.
    exec_case(
        12,
        "clean-fixture-repeat-corpus-replay",
        ["corpus-replay"],
        b"frozen-g0-corpus-repeat",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and p1 is not None
                and p.get("trace_sha256") == p1.get("trace_sha256")
            )
            else f"repeat corpus trace_sha256 drifted: {p} vs {p1}"
        ),
    )

    out_events = events_path or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    summary = {
        "run": run_id,
        "tree": tree,
        "status": "passed" if not failures else "failed",
        "cases_total": len(events),
        "cases_passed": len(events) - len(failures),
        "cases_failed": len(failures),
        "events_path": str(out_events),
        "failures": failures,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.09 G0 E2E harness (fos-6f8).")
    parser.add_argument(
        "--bin",
        type=Path,
        default=ROOT / "crates" / "lab" / "fos-fuzz" / "target" / "debug" / "fos-fuzz",
        help="Path to compiled fos-fuzz binary",
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=None,
        help="Optional JSONL events output path",
    )
    args = parser.parse_args(argv)
    return run_suite(args.bin, args.events)


if __name__ == "__main__":
    sys.exit(main())
