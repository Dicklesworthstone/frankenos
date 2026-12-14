#!/usr/bin/env python3
"""LAB.03 G0 integrated end-to-end verification harness (`fos-beg` / `fos-e26jf`).

Joins `fos-8x4` (virtual clock, simultaneous expiry, delayed IRQ, and deterministic
entropy-tape exhaustion without host randomness) and `fos-f7f` (device fault-class
table on both sides of completion + boot missing-completion fault-plan replay).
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
    path = Path(base) / f"lab03-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def run_simdev(
    bin_path: Path, args: list[str], canary: str
) -> tuple[int, str, str, dict[str, Any] | None]:
    env = os.environ.copy()
    env["FOS_LAB03_CANARY_TOKEN"] = canary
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
                    "reason": f"Missing fos-simdev binary at {bin_path}",
                },
                indent=2,
            )
        )
        return 2

    run_id = f"lab03-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_LAB03_{uuid.uuid4().hex[:10]}"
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
        rc, stdout, stderr, payload = run_simdev(bin_path, args, canary)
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

    # 1. Clean boot fixture passes with simultaneous timers firing in canonical order (id 1 then id 2).
    p1 = exec_case(
        1,
        "boot-clean-simultaneous-timers-and-entropy",
        ["boot-clean"],
        b"boot-clean-1",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and p.get("evidence_class") == "Simulated"
                and p.get("missing_completions") == []
                and "t=10:timer:fire:id=1:vec=0x21" in p.get("events", [])
                and "t=10:timer:fire:id=2:vec=0x22" in p.get("events", [])
                and p["events"].index("t=10:timer:fire:id=1:vec=0x21")
                < p["events"].index("t=10:timer:fire:id=2:vec=0x22")
            )
            else f"unexpected clean boot report: {p}"
        ),
    )

    # 2. Fault-class response table covers both pre-completion and post-completion faults.
    exec_case(
        2,
        "fos-f7f-fault-class-table-both-sides",
        ["fault-table"],
        b"fault-table",
        0,
        lambda p: (
            None
            if (
                p.get("row_count") == 10
                and int(p.get("pre_completion", 0)) >= 4
                and int(p.get("post_completion", 0)) >= 4
            )
            else f"incomplete fault table: {p}"
        ),
    )

    # 3-4. fos-8x4: exhaust entropy tape during scheduled IRQ -> reproducible refusal across two fresh runs!
    p3 = exec_case(
        3,
        "fos-8x4-entropy-exhaust-run-a",
        ["entropy-exhaust"],
        b"entropy-exhaust-a",
        1,
        lambda p: (
            None
            if (
                p.get("status") == "faulted"
                and str(p.get("earliest_fault", "")).startswith("EntropyExhausted:")
            )
            else f"expected EntropyExhausted refusal: {p}"
        ),
    )
    exec_case(
        4,
        "fos-8x4-entropy-exhaust-reproducible-b",
        ["entropy-exhaust"],
        b"entropy-exhaust-b",
        1,
        lambda p: (
            None
            if (
                p3 is not None
                and p.get("trace_sha256") == p3.get("trace_sha256")
                and p.get("earliest_fault") == p3.get("earliest_fault")
            )
            else f"entropy exhaustion trace drifted (host randomness leaked?): {p} vs {p3}"
        ),
    )

    # 5-6. fos-f7f: drop scheduled boot response, save fault plan, replay in fresh process -> identical trace!
    saved_plan = scratch / "boot_drop_fault_plan.txt"
    p5 = exec_case(
        5,
        "fos-f7f-drop-boot-response-save-plan",
        ["drop-boot-response", "--save-plan", str(saved_plan)],
        b"drop-boot-response",
        1,
        lambda p: (
            None
            if (
                p.get("status") == "faulted"
                and p.get("missing_completions") == [1]
                and saved_plan.is_file()
                and str(p.get("earliest_fault", "")).startswith("MissingCompletion:")
            )
            else f"expected MissingCompletion + saved plan: {p}"
        ),
    )
    exec_case(
        6,
        "fos-f7f-replay-saved-fault-plan",
        ["replay-fault-plan", str(saved_plan)],
        saved_plan.read_bytes() if saved_plan.is_file() else b"",
        1,
        lambda p: (
            None
            if (
                p5 is not None
                and p.get("trace_sha256") == p5.get("trace_sha256")
                and p.get("plan_sha256") == p5.get("plan_sha256")
                and p.get("missing_completions") == [1]
            )
            else f"replayed fault plan diverged: {p} vs {p5}"
        ),
    )

    # 7-8. fos-f7f: post-completion TornWrite fault plan save + replay -> IntegrityMismatch!
    saved_post = scratch / "post_completion_fault_plan.txt"
    p7 = exec_case(
        7,
        "fos-f7f-post-completion-torn-write-save-plan",
        ["post-completion-fault", "--save-plan", str(saved_post)],
        b"post-completion-torn-write",
        1,
        lambda p: (
            None
            if (
                p.get("status") == "faulted"
                and p.get("missing_completions") == []
                and saved_post.is_file()
                and str(p.get("earliest_fault", "")).startswith("IntegrityMismatch:")
            )
            else f"expected IntegrityMismatch + saved post-completion plan: {p}"
        ),
    )
    exec_case(
        8,
        "fos-f7f-replay-post-completion-fault-plan",
        ["replay-fault-plan", str(saved_post)],
        saved_post.read_bytes() if saved_post.is_file() else b"",
        1,
        lambda p: (
            None
            if (
                p7 is not None
                and p.get("trace_sha256") == p7.get("trace_sha256")
                and p.get("plan_sha256") == p7.get("plan_sha256")
                and str(p.get("earliest_fault", "")).startswith("IntegrityMismatch:")
            )
            else f"replayed post-completion fault plan diverged: {p} vs {p7}"
        ),
    )

    # 9. Missing fault plan returns exit 2 (three-state unavailable contract).
    missing_plan = scratch / "does-not-exist.txt"
    exec_case(
        9,
        "missing-fault-plan-unavailable-exit-2",
        ["replay-fault-plan", str(missing_plan)],
        b"missing-plan",
        2,
        lambda p: (
            None if p.get("status") == "unavailable" else f"expected unavailable: {p}"
        ),
    )

    # 10. Clean-fixture repeat verifying bit-for-bit identical trace_sha256.
    exec_case(
        10,
        "clean-fixture-repeat-boot-clean",
        ["boot-clean"],
        b"boot-clean-repeat",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and p1 is not None
                and p.get("trace_sha256") == p1.get("trace_sha256")
            )
            else f"clean repeat drifted: {p} vs {p1}"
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
    parser = argparse.ArgumentParser(description="LAB.03 G0 E2E harness (fos-beg).")
    parser.add_argument(
        "--bin",
        type=Path,
        default=ROOT / "crates" / "lab" / "fos-simdev" / "target" / "debug" / "fos-simdev",
        help="Path to compiled fos-simdev binary",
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
