#!/usr/bin/env python3
"""LAB.11 G0 readiness end-to-end verification harness (`fos-t6oo6`).

Replays the hand-worked 12-unit carve (5), refused over-carve (8), 2-unit spend,
attenuated duplicate handle, cancellation, close, and stale handle probe at BOTH
4 KiB and 16 KiB page sizes against the real `fos-reference::Model` and
`fos-lab::oracle::check` without consulting Nucleus.

Requires 10 free, 2 spent, 0 live child resources, separate tombstone verification,
deterministic byte-for-byte replay across fresh processes, canary redaction, and
structured JSONL event logs.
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
    path = Path(base) / f"lab11-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def run_bin(
    bin_path: Path, args: list[str], canary: str
) -> tuple[int, str, str, dict[str, Any] | None]:
    env = os.environ.copy()
    env["FOS_LAB11_CANARY_TOKEN"] = canary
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
                    "reason": f"Missing fos-oracle-readiness binary at {bin_path}",
                },
                indent=2,
            )
        )
        return 2

    run_id = f"lab11-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_LAB11_{uuid.uuid4().hex[:10]}"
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
        rc, stdout, stderr, payload = run_bin(bin_path, args, canary)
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

    def validate_12_unit(expected_page: int, p: dict[str, Any]) -> str | None:
        if p.get("status") != "passed" or p.get("evidence_class") != "Simulated":
            return f"unexpected status/evidence: {p}"
        if p.get("page_size") != expected_page:
            return f"expected page_size={expected_page}, got {p.get('page_size')}"
        if (
            p.get("root_free") != 10
            or p.get("root_spent") != 2
            or p.get("root_escrow") != 0
            or p.get("child_live_resources") != 0
            or p.get("child_tombstone_verified") is not True
            or p.get("closed_tombstones") != 1
        ):
            return f"terminal accounting/tombstone mismatch: {p}"
        if int(p.get("step_count", 0)) < 15:
            return f"expected full 15-step trace, got {p.get('step_count')}"
        return None

    # 1-2. 4 KiB hand-worked 12-unit trace + deterministic fresh-process replay.
    p1 = exec_case(
        1,
        "fos-t6oo6-12-unit-trace-4k",
        ["lab11-trace", "--page-size", "4096"],
        b"lab11-4096-a",
        0,
        lambda p: validate_12_unit(4096, p),
    )
    exec_case(
        2,
        "fos-t6oo6-12-unit-replay-4k",
        ["lab11-trace", "--page-size", "4096"],
        b"lab11-4096-b",
        0,
        lambda p: (
            validate_12_unit(4096, p)
            or (
                None
                if p1 is not None and p.get("trace_sha256") == p1.get("trace_sha256")
                else f"4 KiB replay trace_sha256 drifted: {p} vs {p1}"
            )
        ),
    )

    # 3-4. 16 KiB hand-worked 12-unit trace + deterministic fresh-process replay.
    p3 = exec_case(
        3,
        "fos-t6oo6-12-unit-trace-16k",
        ["lab11-trace", "--page-size", "16384"],
        b"lab11-16384-a",
        0,
        lambda p: validate_12_unit(16384, p),
    )
    exec_case(
        4,
        "fos-t6oo6-12-unit-replay-16k",
        ["lab11-trace", "--page-size", "16384"],
        b"lab11-16384-b",
        0,
        lambda p: (
            validate_12_unit(16384, p)
            or (
                None
                if p3 is not None and p.get("trace_sha256") == p3.get("trace_sha256")
                else f"16 KiB replay trace_sha256 drifted: {p} vs {p3}"
            )
        ),
    )

    # 5. Unsupported page size fails closed with exit 2 (unavailable).
    exec_case(
        5,
        "fos-t6oo6-invalid-page-size-refused",
        ["lab11-trace", "--page-size", "8192"],
        b"lab11-8192",
        2,
        lambda p: (
            None if p.get("status") == "unavailable" else f"expected unavailable: {p}"
        ),
    )

    # 6. Double-refund seeded defect caught on the 12-unit trace.
    exec_case(
        6,
        "fos-t6oo6-seeded-double-refund-caught",
        ["lab04-row", "fos-1iq", "--page-size", "16384"],
        b"lab11-seeded-double-refund",
        0,
        lambda p: (
            None
            if (p.get("detected") is True and p.get("observed_fault") == "Budget")
            else f"expected Budget fault on seeded double refund: {p}"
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
    parser = argparse.ArgumentParser(description="LAB.11 G0 E2E harness (fos-t6oo6).")
    parser.add_argument(
        "--bin",
        type=Path,
        default=ROOT
        / "crates"
        / "lab"
        / "fos-oracle-readiness"
        / "target"
        / "debug"
        / "fos-oracle-readiness",
        help="Path to compiled fos-oracle-readiness binary",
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
