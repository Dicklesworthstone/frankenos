#!/usr/bin/env python3
"""LAB.04 G0 readiness end-to-end verification harness (`fos-wse` / `fos-3iml4`).

Joins every required LAB.04 G0 unit row against the real `fos-reference::Model`
and `fos-lab::oracle::check` across BOTH 4 KiB and 16 KiB page sizes:
  - `fos-vfw`: live resource census & foreign reference survival + omitted retained
    mapping identifying missing owner (region 2)
  - `fos-1iq`: 12-unit carve (5), refused over-carve (8), spend (2), cancel ->
    10 free & 2 spent + immediate detection of a seeded second refund
  - `fos-lt0`: attenuated transferred handle after slot reuse catching BOTH revived
    rights (`Rights`) and acceptance of obsolete generation (`Authority`)
  - `fos-ofj`: quiescence & obligation linearity catching retained obligation past
    `Closed`, duplicate settlement (`Settlement`), and active guest (`Quiescence`).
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
    path = Path(base) / f"lab04-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def run_bin(
    bin_path: Path, args: list[str], canary: str
) -> tuple[int, str, str, dict[str, Any] | None]:
    env = os.environ.copy()
    env["FOS_LAB04_CANARY_TOKEN"] = canary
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

    run_id = f"lab04-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_LAB04_{uuid.uuid4().hex[:10]}"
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

    # 1. fos-vfw positive control: foreign reference survives sender entry release while home stays open.
    exec_case(
        1,
        "fos-vfw-foreign-reference-survival",
        ["lab04-row", "fos-vfw-pos", "--page-size", "4096"],
        b"fos-vfw-pos",
        0,
        lambda p: None if p.get("status") == "passed" else f"unexpected status: {p}",
    )

    # 2-3. fos-vfw negative control at 4 KiB and 16 KiB: omitted retained mapping -> missing owner region 2.
    step_no = 2
    for ps in (4096, 16384):
        exec_case(
            step_no,
            f"fos-vfw-omitted-retained-mapping-{ps}",
            ["lab04-row", "fos-vfw", "--page-size", str(ps)],
            f"fos-vfw-{ps}".encode(),
            0,
            lambda p, expected_ps=ps: (
                None
                if (
                    p.get("detected") is True
                    and p.get("page_size") == expected_ps
                    and p.get("missing_owner") == 2
                    and p.get("observed_fault") == "Budget"
                )
                else f"fos-vfw omitted mapping mismatch: {p}"
            ),
        )
        step_no += 1

    # 4-5. fos-1iq at 4 KiB and 16 KiB: 12-unit hand-worked trace -> 10 free, 2 spent, tombstone verified.
    p_trace_4k = None
    for ps in (4096, 16384):
        res = exec_case(
            step_no,
            f"fos-1iq-hand-worked-12-unit-{ps}",
            ["lab11-trace", "--page-size", str(ps)],
            f"fos-1iq-trace-{ps}".encode(),
            0,
            lambda p, expected_ps=ps: (
                None
                if (
                    p.get("status") == "passed"
                    and p.get("page_size") == expected_ps
                    and p.get("root_free") == 10
                    and p.get("root_spent") == 2
                    and p.get("child_live_resources") == 0
                    and p.get("child_tombstone_verified") is True
                )
                else f"fos-1iq trace mismatch: {p}"
            ),
        )
        if ps == 4096:
            p_trace_4k = res
        step_no += 1

    # 6-7. fos-1iq negative control at 4 KiB and 16 KiB: double refund immediately fails checker.
    for ps in (4096, 16384):
        exec_case(
            step_no,
            f"fos-1iq-double-refund-{ps}",
            ["lab04-row", "fos-1iq", "--page-size", str(ps)],
            f"fos-1iq-double-{ps}".encode(),
            0,
            lambda p, expected_ps=ps: (
                None
                if (
                    p.get("detected") is True
                    and p.get("page_size") == expected_ps
                    and p.get("observed_fault") == "Budget"
                )
                else f"fos-1iq double refund mismatch: {p}"
            ),
        )
        step_no += 1

    # 8-9. fos-lt0 negative controls at 4 KiB and 16 KiB: revived rights AND obsolete generation caught.
    for ps in (4096, 16384):
        exec_case(
            step_no,
            f"fos-lt0-revived-rights-and-obsolete-gen-{ps}",
            ["lab04-row", "fos-lt0", "--page-size", str(ps)],
            f"fos-lt0-{ps}".encode(),
            0,
            lambda p: (
                None
                if (
                    p.get("status") == "passed"
                    and len(p.get("controls", [])) == 2
                    and all(c.get("detected") is True for c in p.get("controls", []))
                    and {c.get("observed_fault") for c in p.get("controls", [])}
                    == {"Rights", "Authority"}
                )
                else f"fos-lt0 control mismatch: {p}"
            ),
        )
        step_no += 1

    # 10-11. fos-ofj negative controls at 4 KiB and 16 KiB: retained obligation past Closed,
    #        duplicate settlement, and active guest at finalize all caught.
    for ps in (4096, 16384):
        exec_case(
            step_no,
            f"fos-ofj-quiescence-and-obligation-linearity-{ps}",
            ["lab04-row", "fos-ofj", "--page-size", str(ps)],
            f"fos-ofj-{ps}".encode(),
            0,
            lambda p: (
                None
                if (
                    p.get("status") == "passed"
                    and len(p.get("controls", [])) == 3
                    and all(c.get("detected") is True for c in p.get("controls", []))
                    and any(c.get("observed_fault") == "Settlement" for c in p.get("controls", []))
                    and any(c.get("observed_fault") == "Quiescence" for c in p.get("controls", []))
                )
                else f"fos-ofj control mismatch: {p}"
            ),
        )
        step_no += 1

    # 12. Clean-fixture deterministic repeat check.
    exec_case(
        step_no,
        "clean-fixture-repeat-12-unit-4k",
        ["lab11-trace", "--page-size", "4096"],
        b"fos-lab04-repeat",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and p_trace_4k is not None
                and p.get("trace_sha256") == p_trace_4k.get("trace_sha256")
            )
            else f"clean repeat drifted: {p} vs {p_trace_4k}"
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
    parser = argparse.ArgumentParser(description="LAB.04 G0 E2E harness (fos-wse / fos-3iml4).")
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
