#!/usr/bin/env python3
"""SEC.08 G2 (`fos-tlkc3`: `fos-nffg`, `fos-6165`, `fos-84jd`) Identity & Authentication E2E harness.

Covers:
  - `fos-nffg`: authoritative Witness-backed revocation overriding stale Atlas cache,
    strict key-role separation, remote password refusal, transitive delegator revocation,
    and mandatory epistemic tagging on declared model identities (+ untagged negative controls).
  - `fos-6165`: revoked delegated key before session binding refused, remote console-recovery
    key refused vs local-console recovery admitted strictly at current `auth_epoch`, single-use
    first-authority enrollment replay refusal, login self-approval refusal, and `FOS-INV-19`
    attribution-completeness oracle (+ incomplete negative control).
  - `fos-84jd`: independent disk Witness verification, cold-restart Witness replay preserving
    revocations/epoch/enrollment lock, fail-closed `AuthorityUnavailable` control, clean-fixture
    two-attempt deterministic replay, canary redaction, and planned-vs-seen reconciliation.

Prerequisites:
  - Python 3.11+
  - Compiled `hosted-plane` binary (`--bin PATH`), or `--unit` for reconciliation self-tests

Setup:
  cargo build --manifest-path crates/services/hosted-plane/Cargo.toml --locked --offline

Invocation:
  python3 -IB scripts/test_sec08_e2e.py --bin <path-to-hosted-plane> [--events-out PATH]
  python3 -IB scripts/test_sec08_e2e.py --unit

Teardown:
  Each attempt runs in a fresh `TemporaryDirectory` cleaned automatically on exit; ephemeral
  JSONL logs are removed automatically unless `--events-out` is supplied.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_REL = "scripts/test_sec08_e2e.py"

FROZEN_CASES: tuple[tuple[str, str, str], ...] = (
    (
        "fos-nffg-authoritative-revocation-and-epistemic-tags",
        "fos-nffg",
        "fos_nffg",
    ),
    (
        "fos-6165-delegated-revocation-recovery-and-attribution",
        "fos-6165",
        "fos_6165",
    ),
    (
        "fos-84jd-cold-restart-witness-and-authority-unavailable",
        "fos-84jd",
        "fos_84jd",
    ),
)


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def parse_json_object(raw: str) -> dict[str, Any]:
    parsed = json.loads(raw, object_pairs_hook=_unique_json_object)
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _coerce_bytes_or_str(value: bytes | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def current_tree_hash() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unknown-tree"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown-tree"


def reconcile_events(
    expected_names: tuple[str, ...],
    events: list[dict[str, Any]],
    expected_run_id: str,
) -> dict[str, Any]:
    """Reconcile planned frozen cases across two clean attempts; refuse missing, duplicate,
    unexpected, mixed-attempt, mixed-run, or canary-leaked records."""
    if not expected_names or not events:
        return {
            "ok": False,
            "passed_cases": [],
            "failed_cases": list(expected_names),
            "missing": [f"{c}@attempt={a}" for c in expected_names for a in (1, 2)],
            "unexpected": [],
            "duplicates": [],
            "mixed_attempts": ["zero_events"],
            "mixed_runs": [],
        }

    seen_pairs = Counter(
        (e.get("case"), e.get("attempt"))
        for e in events
        if isinstance(e, dict) and isinstance(e.get("case"), str) and type(e.get("attempt")) is int
    )
    mixed_attempts = sorted(
        f"{e.get('case') if isinstance(e, dict) else '<non-dict>'}@attempt={e.get('attempt') if isinstance(e, dict) else None}"
        for e in events
        if not isinstance(e, dict) or type(e.get("attempt")) is not int or e.get("attempt") not in (1, 2)
    )
    mixed_runs = sorted(
        {str(e.get("run") if isinstance(e, dict) else "<non-dict>") for e in events if not isinstance(e, dict) or e.get("run") != expected_run_id}
    )
    passed_cases = [
        c
        for c in expected_names
        if all(
            any(
                isinstance(e, dict)
                and e.get("case") == c
                and type(e.get("attempt")) is int
                and e.get("attempt") == a
                and e.get("run") == expected_run_id
                and e.get("first_divergence") is None
                and e.get("observed") == "passed"
                and e.get("leaked_canary") is False
                for e in events
            )
            for a in (1, 2)
        )
    ]
    failed_cases = [c for c in expected_names if c not in passed_cases]
    missing = sorted(
        f"{c}@attempt={a}"
        for c in expected_names
        for a in (1, 2)
        if seen_pairs[(c, a)] == 0
    )
    unexpected = sorted({str(e.get("case") if isinstance(e, dict) else "<non-dict>") for e in events} - set(expected_names))
    duplicates = sorted(
        f"{c}@attempt={a}" for (c, a), n in seen_pairs.items() if n > 1
    )
    ok = (
        len(failed_cases) == 0
        and not missing
        and not unexpected
        and not duplicates
        and not mixed_attempts
        and not mixed_runs
        and len(passed_cases) == len(expected_names)
    )
    return {
        "ok": ok,
        "passed_cases": passed_cases,
        "failed_cases": failed_cases,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "mixed_attempts": mixed_attempts,
        "mixed_runs": mixed_runs,
    }


def run_unit_self_tests() -> int:
    expected = ("fos-nffg-case", "fos-6165-case")
    run_id = "sec08-unit-run"
    base = [
        {
            "run": run_id,
            "case": c,
            "attempt": a,
            "observed": "passed",
            "first_divergence": None,
            "leaked_canary": False,
        }
        for c in expected
        for a in (1, 2)
    ]
    checks = [
        ("valid_reconciliation", reconcile_events(expected, base, run_id)["ok"] is True),
        ("refuse_zero_events", reconcile_events(expected, [], run_id)["ok"] is False),
        (
            "refuse_missing_attempt",
            not reconcile_events(expected, base[:-1], run_id)["ok"]
            and "fos-6165-case@attempt=2" in reconcile_events(expected, base[:-1], run_id)["missing"],
        ),
        (
            "refuse_duplicate_attempt",
            not reconcile_events(expected, base + [base[0]], run_id)["ok"]
            and "fos-nffg-case@attempt=1"
            in reconcile_events(expected, base + [base[0]], run_id)["duplicates"],
        ),
        (
            "refuse_unexpected_case",
            not reconcile_events(
                expected,
                base + [{**base[0], "case": "foreign-case"}],
                run_id,
            )["ok"],
        ),
        (
            "refuse_mixed_attempt",
            not reconcile_events(
                expected,
                base[:-1] + [{**base[-1], "attempt": 3}],
                run_id,
            )["ok"]
            and not reconcile_events(
                expected,
                [{**base[0], "attempt": True}] + base[1:],
                run_id,
            )["ok"],
        ),
        (
            "refuse_mixed_run",
            not reconcile_events(
                expected,
                base[:-1] + [{**base[-1], "run": "foreign-run"}],
                run_id,
            )["ok"],
        ),
        (
            "refuse_missing_leaked_canary_bool",
            not reconcile_events(
                expected,
                [{k: v for k, v in base[0].items() if k != "leaked_canary"}] + base[1:],
                run_id,
            )["ok"],
        ),
    ]
    from unittest import mock

    dup_rejected = False
    try:
        parse_json_object('{"all_passed": false, "all_passed": true}')
    except ValueError:
        dup_rejected = True
    checks.append(("refuse_duplicate_json_key", dup_rejected))

    with tempfile.TemporaryDirectory(prefix="sec08-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
        with mock.patch.dict(os.environ, {"BIG_SCRATCH": td}, clear=False):
            with mock.patch.object(
                subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["bin"], timeout=30, output=b"CANARY_8", stderr=b""),
            ):
                evs_to, _, _ = run_attempt(Path("/fake"), "t", "r1", 1, "CANARY_8", 0)
            checks.append((
                "handle_timeout_and_redact_canary",
                len(evs_to) == len(FROZEN_CASES)
                and all(e["leaked_canary"] is True and e["first_divergence"] == "canary leaked" for e in evs_to),
            ))
            with mock.patch.object(subprocess, "run", side_effect=OSError("missing bin")):
                evs_os, _, _ = run_attempt(Path("/fake"), "t", "r1", 1, "CANARY_8", 0)
            checks.append((
                "handle_oserror",
                len(evs_os) == len(FROZEN_CASES)
                and all(e["first_divergence"] is not None and "missing bin" in e["first_divergence"] for e in evs_os),
            ))
    ok_all = all(ok for _, ok in checks)
    print(json.dumps({
        "mode": "unit",
        "evidence_class": "Static",
        "checks_passed": sum(1 for _, ok in checks if ok),
        "checks_total": len(checks),
        "status": "passed" if ok_all else "failed",
        "checks": [{"name": n, "passed": ok} for n, ok in checks],
    }, indent=2, sort_keys=True))
    return 0 if ok_all else 1


def run_attempt(
    bin_path: Path,
    tree: str,
    run_id: str,
    attempt: int,
    canary: str,
    step_start: int,
) -> tuple[list[dict[str, Any]], str, int]:
    scratch = os.getenv("BIG_SCRATCH") or None
    with tempfile.TemporaryDirectory(prefix=f"sec08-a{attempt}-", dir=scratch) as td:
        env = os.environ.copy()
        env["FOS_SEC08_CANARY"] = canary
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [str(bin_path), "sec08", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            rc = proc.returncode
            raw_out = proc.stdout.decode("utf-8", "replace")
            raw_err = proc.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired as exc:
            rc = -1
            raw_out = _coerce_bytes_or_str(exc.stdout)
            raw_err = _coerce_bytes_or_str(exc.stderr)
            raw_err = f"{raw_err}\ncommand timed out after 30s".strip() if raw_err else "command timed out after 30s"
        except OSError as exc:
            rc = -1
            raw_out = ""
            raw_err = f"failed to execute binary: {exc}"
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = canary in raw_out or canary in raw_err
        payload: dict[str, Any] | None = None
        try:
            payload = parse_json_object(raw_out)
        except ValueError:
            payload = None

        norm = {k: v for k, v in (payload or {}).items() if k not in ("attempt", "run")}
        dig = hashlib.sha256(canonical(norm).encode("utf-8")).hexdigest()[:16]

        step_num = step_start
        events: list[dict[str, Any]] = []
        for case_id, unit_id, field_key in FROZEN_CASES:
            step_num += 1
            divergence: str | None = None
            if leaked:
                divergence = "canary leaked"
            elif rc != 0:
                divergence = f"exit expected 0, observed {rc}: {raw_err.strip()}"
            elif payload is None or payload.get("all_passed") is not True:
                divergence = f"sec08 integrated failed: {payload}"
            elif payload.get(field_key) is not True:
                divergence = f"unit check `{field_key}` was not true: {payload}"
            elif case_id == "fos-84jd-cold-restart-witness-and-authority-unavailable" and not (
                payload.get("cold_restart_verified") is True
                and payload.get("authority_unavailable_refused") is True
                and payload.get("witness_verified") is True
                and payload.get("transitive_revocation_verified") is True
            ):
                divergence = f"missing fos-84jd durability/witness/authority invariants: {payload}"

            events.append({
                "tree": tree,
                "run": run_id,
                "attempt": attempt,
                "step": step_num,
                "case": case_id,
                "unit": unit_id,
                "evidence_class": "Hosted",
                "expected": "passed",
                "observed": "passed" if divergence is None else f"failed:{divergence}",
                "reason": "ok" if divergence is None else divergence,
                "fixture": hashlib.sha256(f"{case_id}:{dig}".encode("utf-8")).hexdigest()[:16],
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "duration_ms": elapsed_ms,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": "hosted-plane sec08 --profile <dir> --run <run> --attempt <n>",
            })
        return events, dig, step_num


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SEC.08 G2 Identity & Auth E2E harness")
    parser.add_argument("--bin", type=Path, default=None, help="Path to compiled hosted-plane binary")
    parser.add_argument("--events-out", type=Path, default=None, help="Optional JSONL path for redacted step events")
    parser.add_argument("--unit", action="store_true", help="Run reconciliation negative-control self-tests")
    args = parser.parse_args(argv)

    if args.unit:
        return run_unit_self_tests()

    if args.bin is None:
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN", "reason": "missing --bin argument"}, indent=2))
        return 2
    bin_path = args.bin.resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_HOSTED_PLANE_BIN", "reason": f"missing binary {bin_path}"}, indent=2))
        return 2

    tree = current_tree_hash()
    run_id = f"sec08-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_SEC08_{uuid.uuid4().hex[:10]}"
    evs1, dig1, step_after_1 = run_attempt(bin_path, tree, run_id, 1, canary, 0)
    evs2, dig2, _ = run_attempt(bin_path, tree, run_id, 2, canary, step_after_1)
    events = evs1 + evs2
    deterministic = dig1 == dig2
    if not deterministic:
        for ev in events:
            if ev["first_divergence"] is None:
                ev["first_divergence"] = "non-deterministic replay digest across clean attempts"
                ev["observed"] = "failed:non-deterministic"
                ev["reason"] = "non-deterministic replay"

    jsonl_text = "\n".join(canonical(ev) for ev in events) + "\n"
    log_leaked_canary = canary in jsonl_text
    if args.events_out is not None:
        args.events_out.parent.mkdir(parents=True, exist_ok=True)
        args.events_out.write_text(jsonl_text, encoding="utf-8")
        retained_events_path: str | None = str(args.events_out)
    else:
        with tempfile.NamedTemporaryFile(
            prefix="fos-sec08-events-",
            suffix=".jsonl",
            dir=os.getenv("BIG_SCRATCH") or None,
            delete=True,
        ) as tf:
            tf.write(jsonl_text.encode("utf-8"))
            tf.flush()
            try:
                parsed = [parse_json_object(ln) for ln in Path(tf.name).read_text(encoding="utf-8").splitlines()]
            except (OSError, ValueError) as exc:
                raise RuntimeError(f"failed to round-trip events JSONL: {exc}") from exc
            if len(parsed) != len(events):
                raise RuntimeError(f"events JSONL count mismatch: {len(parsed)} != {len(events)}")
        retained_events_path = None

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    rec = reconcile_events(expected_names, events, run_id)
    first_div = next((e["first_divergence"] for e in events if e["first_divergence"] is not None), None)
    if log_leaked_canary and first_div is None:
        first_div = "canary_leaked_in_events_jsonl"
    ok_all = rec["ok"] and deterministic and not log_leaked_canary

    print(json.dumps({
        "script": SCRIPT_REL,
        "setup": "cargo build --manifest-path crates/services/hosted-plane/Cargo.toml --locked --offline",
        "invocation": f"python3 -IB {SCRIPT_REL} --bin {bin_path}",
        "teardown": "fresh TemporaryDirectory per attempt auto-removed; temp JSONL auto-removed",
        "tree": tree,
        "run": run_id,
        "status": "passed" if ok_all else "failed",
        "evidence_class": "Hosted",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": len(rec["passed_cases"]),
        "cases_failed": len(rec["failed_cases"]),
        "events_logged": len(events),
        "events_out": retained_events_path,
        "missing": rec["missing"],
        "unexpected": rec["unexpected"],
        "duplicates": rec["duplicates"],
        "mixed_attempts": rec["mixed_attempts"],
        "mixed_runs": rec["mixed_runs"],
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "leaked_canary": log_leaked_canary,
        "first_divergence": first_div,
        "events": events,
    }, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
