#!/usr/bin/env python3
"""SEC.02 G1→G2 (`fos-b9wwz` / `fos-rbpb` G1, `fos-qiva4` G2) integrated E2E harness.

Covers:
  - G1 (`fos-gu1g`, `fos-4gf0`): zone descriptors, parent-to-child capability attenuation &
    balance preservation, standing-grant & mediation monotonicity, OOM rollback, clearance
    ceiling enforcement, sibling-preserving quiescent closure, and Witness audit chains.
  - G2 (`fos-qiva4`): native-plane zone limits (`max_descriptors`, `max_children`,
    `memory_limit`, `clearance`, `capabilities`, `executable_policy`, `autonomy_grades`,
    `domain_split`), authenticated Depot templates & default zone set, 8-domain session-pair
    (`harness` / `exec`) isolation, linearized descriptor-transfer vs. zone-limit-change races
    in both orders, rights-amplification refusal with matched permitted control, independent
    `ObjectManager::table` sink observation, exact failed-reservation release, OOM rollback,
    and seeded negative controls.

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`), or `--unit` for harness self-tests

Setup:
  Build `fos-nucleus-region` (`cargo build --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml --locked --offline`).

Invocation:
  python3 -IB scripts/test_sec02_e2e.py --bin <path-to-fos-nucleus-region> [--events-out PATH]
  python3 -IB scripts/test_sec02_e2e.py --unit

Teardown:
  Each invocation runs in a fresh process with no persistent state; scratch JSONL event files
  created when `--events-out` is omitted are deleted automatically via `NamedTemporaryFile`.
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
SCRIPT_REL = "scripts/test_sec02_e2e.py"

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-gu1g-reject-capability-outside-parent-preserve-balance", "fos-gu1g"),
    ("fos-gu1g-reject-standing-grant-escalation-and-oom-rollback", "fos-gu1g"),
    ("fos-4gf0-refuse-clearance-elevation-and-sibling-close-isolation", "fos-4gf0"),
    ("fos-qiva4-race-limit-change-before-transfer-commit-exact-release", "fos-qiva4"),
    ("fos-qiva4-race-transfer-commits-before-limit-change-single-decision", "fos-qiva4"),
    ("fos-qiva4-templates-session-pair-wf3-and-rights-amplification-refusal", "fos-qiva4"),
    ("fos-qiva4-oom-rollback-and-seeded-negative-controls", "fos-qiva4"),
)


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


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_SEC02_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "sec02", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
        rc = proc.returncode
        out = proc.stdout.decode("utf-8", errors="replace")
        err = proc.stderr.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        rc = -1
        out = _coerce_bytes_or_str(exc.stdout)
        err = _coerce_bytes_or_str(exc.stderr)
        err = f"{err}\ncommand timed out after 30s".strip() if err else "command timed out after 30s"
    except OSError as exc:
        rc = -1
        out = ""
        err = f"failed to execute binary: {exc}"
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    leaked = canary in out or canary in err
    return rc, out, err, elapsed_ms, leaked


def _int_at_least(p: dict[str, Any], key: str, minimum: int) -> bool:
    val = p.get(key)
    return type(val) is int and val >= minimum


def validate_case_payload(case_id: str, unit: str, p: dict[str, Any]) -> str | None:
    if p.get("status") != "passed" or p.get("unit") != unit or p.get("case") != case_id:
        return f"unexpected payload: {p}"
    if case_id == "fos-gu1g-reject-capability-outside-parent-preserve-balance":
        if not (
            p.get("outside_cap_refused") is True
            and p.get("parent_balance_preserved") is True
            and _int_at_least(p, "witness_events", 3)
        ):
            return f"missing fos-gu1g invariants: {p}"
    elif case_id == "fos-gu1g-reject-standing-grant-escalation-and-oom-rollback":
        if not (
            p.get("standing_grant_refused") is True
            and p.get("mediation_refused") is True
            and p.get("attenuation_audited") is True
            and p.get("oom_rolled_back") is True
            and _int_at_least(p, "witness_events", 6)
        ):
            return f"missing fos-gu1g standing/mediation/OOM invariants: {p}"
    elif case_id == "fos-4gf0-refuse-clearance-elevation-and-sibling-close-isolation":
        if not (
            p.get("elevation_refused") is True
            and p.get("sibling_budget_intact") is True
            and type(p.get("sibling_obligations")) is int
            and p.get("sibling_obligations") == 1
            and p.get("seeded_fault_caught") is True
        ):
            return f"missing fos-4gf0 invariants: {p}"
    elif case_id == "fos-qiva4-race-limit-change-before-transfer-commit-exact-release":
        if not (
            type(p.get("limit_won_vectors")) is int
            and p.get("limit_won_vectors") == 5
            and p.get("matched_permitted_delivered") is True
            and p.get("exact_reservation_release") is True
            and p.get("zero_unauthorized_sink") is True
            and _int_at_least(p, "witness_events", 16)
        ):
            return f"missing fos-qiva4 limit-first race invariants: {p}"
    elif case_id == "fos-qiva4-race-transfer-commits-before-limit-change-single-decision":
        if not (
            p.get("transfer_committed_first") is True
            and p.get("conflicting_limit_refused") is True
            and p.get("post_release_limit_applied") is True
            and p.get("foreign_close_conserved") is True
            and _int_at_least(p, "witness_events", 8)
        ):
            return f"missing fos-qiva4 transfer-first race invariants: {p}"
    elif case_id == "fos-qiva4-templates-session-pair-wf3-and-rights-amplification-refusal":
        if not (
            p.get("invalid_templates_refused") is True
            and p.get("session_pair_isolated") is True
            and p.get("rights_amplification_refused") is True
            and p.get("permitted_scratch_delivered") is True
            and _int_at_least(p, "witness_events", 10)
        ):
            return f"missing fos-qiva4 template/session-pair invariants: {p}"
    elif case_id == "fos-qiva4-oom-rollback-and-seeded-negative-controls":
        if not (
            _int_at_least(p, "begin_oom_hits", 1)
            and _int_at_least(p, "commit_oom_hits", 1)
            and p.get("reservation_leak_caught") is True
            and p.get("policy_breach_caught") is True
        ):
            return f"missing fos-qiva4 OOM/negative-control invariants: {p}"
    else:
        return f"unrecognized frozen case: {case_id}"
    return None


def reconcile_events(
    expected_names: tuple[str, ...],
    events: list[dict[str, Any]],
    expected_run_id: str,
) -> dict[str, Any]:
    """Reconcile planned frozen cases to terminal outcomes; refuse missing, duplicate,
    unexpected, or mixed-attempt / mixed-run records."""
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
    expected = ("case-a", "case-b")
    run_id = "sec02-unit-run"
    base_events = [
        {"run": run_id, "case": c, "attempt": a, "observed": "passed", "first_divergence": None, "leaked_canary": False}
        for c in expected
        for a in (1, 2)
    ]
    checks: list[tuple[str, bool]] = []
    checks.append(("valid_reconciliation", reconcile_events(expected, base_events, run_id)["ok"] is True))
    checks.append(("refuse_zero_events", reconcile_events(expected, [], run_id)["ok"] is False))
    missing_res = reconcile_events(expected, base_events[:-1], run_id)
    checks.append(("refuse_missing_attempt", not missing_res["ok"] and "case-b@attempt=2" in missing_res["missing"]))
    dup_res = reconcile_events(expected, base_events + [base_events[0]], run_id)
    checks.append(("refuse_duplicate_attempt", not dup_res["ok"] and "case-a@attempt=1" in dup_res["duplicates"]))
    unexp_res = reconcile_events(
        expected,
        base_events + [{"run": run_id, "case": "foreign-case", "attempt": 1, "observed": "passed", "first_divergence": None, "leaked_canary": False}],
        run_id,
    )
    checks.append(("refuse_unexpected_case", not unexp_res["ok"] and "foreign-case" in unexp_res["unexpected"]))
    mixed_att = reconcile_events(
        expected,
        base_events[:-1] + [{"run": run_id, "case": "case-b", "attempt": 3, "observed": "passed", "first_divergence": None, "leaked_canary": False}],
        run_id,
    )
    bool_att = reconcile_events(
        expected,
        [{"run": run_id, "case": "case-a", "attempt": True, "observed": "passed", "first_divergence": None, "leaked_canary": False}] + base_events[1:],
        run_id,
    )
    bad_bool_payload = validate_case_payload(
        "fos-gu1g-reject-capability-outside-parent-preserve-balance",
        "fos-gu1g",
        {"status": "passed", "unit": "fos-gu1g", "case": "fos-gu1g-reject-capability-outside-parent-preserve-balance",
         "outside_cap_refused": "false", "parent_balance_preserved": True, "witness_events": 3},
    )
    bad_int_payload = validate_case_payload(
        "fos-qiva4-oom-rollback-and-seeded-negative-controls",
        "fos-qiva4",
        {"status": "passed", "unit": "fos-qiva4", "case": "fos-qiva4-oom-rollback-and-seeded-negative-controls",
         "begin_oom_hits": True, "commit_oom_hits": True, "reservation_leak_caught": True, "policy_breach_caught": True},
    )
    checks.append((
        "refuse_mixed_attempt_number",
        not mixed_att["ok"]
        and "case-b@attempt=3" in mixed_att["mixed_attempts"]
        and not bool_att["ok"]
        and "case-a@attempt=True" in bool_att["mixed_attempts"]
        and bad_bool_payload is not None
        and bad_int_payload is not None,
    ))
    mixed_run = reconcile_events(
        expected,
        base_events[:-1] + [{**base_events[-1], "run": "foreign-run-id"}],
        run_id,
    )
    checks.append(("refuse_mixed_run_id", not mixed_run["ok"] and "foreign-run-id" in mixed_run["mixed_runs"]))

    missing_canary_field = reconcile_events(
        expected,
        [{k: v for k, v in base_events[0].items() if k != "leaked_canary"}] + base_events[1:],
        run_id,
    )
    checks.append(("refuse_missing_leaked_canary_bool", not missing_canary_field["ok"]))

    dup_key_rejected = False
    try:
        parse_json_object('{"status": "failed", "status": "passed"}')
    except ValueError:
        dup_key_rejected = True
    non_dict_rejected = False
    try:
        parse_json_object("[]")
    except ValueError:
        non_dict_rejected = True
    checks.append(("refuse_duplicate_json_key_and_non_dict", dup_key_rejected and non_dict_rejected))

    from unittest import mock

    with mock.patch.object(
        subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired(cmd=["bin"], timeout=30, output=b"leak=CANARY_X", stderr=b""),
    ):
        rc_t, _, err_t, _, lk_t = invoke(Path("/nonexistent"), "case-a", "CANARY_X")
    with mock.patch.object(subprocess, "run", side_effect=OSError("exec failed")):
        rc_o, _, err_o, _, lk_o = invoke(Path("/nonexistent"), "case-a", "CANARY_X")
    checks.append((
        "handle_invoke_timeout_and_oserror",
        rc_t == -1 and lk_t is True and "timed out" in err_t and rc_o == -1 and lk_o is False and "exec failed" in err_o,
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


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC.02 G1→G2 Zone limits, templates & descriptor transfer race E2E harness")
    parser.add_argument("--bin", type=Path, default=None, help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--events-out", type=Path, default=None, help="Optional JSONL path for redacted step events")
    parser.add_argument("--unit", action="store_true", help="Run reconciliation negative-control self-tests")
    args = parser.parse_args()

    if args.unit:
        return run_unit_self_tests()

    if args.bin is None:
        print(json.dumps({"status": "did-not-run", "reason": "missing --bin argument"}))
        return 2
    bin_path = args.bin.resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    tree = current_tree_hash()
    run_id = f"sec02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_SEC02_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    step_num = 0
    first_divergence: str | None = None

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        deterministic = out1 == out2 and rc1 == rc2
        replay = f"fos-nucleus-region sec02 {case_id}"

        for attempt, (rc, out, err, ms, lk) in (
            (1, (rc1, out1, err1, ms1, lk1)),
            (2, (rc2, out2, err2, ms2, lk2)),
        ):
            step_num += 1
            detail: str | None = None
            if lk:
                detail = "canary leaked"
            elif rc != 0:
                detail = f"exit code rc={rc} err={err[:200]!r}"
            elif not deterministic:
                detail = "non-deterministic replay"
            else:
                try:
                    payload = parse_json_object(out)
                    detail = validate_case_payload(case_id, unit, payload)
                except Exception as exc:  # noqa: BLE001
                    detail = f"parse error: {exc}; stdout={out[:200]!r}; stderr={err[:200]!r}"
            if detail is not None and first_divergence is None:
                first_divergence = f"{case_id}@attempt={attempt}:{detail}"
            events.append({
                "tree": tree,
                "run": run_id,
                "attempt": attempt,
                "step": step_num,
                "case": case_id,
                "unit": unit,
                "evidence_class": "Simulated",
                "expected": "passed",
                "observed": "passed" if detail is None else f"failed:{detail}",
                "reason": "ok" if detail is None else detail,
                "fixture": hashlib.sha256(f"{case_id}:sec02".encode()).hexdigest()[:16],
                "first_divergence": detail,
                "leaked_canary": lk,
                "duration_ms": ms,
                "elapsed_ms": ms,
                "replay_cmd": replay,
            })

    # Negative control: unknown case MUST fail closed with non-zero exit and no canary leak.
    rc_bad, out_bad, err_bad, _, lk_bad = invoke(bin_path, "unknown-foreign-sec02-case", canary)
    unknown_refused = rc_bad != 0 and not lk_bad and canary not in out_bad and canary not in err_bad
    if not unknown_refused and first_divergence is None:
        first_divergence = f"unknown_case_rc={rc_bad}"

    jsonl_text = "\n".join(json.dumps(ev, sort_keys=True) for ev in events) + "\n"
    log_leaked_canary = canary in jsonl_text
    if log_leaked_canary and first_divergence is None:
        first_divergence = "canary_leaked_in_events_jsonl"

    if args.events_out is not None:
        args.events_out.parent.mkdir(parents=True, exist_ok=True)
        args.events_out.write_text(jsonl_text, encoding="utf-8")
        retained_events_path: str | None = str(args.events_out)
    else:
        with tempfile.NamedTemporaryFile(
            prefix="fos-sec02-events-",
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
    ok_all = rec["ok"] and unknown_refused and not log_leaked_canary

    summary = {
        "script": SCRIPT_REL,
        "setup": "cargo build --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml --locked --offline",
        "invocation": f"python3 -IB {SCRIPT_REL} --bin {bin_path}",
        "teardown": "stateless subprocesses; ephemeral temp JSONL auto-removed",
        "tree": tree,
        "run": run_id,
        "evidence_class": "Simulated",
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
        "unknown_case_refused": unknown_refused,
        "leaked_canary": log_leaked_canary,
        "first_divergence": first_divergence,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
