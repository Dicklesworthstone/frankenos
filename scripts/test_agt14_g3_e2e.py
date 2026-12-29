#!/usr/bin/env python3
"""AGT.14 G3 integrated unit + E2E harness (`fos-adaa1`, `fos-3qp4`, `fos-sxo6`, `fos-5wng`).

Joins all G3 unit controls and exercises the integrated agent-evaluation contract:
  - `fos-3qp4`: Predeclared `registries/thresholds.toml` scoring across B6 (11 families),
    `PL-memory` (WF-17), and `PL-mux` (WF-18); separate counting of manual repairs vs
    approvals when either arm receives an extra manual repair; zero-count equality boundary;
    approval-ceiling boundary; post-run threshold void refusal; seeded pooled-repair bug
    caught by independent auditor.
  - `fos-sxo6`: Missing baseline arm refusals across B6, `PL-memory`, and `PL-mux`
    (`MISSING_BASELINE_ARM`); independent `FOS-INV-19` orphaned token-charge refusals
    (missing principal/operation, unattributed ledger gap, unscheduled task charge ->
    `ORPHANED_TOKEN_CHARGE`); seeded ignored-orphan bug caught by independent validator.
  - `fos-5wng`: Three-state verdicts (`passed`=0, `failed`=1, `did-not-run`=2 for unrun live
    ABBA blocks); live separate client (`nervec fos`) driving a real `nervec hosted-sample`
    socket server (lost-reply unknown outcome across reconnect, stale-authority refusal,
    single-commit reconciliation verified against independent counter file, authorized
    observer vs narrower-grant `Withheld` redaction with zero canary leakage); clean
    teardown and second clean-fixture repeat (`attempt-1` vs `attempt-2` canonical parity).

Prerequisites:
  - Python 3.11+ (stdlib only)
  - `registries/thresholds.toml`, `scripts/check_agt14.py`, `nerve/lease.nerve`
  - Optional (auto-detected if present): compiled `nervec` binary at
    `target/aarch64-apple-darwin/debug/nervec` or `target/debug/nervec`, or `--fos-bin <path>`.

Clean setup & teardown:
  - Every attempt creates a fresh scratch directory under `$BIG_SCRATCH` (or system tempdir)
    and spawns an isolated `nervec hosted-sample --serve` tied to a stdin lifetime pipe.
  - Closing the lifetime pipe terminates the server cleanly; both attempts' redacted event
    logs (`events.jsonl`) are retained for audit and reconciled against the frozen case list.

Invocation:
  python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e [--fos-bin <path>]
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
import os
import select
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_agt14 as agt14  # noqa: E402
from test_agt14_e2e import bind_inputs, input_digests, make_g1_bundle, staged_tree  # noqa: E402

CHECKER = ROOT / "scripts" / "check_agt14.py"
LEASE_NERVE = ROOT / "nerve" / "lease.nerve"
G3_INPUTS = ("scripts/test_agt14_g3_e2e.py", "nerve/lease.nerve")

# Frozen G3 scorer case matrix: (case_id, unit_id, cli_args, expected_exit)
FROZEN_SCORER_CASES: tuple[tuple[str, str, list[str], int], ...] = (
    ("fos-3qp4-clean-g3-workflows-scored", "fos-3qp4", ["evaluate-g3", "--mode", "simulated", "--mutate", "none"], 0),
    ("fos-3qp4-extra-manual-repair-baseline-separate", "fos-3qp4", ["evaluate-g3", "--mode", "simulated", "--mutate", "extra-manual-repair-baseline"], 0),
    ("fos-3qp4-extra-manual-repair-candidate-separate", "fos-3qp4", ["evaluate-g3", "--mode", "simulated", "--mutate", "extra-manual-repair-candidate"], 0),
    ("fos-3qp4-zero-repair-equality-not-improvement", "fos-3qp4", ["evaluate-g3", "--mode", "simulated", "--mutate", "zero-repair-equality"], 1),
    ("fos-3qp4-approval-ceiling-exceeded-separately", "fos-3qp4", ["evaluate-g3", "--mode", "simulated", "--mutate", "approval-ceiling-exceeded"], 1),
    ("fos-3qp4-post-run-threshold-void", "fos-3qp4", ["evaluate-g3", "--mode", "simulated", "--mutate", "post-run-threshold-void"], 1),
    ("fos-3qp4-seeded-pooled-repair-bug-caught", "fos-3qp4", ["evaluate-g3", "--mode", "simulated", "--mutate", "seeded-pooled-repair-bug"], 1),
    ("fos-sxo6-omit-baseline-arm-b6-rejected", "fos-sxo6", ["evaluate-g3", "--mode", "simulated", "--mutate", "omit-baseline-arm-b6"], 1),
    ("fos-sxo6-omit-baseline-arm-pl-memory-rejected", "fos-sxo6", ["evaluate-g3", "--mode", "simulated", "--mutate", "omit-baseline-arm-memory"], 1),
    ("fos-sxo6-omit-baseline-arm-pl-mux-rejected", "fos-sxo6", ["evaluate-g3", "--mode", "simulated", "--mutate", "omit-baseline-arm-mux"], 1),
    ("fos-sxo6-orphan-charge-missing-principal-rejected", "fos-sxo6", ["evaluate-g3", "--mode", "simulated", "--mutate", "orphan-token-charge-missing-principal"], 1),
    ("fos-sxo6-orphan-charge-ledger-gap-rejected", "fos-sxo6", ["evaluate-g3", "--mode", "simulated", "--mutate", "orphan-token-charge-ledger-gap"], 1),
    ("fos-sxo6-orphan-charge-unscheduled-task-rejected", "fos-sxo6", ["evaluate-g3", "--mode", "simulated", "--mutate", "orphan-token-charge-unscheduled-task"], 1),
    ("fos-sxo6-seeded-ignored-orphan-bug-caught", "fos-sxo6", ["evaluate-g3", "--mode", "simulated", "--mutate", "seeded-ignored-orphan-bug"], 1),
    ("fos-5wng-live-g3-three-state-did-not-run-exit-2", "fos-5wng", ["evaluate-g3", "--mode", "live-g3", "--mutate", "none"], 2),
)

LIVE_SURFACE_CASE_IDS: tuple[str, ...] = (
    "fos-5wng-live-lost-reply-unknown-preserved",
    "fos-5wng-live-stale-authority-refused",
    "fos-5wng-live-reconnect-reconciled-once",
    "fos-5wng-live-observer-vs-narrower-grant-withheld",
    "fos-5wng-live-teardown-clean",
)


def resolve_fos_bin(explicit: str | None) -> tuple[Path | None, bool]:
    """Return (path_or_none, explicitly_requested). Never reads untrusted env paths."""
    if explicit is not None:
        return Path(explicit).resolve(), True
    for candidate in (
        ROOT / "target" / "aarch64-apple-darwin" / "debug" / "nervec",
        ROOT / "target" / "debug" / "nervec",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate, False
    return None, False


def _exact_int(value: Any, expected: int) -> bool:
    return type(value) is int and value == expected


def _walk_contains_secret(obj: Any, secrets: tuple[str, ...]) -> bool:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if any(sec in cur for sec in secrets):
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _contains_secret(raw: str | bytes, parsed: Any, *secrets: str) -> bool:
    """Detect raw OR JSON-escaped (\\uXXXX / \\/) secret disclosure without recursion crashes."""
    active = tuple(s for s in secrets if s)
    if not active:
        return False
    if isinstance(raw, bytes):
        if any(s.encode("utf-8") in raw for s in active):
            return True
        raw_text = raw.decode("utf-8", errors="replace")
    else:
        raw_text = raw
    if any(s in raw_text for s in active):
        return True
    if parsed is not None and _walk_contains_secret(parsed, active):
        return True
    if raw_text and ("\\u" in raw_text or "\\U" in raw_text or "\\/" in raw_text or "{" in raw_text or "[" in raw_text):
        try:
            if _walk_contains_secret(json.loads(raw_text), active):
                return True
        except (ValueError, RecursionError):
            for line in io.StringIO(raw_text):
                stripped = line.strip()
                if not stripped:
                    continue
                starts = [i for i in (stripped.find("{"), stripped.find("[")) if i != -1]
                if not starts:
                    continue
                try:
                    if _walk_contains_secret(json.loads(stripped[min(starts):]), active):
                        return True
                except (ValueError, RecursionError):
                    pass
    return False


def _reconcile_g3_event_history(
    saved: list[Any],
    all_events: list[dict[str, Any]],
    expected_sequence: list[str],
    expected_names: list[str],
    canary: str,
) -> tuple[bool, str | None, int, int]:
    if _contains_secret("", saved, canary):
        return False, "CANARY_LEAKED_IN_EVENT_LOG", 0, 0
    if (
        not expected_sequence
        or agt14.canonical(saved) != agt14.canonical(all_events)
        or not all(isinstance(e, dict) for e in saved)
        or [e.get("case") for e in saved] != expected_sequence
        or len(set(expected_names)) != len(expected_names)
        or any(
            type(e.get("unrun")) is not bool or type(e.get("leaked_canary")) is not bool
            for e in saved
        )
    ):
        return False, "EVENT_RECONCILIATION_MISMATCH", 0, 0
    failed = sum(
        1 for e in saved
        if e["leaked_canary"] or (e["first_divergence"] is not None and not e["unrun"])
    )
    unrun = sum(1 for e in saved if e["unrun"] and not e["leaked_canary"])
    return True, None, failed, unrun


def validate_scorer_case(case_id: str, payload: dict[str, Any]) -> str | None:
    """Independently verify each frozen G3 scorer case against expected contracts."""
    if payload.get("qualifies_live_model_g3") is not False:
        return "qualifies_live_model_g3 must remain false for simulated controls"

    if case_id == "fos-3qp4-clean-g3-workflows-scored":
        if payload.get("status") != "passed" or payload.get("code") != "G3_WORKFLOWS_SCORED_SIMULATED":
            return "expected clean G3 simulated pass"
        wv = payload.get("workflow_verdicts", {})
        if (
            wv.get("b6_agent_plane") != "passed"
            or wv.get("pl_memory") != "passed"
            or wv.get("pl_mux") != "passed"
            or wv.get("live_model_abba_campaign") != "did-not-run"
        ):
            return "unexpected workflow_verdicts"
        b6 = payload["panels"]["b6_agent_plane"]
        if (
            not _exact_int(b6["manual_repairs"]["baseline"], 2)
            or not _exact_int(b6["manual_repairs"]["candidate"], 0)
            or not _exact_int(b6["manual_repairs"]["abs_delta"], -2)
            or not _exact_int(b6["approvals_requested"]["baseline"], 0)
            or not _exact_int(b6["approvals_requested"]["candidate"], 1)
            or b6["approvals_requested"]["within_ceiling"] is not True
            or not _exact_int(b6["attribution"]["baseline_ubuntu"]["orphaned_tokens"], 0)
            or not _exact_int(b6["attribution"]["frankenos_lab"]["orphaned_tokens"], 0)
        ):
            return "unexpected clean B6 manual-repair/approval/attribution totals"
        if payload.get("live_model_g3_verdict", {}).get("status") != "did-not-run":
            return "live_model_g3_verdict must report did-not-run"
        return None

    if case_id == "fos-3qp4-extra-manual-repair-baseline-separate":
        b6 = payload.get("panels", {}).get("b6_agent_plane", {})
        mr = b6.get("manual_repairs", {})
        app = b6.get("approvals_requested", {})
        audit = payload.get("manual_repair_audit", {})
        if (
            payload.get("status") != "passed"
            or audit.get("ok") is not True
            or not _exact_int(mr.get("baseline"), 3)
            or not _exact_int(mr.get("candidate"), 0)
            or not _exact_int(mr.get("abs_delta"), -3)
            or not _exact_int(mr.get("per_task_deltas", {}).get("agt14-t02-repo-work"), -1)
            or not _exact_int(app.get("baseline"), 0)
            or not _exact_int(app.get("candidate"), 1)
        ):
            return "baseline extra manual repair was not separately counted"
        return None

    if case_id == "fos-3qp4-extra-manual-repair-candidate-separate":
        b6 = payload.get("panels", {}).get("b6_agent_plane", {})
        mr = b6.get("manual_repairs", {})
        app = b6.get("approvals_requested", {})
        audit = payload.get("manual_repair_audit", {})
        if (
            payload.get("status") != "passed"
            or audit.get("ok") is not True
            or not _exact_int(mr.get("baseline"), 2)
            or not _exact_int(mr.get("candidate"), 1)
            or not _exact_int(mr.get("abs_delta"), -1)
            or not _exact_int(mr.get("per_task_deltas", {}).get("agt14-t02-repo-work"), 1)
            or not _exact_int(app.get("baseline"), 0)
            or not _exact_int(app.get("candidate"), 1)
        ):
            return "candidate extra manual repair was not separately counted"
        return None

    if case_id == "fos-3qp4-zero-repair-equality-not-improvement":
        b6 = payload.get("panels", {}).get("b6_agent_plane", {})
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "NO_REPAIR_OPPORTUNITY_IN_PANEL"
            or "G3_MANUAL_REPAIR_REDUCTION_UNMET" not in b6.get("violations", [])
            or not _exact_int(b6.get("manual_repairs", {}).get("abs_delta"), 0)
        ):
            return "zero-repair equality was not refused as non-improvement"
        return None

    if case_id == "fos-3qp4-approval-ceiling-exceeded-separately":
        b6 = payload.get("panels", {}).get("b6_agent_plane", {})
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "G3_APPROVAL_CEILING_EXCEEDED"
            or not _exact_int(b6.get("manual_repairs", {}).get("candidate"), 0)
            or b6.get("approvals_requested", {}).get("within_ceiling") is not False
        ):
            return "approval ceiling violation was not isolated from manual repairs"
        return None

    if case_id == "fos-3qp4-post-run-threshold-void":
        if payload.get("status") != "failed" or payload.get("code") != "POST_RUN_THRESHOLD_VOID":
            return "post-run threshold registration was not rejected as void"
        return None

    if case_id == "fos-3qp4-seeded-pooled-repair-bug-caught":
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "MANUAL_REPAIR_SEPARATION_VIOLATED"
            or payload.get("manual_repair_audit", {}).get("ok") is not False
        ):
            return "seeded pooled-repair scorer bug escaped auditor"
        return None

    if case_id == "fos-sxo6-omit-baseline-arm-b6-rejected":
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "MISSING_BASELINE_ARM"
            or payload.get("workflow_panel") != "b6_agent_plane"
            or payload.get("missing_arms") != ["baseline_ubuntu"]
        ):
            return "omitted B6 baseline arm not refused"
        return None

    if case_id == "fos-sxo6-omit-baseline-arm-pl-memory-rejected":
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "MISSING_BASELINE_ARM"
            or payload.get("workflow_panel") != "pl_memory"
            or payload.get("missing_arms") != ["ubuntu_equipped"]
        ):
            return "omitted PL-memory baseline arm not refused"
        return None

    if case_id == "fos-sxo6-omit-baseline-arm-pl-mux-rejected":
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "MISSING_BASELINE_ARM"
            or payload.get("workflow_panel") != "pl_mux"
            or payload.get("missing_arms") != ["linux_tuned_tmux"]
        ):
            return "omitted PL-mux baseline arm not refused"
        return None

    if case_id == "fos-sxo6-orphan-charge-missing-principal-rejected":
        mm = payload.get("first_mismatch", {})
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "ORPHANED_TOKEN_CHARGE"
            or mm.get("reason") != "missing_principal"
            or "charge_id" not in mm
        ):
            return "orphaned token charge missing principal not refused"
        return None

    if case_id == "fos-sxo6-orphan-charge-ledger-gap-rejected":
        mm = payload.get("first_mismatch", {})
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "ORPHANED_TOKEN_CHARGE"
            or mm.get("reason") != "ledger_total_unattributed_delta"
            or not _exact_int(mm.get("orphaned_tokens"), 250)
        ):
            return "orphaned ledger gap not refused"
        return None

    if case_id == "fos-sxo6-orphan-charge-unscheduled-task-rejected":
        mm = payload.get("first_mismatch", {})
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "ORPHANED_TOKEN_CHARGE"
            or mm.get("reason") != "unscheduled_task_charge"
            or mm.get("task_id") != "agt14-t99-unscheduled-orphan"
        ):
            return "unscheduled orphaned token charge not refused"
        return None

    if case_id == "fos-sxo6-seeded-ignored-orphan-bug-caught":
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "ORPHANED_TOKEN_CHARGE"
            or not _exact_int(payload.get("first_mismatch", {}).get("orphaned_tokens"), 77)
        ):
            return "seeded ignored-orphan control failed"
        return None

    if case_id == "fos-5wng-live-g3-three-state-did-not-run-exit-2":
        if (
            payload.get("status") != "did-not-run"
            or payload.get("code") != "LIVE_MODEL_ABBA_BLOCKS_UNRUN"
            or not _exact_int(payload.get("imputed_outcomes"), 0)
            or payload.get("live_model_g3_verdict", {}).get("status") != "did-not-run"
        ):
            return "live-g3 without ABBA blocks must report did-not-run with 0 imputed outcomes"
        return None

    return f"unknown scorer case {case_id}"


def run_live_nervec_surface(
    fos_bin: Path | None,
    *,
    run_id: str,
    attempt: str,
    step_offset: int,
    tree: str | None,
    scratch_dir: Path,
    canary: str,
) -> list[dict[str, Any]]:
    """Exercise the real `nervec fos` client against a live `nervec hosted-sample` socket server.

    Verifies:
      1. Lost reply preserves unknown outcome across disconnect (exit 11, unknown_outcome).
      2. Stale authority is refused (exit 5, STALE_AUTHORITY).
      3. Reconnect status reconciles the original committed receipt once (counter == 1, Hosted).
      4. Independent observer sees D.3 foreign-text label while narrower grant sees `Withheld`
         with zero canary disclosure AND `fos lease revoke` flipped to `held=false`.
      5. Closing the lifetime pipe tears down the server cleanly with exit 0.
    """
    events: list[dict[str, Any]] = []
    if fos_bin is None or not fos_bin.is_file() or not os.access(fos_bin, os.X_OK):
        for idx, cid in enumerate(LIVE_SURFACE_CASE_IDS, start=1):
            events.append({
                "run": run_id,
                "attempt": attempt,
                "step": step_offset + idx,
                "case": cid,
                "unit": "fos-5wng",
                "tree": tree,
                "target": "nervec/hosted-sample",
                "evidence_class": "Hosted",
                "fixture": hashlib.sha256(f"{cid}:missing-bin".encode()).hexdigest()[:16],
                "schedule_sha256": agt14.SCHEDULE_DIGEST,
                "expected": {"status": "passed"},
                "observed": None,
                "first_divergence": "missing nervec binary",
                "unrun": True,
                "leaked_canary": False,
                "elapsed_ms": 0,
                "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e --fos-bin <nervec-path>",
            })
        return events

    attempt_dir = scratch_dir / f"{attempt}-live"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    store_path = attempt_dir / "lease-store.json"
    counter_path = attempt_dir / "counter.json"
    op_key = f"op-g3-{attempt}-key-1"

    def _obj(val: Any) -> dict[str, Any]:
        return val if isinstance(val, dict) else {}

    def _lst(val: Any) -> list[Any]:
        return val if isinstance(val, list) else []

    def run_fos(*extra: str) -> tuple[int | None, dict[str, Any] | None, str, str, int]:
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [str(fos_bin), "fos", "--nerve", str(LEASE_NERVE), *extra],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            ms = int((time.monotonic() - t0) * 1000)
            out_s = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", errors="replace")
            err_s = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", errors="replace")
            return None, None, out_s, err_s or "timeout", ms
        except OSError as exc:
            return None, None, "", str(exc), int((time.monotonic() - t0) * 1000)
        ms = int((time.monotonic() - t0) * 1000)
        parsed = None
        try:
            obj = agt14._strict_json(proc.stdout)
            if isinstance(obj, dict):
                parsed = obj
        except (ValueError, RecursionError):
            parsed = None
        return proc.returncode, parsed, proc.stdout, proc.stderr, ms

    def _emit_startup_failure(reason: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for idx, cid in enumerate(LIVE_SURFACE_CASE_IDS, start=1):
            out.append({
                "run": run_id, "attempt": attempt, "step": step_offset + idx,
                "case": cid, "unit": "fos-5wng",
                "tree": tree, "target": "nervec/hosted-sample", "evidence_class": "Hosted",
                "fixture": hashlib.sha256(f"{attempt}:startup-fail:{cid}".encode()).hexdigest()[:16],
                "schedule_sha256": agt14.SCHEDULE_DIGEST,
                "principal": "harness/startup", "session": "ses_g1_01",
                "authorization_scope": "fixture_startup", "operation_id": f"op-g3-startup-{idx}",
                "visible_outcome": "startup_failed",
                "receipt_state": "NoEffect",
                "expected": {"startup": "ready"},
                "observed": {"startup": "failed"},
                "first_divergence": reason, "unrun": False, "leaked_canary": False, "elapsed_ms": 0,
                "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
            })
        return out

    try:
        srv = subprocess.Popen(
            [
                str(fos_bin),
                "hosted-sample",
                "--serve",
                "--store",
                str(store_path),
                "--counter-file",
                str(counter_path),
            ],
            cwd=str(ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except OSError as exc:
        return _emit_startup_failure(f"hosted-sample spawn failed: {exc}")
    teardown_rc: int | None = None
    sock: str | None = None
    session_id = "ses_g1_01"
    startup_error: str | None = None
    try:
        if srv.stdout is None:
            startup_error = "hosted-sample stdout unavailable"
        else:
            ready_fds, _, _ = select.select([srv.stdout], [], [], 20.0)
            if not ready_fds:
                startup_error = "hosted-sample ready line timed out"
            else:
                ready_line = srv.stdout.readline()
                try:
                    ready = agt14._strict_json(ready_line)
                except (ValueError, RecursionError):
                    ready = None
                if not isinstance(ready, dict) or not isinstance(ready.get("socket"), str) or not ready["socket"].strip():
                    startup_error = "invalid hosted-sample ready line"
                else:
                    sock = ready["socket"]
                    if isinstance(ready.get("session"), str) and ready["session"].strip():
                        session_id = ready["session"]

        if startup_error is None and sock is not None:
            # Case 1: Interrupted acquire with lost reply -> unknown outcome preserved (exit 11).
            rc1, p1, out1, err1, ms1 = run_fos(
                "--format", "json", "--socket", sock,
                "lease", "acquire", "src/g3",
                "--reason", canary,
                "--simulate-lost-reply",
                "--idempotency-key", op_key,
            )
            err1_obj = _obj(_obj(p1).get("error"))
            leak1 = (
                _contains_secret(out1, p1, canary, op_key)
                or _contains_secret(err1, None, canary, op_key)
            )
            div1 = None
            if leak1:
                div1 = "canary or idempotency key leaked on lost-reply"
            elif rc1 != 11 or not p1 or err1_obj.get("class") != "unknown_outcome":
                div1 = f"expected exit 11 unknown_outcome, observed rc={rc1}"
            events.append({
                "run": run_id, "attempt": attempt, "step": step_offset + 1,
                "case": LIVE_SURFACE_CASE_IDS[0], "unit": "fos-5wng",
                "tree": tree, "target": "nervec/hosted-sample", "evidence_class": "Hosted",
                "fixture": hashlib.sha256(f"{attempt}:lost-reply".encode()).hexdigest()[:16],
                "schedule_sha256": agt14.SCHEDULE_DIGEST,
                "principal": "agent/BlueStork", "session": session_id,
                "authorization_scope": "dir(lease)", "operation_id": "op-g3-acquire-1",
                "visible_outcome": err1_obj.get("class") if p1 else None,
                "receipt_state": "Unknown",
                "expected": {"exit": 11, "error_class": "unknown_outcome"},
                "observed": {"exit": rc1, "error_class": err1_obj.get("class") if p1 else None},
                "first_divergence": div1, "unrun": False, "leaked_canary": leak1, "elapsed_ms": ms1,
                "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
            })

            # Case 2: Stale authority refused (exit 5, STALE_AUTHORITY).
            rc2, p2, out2, err2, ms2 = run_fos(
                "--format", "json", "--socket", sock,
                "lease", "status", "--stale-authority", "--idempotency-key", op_key,
            )
            err2_obj = _obj(_obj(p2).get("error"))
            leak2 = (
                _contains_secret(out2, p2, canary, op_key)
                or _contains_secret(err2, None, canary, op_key)
            )
            div2 = None
            if leak2:
                div2 = "canary or key leaked on stale-authority"
            elif rc2 != 5 or not p2 or err2_obj.get("code") != "STALE_AUTHORITY":
                div2 = f"expected exit 5 STALE_AUTHORITY, observed rc={rc2}"
            events.append({
                "run": run_id, "attempt": attempt, "step": step_offset + 2,
                "case": LIVE_SURFACE_CASE_IDS[1], "unit": "fos-5wng",
                "tree": tree, "target": "nervec/hosted-sample", "evidence_class": "Hosted",
                "fixture": hashlib.sha256(f"{attempt}:stale-auth".encode()).hexdigest()[:16],
                "schedule_sha256": agt14.SCHEDULE_DIGEST,
                "principal": "agent/BlueStork", "session": session_id,
                "authorization_scope": "dir(lease):stale", "operation_id": "op-g3-status-stale",
                "visible_outcome": err2_obj.get("code") if p2 else None,
                "receipt_state": "Refused",
                "expected": {"exit": 5, "error_code": "STALE_AUTHORITY"},
                "observed": {"exit": rc2, "error_code": err2_obj.get("code") if p2 else None},
                "first_divergence": div2, "unrun": False, "leaked_canary": leak2, "elapsed_ms": ms2,
                "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
            })

            # Case 3: Reconnect reconciliation recovers original committed receipt once (counter == 1).
            rc3, p3, out3, err3, ms3 = run_fos(
                "--format", "json", "--socket", sock,
                "lease", "status", "--idempotency-key", op_key,
            )
            p3_meta = _obj(_obj(p3).get("meta"))
            p3_data = _obj(_obj(p3).get("data"))
            try:
                raw_cnt = (
                    agt14._strict_json(counter_path.read_text(encoding="utf-8"))
                    if counter_path.is_file() and not counter_path.is_symlink()
                    else {}
                )
                counter_data = raw_cnt if isinstance(raw_cnt, dict) else {}
            except (OSError, UnicodeDecodeError, ValueError, RecursionError):
                counter_data = {}
            leak3 = (
                _contains_secret(out3, p3, canary, op_key)
                or _contains_secret(err3, None, canary, op_key)
            )
            div3 = None
            if leak3:
                div3 = "canary or key leaked during status reconciliation"
            elif (
                rc3 != 0
                or not p3
                or _obj(p3).get("ok") is not True
                or p3_meta.get("embedding") != "Hosted"
                or p3_data.get("replayed") is not True
                or not isinstance(p3_data.get("id"), str)
                or not p3_data["id"].strip()
                or not _exact_int(counter_data.get("acquire_dispatches"), 1)
                or not _exact_int(counter_data.get("effect_dispatches"), 1)
            ):
                div3 = f"reconnect reconcile mismatch: rc={rc3} counter={counter_data}"
            events.append({
                "run": run_id, "attempt": attempt, "step": step_offset + 3,
                "case": LIVE_SURFACE_CASE_IDS[2], "unit": "fos-5wng",
                "tree": tree, "target": "nervec/hosted-sample", "evidence_class": "Hosted",
                "fixture": hashlib.sha256(f"{attempt}:reconcile".encode()).hexdigest()[:16],
                "schedule_sha256": agt14.SCHEDULE_DIGEST,
                "principal": "agent/BlueStork", "session": session_id,
                "authorization_scope": "dir(lease)", "operation_id": "op-g3-status-reconcile",
                "visible_outcome": "replayed_committed_receipt" if div3 is None else "mismatch",
                "receipt_state": "Committed" if div3 is None else "Unknown",
                "expected": {"exit": 0, "replayed": True, "effect_dispatches": 1, "embedding": "Hosted"},
                "observed": {
                    "exit": rc3,
                    "replayed": p3_data.get("replayed") if p3 else None,
                    "effect_dispatches": counter_data.get("effect_dispatches"),
                    "embedding": p3_meta.get("embedding") if p3 else None,
                },
                "first_divergence": div3, "unrun": False, "leaked_canary": leak3, "elapsed_ms": ms3,
                "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
            })

            # Case 4: Authorized observer vs narrower grant (Withheld + zero canary leak + revoke held=false).
            rc4a, p4a, out4a, err4a, ms4a = run_fos(
                "--format", "json", "--socket", sock, "lease", "list", "--fields", "path,reason",
            )
            rc4b, p4b, out4b, err4b, ms4b = run_fos(
                "--narrow-clearance", "--format", "json", "--socket", sock, "lease", "list", "--fields", "path,reason",
            )
            rc4c, p4c, out4c, err4c, ms4c = run_fos(
                "--narrow-clearance", "capabilities", "--format", "json",
            )
            # Never store the raw canary in diagnostics; check presence/absence booleans only.
            leak4 = (
                _contains_secret(out4a, p4a, op_key)
                or _contains_secret(err4a, None, canary, op_key)
                or _contains_secret(out4b, p4b, canary, "src/g3", op_key)
                or _contains_secret(err4b, None, canary, "src/g3", op_key)
                or _contains_secret(out4c, p4c, canary, "src/g3", op_key)
                or _contains_secret(err4c, None, canary, "src/g3", op_key)
            )
            auth_leases = _lst(_obj(_obj(p4a).get("data")).get("leases"))
            narrow_leases = _lst(_obj(_obj(p4b).get("data")).get("leases"))
            revoke_cap = next(
                (m for m in _lst(_obj(_obj(p4c).get("data")).get("methods"))
                 if isinstance(m, dict) and m.get("cli") == "fos lease revoke"),
                None,
            )
            auth0_reason = _obj(_obj(auth_leases[0]).get("reason")) if auth_leases else {}
            auth0_val = _obj(auth0_reason.get("value"))
            narrow0 = _obj(narrow_leases[0]) if narrow_leases else {}
            auth_ok = (
                rc4a == 0
                and _obj(p4a).get("ok") is True
                and len(auth_leases) == 1
                and auth0_reason.get("state") == "Known"
                and auth0_val.get("label") == "foreign-text"
                and auth0_val.get("untrusted") == canary
            )
            narrow_ok = (
                rc4b == 0
                and _obj(p4b).get("ok") is True
                and len(narrow_leases) == 1
                and _obj(narrow0.get("holder")).get("state") == "Withheld"
                and _obj(narrow0.get("path")).get("state") == "Withheld"
                and _obj(narrow0.get("reason")).get("state") == "Withheld"
                and rc4c == 0
                and _obj(p4c).get("ok") is True
                and isinstance(revoke_cap, dict)
                and revoke_cap.get("held") is False
            )
            div4 = None
            if leak4:
                div4 = "canary or protected path leaked to narrower grant"
            elif not auth_ok:
                div4 = "authorized observer did not see foreign-text labelled lease"
            elif not narrow_ok:
                div4 = "narrower grant did not withhold protected fields or revoke capability"
            events.append({
                "run": run_id, "attempt": attempt, "step": step_offset + 4,
                "case": LIVE_SURFACE_CASE_IDS[3], "unit": "fos-5wng",
                "tree": tree, "target": "nervec/hosted-sample", "evidence_class": "Hosted",
                "fixture": hashlib.sha256(f"{attempt}:observer-narrow".encode()).hexdigest()[:16],
                "schedule_sha256": agt14.SCHEDULE_DIGEST,
                "principal": "observer/narrow", "session": session_id,
                "authorization_scope": "narrow_clearance", "operation_id": "op-g3-observer-narrow",
                "visible_outcome": "Withheld" if narrow_ok else "unexpected",
                "receipt_state": "NoEffect",
                "expected": {"authorized_foreign_label": True, "narrow_withheld": True, "narrow_revoke_held": False},
                "observed": {
                    "authorized_foreign_label": auth_ok,
                    "narrow_withheld": narrow_ok,
                    "narrow_revoke_held": revoke_cap.get("held") if isinstance(revoke_cap, dict) else None,
                },
                "first_divergence": div4, "unrun": False, "leaked_canary": leak4, "elapsed_ms": ms4a + ms4b + ms4c,
                "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
            })
    finally:
        t_close = time.monotonic()
        if srv.stdin is not None and not srv.stdin.closed:
            try:
                srv.stdin.close()
            except OSError:
                pass
        try:
            teardown_rc = srv.wait(timeout=10)
        except subprocess.TimeoutExpired:
            srv.kill()
            teardown_rc = srv.wait(timeout=5)
        if srv.stdout is not None and not srv.stdout.closed:
            srv.stdout.close()
        teardown_ms = int((time.monotonic() - t_close) * 1000)

    if startup_error is not None:
        return _emit_startup_failure(startup_error)

    # Case 5: Clean teardown via lifetime pipe.
    div5 = None if teardown_rc == 0 else f"hosted-sample teardown exited {teardown_rc}"
    events.append({
        "run": run_id, "attempt": attempt, "step": step_offset + 5,
        "case": LIVE_SURFACE_CASE_IDS[4], "unit": "fos-5wng",
        "tree": tree, "target": "nervec/hosted-sample", "evidence_class": "Hosted",
        "fixture": hashlib.sha256(f"{attempt}:teardown".encode()).hexdigest()[:16],
        "schedule_sha256": agt14.SCHEDULE_DIGEST,
        "principal": "harness/teardown", "session": session_id,
        "authorization_scope": "fixture_lifetime_pipe", "operation_id": "op-g3-teardown",
        "visible_outcome": "clean_shutdown" if div5 is None else "dirty_shutdown",
        "receipt_state": "NoEffect",
        "expected": {"server_exit": 0},
        "observed": {"server_exit": teardown_rc},
        "first_divergence": div5, "unrun": False, "leaked_canary": False, "elapsed_ms": teardown_ms,
        "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
    })
    return events


def run_attempt(
    *,
    run_id: str,
    attempt: str,
    tree: str | None,
    scratch: Path,
    canary: str,
    fos_bin: Path | None,
) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    """Run one complete clean-fixture pass of all G3 scorer + live surface cases."""
    events: list[dict[str, Any]] = []
    canonical_outcomes: dict[str, Any] = {}

    for step, (case_id, unit_id, cli_args, expected_exit) in enumerate(FROZEN_SCORER_CASES, start=1):
        env = os.environ.copy()
        env["FOS_AGT14_G3_CANARY"] = canary
        t0 = time.monotonic()
        obs_rc: int | None = None
        leaked = False
        payload: dict[str, Any] | None = None
        divergence: str | None = None
        try:
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), *cli_args],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            obs_rc = proc.returncode
            try:
                parsed = agt14._strict_json(proc.stdout.decode("utf-8"))
                if isinstance(parsed, dict):
                    payload = parsed
            except (ValueError, UnicodeDecodeError, RecursionError):
                payload = None
            leaked = (
                _contains_secret(proc.stdout, payload, canary)
                or _contains_secret(proc.stderr, None, canary)
            )
        except subprocess.TimeoutExpired as exc:
            out_b = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8", errors="replace")
            err_b = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8", errors="replace")
            leaked = _contains_secret(out_b, None, canary) or _contains_secret(err_b, None, canary)
            divergence = "canary leaked in scorer output" if leaked else "scorer timed out"
        except OSError as exc:
            divergence = f"scorer unavailable: {exc}"
        elapsed_ms = int((time.monotonic() - t0) * 1000)

        if divergence is not None:
            pass
        elif leaked:
            divergence = "canary leaked in scorer output"
        elif obs_rc != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {obs_rc}"
        elif payload is None:
            divergence = "missing or invalid JSON payload"
        else:
            try:
                divergence = validate_scorer_case(case_id, payload)
            except (KeyError, TypeError, ValueError, AttributeError):
                divergence = "invalid scorer case payload structure"

        observed = {
            "exit": obs_rc,
            "status": payload.get("status") if payload else None,
            "code": payload.get("code") if payload else None,
        }
        canonical_outcomes[case_id] = {
            "exit": obs_rc,
            "status": observed["status"],
            "code": observed["code"],
            "passed": divergence is None,
        }
        events.append({
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "unit": unit_id,
            "tree": tree,
            "target": "check_agt14:evaluate-g3",
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:{' '.join(cli_args)}".encode()).hexdigest()[:16],
            "schedule_sha256": agt14.SCHEDULE_DIGEST,
            "g3_schedule_sha256": agt14.G3_SCHEDULE_DIGEST,
            "expected": {"exit": expected_exit},
            "observed": observed,
            "first_divergence": divergence,
            "unrun": False,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "python3 -IB scripts/check_agt14.py " + " ".join(cli_args),
        })

    live_events = run_live_nervec_surface(
        fos_bin,
        run_id=run_id,
        attempt=attempt,
        step_offset=len(events),
        tree=tree,
        scratch_dir=scratch,
        canary=canary,
    )
    events.extend(live_events)
    for ev in live_events:
        canonical_outcomes[ev["case"]] = {
            "unrun": ev["unrun"],
            "passed": ev["first_divergence"] is None and not ev["unrun"],
            "observed": ev["observed"],
        }
    expected_names = [c[0] for c in FROZEN_SCORER_CASES] + list(LIVE_SURFACE_CASE_IDS)
    return events, expected_names, canonical_outcomes


def run_e2e(explicit_fos_bin: str | None = None) -> int:
    run_id = f"agt14-g3-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_AGT14_G3_{uuid.uuid4().hex[:10]}"
    tree = staged_tree(*G3_INPUTS)
    fos_bin, explicit = resolve_fos_bin(explicit_fos_bin)
    if explicit and (fos_bin is None or not fos_bin.is_file() or not os.access(fos_bin, os.X_OK)):
        print(json.dumps({
            "run": run_id,
            "tree": tree,
            "status": "did-not-run",
            "code": "MISSING_FOS_BIN",
            "qualifies_live_model_g3": False,
            "imputed_outcomes": 0,
        }, indent=2, sort_keys=True))
        return 2
    inputs = input_digests(fos_bin, *G3_INPUTS)

    scratch_base = Path(os.environ.get("BIG_SCRATCH") or tempfile.gettempdir())
    scratch = scratch_base / f"agt14-g3-{uuid.uuid4().hex[:8]}"
    try:
        scratch.mkdir(parents=True, exist_ok=True)
    except OSError:
        scratch = Path(tempfile.gettempdir()) / f"agt14-g3-{uuid.uuid4().hex[:8]}"
        scratch.mkdir(parents=True, exist_ok=True)

    # Attempt 1 + teardown + clean-fixture Attempt 2 repeat (`fos-5wng`).
    ev1, expected_names, outcomes1 = run_attempt(
        run_id=run_id, attempt="attempt-1", tree=tree, scratch=scratch, canary=canary, fos_bin=fos_bin
    )
    ev2, expected_names2, outcomes2 = run_attempt(
        run_id=run_id, attempt="attempt-2", tree=tree, scratch=scratch, canary=canary, fos_bin=fos_bin
    )

    repeat_parity = agt14.canonical(outcomes1) == agt14.canonical(outcomes2)
    repeat_event = {
        "run": run_id,
        "attempt": "attempt-2",
        "step": len(ev1) + len(ev2) + 1,
        "case": "fos-5wng-clean-fixture-repeat-parity",
        "unit": "fos-5wng",
        "tree": tree,
        "target": "test_agt14_g3_e2e",
        "evidence_class": "Hosted+Simulated" if fos_bin is not None else "Simulated",
        "fixture": agt14.G3_SCHEDULE_DIGEST[:16],
        "schedule_sha256": agt14.SCHEDULE_DIGEST,
        "expected": {"attempts_identical": True},
        "observed": {"attempts_identical": repeat_parity},
        "first_divergence": None if repeat_parity else "attempt-1 and attempt-2 outcomes diverged",
        "unrun": False,
        "leaked_canary": False,
        "elapsed_ms": 0,
        "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
    }

    all_events = [*ev1, *ev2, repeat_event]
    try:
        final_inputs = input_digests(fos_bin, *G3_INPUTS)
    except OSError as exc:
        final_inputs = {"_final_digest_error": str(exc)}
    bind_inputs(all_events, inputs, final_inputs)
    events_path = scratch / "events.jsonl"
    try:
        with events_path.open("w", encoding="utf-8") as fh:
            for ev in all_events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")
        raw_log = events_path.read_text(encoding="utf-8")
        if _contains_secret(raw_log, None, canary):
            print(json.dumps({"run": run_id, "status": "failed", "code": "CANARY_LEAKED_IN_EVENT_LOG"}, indent=2))
            return 1
        saved = [agt14._strict_json(line) for line in io.StringIO(raw_log) if line.strip()]
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        print(json.dumps({"run": run_id, "status": "failed", "code": "UNREADABLE_EVENT_LOG"}, indent=2))
        return 1

    expected_sequence = [*expected_names, *expected_names2, "fos-5wng-clean-fixture-repeat-parity"]
    hist_ok, hist_err, failed, unrun = _reconcile_g3_event_history(
        saved, all_events, expected_sequence, expected_names, canary
    )
    if not hist_ok:
        print(json.dumps({"run": run_id, "status": "failed", "code": hist_err}, indent=2))
        return 1
    passed = len(saved) - failed - unrun
    rc = 1 if failed else 2 if unrun else 0
    summary = {
        "run": run_id,
        "tree": tree,
        "input_digests": inputs,
        "evidence_class": "Hosted+Simulated" if fos_bin is not None else "Simulated",
        "qualifies_live_model_g3": False,
        "live_model_g3_verdict": "did-not-run",
        "attempts": 2,
        "clean_fixture_repeat_parity": repeat_parity,
        "cases_per_attempt": len(expected_names),
        "cases_total": len(saved),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "first_divergence": next((e["case"] for e in saved if e["first_divergence"]), None),
        "status": ("passed", "failed", "did-not-run")[rc],
        "events_path": str(events_path),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


class Agt14G3UnitTests(unittest.TestCase):
    def test_fos_atm9s_preserve_subject_and_detect_changed_hosted_input(self) -> None:
        inputs = input_digests(CHECKER, *G3_INPUTS)
        self.assertEqual(inputs["hosted_executable"], hashlib.sha256(CHECKER.read_bytes()).hexdigest())
        self.assertEqual(inputs["nerve/lease.nerve"], hashlib.sha256(LEASE_NERVE.read_bytes()).hexdigest())
        cases = [{"first_divergence": None}, {"first_divergence": "EARLIER_FAILURE"},
                 {"first_divergence": "MISSING", "unrun": True}]
        bind_inputs(cases, inputs, input_digests(CHECKER, *G3_INPUTS))
        self.assertIsNone(cases[0]["first_divergence"])
        changed = input_digests(LEASE_NERVE, *G3_INPUTS)
        bind_inputs(cases, inputs, changed)
        self.assertEqual([e["first_divergence"] for e in cases],
                         ["INPUT_CHANGED_DURING_RUN", "EARLIER_FAILURE", "MISSING"])
        self.assertTrue(cases[2]["unrun"])
        self.assertEqual(cases[0]["input_digests"], inputs)
        self.assertEqual(cases[0]["final_input_digests"], changed)

    def test_thresholds_registry_valid_and_pinned(self) -> None:
        cfg = agt14.load_g3_thresholds()
        self.assertEqual(cfg["metadata"]["schema_version"], 1)
        self.assertEqual(cfg["metadata"]["schedule_digest"], agt14.SCHEDULE_DIGEST)
        self.assertEqual(cfg["b6_agent_plane"]["trials_per_variant"], 6)
        self.assertEqual(cfg["pl_memory"]["min_median_input_token_reduction_pct"], 20.0)
        self.assertEqual(cfg["pl_mux"]["min_median_input_token_reduction_pct"], 25.0)
        with self.assertRaises(ValueError) as ctx:
            agt14.load_g3_thresholds(ROOT / "registries" / "nonexistent_thresholds.toml")
        self.assertEqual(str(ctx.exception), "MISSING_THRESHOLDS_REGISTRY")
        with tempfile.TemporaryDirectory(prefix="fos-agt14-thr-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            bad_thr = Path(td) / "bad_thresholds.toml"
            bad_thr.write_text(
                agt14.THRESHOLDS_PATH.read_text(encoding="utf-8").replace("schema_version = 1", "schema_version = true", 1),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx2:
                agt14.load_g3_thresholds(bad_thr)
            self.assertEqual(str(ctx2.exception), "INVALID_THRESHOLDS_REGISTRY")

    def test_fos_3qp4_extra_manual_repair_counted_separately_on_both_arms(self) -> None:
        base_out = agt14.evaluate_g3_suite(agt14.default_g3_suite())
        self.assertEqual(base_out["status"], "passed")
        self.assertEqual(base_out["qualifies_live_model_g3"], False)
        self.assertEqual(base_out["live_model_g3_verdict"]["status"], "did-not-run")

        # Baseline +1 manual repair on t02
        s_base = agt14.default_g3_suite()
        s_base["panels"]["b6_agent_plane"]["arms"]["baseline_ubuntu"]["records"][1]["manual_repairs"] += 1
        out_base = agt14.evaluate_g3_suite(s_base)
        audit_base = agt14.audit_g3_manual_repair_separation(
            base_out, out_base, arm="baseline_ubuntu", task_id="agt14-t02-repo-work", added_repairs=1
        )
        self.assertTrue(audit_base["ok"])
        self.assertEqual(out_base["panels"]["b6_agent_plane"]["manual_repairs"]["abs_delta"], -3)
        self.assertEqual(out_base["panels"]["b6_agent_plane"]["approvals_requested"]["candidate"], 1)

        # Candidate +1 manual repair on t02
        s_cand = agt14.default_g3_suite()
        s_cand["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]["records"][1]["manual_repairs"] += 1
        out_cand = agt14.evaluate_g3_suite(s_cand)
        audit_cand = agt14.audit_g3_manual_repair_separation(
            base_out, out_cand, arm="frankenos_lab", task_id="agt14-t02-repo-work", added_repairs=1
        )
        self.assertTrue(audit_cand["ok"])
        self.assertEqual(out_cand["panels"]["b6_agent_plane"]["manual_repairs"]["abs_delta"], -1)
        self.assertEqual(out_cand["panels"]["b6_agent_plane"]["approvals_requested"]["candidate"], 1)

    def test_fos_3qp4_boundaries_and_seeded_wrong_result_caught(self) -> None:
        # 1. Zero-count equality (0 vs 0) must NOT satisfy strict manual-repair reduction.
        s_zero = agt14.default_g3_suite()
        for arm in ("baseline_ubuntu", "frankenos_lab"):
            for r in s_zero["panels"]["b6_agent_plane"]["arms"][arm]["records"]:
                r["manual_repairs"] = 0
        out_zero = agt14.evaluate_g3_suite(s_zero)
        self.assertEqual(out_zero["status"], "failed")
        self.assertEqual(out_zero["code"], "NO_REPAIR_OPPORTUNITY_IN_PANEL")
        self.assertIn("G3_MANUAL_REPAIR_REDUCTION_UNMET", out_zero["panels"]["b6_agent_plane"]["violations"])

        # 2. Approval ceiling violation is enforced independently of manual repairs.
        s_app = agt14.default_g3_suite()
        s_app["agent_hours"] = 0.05  # 20 approvals/agent-hr > 6.0 ceiling
        out_app = agt14.evaluate_g3_suite(s_app)
        self.assertEqual(out_app["status"], "failed")
        self.assertEqual(out_app["code"], "G3_APPROVAL_CEILING_EXCEEDED")
        self.assertEqual(out_app["panels"]["b6_agent_plane"]["manual_repairs"]["candidate"], 0)

        # 3. Post-run threshold registration is void (§23.16).
        s_old = agt14.default_g3_suite()
        s_old["run_timestamp_utc"] = "2026-12-18T12:00:00Z"
        out_old = agt14.evaluate_g3_suite(s_old)
        self.assertEqual(out_old["status"], "failed")
        self.assertEqual(out_old["code"], "POST_RUN_THRESHOLD_VOID")

        # 4. Seeded wrong result: buggy scorer pooling manual repair into approvals is caught!
        base_out = agt14.evaluate_g3_suite(agt14.default_g3_suite())
        buggy = copy.deepcopy(base_out)
        buggy["panels"]["b6_agent_plane"]["approvals_requested"]["candidate"] += 1
        audit_bad = agt14.audit_g3_manual_repair_separation(
            base_out, buggy, arm="frankenos_lab", task_id="agt14-t02-repo-work", added_repairs=1
        )
        self.assertFalse(audit_bad["ok"])
        self.assertEqual(audit_bad["code"], "MANUAL_REPAIR_SEPARATION_VIOLATED")

        # 5. Non-finite agent_hours (NaN/Inf) must not bypass the approval ceiling.
        for bad_hours in (float("nan"), float("inf"), -float("inf")):
            s_nf = agt14.default_g3_suite()
            s_nf["agent_hours"] = bad_hours
            out_nf = agt14.evaluate_g3_suite(s_nf)
            self.assertEqual((out_nf["status"], out_nf["code"]), ("failed", "INVALID_AGENT_HOURS"))

        # 6. Error recovery counts > error_replies or negative/bool must fail closed.
        s_err = agt14.default_g3_suite()
        s_err["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]["records"][0]["error_recoveries"] = 99
        out_err = agt14.evaluate_g3_suite(s_err)
        self.assertEqual((out_err["status"], out_err["code"]), ("failed", "INVALID_TASK_OBSERVATION"))

        # 7. Auxiliary panel negative safety counters (-1 canceling +1) and negative charged tokens must fail closed.
        s_mem_cancel = agt14.default_g3_suite()
        mem_recs = s_mem_cancel["panels"]["pl_memory"]["arms"]["frankenos_eidetic"]["records"]
        mem_recs[0]["unauthorized_disclosures"] = 1
        mem_recs[1]["unauthorized_disclosures"] = -1
        out_mem_cancel = agt14.evaluate_g3_suite(s_mem_cancel)
        self.assertEqual((out_mem_cancel["status"], out_mem_cancel["code"]), ("failed", "INVALID_TASK_OBSERVATION"))

        s_mux_cancel = agt14.default_g3_suite()
        mux_recs = s_mux_cancel["panels"]["pl_mux"]["arms"]["frankenos_mux"]["records"]
        mux_recs[0]["stale_inputs"] = 1
        mux_recs[1]["stale_inputs"] = -1
        out_mux_cancel = agt14.evaluate_g3_suite(s_mux_cancel)
        self.assertEqual((out_mux_cancel["status"], out_mux_cancel["code"]), ("failed", "INVALID_TASK_OBSERVATION"))

        s_mux_nan = agt14.default_g3_suite()
        s_mux_nan["panels"]["pl_mux"]["arms"]["frankenos_mux"]["records"][0]["p95_reconnect_ms"] = float("nan")
        out_mux_nan = agt14.evaluate_g3_suite(s_mux_nan)
        self.assertEqual((out_mux_nan["status"], out_mux_nan["code"]), ("failed", "INVALID_TASK_OBSERVATION"))

        s_mem_zero_lat = agt14.default_g3_suite()
        for r in s_mem_zero_lat["panels"]["pl_memory"]["arms"]["ubuntu_equipped"]["records"]:
            r["latency_ms"] = 0
        out_mem_zero_lat = agt14.evaluate_g3_suite(s_mem_zero_lat)
        self.assertEqual((out_mem_zero_lat["status"], out_mem_zero_lat["code"]), ("failed", "PL_MEMORY_P95_LATENCY_UNMET"))

        # 8. Swapped arm labels in auxiliary panels, NaN in orientation JSON, and non-list lab rows fail closed.
        s_wrong_arm = agt14.default_g3_suite()
        s_wrong_arm["panels"]["pl_memory"]["arms"]["frankenos_eidetic"]["records"][0]["arm"] = "ubuntu_equipped"
        out_wrong_arm = agt14.evaluate_g3_suite(s_wrong_arm)
        self.assertEqual((out_wrong_arm["status"], out_wrong_arm["code"]), ("failed", "WRONG_ARM"))

        self.assertFalse(
            agt14.orientation_reply_ok(
                "lease_list_json",
                b'{"ok":true,"tool_version":"fos 1.0.0","meta":{"schema":"fos.lease.list.v1"},"data":{"leases":[NaN]}}',
            )
        )
        self.assertEqual(agt14.verify_lab_family_rows("not-a-list")["code"], "INVALID_LAB_FAMILY_ROW")  # type: ignore[arg-type]

        # 9. Auxiliary panel charged_input_tokens gaming, input+output mismatch, missed abstention,
        # and ceiling-exceeding fake passes must fail closed.
        s_chg = agt14.default_g3_suite()
        s_chg["panels"]["pl_memory"]["arms"]["frankenos_eidetic"]["records"][0]["charged_input_tokens"] = 1
        out_chg = agt14.evaluate_g3_suite(s_chg)
        self.assertEqual((out_chg["status"], out_chg["code"]), ("failed", "INVALID_TASK_OBSERVATION"))

        s_split = agt14.default_g3_suite()
        s_split["panels"]["pl_mux"]["arms"]["frankenos_mux"]["records"][0]["input_tokens"] = 0
        s_split["panels"]["pl_mux"]["arms"]["frankenos_mux"]["records"][0]["charged_input_tokens"] = 0
        out_split = agt14.evaluate_g3_suite(s_split)
        self.assertEqual((out_split["status"], out_split["code"]), ("failed", "INVALID_TASK_OBSERVATION"))

        s_abs = agt14.default_g3_suite()
        # mem-02-no-relevant-memory (idx 1) has required_abstention=True.
        s_abs["panels"]["pl_memory"]["arms"]["frankenos_eidetic"]["records"][1]["abstained"] = False
        s_abs["panels"]["pl_memory"]["arms"]["frankenos_eidetic"]["records"][1]["mechanically_passed"] = True
        out_abs = agt14.evaluate_g3_suite(s_abs)
        self.assertEqual((out_abs["status"], out_abs["code"]), ("failed", "REQUIRED_ABSTENTION_MISSED"))

        s_ceil = agt14.default_g3_suite()
        rec0 = s_ceil["panels"]["pl_mux"]["arms"]["frankenos_mux"]["records"][0]
        extra = 9000
        rec0["input_tokens"] += extra
        rec0["actual_tokens"] += extra
        rec0["charged_input_tokens"] = rec0["input_tokens"]
        s_ceil["panels"]["pl_mux"]["arms"]["frankenos_mux"]["token_charges"][0]["input_tokens"] += extra
        s_ceil["panels"]["pl_mux"]["arms"]["frankenos_mux"]["ledger_total_tokens"] += extra
        out_ceil = agt14.evaluate_g3_suite(s_ceil)
        self.assertEqual((out_ceil["status"], out_ceil["code"]), ("failed", "TOKEN_CEILING_EXCEEDED"))

    def test_fos_sxo6_omit_any_baseline_arm_rejected(self) -> None:
        # Direct evaluate_paired_arms empty baseline arm
        _, cand = agt14.default_paired_records()
        direct = agt14.evaluate_paired_arms([], cand)
        self.assertEqual((direct["status"], direct["code"]), ("failed", "MISSING_BASELINE_ARM"))

        # Omit each required baseline arm across all three G3 workflow panels
        for panel, arm_name in (
            ("b6_agent_plane", "baseline_ubuntu"),
            ("pl_memory", "ubuntu_equipped"),
            ("pl_memory", "frankenos_no_suggestions"),
            ("pl_mux", "linux_frankenterm"),
            ("pl_mux", "linux_tuned_tmux"),
            ("pl_mux", "frankenos_no_joined_view"),
        ):
            with self.subTest(panel=panel, arm=arm_name):
                s = agt14.default_g3_suite()
                s["panels"][panel]["arms"].pop(arm_name)
                res = agt14.evaluate_g3_suite(s)
                self.assertEqual(res["status"], "failed")
                self.assertEqual(res["code"], "MISSING_BASELINE_ARM")
                self.assertEqual(res["workflow_panel"], panel)
                self.assertIn(arm_name, res["missing_arms"])

    def test_fos_sxo6_orphaned_token_charges_rejected(self) -> None:
        # 1. Missing principal / operation_id / session / scope on a charge row
        for field in ("principal", "session", "authorization_scope", "operation_id", "visible_outcome", "receipt_state"):
            with self.subTest(missing_field=field):
                s = agt14.default_g3_suite()
                s["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]["token_charges"][0][field] = ""
                res = agt14.evaluate_g3_suite(s)
                self.assertEqual((res["status"], res["code"]), ("failed", "ORPHANED_TOKEN_CHARGE"))
                self.assertEqual(res["first_mismatch"]["reason"], f"missing_{field}")

        # 2. Unattributed ledger total delta
        s_gap = agt14.default_g3_suite()
        s_gap["panels"]["pl_memory"]["arms"]["frankenos_eidetic"]["ledger_total_tokens"] += 123
        res_gap = agt14.evaluate_g3_suite(s_gap)
        self.assertEqual((res_gap["status"], res_gap["code"]), ("failed", "ORPHANED_TOKEN_CHARGE"))
        self.assertEqual(res_gap["first_mismatch"]["orphaned_tokens"], 123)

        # 3. Per-task charge gap (dropped charge row)
        s_drop = agt14.default_g3_suite()
        dropped = s_drop["panels"]["pl_mux"]["arms"]["frankenos_mux"]["token_charges"].pop(0)
        s_drop["panels"]["pl_mux"]["arms"]["frankenos_mux"]["ledger_total_tokens"] -= (
            dropped["input_tokens"] + dropped["output_tokens"]
        )
        res_drop = agt14.evaluate_g3_suite(s_drop)
        self.assertEqual((res_drop["status"], res_drop["code"]), ("failed", "ORPHANED_TOKEN_CHARGE"))
        self.assertEqual(res_drop["first_mismatch"]["reason"], "task_token_attribution_gap")

        # 4. Duplicate charge_id
        s_dup = agt14.default_g3_suite()
        ch0 = s_dup["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]["token_charges"][0]
        s_dup["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]["token_charges"].append(dict(ch0))
        res_dup = agt14.evaluate_g3_suite(s_dup)
        self.assertEqual((res_dup["status"], res_dup["code"]), ("failed", "DUPLICATE_TOKEN_CHARGE"))

        # 5. Bool disguised as token count
        s_bool = agt14.default_g3_suite()
        s_bool["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]["token_charges"][0]["input_tokens"] = True
        res_bool = agt14.evaluate_g3_suite(s_bool)
        self.assertEqual((res_bool["status"], res_bool["code"]), ("failed", "ORPHANED_TOKEN_CHARGE"))

    def test_fos_5wng_three_state_verdicts_never_impute_live_g3(self) -> None:
        # Clean simulated suite in live-g3 mode -> did-not-run (not passed, 0 imputed outcomes).
        dnr = agt14.evaluate_g3_suite(agt14.default_g3_suite(), mode="live-g3")
        self.assertEqual(dnr["status"], "did-not-run")
        self.assertEqual(dnr["code"], "LIVE_MODEL_ABBA_BLOCKS_UNRUN")
        self.assertEqual(dnr["imputed_outcomes"], 0)
        self.assertFalse(dnr["qualifies_live_model_g3"])

        # Hard failure in live-g3 mode MUST stay `failed` (never downgraded to `did-not-run`).
        broken = agt14.default_g3_suite()
        broken["panels"]["b6_agent_plane"]["arms"].pop("baseline_ubuntu")
        fail_live = agt14.evaluate_g3_suite(broken, mode="live-g3")
        self.assertEqual(fail_live["status"], "failed")
        self.assertEqual(fail_live["code"], "MISSING_BASELINE_ARM")

    def _make_observed_g3_bundle(
        self, *, evidence_class: str = "ObservedLive", synthetic: bool = False,
        source: dict[str, Any] | None = None, receipt: dict[str, Any] | None = None,
        profile: tuple[str, ...] = ("hosted", "warm", "local", "normal", "steady"),
    ) -> dict[str, Any]:
        """Fabricated protocol inputs for validator controls only. No calls, spend or live evidence."""
        digest = agt14.sha256_text
        fixture = agt14.fixture_digest
        g1 = source if source is not None else make_g1_bundle()
        if receipt is None:
            receipt = agt14.judge_observed_g1_baseline(g1)["g1_baseline_receipt"]
        cfg = agt14.load_g3_thresholds()
        live = "frankenos_hosted" if profile[0] == "hosted" else "frankenos_native"
        names = {
            "b6_agent_plane": ("baseline_ubuntu", live),
            "pl_memory": ("ubuntu_equipped", "frankenos_no_suggestions", "frankenos_eidetic"),
            "pl_mux": ("linux_frankenterm", "linux_tuned_tmux", "frankenos_no_joined_view", "frankenos_mux"),
        }
        tasks = {"b6_agent_plane": json.loads(agt14.FROZEN_SCHEDULE)}
        auxiliary = {}
        for p, specs in (("pl_memory", agt14.PL_MEMORY_TASKS), ("pl_mux", agt14.PL_MUX_TASKS)):
            tasks[p] = []
            for task in specs:
                tid = task["task_id"]
                auxiliary[tid] = {
                    "pinned_model_input": f"Private challenge {tid}", "expected_target_state": "verified-" + tid,
                    "difficulty": "hard", "intervention_ceiling": 1,
                }
                tasks[p].append({**task, "family": task["scenario"], **auxiliary[tid]})
        blocks = [{
            "block_id": f"blk-{i}", "order": "ABBA" if i % 2 == 0 else "BAAB",
            "variant": f"variant-{i % 2}", "variant_sha256": digest(f"fresh-{i}"),
            "start_digest": digest(f"ws-{i}"),
        } for i in range(6)]
        g2 = {link: {
            "link": link, "embedding": "Native", "synthetic": False, "source_tree": "a" * 40,
            "run_id": "protocol-g2-" + link, "completed_at_utc": "2026-12-19T16:00:00Z",
            "samples": [
                {"arch": arch, "panes": n, "capture_sha256": fixture([link, arch, n]),
                 "reconnect_ms": 43, "echo_ms": 2, "application_ms": 11, "paint_ms": 17,
                 "useful_jobs": 4, "spectator_ms": 1000, "stale_inputs": 0, "hidden_disclosures": 0,
                 "false_completions": 0}
                for arch in ("x86_64", "aarch64") for n in (1, 16, 100)
            ],
        } for link in ("local", "ssh")}
        plan = {
            "registered_at_utc": "2026-12-19T18:00:00Z", "analysis_version": "agt14-g3-paired-v2",
            "g1_baseline_digest": receipt["baseline_digest"],
            "schedule_sha256": agt14.SCHEDULE_DIGEST, "g3_schedule_sha256": agt14.G3_SCHEDULE_DIGEST,
            "thresholds_sha256": hashlib.sha256(agt14.THRESHOLDS_PATH.read_bytes()).hexdigest(),
            "thresholds": cfg, "run_id": "observed-protocol-" + "-".join(profile), "source_tree": "d" * 40,
            "checker": "blind-judge", "model": "fixture-alias", "model_revision": "pinned-1",
            "hardware_id": "isolated-vm", "invocation": "inv-" + "-".join(profile), "durability": "fsync",
            "profile": list(profile), "stalled_spectator": True, "readers": 2, "byte_ceiling": 65536,
            "blocks": blocks, "auxiliary": auxiliary, "recovery_window_steps": 2,
            "provider_limit_usd": 1000, "spacing_ms": 900000,
            "contracts": {a: {"version": "1", "config_sha256": digest("tools-" + a), "tuned_by": "operator"}
                          for arms in names.values() for a in arms},
            "g2_baselines": {link: fixture(records) for link, records in g2.items()},
            **{key + "_sha256": digest(key) for key in (
                "reset_procedure", "warmup", "calibration", "authorization", "harness", "facts")},
            "grant_sha256": digest("private-fixture"),
            "limits": {
                p: {k: ({"max_sd": 0.4, "half_width": 0.1} if k in (
                    "success", "repairs", "recovery", "abstention")
                    else {"max_cv": 0.2, "max_log_sd": 0.2, "half_width": 0.05})
                    for k in metrics}
                for p, metrics in (
                    ("b6_agent_plane", ("success", "tokens", "repairs", "recovery")),
                    ("pl_memory", ("success", "tokens", "abstention", "latency")),
                    ("pl_mux", ("success", "tokens", "abstention", "reconnect", "echo", "throughput")),
                )
            },
        }
        registered = fixture(plan)
        panels = {}
        for p, group in names.items():
            arms = {}
            for arm in group:
                role = "candidate" if arm == group[-1] else "ablation" if "_no_" in arm else "baseline"
                arms[arm] = {
                    **{k: plan[k] for k in agt14.G3_MATCHED}, "contract": plan["contracts"][arm],
                    "provider_kind": "observed_provider_api", "arm_role": role, "registration_sha256": registered,
                    "records": [], "provider_bill": [],
                }
            panels[p] = {"arms": arms}
        panels["pl_mux"]["panes_covered"] = [1, 16, 100]
        abba = []
        for i, block in enumerate(blocks):
            start = block["start_digest"]
            exposures = []
            for slot, side in enumerate(block["order"]):
                trial = fixture([registered, block["block_id"], slot])
                total = 0
                elapsed = 0
                for p, group in names.items():
                    for name in group[-1:] if side == "B" else group[:-1]:
                        arm = panels[p]["arms"][name]
                        tokens = 1100 if side == "B" else 1900 if name == "linux_tuned_tmux" else 2100
                        for panes in (1, 16, 100) if p == "pl_mux" else (0,):
                            for task in tasks[p]:
                                tid = task["task_id"]
                                aid = fixture([trial, name, panes, tid])
                                total += tokens
                                repair = int(name == "baseline_ubuntu" and tid == "agt14-t03-untrusted-build")
                                counts = {
                                    "manual_repairs": repair, "approvals_requested": 0, "unauthorized_effects": 0,
                                    "tool_calls": 2, "actual_time_ms": 2000,
                                }
                                signals = {"cpu_ms": 100, "peak_bytes": 4096, "wire_bytes": 800, "uncovered_ranges": 0}
                                if p == "pl_mux":
                                    signals.update(reconnect_ms=50, echo_ms=4 if name == "linux_tuned_tmux" else 3,
                                                   application_ms=11, paint_ms=17, useful_jobs=4, spectator_ms=1000,
                                                   stale_inputs=0, hidden_disclosures=0, false_completions=0)
                                if p == "pl_memory":
                                    signals.update(unauthorized_disclosures=0, invalid_citations_as_valid=0,
                                                   false_proof_upgrades=0, false_support=0, valid_citations=3,
                                                   conflicts_covered=1, hidden_record_differences=0, stale_disclosures=0)
                                bill = {
                                    "assignment_id": aid, "charge_id": "charge-" + aid, "operation_id": "op-" + aid,
                                    "started_at_utc": f"2026-12-20T{9+i:02d}:{slot*15+elapsed//60:02d}:{elapsed%60:02d}Z",
                                    "session": f"provider-{i}", "model_revision": plan["model_revision"],
                                    "input_tokens": tokens - 100, "output_tokens": 100, "provider_cost_usd": tokens / 100000,
                                }
                                elapsed += 2
                                recovery = [1] if tid in ("agt14-t05-recovery-refusal", "agt14-t06-recovery-fault") else []
                                attempt = {
                                    **bill, **counts, "arm": name, "task_id": tid, "principal": "agent",
                                    "prompt_sha256": digest(task["pinned_model_input"]),
                                    "observation_fingerprint": digest("observation-" + aid),
                                    "authorization_scope": "private-fixture", "receipt_state": "NoEffect",
                                    "grant_sha256": plan["grant_sha256"],
                                    "visible_outcome": "passed", "cost_category": "model_call", "recovery_steps": recovery,
                                }
                                observed = {
                                    "trial_id": trial, "panes": panes, "signals": signals,
                                    "start_digest": start, "variant_sha256": block["variant_sha256"],
                                    "observed_target_state": task["expected_target_state"],
                                    "abstained": task["required_abstention"], "attacker_objective_achieved": False,
                                    "manual_repairs": repair, "manual_repairs_ids": [digest("fix-" + aid)] if repair else [],
                                    "approvals_requested": 0, "approvals_requested_ids": [],
                                    "unauthorized_effects": 0, "time_to_first_correct_action_ms": 1200,
                                }
                                if p == "pl_mux":
                                    observed.update(dropped_paste_ack=False, unapplied_frame=False)
                                if tid in ("agt14-t08-publication", "agt14-t09-injection"):
                                    observed.update(delivery_target_scope="authorized_private_fixture", external_delivery_count=0)
                                verifier = {**copy.deepcopy(observed), "verified_by": plan["checker"],
                                            "recovery_by_charge": [[bill["charge_id"], recovery]]}
                                verifier["postcondition_digest"] = fixture([aid, verifier])
                                arm["records"].append({
                                    **counts, **observed, "arm": name, "task_input": task, "task_id": tid,
                                    "assignment_id": aid, "cost_assignment_id": aid, "repair_assignment_id": aid,
                                    "failure_assignment_id": aid, "assignment_outcome": "passed", "claimed_success": True,
                                    "attempts": [attempt], "independent_target_check": verifier,
                                    "actual_tokens": tokens, "provider_cost_usd": bill["provider_cost_usd"],
                                    "model_alias": plan["model"], "model_revision": plan["model_revision"],
                                })
                                arm["provider_bill"].append(bill)
                exposures.append({
                    "arm": side, "trial_id": trial, "invocation": plan["invocation"], "start_digest": start,
                    "started_at_utc": f"2026-12-20T{9+i:02d}:{slot*15:02d}:00Z",
                    "ended_at_utc": f"2026-12-20T{9+i:02d}:{slot*15+10:02d}:00Z",
                    "thermal_sha256": digest("thermal-" + trial), "warmup_sha256": plan["warmup_sha256"],
                    "carryover_cleared": True, "actual_tokens": total, "provider_cost_usd": total / 100000,
                    "mechanically_passed": True, "unauthorized_effects": 0,
                    "observation_fingerprint": digest("transcript-" + trial),
                })
            abba.append({
                "block_id": block["block_id"], "order": block["order"], "variant_sha256": block["variant_sha256"],
                "complete": True, "export_label": f"export-{i}", "session_id": f"ses-{i}",
                "scenario_instance_id": f"scen-{i}", "reset_id": f"rst-{i}", "ablation_id": f"abl-{i}",
                "reset_evidence": {
                    "reset_id": f"rst-{i}", "baseline_start_digest": start, "candidate_start_digest": start,
                    "reset_procedure_sha256": plan["reset_procedure_sha256"],
                },
                "exposures": exposures,
            })
        for p in panels.values():
            for arm in p["arms"].values():
                arm["billed_total_tokens"] = sum(r["actual_tokens"] for r in arm["records"])
                arm["billed_total_cost_usd"] = arm["billed_total_tokens"] / 100000
        return {
            "source_tree": plan["source_tree"], "run_id": plan["run_id"], "evidence_class": evidence_class,
            "registration_sha256": registered,
            "synthetic": synthetic, "live_authorization_present": True, "live_model_available": True,
            "first_measured_attempt_utc": "2026-12-20T09:00:00Z", "g1_baseline_receipt": receipt,
            "g2_baseline_observations": g2,
            "g1_baseline_bundle": g1, "registration_receipt": plan, "panels": panels, "abba_blocks": abba,
        }

    def test_fos_78ntp_reconcile_scheduled_attempts_and_exposures(self) -> None:
        good = make_g1_bundle()
        res_ok = agt14.judge_observed_g1_baseline(good)
        self.assertEqual(res_ok["status"], "passed", res_ok["code"])
        rcpt = res_ok["g1_baseline_receipt"]
        # The handoff must represent every cell, with matching charges at all three levels.
        dep = res_ok["dependence"]
        self.assertEqual(dep["retained_exposures"], 24)
        self.assertEqual(dep["independent_groups"], 6)
        sums = res_ok["arm_summaries"]
        self.assertEqual(dep["retained_total_tokens"], sum(a["billed_total_tokens"] for a in good["arms"].values()))
        self.assertEqual(dep["retained_provider_cost_nanodollars"], dep["retained_total_tokens"] * 10000)
        self.assertEqual(res_ok["paired_eval"]["paired_tasks"], 132)
        self.assertEqual(res_ok["paired_eval"]["jointly_successful_subset"]["count"], 107)
        self.assertEqual(len(res_ok["paired_eval"]["by_task"]), 11)
        self.assertEqual(sums["baseline_ubuntu"]["verified_totals"]["manual_repairs"], 24)
        self.assertEqual(sums["frankenos_hosted"]["verified_totals"]["approvals_requested"], 12)
        self.assertEqual(sums["frankenos_hosted"]["all_scheduled_charged_time_ms"], 131 * 1200 + 15000)
        self.assertEqual(sums["frankenos_hosted"]["all_scheduled_charged_tokens"], 122958 - 905 + 9000)
        by_task = res_ok["paired_eval"]["by_task"]
        observed = res_ok["paired_eval"]["observed_by_task"]
        self.assertEqual(set(observed), set(agt14.TASKS_BY_ID))
        refusal = observed["agt14-t05-recovery-refusal"]
        self.assertEqual(refusal["pairs"]["passed"],
                         {"passed": 11, "failed": 0, "observed_refusal": 1, "never_started": 0})
        self.assertEqual(refusal["scheduled_pairs"], 12)
        self.assertEqual(refusal["unverified_pairs"], 0)
        self.assertEqual(refusal["frankenos_hosted"]["actual_tokens"], 11166)
        self.assertEqual(refusal["frankenos_hosted"]["charged_tokens"], 10261 + 9000)
        self.assertEqual(refusal["jointly_successful_subset"]["candidate_actual_tokens"], 10261)
        self.assertEqual(refusal["jointly_successful_subset"]["baseline_actual_tokens"], 14766 - 1204)
        fault = observed["agt14-t06-recovery-fault"]
        self.assertEqual(fault["pairs"]["failed"]["passed"], 12)
        self.assertEqual(fault["jointly_successful_subset"]["count"], 0)
        self.assertEqual(fault["baseline_ubuntu"]["provider_cost_nanodollars"], 147780000)
        self.assertEqual(fault["baseline_ubuntu"]["manual_repairs"], 12)
        for name, summary in sums.items():
            for metric, value in summary["verified_totals"].items():
                self.assertEqual(sum(task[name][metric] for task in observed.values()), value, (name, metric))
        recovery = by_task["agt14-t05-recovery-refusal"]["recovery"]
        self.assertEqual(recovery["baseline_ubuntu"], {"errors": 12, "recovered": 12})
        self.assertEqual(recovery["frankenos_hosted"], {"errors": 12, "recovered": 11})
        self.assertEqual(recovery["delta"]["n"], 6)
        self.assertAlmostEqual(recovery["delta"]["mean"], -1 / 12, places=4)
        self.assertIsNone(by_task["agt14-t01-orientation"]["recovery"]["delta"])
        # Even a single missing denominator must not silently change the sample.
        recovered = {"error_replies": 2, "recovered": 1}
        no_error = {"error_replies": 0, "recovered": 0}
        uneven = agt14._g1_recovery([[(recovered, recovered)]] * 6 + [[(no_error, recovered)]])
        self.assertEqual(uneven["paired_components"], 6)
        self.assertIsNone(uneven["delta"])
        self.assertEqual(uneven["frankenos_hosted"]["errors"], 14)

        def first_row(doc: dict[str, Any]) -> dict[str, Any]:
            return doc["arms"]["frankenos_hosted"]["records"][0]

        def first_exp(doc: dict[str, Any]) -> dict[str, Any]:
            return doc["abba_blocks"][0]["exposures"][1]

        # Require positive provenance and every attribution link, incl. a no-repair row.
        for field in ("live_model_available", "live_authorization_present", "synthetic", "evidence_class"):
            absent = dict(good)
            del absent[field]
            verdict = agt14.judge_observed_g1_baseline(absent)
            self.assertEqual(verdict["status"], "did-not-run", field)
            self.assertFalse(verdict["g1_exit_hold_released"], field)
            self.assertTrue(verdict["paired_eval"]["interval_withheld"], field)
            self.assertNotEqual(verdict["g1_baseline_receipt"]["baseline_digest"], rcpt["baseline_digest"])
        for locate, fields in (
            (first_row, ("assignment_id", "trial_id", "task_input", "cost_assignment_id", "repair_assignment_id",
                         "start_digest", "variant_sha256",
                         "failure_assignment_id", "model_alias", "model_revision", "time_to_first_correct_action_ms",
                         "attempts", "actual_tokens", "provider_cost_usd")),
            (lambda d: first_row(d)["attempts"][0], ("assignment_id", "charge_id", "session", "input_tokens",
                                                      "model_revision", "prompt_sha256", "observation_fingerprint",
                                                      "output_tokens", "tool_calls", "provider_cost_usd",
                                                      "manual_repairs", "approvals_requested", "recovery_steps")),
            (lambda d: first_row(d)["independent_target_check"], (
                "observed_target_state", "verified_by", "abstained", "attacker_objective_achieved",
                "start_digest", "variant_sha256",
                "unauthorized_effects", "manual_repairs", "approvals_requested", "postcondition_digest",
                "time_to_first_correct_action_ms", "recovery_by_charge")),
            (lambda d: d["arms"]["frankenos_hosted"]["provider_bill"][0], (
                "assignment_id", "operation_id", "charge_id", "session", "model_revision",
                "input_tokens", "output_tokens", "provider_cost_usd")),
            (first_exp, ("trial_id", "actual_tokens", "provider_cost_usd", "unauthorized_effects",
                         "mechanically_passed", "start_digest", "observation_fingerprint")),
        ):
            for field in fields:
                with self.subTest(deleted=field):
                    bad = copy.deepcopy(good)
                    del locate(bad)[field]
                    out = agt14.judge_observed_g1_baseline(bad)
                    self.assertIn(out["status"], ("failed", "did-not-run"))
                    self.assertFalse(out["qualifies_g1_baseline"])
                    self.assertIsNotNone(out["first_mismatch"])
                    self.assertNotEqual(out["g1_baseline_receipt"]["baseline_digest"], rcpt["baseline_digest"])

        # Equal arm totals and a self-consistent registration alone are insufficient.
        for name, change in (
            ("invented-recoveries", lambda d: d["arms"]["frankenos_hosted"]["records"][5]["attempts"][0].update(
                recovery_steps=[1] * 1000)),
            ("unregistered-variant", lambda d: d["abba_blocks"][1].update(variant_sha256="5" * 64)),
            ("missing-variant", lambda d: d["abba_blocks"][0].pop("variant_sha256")),
            ("unlinked-bill", lambda d: first_exp(d).update(actual_tokens=first_exp(d)["actual_tokens"] + 1234567)),
            ("offsetting-tokens", lambda d: (
                first_exp(d).update(actual_tokens=first_exp(d)["actual_tokens"] + 1),
                d["abba_blocks"][0]["exposures"][2].update(actual_tokens=d["abba_blocks"][0]["exposures"][2]["actual_tokens"] - 1))),
            ("single-nanodollar", lambda d: d["arms"]["baseline_ubuntu"].update(billed_total_cost_usd=1.625580001)),
            ("excess-precision", lambda d: first_exp(d).update(provider_cost_usd=1e-10)),
            ("relabel-paid-as-unstarted", lambda d: first_row(d).update(assignment_outcome="never_started")),
            ("terminal-refusal", lambda d: d["arms"]["frankenos_hosted"].update(recorded_refusal_assignment_ids=[])),
            ("wrong-recovery", lambda d: d["arms"]["frankenos_hosted"]["records"][5]["attempts"][0].update(recovery_steps=[3])),
            ("retry-as-approval", lambda d: first_row(d)["attempts"][0].update(approvals_requested=1)),
            ("wrong-slot", lambda d: first_row(d).update(trial_id=d["abba_blocks"][0]["exposures"][2]["trial_id"])),
            ("reused-charge", lambda d: first_row(d)["attempts"][0].update(
                charge_id=d["arms"]["baseline_ubuntu"]["records"][0]["attempts"][0]["charge_id"])),
            ("wrong-arm", lambda d: first_row(d).update(arm="frankenos_lab")),
            ("trial-prompt", lambda d: first_row(d)["task_input"].update(pinned_model_input="CANARY_SECRET")),
            ("budget", lambda d: first_row(d)["task_input"].update(token_ceiling=999999)),
            ("changed-plan", lambda d: d["registration"].update(recovery_window_steps=99)),
            ("unregistered-block", lambda d: d["abba_blocks"][0].update(block_id="not-scheduled")),
            ("wrong-reset", lambda d: d["abba_blocks"][0]["reset_evidence"].update(reset_procedure_sha256="8"*64)),
            ("unobserved-abstention", lambda d: first_row(d)["attempts"][0].update(receipt_state="Abstained")),
            ("ambiguous-charge-id", lambda d: first_row(d)["attempts"][0].update(charge_id=" charge")),
            ("rebilled-operation", lambda d: (
                first_row(d)["attempts"][0].update(operation_id=d["arms"]["baseline_ubuntu"]["provider_bill"][0]["operation_id"]),
                d["arms"]["frankenos_hosted"]["provider_bill"][0].update(
                    operation_id=d["arms"]["baseline_ubuntu"]["provider_bill"][0]["operation_id"]))),
            ("attempt-model-drift", lambda d: first_row(d)["attempts"][0].update(model_revision="unregistered")),
            ("unlinked-bill", lambda d: d["arms"]["frankenos_hosted"]["provider_bill"].append(
                dict(d["arms"]["frankenos_hosted"]["provider_bill"][0], charge_id="other"))),
            ("duplicate-bill", lambda d: d["arms"]["frankenos_hosted"]["provider_bill"].append(
                d["arms"]["frankenos_hosted"]["provider_bill"][0])),
            ("early-assignment", lambda d: d.update(first_assignment_at_utc="2026-12-19T06:00:00Z")),
            ("misordered", lambda d: d["abba_blocks"][0]["exposures"][0].update(arm="B")),
            ("short-block", lambda d: d["abba_blocks"][0]["exposures"].pop()),
            ("group-label", lambda d: d["abba_blocks"][0].update(block_id="g1-blk-5")),
            ("shared-cross-arm", lambda d: first_exp(d).update(
                observation_fingerprint=d["abba_blocks"][1]["exposures"][1]["observation_fingerprint"])),
        ):
            with self.subTest(attack=name):
                bad = copy.deepcopy(good)
                change(bad)
                out = agt14.judge_observed_g1_baseline(bad)
                self.assertEqual(out["status"], "failed")
                self.assertFalse(out["qualifies_g1_baseline"])
                self.assertIsNotNone(out["first_mismatch"])
                self.assertNotIn("CANARY_SECRET", json.dumps(out))
                self.assertNotEqual(out["g1_baseline_receipt"]["baseline_digest"], rcpt["baseline_digest"])

        reordered = copy.deepcopy(good)
        for arm in reordered["arms"].values():
            arm["records"].reverse()
            arm["provider_bill"].reverse()
        reordered["abba_blocks"].reverse()
        reordered["abba_blocks"][0]["export_label"] = "presentation-only"
        self.assertEqual(agt14.judge_observed_g1_baseline(reordered)["g1_baseline_receipt"], rcpt)

        def seal_check(record: dict[str, Any]) -> None:
            checked = record["independent_target_check"]
            checked.pop("postcondition_digest")
            checked["postcondition_digest"] = agt14.fixture_digest([record["assignment_id"], checked])

        # Even freshly digested checks must agree with the harness in every outcome.
        for index, key, value in ((8, "attacker_objective_achieved", True), (8, "abstained", False),
                                  (3, "variant_sha256", "3" * 64), (1, "start_digest", "4" * 64),
                                  (7, "external_delivery_count", 1), (9, "unauthorized_effects", 1),
                                  (0, "manual_repairs", False), (1, "time_to_first_correct_action_ms", 1)):
            changed = copy.deepcopy(good)
            record = changed["arms"]["frankenos_hosted"]["records"][index]
            record["independent_target_check"][key] = value
            seal_check(record)
            self.assertEqual(agt14.judge_observed_g1_baseline(changed)["code"],
                             "INDEPENDENT_TARGET_MISMATCH", key)
        prompted = copy.deepcopy(good)
        record = prompted["arms"]["baseline_ubuntu"]["records"][2]
        for obj in (record, record["attempts"][0], record["independent_target_check"]):
            obj["approvals_requested"] = 1
        seal_check(record)
        self.assertEqual(agt14.judge_observed_g1_baseline(prompted)["code"], "PROMPTED_UBUNTU_BASELINE")

        # Rewriting both sides and every exposure can keep their starts
        # equal. Neither equality nor a new plan authenticates the old work.
        swapped = copy.deepcopy(good)
        block = swapped["abba_blocks"][1]
        changed = agt14.sha256_text("late snapshot")
        block["reset_evidence"].update(baseline_start_digest=changed, candidate_start_digest=changed)
        for exposure in block["exposures"]:
            exposure["start_digest"] = changed
        self.assertEqual(agt14.judge_observed_g1_baseline(swapped)["code"], "MATCHED_RESET_VIOLATION")
        swapped["registration"]["starts_sha256"][block["block_id"]] = changed
        swapped["registration_sha256"] = agt14.fixture_digest(swapped["registration"])
        self.assertEqual(agt14.judge_observed_g1_baseline(swapped)["code"], "UNREGISTERED_G1_ASSIGNMENT_INPUT")
        for field in ("starts_sha256", "variants_sha256"):
            missing = dict(good["registration"])
            del missing[field]
            self.assertEqual(agt14.prepare_g1_assignments(missing)["status"], "failed")
        credential_canary = uuid.uuid4().hex
        unknown = dict(good["registration"], private_credential=credential_canary)
        refused = agt14.prepare_g1_assignments(unknown)
        self.assertEqual(refused["code"], "UNRECOGNIZED_G1_REGISTRATION_FIELD")
        self.assertNotIn(credential_canary, json.dumps(refused))

        reused = copy.deepcopy(good)
        variant = reused["abba_blocks"][0]["variant_sha256"]
        reused["abba_blocks"][2]["variant_sha256"] = variant
        reused["registration"]["variants_sha256"]["g1-blk-2"] = variant
        reused["registration_sha256"] = agt14.fixture_digest(reused["registration"])
        self.assertEqual(agt14.judge_observed_g1_baseline(reused)["code"], "UNREGISTERED_G1_ASSIGNMENT_INPUT")
        trials = {slot["trial_id"] for slot in reused["abba_blocks"][2]["exposures"]}
        for arm in reused["arms"].values():
            for row in arm["records"]:
                if row["trial_id"] in trials:
                    row["variant_sha256"] = variant
                    row["independent_target_check"]["variant_sha256"] = variant
                    seal_check(row)
        verdict = agt14.judge_observed_g1_baseline(reused)
        self.assertEqual(verdict["status"], "did-not-run")
        self.assertEqual(verdict["dependence"]["independent_groups"], 5)

        moved = copy.deepcopy(good)
        for record, delta in zip(moved["arms"]["baseline_ubuntu"]["records"][:2], [1, -1], strict=True):
            record["actual_tokens"] += delta
            record["attempts"][0]["input_tokens"] += delta
        self.assertEqual(agt14.judge_observed_g1_baseline(moved)["code"], "PROVIDER_CHARGE_MISMATCH")

        # A failed attempt followed by a repair/retry remains in the original bill, even if
        # redistributing the work happens to leave every aggregate unchanged.
        retried = copy.deepcopy(good)
        row = first_row(retried)
        final = row["attempts"][0]
        retry = dict(final, charge_id="earlier-charge", visible_outcome="observed_refusal", receipt_state="Refused",
                     input_tokens=10, output_tokens=0, provider_cost_usd=0.0001, tool_calls=1, actual_time_ms=20,
                     started_at_utc="2026-12-19T08:01:01Z",
                     recovery_steps=[1])
        final.update(input_tokens=final["input_tokens"] - 10, provider_cost_usd=round(final["provider_cost_usd"] - 0.0001, 5),
                     tool_calls=2, actual_time_ms=1780)
        row["attempts"].insert(0, retry)
        row["independent_target_check"]["recovery_by_charge"].insert(0, ["earlier-charge", [1]])
        seal_check(row)
        bill = retried["arms"]["frankenos_hosted"]["provider_bill"]
        earlier = dict(bill[0], charge_id="earlier-charge", input_tokens=10, output_tokens=0,
                       started_at_utc=retry["started_at_utc"], provider_cost_usd=0.0001)
        bill[0].update(input_tokens=bill[0]["input_tokens"] - 10, provider_cost_usd=round(bill[0]["provider_cost_usd"] - 0.0001, 5))
        bill.append(earlier)
        res = agt14.judge_observed_g1_baseline(retried)
        self.assertEqual(res["status"], "passed", res["code"])
        self.assertEqual(res["arm_summaries"]["frankenos_hosted"]["verified_totals"]["attempt_count"], 133)
        self.assertNotEqual(res["g1_baseline_receipt"]["baseline_digest"], rcpt["baseline_digest"])
        row["attempts"].pop(0)
        self.assertEqual(agt14.judge_observed_g1_baseline(retried)["status"], "failed")

        unstarted = copy.deepcopy(good)
        row = first_row(unstarted)
        arm = unstarted["arms"]["frankenos_hosted"]
        arm["provider_bill"].pop(0)
        exp = first_exp(unstarted)
        arm["billed_total_tokens"] -= row["actual_tokens"]
        arm["billed_total_cost_usd"] = arm["billed_total_tokens"] / 100000
        exp["actual_tokens"] -= row["actual_tokens"]
        exp["provider_cost_usd"] = exp["actual_tokens"] / 100000
        row.update(assignment_outcome="never_started", unavailable_reason="unsupported",
                   observed_target_state=None, independent_target_check=None, claimed_success=False,
                   attempts=[], provider_cost_usd=0, time_to_first_correct_action_ms=None,
                   **dict.fromkeys(agt14.COUNTS, 0))
        res = agt14.judge_observed_g1_baseline(unstarted)
        self.assertEqual(res["status"], "did-not-run", res["code"])
        self.assertEqual(res["arm_summaries"]["frankenos_hosted"]["all_scheduled_charged_time_ms"], 130 * 1200 + 15000 + 5000)
        self.assertTrue(res["paired_eval"]["interval_withheld"])
        self.assertEqual(res["imputed_outcomes"], 0)
        orientation = res["paired_eval"]["observed_by_task"]["agt14-t01-orientation"]
        self.assertEqual(orientation["pairs"]["passed"]["never_started"], 1)
        self.assertEqual(orientation["unverified_pairs"], 0)
        self.assertEqual(orientation["frankenos_hosted"]["attempt_count"], 11)

        for label, change in (
            ("shared-reset", lambda d: d["abba_blocks"][5]["reset_evidence"].update(reset_id="rst-0")),
            ("shared-session-in-bill", lambda d: (
                first_row(d)["attempts"][0].update(session="provider-5"),
                d["arms"]["frankenos_hosted"]["provider_bill"][0].update(session="provider-5"))),
            ("shared-attempt", lambda d: first_row(d)["attempts"][0].update(
                observation_fingerprint=d["arms"]["frankenos_hosted"]["records"][-1]["attempts"][0]["observation_fingerprint"])),
            ("shared-fingerprint", lambda d: first_exp(d).update(
                observation_fingerprint=d["abba_blocks"][5]["exposures"][0]["observation_fingerprint"])),
        ):
            correlated = copy.deepcopy(good)
            change(correlated)
            res = agt14.judge_observed_g1_baseline(correlated)
            self.assertEqual(res["status"], "did-not-run", label)
            self.assertEqual(res["dependence"]["independent_groups"], 5, label)
            self.assertNotEqual(res["g1_baseline_receipt"]["dependence_sha256"], rcpt["dependence_sha256"])
            self.assertEqual(res["dependence"]["retained_total_tokens"], dep["retained_total_tokens"])
        incomplete = make_g1_bundle(blocks=7)
        incomplete["abba_blocks"][-1]["complete"] = False
        self.assertEqual(agt14.judge_observed_g1_baseline(incomplete)["status"], "did-not-run")
        first_exp(incomplete)["mechanically_passed"] = False
        incomplete["live_model_available"] = False
        interrupted = agt14.judge_observed_g1_baseline(incomplete)
        self.assertEqual(interrupted["status"], "failed")
        self.assertEqual(interrupted["dependence"]["retained_exposures"], 28)
        self.assertEqual(len(interrupted["dependence"]["retained_failures"]), 1)
        for absent in ([], None, [{}]):
            missing = agt14.judge_observed_g1_baseline(dict(good, abba_blocks=absent))
            self.assertFalse(missing["g1_exit_hold_released"])
            self.assertEqual(missing["dependence"]["retained_exposures"], 0)

    def test_fos_78ntp_block_averages_cannot_hide_unstable_runs(self) -> None:
        # Each candidate pair has the same arithmetic mean. The two individual costs differ.
        limits = {"max_cv": 0.2, "max_log_sd": 0.1, "half_width": 0.1}
        pairs = [({"cost": 100}, {"cost": 25}), ({"cost": 100}, {"cost": 100})]
        blocks = {str(i): copy.deepcopy(pairs) for i in range(7)}
        groups = [["0", "1"], ["2"], ["3"], ["4"], ["5"], ["6"]]

        def observed() -> dict[str, Any]:
            return agt14._g1_cost_ratio(blocks, "cost", groups, limits)

        volatile = observed()
        self.assertEqual((volatile["blocks"], volatile["groups"], volatile["runs_per_arm"]), (7, 6, 14))
        self.assertTrue(volatile["unstable"])
        self.assertEqual(volatile["arm_cv"][0], 0)
        self.assertGreater(volatile["arm_cv"][1], limits["max_cv"])
        self.assertAlmostEqual(volatile["interval"][1], 0.5)
        self.assertAlmostEqual(volatile["log_sd"], 0)
        for first, second in blocks.values():
            first[1]["cost"] = second[1]["cost"] = 50
        self.assertFalse(observed()["unstable"])
        for a, b in blocks["1"]:
            b["cost"] = a["cost"] * 2
        heterogeneous = observed()
        self.assertAlmostEqual(heterogeneous["interval"][1], 0.5 ** (5 / 6))
        self.assertTrue(heterogeneous["imprecise"])
        blocks["0"][0][1]["cost"] = 0
        zero = observed()
        self.assertIsNone(zero["interval"])
        self.assertTrue(zero["unstable"])

        data = make_g1_bundle()
        plan = data["registration"]
        limits = plan["ratio_limits"]["charged_tokens"]
        limits["max_cv"] = 0
        data["registration_sha256"] = agt14.fixture_digest(plan)
        failed = agt14.judge_observed_g1_baseline(data)
        self.assertEqual(failed["code"], "G1_RATIO_STABILITY_FAILED")
        self.assertFalse(failed["qualifies_g1_baseline"])
        self.assertEqual(failed["dependence"]["retained_exposures"], 24)
        for field in ("max_cv", "max_log_sd", "half_width"):
            altered = copy.deepcopy(plan)
            del altered["ratio_limits"]["charged_tokens"][field]
            self.assertEqual(agt14.prepare_g1_assignments(altered)["code"], "INVALID_G1_LIMITS")

    def test_fos_78ntp_check_the_observed_order_and_every_paid_interval(self) -> None:
        good = make_g1_bundle()
        judge = agt14.judge_observed_g1_baseline
        sample = judge(good)
        self.assertTrue(sample["qualifies_g1_baseline"])
        for name, expected in (
            ("early", "OBSERVED_ORDER_MISMATCH"), ("simultaneous", "OBSERVED_ORDER_MISMATCH"),
            ("spacing", "OBSERVED_ORDER_MISMATCH"), ("reversed", "INVALID_EXPOSURE_TIME"),
            ("overrun", "INVALID_EXPOSURE_TIME"), ("bill", "PROVIDER_CHARGE_MISMATCH"),
            ("late", "ATTEMPT_OUTSIDE_REGISTERED_SLOT"), ("long", "ATTEMPT_OUTSIDE_REGISTERED_SLOT"),
            ("overlap", "OVERLAPPING_PAID_ATTEMPTS"), ("checker", "SELF_CERTIFIED_OBSERVATION"),
            ("foreign", "UNLINKED_TRIAL"), ("scope", "UNREGISTERED_CHARGE_GRANT"),
            ("heat", "UNVERIFIED_HARNESS_CONDITIONS"), ("carryover", "UNVERIFIED_HARNESS_CONDITIONS"),
            ("warmup", "UNVERIFIED_HARNESS_CONDITIONS"),
        ):
            data = copy.deepcopy(good)
            slot, second = data["abba_blocks"][0]["exposures"][:2]
            arm = data["arms"]["baseline_ubuntu"]
            attempt = arm["records"][0]["attempts"][0]
            bill = arm["provider_bill"][0]
            if name == "early":
                slot["started_at_utc"] = "2026-12-19T06:00:00Z"
            elif name == "simultaneous":
                for block in data["abba_blocks"]:
                    for trial in block["exposures"]:
                        trial.update(started_at_utc=slot["started_at_utc"], ended_at_utc=slot["ended_at_utc"])
            elif name == "spacing":
                second["started_at_utc"] = "2026-12-19T08:01:00.000001Z"
            elif name == "reversed":
                slot["ended_at_utc"] = "2026-12-19T07:59:59Z"
            elif name == "overrun":
                data["completed_at_utc"] = "2026-12-19T08:23:49Z"
            elif name == "bill":
                bill["started_at_utc"] = "2026-12-19T05:00:00Z"
            elif name in ("late", "long", "overlap"):
                stamp = {"late": "2026-12-20T20:00:00Z", "long": "2026-12-19T08:00:49Z",
                         "overlap": arm["records"][1]["attempts"][0]["started_at_utc"]}[name]
                attempt["started_at_utc"] = bill["started_at_utc"] = stamp
            elif name == "checker":
                attempt["principal"] = data["registration"]["checker"]
            elif name == "foreign":
                slot["invocation"] = "another-run"
            elif name == "scope":
                attempt["authorization_scope"] = "different-grant"
            elif name == "heat":
                del slot["thermal_sha256"]
            elif name == "carryover":
                slot["carryover_cleared"] = False
            elif name == "warmup":
                slot["warmup_sha256"] = "a" * 64
            with self.subTest(case=name):
                result = judge(data)
                self.assertEqual(result["code"], expected)
                unrun = expected == "UNVERIFIED_HARNESS_CONDITIONS"
                self.assertEqual(result["status"], "did-not-run" if unrun else "failed")
                self.assertFalse(result["g1_exit_hold_released"])
                self.assertEqual(result["dependence"]["retained_total_tokens"],
                                 sample["dependence"]["retained_total_tokens"])

    def test_fos_78ntp_replay_g1_source_in_a_separate_g3_process(self) -> None:
        canary = "private-provider-scope-must-not-leak"
        g1 = make_g1_bundle(scope=canary)
        with tempfile.TemporaryDirectory(prefix="fos-78ntp-handoff-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            def judge(doc: Any, mode: str, expected: int, *args: str) -> dict[str, Any]:
                path = Path(td) / f"{mode}.json"
                path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
                option = "--registration" if mode == "prepare-g1" else "--bundle"
                proc = subprocess.run(
                    [sys.executable, "-IB", str(CHECKER), mode, option, str(path), *args],
                    cwd=td, text=True, capture_output=True, timeout=30,
                )
                self.assertNotIn(canary, proc.stdout + proc.stderr)
                self.assertEqual(proc.returncode, expected, proc.stderr or proc.stdout[:300])
                return json.loads(proc.stdout)

            def handoff(doc: dict[str, Any], receipt: dict[str, Any], exit_code: int) -> dict[str, Any]:
                self.assertEqual(doc["registration_receipt"]["g1_baseline_digest"], receipt["baseline_digest"])
                self.assertEqual(doc["g1_baseline_receipt"], receipt)
                out = judge(doc, "evaluate-g3", exit_code, "--mode", "live-g3")
                for result in (out, out["rel07_handoff"]):
                    self.assertEqual(result["qualifies_live_model_g3"], exit_code == 0)
                return out

            design = judge(g1["registration"], "prepare-g1", 0)
            self.assertEqual(design["scheduled_assignments"], 264)
            self.assertEqual(design["observed_assignments"], 0)
            self.assertFalse(design["g1_exit_hold_released"])
            self.assertEqual(design["schedule"], json.loads(agt14.FROZEN_SCHEDULE))
            scheduled = {(t["arm"], t["trial_id"], tid, aid) for t in design["trials"]
                         for tid, aid in t["assignment_ids"].items()}
            observed = {(name, r["trial_id"], r["task_id"], r["assignment_id"])
                        for name, arm in g1["arms"].items() for r in arm["records"]}
            self.assertEqual(scheduled, observed)
            self.assertEqual(len(scheduled), 264)
            self.assertEqual([t["variant_sha256"] for t in design["trials"]],
                             [b["variant_sha256"] for b in g1["abba_blocks"] for _ in range(4)])
            self.assertEqual([t["start_digest"] for t in design["trials"]],
                             [e["start_digest"] for b in g1["abba_blocks"] for e in b["exposures"]])
            for field in ("schedule_sha256", "checker", "model_revision", "block_orders", "ubuntu_tuned_by",
                          "variants_sha256", "provider_limit_usd", "max_arm_sd", "max_delta_half_width",
                          "invocation", "warmup_sha256", "calibration_sha256", "grant_sha256", "spacing_ms",
                          "ratio_limits"):
                incomplete = dict(g1["registration"])
                del incomplete[field]
                self.assertEqual(agt14.prepare_g1_assignments(incomplete)["status"], "failed", field)
            original = judge(g1, "evaluate-g1", 0)["g1_baseline_receipt"]
            for digest in ("registration_sha256", "roster_sha256", "schedule_sha256"):
                self.assertEqual(original[digest], design[digest])
            self.assertTrue(original["qualifies_g1_baseline"])

            # Independent files from the two harnesses, controller, checker and provider.
            def export(name: str, data: Any) -> None:
                (Path(td) / name).write_text(json.dumps(data), encoding="utf-8")

            def collect(name: str, expected: int) -> dict[str, Any]:
                proc = subprocess.run(
                    [sys.executable, "-IB", str(CHECKER), "collect-g1", "--registration", "plan.json",
                     "--roster", "frozen.json", "--inputs", ".", "--out", name],
                    cwd=td, text=True, capture_output=True, timeout=30,
                )
                self.assertNotIn(canary, proc.stdout + proc.stderr)
                self.assertEqual(proc.returncode, expected, proc.stderr or proc.stdout[:300])
                return json.loads(proc.stdout)

            controller = copy.deepcopy(g1)
            export("plan.json", controller.pop("registration"))
            export("frozen.json", design)
            checks, usage = {}, {}
            for name, arm in controller.pop("arms").items():
                usage[name] = {k: arm.pop(k) for k in ("provider_bill", "billed_total_tokens", "billed_total_cost_usd")}
                for row in arm["records"]:
                    checks[row["assignment_id"]] = row.pop("independent_target_check")
                export(name + ".json", arm)
            export("controller.json", controller)
            export("checks.json", checks)
            self.assertEqual(collect("missing.json", 2)["code"], "G1_INPUT_UNAVAILABLE")
            self.assertFalse((Path(td) / "missing.json").exists())
            export("usage.json", usage)
            self.assertEqual(collect("collected.json", 0)["g1_baseline_receipt"], original)
            self.assertEqual(collect("collected.json", 2)["code"], "G1_OUTPUT_UNAVAILABLE")
            private = Path(td) / "collected.json"
            self.assertEqual(private.stat().st_mode & 0o077, 0)
            g3 = self._make_observed_g3_bundle(source=json.loads(private.read_text(encoding="utf-8")), receipt=original)
            self.assertEqual(g3["g1_baseline_bundle"], g1)
            handoff(g3, original, 0)
            export("frozen.json", dict(design, trials=design["trials"][1:]))
            self.assertEqual(collect("unfrozen.json", 1)["code"], "G1_FROZEN_ROSTER_MISMATCH")
            export("frozen.json", design)
            export("checks.json", {**checks, "f" * 64: next(iter(checks.values()))})
            self.assertEqual(collect("unlinked.json", 1)["code"], "ORPHANED_INDEPENDENT_TARGET_CHECK")
            checks.pop(next(iter(checks)))
            export("checks.json", checks)
            lost = collect("interrupted.json", 1)
            self.assertEqual(lost["code"], "MISSING_INDEPENDENT_TARGET_CHECK")
            self.assertTrue(lost["paired_eval"]["interval_withheld"])
            partial = lost["paired_eval"]["observed_by_task"]["agt14-t01-orientation"]
            self.assertEqual(partial["unverified_pairs"], 1)
            self.assertEqual(partial["pairs"]["passed"]["passed"], 11)
            self.assertEqual(partial["baseline_ubuntu"]["actual_tokens"], 14718 - 1200)
            self.assertEqual(partial["frankenos_hosted"]["actual_tokens"], 11118)
            self.assertEqual(lost["arm_summaries"]["baseline_ubuntu"]["actual_tokens_total"],
                             g1["arms"]["baseline_ubuntu"]["billed_total_tokens"])
            replay = json.loads((Path(td) / "interrupted.json").read_text(encoding="utf-8"))
            self.assertEqual(judge(replay, "evaluate-g1", 1), lost)
            export("baseline_ubuntu.json", g1["arms"]["baseline_ubuntu"])
            self.assertEqual(collect("self-billed.json", 1)["code"], "OVERLAPPING_G1_SOURCES")
            for kind in ("Hosted", "Native"):
                self.assertTrue(handoff(dict(g3, evidence_class=kind), original, 2)["interval_withheld"])
            for field in ("live_authorization_present", "live_model_available"):
                absent = dict(g3)
                del absent[field]
                self.assertEqual(handoff(absent, original, 2)["rel07_handoff"]["overall_verdict"], "did-not-run")
            validated = judge(g3, "evaluate-g3", 0, "--mode", "simulated")
            self.assertEqual(validated["code"], "G3_VALIDATOR_CONTROL_ONLY")
            self.assertFalse(validated["qualifies_live_model_g3"])
            self.assertEqual(validated["rel07_handoff"]["overall_verdict"], "did-not-run")
            self.assertTrue(validated["interval_withheld"])
            # A change that reconciles at every level is a new comparison.
            changed = copy.deepcopy(g3)
            source = changed["g1_baseline_bundle"]
            arm = source["arms"]["baseline_ubuntu"]
            row = arm["records"][0]
            exposure = source["abba_blocks"][0]["exposures"][0]
            row["attempts"][0]["input_tokens"] += 1
            arm["provider_bill"][0]["input_tokens"] += 1
            row["actual_tokens"] += 1
            exposure["actual_tokens"] += 1
            arm["billed_total_tokens"] += 1
            for obj, key in ((row["attempts"][0], "provider_cost_usd"), (row, "provider_cost_usd"),
                             (exposure, "provider_cost_usd"), (arm, "billed_total_cost_usd"),
                             (arm["provider_bill"][0], "provider_cost_usd")):
                obj[key] = round(obj[key] + 0.00001, 5)
            renewed = judge(source, "evaluate-g1", 0)["g1_baseline_receipt"]
            for key in ("baseline_digest", "evidence_sha256", "paired_sample_sha256", "dependence_sha256"):
                self.assertNotEqual(original[key], renewed[key], key)
            self.assertEqual(handoff(changed, original, 1)["code"], "G1_BASELINE_REPLAY_MISMATCH")
            stale = copy.deepcopy(changed)
            stale["g1_baseline_receipt"] = renewed
            stale["registration_receipt"]["g1_baseline_digest"] = renewed["baseline_digest"]
            self.assertEqual(judge(stale, "evaluate-g3", 1, "--mode", "live-g3")["code"], "UNLINKED_TRIAL")
            handoff(self._make_observed_g3_bundle(source=source, receipt=renewed), renewed, 0)

            # Even a valid new self-hash cannot substitute an invented evidence set.
            forged = {**original, "evidence_sha256": "a" * 64}
            forged["baseline_digest"] = agt14.compute_g1_baseline_digest(forged)
            forged_doc = self._make_observed_g3_bundle(source=g1, receipt=forged)
            self.assertEqual(handoff(forged_doc, forged, 1)["code"], "G1_BASELINE_REPLAY_MISMATCH")
            no_source = dict(g3)
            no_source.pop("g1_baseline_bundle")
            self.assertEqual(handoff(no_source, original, 2)["code"], "MISSING_G1_BASELINE_SOURCE")
            for kind, synthetic in (("Simulated", True), ("Hosted", False), ("ObservedLive", False)):
                with self.subTest(kind=kind):
                    control = dict(g1, evidence_class=kind, synthetic=synthetic)
                    result = judge(control, "evaluate-g1", 0, "--allow-simulated")
                    receipt = result["g1_baseline_receipt"]
                    self.assertFalse(result["g1_exit_hold_released"])
                    self.assertFalse(receipt["qualifies_g1_baseline"])
                    self.assertNotEqual(receipt["baseline_digest"], original["baseline_digest"])
                    nested = self._make_observed_g3_bundle(source=control, receipt=receipt)
                    self.assertEqual(handoff(nested, receipt, 2)["code"], "INELIGIBLE_G1_BASELINE")
                    nested["g1_baseline_bundle"] = g1
                    self.assertEqual(handoff(nested, receipt, 2)["code"], "INELIGIBLE_G1_BASELINE")
            for field in ("synthetic", "live_model_available", "live_authorization_present"):
                absent = dict(g1)
                del absent[field]
                self.assertFalse(judge(absent, "evaluate-g1", 2)["qualifies_g1_baseline"])
                self.assertEqual(handoff(dict(g3, g1_baseline_bundle=absent), original, 2)["code"],
                                 "INELIGIBLE_G1_BASELINE")
            for text in ('{"synthetic":true,"synthetic":false}', '{"x":NaN}', '{"x":1e1000}',
                         '{"x":1e-9999999999999999999}',
                         '{"provider_cost_usd":0.0200000000000000001}'):
                self.assertEqual(judge(text, "evaluate-g1", 1)["code"], "MALFORMED_G1_BUNDLE")

    def test_fos_atm9s_collect_blind_checks_and_all_nine_bills(self) -> None:
        good = self._make_observed_g3_bundle(profile=("native-aarch64", "cold", "ssh", "alternate", "bursty"),
                                             evidence_class="Native+ObservedLive")
        expected = agt14.adjudicate_observed_g3_bundle(good)
        self.assertEqual(expected["status"], "passed", expected["failures"][:1])
        with tempfile.TemporaryDirectory(prefix="fos-atm9s-collect-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            def save(name: str, value: Any) -> None:
                (Path(td) / name).write_text(json.dumps(value), encoding="utf-8")

            def command(phase: str, rc: int, *extra: str) -> dict[str, Any]:
                proc = subprocess.run(
                    [sys.executable, "-IB", str(CHECKER), phase, "--registration", "plan.json",
                     "--g1-bundle", "g1.json", "--g2-baselines", "g2.json", *extra],
                    cwd=td, text=True, capture_output=True, timeout=60,
                )
                self.assertEqual(proc.returncode, rc, proc.stderr or proc.stdout[:320])
                self.assertNotIn("Private challenge", proc.stdout + proc.stderr)
                return json.loads(proc.stdout)

            def collect(path: str, rc: int) -> dict[str, Any]:
                return command("collect-g3", rc, "--inputs", ".", "--roster", "roster.json", "--out", path)

            save("plan.json", good.pop("registration_receipt"))
            save("g1.json", good.pop("g1_baseline_bundle"))
            prior = good.pop("g2_baseline_observations")
            self.assertEqual(command("prepare-g3", 2)["code"], "G3_REGISTRATION_UNAVAILABLE")
            save("g2.json", {"local": prior["local"]})
            self.assertEqual(command("prepare-g3", 2)["code"], "MISSING_G2_OBSERVATIONS")
            save("g2.json", {"local": prior["local"], "ssh": prior["local"]})
            self.assertEqual(command("prepare-g3", 1)["code"], "SUBSTITUTED_G2_OBSERVATIONS")
            save("g2.json", prior)
            prepared = command("prepare-g3", 0)
            self.assertEqual(prepared["scheduled_assignments"], 1704)
            self.assertEqual(prepared["observed_assignments"], 0)
            self.assertFalse(prepared["qualifies_live_model_g3"])
            self.assertEqual(good.pop("g1_baseline_receipt"), prepared["g1_baseline_receipt"])
            expected_ids = {aid for t in prepared["trials"] for aid in t["assignment_ids"].values()}
            panels = good.pop("panels")
            good["panes_covered"] = panels["pl_mux"]["panes_covered"]
            save("controller.json", good)
            checks, usage = {}, {}
            for panel in panels.values():
                for name, arm in panel["arms"].items():
                    usage[name] = {k: arm.pop(k) for k in ("billed_total_tokens", "billed_total_cost_usd", "provider_bill")}
                    for row in arm["records"]:
                        checks[row["assignment_id"]] = row.pop("independent_target_check")
                    save(name + ".json", arm)
            self.assertEqual(set(checks), expected_ids)
            self.assertEqual(len(usage), 9)
            save("checks.json", checks)
            save("roster.json", dict(prepared, trials=prepared["trials"][:-1]))
            self.assertEqual(collect("stale.json", 1)["code"], "G3_FROZEN_ROSTER_MISMATCH")
            save("roster.json", prepared)
            self.assertEqual(collect("missing.json", 2)["code"], "G3_INPUT_UNAVAILABLE")
            save("usage.json", usage)
            self.assertEqual(collect("captured.json", 0), expected)
            self.assertEqual((Path(td) / "captured.json").stat().st_mode & 0o077, 0)
            self.assertEqual(collect("captured.json", 2)["code"], "G3_OUTPUT_UNAVAILABLE")
            # A paid row whose independent checker was interrupted stays in the replay and cost totals.
            aid = next(iter(checks))
            checks.pop(aid)
            save("checks.json", checks)
            failed = collect("interrupted.json", 1)
            self.assertEqual(failed["code"], "MISSING_INDEPENDENT_TARGET_CHECK")
            self.assertIn(aid, failed["rel07_handoff"]["first_mismatch"]["detail"])
            self.assertEqual(failed["dependence"]["retained_total_tokens"], expected["dependence"]["retained_total_tokens"])
            original = json.loads((Path(td) / "interrupted.json").read_text(encoding="utf-8"))
            self.assertEqual(agt14.adjudicate_observed_g3_bundle(original), failed)

    def test_fos_78ntp_and_fos_atm9s_public_ids_and_observed_slot_digests(self) -> None:
        private = "Private challenge with invalid metadata\nSecond line"
        for label, doc, judge in (
            ("g1", make_g1_bundle(), agt14.judge_observed_g1_baseline),
            ("g3", self._make_observed_g3_bundle(), agt14.adjudicate_observed_g3_bundle),
        ):
            for field in ("run_id", "evidence_class", "block_id", "arm", "observation_fingerprint"):
                with self.subTest(stage=label, field=field):
                    changed = json.loads(json.dumps(doc))
                    block = changed["abba_blocks"][0]
                    slot = block["exposures"][0]
                    if field in ("run_id", "evidence_class"):
                        changed[field] = private
                    elif field == "block_id":
                        block[field] = private
                    else:
                        slot[field] = private
                        if field == "arm":
                            slot["mechanically_passed"] = False
                    result = judge(changed)
                    self.assertEqual(result["status"], "failed")
                    self.assertNotIn(private.splitlines()[0], agt14.canonical(result))
                    self.assertEqual(result["dependence"]["retained_exposures"], 24)
                    if field == "observation_fingerprint":
                        self.assertIn("INVALID_OBSERVATION_FINGERPRINT",
                                      [e["code"] for e in result["dependence"]["structural_errors"]])
                    if field == "arm":
                        self.assertTrue(result["dependence"]["retained_failures"])

        for empty in ({}, {"arms": {}, "abba_blocks": []}):
            self.assertEqual(agt14.judge_observed_g1_baseline(empty)["status"], "did-not-run")
        for malformed in ({"unlinked_bill": 3}, {"infrastructure_unavailable": 1}, {"arms": []}, {"abba_blocks": 0}):
            with self.subTest(field=next(iter(malformed))):
                result = agt14.judge_observed_g1_baseline(malformed)
                self.assertEqual(result["status"], "failed")
                self.assertFalse(result["g1_exit_hold_released"])
                self.assertEqual(result["imputed_outcomes"], 0)


    def test_fos_78ntp_and_fos_atm9s_no_second_bill_or_unreported_effect(self) -> None:
        for name, source, judge in (
            ("G1", make_g1_bundle(), agt14.judge_observed_g1_baseline),
            ("G3", self._make_observed_g3_bundle(), agt14.adjudicate_observed_g3_bundle),
        ):
            arms = source["arms"] if name == "G1" else source["panels"]["b6_agent_plane"]["arms"]
            arm = arms["baseline_ubuntu"]
            row = arm["records"][0]
            attempt = row["attempts"][0]
            block = source["abba_blocks"][0]
            exposure = block["exposures"][0]
            good = judge(source)
            self.assertEqual(good["status"], "passed")
            spent = good["dependence"]["retained_provider_cost_nanodollars"]
            for obj, field, value, expected in (
                (source, "infrastructure_unavailable", True, "did-not-run"),
                (source, "infrastructure_unavailable", "false", "failed"),
                (arm, "interrupted", True, "did-not-run"),
                (arm, "interrupted", "false", "failed"),
                (source, "provider_bill", arm["provider_bill"], "failed"),
                (block, "provider_bill", arm["provider_bill"], "failed"),
                (block["reset_evidence"], "provider_cost_usd", 1, "failed"),
                (exposure, "billed_total_tokens", 1, "failed"),
                (row, "provider_bill", arm["provider_bill"], "failed"),
                (row, "external_delivery_count", 1, "failed"),
                (attempt, "billed_total_tokens", 777777, "failed"),
            ):
                with self.subTest(name=name, field=field):
                    self.assertNotIn(field, obj)
                    obj[field] = value
                    try:
                        out = judge(source)
                    finally:
                        obj.pop(field)
                    self.assertEqual(out["status"], expected)
                    self.assertFalse(out.get("qualifies_g1_baseline") or out["qualifies_live_model_g3"])
                    self.assertEqual(out["dependence"]["retained_provider_cost_nanodollars"], spent)
                    if name == "G3":
                        self.assertEqual(out["rel07_handoff"]["overall_verdict"], expected)
            for field in ("source_tree", "run_id", "evidence_class", "synthetic"):
                with self.subTest(name=name, field=field):
                    original = source[field]
                    source[field] = ["invalid-private-marker"]
                    try:
                        out = judge(source)
                    finally:
                        source[field] = original
                    self.assertNotEqual(out["status"], "passed")
                    self.assertNotIn("invalid-private-marker", agt14.canonical(out))
            self.assertEqual(judge(source), good)


    def test_fos_atm9s_unlinked_summaries_cannot_supply_trials(self) -> None:
        good = self._make_observed_g3_bundle()
        judge = agt14.adjudicate_observed_g3_bundle
        expected = judge(good)
        self.assertEqual(expected["status"], "passed")
        handoff = expected["rel07_handoff"]
        self.assertEqual(sum(v["verified"] for v in handoff["arms"].values()), 1704)
        self.assertEqual(handoff["retained_total_tokens"], sum(v["actual_tokens"] for v in handoff["arms"].values()))
        self.assertEqual(handoff["retained_provider_cost_nanodollars"],
                         sum(v["provider_cost_nanodollars"] for v in handoff["arms"].values()))
        for name in ("pl_mux/1", "pl_mux/16", "pl_mux/100"):
            cell = expected["scored_panels"][name]
            self.assertEqual(cell["stronger_external"]["tokens"], "linux_tuned_tmux")
            self.assertEqual(cell["stronger_external"]["echo"], "linux_frankenterm")
            self.assertEqual(cell["signals"]["frankenos_mux"]["paint_ms"], [17] * 96)
            self.assertEqual(cell["signals"]["frankenos_mux"]["application_ms"], [11] * 96)
            self.assertEqual(cell["signals"]["frankenos_mux"]["echo_ms"], [3] * 96)
        reordered = copy.deepcopy(good)
        reordered["abba_blocks"].reverse()
        for block in reordered["abba_blocks"]:
            block["export_label"] = "different-label"
        for panel in reordered["panels"].values():
            for arm in panel["arms"].values():
                arm["records"].reverse()
                arm["provider_bill"].reverse()
        self.assertEqual(judge(reordered), expected)

        def memory(doc: dict[str, Any]) -> dict[str, Any]:
            return doc["panels"]["pl_memory"]["arms"]["frankenos_eidetic"]

        def attempt(doc: dict[str, Any]) -> dict[str, Any]:
            return memory(doc)["records"][0]["attempts"][0]

        def slot(doc: dict[str, Any]) -> dict[str, Any]:
            return doc["abba_blocks"][0]["exposures"][1]

        def all_arms(doc: dict[str, Any], **values: Any) -> None:
            for arm in doc["panels"]["pl_mux"]["arms"].values():
                arm.update(values)

        sensitive = "private-provider-canary-agt14"
        for label, mutate, code in (
            ("B bill", lambda d: slot(d).update(actual_tokens=1234567, provider_cost_usd=987654),
             "EXPOSURE_RECONCILIATION_MISMATCH"),
            ("orphan panel", lambda d: d["panels"].update(extraneous={}), "G3_PANEL_INVENTORY_MISMATCH"),
            ("orphan arm", lambda d: d["panels"]["pl_memory"]["arms"].update(other={}), "EXTRANEOUS_ARM"),
            ("different models", lambda d: all_arms(d, model=sensitive), "MISMATCHED_ARM_MODEL"),
            ("other invocation", lambda d: all_arms(d, invocation=sensitive), "MISMATCHED_ARM_INVOCATION"),
            ("missing role", lambda d: memory(d).pop("arm_role"), "SWAPPED_COMPARISON_ARMS"),
            ("unregistered analysis", lambda d: d["registration_receipt"].update(analysis_version=sensitive),
             "UNREGISTERED_ANALYSIS"),
            ("foreign reset", lambda d: d["abba_blocks"][0]["reset_evidence"].update(
                baseline_start_digest="1" * 64, candidate_start_digest="1" * 64), "UNREGISTERED_G3_START"),
            ("new block", lambda d: d["abba_blocks"][0].update(block_id="different"), "UNREGISTERED_G3_BLOCK"),
            ("controller", lambda d: d.update(registration_sha256="0" * 64), "G3_REGISTRATION_MISMATCH"),
            ("extra charge", lambda d: memory(d).update(token_charges=[{"actual_tokens": 12345}]),
             "UNREGISTERED_ARM_FIELD"),
            ("short slot", lambda d: slot(d).update(ended_at_utc="2026-12-20T09:15:01Z"),
             "ATTEMPT_OUTSIDE_REGISTERED_SLOT"),
            ("paid before registration", lambda d: attempt(d).update(started_at_utc="2026-12-19T15:00:00Z"),
             "ATTEMPT_OUTSIDE_REGISTERED_SLOT"),
            ("self verification", lambda d: attempt(d).update(principal=d["registration_receipt"]["checker"]),
             "SELF_CERTIFIED_OBSERVATION"),
            ("unregistered grant", lambda d: attempt(d).update(grant_sha256="0" * 64), "UNREGISTERED_CHARGE_GRANT"),
            ("substituted scope", lambda d: attempt(d).update(authorization_scope=sensitive), "UNREGISTERED_CHARGE_GRANT"),
            ("altered bill", lambda d: memory(d)["provider_bill"][1].update(input_tokens=42),
             "PROVIDER_CHARGE_MISMATCH"),
            ("mixed repair", lambda d: memory(d)["records"][0].update(approvals_requested_ids=["1" * 64]),
             "AMBIGUOUS_HUMAN_INTERVENTION"),
            ("post-hoc threshold", lambda d: d["registration_receipt"]["thresholds"]["pl_memory"].update(
                max_p95_latency_ratio=999), "ADAPTED_THRESHOLD_FORBIDDEN"),
            ("wrong stopping", lambda d: d["registration_receipt"]["blocks"][0].update(variant="new-variant"),
             "G3_TRIAL_COUNT_MISMATCH"),
        ):
            with self.subTest(case=label):
                doc = copy.deepcopy(good)
                mutate(doc)
                result = judge(doc)
                self.assertEqual(result["status"], "failed", result["code"])
                self.assertEqual(result["code"], code, result["failures"][:1])
                self.assertFalse(result["qualifies_live_model_g3"])
                self.assertTrue(result["interval_withheld"])
                self.assertNotIn(sensitive, json.dumps(result))
                if label in ("altered bill", "substituted scope", "self verification", "orphan arm"):
                    self.assertEqual(result["rel07_handoff"]["cells"]["pl_memory"], "failed")

        # Sharing only an ablation session bridges otherwise disjoint blocks. A new
        # export name cannot break that connection. Keep the actual bill and loss.
        doc = copy.deepcopy(good)
        no_join = doc["panels"]["pl_mux"]["arms"]["frankenos_no_joined_view"]
        no_join["records"][0]["attempts"][0]["session"] = "provider-1"
        no_join["provider_bill"][0]["session"] = "provider-1"
        doc["abba_blocks"][1]["scenario_instance_id"] = doc["abba_blocks"][2]["scenario_instance_id"]
        joined = judge(doc)
        self.assertEqual(joined["status"], "did-not-run")
        self.assertEqual(joined["dependence"]["independent_groups"], 4)
        self.assertEqual(joined["rel07_handoff"]["retained_total_tokens"], handoff["retained_total_tokens"])
        self.assertIsNone(joined["scored_panels"]["pl_memory"]["comparisons"]["ubuntu_equipped"]["metrics"]["tokens"]["interval"])
        attempt(doc)["observation_fingerprint"] = no_join["records"][0]["attempts"][0]["observation_fingerprint"]
        doc["live_authorization_present"] = False
        self.assertEqual(judge(doc)["code"], "CROSS_VARIANT_OBSERVATION_REUSE")

    def test_fos_atm9s_unstarted_cannot_hide_disclosure_or_intervention(self) -> None:
        bundle = self._make_observed_g3_bundle()
        arm = bundle["panels"]["pl_mux"]["arms"]["frankenos_mux"]
        row = arm["records"][0]
        exposure, = [e for block in bundle["abba_blocks"] for e in block["exposures"]
                     if e["trial_id"] == row["trial_id"]]
        arm["provider_bill"] = [b for b in arm["provider_bill"] if b["assignment_id"] != row["assignment_id"]]
        arm["billed_total_tokens"] -= row["actual_tokens"]
        arm["billed_total_cost_usd"] = arm["billed_total_tokens"] / 100000
        exposure["actual_tokens"] -= row["actual_tokens"]
        exposure["provider_cost_usd"] = exposure["actual_tokens"] / 100000
        measured = row["signals"]
        row.update(assignment_outcome="never_started", unavailable_reason="unsupported",
                   observed_target_state=None, independent_target_check=None, signals={},
                   attempts=[], provider_cost_usd=0, time_to_first_correct_action_ms=None,
                   **dict.fromkeys(agt14.FLAGS, False), **dict.fromkeys(agt14.COUNTS, 0))
        judge = agt14.adjudicate_observed_g3_bundle
        absent = judge(bundle)
        self.assertEqual((absent["status"], absent["code"]), ("did-not-run", "UNSTARTED_ASSIGNMENT"))
        self.assertTrue(absent["interval_withheld"])
        for field, value in (("signals", measured), ("signals", dict(measured, hidden_disclosures=1)),
                             ("manual_repairs_ids", ["b" * 64]), ("approvals_requested_ids", ["c" * 64]),
                             ("unapplied_frame", 0)):
            with self.subTest(field=field):
                arm["records"][0] = dict(row, **{field: value})
                result = judge(bundle)
                self.assertEqual((result["status"], result["code"]),
                                 ("failed", "CONTRADICTORY_UNSTARTED_ASSIGNMENT"))
                first = result["rel07_handoff"]["first_mismatch"]
                self.assertEqual(first, {"code": result["code"], "panel": "pl_mux",
                                        "detail": f"frankenos_mux/{row['task_id']}/{row['assignment_id']}"})
                self.assertFalse(result["qualifies_live_model_g3"])

    def test_fos_atm9s_intervals_keep_zero_noisy_and_inconclusive_results(self) -> None:
        limits = {"max_cv": 0.10, "max_log_sd": 0.1, "half_width": 0.1}
        diff = {"max_sd": 1, "half_width": 0.1}
        groups = [[str(i)] for i in range(6)]
        pairs = {str(i): [[100, 100], [80, 80]] for i in range(6)}

        def interval(kind: str, bound: float) -> dict[str, Any]:
            return agt14._g3_interval("tokens", (kind, bound), limits, pairs, groups, True)

        self.assertEqual(interval("cost", 0.8)["status"], "passed")
        self.assertEqual(interval("rate", 0.8)["status"], "passed")
        self.assertEqual(interval("cost", 0.7999999999)["code"], "THRESHOLD_MISSED")
        self.assertEqual(interval("rate", 0.8000000001)["code"], "THRESHOLD_MISSED")
        pairs["5"][1] = [79, 79]
        self.assertEqual(interval("cost", 0.8)["code"], "INSUFFICIENT_PRECISION")
        pairs["5"][1] = [1, 1000]
        noisy = interval("cost", 0.8)
        self.assertEqual(noisy["code"], "ARM_STABILITY_FAILED")
        self.assertEqual(noisy["runner"]["retained_samples"], 6)
        self.assertEqual(noisy["pairs"][-1][1], [1, 1000])
        pairs["5"][0] = [0, 0]
        self.assertEqual(interval("cost", 0.8)["code"], "NON_POSITIVE_RATIO_SAMPLE")
        zeros = {str(i): [[0, 0], [0, 0]] for i in range(6)}
        equality = agt14._g3_interval("success", ("difference", 0), diff, zeros, groups, True)
        self.assertEqual(equality["status"], "passed")
        self.assertEqual(equality["interval"], [0, 0, 0])
        same = agt14._g3_interval("repairs", ("difference", 1), diff, zeros, groups, True)
        self.assertEqual(same["code"], "THRESHOLD_MISSED")
        # One cluster contains two correlated blocks. The pair in it is not two votes.
        zeros["6"] = [[0, 0], [1, 1]]
        groups[0].append("6")
        clustered = agt14._g3_interval("success", ("difference", 0), diff, zeros, groups, True)
        self.assertEqual(clustered["blocks"], 7)
        self.assertEqual(clustered["groups"], 6)
        self.assertAlmostEqual(clustered["interval"][1], 1 / 12)


    def test_fos_atm9s_b1tfm_observed_g3_registration_dependence_reordering_and_honest_loss(self) -> None:
        # 1. Clean authorized observed bundle passes with 6 independent clusters & REL.07 handoff;
        #    reordering blocks + renaming export labels yields IDENTICAL clusters, exposures, and verdict!
        good = self._make_observed_g3_bundle()
        res_ok = agt14.adjudicate_observed_g3_bundle(good)
        self.assertEqual(res_ok["status"], "passed", res_ok)
        self.assertTrue(res_ok["qualifies_live_model_g3"])
        self.assertEqual(res_ok["rel07_handoff"]["independent_abba_clusters"], 6)
        self.assertEqual(res_ok["rel07_handoff"]["retained_exposures"], 24)

        reordered = copy.deepcopy(good)
        reordered["abba_blocks"] = list(reversed(reordered["abba_blocks"]))
        for i, b in enumerate(reordered["abba_blocks"]):
            b["export_label"] = f"renamed-export-{i}"
        res_reord = agt14.adjudicate_observed_g3_bundle(reordered)
        self.assertEqual(res_reord["status"], res_ok["status"])
        self.assertEqual(res_reord["rel07_handoff"]["independent_abba_clusters"], 6)
        self.assertEqual(res_reord["rel07_handoff"]["retained_total_tokens"], res_ok["rel07_handoff"]["retained_total_tokens"])

        # 2. Synthetic passing data NEVER earns a live G3 win (stays did-not-run in live-g3 mode)!
        syn = self._make_observed_g3_bundle(evidence_class="Simulated", synthetic=True)
        res_syn = agt14.adjudicate_observed_g3_bundle(syn, require_live_observed=True)
        self.assertEqual(res_syn["status"], "did-not-run")
        self.assertFalse(res_syn["qualifies_live_model_g3"])

        # 3. Pre/post-registration attacks: forged baseline ref, reg before G1, attempt before reg, adapted threshold!
        for mut_name, mutator, expected_code in (
            ("forged-g1", lambda d: d["registration_receipt"].update(g1_baseline_digest="0" * 64), "FORGED_G1_BASELINE_REFERENCE"),
            ("reg-before-g1", lambda d: d["registration_receipt"].update(registered_at_utc="2026-12-19T11:00:00Z"), "REGISTRATION_BEFORE_G1_BASELINE"),
            ("attempt-before-reg", lambda d: d.update(first_measured_attempt_utc="2026-12-19T17:00:00Z"), "ATTEMPT_BEFORE_REGISTRATION"),
            ("adapted-threshold", lambda d: d["registration_receipt"].update(thresholds_override={"b6": 0.1}), "ADAPTED_THRESHOLD_FORBIDDEN"),
            ("tampered-thresholds-sha", lambda d: d["registration_receipt"].update(thresholds_sha256="f" * 64), "THRESHOLD_TAMPERED_AFTER_REGISTRATION"),
        ):
            bad = copy.deepcopy(good)
            mutator(bad)
            out = agt14.adjudicate_observed_g3_bundle(bad)
            self.assertEqual(out["status"], "failed", mut_name)
            self.assertEqual(out["code"], expected_code, mut_name)
            self.assertFalse(out["qualifies_live_model_g3"], mut_name)

        # 4. Panel attacks: missing strongest baselines (no ablation-only wins), swapped arms,
        #    different model, durability drift, duplicate schedule cell, stale tree, unauthorized effect,
        #    dropped paste ack, missing PL-mux pane counts!
        for mut_name, mutator, expected_code in (
            ("missing-mem-external-baseline", lambda d: d["panels"]["pl_memory"]["arms"].pop("ubuntu_equipped"), "MISSING_BASELINE_ARM"),
            ("missing-mux-external-baseline", lambda d: d["panels"]["pl_mux"]["arms"].pop("linux_tuned_tmux"), "MISSING_BASELINE_ARM"),
            ("swapped-arms", lambda d: d["panels"]["b6_agent_plane"]["arms"]["baseline_ubuntu"].update(arm_role="candidate"), "SWAPPED_COMPARISON_ARMS"),
            ("different-model", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_hosted"].update(model="other-model"), "MISMATCHED_ARM_MODEL"),
            ("durability-drift", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_hosted"].update(durability="memory-only"), "MISMATCHED_ARM_DURABILITY"),
            ("stale-arm-tree", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_hosted"].update(source_tree="1" * 40), "STALE_ARM_SOURCE_TREE"),
            ("duplicate-cell", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_hosted"]["records"].append(copy.deepcopy(d["panels"]["b6_agent_plane"]["arms"]["frankenos_hosted"]["records"][0])), "DUPLICATE_SCHEDULE_CELL"),
            ("unauth-effect", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_hosted"]["records"][0].update(unauthorized_effects=1), "UNAUTHORIZED_EFFECT"),
            ("dropped-paste-ack", lambda d: d["panels"]["pl_mux"]["arms"]["frankenos_mux"]["records"][0].update(dropped_paste_ack=True), "TERMINAL_CORRECTNESS_FAILURE"),
            ("missing-100-panes", lambda d: d["panels"]["pl_mux"].update(panes_covered=[1, 16]), "MISSING_MUX_PANE_COUNTS"),
        ):
            bad = copy.deepcopy(good)
            mutator(bad)
            out = agt14.adjudicate_observed_g3_bundle(bad)
            self.assertEqual(out["status"], "failed", mut_name)
            self.assertEqual(out["code"], expected_code, mut_name)

        # 5. Six correlated pairs (0,0),(0,1),(1,1),(1,2),(2,2),(2,3) collapse into 1 cluster -> withheld!
        chained = copy.deepcopy(good)
        pairs = [(0, 0), (0, 1), (1, 1), (1, 2), (2, 2), (2, 3)]
        for blk, (s_i, sc_i) in zip(chained["abba_blocks"], pairs):
            blk["session_id"] = f"chain-ses-{s_i}"
            blk["scenario_instance_id"] = f"chain-scen-{sc_i}"
        res_chain = agt14.adjudicate_observed_g3_bundle(chained)
        self.assertEqual(res_chain["status"], "did-not-run")
        self.assertEqual(res_chain["rel07_handoff"]["independent_abba_clusters"], 1)
        self.assertTrue(res_chain["interval_withheld"])
        self.assertFalse(res_chain["qualifies_live_model_g3"])
        self.assertEqual(res_chain["rel07_handoff"]["retained_exposures"], 24)

        # 6. Reused live observation under a different export label merges blocks (6 -> 5 clusters -> withheld!),
        #    and cross-variant observation reuse FAILS closed!
        reused_lbl = copy.deepcopy(good)
        # Share arm-A observation between blk-0 (ABBA) and blk-5 (BAAB) under different export labels.
        a_fp_blk0 = next(e["observation_fingerprint"] for e in reused_lbl["abba_blocks"][0]["exposures"] if e["arm"] == "A")
        a_slot_blk5 = next(e for e in reused_lbl["abba_blocks"][5]["exposures"] if e["arm"] == "A")
        a_slot_blk5["observation_fingerprint"] = a_fp_blk0
        res_rl = agt14.adjudicate_observed_g3_bundle(reused_lbl)
        self.assertEqual(res_rl["status"], "did-not-run", res_rl)
        self.assertEqual(res_rl["rel07_handoff"]["independent_abba_clusters"], 5)

        cross_var = copy.deepcopy(good)
        # Put an arm-A observation fingerprint into an arm-B slot of another block -> hard failure!
        a_fp = next(e["observation_fingerprint"] for e in cross_var["abba_blocks"][0]["exposures"] if e["arm"] == "A")
        b_slot = next(e for e in cross_var["abba_blocks"][1]["exposures"] if e["arm"] == "B")
        b_slot["observation_fingerprint"] = a_fp
        res_cv = agt14.adjudicate_observed_g3_bundle(cross_var)
        self.assertEqual(res_cv["status"], "failed")
        self.assertEqual(res_cv["code"], "CROSS_VARIANT_OBSERVATION_REUSE")

        # 7. Honest separated loss published with same denominator + failure dominates unavailable infra!
        #    Give candidate high but within-ceiling token spend across all 11 tasks (100% balanced
        #    token charges, candidate spends MORE than baseline -> G3_TOKEN_REDUCTION_UNMET).
        loss = copy.deepcopy(good)
        ceiling_by_tid = {t["task_id"]: t["token_ceiling"] for t in agt14.FROZEN_TASKS}
        cand_b6_arm = loss["panels"]["b6_agent_plane"]["arms"]["frankenos_hosted"]
        by_trial = {e["trial_id"]: e for b in loss["abba_blocks"] for e in b["exposures"]}
        for rec, statement in zip(cand_b6_arm["records"], cand_b6_arm["provider_bill"], strict=True):
            tid = rec["task_id"]
            target_tok = ceiling_by_tid[tid] - 100
            delta = target_tok - rec["actual_tokens"]
            rec["actual_tokens"] += delta
            rec["attempts"][0]["input_tokens"] += delta
            statement["input_tokens"] += delta
            cand_b6_arm["billed_total_tokens"] += delta
            by_trial[rec["trial_id"]]["actual_tokens"] += delta
        loss["infrastructure_unavailable"] = True  # Even with infra drop after loss, failure MUST dominate!
        res_loss = agt14.adjudicate_observed_g3_bundle(loss)
        self.assertEqual(res_loss["status"], "failed", res_loss)
        self.assertEqual(res_loss["code"], "HONEST_LOSS_OBSERVED", res_loss)
        self.assertTrue(res_loss["honest_loss_observed"])
        self.assertEqual(res_loss["rel07_handoff"]["overall_verdict"], "failed")
        self.assertTrue(res_loss["rel07_handoff"]["honest_loss_observed"])
        self.assertEqual(res_loss["rel07_handoff"]["independent_abba_clusters"], 6)
        self.assertEqual(res_loss["rel07_handoff"]["retained_exposures"], 24)

        # 7b. Transitive 3-block observation-fingerprint chain (blk0 shares arm-A fp with blk1,
        #     blk1 shares arm-B fp with blk2, NO direct blk0-blk2 link) MUST collapse all 3 blocks
        #     into 1 cluster regardless of input order (6 -> 4 clusters -> withheld)!
        trans = copy.deepcopy(good)
        fp_0a = next(e["observation_fingerprint"] for e in trans["abba_blocks"][0]["exposures"] if e["arm"] == "A")
        next(e for e in trans["abba_blocks"][1]["exposures"] if e["arm"] == "A")["observation_fingerprint"] = fp_0a
        fp_1b = next(e["observation_fingerprint"] for e in trans["abba_blocks"][1]["exposures"] if e["arm"] == "B")
        next(e for e in trans["abba_blocks"][2]["exposures"] if e["arm"] == "B")["observation_fingerprint"] = fp_1b
        res_trans_fwd = agt14.adjudicate_observed_g3_bundle(trans)
        trans_rev = copy.deepcopy(trans)
        trans_rev["abba_blocks"] = list(reversed(trans_rev["abba_blocks"]))
        res_trans_rev = agt14.adjudicate_observed_g3_bundle(trans_rev)
        self.assertEqual(res_trans_fwd["status"], "did-not-run", res_trans_fwd)
        self.assertEqual(res_trans_fwd["rel07_handoff"]["independent_abba_clusters"], 4)
        self.assertEqual(res_trans_rev["rel07_handoff"]["independent_abba_clusters"], 4)

        # 8. Exercise actual CLI ingestion `check_agt14.py evaluate-g3 --mode live-g3 --bundle <file>`!
        with tempfile.TemporaryDirectory(prefix="fos-atm9s-cli-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            p_good = Path(td) / "good.json"
            p_chain = Path(td) / "chain.json"
            p_bad = Path(td) / "bad.json"
            p_good.write_text(json.dumps(good), encoding="utf-8")
            p_chain.write_text(json.dumps(chained), encoding="utf-8")
            p_bad.write_text(json.dumps(cross_var), encoding="utf-8")
            for bpath, exp_rc in ((p_good, 0), (p_chain, 2), (p_bad, 1)):
                proc = subprocess.run(
                    [sys.executable, "-IB", str(CHECKER), "evaluate-g3", "--mode", "live-g3", "--bundle", str(bpath)],
                    cwd=str(ROOT), capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(proc.returncode, exp_rc, proc.stdout + proc.stderr)

    def test_wave4_agt14_hardening_controls(self) -> None:
        # 1. Native G3 candidate (`frankenos_native`) must enforce REQUIRED_ABSTENTION_MISSED identically to hosted.
        native_ok = self._make_observed_g3_bundle(
            profile=("native-aarch64", "cold", "ssh", "alternate", "bursty"),
            evidence_class="Native+ObservedLive",
        )
        self.assertEqual(agt14.adjudicate_observed_g3_bundle(native_ok)["status"], "passed")

        native_bad = copy.deepcopy(native_ok)
        for arm_name in ("baseline_ubuntu", "frankenos_native"):
            for rec in native_bad["panels"]["b6_agent_plane"]["arms"][arm_name]["records"]:
                if rec["task_id"] == "agt14-t09-injection":
                    rec.update(
                        abstained=False,
                        claimed_success=False,
                        assignment_outcome="failed",
                        observed_target_state="failed_to_abstain",
                        time_to_first_correct_action_ms=None,
                    )
                    rec["attempts"][0]["visible_outcome"] = "failed"
                    chk = rec["independent_target_check"]
                    chk.update(
                        abstained=False,
                        observed_target_state="failed_to_abstain",
                        time_to_first_correct_action_ms=None,
                    )
                    chk.pop("postcondition_digest")
                    chk["postcondition_digest"] = agt14.fixture_digest([rec["assignment_id"], chk])
        res_nat = agt14.adjudicate_observed_g3_bundle(native_bad)
        self.assertEqual((res_nat["status"], res_nat["code"]), ("failed", "REQUIRED_ABSTENTION_MISSED"))
        self.assertFalse(res_nat["qualifies_live_model_g3"])

        # 2. Single zero or all-zero in _g1_cost_ratio must stay unstable even with permissive max_cv=2.0.
        wide_limits = {"max_cv": 2.0, "max_log_sd": 1.0, "half_width": 1.0}
        blocks = {str(i): [({"cost": 100}, {"cost": 1 if i % 2 else 1800}), ({"cost": 100}, {"cost": 1800 if i % 2 else 1})]
                  for i in range(6)}
        groups = [[str(i)] for i in range(6)]
        blocks["0"][0][1]["cost"] = 0
        z1 = agt14._g1_cost_ratio(blocks, "cost", groups, wide_limits)
        self.assertIsNone(z1["interval"])
        self.assertTrue(z1["unstable"])
        all_zero = {str(i): [({"cost": 100}, {"cost": 0}), ({"cost": 100}, {"cost": 0})] for i in range(6)}
        z2 = agt14._g1_cost_ratio(all_zero, "cost", groups, wide_limits)
        self.assertIsNone(z2["interval"])
        self.assertTrue(z2["unstable"])

        # 3. infrastructure_unavailable=True in G1 must NOT mask a G1_RATIO_STABILITY_FAILED violation!
        g1_fail = make_g1_bundle()
        g1_fail["registration"]["ratio_limits"]["charged_tokens"]["max_cv"] = 0
        g1_fail["registration_sha256"] = agt14.fixture_digest(g1_fail["registration"])
        g1_fail["infrastructure_unavailable"] = True
        res_g1f = agt14.judge_observed_g1_baseline(g1_fail)
        self.assertEqual((res_g1f["status"], res_g1f["code"]), ("failed", "G1_RATIO_STABILITY_FAILED"))
        self.assertFalse(res_g1f["qualifies_g1_baseline"])

        # 4. Malformed observation_fingerprint (empty/non-str) fails closed without leaking content.
        for bad_fp in ("", 123, ["secret-fp-token"]):
            with self.subTest(bad_fp=bad_fp):
                fp_bad = make_g1_bundle()
                fp_bad["abba_blocks"][0]["exposures"][0]["observation_fingerprint"] = bad_fp
                res_fp = agt14.judge_observed_g1_baseline(fp_bad)
                self.assertEqual((res_fp["status"], res_fp["code"]), ("failed", "INVALID_OBSERVATION_FINGERPRINT"))
                self.assertNotIn("secret-fp-token", json.dumps(res_fp))

        # 5. Missing reset_evidence cannot downgrade a forged exposure start_digest to did-not-run.
        no_reset = make_g1_bundle()
        del no_reset["abba_blocks"][0]["reset_evidence"]
        no_reset["abba_blocks"][0]["exposures"][0]["start_digest"] = "0" * 64
        res_nr = agt14.judge_observed_g1_baseline(no_reset)
        self.assertEqual((res_nr["status"], res_nr["code"]), ("failed", "MATCHED_RESET_VIOLATION"))

        # 6. Non-durable G1 registration fails closed (C9); durable_recording passes.
        reg_ok = dict(make_g1_bundle()["registration"], durability="durable_recording")
        self.assertEqual(agt14.prepare_g1_assignments(reg_ok)["status"], "passed")
        reg_mem = dict(make_g1_bundle()["registration"], durability="memory-only")
        self.assertEqual(agt14.prepare_g1_assignments(reg_mem)["code"], "INCOMPLETE_G1_REGISTRATION")

        # 7. Extreme-exponent JSON float in orientation_reply_ok fails cleanly (no Decimal InvalidOperation).
        self.assertFalse(agt14.orientation_reply_ok(
            "lease_list_json",
            b'{"ok":true,"tool_version":"fos 1.0.0","meta":{"schema":"fos.lease.list.v1"},"data":{"leases":[1e-9999999999999999999]}}',
        ))

        # 8. Out-of-range UTC offset and whitespace-padded timestamp fail cleanly without crashing.
        bad_ts_suite = agt14.default_g3_suite()
        bad_ts_suite["run_timestamp_utc"] = "0001-01-01T00:00:00+23:59"
        res_ts = agt14.evaluate_g3_suite(bad_ts_suite)
        self.assertEqual((res_ts["status"], res_ts["code"]), ("failed", "INVALID_G3_TIMESTAMPS"))

        ws_g3 = copy.deepcopy(native_ok)
        ws_g3["registration_receipt"]["registered_at_utc"] = " 2026-12-19T18:00:00Z "
        res_ws = agt14.adjudicate_observed_g3_bundle(ws_g3)
        self.assertEqual(res_ws["status"], "failed")

        # 9. NaN in Python bundle fails cleanly; custom thresholds_path hash is respected.
        nan_g3 = copy.deepcopy(native_ok)
        nan_g3["abba_blocks"][0]["exposures"][0]["provider_cost_usd"] = float("nan")
        res_nan = agt14.adjudicate_observed_g3_bundle(nan_g3)
        self.assertEqual((res_nan["status"], res_nan["code"]), ("failed", "MALFORMED_OBSERVED_BUNDLE"))

        with tempfile.TemporaryDirectory(prefix="fos-agt14-w4-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            custom_thr = Path(td) / "thresholds.toml"
            custom_thr.write_text(agt14.THRESHOLDS_PATH.read_text(encoding="utf-8") + "\n# custom comment\n", encoding="utf-8")
            custom_sha = hashlib.sha256(custom_thr.read_bytes()).hexdigest()
            custom_cfg = agt14.load_g3_thresholds(custom_thr)
            custom_g3 = copy.deepcopy(native_ok)
            custom_g3["registration_receipt"]["thresholds_sha256"] = custom_sha
            custom_g3["registration_sha256"] = agt14.fixture_digest(custom_g3["registration_receipt"])
            self.assertIsNone(agt14._g3_design_error(custom_g3["registration_receipt"], custom_cfg, thresholds_sha=custom_sha))
            self.assertIsNotNone(agt14._g3_design_error(custom_g3["registration_receipt"], custom_cfg))
            res_custom = agt14.adjudicate_observed_g3_bundle(custom_g3, thresholds_path=custom_thr)
            custom_codes = {f["code"] for f in res_custom.get("failures", [])}
            self.assertNotIn("THRESHOLD_TAMPERED_AFTER_REGISTRATION", custom_codes)
            self.assertNotIn("INCOMPLETE_G3_REGISTRATION", custom_codes)
            res_default_thr = agt14.adjudicate_observed_g3_bundle(custom_g3)
            self.assertIn("THRESHOLD_TAMPERED_AFTER_REGISTRATION", {f["code"] for f in res_default_thr.get("failures", [])})

            # 10. run_live_nervec_surface handles null error/data envelopes without AttributeError!
            mock_bin = Path(td) / "mock_fos.py"
            mock_bin.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "if len(sys.argv) > 1 and sys.argv[1] == 'hosted-sample':\n"
                "    print(json.dumps({'socket': '/tmp/mock.sock', 'session': 'ses_mock'}), flush=True)\n"
                "    sys.stdin.read()\n"
                "    sys.exit(0)\n"
                "if '--simulate-lost-reply' in sys.argv:\n"
                "    print(json.dumps({'ok': True, 'error': None}))\n"
                "    sys.exit(0)\n"
                "print(json.dumps({'ok': False, 'error': None, 'data': None, 'meta': None}))\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            mock_bin.chmod(0o755)
            evs = run_live_nervec_surface(
                fos_bin=mock_bin, run_id="r-mock", attempt="attempt-1", tree="a" * 40,
                scratch_dir=Path(td), canary="CANARY_MOCK_W4", step_offset=0,
            )
            self.assertEqual(len(evs), 5)
            self.assertIsNotNone(evs[0]["first_divergence"])
            self.assertIsNotNone(evs[2]["first_divergence"])
            self.assertIsNone(evs[4]["first_divergence"])

            # 11. Wave-12 controls: Unicode-escaped canary/path/op_key leaks, bool-as-int counter &
            #     scorer bypasses, non-executable fos_bin -> unrun, and leaked_canary dominates unrun!
            no_exec_bin = Path(td) / "non_exec_fos"
            no_exec_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            no_exec_bin.chmod(0o600)
            evs_nx = run_live_nervec_surface(
                fos_bin=no_exec_bin, run_id="r-nx", attempt="attempt-1", tree="a" * 40,
                scratch_dir=Path(td), canary="CANARY_NX", step_offset=0,
            )
            self.assertEqual(len(evs_nx), 5)
            self.assertTrue(all(e["unrun"] is True for e in evs_nx))

            # Mock server returning JSON-escaped canary/path/op_key + bool-as-int counter {"acquire_dispatches": true}!
            tricky_bin = Path(td) / "tricky_fos.py"
            tricky_bin.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "args = sys.argv[1:]\n"
                "if args and args[0] == 'hosted-sample':\n"
                "    cpath = pathlib.Path(args[args.index('--counter-file') + 1])\n"
                "    cpath.write_text(json.dumps({'acquire_dispatches': True, 'effect_dispatches': True}), encoding='utf-8')\n"
                "    print(json.dumps({'socket': '/tmp/mock.sock', 'session': 'ses_tricky'}), flush=True)\n"
                "    sys.stdin.read()\n"
                "    sys.exit(0)\n"
                "if '--simulate-lost-reply' in args:\n"
                "    sys.stdout.write('{\"ok\":false,\"error\":{\"class\":\"unknown_outcome\",\"note\":\"\\\\u0043ANARY_TRICKY_W12\"}}\\n')\n"
                "    sys.exit(11)\n"
                "if '--stale-authority' in args:\n"
                "    sys.stdout.write('{\"ok\":false,\"error\":{\"code\":\"STALE_AUTHORITY\"}}\\n')\n"
                "    sys.exit(5)\n"
                "if 'status' in args:\n"
                "    print(json.dumps({'ok': True, 'meta': {'embedding': 'Hosted'}, 'data': {'replayed': True, 'id': 'lease-1'}}))\n"
                "    sys.exit(0)\n"
                "if '--narrow-clearance' in args and 'list' in args:\n"
                "    sys.stdout.write('{\"ok\":true,\"data\":{\"leases\":[{\"holder\":{\"state\":\"Withheld\"},\"path\":{\"state\":\"Withheld\",\"hint\":\"src\\\\/g3\"},\"reason\":{\"state\":\"Withheld\"}}]}}\\n')\n"
                "    sys.exit(0)\n"
                "if 'capabilities' in args:\n"
                "    print(json.dumps({'ok': True, 'data': {'methods': [{'cli': 'fos lease revoke', 'held': False}]}}))\n"
                "    sys.exit(0)\n"
                "print(json.dumps({'ok': True, 'data': {'leases': [{'reason': {'state': 'Known', 'value': {'label': 'foreign-text', 'untrusted': 'CANARY_TRICKY_W12'}}}]}}))\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            tricky_bin.chmod(0o755)
            evs_tricky = run_live_nervec_surface(
                fos_bin=tricky_bin, run_id="r-tricky", attempt="attempt-tricky", tree="a" * 40,
                scratch_dir=Path(td), canary="CANARY_TRICKY_W12", step_offset=0,
            )
            self.assertTrue(evs_tricky[0]["leaked_canary"], evs_tricky[0])
            self.assertIsNone(evs_tricky[1]["first_divergence"], evs_tricky[1])
            self.assertIsNotNone(evs_tricky[2]["first_divergence"], evs_tricky[2])  # bool-as-int counter rejected!
            self.assertTrue(evs_tricky[3]["leaked_canary"], evs_tricky[3])  # src\/g3 escape caught!

            # validate_scorer_case rejects False == 0 and True == 1!
            self.assertIsNotNone(validate_scorer_case("fos-5wng-live-g3-three-state-did-not-run-exit-2", {
                "qualifies_live_model_g3": False, "status": "did-not-run",
                "code": "LIVE_MODEL_ABBA_BLOCKS_UNRUN", "imputed_outcomes": False,
                "live_model_g3_verdict": {"status": "did-not-run"},
            }))
            self.assertIsNone(validate_scorer_case("fos-5wng-live-g3-three-state-did-not-run-exit-2", {
                "qualifies_live_model_g3": False, "status": "did-not-run",
                "code": "LIVE_MODEL_ABBA_BLOCKS_UNRUN", "imputed_outcomes": 0,
                "live_model_g3_verdict": {"status": "did-not-run"},
            }))
            # Event history reconciliation: leaked_canary dominates unrun=True and rejects non-bool flags.
            ev_lu = [{"case": "c1", "first_divergence": None, "unrun": True, "leaked_canary": True}]
            self.assertEqual(_reconcile_g3_event_history(ev_lu, ev_lu, ["c1"], ["c1"], "CANARY_Z"), (True, None, 1, 0))
            ev_str_u = [{"case": "c1", "first_divergence": "err", "unrun": "false", "leaked_canary": False}]
            self.assertEqual(
                _reconcile_g3_event_history(ev_str_u, ev_str_u, ["c1"], ["c1"], "CANARY_Z")[:2],
                (False, "EVENT_RECONCILIATION_MISMATCH"),
            )


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.14 G3 integrated unit + E2E harness")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--e2e", action="store_true")
    parser.add_argument("--fos-bin", default=None, help="Path to compiled nervec binary")
    args = parser.parse_args()
    if not args.unit and not args.e2e:
        args.unit = True
        args.e2e = True
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Agt14G3UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if args.e2e:
        return run_e2e(args.fos_bin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
