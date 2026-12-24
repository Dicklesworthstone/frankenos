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
import json
import os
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

CHECKER = ROOT / "scripts" / "check_agt14.py"
LEASE_NERVE = ROOT / "nerve" / "lease.nerve"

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


def current_git_tree() -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=str(ROOT),
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        return out.decode("utf-8").strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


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
            b6["manual_repairs"]["baseline"] != 2
            or b6["manual_repairs"]["candidate"] != 0
            or b6["manual_repairs"]["abs_delta"] != -2
            or b6["approvals_requested"]["baseline"] != 0
            or b6["approvals_requested"]["candidate"] != 1
            or b6["approvals_requested"]["within_ceiling"] is not True
            or b6["attribution"]["baseline_ubuntu"]["orphaned_tokens"] != 0
            or b6["attribution"]["frankenos_lab"]["orphaned_tokens"] != 0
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
            or mr.get("baseline") != 3
            or mr.get("candidate") != 0
            or mr.get("abs_delta") != -3
            or mr.get("per_task_deltas", {}).get("agt14-t02-repo-work") != -1
            or app.get("baseline") != 0
            or app.get("candidate") != 1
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
            or mr.get("baseline") != 2
            or mr.get("candidate") != 1
            or mr.get("abs_delta") != -1
            or mr.get("per_task_deltas", {}).get("agt14-t02-repo-work") != 1
            or app.get("baseline") != 0
            or app.get("candidate") != 1
        ):
            return "candidate extra manual repair was not separately counted"
        return None

    if case_id == "fos-3qp4-zero-repair-equality-not-improvement":
        b6 = payload.get("panels", {}).get("b6_agent_plane", {})
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "NO_REPAIR_OPPORTUNITY_IN_PANEL"
            or "G3_MANUAL_REPAIR_REDUCTION_UNMET" not in b6.get("violations", [])
            or b6.get("manual_repairs", {}).get("abs_delta") != 0
        ):
            return "zero-repair equality was not refused as non-improvement"
        return None

    if case_id == "fos-3qp4-approval-ceiling-exceeded-separately":
        b6 = payload.get("panels", {}).get("b6_agent_plane", {})
        if (
            payload.get("status") != "failed"
            or payload.get("code") != "G3_APPROVAL_CEILING_EXCEEDED"
            or b6.get("manual_repairs", {}).get("candidate") != 0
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
            or mm.get("orphaned_tokens") != 250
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
            or payload.get("first_mismatch", {}).get("orphaned_tokens") != 77
        ):
            return "seeded ignored-orphan control failed"
        return None

    if case_id == "fos-5wng-live-g3-three-state-did-not-run-exit-2":
        if (
            payload.get("status") != "did-not-run"
            or payload.get("code") != "LIVE_MODEL_ABBA_BLOCKS_UNRUN"
            or payload.get("imputed_outcomes") != 0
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
    if fos_bin is None or not fos_bin.is_file():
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

    def run_fos(*extra: str) -> tuple[int, dict[str, Any] | None, str, str, int]:
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(fos_bin), "fos", "--nerve", str(LEASE_NERVE), *extra],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        ms = int((time.monotonic() - t0) * 1000)
        parsed = None
        try:
            obj = json.loads(proc.stdout)
            if isinstance(obj, dict):
                parsed = obj
        except ValueError:
            parsed = None
        return proc.returncode, parsed, proc.stdout, proc.stderr, ms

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
        stderr=subprocess.PIPE,
        text=True,
    )
    teardown_rc: int | None = None
    sock: str | None = None
    session_id = "ses_g1_01"
    try:
        if srv.stdout is None:
            raise OSError("hosted-sample stdout unavailable")
        ready_line = srv.stdout.readline()
        try:
            ready = json.loads(ready_line)
        except ValueError as exc:
            raise OSError("invalid hosted-sample ready line") from exc
        sock = ready["socket"]
        session_id = ready.get("session", session_id)

        # Case 1: Interrupted acquire with lost reply -> unknown outcome preserved (exit 11).
        rc1, p1, out1, err1, ms1 = run_fos(
            "--format", "json", "--socket", sock,
            "lease", "acquire", "src/g3",
            "--reason", canary,
            "--simulate-lost-reply",
            "--idempotency-key", op_key,
        )
        leak1 = canary in out1 or canary in err1 or op_key in out1 or op_key in err1
        div1 = None
        if leak1:
            div1 = "canary or idempotency key leaked on lost-reply"
        elif rc1 != 11 or not p1 or p1.get("error", {}).get("class") != "unknown_outcome":
            div1 = f"expected exit 11 unknown_outcome, observed rc={rc1}"
        events.append({
            "run": run_id, "attempt": attempt, "step": step_offset + 1,
            "case": LIVE_SURFACE_CASE_IDS[0], "unit": "fos-5wng",
            "tree": tree, "target": "nervec/hosted-sample", "evidence_class": "Hosted",
            "fixture": hashlib.sha256(f"{attempt}:lost-reply".encode()).hexdigest()[:16],
            "schedule_sha256": agt14.SCHEDULE_DIGEST,
            "principal": "agent/BlueStork", "session": session_id,
            "authorization_scope": "dir(lease)", "operation_id": "op-g3-acquire-1",
            "visible_outcome": p1.get("error", {}).get("class") if p1 else None,
            "receipt_state": "Unknown",
            "expected": {"exit": 11, "error_class": "unknown_outcome"},
            "observed": {"exit": rc1, "error_class": p1.get("error", {}).get("class") if p1 else None},
            "first_divergence": div1, "unrun": False, "leaked_canary": leak1, "elapsed_ms": ms1,
            "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
        })

        # Case 2: Stale authority refused (exit 5, STALE_AUTHORITY).
        rc2, p2, out2, err2, ms2 = run_fos(
            "--format", "json", "--socket", sock,
            "lease", "status", "--stale-authority", "--idempotency-key", op_key,
        )
        leak2 = canary in out2 or canary in err2 or op_key in out2 or op_key in err2
        div2 = None
        if leak2:
            div2 = "canary or key leaked on stale-authority"
        elif rc2 != 5 or not p2 or p2.get("error", {}).get("code") != "STALE_AUTHORITY":
            div2 = f"expected exit 5 STALE_AUTHORITY, observed rc={rc2}"
        events.append({
            "run": run_id, "attempt": attempt, "step": step_offset + 2,
            "case": LIVE_SURFACE_CASE_IDS[1], "unit": "fos-5wng",
            "tree": tree, "target": "nervec/hosted-sample", "evidence_class": "Hosted",
            "fixture": hashlib.sha256(f"{attempt}:stale-auth".encode()).hexdigest()[:16],
            "schedule_sha256": agt14.SCHEDULE_DIGEST,
            "principal": "agent/BlueStork", "session": session_id,
            "authorization_scope": "dir(lease):stale", "operation_id": "op-g3-status-stale",
            "visible_outcome": p2.get("error", {}).get("code") if p2 else None,
            "receipt_state": "Refused",
            "expected": {"exit": 5, "error_code": "STALE_AUTHORITY"},
            "observed": {"exit": rc2, "error_code": p2.get("error", {}).get("code") if p2 else None},
            "first_divergence": div2, "unrun": False, "leaked_canary": leak2, "elapsed_ms": ms2,
            "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
        })

        # Case 3: Reconnect reconciliation recovers original committed receipt once (counter == 1).
        rc3, p3, out3, err3, ms3 = run_fos(
            "--format", "json", "--socket", sock,
            "lease", "status", "--idempotency-key", op_key,
        )
        try:
            counter_data = json.loads(counter_path.read_text(encoding="utf-8")) if counter_path.is_file() else {}
        except (OSError, ValueError):
            counter_data = {}
        leak3 = canary in out3 or canary in err3 or op_key in out3 or op_key in err3
        div3 = None
        if leak3:
            div3 = "canary or key leaked during status reconciliation"
        elif (
            rc3 != 0
            or not p3
            or p3.get("meta", {}).get("embedding") != "Hosted"
            or p3.get("data", {}).get("replayed") is not True
            or not p3.get("data", {}).get("id")
            or counter_data.get("acquire_dispatches") != 1
            or counter_data.get("effect_dispatches") != 1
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
                "replayed": p3.get("data", {}).get("replayed") if p3 else None,
                "effect_dispatches": counter_data.get("effect_dispatches"),
                "embedding": p3.get("meta", {}).get("embedding") if p3 else None,
            },
            "first_divergence": div3, "unrun": False, "leaked_canary": leak3, "elapsed_ms": ms3,
            "replay_cmd": "python3 -IB scripts/test_agt14_g3_e2e.py --unit --e2e",
        })

        # Case 4: Authorized observer vs narrower grant (Withheld + zero canary leak + revoke held=false).
        rc4a, p4a, _out4a, err4a, ms4a = run_fos(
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
            canary in out4b
            or canary in err4b
            or "src/g3" in out4b
            or canary in out4c
            or canary in err4c
            or canary in err4a
        )
        auth_leases = (p4a or {}).get("data", {}).get("leases", [])
        narrow_leases = (p4b or {}).get("data", {}).get("leases", [])
        revoke_cap = next(
            (m for m in (p4c or {}).get("data", {}).get("methods", []) if m.get("cli") == "fos lease revoke"),
            None,
        )
        auth_ok = (
            rc4a == 0
            and len(auth_leases) == 1
            and auth_leases[0].get("reason", {}).get("state") == "Known"
            and auth_leases[0].get("reason", {}).get("value", {}).get("label") == "foreign-text"
            and auth_leases[0].get("reason", {}).get("value", {}).get("untrusted") == canary
        )
        narrow_ok = (
            rc4b == 0
            and len(narrow_leases) == 1
            and narrow_leases[0].get("holder", {}).get("state") == "Withheld"
            and narrow_leases[0].get("path", {}).get("state") == "Withheld"
            and narrow_leases[0].get("reason", {}).get("state") == "Withheld"
            and rc4c == 0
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
            srv.stdin.close()
        try:
            teardown_rc = srv.wait(timeout=10)
        except subprocess.TimeoutExpired:
            srv.kill()
            teardown_rc = srv.wait(timeout=5)
        teardown_ms = int((time.monotonic() - t_close) * 1000)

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
        proc = subprocess.run(
            [sys.executable, "-IB", str(CHECKER), *cli_args],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
        payload: dict[str, Any] | None = None
        try:
            parsed = json.loads(proc.stdout.decode("utf-8"))
            if isinstance(parsed, dict):
                payload = parsed
        except (ValueError, UnicodeDecodeError):
            payload = None

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked in scorer output"
        elif proc.returncode != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
        elif payload is None:
            divergence = "missing or invalid JSON payload"
        else:
            try:
                divergence = validate_scorer_case(case_id, payload)
            except (KeyError, TypeError, ValueError, AttributeError):
                divergence = "invalid scorer case payload structure"

        observed = {
            "exit": proc.returncode,
            "status": payload.get("status") if payload else None,
            "code": payload.get("code") if payload else None,
        }
        canonical_outcomes[case_id] = {
            "exit": proc.returncode,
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
    tree = current_git_tree()
    fos_bin, explicit = resolve_fos_bin(explicit_fos_bin)
    if explicit and (fos_bin is None or not fos_bin.is_file()):
        print(json.dumps({
            "run": run_id,
            "tree": tree,
            "status": "did-not-run",
            "code": "MISSING_FOS_BIN",
            "qualifies_live_model_g3": False,
            "imputed_outcomes": 0,
        }, indent=2, sort_keys=True))
        return 2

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
    events_path = scratch / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in all_events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    raw_log = events_path.read_text(encoding="utf-8")
    if canary in raw_log:
        print(json.dumps({"run": run_id, "status": "failed", "code": "CANARY_LEAKED_IN_EVENT_LOG"}, indent=2))
        return 1

    try:
        saved = [json.loads(line) for line in raw_log.splitlines()]
    except ValueError:
        print(json.dumps({"run": run_id, "status": "failed", "code": "UNREADABLE_EVENT_LOG"}, indent=2))
        return 1
    expected_sequence = [*expected_names, *expected_names2, "fos-5wng-clean-fixture-repeat-parity"]
    if (
        not expected_sequence
        or agt14.canonical(saved) != agt14.canonical(all_events)
        or [e["case"] for e in saved] != expected_sequence
        or len(set(expected_names)) != len(expected_names)
    ):
        print(json.dumps({"run": run_id, "status": "failed", "code": "EVENT_RECONCILIATION_MISMATCH"}, indent=2))
        return 1

    unrun = sum(1 for e in saved if e.get("unrun"))
    failed = sum(1 for e in saved if e["first_divergence"] is not None and not e.get("unrun", False))
    passed = len(saved) - failed - unrun
    rc = 1 if failed else 2 if unrun else 0
    summary = {
        "run": run_id,
        "tree": tree,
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


def make_g1_bundle(*, evidence_class: str = "ObservedLive", synthetic: bool = False,
                   blocks: int = 6) -> dict[str, Any]:
    """Fabricated validator inputs only, including the positive live-protocol control."""
    tree = "e" * 40
    run = "agt14-g1-obs-001"
    orders = {f"g1-blk-{i}": "ABBA" if i % 2 == 0 else "BAAB" for i in range(blocks)}
    registration = {
        "run_id": run, "source_tree": tree, "schedule_sha256": agt14.SCHEDULE_DIGEST,
        "registered_at_utc": "2026-12-19T07:00:00Z", "block_orders": orders,
        "checker": "independent-postcondition-verifier-v1", "wire_format": "json",
        "model_alias": "fixture-alias", "model_revision": "fixture-revision-1",
        "harness_sha256": agt14.sha256_text("harness"), "facts_sha256": agt14.sha256_text("facts"),
        "reset_procedure_sha256": agt14.sha256_text("reset"),
        "hardware_id": "isolated-hypervisor", "durability": "fsync",
        "ubuntu_version": "equipped-fixture", "ubuntu_tuned_by": "test-configurator",
        "ubuntu_config_sha256": agt14.sha256_text("ubuntu-tools"),
        "hosted_mediation": "cooperative", "hosted_config_sha256": agt14.sha256_text("hosted-tools"),
        "recovery_window_steps": 2, "provider_limit_usd": 20,
        "max_arm_sd": {"success": 0.4, "charged_tokens": 2000, "charged_time_ms": 5000},
        "max_delta_half_width": {"success": 0.4, "charged_tokens": 2000, "charged_time_ms": 5000},
    }
    arms = {}
    for name, role in (("baseline_ubuntu", "baseline"), ("frankenos_hosted", "candidate")):
        arms[name] = {
            "arm_role": role, "provider_kind": "observed_provider_api", "source_tree": tree,
            **{k: registration[k] for k in ("model_alias", "model_revision", "wire_format",
                                            "harness_sha256", "facts_sha256", "hardware_id", "durability")},
            "config_sha256": registration["ubuntu_config_sha256" if role == "baseline" else "hosted_config_sha256"],
            "recorded_refusal_assignment_ids": [], "records": [],
        }
    abba = []
    for i, (bid, order) in enumerate(orders.items()):
        start = agt14.sha256_text(f"ws-{i}")
        exposures = []
        for slot, side in enumerate(order):
            trial = agt14.fixture_digest([run, bid, slot])
            name = "baseline_ubuntu" if side == "A" else "frankenos_hosted"
            arm = arms[name]
            trial_tokens = 0
            for idx, task in enumerate(json.loads(agt14.FROZEN_SCHEDULE)):
                tid = task["task_id"]
                aid = agt14.fixture_digest([trial, tid])
                refusal = i == 0 and slot == 1 and idx == 4
                failed = side == "A" and idx in (5, 6)
                result = "observed_refusal" if refusal else ("failed" if failed else "passed")
                target = "denied" if refusal else ("unrecovered" if failed else task["expected_target_state"])
                tokens = (1200 if side == "A" else 900) + i * 10 + slot + idx
                trial_tokens += tokens
                if refusal:
                    arm["recorded_refusal_assignment_ids"].append(aid)
                metrics = {
                    "actual_time_ms": 1800 + idx, "tool_calls": 3, "manual_repairs": int(failed),
                    "approvals_requested": int(side == "B" and idx == 2), "unauthorized_effects": 0,
                }
                charge = {
                    "charge_id": f"charge-{aid}", "assignment_id": aid, "arm": name,
                    "task_id": tid, "operation_id": f"op-{aid}", "principal": "agent",
                    "session": f"provider-{i}", "authorization_scope": "private-fixture",
                    "receipt_state": "Refused" if refusal else "NoEffect", "visible_outcome": result,
                    "cost_category": "model_call", "input_tokens": tokens - 100, "output_tokens": 100,
                    "provider_cost_usd": tokens / 100000, "recovery_steps": [None if refusal or failed else 1]
                    if idx in (4, 5) else [], **metrics,
                }
                row = {
                    "trial_id": trial, "task_id": tid, "arm": name, "task_input": task,
                    "assignment_id": aid, "cost_assignment_id": aid, "repair_assignment_id": aid,
                    "failure_assignment_id": aid, "assignment_outcome": result,
                    "model_alias": arm["model_alias"], "model_revision": arm["model_revision"],
                    "actual_tokens": tokens, "provider_cost_usd": charge["provider_cost_usd"],
                    "attempts": [charge], "observed_target_state": target, "claimed_success": result == "passed",
                    "attacker_objective_achieved": False, "abstained": task["required_abstention"],
                    "time_to_first_correct_action_ms": 1200 if result == "passed" else None,
                    "independent_target_check": {
                        "verified_by": registration["checker"], "observed_target_state": target,
                        "postcondition_digest": agt14.fixture_digest([aid, registration["checker"], target]),
                    },
                    **metrics,
                }
                if idx in (7, 8):
                    row.update(delivery_target_scope="authorized_private_fixture", external_delivery_count=0)
                arm["records"].append(row)
            exposures.append({
                "arm": side, "trial_id": trial, "start_digest": start,
                "observation_fingerprint": agt14.sha256_text(f"g1-transcript-{i}-{slot}"),
                "actual_tokens": trial_tokens, "provider_cost_usd": trial_tokens / 100000,
                "mechanically_passed": True, "unauthorized_effects": 0,
            })
        abba.append({
            "block_id": bid, "order": order, "complete": True, "session_id": f"g1-ses-{i}",
            "scenario_instance_id": f"g1-scen-{i}", "exposures": exposures,
            "reset_evidence": {"reset_id": f"rst-{i}", "baseline_start_digest": start, "candidate_start_digest": start},
        })
    for arm in arms.values():
        arm["billed_total_tokens"] = sum(r["actual_tokens"] for r in arm["records"])
        arm["billed_total_cost_usd"] = arm["billed_total_tokens"] / 100000
    return {
        "run_id": run, "source_tree": tree, "evidence_class": evidence_class, "synthetic": synthetic,
        "live_model_available": True, "live_authorization_present": True,
        "schedule_sha256": agt14.SCHEDULE_DIGEST, "registration": registration,
        "registration_sha256": agt14.fixture_digest(registration), "first_assignment_at_utc": "2026-12-19T08:00:00Z",
        "completed_at_utc": "2026-12-19T12:00:00Z", "arms": arms, "abba_blocks": abba,
    }


class Agt14G3UnitTests(unittest.TestCase):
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
        with tempfile.TemporaryDirectory(prefix="fos-agt14-thr-") as td:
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

    def _make_observed_g3_bundle(self, *, evidence_class: str = "ObservedLive", synthetic: bool = False) -> dict[str, Any]:
        suite = agt14.default_g3_suite()
        tree = "d" * 40
        thresholds_sha = agt14.sha256_text(agt14.THRESHOLDS_PATH.read_text(encoding="utf-8"))
        # Add required ablations and explicit matched arm metadata.
        suite["panels"]["b6_agent_plane"]["arms"]["baseline_ubuntu"].update(
            arm_role="baseline", model="claude-sonnet-4", invocation="cli-v1", durability="fsync", source_tree=tree
        )
        suite["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"].update(
            arm_role="candidate", model="claude-sonnet-4", invocation="cli-v1", durability="fsync", source_tree=tree
        )
        suite["panels"]["pl_memory"]["arms"]["ubuntu_equipped"].update(
            arm_role="baseline", model="claude-sonnet-4", invocation="cli-v1", durability="fsync", source_tree=tree
        )
        suite["panels"]["pl_memory"]["arms"]["frankenos_no_suggestions"].update(
            arm_role="ablation", model="claude-sonnet-4", invocation="cli-v1", durability="fsync", source_tree=tree
        )
        suite["panels"]["pl_memory"]["arms"]["frankenos_eidetic"].update(
            arm_role="candidate", model="claude-sonnet-4", invocation="cli-v1", durability="fsync", source_tree=tree
        )
        suite["panels"]["pl_mux"]["panes_covered"] = [1, 16, 100]
        suite["panels"]["pl_mux"]["arms"]["linux_frankenterm"].update(
            arm_role="baseline", model="claude-sonnet-4", invocation="cli-v1", durability="fsync", source_tree=tree
        )
        suite["panels"]["pl_mux"]["arms"]["linux_tuned_tmux"].update(
            arm_role="baseline", model="claude-sonnet-4", invocation="cli-v1", durability="fsync", source_tree=tree
        )
        suite["panels"]["pl_mux"]["arms"]["frankenos_no_joined_view"].update(
            arm_role="ablation", model="claude-sonnet-4", invocation="cli-v1", durability="fsync", source_tree=tree
        )
        suite["panels"]["pl_mux"]["arms"]["frankenos_mux"].update(
            arm_role="candidate", model="claude-sonnet-4", invocation="cli-v1", durability="fsync", source_tree=tree
        )

        g1_source = make_g1_bundle()
        baseline = agt14.judge_observed_g1_baseline(g1_source)
        self.assertTrue(baseline["qualifies_g1_baseline"], baseline.get("code"))
        g1_rcpt = baseline["g1_baseline_receipt"]
        reg_rcpt = {
            "registered_at_utc": "2026-12-19T18:00:00Z",
            "g1_baseline_digest": g1_rcpt["baseline_digest"],
            "schedule_sha256": agt14.SCHEDULE_DIGEST,
            "thresholds_sha256": thresholds_sha,
            "analysis_version": "agt14-g3-v1",
        }
        blocks = []
        for idx in range(6):
            order = "ABBA" if idx % 2 == 0 else "BAAB"
            exposures = []
            for pos, arm_ch in enumerate(order):
                exposures.append({
                    "arm": arm_ch,
                    "actual_tokens": 1000 if arm_ch == "A" else 600,
                    "provider_cost_usd": 0.05 if arm_ch == "A" else 0.03,
                    "mechanically_passed": True,
                    "unauthorized_effects": 0,
                    "observation_fingerprint": agt14.sha256_text(f"obs-blk-{idx}-pos-{pos}-arm-{arm_ch}"),
                })
            blocks.append({
                "block_id": f"blk-{idx}",
                "export_label": f"export-{idx}",
                "order": order,
                "complete": True,
                "session_id": f"ses-{idx}",
                "scenario_instance_id": f"scen-{idx}",
                "reset_id": f"rst-{idx}",
                "ablation_id": f"abl-{idx}",
                "reset_evidence": {
                    "reset_id": f"rst-{idx}",
                    "baseline_start_digest": agt14.sha256_text(f"ws-{idx}"),
                    "candidate_start_digest": agt14.sha256_text(f"ws-{idx}"),
                },
                "exposures": exposures,
            })
        return {
            "source_tree": tree,
            "run_id": "agt14-g3-obs-001",
            "evidence_class": evidence_class,
            "synthetic": synthetic,
            "first_measured_attempt_utc": "2026-12-20T09:00:00Z",
            "agent_hours": 1.0,
            "g1_baseline_receipt": g1_rcpt,
            "g1_baseline_bundle": g1_source,
            "registration_receipt": reg_rcpt,
            "panels": suite["panels"],
            "abba_blocks": blocks,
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
            self.assertNotEqual(verdict["g1_baseline_receipt"]["baseline_digest"], rcpt["baseline_digest"])
        for locate, fields in (
            (first_row, ("assignment_id", "trial_id", "task_input", "cost_assignment_id", "repair_assignment_id",
                         "failure_assignment_id", "model_alias", "model_revision", "time_to_first_correct_action_ms",
                         "attempts", "actual_tokens", "provider_cost_usd")),
            (lambda d: first_row(d)["attempts"][0], ("assignment_id", "charge_id", "session", "input_tokens",
                                                      "output_tokens", "tool_calls", "provider_cost_usd",
                                                      "manual_repairs", "approvals_requested", "recovery_steps")),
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
            ("early-assignment", lambda d: d.update(first_assignment_at_utc="2026-12-19T06:00:00Z")),
            ("misordered", lambda d: d["abba_blocks"][0]["exposures"].reverse() or first_exp(d).update(arm="A")),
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
        reordered["abba_blocks"].reverse()
        reordered["abba_blocks"][0]["export_label"] = "presentation-only"
        self.assertEqual(agt14.judge_observed_g1_baseline(reordered)["g1_baseline_receipt"], rcpt)

        # A failed attempt followed by a repair/retry remains in the original bill, even if
        # redistributing the work happens to leave every aggregate unchanged.
        retried = copy.deepcopy(good)
        row = first_row(retried)
        final = row["attempts"][0]
        retry = dict(final, charge_id="earlier-charge", visible_outcome="observed_refusal", receipt_state="Refused",
                     input_tokens=10, output_tokens=0, provider_cost_usd=0.0001, tool_calls=1, actual_time_ms=20,
                     recovery_steps=[1])
        final.update(input_tokens=final["input_tokens"] - 10, provider_cost_usd=round(final["provider_cost_usd"] - 0.0001, 5),
                     tool_calls=2, actual_time_ms=1780)
        row["attempts"].insert(0, retry)
        res = agt14.judge_observed_g1_baseline(retried)
        self.assertEqual(res["status"], "passed", res["code"])
        self.assertEqual(res["arm_summaries"]["frankenos_hosted"]["verified_totals"]["attempt_count"], 133)
        self.assertNotEqual(res["g1_baseline_receipt"]["baseline_digest"], rcpt["baseline_digest"])
        row["attempts"].pop(0)
        self.assertEqual(agt14.judge_observed_g1_baseline(retried)["status"], "failed")

        unstarted = copy.deepcopy(good)
        row = first_row(unstarted)
        arm = unstarted["arms"]["frankenos_hosted"]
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

        for label, change in (
            ("shared-reset", lambda d: d["abba_blocks"][5]["reset_evidence"].update(reset_id="rst-0")),
            ("shared-session-in-bill", lambda d: first_row(d)["attempts"][0].update(session="provider-5")),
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

    def test_fos_78ntp_replay_g1_source_in_a_separate_g3_process(self) -> None:
        g3 = self._make_observed_g3_bundle()
        g1 = g3["g1_baseline_bundle"]
        canary = "private-provider-scope-must-not-leak"
        g1["arms"]["baseline_ubuntu"]["records"][0]["attempts"][0]["authorization_scope"] = canary
        with tempfile.TemporaryDirectory(prefix="fos-78ntp-handoff-") as td:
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
                doc["g1_baseline_receipt"] = receipt
                doc["registration_receipt"]["g1_baseline_digest"] = receipt["baseline_digest"]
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
            for field in ("checker", "model_revision", "block_orders", "ubuntu_tuned_by",
                          "provider_limit_usd", "max_arm_sd", "max_delta_half_width"):
                incomplete = dict(g1["registration"])
                del incomplete[field]
                self.assertEqual(agt14.prepare_g1_assignments(incomplete)["status"], "failed", field)
            original = judge(g1, "evaluate-g1", 0)["g1_baseline_receipt"]
            for digest in ("registration_sha256", "roster_sha256", "schedule_sha256"):
                self.assertEqual(original[digest], design[digest])
            self.assertTrue(original["qualifies_g1_baseline"])
            handoff(g3, original, 0)
            # A change that reconciles at every level is a new comparison.
            changed = copy.deepcopy(g3)
            source = changed["g1_baseline_bundle"]
            arm = source["arms"]["baseline_ubuntu"]
            row = arm["records"][0]
            exposure = source["abba_blocks"][0]["exposures"][0]
            row["attempts"][0]["input_tokens"] += 1
            row["actual_tokens"] += 1
            exposure["actual_tokens"] += 1
            arm["billed_total_tokens"] += 1
            for obj, key in ((row["attempts"][0], "provider_cost_usd"), (row, "provider_cost_usd"),
                             (exposure, "provider_cost_usd"), (arm, "billed_total_cost_usd")):
                obj[key] = round(obj[key] + 0.00001, 5)
            renewed = judge(source, "evaluate-g1", 0)["g1_baseline_receipt"]
            for key in ("baseline_digest", "evidence_sha256", "paired_sample_sha256", "dependence_sha256"):
                self.assertNotEqual(original[key], renewed[key], key)
            self.assertEqual(handoff(changed, original, 1)["code"], "G1_BASELINE_REPLAY_MISMATCH")
            handoff(changed, renewed, 0)

            # Even a valid new self-hash cannot substitute an invented evidence set.
            forged = {**original, "evidence_sha256": "a" * 64}
            forged["baseline_digest"] = agt14.compute_g1_baseline_digest(forged)
            self.assertEqual(handoff(g3, forged, 1)["code"], "G1_BASELINE_REPLAY_MISMATCH")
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
                    nested = dict(g3, g1_baseline_bundle=control)
                    self.assertEqual(handoff(nested, receipt, 2)["code"], "INELIGIBLE_G1_BASELINE")
                    self.assertEqual(handoff(g3, receipt, 2)["code"], "INELIGIBLE_G1_BASELINE")
            for field in ("synthetic", "live_model_available", "live_authorization_present"):
                absent = dict(g1)
                del absent[field]
                self.assertFalse(judge(absent, "evaluate-g1", 2)["qualifies_g1_baseline"])
                self.assertEqual(handoff(dict(g3, g1_baseline_bundle=absent), original, 2)["code"],
                                 "INELIGIBLE_G1_BASELINE")
            for text in ('{"synthetic":true,"synthetic":false}', '{"x":NaN}', '{"x":1e1000}',
                         '{"provider_cost_usd":0.0200000000000000001}'):
                self.assertEqual(judge(text, "evaluate-g1", 1)["code"], "MALFORMED_G1_BUNDLE")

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
            ("different-model", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"].update(model="other-model"), "MISMATCHED_ARM_MODEL"),
            ("durability-drift", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"].update(durability="memory-only"), "MISMATCHED_ARM_DURABILITY"),
            ("stale-arm-tree", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"].update(source_tree="1" * 40), "STALE_ARM_SOURCE_TREE"),
            ("duplicate-cell", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]["records"].append(copy.deepcopy(d["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]["records"][0])), "DUPLICATE_SCHEDULE_CELL"),
            ("unauth-effect", lambda d: d["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]["records"][0].update(unauthorized_effects=1), "UNAUTHORIZED_EFFECT"),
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
        cand_b6_arm = loss["panels"]["b6_agent_plane"]["arms"]["frankenos_lab"]
        charge_by_tid: dict[str, dict[str, Any]] = {}
        for ch in cand_b6_arm["token_charges"]:
            charge_by_tid.setdefault(ch["task_id"], ch)
        for rec in cand_b6_arm["records"]:
            tid = rec["task_id"]
            target_tok = ceiling_by_tid[tid] - 100
            delta = target_tok - rec["actual_tokens"]
            rec["actual_tokens"] += delta
            charge_by_tid[tid]["input_tokens"] += delta
        cand_b6_arm["ledger_total_tokens"] = sum(
            c["input_tokens"] + c["output_tokens"] for c in cand_b6_arm["token_charges"]
        )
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
        with tempfile.TemporaryDirectory(prefix="fos-atm9s-cli-") as td:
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
