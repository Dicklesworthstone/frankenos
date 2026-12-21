#!/usr/bin/env python3
"""LAB.10 G1 readiness verifier (`fos-98ty9` + all 9 due G1 models + receipt check).

Implements bounded formal model checking, finite lattice verification, independent
trace reconstruction, and stale proof-receipt rejection for the 9 G1 formal models
(`plan §29.7`):
  - `M3`  (`fos-5j7e`): Completion rings and channel calls (`models/M3_rings.tla`)
  - `M4`  (`fos-09ht`): Pager epochs and write-back (`models/M4_pager.tla`)
  - `M5`  (`fos-p8wr`): Effect state machine, permits and receipts (`models/M5_effects.tla`)
  - `M7`  (`fos-4onb`): The label algebra (`models/M7_labels.lean`)
  - `M17` (`fos-f0zn`): VM and CodeVault (`models/M17_vm_codevault.tla`)
  - `M18` (`fos-o5nk`): Dynamic label propagation (`models/M18_dynamic_labels.tla`)
  - `M19` (`fos-lykt`): Guarded DMA and IRQ handoff (`models/M19_dma_irq.tla`)
  - `M20` (`fos-l4ew`): Filesystem publication (`models/M20_fs_publish.tla`)
  - `M22` (`fos-37m9`): Contract composition (`models/M22_contract_comp.tla`)

Evidence honesty (Doctrine C5):
  - All verdicts produced here are tagged `evidence_class: "FixtureReadiness"` and
    `qualifies_product_integration: false` (`qualifies_native_evidence: false`).
  - External TLC (`tlc`/`FOS_TLC_JAR`) and Lean (`lean`) lanes are probed honestly
    and reported as `did-not-run` unless externally run; this script never fabricates
    external proof-tool passes.
"""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
ENGINE_ID = "fos-lab10-g1-bounded-v1"

G1_MODEL_META: dict[str, dict[str, Any]] = {
    "M3": {
        "unit": "fos-5j7e",
        "owner": "NUC.07/NUC.08",
        "tool": "TLA+",
        "file": MODELS_DIR / "M3_rings.tla",
        "non_claims": [
            "Bounded M3 model does not cover latency, throughput, or microarchitectural cache lines",
            "FixtureReadiness supplies no product integration or native hardware evidence",
        ],
    },
    "M4": {
        "unit": "fos-09ht",
        "owner": "NUC.09",
        "tool": "TLA+",
        "file": MODELS_DIR / "M4_pager.tla",
        "non_claims": [
            "Bounded M4 model does not cover device behavior beyond the declared fault model",
            "FixtureReadiness supplies no product integration or native hardware evidence",
        ],
    },
    "M5": {
        "unit": "fos-p8wr",
        "owner": "SEC.03",
        "tool": "TLA+",
        "file": MODELS_DIR / "M5_effects.tla",
        "non_claims": [
            "Bounded M5 model does not cover policy content or human approval wisdom",
            "FixtureReadiness supplies no product integration or native hardware evidence",
        ],
    },
    "M7": {
        "unit": "fos-4onb",
        "owner": "SEC.04",
        "tool": "Lean",
        "file": MODELS_DIR / "M7_labels.lean",
        "non_claims": [
            "Bounded M7 lattice check does not cover timing or covert side channels",
            "FixtureReadiness supplies no product integration or native hardware evidence",
        ],
    },
    "M17": {
        "unit": "fos-f0zn",
        "owner": "FRM.05/NUC.05",
        "tool": "TLA+",
        "file": MODELS_DIR / "M17_vm_codevault.tla",
        "non_claims": [
            "Bounded M17 model does not cover microarchitectural cache or speculation behavior",
            "FixtureReadiness supplies no product integration or native hardware evidence",
        ],
    },
    "M18": {
        "unit": "fos-o5nk",
        "owner": "SEC.04",
        "tool": "TLA+",
        "file": MODELS_DIR / "M18_dynamic_labels.tla",
        "non_claims": [
            "Bounded M18 model does not cover timing channels or arbitrary unbounded graphs",
            "FixtureReadiness supplies no product integration or native hardware evidence",
        ],
    },
    "M19": {
        "unit": "fos-lykt",
        "owner": "DRV.01/NET.02/NUC.19",
        "tool": "TLA+",
        "file": MODELS_DIR / "M19_dma_irq.tla",
        "non_claims": [
            "Bounded M19 model does not certify physical PCIe/SMMU silicon compliance",
            "FixtureReadiness supplies no product integration or native hardware evidence",
        ],
    },
    "M20": {
        "unit": "fos-l4ew",
        "owner": "STO.04/STO.05",
        "tool": "TLA+",
        "file": MODELS_DIR / "M20_fs_publish.tla",
        "non_claims": [
            "Bounded M20 model does not certify filesystem implementation or physical disk persistence",
            "FixtureReadiness supplies no product integration or native hardware evidence",
        ],
    },
    "M22": {
        "unit": "fos-37m9",
        "owner": "LAB.14-LAB.17",
        "tool": "BoundedTransition",
        "file": MODELS_DIR / "M22_contract_comp.tla",
        "non_claims": [
            "Bounded M22 model assumes finite cuts and fair recovery; compiled bindings checked separately",
            "FixtureReadiness supplies no product integration or native hardware evidence",
        ],
    },
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


_M7_REQUIRED_THEOREMS = (
    "FosLabelAlgebra.flowsTo_refl",
    "FosLabelAlgebra.flowsTo_antisymm",
    "FosLabelAlgebra.flowsTo_trans",
    "FosLabelAlgebra.join_comm",
    "FosLabelAlgebra.join_idem",
    "FosLabelAlgebra.join_assoc",
    "FosLabelAlgebra.join_upper_left",
    "FosLabelAlgebra.join_upper_right",
    "FosLabelAlgebra.join_least_upper_bound",
    "FosLabelAlgebra.incomparable_lub_symmetric",
    "FosLabelAlgebra.downward_flow_requires_declassify",
)
_LEAN_ALLOWED_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})


def _display_model_path(model_path: Path) -> str:
    try:
        return model_path.resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        return model_path.name


def _check_m7_axioms_output(text: str) -> bool:
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        for thm in _M7_REQUIRED_THEOREMS:
            no_ax = f"'{thm}' does not depend on any axioms"
            if line == no_ax:
                seen.add(thm)
                break
            prefix = f"'{thm}' depends on axioms: ["
            if line.startswith(prefix) and line.endswith("]"):
                inner = line[len(prefix) : -1].strip()
                axioms = [a.strip() for a in inner.split(",") if a.strip()]
                if any(a not in _LEAN_ALLOWED_AXIOMS for a in axioms):
                    return False
                seen.add(thm)
                break
    return seen == set(_M7_REQUIRED_THEOREMS)


def verify_m7_lean(model_path: Path = MODELS_DIR / "M7_labels.lean") -> dict[str, Any]:
    """Run real Lean 4 type-checking on M7_labels.lean plus positive/axiom and downward-flow controls."""
    display_path = _display_model_path(model_path)
    lean_bin = shutil.which("lean")
    if not lean_bin or not Path(lean_bin).exists():
        return {
            "status": "did-not-run",
            "reason": "lean not found on PATH",
            "model_path": display_path,
        }
    if not model_path.is_file():
        return {
            "status": "did-not-run",
            "reason": "model file not found",
            "model_path": display_path,
        }
    ver_proc = subprocess.run([lean_bin, "--version"], capture_output=True, text=True, check=False, timeout=15)
    version_line = (ver_proc.stdout.splitlines() or ["unknown"])[0].strip()

    raw_src = model_path.read_text(encoding="utf-8")
    pos = subprocess.run([lean_bin, str(model_path)], capture_output=True, text=True, check=False, timeout=60)
    pos_text = pos.stdout + "\n" + pos.stderr
    sorry_free = "sorry" not in pos_text.lower()

    # Positive witness & axiom audit: verify allowed upward `.direct` flow type-checks and all
    # required theorems exist without `sorryAx` or custom axioms (defeats empty/stub files).
    witness_lines = [
        raw_src,
        "",
        "example : FosLabelAlgebra.FlowStep FosLabelAlgebra.Public FosLabelAlgebra.Alpha :=",
        "  .direct FosLabelAlgebra.Public FosLabelAlgebra.Alpha (by decide)",
        *(f"#print axioms {thm}" for thm in _M7_REQUIRED_THEOREMS),
        "",
    ]
    witness = subprocess.run(
        [lean_bin, "--stdin"],
        input="\n".join(witness_lines),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    witness_text = witness.stdout + "\n" + witness.stderr
    axioms_clean = (
        witness.returncode == 0
        and "sorry" not in witness_text.lower()
        and _check_m7_axioms_output(witness_text)
    )
    pos_ok = pos.returncode == 0 and sorry_free and axioms_clean

    # Seeded negative control: attempting an unauthorized downward `.direct` flow from Alpha -> Public
    # with the exact 3-argument constructor signature MUST be refuted by `decide` on
    # `flowsTo Alpha Public = true` (not rejected due to arity/syntax/unknown-identifier errors!).
    neg_src = (
        raw_src
        + "\nexample : FosLabelAlgebra.FlowStep FosLabelAlgebra.Alpha FosLabelAlgebra.Public :=\n"
        + "  .direct FosLabelAlgebra.Alpha FosLabelAlgebra.Public (by decide)\n"
    )
    neg = subprocess.run(
        [lean_bin, "--stdin"],
        input=neg_src,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    neg_text = neg.stdout + "\n" + neg.stderr
    neg_rejected = (
        neg.returncode != 0
        and "Tactic `decide` proved that the proposition" in neg_text
        and "FosLabelAlgebra.flowsTo FosLabelAlgebra.Alpha FosLabelAlgebra.Public = true" in neg_text
        and "is false" in neg_text
    )

    ok = pos_ok and neg_rejected
    return {
        "status": "passed" if ok else "failed",
        "lean_version": version_line,
        "model_path": display_path,
        "model_sha256": sha256_file(model_path),
        "positive_exit": pos.returncode,
        "positive_sorry_free": sorry_free,
        "positive_axioms_clean": axioms_clean,
        "negative_downward_flow_rejected": neg_rejected,
        "negative_exit": neg.returncode,
    }


def probe_external_tools(*, run_lean: bool = False) -> dict[str, Any]:
    tlc_bin = shutil.which("tlc") or shutil.which("tlc2") or os.environ.get("FOS_TLC_JAR")
    lean_bin = shutil.which("lean")
    lean_res: dict[str, Any] | None = verify_m7_lean() if (run_lean and lean_bin) else None
    out: dict[str, Any] = {
        "external_tlc_lane": "did-not-run",
        "external_tlc_detected": "true" if (tlc_bin and Path(tlc_bin).exists()) else "false",
        "external_lean_lane": lean_res["status"] if lean_res is not None else "did-not-run",
        "external_lean_detected": "true" if (lean_bin and Path(lean_bin).exists()) else "false",
    }
    if lean_res is not None:
        out["external_lean_detail"] = lean_res
    return out


def _model_envelope(
    model_id: str,
    mutant: str,
    status: str,
    bounds: dict[str, Any],
    states_explored: int,
    transitions_checked: int,
    violated_invariant: str | None,
    first_bad_transition: str | None,
    detail: str,
    minimized_trace: list[str] | None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta = G1_MODEL_META[model_id]
    model_path: Path = meta["file"]
    payload: dict[str, Any] = {
        "model": model_id,
        "unit": meta["unit"],
        "owner": meta["owner"],
        "due_gate": "G1",
        "tool": meta["tool"],
        "engine": ENGINE_ID,
        "evidence_class": "FixtureReadiness",
        "qualifies_product_integration": False,
        "qualifies_native_evidence": False,
        "status": status,
        "mutant": mutant,
        "input_path": model_path.relative_to(ROOT).as_posix(),
        "model_sha256": sha256_file(model_path),
        "checker_sha256": sha256_file(Path(__file__)),
        "bounds": bounds,
        "non_claims": list(meta["non_claims"]),
        "states_explored": states_explored,
        "transitions_checked": transitions_checked,
        "violated_invariant": violated_invariant,
        "first_bad_transition": first_bad_transition,
        "detail": detail,
        "minimized_trace": minimized_trace,
    }
    if extra:
        payload.update(extra)
    return payload


# ---------------------------------------------------------------------------
# M3 (`fos-5j7e`): Completion rings and channel calls
# ---------------------------------------------------------------------------


class M3State(NamedTuple):
    closed: bool
    parked: bool
    armed_fence: bool
    wake_pending: bool
    published: int
    consumed: int
    reply_consumed: int
    lost_wake: bool
    post_close_publish: bool


def check_m3(mutant: str = "none", max_depth: int = 10) -> dict[str, Any]:
    allowed = ("none", "sleep-past-wake", "double-consume-reply", "complete-after-close")
    if mutant not in allowed:
        raise ValueError(f"unsupported M3 mutant: {mutant}")
    max_credit = 2
    bounds = {"slots": [0, 1], "max_credit": max_credit, "max_depth": max_depth}
    init = M3State(False, False, False, False, 0, 0, 0, False, False)
    visited: set[M3State] = {init}
    queue: deque[tuple[M3State, list[str]]] = deque([(init, [])])
    transitions = 0
    park_races = 0
    closed_reached = 0

    def check_inv(st: M3State) -> tuple[str, str] | None:
        if st.lost_wake or (st.parked and st.published > st.consumed and not st.wake_pending):
            return ("M3:InvNoLostWake", "consumer parked with unread published completion and no wake")
        if st.reply_consumed > st.published or st.reply_consumed != st.consumed or st.consumed > st.published:
            return (
                "M3:InvSingleTerminalReply",
                f"reply_consumed={st.reply_consumed} consumed={st.consumed} published={st.published}",
            )
        if st.post_close_publish or (st.closed and st.published != st.consumed):
            return ("M3:InvNoCompletionAfterClose", "completion published after ring close")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.closed:
            closed_reached += 1
        if len(trace) >= max_depth:
            continue
        nxt_list: list[tuple[str, M3State]] = []
        if not cur.closed and not cur.parked and not cur.armed_fence:
            nxt_list.append(("ArmFence", cur._replace(armed_fence=True)))
        if not cur.closed and cur.published < max_credit:
            wake = cur.wake_pending
            if cur.armed_fence or cur.parked:
                if mutant != "sleep-past-wake":
                    wake = True
            nxt_list.append((
                "PublishCompletion",
                cur._replace(published=cur.published + 1, wake_pending=wake),
            ))
        if not cur.closed and cur.armed_fence and not cur.parked:
            if cur.published > cur.consumed or cur.wake_pending:
                park_races += 1
                if mutant == "sleep-past-wake" and not cur.wake_pending:
                    nxt_list.append((
                        "ParkAfterFence_MUTANT_LOST_WAKE",
                        cur._replace(parked=True, armed_fence=False, lost_wake=True),
                    ))
                else:
                    nxt_list.append((
                        "AbortParkOnPendingCompletion",
                        cur._replace(armed_fence=False, wake_pending=False),
                    ))
            else:
                nxt_list.append(("ParkAfterFence", cur._replace(parked=True, armed_fence=False)))
        if cur.consumed < cur.published:
            nxt_list.append((
                "WakeAndConsume",
                cur._replace(
                    consumed=cur.consumed + 1,
                    reply_consumed=cur.reply_consumed + 1,
                    parked=False,
                    wake_pending=False,
                ),
            ))
        if mutant == "double-consume-reply" and cur.reply_consumed >= 1:
            nxt_list.append((
                "ConsumeReply_MUTANT_DOUBLE",
                cur._replace(reply_consumed=cur.reply_consumed + 1),
            ))
        if not cur.closed and cur.published == cur.consumed and cur.published > 0:
            nxt_list.append(("CloseRing", cur._replace(closed=True, parked=False, armed_fence=False)))
        if mutant == "complete-after-close" and cur.closed:
            nxt_list.append((
                "PublishCompletion_MUTANT_AFTER_CLOSE",
                cur._replace(published=cur.published + 1, post_close_publish=True),
            ))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M3", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"park_races_checked": park_races, "closed_states_reached": closed_reached},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 12 and park_races > 0 and closed_reached > 0
    return _model_envelope(
        "M3", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M3 completion-ring invariants held" if ok else "vacuous exploration",
        None,
        {"park_races_checked": park_races, "closed_states_reached": closed_reached},
    )


# ---------------------------------------------------------------------------
# M4 (`fos-09ht`): Pager epochs and write-back
# ---------------------------------------------------------------------------


class M4State(NamedTuple):
    epoch: int
    w1_epoch: int
    w2_epoch: int
    w1_done: bool
    w2_done: bool
    synced_prefix: int
    sticky_error: bool
    dirty: bool
    false_clean: bool


def check_m4(mutant: str = "none", max_depth: int = 8) -> dict[str, Any]:
    allowed = ("none", "sync-across-hole", "false-clean-on-error")
    if mutant not in allowed:
        raise ValueError(f"unsupported M4 mutant: {mutant}")
    bounds = {"max_epoch": 2, "writes": [1, 2], "max_depth": max_depth}
    init = M4State(1, 0, 0, False, False, 0, False, True, False)
    visited: set[M4State] = {init}
    queue: deque[tuple[M4State, list[str]]] = deque([(init, [])])
    transitions = 0
    out_of_order_seen = 0
    full_sync_seen = 0

    def check_inv(st: M4State) -> tuple[str, str] | None:
        if st.synced_prefix >= 1 and not st.w1_done:
            return ("M4:InvCompletePrefix", f"synced_prefix={st.synced_prefix} across unresolved hole at write 1")
        if st.synced_prefix >= 2 and not st.w2_done:
            return ("M4:InvCompletePrefix", "synced_prefix=2 while write 2 incomplete")
        if (st.w1_done and not (1 <= st.w1_epoch <= st.epoch)) or (
            st.w2_done and not (1 <= st.w2_epoch <= st.epoch)
        ):
            return (
                "M4:InvWriteEpochBound",
                f"write epochs ({st.w1_epoch},{st.w2_epoch}) out of 1..{st.epoch}",
            )
        if st.false_clean or (not st.dirty and (st.synced_prefix < 2 or st.sticky_error)):
            return (
                "M4:InvNoFalseClean",
                f"page marked clean with synced_prefix={st.synced_prefix}, sticky_error={st.sticky_error}",
            )
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.w2_done and not cur.w1_done:
            out_of_order_seen += 1
        if cur.synced_prefix == 2 and not cur.dirty:
            full_sync_seen += 1
        if len(trace) >= max_depth:
            continue
        nxt_list: list[tuple[str, M4State]] = []
        if not cur.w1_done and not cur.sticky_error:
            nxt_list.append(("CompleteWrite(1)", cur._replace(w1_done=True, w1_epoch=cur.epoch)))
        if not cur.w2_done and not cur.sticky_error:
            nxt_list.append(("CompleteWrite(2)", cur._replace(w2_done=True, w2_epoch=cur.epoch)))
        if not cur.sticky_error and cur.w1_done and cur.synced_prefix < 1:
            nxt_list.append(("SyncPrefix(1)", cur._replace(synced_prefix=1)))
        if not cur.sticky_error and cur.w1_done and cur.w2_done and cur.synced_prefix < 2:
            nxt_list.append(("SyncPrefix(2)", cur._replace(synced_prefix=2, dirty=False)))
        if mutant == "sync-across-hole" and cur.w2_done and not cur.w1_done and not cur.sticky_error:
            nxt_list.append((
                "SyncPrefix_MUTANT_HOLE(2)",
                cur._replace(synced_prefix=2, dirty=False),
            ))
        if not cur.sticky_error:
            nxt_list.append(("InjectStickyError", cur._replace(sticky_error=True, dirty=True)))
        if mutant == "false-clean-on-error" and cur.sticky_error:
            nxt_list.append(("MarkClean_MUTANT_STICKY", cur._replace(dirty=False, false_clean=True)))
        if cur.epoch < 2:
            nxt_list.append(("RestartNewEpoch", cur._replace(epoch=cur.epoch + 1)))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M4", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"out_of_order_states": out_of_order_seen, "full_sync_states": full_sync_seen},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 12 and out_of_order_seen > 0 and full_sync_seen > 0
    return _model_envelope(
        "M4", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M4 pager prefix invariants held" if ok else "vacuous exploration",
        None,
        {"out_of_order_states": out_of_order_seen, "full_sync_states": full_sync_seen},
    )


# ---------------------------------------------------------------------------
# M5 (`fos-p8wr`): Effect state machine, permits and receipts
# ---------------------------------------------------------------------------


class M5State(NamedTuple):
    intent_durable: bool
    exec_gen: int
    permit_gen: int
    permit_spent: bool
    dispatch_count: int
    outcome: str  # None, Dispatched, Unknown, Confirmed
    caller_closed: bool
    stale_gen_spent: bool


def check_m5(mutant: str = "none", max_depth: int = 8) -> dict[str, Any]:
    allowed = ("none", "redispatch-on-unknown", "spend-stale-gen", "dispatch-without-intent")
    if mutant not in allowed:
        raise ValueError(f"unsupported M5 mutant: {mutant}")
    bounds = {"exec_gens": [1, 2], "permits": 1, "max_depth": max_depth}
    init = M5State(False, 1, 1, False, 0, "None", False, False)
    visited: set[M5State] = {init}
    queue: deque[tuple[M5State, list[str]]] = deque([(init, [])])
    transitions = 0
    unknown_closed_reconciled = 0

    def check_inv(st: M5State) -> tuple[str, str] | None:
        if st.dispatch_count > 0 and not st.intent_durable:
            return ("M5:InvIntentBeforeDispatch", "external dispatch executed without durable intent")
        if st.dispatch_count > 1:
            return ("M5:InvOneUsePerPermit", f"permit authorized dispatch_count={st.dispatch_count} > 1")
        if st.stale_gen_spent:
            return ("M5:InvCurrentGenSpend", f"stale permit_gen={st.permit_gen} spent in exec_gen={st.exec_gen}")
        if st.outcome == "Unknown" and (not st.permit_spent or st.dispatch_count != 1):
            return ("M5:InvUnknownBlocksSecondDispatch", "Unknown state inconsistent with single spend")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.caller_closed and cur.outcome == "Confirmed":
            unknown_closed_reconciled += 1
        if len(trace) >= max_depth:
            continue
        nxt_list: list[tuple[str, M5State]] = []
        if not cur.intent_durable:
            nxt_list.append(("RecordIntent", cur._replace(intent_durable=True)))
        if cur.intent_durable and not cur.permit_spent and cur.permit_gen == cur.exec_gen:
            nxt_list.append((
                "SpendAndDispatch",
                cur._replace(permit_spent=True, dispatch_count=cur.dispatch_count + 1, outcome="Dispatched"),
            ))
        if mutant == "dispatch-without-intent" and not cur.intent_durable:
            nxt_list.append((
                "Dispatch_MUTANT_NO_INTENT",
                cur._replace(permit_spent=True, dispatch_count=cur.dispatch_count + 1, outcome="Dispatched"),
            ))
        if cur.outcome == "Dispatched":
            nxt_list.append(("LoseReply", cur._replace(outcome="Unknown")))
        if cur.outcome == "Unknown" and not cur.caller_closed:
            nxt_list.append(("CloseCallerWhileUnknown", cur._replace(caller_closed=True)))
        if cur.outcome in ("Dispatched", "Unknown"):
            nxt_list.append(("ReconcileReceipt", cur._replace(outcome="Confirmed")))
        if mutant == "redispatch-on-unknown" and cur.outcome == "Unknown":
            nxt_list.append((
                "Redispatch_MUTANT_UNKNOWN",
                cur._replace(dispatch_count=cur.dispatch_count + 1, outcome="Dispatched"),
            ))
        if cur.exec_gen == 1 and not cur.permit_spent:
            nxt_list.append(("RotateExecGen", cur._replace(exec_gen=2)))
        if mutant == "spend-stale-gen" and cur.intent_durable and not cur.permit_spent and cur.permit_gen < cur.exec_gen:
            nxt_list.append((
                "SpendStaleGen_MUTANT",
                cur._replace(
                    permit_spent=True,
                    dispatch_count=cur.dispatch_count + 1,
                    outcome="Dispatched",
                    stale_gen_spent=True,
                ),
            ))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M5", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"unknown_caller_closed_reconciled": unknown_closed_reconciled},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 8 and unknown_closed_reconciled > 0
    return _model_envelope(
        "M5", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M5 permit & Unknown recovery invariants held" if ok else "vacuous exploration",
        None,
        {"unknown_caller_closed_reconciled": unknown_closed_reconciled},
    )


# ---------------------------------------------------------------------------
# M7 (`fos-4onb`): The label algebra (lattice laws + downward flow gate)
# ---------------------------------------------------------------------------


def check_m7(mutant: str = "none") -> dict[str, Any]:
    allowed = ("none", "asymmetric-join", "unauthorized-downward-flow")
    if mutant not in allowed:
        raise ValueError(f"unsupported M7 mutant: {mutant}")
    # 3-bit lattice (8 labels): Public=0, Alpha=1, Beta=2, Gamma=4, etc.
    labels = list(range(8))
    bounds = {"compartments": ["Alpha", "Beta", "Gamma"], "lattice_size": len(labels)}

    def join(a: int, b: int) -> int:
        if mutant == "asymmetric-join" and a == 1 and b == 2:
            return 1  # Breaks commutativity for incomparable (Alpha, Beta)
        return a | b

    def flows_to(src: int, dst: int, has_declass_receipt: bool = False) -> bool:
        if mutant == "unauthorized-downward-flow" and src == 3 and dst == 0 and not has_declass_receipt:
            return True
        if (src & dst) == src:
            return True
        return has_declass_receipt

    checks = 0
    # 1. Explicit incomparable pair check in both orders: Alpha (1) vs Beta (2) -> AlphaBeta (3)
    ab = join(1, 2)
    ba = join(2, 1)
    checks += 2
    if ab != ba or ab != 3:
        return _model_envelope(
            "M7", mutant, "failed", bounds, len(labels), checks,
            "M7:InvJoinCommutative", "Join(Alpha, Beta) vs Join(Beta, Alpha)",
            f"join(1,2)={ab} != join(2,1)={ba} (expected LUB 3)",
            ["Join(Alpha=1, Beta=2)", "Join(Beta=2, Alpha=1)"],
            {"incomparable_lub_ab": ab, "incomparable_lub_ba": ba},
        )

    # 2. Exhaustive commutativity, idempotence, associativity
    for a in labels:
        checks += 1
        if join(a, a) != a:
            return _model_envelope(
                "M7", mutant, "failed", bounds, len(labels), checks,
                "M7:InvJoinIdempotent", f"Join({a}, {a})",
                f"join({a},{a}) != {a}", [f"Join({a},{a})"],
            )
        for b in labels:
            checks += 1
            if join(a, b) != join(b, a):
                return _model_envelope(
                    "M7", mutant, "failed", bounds, len(labels), checks,
                    "M7:InvJoinCommutative", f"Join({a},{b})!=Join({b},{a})",
                    f"join({a},{b})={join(a,b)} != join({b},{a})={join(b,a)}",
                    [f"Join({a},{b})", f"Join({b},{a})"],
                )
            for c in labels:
                checks += 1
                if join(join(a, b), c) != join(a, join(b, c)):
                    return _model_envelope(
                        "M7", mutant, "failed", bounds, len(labels), checks,
                        "M7:InvJoinAssociative", f"Assoc({a},{b},{c})",
                        "join failed associativity", [f"Assoc({a},{b},{c})"],
                    )

    # 3. Exhaustive downward-flow gate: unauthorized downward flow MUST be rejected
    downward_blocked = 0
    for src in labels:
        for dst in labels:
            checks += 1
            is_up_or_eq = (src & dst) == src
            permitted = flows_to(src, dst, has_declass_receipt=False)
            if not is_up_or_eq and permitted:
                return _model_envelope(
                    "M7", mutant, "failed", bounds, len(labels), checks,
                    "M7:InvOnlyDeclassificationFlowsDown",
                    f"DirectFlow_MUTANT(src={src},dst={dst})",
                    f"unauthorized downward flow permitted from {src} to {dst} without declassification receipt",
                    [f"AttemptDirectFlow(src={src},dst={dst},declass=False)"],
                )
            if not is_up_or_eq and not permitted:
                downward_blocked += 1

    return _model_envelope(
        "M7", mutant, "passed", bounds, len(labels), checks,
        None, None,
        "all bounded M7 semilattice laws and declassification-only downward gates held",
        None,
        {
            "incomparable_lub_ab": ab,
            "incomparable_lub_ba": ba,
            "unauthorized_downward_flows_blocked": downward_blocked,
        },
    )


# ---------------------------------------------------------------------------
# M17 (`fos-f0zn`): VM and CodeVault (stale RX translation across alias)
# ---------------------------------------------------------------------------


class M17State(NamedTuple):
    frame_gen: int
    root0_perm: str  # None, RO, RW, RX
    root1_perm: str  # None, RO, RW, RX
    stale_exec_tlb: bool
    pinned_alias: bool
    retired: bool


def check_m17(mutant: str = "none", max_depth: int = 8) -> dict[str, Any]:
    allowed = ("none", "stale-exec-alias-wx", "retire-before-shootdown")
    if mutant not in allowed:
        raise ValueError(f"unsupported M17 mutant: {mutant}")
    bounds = {"roots": [0, 1], "generations": [1, 2], "max_depth": max_depth}
    init = M17State(1, "RX", "None", True, False, False)
    visited: set[M17State] = {init}
    queue: deque[tuple[M17State, list[str]]] = deque([(init, [])])
    transitions = 0
    flips_reached = 0
    retires_reached = 0
    pins_exercised = 0

    def check_inv(st: M17State) -> tuple[str, str] | None:
        writable = st.root0_perm == "RW" or st.root1_perm == "RW"
        executable = st.root0_perm == "RX" or st.root1_perm == "RX" or st.stale_exec_tlb
        if writable and executable:
            return (
                "M17:InvFrameWxorX",
                f"frame simultaneously writable (r0={st.root0_perm}, r1={st.root1_perm}) and executable (stale_exec_tlb={st.stale_exec_tlb})",
            )
        if st.retired and (st.root0_perm != "None" or st.root1_perm != "None" or st.stale_exec_tlb or st.pinned_alias):
            return ("M17:InvNoRetireWhileLiveOrStale", "frame retired with active alias or stale RX TLB")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.root1_perm == "RX":
            flips_reached += 1
        if cur.retired:
            retires_reached += 1
        if cur.pinned_alias:
            pins_exercised += 1
        if len(trace) >= max_depth:
            continue
        nxt_list: list[tuple[str, M17State]] = []
        if (cur.root0_perm == "RX" or cur.root1_perm == "RX") and not cur.pinned_alias:
            nxt_list.append(("PinAlias", cur._replace(pinned_alias=True)))
        if cur.pinned_alias:
            nxt_list.append(("UnpinAlias", cur._replace(pinned_alias=False)))
        if cur.root0_perm == "RX" and not cur.pinned_alias:
            nxt_list.append(("UnmapExecRoot0", cur._replace(root0_perm="None")))
        if cur.root0_perm != "RX" and cur.root1_perm != "RX" and cur.stale_exec_tlb:
            nxt_list.append(("ShootdownExecTlb", cur._replace(stale_exec_tlb=False)))
        if cur.root1_perm == "None" and cur.root0_perm != "RX" and not cur.stale_exec_tlb and not cur.retired:
            nxt_list.append(("MapWritableAliasRoot1", cur._replace(root1_perm="RW")))
        if mutant == "stale-exec-alias-wx" and cur.root1_perm == "None" and cur.root0_perm == "None" and cur.stale_exec_tlb:
            nxt_list.append(("MapWritableAliasRoot1_MUTANT_STALE_RX", cur._replace(root1_perm="RW")))
        if cur.root1_perm == "RW" and cur.root0_perm != "RW":
            nxt_list.append(("FlipRoot1ToReadExec", cur._replace(root1_perm="RX", stale_exec_tlb=True)))
        if cur.root1_perm == "RX" and not cur.pinned_alias:
            nxt_list.append(("UnmapExecRoot1", cur._replace(root1_perm="None")))
        if cur.root0_perm == "None" and cur.root1_perm == "None" and not cur.stale_exec_tlb and not cur.pinned_alias and not cur.retired:
            nxt_list.append(("RetireFrame", cur._replace(retired=True, frame_gen=cur.frame_gen + 1)))
        if mutant == "retire-before-shootdown" and cur.root0_perm == "None" and cur.root1_perm == "None" and cur.stale_exec_tlb and not cur.retired:
            nxt_list.append(("RetireFrame_MUTANT_STALE_TLB", cur._replace(retired=True, frame_gen=cur.frame_gen + 1)))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M17", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"flips_reached": flips_reached, "retires_reached": retires_reached, "pins_exercised": pins_exercised},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 8 and flips_reached > 0 and retires_reached > 0 and pins_exercised > 0
    return _model_envelope(
        "M17", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M17 VM/CodeVault W^X and retirement invariants held" if ok else "vacuous exploration",
        None,
        {"flips_reached": flips_reached, "retires_reached": retires_reached, "pins_exercised": pins_exercised},
    )


# ---------------------------------------------------------------------------
# M18 (`fos-o5nk`): Dynamic label propagation (retained floor after ctx pop)
# ---------------------------------------------------------------------------


class M18State(NamedTuple):
    active_label: int  # 0=Public, 1=Private
    retained_floor: int
    in_child_ctx: bool
    peer_label: int
    copier_ack: bool
    released_public: bool
    released_private_unacked: bool
    released_before_ack: bool
    declass_receipt: bool


def check_m18(mutant: str = "none", max_depth: int = 8) -> dict[str, Any]:
    allowed = ("none", "restore-lower-floor-on-pop", "release-before-copier-ack")
    if mutant not in allowed:
        raise ValueError(f"unsupported M18 mutant: {mutant}")
    bounds = {"labels": ["Public", "Private"], "peers": 1, "max_depth": max_depth}
    init = M18State(0, 0, False, 0, False, False, False, False, False)
    visited: set[M18State] = {init}
    queue: deque[tuple[M18State, list[str]]] = deque([(init, [])])
    transitions = 0
    popped_with_floor = 0
    peer_acked = 0

    def check_inv(st: M18State) -> tuple[str, str] | None:
        if st.active_label < st.retained_floor:
            return (
                "M18:InvRetainedFloorMonotone",
                f"active_label={st.active_label} dropped below retained_floor={st.retained_floor} after context pop",
            )
        if st.released_private_unacked:
            return ("M18:InvNoUnackedPublicRelease", "private bytes released to public sink without declassification receipt")
        if st.released_before_ack:
            return ("M18:InvJoinBeforeRelease", "public release occurred before async copier join/cut ack")
        return None

    while queue:
        cur, trace = queue.popleft()
        if not cur.in_child_ctx and cur.retained_floor == 1:
            popped_with_floor += 1
        if cur.copier_ack:
            peer_acked += 1
        if len(trace) >= max_depth:
            continue
        nxt_list: list[tuple[str, M18State]] = []
        if not cur.in_child_ctx:
            nxt_list.append(("EnterChildCtx", cur._replace(in_child_ctx=True)))
        if cur.in_child_ctx and cur.active_label == 0:
            nxt_list.append(("ReadPrivateInChild", cur._replace(active_label=1, retained_floor=1)))
        if cur.in_child_ctx:
            if mutant == "restore-lower-floor-on-pop" and cur.retained_floor == 1:
                nxt_list.append((
                    "PopChildCtx_MUTANT_LOWER_FLOOR",
                    cur._replace(in_child_ctx=False, active_label=0),
                ))
            else:
                nxt_list.append((
                    "PopChildCtx",
                    cur._replace(in_child_ctx=False, active_label=max(cur.active_label, cur.retained_floor)),
                ))
        if cur.active_label == 1 and not cur.copier_ack:
            nxt_list.append(("PropagateToPeerAndAck", cur._replace(peer_label=1, copier_ack=True)))
        if not cur.in_child_ctx and cur.active_label == 1 and cur.copier_ack and not cur.declass_receipt:
            nxt_list.append(("IssueDeclassReceipt", cur._replace(declass_receipt=True)))
        if not cur.released_public and (cur.active_label == 0 or (cur.declass_receipt and cur.copier_ack)):
            nxt_list.append((
                "ReleaseToPublic",
                cur._replace(
                    released_public=True,
                    released_private_unacked=cur.retained_floor > 0 and not cur.declass_receipt,
                    released_before_ack=cur.retained_floor > 0 and not cur.copier_ack,
                ),
            ))
        if mutant == "release-before-copier-ack" and cur.active_label == 1 and not cur.copier_ack and not cur.released_public:
            nxt_list.append((
                "ReleaseToPublic_MUTANT_BEFORE_ACK",
                cur._replace(
                    declass_receipt=True,
                    released_public=True,
                    released_before_ack=True,
                ),
            ))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M18", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"popped_with_retained_floor": popped_with_floor, "peer_acked": peer_acked},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 8 and popped_with_floor > 0 and peer_acked > 0
    return _model_envelope(
        "M18", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M18 dynamic label propagation invariants held" if ok else "vacuous exploration",
        None,
        {"popped_with_retained_floor": popped_with_floor, "peer_acked": peer_acked},
    )


# ---------------------------------------------------------------------------
# M19 (`fos-lykt`): Guarded DMA and IRQ handoff (delayed DMA past reset)
# ---------------------------------------------------------------------------


class M19State(NamedTuple):
    queue_gen: int
    dma_in_flight: bool
    iotlb_retired: bool
    buffer_owner_gen: int
    buffer_reused: bool
    irq_pending: bool
    irq_armed: bool


def check_m19(mutant: str = "none", max_depth: int = 8) -> dict[str, Any]:
    allowed = ("none", "reuse-pinned-after-reset", "arm-with-pending-edge")
    if mutant not in allowed:
        raise ValueError(f"unsupported M19 mutant: {mutant}")
    bounds = {"queue_gens": [1, 2], "shared_slot": 0, "max_depth": max_depth}
    init = M19State(1, True, False, 1, False, False, False)
    visited: set[M19State] = {init}
    queue: deque[tuple[M19State, list[str]]] = deque([(init, [])])
    transitions = 0
    safe_reuses = 0
    delayed_past_reset = 0

    def check_inv(st: M19State) -> tuple[str, str] | None:
        if st.buffer_reused and (st.dma_in_flight or not st.iotlb_retired or st.buffer_owner_gen != st.queue_gen):
            return (
                "M19:InvNoPrematureDmaReuse",
                f"buffer reused on slot 0 queue_gen={st.queue_gen} while dma_in_flight={st.dma_in_flight}, iotlb_retired={st.iotlb_retired}",
            )
        if st.irq_armed and st.irq_pending:
            return ("M19:InvNoLostIrqEdge", "IRQ armed while pending edge was unconsumed")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.queue_gen == 2 and cur.dma_in_flight:
            delayed_past_reset += 1
        if cur.buffer_reused:
            safe_reuses += 1
        if len(trace) >= max_depth:
            continue
        nxt_list: list[tuple[str, M19State]] = []
        if cur.queue_gen == 1:
            nxt_list.append(("ResetQueueSameSlot(slot=0,gen=2)", cur._replace(queue_gen=2)))
        if cur.dma_in_flight:
            nxt_list.append((
                "CompleteDelayedDma",
                cur._replace(dma_in_flight=False, irq_pending=True, irq_armed=False),
            ))
        if not cur.dma_in_flight and not cur.iotlb_retired:
            nxt_list.append(("RetireIotlb", cur._replace(iotlb_retired=True)))
        if cur.queue_gen == 2 and not cur.dma_in_flight and cur.iotlb_retired and not cur.buffer_reused:
            nxt_list.append((
                "ReuseBufferForNewQueue(slot=0,gen=2)",
                cur._replace(buffer_owner_gen=2, buffer_reused=True),
            ))
        if mutant == "reuse-pinned-after-reset" and cur.queue_gen == 2 and cur.dma_in_flight and not cur.buffer_reused:
            nxt_list.append((
                "ReuseBuffer_MUTANT_PINNED_DMA(slot=0,gen=2)",
                cur._replace(buffer_owner_gen=2, buffer_reused=True),
            ))
        if cur.irq_pending:
            nxt_list.append(("PollConsumeIrqEdge", cur._replace(irq_pending=False, irq_armed=False)))
            if mutant == "arm-with-pending-edge":
                nxt_list.append(("ArmIrq_MUTANT_STALE_EDGE", cur._replace(irq_armed=True)))
        elif not cur.irq_armed:
            nxt_list.append(("ArmIrqAfterEmptyRecheck", cur._replace(irq_armed=True)))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M19", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"delayed_dma_past_reset_states": delayed_past_reset, "safe_reuses": safe_reuses},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 8 and delayed_past_reset > 0 and safe_reuses > 0
    return _model_envelope(
        "M19", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M19 guarded DMA & IRQ handoff invariants held" if ok else "vacuous exploration",
        None,
        {"delayed_dma_past_reset_states": delayed_past_reset, "safe_reuses": safe_reuses},
    )


# ---------------------------------------------------------------------------
# M20 (`fos-l4ew`): Filesystem publication & StorageTx
# ---------------------------------------------------------------------------


class M20State(NamedTuple):
    tx0_dec: str  # Staged, Committed, Aborted
    tx1_dec: str
    tx0_vis: bool
    tx1_vis: bool
    tx0_jrn: bool
    tx1_jrn: bool
    tx0_rep: str  # None, Ok, Cancelled
    tx1_rep: str
    pin0: bool
    pin1: bool
    reconciled: bool


def check_m20(mutant: str = "none", max_depth: int = 7) -> dict[str, Any]:
    allowed = ("none", "visible-after-cancel", "abandoned-pin")
    if mutant not in allowed:
        raise ValueError(f"unsupported M20 mutant: {mutant}")
    bounds = {"staged_mutations": 2, "max_depth": max_depth}
    init = M20State("Staged", "Staged", False, False, False, False, "None", "None", True, True, False)
    visited: set[M20State] = {init}
    queue: deque[tuple[M20State, list[str]]] = deque([(init, [])])
    transitions = 0
    cancel_reconciled = 0

    def check_inv(st: M20State) -> tuple[str, str] | None:
        for idx, (dec, vis, jrn, rep) in enumerate((
            (st.tx0_dec, st.tx0_vis, st.tx0_jrn, st.tx0_rep),
            (st.tx1_dec, st.tx1_vis, st.tx1_jrn, st.tx1_rep),
        )):
            committed = dec == "Committed"
            if vis != committed or jrn != committed:
                return (
                    f"M20:InvTx{idx}Agreement",
                    f"tx{idx} disagrees: dec={dec} visible={vis} journal={jrn} reply={rep}",
                )
            if (rep == "Ok" and not committed) or (rep == "Cancelled" and dec != "Aborted"):
                return (
                    f"M20:InvTx{idx}Agreement",
                    f"tx{idx} reply={rep} contradicts dec={dec}",
                )
        if st.tx1_jrn and st.tx0_dec == "Staged":
            return (
                "M20:InvContiguousJournalPrefix",
                f"tx1 journalled while tx0 is still {st.tx0_dec}",
            )
        if st.reconciled and (st.pin0 or st.pin1):
            return ("M20:InvNoAbandonedPin", f"provisional pin abandoned after reconciliation (pin0={st.pin0}, pin1={st.pin1})")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.reconciled and cur.tx0_dec == "Committed" and cur.tx1_dec == "Aborted":
            cancel_reconciled += 1
        if len(trace) >= max_depth:
            continue
        nxt_list: list[tuple[str, M20State]] = []
        if cur.tx0_dec == "Staged":
            nxt_list.append((
                "CommitTx0",
                cur._replace(tx0_dec="Committed", tx0_vis=True, tx0_jrn=True, tx0_rep="Ok"),
            ))
            nxt_list.append((
                "CancelTx0AtBoundary",
                cur._replace(tx0_dec="Aborted", tx0_vis=False, tx0_jrn=False, tx0_rep="Cancelled"),
            ))
        if cur.tx1_dec == "Staged":
            if cur.tx0_dec != "Staged":
                nxt_list.append((
                    "CommitTx1",
                    cur._replace(tx1_dec="Committed", tx1_vis=True, tx1_jrn=True, tx1_rep="Ok"),
                ))
            if mutant == "visible-after-cancel":
                nxt_list.append((
                    "CancelTx1_MUTANT_STILL_VISIBLE",
                    cur._replace(tx1_dec="Aborted", tx1_vis=True, tx1_jrn=False, tx1_rep="Cancelled"),
                ))
            else:
                nxt_list.append((
                    "CancelTx1AtBoundary",
                    cur._replace(tx1_dec="Aborted", tx1_vis=False, tx1_jrn=False, tx1_rep="Cancelled"),
                ))
        if cur.tx0_dec != "Staged" and cur.tx1_dec != "Staged" and not cur.reconciled:
            if mutant == "abandoned-pin":
                nxt_list.append(("ReconcilePins_MUTANT_LEAK", cur._replace(pin0=False, pin1=True, reconciled=True)))
            else:
                nxt_list.append(("ReconcilePins", cur._replace(pin0=False, pin1=False, reconciled=True)))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M20", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"cancel_boundary_reconciled": cancel_reconciled},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 8 and cancel_reconciled > 0
    return _model_envelope(
        "M20", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M20 filesystem publication & pin invariants held" if ok else "vacuous exploration",
        None,
        {"cancel_boundary_reconciled": cancel_reconciled},
    )


# ---------------------------------------------------------------------------
# M22 (`fos-37m9`): Contract composition & independent trace reconstruction
# ---------------------------------------------------------------------------


class M22State(NamedTuple):
    scope: int
    payer_present: bool
    mem_epoch: int
    exec_gen: int
    units_spent: int
    crashed: bool
    outcome: str  # Pending, Recovered, Success, Cancelled, Timeout
    unit_rewound: bool


def check_m22(mutant: str = "none", max_depth: int = 7) -> dict[str, Any]:
    allowed = ("none", "lose-cleanup-payer", "rewind-spent-unit")
    if mutant not in allowed:
        raise ValueError(f"unsupported M22 mutant: {mutant}")
    bounds = {"scopes": 2, "stream_units": 2, "crashes": 1, "max_depth": max_depth}
    init = M22State(1, True, 1, 1, 0, False, "Pending", False)
    visited: set[M22State] = {init}
    queue: deque[tuple[M22State, list[str]]] = deque([(init, [])])
    transitions = 0
    fair_recovered_success = 0

    def check_inv(st: M22State) -> tuple[str, str] | None:
        if not st.payer_present:
            return (
                "M22:InvCleanupPayerPreserved",
                f"adapter lost cleanup payer on outcome={st.outcome} (mem_epoch={st.mem_epoch}, exec_gen={st.exec_gen})",
            )
        if st.unit_rewound or not (0 <= st.units_spent <= 2):
            return ("M22:InvMonotoneSpend", f"fallback rewound or overflowed spent units ({st.units_spent})")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.crashed and cur.outcome == "Success":
            fair_recovered_success += 1
        if len(trace) >= max_depth:
            continue
        nxt_list: list[tuple[str, M22State]] = []
        if cur.outcome == "Pending" and cur.units_spent < 2:
            nxt_list.append(("SpendStreamUnit", cur._replace(units_spent=cur.units_spent + 1)))
        if cur.outcome == "Pending" and not cur.crashed:
            if mutant == "rewind-spent-unit" and cur.units_spent > 0:
                nxt_list.append((
                    "CrashFallback_MUTANT_REWIND",
                    cur._replace(crashed=True, mem_epoch=2, units_spent=cur.units_spent - 1, outcome="Recovered", unit_rewound=True),
                ))
            else:
                nxt_list.append((
                    "InjectCrashAndRecover",
                    cur._replace(crashed=True, mem_epoch=2, outcome="Recovered"),
                ))
        if cur.outcome in ("Pending", "Recovered"):
            nxt_list.append(("FinishSuccess", cur._replace(outcome="Success")))
        if cur.outcome == "Pending":
            nxt_list.append(("FinishCancelled", cur._replace(outcome="Cancelled")))
            if mutant == "lose-cleanup-payer":
                nxt_list.append((
                    "AdapterTimeout_MUTANT_DROP_PAYER",
                    cur._replace(payer_present=False, outcome="Timeout"),
                ))
            else:
                nxt_list.append(("FinishTimeout", cur._replace(outcome="Timeout")))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M22", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"fair_recovered_success_states": fair_recovered_success},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 10 and fair_recovered_success > 0
    return _model_envelope(
        "M22", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M22 contract-composition invariants held" if ok else "vacuous exploration",
        None,
        {"fair_recovered_success_states": fair_recovered_success},
    )


CHECKERS = {
    "M3": check_m3,
    "M4": check_m4,
    "M5": check_m5,
    "M7": check_m7,
    "M17": check_m17,
    "M18": check_m18,
    "M19": check_m19,
    "M20": check_m20,
    "M22": check_m22,
}


# ---------------------------------------------------------------------------
# G1 Proof-Receipt Bundle Verification (including stale-receipt rejection)
# ---------------------------------------------------------------------------


def build_valid_g1_receipts() -> list[dict[str, Any]]:
    receipts: list[dict[str, Any]] = []
    for mid, fn in CHECKERS.items():
        res = fn("none")
        receipts.append({
            "id": mid,
            "unit": res["unit"],
            "owner": res["owner"],
            "due_gate": "G1",
            "tool": res["tool"],
            "engine": ENGINE_ID,
            "tool_digest": res["checker_sha256"],
            "input_path": res["input_path"],
            "input_sha256": res["model_sha256"],
            "bounds": res["bounds"],
            "non_claims": res["non_claims"],
            "checked_states": res["states_explored"],
            "mutant": res["mutant"],
            "status": res["status"],
        })
    return receipts


def check_g1_receipts(receipts: list[dict[str, Any]], root: Path = ROOT) -> dict[str, Any]:
    checker_digest = sha256_file(Path(__file__))
    by_id: dict[str, dict[str, Any]] = {}
    mismatches: list[dict[str, Any]] = []
    expected_ids = list(G1_MODEL_META.keys())

    for rec in receipts:
        if not isinstance(rec, dict):
            mismatches.append({"code": "MalformedReceipt", "model_id": "*"})
            continue
        rid = str(rec.get("id", ""))
        if rid not in G1_MODEL_META:
            mismatches.append({"code": "UnexpectedSubject", "model_id": rid})
            continue
        if rid in by_id:
            mismatches.append({"code": "DuplicateReceipt", "model_id": rid})
            continue
        by_id[rid] = rec

    for mid in expected_ids:
        rec = by_id.get(mid)
        if rec is None:
            mismatches.append({"code": "MissingSubject", "model_id": mid})
            continue
        meta = G1_MODEL_META[mid]
        if rec.get("due_gate") != "G1":
            mismatches.append({"code": "GateMismatch", "model_id": mid})
            continue
        if rec.get("unit") != meta["unit"]:
            mismatches.append({"code": "UnitMismatch", "model_id": mid})
            continue
        if rec.get("owner") != meta["owner"]:
            mismatches.append({"code": "OwnerMismatch", "model_id": mid})
            continue
        if rec.get("tool") != meta["tool"]:
            mismatches.append({"code": "ToolMismatch", "model_id": mid})
            continue
        if rec.get("engine") != ENGINE_ID or rec.get("tool_digest") != checker_digest:
            mismatches.append({"code": "StaleToolDigest", "model_id": mid})
            continue
        expected_path: Path = meta["file"]
        resolved_root = root.resolve()
        candidate = (resolved_root / str(rec.get("input_path", ""))).resolve()
        if not candidate.is_relative_to(resolved_root) or not candidate.is_file():
            mismatches.append({"code": "MissingInputFile", "model_id": mid})
            continue
        if candidate != (resolved_root / expected_path.relative_to(ROOT)).resolve():
            mismatches.append({"code": "WrongModelInputPath", "model_id": mid})
            continue
        if rec.get("input_sha256") != sha256_file(candidate):
            mismatches.append({"code": "StaleInputDigest", "model_id": mid})
            continue
        if not rec.get("bounds") or not rec.get("non_claims"):
            mismatches.append({"code": "MissingScopeOrNonClaims", "model_id": mid})
            continue
        replay = CHECKERS[mid]("none")
        checked_states = rec.get("checked_states")
        try:
            bounds_match = (
                json.dumps(rec.get("bounds"), sort_keys=True, allow_nan=False)
                == json.dumps(replay["bounds"], sort_keys=True, allow_nan=False)
            )
        except (TypeError, ValueError):
            bounds_match = False
        if (
            rec.get("status") != "passed"
            or rec.get("mutant") != "none"
            or type(checked_states) is not int
            or checked_states != replay["states_explored"]
            or rec.get("non_claims") != replay["non_claims"]
            or not bounds_match
        ):
            mismatches.append({"code": "ReplayMismatch", "model_id": mid})

    return {
        "unit": "fos-znmx",
        "due_gate": "G1",
        "evidence_class": "FixtureReadiness",
        "qualifies_product_integration": False,
        "qualifies_native_evidence": False,
        "status": "passed" if not mismatches else "failed",
        "due_models_checked": expected_ids,
        "mismatch_count": len(mismatches),
        "first_mismatch": mismatches[0] if mismatches else None,
        "mismatches": mismatches,
        "external_tools": probe_external_tools(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.10 G1 bounded formal model verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_model = sub.add_parser("model-check", help="Run one due G1 bounded formal model")
    p_model.add_argument("--model", required=True, choices=sorted(CHECKERS.keys()))
    p_model.add_argument("--mutant", default="none")

    p_rcpt = sub.add_parser("receipt-check", help="Verify G1 proof receipt bundle")
    p_rcpt.add_argument(
        "--mutate",
        default="none",
        choices=("none", "stale-input", "stale-tool", "drop-m22", "forged-count", "wrong-gate"),
    )

    sub.add_parser("lean-check", help="Run real Lean 4 type-check + negative downward-flow control on M7_labels.lean")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "model-check":
            res = CHECKERS[args.model](args.mutant)
        elif args.cmd == "lean-check":
            res = verify_m7_lean()
            print(json.dumps(res, indent=2, sort_keys=True))
            if res["status"] == "did-not-run":
                return 2
            return 0 if res["status"] == "passed" else 1
        else:
            receipts = build_valid_g1_receipts()
            if args.mutate == "stale-input":
                receipts[0]["input_sha256"] = "0" * 64
            elif args.mutate == "stale-tool":
                receipts[1]["tool_digest"] = "f" * 64
            elif args.mutate == "drop-m22":
                receipts = [r for r in receipts if r["id"] != "M22"]
            elif args.mutate == "forged-count":
                receipts[2]["checked_states"] = 1
            elif args.mutate == "wrong-gate":
                receipts[3]["due_gate"] = "G0"
            res = check_g1_receipts(receipts)
    except ValueError as exc:
        print(json.dumps({"status": "unavailable", "code": "INVALID_ARG", "message": str(exc)}, sort_keys=True))
        return 2

    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res.get("status") == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
