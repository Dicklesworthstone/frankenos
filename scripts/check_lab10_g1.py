#!/usr/bin/env python3
"""LAB.10 G1 readiness verifier (`fos-98ty9` + all 9 due G1 models + receipt check).

Implements exhaustive bounded formal model checking matching the exact TLA+ state
spaces in `models/M3..M22`, finite `(C, I, T)` lattice verification + real Lean 4
kernel checking on `models/M7_labels.lean`, and stale proof-receipt rejection for
the 9 G1 formal models (`plan §29.7`):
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
ENGINE_ID = "fos-lab10-g1-bounded-v2"
# Seconds on the clock for one Lean run. It needs 3 to 4 s of CPU time, and at a load of 350 it once had not ended after
# 60 s. A run that is cut off did not run, whatever the limit is.
LEAN_LIMIT_S = 240

G1_MODEL_META: dict[str, dict[str, Any]] = {
    "M3": {
        "unit": "fos-5j7e",
        "owner": "NUC.07/NUC.08",
        "tool": "TLA+",
        "file": MODELS_DIR / "M3_rings.tla",
        "non_claims": [
            "Bounded M3 model does not cover latency, throughput, or microarchitectural cache lines",
            "Bounded M3 model interleaves whole steps; the barriers between an index and a flag belong to the weak-memory lane",
            "Bounded M3 model has no timer pairs, malformed chains, second buffer, device memory or wait for more than one record",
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
            "Bounded M4 model has no room, accounts, order of files, cuts of several steps or files without a name",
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
    "FosLabelAlgebra.full_flowsTo_refl",
    "FosLabelAlgebra.full_flowsTo_antisymm",
    "FosLabelAlgebra.full_flowsTo_trans",
    "FosLabelAlgebra.full_join_comm",
    "FosLabelAlgebra.full_join_idem",
    "FosLabelAlgebra.full_join_assoc",
    "FosLabelAlgebra.full_join_upper_left",
    "FosLabelAlgebra.full_join_upper_right",
    "FosLabelAlgebra.full_join_least_upper_bound",
    "FosLabelAlgebra.full_conf_down_requires_declassify",
    "FosLabelAlgebra.full_integrity_up_requires_endorse",
    "FosLabelAlgebra.full_taint_clear_requires_sanitize",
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


def _run_lean_negative_control(lean_bin: str, raw_src: str, snippet: str, expected_prop: str) -> tuple[bool, int]:
    proc = subprocess.run(
        [lean_bin, "--stdin"],
        input=raw_src + "\n" + snippet + "\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=LEAN_LIMIT_S,
    )
    out = proc.stdout + "\n" + proc.stderr
    rejected = (
        proc.returncode != 0
        and "Tactic `decide` proved that the proposition" in out
        and expected_prop in out
        and "is false" in out
    )
    return rejected, proc.returncode


def verify_m7_lean(model_path: Path = MODELS_DIR / "M7_labels.lean") -> dict[str, Any]:
    """Run real Lean 4 type-checking on M7_labels.lean plus axiom audit & 3 negative controls."""
    display_path = _display_model_path(model_path)
    lean_bin = shutil.which("lean")
    if not lean_bin or not Path(lean_bin).is_file():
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
    try:
        ver_proc = subprocess.run([lean_bin, "--version"], capture_output=True, text=True, check=False, timeout=15)
        version_line = (ver_proc.stdout.splitlines() or ["unknown"])[0].strip()

        raw_src = model_path.read_text(encoding="utf-8")
        pos = subprocess.run([lean_bin, str(model_path)], capture_output=True, text=True, check=False, timeout=LEAN_LIMIT_S)
        pos_text = pos.stdout + "\n" + pos.stderr
        sorry_free = "sorry" not in pos_text.lower()

        # Positive witness & axiom audit across all 23 theorems (11 Label + 12 FullLabel).
        witness_lines = [
            raw_src,
            "",
            "example : FosLabelAlgebra.FlowStep FosLabelAlgebra.Public FosLabelAlgebra.Alpha :=",
            "  .direct FosLabelAlgebra.Public FosLabelAlgebra.Alpha (by decide)",
            "example : FosLabelAlgebra.FullFlowStep FosLabelAlgebra.FullPublicSystem FosLabelAlgebra.FullAlphaAgent :=",
            "  .direct FosLabelAlgebra.FullPublicSystem FosLabelAlgebra.FullAlphaAgent (by decide)",
            "example : FosLabelAlgebra.FullFlowStep FosLabelAlgebra.FullAlphaAgent FosLabelAlgebra.FullPublicAgentClean :=",
            "  .declassify FosLabelAlgebra.FullAlphaAgent FosLabelAlgebra.FullPublicAgentClean 7 (by decide) (by decide)",
            *(f"#print axioms {thm}" for thm in _M7_REQUIRED_THEOREMS),
            "",
        ]
        witness = subprocess.run(
            [lean_bin, "--stdin"],
            input="\n".join(witness_lines),
            capture_output=True,
            text=True,
            check=False,
            timeout=LEAN_LIMIT_S,
        )
        witness_text = witness.stdout + "\n" + witness.stderr
        axioms_clean = (
            witness.returncode == 0
            and "sorry" not in witness_text.lower()
            and _check_m7_axioms_output(witness_text)
        )
        pos_ok = pos.returncode == 0 and sorry_free and axioms_clean

        # 1. Seeded negative control: unauthorized downward confidentiality flow Alpha -> Public
        neg_conf_ok, neg_conf_rc = _run_lean_negative_control(
            lean_bin,
            raw_src,
            "example : FosLabelAlgebra.FlowStep FosLabelAlgebra.Alpha FosLabelAlgebra.Public :=\n"
            "  .direct FosLabelAlgebra.Alpha FosLabelAlgebra.Public (by decide)",
            "FosLabelAlgebra.flowsTo FosLabelAlgebra.Alpha FosLabelAlgebra.Public = true",
        )
        # 2. Seeded negative control: unauthorized integrity elevation untrusted -> agent via .direct
        neg_int_ok, neg_int_rc = _run_lean_negative_control(
            lean_bin,
            raw_src,
            "example : FosLabelAlgebra.FullFlowStep ⟨0#2, .untrusted, 0#2⟩ ⟨0#2, .agent, 0#2⟩ :=\n"
            "  .direct ⟨0#2, .untrusted, 0#2⟩ ⟨0#2, .agent, 0#2⟩ (by decide)",
            "FosLabelAlgebra.fullFlowsTo",
        )
        # 3. Seeded negative control: unauthorized taint stripping via .declassify (wrong exception axis!)
        neg_taint_ok, neg_taint_rc = _run_lean_negative_control(
            lean_bin,
            raw_src,
            "example : FosLabelAlgebra.FullFlowStep ⟨1#2, .agent, 1#2⟩ ⟨0#2, .agent, 0#2⟩ :=\n"
            "  .declassify ⟨1#2, .agent, 1#2⟩ ⟨0#2, .agent, 0#2⟩ 9 (by decide) (by decide)",
            "FosLabelAlgebra.bitSubset",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "status": "did-not-run",
            "reason": f"lean execution failed or timed out: {type(exc).__name__}",
            "model_path": display_path,
        }

    ok = pos_ok and neg_conf_ok and neg_int_ok and neg_taint_ok
    return {
        "status": "passed" if ok else "failed",
        "lean_version": version_line,
        "model_path": display_path,
        "model_sha256": sha256_file(model_path),
        "theorems_verified": len(_M7_REQUIRED_THEOREMS),
        "positive_exit": pos.returncode,
        "positive_sorry_free": sorry_free,
        "positive_axioms_clean": axioms_clean,
        "negative_downward_flow_rejected": neg_conf_ok,
        "negative_integrity_rise_rejected": neg_int_ok,
        "negative_taint_strip_via_declassify_rejected": neg_taint_ok,
        "negative_exit": neg_conf_rc,
        "negative_integrity_exit": neg_int_rc,
        "negative_taint_exit": neg_taint_rc,
    }


def probe_external_tools(*, run_lean: bool = False) -> dict[str, Any]:
    tlc_bin = shutil.which("tlc") or shutil.which("tlc2") or os.environ.get("FOS_TLC_JAR")
    lean_bin = shutil.which("lean")
    lean_res: dict[str, Any] | None = verify_m7_lean() if (run_lean and lean_bin) else None
    out: dict[str, Any] = {
        "external_tlc_lane": "did-not-run",
        "external_tlc_detected": "true" if (tlc_bin and Path(tlc_bin).is_file()) else "false",
        "external_lean_lane": lean_res["status"] if lean_res is not None else "did-not-run",
        "external_lean_detected": "true" if (lean_bin and Path(lean_bin).is_file()) else "false",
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
# M3 (`fos-5j7e`, `fos-9qmnm`): Completion rings and one channel call (exact twin of M3_rings.tla)
# ---------------------------------------------------------------------------


class M3State(NamedTuple):
    places: int  # 4 or 5, chosen at the start
    stage: tuple[str, str, str]  # Free, Queued, Linked, Resting, Acting, Over
    asked: tuple[bool, bool, bool]  # a cancellation was noted, and the operation cannot end yet
    ends: tuple[int, int, int]
    okay: bool  # operation 1 has ended with Ok
    events: int
    taken: int
    credits: int
    cq_tail: int
    cq_head: int
    written: frozenset[int]
    buffer: str  # Kernel, Owner
    reader: bool
    owner: str  # Runs, Arms, Sleeps
    poller: str  # Runs, Flags, Rests
    owes_look: bool
    call: str  # Adopted, Over
    answers: int
    stale: bool
    stopped: bool
    closed: bool

    def live(self, op: int) -> bool:
        return self.stage[op] in ("Linked", "Resting", "Acting")

    def promised(self) -> int:
        return sum(self.live(op) for op in M3_OPS)

    def used(self) -> int:
        return self.cq_tail - self.cq_head + self.promised() + (self.stage[0] == "Acting")

    def head(self) -> int | None:
        """The first entry that was not taken. Entries 1 and 2 are one unit, so it is 0 or 1."""
        return next((op for op in M3_OPS if self.stage[op] == "Queued"), None)


M3_OPS = (0, 1, 2)
M3_MAX_CREDITS = 2


def _m3_at(row: tuple[Any, ...], op: int, value: Any) -> tuple[Any, ...]:
    return (*row[:op], value, *row[op + 1 :])


def _m3_fits(st: M3State, op: int, mutant: str) -> bool:
    """While operation 0 lives, one place stays free for its next event and one for a control entry."""
    width = 1 if op == 0 else 2
    if op != 0 and not st.live(0):
        return st.used() + width <= st.places
    kept_free = st.promised() + width <= st.places - 2 or mutant == "units-use-up-the-reserve"
    return st.used() + width <= st.places - 1 and kept_free


def _m3_record(st: M3State, op: int, mutant: str) -> M3State:
    index = op + 1 if mutant == "reserved-index-hole" else st.cq_tail + 1
    return st._replace(
        cq_tail=st.cq_tail + 1,
        written=st.written | {index},
        owner="Runs" if st.owner == "Sleeps" else st.owner,
    )


def _m3_go_on(st: M3State, mutant: str) -> M3State:
    """After each step of the kernel: a poller that rests is woken if its entry fits now."""
    head = st.head()
    if st.poller != "Rests" or head is None or mutant == "room-without-a-wake" or not _m3_fits(st, head, mutant):
        return st
    return st._replace(poller="Runs")


def _m3_over(st: M3State, op: int, mutant: str) -> M3State:
    st = _m3_record(st, op, mutant)
    return st._replace(
        stage=_m3_at(st.stage, op, "Over"),
        asked=_m3_at(st.asked, op, False),
        ends=_m3_at(st.ends, op, st.ends[op] + 1),
    )


def _m3_end(st: M3State, op: int, ok: bool, mutant: str) -> M3State:
    """The operation is over. The one that is linked to it starts, or ends in the same step."""
    follows = op == 1 and st.stage[2] == "Linked"
    st = _m3_over(st, op, mutant)
    if op == 1:
        st = st._replace(okay=ok)
    if follows and (ok or mutant == "successor-starts-after-an-error"):
        st = st._replace(stage=_m3_at(st.stage, 2, "Resting"))
    elif follows and mutant != "linked-operation-forgotten":
        st = _m3_over(st, 2, mutant)
    return _m3_go_on(st, mutant)


def _m3_take(st: M3State, mutant: str) -> M3State:
    """The unit at the head gets the places of its last records. Whoever was cancelled in the queue ends at once."""
    head = st.head()
    st = st._replace(stale=st.stale or st.call == "Over")
    if head == 0:
        return _m3_over(st, 0, mutant) if st.asked[0] else st._replace(stage=_m3_at(st.stage, 0, "Resting"))
    first, second = st.asked[1], st.asked[1] or st.asked[2]
    st = _m3_over(st, 1, mutant) if first else st._replace(stage=_m3_at(st.stage, 1, "Resting"))
    if mutant == "split-unit":
        return st
    return _m3_over(st, 2, mutant) if second else st._replace(stage=_m3_at(st.stage, 2, "Linked"))


def _m3_cancel(st: M3State, op: int, mutant: str) -> M3State | None:
    """What `ring_control` or the end of the ring does. It needs no entry, no place and no owner that reads."""
    stage = st.stage[op]
    if st.closed or st.asked[op] or stage in ("Free", "Over") or (stage == "Queued" and st.stopped):
        return None
    head = st.head()
    if mutant == "cancel-behind-a-blocked-head" and head is not None and not _m3_fits(st, head, mutant):
        return None
    if stage in ("Linked", "Resting") or (stage == "Acting" and mutant == "cancel-drops-a-taken-event"):
        return _m3_end(st, op, False, mutant)
    return st._replace(asked=_m3_at(st.asked, op, True))


def _m3_stop(st: M3State) -> M3State:
    return st._replace(stopped=True, owner="Runs", poller="Runs", owes_look=False)


def _m3_next(st: M3State, mutant: str) -> list[tuple[str, M3State]]:
    if st.closed:
        return []
    out: list[tuple[str, M3State]] = []
    unread = st.cq_tail - st.cq_head
    head = st.head()
    owner_acts = st.owner == "Runs" and not st.owes_look
    head_fits = head is not None and _m3_fits(st, head, mutant)

    if owner_acts and not st.stopped and st.stage[0] == "Free":
        out.append(("WriteEntry", st._replace(stage=_m3_at(st.stage, 0, "Queued"), owes_look=True)))
    elif owner_acts and not st.stopped and st.stage[1] == "Free":
        out.append(("WriteChain", st._replace(stage=(st.stage[0], "Queued", "Queued"), owes_look=True)))
    if st.owes_look:
        poller = st.poller if mutant == "owner-ignores-the-flag" else "Runs"
        out.append(("LookAtFlag", st._replace(owes_look=False, poller=poller)))

    if not st.stopped and st.poller == "Runs":
        out.append(("PollerShowsFlag", st._replace(poller="Flags")))
    if st.poller == "Flags":
        goes_on = head_fits and mutant != "poller-sleeps-past-an-entry"
        out.append(("PollerLooksAgain", st._replace(poller="Runs" if goes_on else "Rests")))
    if not st.stopped and st.poller == "Runs" and head is not None and head_fits:
        out.append(("TakeEntry" if head == 0 else "TakeChain", _m3_take(st, mutant)))

    if (
        not st.stopped
        and st.stage[0] == "Resting"
        and st.credits > 0
        and st.used() + 1 <= st.places - 1
        and (st.buffer == "Kernel" or mutant == "reuse-buffer-before-return")
    ):
        out.append((
            "BeginEvent",
            st._replace(stage=_m3_at(st.stage, 0, "Acting"), credits=st.credits - 1, taken=st.taken + 1),
        ))
    if st.stage[0] == "Acting":
        for name in ("PublishEvent", "NoEvent"):
            nxt = st._replace(stage=_m3_at(st.stage, 0, "Resting"))
            if name == "PublishEvent":
                nxt = _m3_record(nxt, 0, mutant)._replace(events=st.events + 1, buffer="Owner", reader=True)
            else:
                nxt = nxt._replace(credits=st.credits + 1, taken=st.taken - 1)
            out.append((name, _m3_end(nxt, 0, False, mutant) if st.asked[0] else _m3_go_on(nxt, mutant)))
    for op in M3_OPS:
        if st.stage[op] == "Resting":
            out.append((f"Finish({op}, Ok)", _m3_end(st, op, True, mutant)))
            out.append((f"Finish({op}, Err)", _m3_end(st, op, False, mutant)))
        cancelled = _m3_cancel(st, op, mutant)
        if cancelled is not None:
            out.append((f"Cancel({op})", cancelled))
        if st.stage[op] == "Over":
            ends = st.ends[op] + (mutant == "double-consume-reply")
            out.append((f"RefuseLateCancel({op})", st._replace(ends=_m3_at(st.ends, op, ends))))
    if not st.stopped and st.stage[0] in ("Queued", "Resting", "Acting") and st.credits + st.taken < M3_MAX_CREDITS:
        out.append(("AddCredit", st._replace(credits=st.credits + 1)))

    if owner_acts and not st.stopped:
        out.append(("ArmWait", st._replace(owner="Arms")))
    if st.owner == "Arms":
        stays = unread > 0 and mutant != "sleep-past-wake"
        out.append(("LookBeforeSleep", st._replace(owner="Runs" if stays else "Sleeps")))
    if owner_acts and unread > 0:
        out.append(("ReadRecord", st._replace(cq_head=st.cq_head + 1, owes_look=not st.stopped)))
    if owner_acts and st.reader:
        out.append(("ReturnBuffer", st._replace(reader=False, buffer="Kernel")))
    if owner_acts and st.events >= (2 if st.reader else 1):
        freed = "Kernel" if mutant == "old-return-frees-the-buffer" else st.buffer
        out.append(("RefuseOldReturn", st._replace(buffer=freed)))

    if st.call == "Adopted":
        over = st._replace(call="Over", answers=st.answers + 1)
        out.append(("EndCall", over if mutant == "stale-activation-takes-an-entry" else _m3_stop(over)))
    else:
        out.append(("RefuseLateAnswer", st._replace(answers=st.answers + (mutant == "late-answer-counts"))))
    if not st.stopped:
        out.append(("StopRing", _m3_stop(st)))
    elif mutant == "complete-after-close" or not st.promised():
        out.append(("CloseRing", st._replace(closed=True)))
    return out


def _m3_broken(st: M3State, mutant: str) -> tuple[str, str] | None:
    """The first invariant that does not hold, in the order of M3_rings.cfg."""
    unread = st.cq_tail - st.cq_head
    head = st.head()
    if st.owner == "Sleeps" and (unread > 0 or st.stopped):
        return ("M3:InvNoLostWake", f"the owner sleeps beside {unread} unread records, stopped={st.stopped}")
    if any(st.ends[op] != (st.stage[op] == "Over") for op in M3_OPS):
        return ("M3:InvSingleTerminalReply", f"stage={st.stage} ends={st.ends}")
    if st.closed and st.promised():
        return ("M3:InvNoCompletionAfterClose", f"the ring is closed, and stage={st.stage}")
    if (st.stage[0] == "Acting" and st.buffer != "Kernel") or (st.reader and st.buffer != "Owner"):
        return ("M3:InvBufferReturnBeforeReuse", f"stage={st.stage[0]} buffer={st.buffer} reader={st.reader}")
    if st.written != frozenset(range(1, st.cq_tail + 1)) or st.cq_tail != sum(st.ends) + st.events:
        return ("M3:InvNoHole", f"tail={st.cq_tail} written={sorted(st.written)} ends={st.ends} events={st.events}")
    if st.used() > st.places or (st.live(0) and st.promised() > st.places - 2):
        return ("M3:InvRoom", f"places={st.places} used={st.used()} stage={st.stage}")
    if st.poller == "Rests" and head is not None and _m3_fits(st, head, "none") and not st.owes_look:
        return ("M3:InvPollerSeesEntries", f"the poller rests, entry {head} fits, and nobody will look at the flag")
    if st.taken != st.events + (st.stage[0] == "Acting"):
        return ("M3:InvTakenEventHasRecord", f"taken={st.taken} events={st.events} stage={st.stage[0]}")
    if any((st.stage[1] == name) != (st.stage[2] == name) for name in ("Free", "Queued")):
        return ("M3:InvUnitWhole", f"half a unit was taken, stage={st.stage}")
    if (st.stage[2] == "Linked" and not st.live(1)) or (st.stage[2] == "Resting" and not (st.stage[1] == "Over" and st.okay)):
        return ("M3:InvLinkFollowsOk", f"stage={st.stage} and operation 1 ended with Ok: {st.okay}")
    for op in M3_OPS:
        reachable = st.live(op) or (st.stage[op] == "Queued" and not st.stopped)
        if reachable and not st.closed and not st.asked[op] and _m3_cancel(st, op, mutant) is None:
            return ("M3:InvCancelReaches", f"no cancellation reaches operation {op}, stage={st.stage}")
    if st.stale:
        return ("M3:InvNoStaleActivation", "an entry was taken for an activation that is over")
    if st.answers != (st.call == "Over"):
        return ("M3:InvOneAnswer", f"call={st.call} answers={st.answers}")
    return None


def check_m3(mutant: str = "none") -> dict[str, Any]:
    allowed = (
        "none",
        "sleep-past-wake",
        "double-consume-reply",
        "complete-after-close",
        "reuse-buffer-before-return",
        "old-return-frees-the-buffer",
        "reserved-index-hole",
        "units-use-up-the-reserve",
        "split-unit",
        "linked-operation-forgotten",
        "successor-starts-after-an-error",
        "poller-sleeps-past-an-entry",
        "owner-ignores-the-flag",
        "room-without-a-wake",
        "cancel-drops-a-taken-event",
        "cancel-behind-a-blocked-head",
        "stale-activation-takes-an-entry",
        "late-answer-counts",
    )
    if mutant not in allowed:
        raise ValueError(f"unsupported M3 mutant: {mutant}")
    bounds = {"ops": list(M3_OPS), "places": [4, 5], "max_credits": M3_MAX_CREDITS, "buffers": 1, "calls": 1}
    came: dict[M3State, tuple[M3State, str] | None] = {}
    queue: deque[M3State] = deque()
    for places in (4, 5):
        init = M3State(
            places, ("Free",) * 3, (False,) * 3, (0,) * 3, False, 0, 0, 1, 0, 0, frozenset(), "Kernel", False,
            "Runs", "Runs", False, "Adopted", 0, False, False, False,
        )
        came[init] = None
        queue.append(init)
    transitions = 0
    # Situations that the plan asks for (§10.3, NUC.08). A search that never meets one of them proves nothing about it.
    met = {
        "park_races_checked": 0,
        "progress_past_a_stalled_operation": 0,
        "chains_cut_by_an_error": 0,
        "cancels_behind_a_blocked_head": 0,
        "ends_beside_a_stalled_owner": 0,
        "closed_states_reached": 0,
        "closed_with_unread_records": 0,
        "buf_reuses_checked": 0,
        "late_answers_refused": 0,
    }

    while queue:
        cur = queue.popleft()
        head = cur.head()
        blocked = head is not None and not _m3_fits(cur, head, "none")
        for act, nxt in _m3_next(cur, mutant):
            transitions += 1
            met["park_races_checked"] += act == "LookBeforeSleep" and nxt.owner == "Runs"
            met["progress_past_a_stalled_operation"] += act == "Finish(1, Ok)" and cur.live(0)
            met["chains_cut_by_an_error"] += act == "Finish(1, Err)" and cur.stage[2] == "Linked"
            met["cancels_behind_a_blocked_head"] += act == "Cancel(0)" and blocked
            met["ends_beside_a_stalled_owner"] += act == "Cancel(0)" and cur.used() == cur.places - 1 and not cur.credits
            met["closed_states_reached"] += act == "CloseRing" and nxt not in came
            met["closed_with_unread_records"] += act == "CloseRing" and nxt.cq_tail > nxt.cq_head
            met["buf_reuses_checked"] += act == "BeginEvent" and cur.events > 0
            met["late_answers_refused"] += act == "RefuseLateAnswer"
            if nxt in came:
                continue
            came[nxt] = (cur, act)
            viol = _m3_broken(nxt, mutant)
            if viol is not None:
                trace: list[str] = []
                step = came[nxt]
                while step is not None:
                    trace.insert(0, step[1])
                    step = came[step[0]]
                return _model_envelope(
                    "M3", mutant, "failed", bounds, len(came), transitions, viol[0], act, viol[1], trace, met,
                )
            queue.append(nxt)

    ok = len(came) >= 10_000 and all(met.values())
    return _model_envelope(
        "M3", mutant, "passed" if ok else "failed", bounds, len(came), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M3 ring, poller, buffer, cancellation and call invariants held" if ok else "vacuous exploration",
        None, met,
    )


# ---------------------------------------------------------------------------
# M4 (`fos-09ht`): The book of changed pages (exact twin of M4_pager.tla)
# ---------------------------------------------------------------------------

M4_PAGE, M4_NODE = 0, 1
M4_NAMES = ("Page", "Node")
# The roles of a debt, the oldest first.
M4_NOW, M4_LATER, M4_OUT, M4_OWED = 0, 1, 2, 3
M4_MAX_CHANGES, M4_MAX_FAILURES, M4_MAX_RESTARTS = 2, 1, 1
M4_TOUCHES = (("Page", "Both", "Cut"), ("Both", "Cut", "CutAbove"))


class M4State(NamedTuple):
    kinds: tuple[str, ...]
    debt: tuple[tuple[int, ...], tuple[int, ...]]  # [place][role]: the age of the debt, 0 if there is none
    ticket: tuple[str, str]
    image: tuple[int, int]
    old: tuple[bool, bool]
    pending: int
    cut: int
    cut_at: int  # -1, or the role of the node's debt that has the cut under way
    cut_image: int
    flush: str
    foreign: bool
    restart: str
    # Of all changes that the disk may have, only the oldest is kept, because no rule asks for more.
    may: tuple[int, int]  # after a power cut now
    last: tuple[int, int]  # after a flush that begins now and works
    after: tuple[int, int]  # after the flush under way, if it works
    unheard: bool
    hit: bool
    failures: int
    restarts: int

    def changes(self, at: int) -> list[int]:
        return [number for number, kind in enumerate(self.kinds, 1) if kind in M4_TOUCHES[at]]

    def newest(self, at: int) -> int:
        return max(self.changes(at), default=0)

    def void(self) -> bool:
        return self.ticket[M4_PAGE] != "None" and not self.debt[M4_PAGE][M4_OUT]

    def stopped(self) -> bool:
        return self.flush in ("Failed", "FailedLater") or self.restart != "None"

    def none_left(self, role: int) -> bool:
        return not self.debt[M4_PAGE][role] and not self.debt[M4_NODE][role]

    def some_not_seen(self) -> bool:
        """The disk has said no, and the book has not come to all debts of this flush yet."""
        return self.flush == "Failed" and not self.none_left(M4_NOW)

    def clean(self) -> bool:
        return (
            not any(self.debt[M4_PAGE] + self.debt[M4_NODE]) and not self.pending and not self.cut
            and self.ticket[M4_PAGE] == "None" and self.flush == "None" and self.restart == "None"
        )


def _m4_put(pair: tuple[Any, Any], at: int, value: Any) -> tuple[Any, Any]:
    return (value, pair[1]) if at == M4_PAGE else (pair[0], value)


def _m4_older(one: int, other: int) -> int:
    return min(one, other) if one and other else one or other


def _m4_ages(st: M4State, at: int, ages: dict[int, int]) -> tuple[Any, Any]:
    return _m4_put(st.debt, at, tuple(ages.get(role, age) for role, age in enumerate(st.debt[at])))


def _m4_change(st: M4State, kind: str, places: tuple[int, ...], mutant: str) -> M4State:
    """A debt has the age of its first change."""
    number = len(st.kinds) + 1
    nxt = st._replace(kinds=(*st.kinds, kind))
    for at in places:
        if not st.debt[at][M4_OWED] or mutant == "young-debt":
            nxt = nxt._replace(debt=_m4_ages(nxt, at, {M4_OWED: number}))
    return nxt


def _m4_is_back(st: M4State, at: int) -> M4State:
    return st._replace(
        ticket=_m4_put(st.ticket, at, "None"), image=_m4_put(st.image, at, 0), old=_m4_put(st.old, at, False),
        cut_image=0 if at == M4_NODE else st.cut_image,
    )


def _m4_fall_back(st: M4State, at: int, role: int, mutant: str) -> M4State:
    """The debt is owed again, or the next one of its place stands for it too. A cut has to be owed again."""
    has_cut = at == M4_NODE and st.cut_at == role
    ages = st.debt[at]
    takes_cut = not has_cut or mutant == "cut-in-another-ticket"
    to = next((newer for newer in range(role + 1, M4_OWED) if ages[newer] and takes_cut), M4_OWED)
    st = st._replace(debt=_m4_ages(st, at, {to: _m4_older(ages[to], ages[role]), role: 0}))
    if not has_cut:
        return st
    pending = 1 if 1 in (st.pending, st.cut) else 2
    return st._replace(pending=st.pending if mutant == "failed-cut-forgotten" else pending, cut=0, cut_at=-1)


def _m4_next(st: M4State, mutant: str) -> list[tuple[str, bool, M4State]]:
    """(step, does it bring forward what is owed, state)"""
    steps: list[tuple[str, bool, M4State]] = []
    page, node = M4_PAGE, M4_NODE

    if len(st.kinds) < M4_MAX_CHANGES:
        steps.append(("ChangePage", False, _m4_change(st, "Page", (page,), mutant)))
        steps.append(("ChangeBoth", False, _m4_change(st, "Both", (page, node), mutant)))
        above = _m4_change(st, "CutAbove", (node,), mutant)
        steps.append(("CutAbove", False, above._replace(pending=st.pending or 2)))
        # All debts of the page end, and the node takes the oldest age. A ticket keeps its image.
        cut = _m4_change(st, "Cut", (node,), mutant)
        age = min(age for age in (*st.debt[page], cut.debt[node][M4_OWED]) if age)
        cut = cut._replace(debt=((0, 0, 0, 0), _m4_ages(cut, node, {M4_OWED: age})[node]))
        steps.append(("CutPage", False, cut._replace(pending=1, hit=st.hit and (st.unheard or cut.some_not_seen()))))

    for at in (page, node):
        name = M4_NAMES[at]
        ages = st.debt[at]
        may_go = not st.stopped() and ages[M4_OWED] > 0 and st.ticket[at] == "None"
        if at == page:
            # What is behind a cut waits until the cut is durable.
            may_go = may_go and st.pending != 1 and (st.cut != 1 or mutant == "page-behind-a-cut")
        elif st.pending:
            # A cut goes out alone, and only after all old images of what it takes away.
            may_go = may_go and not st.cut and (not st.void() or mutant == "cut-beside-an-old-image")
        if may_go:
            out = st._replace(
                debt=_m4_ages(st, at, {M4_OUT: ages[M4_OWED], M4_OWED: 0}), ticket=_m4_put(st.ticket, at, "Out"),
                image=_m4_put(st.image, at, st.newest(at)),
            )
            if at == node and st.pending:
                cuts = [number for number, kind in enumerate(st.kinds, 1) if kind == "Cut"]
                out = out._replace(pending=0, cut=st.pending, cut_at=M4_OUT, cut_image=max(cuts) if st.pending == 1 else 0)
            steps.append((f"Take{name}", True, out))

        if st.ticket[at] == "Out":
            # The server has the image, whatever the answer will be. That of the page may be newer than the ticket.
            for version in sorted({st.image[at], st.newest(at) if at == page else st.image[at]}):
                came = st._replace(
                    ticket=_m4_put(st.ticket, at, "Arrived"), image=_m4_put(st.image, at, 0),
                    cut_image=0 if at == node else st.cut_image,
                )
                got = [(at, version)]
                if at == node and st.cut_at == M4_OUT and st.cut == 1:
                    got.append((page, st.cut_image))
                for place, what in got:
                    came = came._replace(
                        may=_m4_put(came.may, place, min(came.may[place], what)), last=_m4_put(came.last, place, what),
                    )
                    if st.flush == "Out" and not st.foreign:
                        came = came._replace(after=_m4_put(came.after, place, min(came.after[place], what)))
                steps.append((f"Arrive({name}, {version})", True, came))

        if st.ticket[at] == "Arrived" and ages[M4_OUT] and (not st.old[at] or mutant == "old-ticket-counts"):
            # It is written. The next flush covers it, and not the one that is under way.
            role = M4_NOW if mutant == "late-answer-counts" and st.flush == "Out" else M4_LATER
            done = _m4_is_back(st, at)._replace(
                debt=_m4_ages(st, at, {role: _m4_older(ages[role], ages[M4_OUT]), M4_OUT: 0}),
                cut_at=role if at == node and st.cut_at == M4_OUT else st.cut_at,
            )
            steps.append((f"Settle({name})", True, done._replace(
                unheard=st.unheard and mutant != "good-write-hides-a-failure")))
        if st.ticket[at] != "None" and ages[M4_OUT]:
            back = _m4_is_back(_m4_fall_back(st, at, M4_OUT, mutant), at)
            if st.old[at]:
                steps.append((f"ReturnOldTicket({name})", True, back))
            else:
                steps.append((f"RefuseWrite({name}, failed)", False, back._replace(unheard=True, hit=True)))
                steps.append((f"RefuseWrite({name}, not tried)", False, back))

        if st.flush == "Worked" and ages[M4_NOW]:
            ends = at == node and st.cut_at == M4_NOW
            steps.append((f"Durable({name})", True, st._replace(
                debt=_m4_ages(st, at, {M4_NOW: 0}), cut=0 if ends else st.cut, cut_at=-1 if ends else st.cut_at)))
        for role, word, flush in ((M4_NOW, "Now", "Failed"), (M4_LATER, "Later", "FailedLater")):
            if ages[role] and (st.flush == flush or st.restart == word):
                refused = role == M4_NOW and st.flush == "Failed"
                if mutant == "lost-server-hides-a-failed-flush":
                    refused = refused and st.restart == "None"
                steps.append((f"ComeBack({name}, {word})", True, _m4_fall_back(st, at, role, mutant)._replace(
                    unheard=st.unheard or refused)))

    if st.void() and not (st.old[page] and mutant == "void-ticket-kept"):
        steps.append(("EndVoid", True, _m4_is_back(st, page)))

    if st.flush == "None" and not st.stopped() and not st.none_left(M4_LATER):
        steps.append(("BeginFlush", True, st._replace(
            debt=tuple((ages[M4_LATER], 0, ages[M4_OUT], ages[M4_OWED]) for ages in st.debt),
            cut_at=M4_NOW if st.cut_at == M4_LATER else st.cut_at, flush="Out", after=st.last)))
    if st.flush == "Out":
        # What was there before it is durable. What has come since then may be.
        steps.append(("FlushWorks", True, st._replace(
            flush="None" if st.foreign else "Worked", may=st.may if st.foreign else st.after, foreign=False,
            after=(0, 0))))
    # Nobody knows any more what the server has. All of it may be gone, also what came during the flush.
    lost = st._replace(last=st.may, old=(st.ticket[page] != "None", st.ticket[node] != "None"))
    if st.flush == "Out" and st.failures < M4_MAX_FAILURES:
        steps.append(("FlushFails", False, lost._replace(
            flush="FailedLater" if st.foreign else "Failed", foreign=False, after=(0, 0),
            hit=st.hit or (not st.foreign and not st.none_left(M4_NOW)), failures=st.failures + 1)))
    if st.flush == "Worked" and st.none_left(M4_NOW):
        steps.append(("EndSweep", True, st._replace(flush="None")))
    if st.flush == "Failed" and st.none_left(M4_NOW):
        steps.append(("EndSweep", True, st._replace(flush="FailedLater")))
    if st.flush == "FailedLater" and st.none_left(M4_LATER):
        steps.append(("EndSweep", True, st._replace(flush="None")))
    if st.restart == "None" and st.restarts < M4_MAX_RESTARTS:
        steps.append(("LoseServer", False, lost._replace(
            restart="Now", foreign=st.flush == "Out", after=(0, 0), restarts=st.restarts + 1)))
    if st.restart == "Now" and st.none_left(M4_NOW):
        steps.append(("EndRestart", True, st._replace(restart="Later")))
    if st.restart == "Later" and st.none_left(M4_LATER):
        steps.append(("EndRestart", True, st._replace(restart="None")))
    if st.unheard:
        steps.append(("TellFailure", False, st._replace(unheard=False, hit=st.some_not_seen())))
    return steps


def _m4_broken(st: M4State) -> tuple[str, str] | None:
    # A sync is over when no debt is as old as its cut-off.
    ages = [age for place in st.debt for age in place if age]
    oldest = min(ages, default=M4_MAX_CHANGES + 1)
    for at in (M4_PAGE, M4_NODE):
        promised = max((number for number in st.changes(at) if number < oldest), default=0)
        if st.may[at] < promised:
            return ("M4:InvNoFalseSync",
                    f"after a power cut {M4_NAMES[at]} may have change {st.may[at]}, and change {promised} was promised")
    if st.cut == 1 and st.ticket[M4_PAGE] != "None":
        return ("M4:InvCutAlone", "an image of the page is out beside the cut that takes it away")
    owed = st.debt[M4_NODE]
    if (st.pending and not owed[M4_OWED]) or (st.cut != 0) != (st.cut_at >= 0) or (st.cut_at >= 0 and not owed[st.cut_at]):
        return ("M4:InvCutIsOwed", f"pending={st.pending} cut={st.cut} at={st.cut_at}, and the node owes {owed}")
    if st.hit and not st.unheard and not st.some_not_seen():
        return ("M4:InvFailureStays", "the disk has refused a change of the file, and nobody will hear of it")
    return None


def check_m4(mutant: str = "none") -> dict[str, Any]:
    allowed = (
        "none",
        "young-debt",
        "late-answer-counts",
        "old-ticket-counts",
        "failed-cut-forgotten",
        "cut-beside-an-old-image",
        "page-behind-a-cut",
        "cut-in-another-ticket",
        "good-write-hides-a-failure",
        "lost-server-hides-a-failed-flush",
        "void-ticket-kept",
    )
    if mutant not in allowed:
        raise ValueError(f"unsupported M4 mutant: {mutant}")
    bounds = {"places": 2, "max_changes": M4_MAX_CHANGES, "max_failures": M4_MAX_FAILURES, "max_restarts": M4_MAX_RESTARTS}
    init = M4State(
        (), ((0,) * 4, (0,) * 4), ("None", "None"), (0, 0), (False, False), 0, 0, -1, 0, "None", False, "None",
        (0, 0), (0, 0), (0, 0), False, False, 0, 0,
    )
    came: dict[M4State, tuple[M4State, str] | None] = {init: None}
    queue: deque[M4State] = deque([init])
    transitions = 0
    # Situations that §9.8 and write-back.md are about. A search that never meets one of them proves nothing about it.
    met = {
        "halves_back_in_the_other_order": 0,
        "images_newer_than_their_ticket": 0,
        "old_answers_after_a_failed_flush": 0,
        "old_images_beside_a_waiting_cut": 0,
        "cuts_owed_again": 0,
        "flushes_of_a_lost_server": 0,
        "all_durable_after_a_failure": 0,
        "failures_told_after_the_repair": 0,
    }

    def verdict(state: M4State, broken: str, act: str, detail: str) -> dict[str, Any]:
        trace: list[str] = []
        step = came[state]
        while step is not None:
            trace.insert(0, step[1])
            step = came[step[0]]
        return _model_envelope("M4", mutant, "failed", bounds, len(came), transitions, broken, act, detail, trace, met)

    while queue:
        cur = queue.popleft()
        steps = _m4_next(cur, mutant)
        all_done = cur.clean()
        if not all_done and not any(forward for _, forward, _ in steps):
            return verdict(cur, "M4:InvGoesOn", "none", "something is owed, and no step brings it forward")
        met["old_images_beside_a_waiting_cut"] += cur.pending == 1 and cur.void()
        met["all_durable_after_a_failure"] += all_done and cur.failures > 0
        for act, _, nxt in steps:
            transitions += 1
            met["halves_back_in_the_other_order"] += (
                act == "Settle(Node)" and cur.kinds == ("Both",) and cur.ticket[M4_PAGE] == "Out")
            met["images_newer_than_their_ticket"] += act.startswith("Arrive(Page") and cur.image[M4_PAGE] != nxt.last[M4_PAGE]
            met["old_answers_after_a_failed_flush"] += act == "ReturnOldTicket(Page)" and cur.failures > 0 and not cur.restarts
            met["cuts_owed_again"] += cur.cut == 1 and nxt.pending == 1 and not nxt.cut
            met["flushes_of_a_lost_server"] += act == "FlushWorks" and cur.foreign
            met["failures_told_after_the_repair"] += act == "TellFailure" and all_done
            if nxt in came:
                continue
            came[nxt] = (cur, act)
            viol = _m4_broken(nxt)
            if viol is not None:
                return verdict(nxt, viol[0], act, viol[1])
            queue.append(nxt)

    ok = len(came) >= 10_000 and all(met.values())
    return _model_envelope(
        "M4", mutant, "passed" if ok else "failed", bounds, len(came), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M4 write, flush, cut, failure and restart invariants held" if ok else "vacuous exploration",
        None, met,
    )


# ---------------------------------------------------------------------------
# M5 (`fos-p8wr`): Effect state machine, permits and receipts (exact twin of M5_effects.tla)
# ---------------------------------------------------------------------------


class M5State(NamedTuple):
    intent_durable: tuple[bool, bool]
    exec_gen: int
    permit_gen: int
    spent_gen: tuple[int, int]
    permit_spent: tuple[bool, bool]
    dispatch_count: tuple[int, int]
    active_unit: int
    confirmed_prefix: int
    uncertain_unit: int
    stream_closed: bool
    outcome: str
    caller_phase: str
    stale_gen_refused: bool


def check_m5(mutant: str = "none") -> dict[str, Any]:
    allowed = (
        "none",
        "redispatch-on-unknown",
        "spend-stale-gen",
        "dispatch-without-intent",
        "confirm-prefix-without-dispatch",
    )
    if mutant not in allowed:
        raise ValueError(f"unsupported M5 mutant: {mutant}")
    bounds = {"units": [1, 2], "exec_gens": [1, 2], "caller_phases": ["Open", "Draining", "Closed"]}
    init = M5State((False, False), 1, 1, (0, 0), (False, False), (0, 0), 0, 0, 0, False, "None", "Open", False)
    visited: set[M5State] = {init}
    queue: deque[tuple[M5State, list[str]]] = deque([(init, [])])
    transitions = 0
    unknown_closed_reconciled = 0
    stale_refused_seen = 0

    def check_inv(st: M5State) -> tuple[str, str] | None:
        for i in (0, 1):
            if st.dispatch_count[i] > 0 and not st.intent_durable[i]:
                return ("M5:InvIntentBeforeDispatch", f"unit {i + 1} dispatched without durable intent")
            if st.dispatch_count[i] > 1:
                return ("M5:InvOneUsePerPermit", f"unit {i + 1} dispatched {st.dispatch_count[i]} times")
            if st.permit_spent[i] and st.spent_gen[i] != st.permit_gen:
                return ("M5:InvCurrentGenSpend", f"unit {i + 1} spent_gen={st.spent_gen[i]} != permit_gen={st.permit_gen}")
        if st.outcome == "Unknown":
            if (
                not st.stream_closed
                or st.uncertain_unit not in (1, 2)
                or not st.permit_spent[st.uncertain_unit - 1]
                or st.dispatch_count[st.uncertain_unit - 1] != 1
                or (st.uncertain_unit == 1 and st.dispatch_count[1] != 0)
            ):
                return ("M5:InvUnknownBlocksSecondDispatch", f"Unknown inconsistent: {st}")
        if st.stream_closed and not st.permit_spent[1] and st.dispatch_count[1] != 0:
            return ("M5:InvUnknownBlocksSecondDispatch", "unit 2 dispatched on closed stream")
        if st.confirmed_prefix < 0 or st.confirmed_prefix > 2 or any(
            st.dispatch_count[k] != 1 or not st.intent_durable[k] for k in range(st.confirmed_prefix)
        ):
            return ("M5:InvPrefixRecoveryMonotone", f"confirmed_prefix={st.confirmed_prefix} lacks dispatched durable unit")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.caller_phase == "Closed" and cur.stream_closed and cur.outcome in ("Confirmed", "ConfirmedNotExecuted"):
            unknown_closed_reconciled += 1
        if cur.stale_gen_refused:
            stale_refused_seen += 1
        nxt_list: list[tuple[str, M5State]] = []

        for idx in (0, 1):
            u = idx + 1
            ready_for_u = (u == 1 and cur.confirmed_prefix == 0) or (u == 2 and cur.confirmed_prefix == 1)
            if cur.caller_phase == "Open" and not cur.stream_closed and not cur.intent_durable[idx] and cur.outcome in ("None", "Confirmed") and ready_for_u:
                id_ = list(cur.intent_durable); id_[idx] = True
                nxt_list.append((f"RecordIntent({u})", cur._replace(intent_durable=(id_[0], id_[1]))))

            gen_ok = (cur.permit_gen == cur.exec_gen) or (mutant == "spend-stale-gen")
            intent_ok = cur.intent_durable[idx] or (mutant == "dispatch-without-intent")
            if cur.caller_phase == "Open" and not cur.stream_closed and intent_ok and not cur.permit_spent[idx] and gen_ok and cur.outcome in ("None", "Confirmed") and ready_for_u:
                sg = list(cur.spent_gen); sg[idx] = cur.exec_gen
                ps = list(cur.permit_spent); ps[idx] = True
                dc = list(cur.dispatch_count); dc[idx] += 1
                nxt_list.append((
                    f"SpendAndDispatch({u})",
                    cur._replace(
                        spent_gen=(sg[0], sg[1]),
                        permit_spent=(ps[0], ps[1]),
                        dispatch_count=(dc[0], dc[1]),
                        active_unit=u,
                        outcome="Dispatched",
                    ),
                ))

            if cur.caller_phase == "Open" and not cur.stream_closed and cur.intent_durable[idx] and not cur.permit_spent[idx] and cur.permit_gen < cur.exec_gen and cur.outcome in ("None", "Confirmed") and not cur.stale_gen_refused:
                nxt_list.append((f"RejectStaleGenSpend({u})", cur._replace(stale_gen_refused=True, outcome="Cancelled")))

        if cur.outcome == "Dispatched" and cur.active_unit in (1, 2):
            nxt_list.append(("ConfirmReceipt", cur._replace(outcome="Confirmed", confirmed_prefix=cur.active_unit, active_unit=0)))
            nxt_list.append(("LoseReply", cur._replace(outcome="Unknown", uncertain_unit=cur.active_unit, stream_closed=True, active_unit=0)))

        if mutant == "confirm-prefix-without-dispatch" and cur.outcome == "None" and cur.confirmed_prefix == 0:
            nxt_list.append(("ConfirmReceipt_MUTANT_NO_DISPATCH", cur._replace(confirmed_prefix=1)))

        if mutant == "redispatch-on-unknown" and cur.outcome == "Unknown" and cur.uncertain_unit in (1, 2):
            idx = cur.uncertain_unit - 1
            dc = list(cur.dispatch_count); dc[idx] += 1
            nxt_list.append(("Redispatch_MUTANT_UNKNOWN", cur._replace(dispatch_count=(dc[0], dc[1]), outcome="Dispatched", active_unit=cur.uncertain_unit)))

        if cur.caller_phase == "Open" and cur.outcome in ("None", "Unknown", "Confirmed", "ConfirmedNotExecuted", "Cancelled"):
            nxt_list.append((
                "CallerBeginDrain",
                cur._replace(caller_phase="Draining", outcome="Cancelled" if cur.outcome == "None" else cur.outcome),
            ))
        if cur.caller_phase == "Draining":
            nxt_list.append(("CallerCloseRegion", cur._replace(caller_phase="Closed")))

        if cur.outcome == "Unknown" and cur.uncertain_unit in (1, 2):
            nxt_list.append(("ReconcileUnknownConfirmed", cur._replace(outcome="Confirmed", confirmed_prefix=cur.uncertain_unit, uncertain_unit=0)))
            nxt_list.append(("ReconcileUnknownNotExecuted", cur._replace(outcome="ConfirmedNotExecuted", uncertain_unit=0)))

        if cur.exec_gen == 1 and cur.caller_phase == "Open" and not cur.stream_closed and cur.outcome in ("None", "Confirmed") and any(not p for p in cur.permit_spent):
            nxt_list.append(("RotateExecGen", cur._replace(exec_gen=2)))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M5", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"unknown_caller_closed_reconciled": unknown_closed_reconciled, "stale_refused_states": stale_refused_seen},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 40 and unknown_closed_reconciled > 0 and stale_refused_seen > 0
    return _model_envelope(
        "M5", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M5 stream-prefix, stale-gen, and Unknown-across-caller-close invariants held" if ok else "vacuous exploration",
        None,
        {"unknown_caller_closed_reconciled": unknown_closed_reconciled, "stale_refused_states": stale_refused_seen},
    )


# ---------------------------------------------------------------------------
# M7 (`fos-4onb`): The label algebra (C, I, T product lattice + downward gates)
# ---------------------------------------------------------------------------


def check_m7(mutant: str = "none") -> dict[str, Any]:
    allowed = (
        "none",
        "asymmetric-join",
        "unauthorized-downward-flow",
        "unauthorized-integrity-rise",
        "unauthorized-taint-clear",
    )
    if mutant not in allowed:
        raise ValueError(f"unsupported M7 mutant: {mutant}")
    labels = list(range(8))
    integrities = list(range(5))  # 0=untrusted .. 4=system
    taints = list(range(4))       # 2-bit taint set
    bounds = {
        "compartments": ["Alpha", "Beta", "Gamma"],
        "lattice_size": len(labels),
        "full_product_lattice_size": 4 * len(integrities) * len(taints),
    }

    def join(a: int, b: int) -> int:
        if mutant == "asymmetric-join" and a == 1 and b == 2:
            return 1
        return a | b

    def flows_to(src: int, dst: int, has_declass_receipt: bool = False) -> bool:
        if mutant == "unauthorized-downward-flow" and src == 3 and dst == 0 and not has_declass_receipt:
            return True
        if (src & dst) == src:
            return True
        return has_declass_receipt

    def full_flows_to(
        sc: int, si: int, st: int,
        dc: int, di: int, dt: int,
        *, declass: bool = False, endorse: bool = False, sanitize: bool = False,
    ) -> bool:
        conf_ok = ((sc & dc) == sc) or declass
        int_ok = (si >= di) or endorse or (mutant == "unauthorized-integrity-rise" and si == 0 and di == 2)
        taint_ok = ((st & dt) == st) or sanitize or (mutant == "unauthorized-taint-clear" and st == 1 and dt == 0)
        return conf_ok and int_ok and taint_ok

    checks = 0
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

    for a in labels:
        checks += 1
        if join(a, a) != a:
            return _model_envelope(
                "M7", mutant, "failed", bounds, len(labels), checks,
                "M7:InvJoinIdempotent", f"Join({a}, {a})", f"join({a},{a}) != {a}", [f"Join({a},{a})"],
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

    downward_blocked = 0
    for src in labels:
        for dst in labels:
            checks += 1
            is_up_or_eq = (src & dst) == src
            if not is_up_or_eq and flows_to(src, dst, has_declass_receipt=False):
                return _model_envelope(
                    "M7", mutant, "failed", bounds, len(labels), checks,
                    "M7:InvOnlyDeclassificationFlowsDown",
                    f"DirectFlow_MUTANT(src={src},dst={dst})",
                    f"unauthorized downward flow permitted from {src} to {dst} without declassification receipt",
                    [f"AttemptDirectFlow(src={src},dst={dst},declass=False)"],
                )
            if not is_up_or_eq:
                downward_blocked += 1

    integrity_rises_blocked = 0
    taint_clears_blocked = 0
    for si in integrities:
        for di in integrities:
            checks += 1
            if si < di:
                if full_flows_to(0, si, 0, 0, di, 0, endorse=False):
                    return _model_envelope(
                        "M7", mutant, "failed", bounds, len(labels), checks,
                        "M7:InvOnlyEndorseRaisesIntegrity",
                        f"DirectFlow_MUTANT_INT(si={si},di={di})",
                        f"unauthorized integrity elevation from {si} to {di} without endorsement receipt",
                        [f"AttemptDirectFlow(integrity={si}->{di},endorse=False)"],
                    )
                integrity_rises_blocked += 1
    for st in taints:
        for dt in taints:
            checks += 1
            if (st & dt) != st:
                if full_flows_to(0, 2, st, 0, 2, dt, sanitize=False):
                    return _model_envelope(
                        "M7", mutant, "failed", bounds, len(labels), checks,
                        "M7:InvOnlySanitizeClearsTaint",
                        f"DirectFlow_MUTANT_TAINT(st={st},dt={dt})",
                        f"unauthorized taint clearing from {st} to {dt} without sanitizer receipt",
                        [f"AttemptDirectFlow(taint={st}->{dt},sanitize=False)"],
                    )
                taint_clears_blocked += 1

    return _model_envelope(
        "M7", mutant, "passed", bounds, len(labels), checks,
        None, None,
        "all bounded M7 (C, I, T) semilattice laws and declassify/endorse/sanitize separation gates held",
        None,
        {
            "incomparable_lub_ab": ab,
            "incomparable_lub_ba": ba,
            "unauthorized_downward_flows_blocked": downward_blocked,
            "unauthorized_integrity_rises_blocked": integrity_rises_blocked,
            "unauthorized_taint_clears_blocked": taint_clears_blocked,
        },
    )


# ---------------------------------------------------------------------------
# M17 (`fos-f0zn`): VM and CodeVault (exact twin of M17_vm_codevault.tla)
# ---------------------------------------------------------------------------


class M17State(NamedTuple):
    frame_gen: int
    code_gen: int
    root0_perm: str
    root1_perm: str
    cpu_exec_tlb: tuple[bool, bool]
    cpu_icache_gen: tuple[int, int]
    writer_drained: bool
    pinned_alias: bool
    walker_active: bool
    table_detached: bool
    retired: bool


def check_m17(mutant: str = "none") -> dict[str, Any]:
    allowed = (
        "none",
        "stale-exec-alias-wx",
        "retire-before-shootdown",
        "retire-while-walker-active",
        "flip-without-icache-sync",
    )
    if mutant not in allowed:
        raise ValueError(f"unsupported M17 mutant: {mutant}")
    bounds = {"roots": [0, 1], "cpus": [0, 1], "generations": [1, 2], "code_gens": [1, 2]}
    init = M17State(1, 1, "RX", "None", (True, True), (1, 1), True, False, False, False, False)
    visited: set[M17State] = {init}
    queue: deque[tuple[M17State, list[str]]] = deque([(init, [])])
    transitions = 0
    flips_reached = 0
    retires_reached = 0
    pins_exercised = 0
    walkers_preempted = 0

    def check_inv(st: M17State) -> tuple[str, str] | None:
        writable = st.root0_perm == "RW" or st.root1_perm == "RW"
        executable = st.root0_perm == "RX" or st.root1_perm == "RX" or any(st.cpu_exec_tlb)
        if writable and executable:
            return (
                "M17:InvFrameWxorX",
                f"frame simultaneously writable (r0={st.root0_perm}, r1={st.root1_perm}) and executable (cpu_exec_tlb={st.cpu_exec_tlb})",
            )
        if (st.root0_perm == "RX" or st.root1_perm == "RX") and (
            not st.writer_drained or any(g != st.code_gen for g in st.cpu_icache_gen)
        ):
            return (
                "M17:InvExecRequiresSyncedIcache",
                f"executable mapping without drained writers or per-CPU icache sync ({st.writer_drained}, {st.cpu_icache_gen}, code_gen={st.code_gen})",
            )
        if st.retired and (
            st.root0_perm != "None"
            or st.root1_perm != "None"
            or any(st.cpu_exec_tlb)
            or st.pinned_alias
            or st.walker_active
        ):
            return (
                "M17:InvNoRetireWhileLiveOrStale",
                f"frame retired with active alias, stale TLB, pin, or preempted walker ({st})",
            )
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.root1_perm == "RX":
            flips_reached += 1
        if cur.retired:
            retires_reached += 1
        if cur.pinned_alias:
            pins_exercised += 1
        if cur.walker_active and cur.table_detached:
            walkers_preempted += 1

        nxt_list: list[tuple[str, M17State]] = []
        if not cur.walker_active and not cur.table_detached and not cur.retired:
            nxt_list.append(("EnterWalker", cur._replace(walker_active=True)))
        if cur.walker_active:
            nxt_list.append(("ExitWalker", cur._replace(walker_active=False)))
        if (cur.root0_perm == "RX" or cur.root1_perm == "RX") and not cur.pinned_alias and not cur.retired:
            nxt_list.append(("PinAlias", cur._replace(pinned_alias=True)))
        if cur.pinned_alias:
            nxt_list.append(("UnpinAlias", cur._replace(pinned_alias=False)))
        if cur.root0_perm == "RX" and not cur.pinned_alias:
            nxt_list.append(("UnmapExecRoot0", cur._replace(root0_perm="None", table_detached=True)))
        for c in (0, 1):
            if cur.root0_perm != "RX" and cur.root1_perm != "RX" and cur.cpu_exec_tlb[c]:
                tlb = list(cur.cpu_exec_tlb); tlb[c] = False
                nxt_list.append((f"ShootdownExecTlb({c})", cur._replace(cpu_exec_tlb=(tlb[0], tlb[1]))))
        tlb_clear = (not any(cur.cpu_exec_tlb)) or (mutant == "stale-exec-alias-wx")
        if cur.code_gen == 1 and cur.root1_perm == "None" and cur.root0_perm != "RX" and tlb_clear and not cur.retired:
            nxt_list.append((
                "MapWritableAliasRoot1",
                cur._replace(root1_perm="RW", code_gen=2, writer_drained=False),
            ))
        if cur.root1_perm == "RW" and cur.root0_perm != "RW":
            nxt_list.append(("DowngradeAndDrainWriters", cur._replace(root1_perm="RO", writer_drained=True)))
        for c in (0, 1):
            if cur.root1_perm == "RO" and cur.root0_perm != "RW" and cur.writer_drained and cur.cpu_icache_gen[c] < cur.code_gen:
                ic = list(cur.cpu_icache_gen); ic[c] = cur.code_gen
                nxt_list.append((f"SyncIcacheCpu({c})", cur._replace(cpu_icache_gen=(ic[0], ic[1]))))
        icache_ok = all(g == cur.code_gen for g in cur.cpu_icache_gen) or (mutant == "flip-without-icache-sync")
        if cur.root1_perm == "RO" and cur.root0_perm != "RW" and cur.writer_drained and icache_ok:
            nxt_list.append((
                "FlipRoot1ToReadExec",
                cur._replace(root1_perm="RX", cpu_exec_tlb=(True, True), table_detached=False),
            ))
        if cur.root1_perm == "RX" and not cur.pinned_alias:
            nxt_list.append(("UnmapExecRoot1", cur._replace(root1_perm="None", table_detached=True)))
        retire_tlb_ok = (not any(cur.cpu_exec_tlb)) or (mutant == "retire-before-shootdown")
        retire_walker_ok = (not cur.walker_active) or (mutant == "retire-while-walker-active")
        if (
            cur.root0_perm == "None"
            and cur.root1_perm == "None"
            and retire_tlb_ok
            and not cur.pinned_alias
            and retire_walker_ok
            and not cur.retired
        ):
            nxt_list.append(("RetireFrame", cur._replace(retired=True, frame_gen=2)))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M17", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"flips_reached": flips_reached, "retires_reached": retires_reached, "pins_exercised": pins_exercised, "walkers_preempted": walkers_preempted},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 30 and flips_reached > 0 and retires_reached > 0 and pins_exercised > 0 and walkers_preempted > 0
    return _model_envelope(
        "M17", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M17 dual-CPU TLB/icache, preempted-walker, and CodeVault invariants held" if ok else "vacuous exploration",
        None,
        {"flips_reached": flips_reached, "retires_reached": retires_reached, "pins_exercised": pins_exercised, "walkers_preempted": walkers_preempted},
    )


# ---------------------------------------------------------------------------
# M18 (`fos-o5nk`): Dynamic label propagation (exact twin of M18_dynamic_labels.tla)
# ---------------------------------------------------------------------------


class M18State(NamedTuple):
    node_label: tuple[int, int, int]
    active_label: int
    retained_floor: int
    ctx_state: str  # Before, InChild, Popped
    edge23: str  # Absent, Active, Cut
    copier_state: str  # Idle, InFlight, Acked
    prop_state: str  # Idle, Propagating, Committed, Denied
    prop_visited: frozenset[int]
    exposed_private: bool
    overflow_denied: bool
    release_state: str  # None, Pending, Released, Denied
    release_frozen_public: bool
    declass_receipt: bool


def check_m18(mutant: str = "none") -> dict[str, Any]:
    allowed = (
        "none",
        "restore-lower-floor-on-pop",
        "release-before-copier-ack",
        "expose-before-edge-cut",
        "expose-despite-overflow",
    )
    if mutant not in allowed:
        raise ValueError(f"unsupported M18 mutant: {mutant}")
    bounds = {"nodes": [1, 2, 3], "cycle": [[1, 2], [2, 1]], "dynamic_edge": [2, 3]}
    init = M18State((0, 0, 0), 0, 0, "Before", "Absent", "Idle", "Idle", frozenset(), False, False, "None", False, False)
    visited: set[M18State] = {init}
    queue: deque[tuple[M18State, list[str]]] = deque([(init, [])])
    transitions = 0
    popped_with_floor = 0
    peer_acked = 0
    edges_cut = 0
    overflows_denied = 0

    def check_inv(st: M18State) -> tuple[str, str] | None:
        if st.active_label < st.retained_floor or (st.retained_floor == 1 and st.node_label[0] != 1) or st.node_label[2] != 0:
            return (
                "M18:InvRetainedFloorMonotone",
                f"active_label={st.active_label} retained_floor={st.retained_floor} node_label={st.node_label}",
            )
        if st.exposed_private and (st.node_label[1] != 1 or st.edge23 == "Active" or st.copier_state == "InFlight"):
            return (
                "M18:InvJoinAndCutBeforeExposure",
                f"private bytes exposed before join/cut/copier-drain (node2={st.node_label[1]}, edge23={st.edge23}, copier={st.copier_state})",
            )
        if st.release_state == "Released" and not st.release_frozen_public:
            if not st.declass_receipt or st.prop_state != "Committed":
                return ("M18:InvNoUnackedPublicRelease", "post-rise public release without declassification receipt and committed propagation")
            if st.node_label[1] != 1 or st.edge23 == "Active" or st.copier_state == "InFlight":
                return ("M18:InvJoinBeforeRelease", "public release before peer join, edge cut, and async copier drain")
        if st.overflow_denied and (
            st.prop_state != "Denied"
            or st.exposed_private
            or (st.release_state == "Released" and not st.release_frozen_public)
        ):
            return ("M18:InvOverflowFailsClosed", "propagation overflow exposed private bytes or released un-frozen output")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.ctx_state == "Popped" and cur.retained_floor == 1:
            popped_with_floor += 1
        if cur.copier_state == "Acked":
            peer_acked += 1
        if cur.edge23 == "Cut":
            edges_cut += 1
        if cur.overflow_denied:
            overflows_denied += 1

        nxt_list: list[tuple[str, M18State]] = []
        if cur.edge23 == "Absent" and cur.prop_state in ("Idle", "Propagating") and cur.release_state in ("None", "Pending"):
            nxt_list.append(("AddEdge23", cur._replace(edge23="Active")))
        if cur.copier_state == "Idle" and cur.prop_state in ("Idle", "Propagating") and cur.release_state in ("None", "Pending"):
            nxt_list.append(("StartAsyncCopier", cur._replace(copier_state="InFlight")))
        if cur.copier_state == "InFlight":
            nxt_list.append(("DrainAsyncCopier", cur._replace(copier_state="Acked")))
        if cur.ctx_state == "Before":
            nxt_list.append(("EnterChildCtx", cur._replace(ctx_state="InChild")))
        if cur.ctx_state == "InChild" and cur.prop_state == "Idle":
            nxt_list.append((
                "ReadPrivateInChild",
                cur._replace(
                    active_label=1,
                    retained_floor=1,
                    node_label=(1, cur.node_label[1], cur.node_label[2]),
                    prop_state="Propagating",
                    prop_visited=frozenset({1}),
                ),
            ))
        if cur.ctx_state == "InChild":
            new_active = 0 if (mutant == "restore-lower-floor-on-pop" and cur.retained_floor == 1) else max(cur.active_label, cur.retained_floor)
            nxt_list.append(("PopChildCtx", cur._replace(ctx_state="Popped", active_label=new_active)))
        if cur.prop_state == "Propagating" and 1 in cur.prop_visited and 2 not in cur.prop_visited:
            nxt_list.append((
                "PropagateToPeer",
                cur._replace(node_label=(cur.node_label[0], 1, cur.node_label[2]), prop_visited=frozenset({1, 2})),
            ))
        if cur.prop_state == "Propagating" and 2 in cur.prop_visited and cur.edge23 == "Active":
            nxt_list.append(("CutIncompatibleEdge23", cur._replace(edge23="Cut")))
        edge_ok = (cur.edge23 != "Active") or (mutant == "expose-before-edge-cut")
        if cur.prop_state == "Propagating" and 2 in cur.prop_visited and edge_ok and cur.copier_state != "InFlight":
            nxt_list.append(("CommitPropagation", cur._replace(prop_state="Committed", exposed_private=True)))
        if cur.prop_state == "Propagating" and not cur.exposed_private:
            expose_on_ovf = (
                mutant == "expose-despite-overflow"
                and 2 in cur.prop_visited
                and cur.edge23 != "Active"
                and cur.copier_state != "InFlight"
            )
            nxt_list.append((
                "DenyOnOverflow",
                cur._replace(
                    prop_state="Denied",
                    overflow_denied=True,
                    exposed_private=expose_on_ovf,
                ),
            ))
        if cur.release_state == "None":
            nxt_list.append((
                "QueuePublicRelease",
                cur._replace(release_state="Pending", release_frozen_public=(cur.retained_floor == 0 and not cur.exposed_private)),
            ))
        if cur.ctx_state == "Popped" and cur.prop_state == "Committed" and cur.release_state == "Pending" and not cur.release_frozen_public and not cur.declass_receipt:
            nxt_list.append(("IssueDeclassReceipt", cur._replace(declass_receipt=True)))
        if cur.release_state == "Pending":
            if cur.release_frozen_public or (cur.declass_receipt and cur.prop_state == "Committed" and cur.edge23 != "Active" and cur.copier_state != "InFlight"):
                nxt_list.append(("CompletePublicRelease", cur._replace(release_state="Released")))
            elif mutant == "release-before-copier-ack" and not cur.release_frozen_public and cur.prop_state == "Propagating" and cur.copier_state == "InFlight":
                nxt_list.append(("CompletePublicRelease_MUTANT_BEFORE_COPIER_ACK", cur._replace(declass_receipt=True, prop_state="Committed", release_state="Released")))
        if cur.release_state == "Pending" and not cur.release_frozen_public and not cur.declass_receipt and (
            cur.prop_state == "Denied" or (cur.ctx_state == "Popped" and cur.prop_state == "Committed")
        ):
            nxt_list.append(("DenyPublicRelease", cur._replace(release_state="Denied")))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M18", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"popped_with_retained_floor": popped_with_floor, "peer_acked": peer_acked, "edges_cut": edges_cut, "overflows_denied": overflows_denied},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 200 and popped_with_floor > 0 and peer_acked > 0 and edges_cut > 0 and overflows_denied > 0
    return _model_envelope(
        "M18", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M18 cycle-safe graph, edge-cut, async-copier, and overflow invariants held" if ok else "vacuous exploration",
        None,
        {"popped_with_retained_floor": popped_with_floor, "peer_acked": peer_acked, "edges_cut": edges_cut, "overflows_denied": overflows_denied},
    )


# ---------------------------------------------------------------------------
# M19 (`fos-lykt`): Guarded DMA and IRQ handoff (exact twin of M19_dma_irq.tla)
# ---------------------------------------------------------------------------


class M19State(NamedTuple):
    queue_gen: tuple[int, int]
    group_reset_pending: bool
    dma_in_flight: tuple[bool, bool]
    res_pin_held: bool
    iotlb_retired: bool
    dev_cache_retired: bool
    buffer_owner_gen: int
    buffer_reused: bool
    irq_seq: int
    driver_cursor: int
    port_overflow: bool
    irq_masked: bool
    poll_state: str  # Polling, Rechecking, Sleeping


def check_m19(mutant: str = "none") -> dict[str, Any]:
    allowed = (
        "none",
        "reuse-pinned-after-reset",
        "arm-with-pending-edge",
        "release-pin-before-dev-cache",
        "arm-ignoring-port-overflow",
    )
    if mutant not in allowed:
        raise ValueError(f"unsupported M19 mutant: {mutant}")
    bounds = {"queues": [0, 1], "queue_gens": [1, 2], "shared_slot": 0}
    init = M19State((1, 1), False, (True, True), True, False, False, 1, False, 0, 0, False, True, "Polling")
    visited: set[M19State] = {init}
    queue: deque[tuple[M19State, list[str]]] = deque([(init, [])])
    transitions = 0
    safe_reuses = 0
    delayed_past_reset = 0
    port_overflows_seen = 0

    def check_inv(st: M19State) -> tuple[str, str] | None:
        if st.buffer_reused and (
            any(st.dma_in_flight)
            or not st.iotlb_retired
            or not st.dev_cache_retired
            or st.res_pin_held
            or st.buffer_owner_gen != st.queue_gen[0]
        ):
            return (
                "M19:InvNoPrematureDmaReuse",
                f"buffer reused on slot 0 while dma={st.dma_in_flight}, iotlb={st.iotlb_retired}, dev_cache={st.dev_cache_retired}, pin={st.res_pin_held}",
            )
        if not st.res_pin_held and (
            not st.group_reset_pending
            or any(st.dma_in_flight)
            or not st.iotlb_retired
            or not st.dev_cache_retired
        ):
            return (
                "M19:InvResetGroupQuiescence",
                f"resource pin released before reset-group quiescence ({st})",
            )
        if (not st.irq_masked or st.poll_state == "Sleeping") and (
            st.driver_cursor != st.irq_seq or st.port_overflow
        ):
            return (
                "M19:InvNoLostIrqEdge",
                f"IRQ unmasked/sleeping with unread edge or overflow (cursor={st.driver_cursor}, seq={st.irq_seq}, overflow={st.port_overflow})",
            )
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.group_reset_pending and any(cur.dma_in_flight):
            delayed_past_reset += 1
        if cur.buffer_reused:
            safe_reuses += 1
        if cur.port_overflow:
            port_overflows_seen += 1

        nxt_list: list[tuple[str, M19State]] = []
        if not cur.group_reset_pending:
            nxt_list.append(("TriggerGroupReset", cur._replace(group_reset_pending=True, queue_gen=(2, 2))))
        for q in (0, 1):
            if cur.dma_in_flight[q] and cur.irq_seq < 2:
                dma = list(cur.dma_in_flight); dma[q] = False
                nxt_list.append((
                    f"CompleteDelayedDma({q})",
                    cur._replace(
                        dma_in_flight=(dma[0], dma[1]),
                        irq_seq=cur.irq_seq + 1,
                        irq_masked=True,
                        poll_state="Polling" if cur.poll_state == "Sleeping" else cur.poll_state,
                    ),
                ))
        if cur.irq_seq > cur.driver_cursor and not cur.port_overflow and not cur.buffer_reused:
            nxt_list.append(("PortQueueOverflow", cur._replace(port_overflow=True)))
        if cur.group_reset_pending and not any(cur.dma_in_flight) and not cur.iotlb_retired:
            nxt_list.append(("RetireIotlb", cur._replace(iotlb_retired=True)))
        if cur.group_reset_pending and not any(cur.dma_in_flight) and not cur.dev_cache_retired:
            nxt_list.append(("RetireDevCache", cur._replace(dev_cache_retired=True)))
        pin_dev_ok = cur.dev_cache_retired or (mutant == "release-pin-before-dev-cache")
        if cur.group_reset_pending and not any(cur.dma_in_flight) and cur.iotlb_retired and pin_dev_ok and cur.res_pin_held:
            nxt_list.append(("ReleaseResourcePin", cur._replace(res_pin_held=False)))
        if cur.group_reset_pending and cur.queue_gen[0] == 2 and not cur.buffer_reused:
            if not any(cur.dma_in_flight) and cur.iotlb_retired and cur.dev_cache_retired and not cur.res_pin_held:
                nxt_list.append(("ReuseBufferForNewQueue", cur._replace(buffer_owner_gen=2, buffer_reused=True)))
            elif mutant == "reuse-pinned-after-reset" and not cur.dma_in_flight[0] and cur.dma_in_flight[1]:
                nxt_list.append(("ReuseBuffer_MUTANT_Q1_DMA_IN_FLIGHT", cur._replace(buffer_owner_gen=2, buffer_reused=True)))
        if cur.irq_seq > cur.driver_cursor:
            nxt_list.append((
                "DriverDrainAndConsume",
                cur._replace(
                    driver_cursor=cur.irq_seq,
                    port_overflow=cur.port_overflow if mutant == "arm-ignoring-port-overflow" else False,
                    poll_state="Rechecking",
                ),
            ))
        if cur.poll_state == "Polling" and cur.irq_seq == cur.driver_cursor and not cur.port_overflow:
            nxt_list.append(("EnterRecheck", cur._replace(poll_state="Rechecking")))
        if cur.irq_masked and cur.poll_state == "Rechecking":
            seq_ok = (cur.driver_cursor == cur.irq_seq) or (mutant == "arm-with-pending-edge")
            ovf_ok = (not cur.port_overflow) or (mutant == "arm-ignoring-port-overflow")
            if seq_ok and ovf_ok:
                nxt_list.append(("ArmIrqChecked", cur._replace(irq_masked=False, poll_state="Sleeping")))
            else:
                nxt_list.append(("ArmIrqChecked", cur._replace(poll_state="Polling")))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M19", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"delayed_dma_past_reset_states": delayed_past_reset, "safe_reuses": safe_reuses, "port_overflows_seen": port_overflows_seen},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 80 and delayed_past_reset > 0 and safe_reuses > 0 and port_overflows_seen > 0
    return _model_envelope(
        "M19", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M19 dual-queue reset-group, IOTLB/dev-cache, and Port-overflow IRQ invariants held" if ok else "vacuous exploration",
        None,
        {"delayed_dma_past_reset_states": delayed_past_reset, "safe_reuses": safe_reuses, "port_overflows_seen": port_overflows_seen},
    )


# ---------------------------------------------------------------------------
# M20 (`fos-l4ew`): Filesystem publication & StorageTx (exact twin of M20_fs_publish.tla)
# ---------------------------------------------------------------------------


class M20State(NamedTuple):
    server_gen: int
    server_up: bool
    tx_prepared: tuple[bool, bool]
    tx_prep_gen: tuple[int, int]
    tx_commit_gen: tuple[int, int]
    tx_decision: tuple[str, str]
    tx_lsn: tuple[int, int]
    next_lsn: int
    tx_visible: tuple[bool, bool]
    tx_applied: tuple[bool, bool]
    applied_lsn: int
    journal_lsn: int
    tx_reply: tuple[str, str]
    pin_held: tuple[bool, bool]
    reconciled: bool
    stale_refused: bool


def check_m20(mutant: str = "none") -> dict[str, Any]:
    allowed = (
        "none",
        "visible-after-cancel",
        "abandoned-pin",
        "commit-stale-gen-after-remount",
        "drop-pin-before-durable",
        "journal-ahead-of-apply",
    )
    if mutant not in allowed:
        raise ValueError(f"unsupported M20 mutant: {mutant}")
    bounds = {"staged_mutations": 2, "server_gens": [1, 2]}
    init = M20State(
        1, True, (False, False), (0, 0), (0, 0), ("Pending", "Pending"),
        (0, 0), 1, (False, False), (False, False), 0, 0,
        ("None", "None"), (False, False), False, False,
    )
    visited: set[M20State] = {init}
    queue: deque[tuple[M20State, list[str]]] = deque([(init, [])])
    transitions = 0
    cancel_reconciled = 0
    remount_stale_fenced = 0

    def check_inv(st: M20State) -> tuple[str, str] | None:
        for t in (0, 1):
            dec = st.tx_decision[t]
            vis = st.tx_visible[t]
            rep = st.tx_reply[t]
            if vis != (dec == "Committed"):
                return ("M20:InvTxDecisionAgreement", f"tx{t} visible={vis} disagrees with dec={dec}")
            if dec == "Aborted" and (vis or st.tx_lsn[t] != 0 or st.tx_applied[t]):
                return ("M20:InvTxDecisionAgreement", f"aborted tx{t} leaked visibility/lsn/apply")
            if (rep == "Ok" and not (dec == "Committed" and vis)) or (rep == "Cancelled" and not (dec == "Aborted" and not vis)):
                return ("M20:InvTxDecisionAgreement", f"tx{t} reply={rep} contradicts dec={dec}/vis={vis}")
        if st.journal_lsn > st.applied_lsn or st.applied_lsn >= st.next_lsn:
            return ("M20:InvContiguousJournalPrefix", f"journal_lsn={st.journal_lsn} applied_lsn={st.applied_lsn} next_lsn={st.next_lsn}")
        for lsn in range(1, st.journal_lsn + 1):
            if not any(st.tx_decision[t] == "Committed" and st.tx_lsn[t] == lsn and st.tx_applied[t] for t in (0, 1)):
                return ("M20:InvContiguousJournalPrefix", f"journal hole at LSN {lsn}")
        for t in (0, 1):
            if st.tx_applied[t] and not (st.tx_decision[t] == "Committed" and 1 <= st.tx_lsn[t] <= st.applied_lsn):
                return ("M20:InvContiguousJournalPrefix", f"tx{t} applied out of contiguous LSN prefix")
            if st.tx_decision[t] == "Committed" and not (st.tx_prep_gen[t] > 0 and st.tx_prep_gen[t] == st.tx_commit_gen[t]):
                return ("M20:InvStaleGenFenced", f"tx{t} committed under gen {st.tx_commit_gen[t]} from stale prep gen {st.tx_prep_gen[t]}")
            if st.tx_decision[t] == "Committed" and st.tx_lsn[t] > st.journal_lsn and not st.pin_held[t]:
                return ("M20:InvPinSafety", f"tx{t} dropped pin before durable journal coverage")
        if st.reconciled and any(st.pin_held):
            return ("M20:InvPinSafety", f"provisional pin abandoned after reconciliation ({st.pin_held})")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.reconciled and cur.tx_decision[0] == "Committed" and cur.tx_decision[1] == "Aborted":
            cancel_reconciled += 1
        if cur.stale_refused:
            remount_stale_fenced += 1

        nxt_list: list[tuple[str, M20State]] = []
        for t in (0, 1):
            if cur.server_up and cur.tx_decision[t] == "Pending" and not cur.tx_prepared[t]:
                pr = list(cur.tx_prepared); pr[t] = True
                pg = list(cur.tx_prep_gen); pg[t] = cur.server_gen
                ph = list(cur.pin_held); ph[t] = True
                nxt_list.append((f"PrepareTx({t})", cur._replace(tx_prepared=(pr[0], pr[1]), tx_prep_gen=(pg[0], pg[1]), pin_held=(ph[0], ph[1]))))

            gen_ok = (cur.tx_prep_gen[t] == cur.server_gen) or (mutant == "commit-stale-gen-after-remount")
            if cur.tx_decision[t] == "Pending" and cur.tx_prepared[t] and gen_ok and cur.next_lsn <= 2:
                dc = list(cur.tx_decision); dc[t] = "Committed"
                cg = list(cur.tx_commit_gen); cg[t] = cur.server_gen
                ls = list(cur.tx_lsn); ls[t] = cur.next_lsn
                vs = list(cur.tx_visible); vs[t] = True
                nxt_list.append((
                    f"DecideCommit({t})",
                    cur._replace(
                        tx_decision=(dc[0], dc[1]),
                        tx_commit_gen=(cg[0], cg[1]),
                        tx_lsn=(ls[0], ls[1]),
                        next_lsn=cur.next_lsn + 1,
                        tx_visible=(vs[0], vs[1]),
                    ),
                ))

            if cur.tx_decision[t] == "Pending":
                dc = list(cur.tx_decision); dc[t] = "Aborted"
                vs = list(cur.tx_visible)
                if mutant == "visible-after-cancel" and t == 1:
                    vs[t] = True
                nxt_list.append((f"CancelAtBoundary({t})", cur._replace(tx_decision=(dc[0], dc[1]), tx_visible=(vs[0], vs[1]))))

            if cur.server_up and cur.tx_decision[t] == "Pending" and cur.tx_prepared[t] and cur.tx_prep_gen[t] < cur.server_gen:
                dc = list(cur.tx_decision); dc[t] = "Aborted"
                nxt_list.append((f"RefuseStaleCommit({t})", cur._replace(tx_decision=(dc[0], dc[1]), stale_refused=True)))

            if cur.server_up and cur.tx_decision[t] == "Committed" and not cur.tx_applied[t] and cur.tx_lsn[t] == cur.applied_lsn + 1:
                ap = list(cur.tx_applied); ap[t] = True
                nxt_list.append((f"ApplyCommitted({t})", cur._replace(tx_applied=(ap[0], ap[1]), applied_lsn=cur.tx_lsn[t])))

            if cur.tx_decision[t] != "Pending" and cur.tx_reply[t] in ("None", "Lost"):
                rp = list(cur.tx_reply); rp[t] = "Ok" if cur.tx_decision[t] == "Committed" else "Cancelled"
                nxt_list.append((f"DeliverReply({t})", cur._replace(tx_reply=(rp[0], rp[1]))))

            if cur.tx_decision[t] != "Pending" and cur.tx_reply[t] == "None":
                rp = list(cur.tx_reply); rp[t] = "Lost"
                nxt_list.append((f"LoseReply({t})", cur._replace(tx_reply=(rp[0], rp[1]))))

            if cur.server_up and cur.pin_held[t]:
                abort_ok = cur.tx_decision[t] == "Aborted" and cur.tx_reply[t] == "Cancelled"
                commit_dur_ok = (cur.tx_applied[t] and cur.tx_lsn[t] <= cur.journal_lsn) or (mutant == "drop-pin-before-durable")
                commit_ok = cur.tx_decision[t] == "Committed" and commit_dur_ok and cur.tx_reply[t] == "Ok"
                if abort_ok or commit_ok:
                    ph = list(cur.pin_held); ph[t] = False
                    nxt_list.append((f"ReconcilePin({t})", cur._replace(pin_held=(ph[0], ph[1]))))

        if cur.server_up and (cur.journal_lsn < cur.applied_lsn or (mutant == "journal-ahead-of-apply" and cur.journal_lsn < cur.next_lsn - 1)):
            nxt_list.append(("CommitJournal", cur._replace(journal_lsn=cur.journal_lsn + 1)))

        if cur.server_up and cur.server_gen == 1 and any(cur.tx_prepared[t] or cur.tx_decision[t] != "Pending" for t in (0, 1)) and not cur.reconciled:
            ap = (
                cur.tx_decision[0] == "Committed" and 0 < cur.tx_lsn[0] <= cur.journal_lsn,
                cur.tx_decision[1] == "Committed" and 0 < cur.tx_lsn[1] <= cur.journal_lsn,
            )
            nxt_list.append(("ServerCrash", cur._replace(server_up=False, applied_lsn=cur.journal_lsn, tx_applied=ap)))

        if not cur.server_up and cur.server_gen == 1:
            nxt_list.append(("RemountFence", cur._replace(server_up=True, server_gen=2)))

        pins_ok = (not any(cur.pin_held)) or (mutant == "abandoned-pin")
        if cur.server_up and not cur.reconciled and all(
            cur.tx_decision[t] != "Pending"
            and cur.tx_reply[t] in ("Ok", "Cancelled")
            and (cur.tx_decision[t] != "Committed" or cur.tx_lsn[t] <= cur.journal_lsn)
            for t in (0, 1)
        ) and pins_ok:
            nxt_list.append(("FinishReconcile", cur._replace(reconciled=True)))

        for act, nxt in nxt_list:
            transitions += 1
            viol = check_inv(nxt)
            if viol is not None:
                return _model_envelope(
                    "M20", mutant, "failed", bounds, len(visited), transitions,
                    viol[0], act, viol[1], [*trace, act],
                    {"cancel_boundary_reconciled": cancel_reconciled, "remount_stale_fenced": remount_stale_fenced},
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, act]))

    ok = len(visited) >= 1000 and cancel_reconciled > 0 and remount_stale_fenced > 0
    return _model_envelope(
        "M20", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M20 non-atomic publication, crash/remount fence, and pin invariants held" if ok else "vacuous exploration",
        None,
        {"cancel_boundary_reconciled": cancel_reconciled, "remount_stale_fenced": remount_stale_fenced},
    )


# ---------------------------------------------------------------------------
# M22 (`fos-37m9`): Contract composition (exact twin of M22_contract_comp.tla)
# ---------------------------------------------------------------------------


class M22State(NamedTuple):
    scope_live: tuple[bool, bool]
    scope_floor: tuple[int, int]
    private_read: bool
    client_state: tuple[str, str]
    client_exec_gen: tuple[int, int]
    exec_gen: int
    mem_epoch: int
    desc_refs: frozenset[int]
    desc_payer: int
    range_dirty: tuple[bool, bool]
    range_durable: tuple[bool, bool]
    seal_state: str
    seal_payer: int
    stream_state: str
    stream_payer: int
    units_dispatched: int
    units_confirmed: int
    units_high_water: int
    crashed: bool
    reader_eligible: tuple[bool, bool]
    format_version: int


def check_m22(mutant: str = "none") -> dict[str, Any]:
    allowed = (
        "none",
        "lose-cleanup-payer",
        "rewind-spent-unit",
        "resurrect-stale-client",
        "seal-with-undurable-range",
        "upgrade-format-with-reader1",
    )
    if mutant not in allowed:
        raise ValueError(f"unsupported M22 mutant: {mutant}")
    bounds = {"scopes": 2, "clients": 2, "ranges": 2, "shared_desc": 1, "stream_units": 2, "crashes": 1, "readers": 2}
    init_desc_payer = 2 if mutant == "lose-cleanup-payer" else 1
    init = M22State(
        (True, True), (0, 0), False, ("Live", "Live"), (1, 1), 1, 1,
        frozenset({1}), init_desc_payer, (False, False), (False, False),
        "None", 0, "Open", 1, 0, 0, 0, False, (True, True), 1,
    )
    visited: set[M22State] = {init}
    queue: deque[tuple[M22State, list[str]]] = deque([(init, [])])
    transitions = 0
    fair_recovered_success = 0

    def scope_is_live(st: M22State, sid: int) -> bool:
        return sid in (1, 2) and st.scope_live[sid - 1]

    def check_inv(st: M22State) -> tuple[str, str] | None:
        if st.desc_refs and not scope_is_live(st, st.desc_payer):
            return ("M22:InvCleanupPayerPreserved", f"shared description held by {sorted(st.desc_refs)} lost live payer scope {st.desc_payer}")
        if st.seal_state == "Pending" and not scope_is_live(st, st.seal_payer):
            return ("M22:InvCleanupPayerPreserved", f"pending seal lost live payer scope {st.seal_payer}")
        if st.stream_state in ("Open", "Uncertain") and not scope_is_live(st, st.stream_payer):
            return ("M22:InvCleanupPayerPreserved", f"stream {st.stream_state} lost live payer scope {st.stream_payer}")
        if not (0 <= st.units_dispatched <= 2) or st.units_confirmed > st.units_dispatched or st.units_dispatched < st.units_high_water:
            return ("M22:InvMonotoneSpend", f"dispatched={st.units_dispatched} confirmed={st.units_confirmed} high_water={st.units_high_water}")
        if any(st.client_state[i] == "Live" and st.client_exec_gen[i] != st.exec_gen for i in (0, 1)) or (
            not st.scope_live[1] and st.client_state[0] != "Closed"
        ):
            return ("M22:InvNoAuthorityResurrection", f"client_state={st.client_state} client_gen={st.client_exec_gen} exec_gen={st.exec_gen}")
        if st.seal_state == "Durable" and any(st.range_dirty[i] and not st.range_durable[i] for i in (0, 1)):
            return ("M22:InvPrefixFloorAndReaderCompat", f"seal Durable with undurable range (dirty={st.range_dirty}, durable={st.range_durable})")
        if st.private_read and st.scope_floor[0] != 1:
            return ("M22:InvPrefixFloorAndReaderCompat", f"enclosing scope floor dropped after private read ({st.scope_floor})")
        if st.reader_eligible[0] and st.format_version != 1:
            return ("M22:InvPrefixFloorAndReaderCompat", f"format_version={st.format_version} upgraded while reader 1 still eligible")
        return None

    while queue:
        cur, trace = queue.popleft()
        if cur.crashed and cur.seal_state == "Durable" and cur.stream_state == "Closed" and not cur.scope_live[0]:
            fair_recovered_success += 1

        nxt_list: list[tuple[str, M22State]] = []
        if cur.scope_live[1] and not cur.private_read:
            nxt_list.append(("ReadPrivateInChild", cur._replace(private_read=True, scope_floor=(1, 1))))
        if 1 in cur.desc_refs and 2 not in cur.desc_refs and cur.client_state == ("Live", "Live") and scope_is_live(cur, cur.desc_payer):
            nxt_list.append(("ShareDescription", cur._replace(desc_refs=frozenset({1, 2}))))
        for c in (1, 2):
            if c in cur.desc_refs and (c != 1 or cur.client_state[0] != "Live" or 2 in cur.desc_refs):
                rem = cur.desc_refs - {c}
                nxt_list.append((f"ReleaseDescRef({c})", cur._replace(desc_refs=rem, desc_payer=0 if not rem else cur.desc_payer)))
        for idx in (0, 1):
            r = idx + 1
            if cur.scope_live[0] and not cur.range_dirty[idx] and cur.seal_state == "None":
                rd = list(cur.range_dirty); rd[idx] = True
                nxt_list.append((f"DirtyRange({r})", cur._replace(range_dirty=(rd[0], rd[1]))))
            if cur.range_dirty[idx] and not cur.range_durable[idx]:
                ru = list(cur.range_durable); ru[idx] = True
                nxt_list.append((f"FlushRange({r})", cur._replace(range_durable=(ru[0], ru[1]))))
        if cur.seal_state == "None" and cur.scope_live[0] and cur.range_dirty == (True, True):
            nxt_list.append(("SubmitSeal", cur._replace(seal_state="Pending", seal_payer=1)))
        seal_dur_ok = all(not cur.range_dirty[i] or cur.range_durable[i] for i in (0, 1)) or (mutant == "seal-with-undurable-range")
        if cur.seal_state == "Pending" and scope_is_live(cur, cur.seal_payer) and seal_dur_ok:
            nxt_list.append(("CompleteSeal", cur._replace(seal_state="Durable", seal_payer=0)))
        if cur.stream_state == "Open" and scope_is_live(cur, cur.stream_payer) and cur.client_state[0] == "Live" and cur.client_exec_gen[0] == cur.exec_gen and cur.units_dispatched < 2:
            ud = cur.units_dispatched + 1
            nxt_list.append(("DispatchStreamUnit", cur._replace(units_dispatched=ud, units_high_water=max(ud, cur.units_high_water))))
        if cur.stream_state == "Open" and cur.units_confirmed < cur.units_dispatched:
            nxt_list.append(("ConfirmStreamUnit", cur._replace(units_confirmed=cur.units_confirmed + 1)))
        if not cur.crashed and cur.scope_live[0] and cur.client_state[0] == "Live":
            if cur.stream_state == "Open" and cur.units_confirmed < cur.units_dispatched:
                new_ss, new_sp = "Uncertain", cur.stream_payer
            elif cur.stream_state == "Open":
                new_ss, new_sp = "Closed", 0
            else:
                new_ss, new_sp = cur.stream_state, cur.stream_payer
            new_ud = 0 if (mutant == "rewind-spent-unit" and cur.units_dispatched > 0) else cur.units_dispatched
            new_c1 = "Live" if mutant == "resurrect-stale-client" else "Detached"
            nxt_list.append((
                "InjectCrashAndRecover",
                cur._replace(
                    crashed=True,
                    mem_epoch=2,
                    exec_gen=2,
                    client_state=(new_c1, cur.client_state[1]),
                    client_exec_gen=(cur.client_exec_gen[0], 2),
                    stream_state=new_ss,
                    stream_payer=new_sp,
                    units_dispatched=new_ud,
                ),
            ))
        if cur.stream_state == "Uncertain" and scope_is_live(cur, cur.stream_payer):
            nxt_list.append(("ReconcileStream", cur._replace(stream_state="Closed", stream_payer=0)))
        if cur.stream_state == "Open" and cur.units_dispatched > 0 and cur.units_confirmed == cur.units_dispatched:
            nxt_list.append(("CloseStreamClean", cur._replace(stream_state="Closed", stream_payer=0)))
        if cur.scope_live[1] and 1 not in cur.desc_refs and (cur.client_state[0] == "Detached" or cur.stream_state == "Closed"):
            nxt_list.append((
                "CloseChildScope",
                cur._replace(scope_live=(cur.scope_live[0], False), client_state=("Closed", cur.client_state[1])),
            ))
        if cur.reader_eligible[0]:
            nxt_list.append(("RetireReader1", cur._replace(reader_eligible=(False, cur.reader_eligible[1]))))
        if cur.format_version == 1 and ((not cur.reader_eligible[0]) or mutant == "upgrade-format-with-reader1"):
            nxt_list.append(("UpgradeFormat", cur._replace(format_version=2)))
        if cur.scope_live[0] and not cur.scope_live[1] and not cur.desc_refs and cur.seal_state in ("None", "Durable") and cur.stream_state == "Closed":
            nxt_list.append((
                "CloseEnclosingScope",
                cur._replace(scope_live=(False, False), client_state=(cur.client_state[0], "Closed")),
            ))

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

    ok = len(visited) >= 5000 and fair_recovered_success > 0
    return _model_envelope(
        "M22", mutant, "passed" if ok else "failed", bounds, len(visited), transitions,
        None if ok else "VacuousExploration", None,
        "all bounded M22 multi-scope payer, shared-desc, stream-crash, and reader-compat invariants held" if ok else "vacuous exploration",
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
        raw_input_path = rec.get("input_path")
        if not isinstance(raw_input_path, str) or not raw_input_path or Path(raw_input_path).is_absolute():
            mismatches.append({"code": "WrongModelInputPath", "model_id": mid})
            continue
        resolved_root = root.resolve()
        candidate = (resolved_root / raw_input_path).resolve()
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

    sub.add_parser("lean-check", help="Run real Lean 4 type-check + 3 negative flow controls on M7_labels.lean")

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
