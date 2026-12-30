#!/usr/bin/env python3
"""LAB.10 G0 readiness verifier (`fos-zqz0o`: `fos-9me`, `fos-eo8`, `fos-wa8`, `fos-lkr`, `fos-czq`).

Implements bounded formal model checking, axiomatic RC11 weak-memory checking,
proof-lane manifest digest verification, and independent trace refinement (`fos-refine`)
against the normative G0 models in `models/` and `registries/proof_manifest.toml`.

Evidence honesty (Doctrine C5):
  - All verdicts produced by this script are explicitly tagged `Simulated` / `Static`
    (bounded Python state-space / axiomatic checker).
  - External TLC (`tla2tools.jar` / `tlc`) and GenMC (`FOS_GENMC` / `genmc`) tool
    lanes are probed separately and reported as `did-not-run` whenever absent; this
    tool NEVER fabricates an external TLC or GenMC pass.
"""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tomllib
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
PROOF_MANIFEST_PATH = ROOT / "registries" / "proof_manifest.toml"

G0_SUBJECTS = {
    "M1": ("NUC.02", ["FOS-INV-04", "FOS-INV-06", "FOS-INV-07"]),
    "M2": ("NUC.01", ["FOS-INV-02", "FOS-INV-03"]),
}
BOUNDED_ENGINE = "fos-lab10-bounded-tla-v1"

MODEL_FILES: dict[str, Path] = {
    "M1": MODELS_DIR / "M1_regions.tla",
    "M2": MODELS_DIR / "M2_handles.tla",
    "WM-MP": MODELS_DIR / "weak_memory_pub.litmus",
}

RIGHT_READ = 1
RIGHT_WRITE = 2
RIGHT_DUPLICATE = 4
RIGHT_REVOKE = 8
RIGHT_TRANSFER = 16
RIGHTS_ALL = RIGHT_READ | RIGHT_WRITE | RIGHT_DUPLICATE | RIGHT_REVOKE | RIGHT_TRANSFER


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def probe_external_tools() -> dict[str, str]:
    """Report external TLC and GenMC tool lanes honestly (never fabricate a run)."""
    tlc_bin = shutil.which("tlc") or shutil.which("tlc2") or os.environ.get("FOS_TLC_JAR")
    genmc_bin = os.environ.get("FOS_GENMC") or shutil.which("genmc")
    return {
        "external_tlc_lane": "did-not-run",
        "external_tlc_detected": "true" if (tlc_bin and Path(tlc_bin).is_file()) else "false",
        "external_genmc_lane": "did-not-run",
        "external_genmc_detected": "true" if (genmc_bin and Path(genmc_bin).is_file()) else "false",
    }


# UCR-21 (`fos-2wjgr`, asupersync-fos-ucr-21-vjz): the upstream rule each bounded action
# instantiates. `kp.` names are the kernel-profile annex, asupersync_v4_formal_semantics.md §12,
# whose rule index heads the fixture that fos-reference replays; the other dotted names are
# canonical v4 rules. A `frankenos:` name is behavior upstream does not define. The annex names
# the G0 refusal of an expired drain (`kp.close.forced_finalization_required`) and leaves forced
# retirement unnamed, so ForcedFinalizeStep is G1 NUC.20 work, never G0 evidence.
UCR21_FIXTURE = ROOT / "crates" / "lab" / "fos-reference" / "tests" / "fixtures" / "ucr21_cases.txt"
UCR21_FIXTURE_SHA256 = "1e5ea11d1347286cbbeb549e60aba9f67c7dd6ce71fede58c09c25a8c8669806"
UPSTREAM_RULES: dict[str, tuple[str, ...]] = {
    "CarveChild": ("kp.budget.carve",),
    "Spend": ("kp.budget.spend",),
    "ReserveObligation": ("rule.obligation.reserve",),
    "CommitObligation": ("rule.obligation.commit",),
    "AbortObligation": ("rule.obligation.abort",),
    "EnterGuest": ("frankenos:§7.11 counted guest",),
    "LeaveGuest": ("frankenos:§7.11 counted guest",),
    "RequestCancel": ("rule.cancel.request",),
    "EnterDrain": ("rule.region.close_cancel_children",),
    "EnterFinalize": ("rule.region.close_children_done",),
    "ForcedFinalizeStep": ("frankenos:NUC.20 forced retirement (G1)",),
    "CloseRegion": ("rule.region.close_complete", "kp.budget.return"),
    "Create": ("frankenos:§7.2 handles",),
    "Duplicate": ("frankenos:§7.2 handles",),
    "Transfer": ("kp.close.retire_authority", "frankenos:§7.2 handles"),
    "ReleaseEntry": ("frankenos:§7.2 handles",),
    "RevokeObject": ("frankenos:§7.2 handles",),
    "Access": ("frankenos:§7.2 handles",),
}


def upstream_rules(action: str) -> tuple[str, ...]:
    """Name an action by the rules it instantiates. A seeded defect breaks its base action's rules."""
    base = action.split("(", 1)[0].split("_MUTANT_", 1)[0]
    if base not in UPSTREAM_RULES:
        raise ValueError(f"no upstream rule for bounded action {action}")
    return UPSTREAM_RULES[base]


def _strip_tla_comments(text: str) -> str:
    """Strip TLA+ nested block (* ... *) and line \\* ... comments while preserving strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "(" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == ")":
                block_depth -= 1
                if block_depth == 0:
                    out.append(" ")
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "\\" and nxt == "*":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "(" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _has_symlink_component(root: Path, rel: Path) -> bool:
    """Return True if any path component from `root` down through `rel` is a symlink."""
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def protocol_actions(model: Path) -> set[str]:
    """The actions a TLA+ module's Protocol disjunction can take (comments stripped)."""
    cleaned = _strip_tla_comments(model.read_text(encoding="utf-8")).replace("\r\n", "\n")
    parts = cleaned.split("\nProtocol ==")
    if len(parts) != 2:
        raise ValueError(f"{model.name} must define exactly one Protocol == operator")
    body = parts[1].split("\n\n", 1)[0]
    return set(re.findall(r"\b([A-Z][A-Za-z]*)\(", body))


def check_upstream_names() -> None:
    """The map names exactly the M1/M2 module actions, and every annex name is in the qualified
    upstream fixture's rule index."""
    actions = protocol_actions(MODEL_FILES["M1"]) | protocol_actions(MODEL_FILES["M2"])
    if actions != set(UPSTREAM_RULES):
        raise ValueError(f"TLA+ actions and upstream rule map differ: {sorted(actions ^ set(UPSTREAM_RULES))}")
    if sha256_file(UCR21_FIXTURE) != UCR21_FIXTURE_SHA256:
        raise ValueError(f"{UCR21_FIXTURE.name} differs from the qualified upstream fixture")
    index = next((line.split()[1:] for line in UCR21_FIXTURE.read_text(encoding="utf-8").splitlines()
                  if line.startswith("rules ")), [])
    cited = {name for names in UPSTREAM_RULES.values() for name in names if name.startswith("kp.")}
    if not index or not cited <= set(index):
        raise ValueError(f"annex names outside the upstream rule index: {sorted(cited - set(index))}")


# ---------------------------------------------------------------------------
# 1. M1 Bounded State-Space Checker (`fos-9me`, FOS-INV-04 / 06 / 07)
# ---------------------------------------------------------------------------


class M1State(NamedTuple):
    # Region 1 lifecycle (Region 0 is ROOT, always Open in G0 bounded check).
    r1_phase: str  # Unallocated, Open, CancelRequested, Draining, Finalizing, Closed
    r0_free: int
    r0_spent: int
    r1_free: int
    r1_spent: int
    r1_escrow: int
    r1_cleanup: int
    # Obligation 0 owned by Region 1.
    obl_state: str  # Unused, Reserved, Committed, Aborted
    obl_cost: int
    r1_guests: int
    # Tracks whether obligation 0 was settled more than once (detects linearity violation).
    obl_settle_count: int


def m1_check_invariants(st: M1State, root_budget: int, cleanup_reserve: int) -> tuple[str, str] | None:
    if st.r1_phase == "Closed":
        if (
            st.obl_state == "Reserved"
            or st.r1_escrow != 0
            or st.r1_guests != 0
            or st.r1_free != 0
            or st.r1_spent != 0
        ):
            return (
                "FOS-INV-04/FOS-INV-06:InvQuiescenceAtClose",
                f"region 1 reached Closed with obl_state={st.obl_state}, free={st.r1_free}, spent={st.r1_spent}, escrow={st.r1_escrow}, guests={st.r1_guests}",
            )
    if st.obl_settle_count > 1:
        return (
            "FOS-INV-06:InvObligationLinearity",
            f"obligation 0 settled {st.obl_settle_count} times (must be <= 1)",
        )
    if st.obl_state == "Reserved" and st.r1_escrow < st.obl_cost:
        return (
            "FOS-INV-06:InvObligationLinearity",
            f"reserved obligation cost {st.obl_cost} exceeds escrow {st.r1_escrow}",
        )
    total = st.r0_free + st.r0_spent + st.r1_free + st.r1_spent + st.r1_escrow
    if total != root_budget:
        return (
            "FOS-INV-07:InvBudgetConservation",
            f"budget total {total} != root_budget {root_budget}",
        )
    if not (0 <= st.r1_cleanup <= cleanup_reserve):
        return (
            "FOS-INV-07:InvCleanupBounded",
            f"cleanup_left {st.r1_cleanup} outside 0..={cleanup_reserve}",
        )
    return None


def m1_next_states(
    st: M1State,
    carve_amt: int,
    reserve_amt: int,
    cleanup_reserve: int,
    mutant: str,
) -> list[tuple[str, M1State]]:
    out: list[tuple[str, M1State]] = []

    if st.r1_phase == "Unallocated" and st.r0_free >= carve_amt:
        out.append(
            (
                f"CarveChild(0,1,{carve_amt})",
                st._replace(
                    r1_phase="Open",
                    r0_free=st.r0_free - carve_amt,
                    r1_free=carve_amt,
                    r1_cleanup=cleanup_reserve,
                ),
            )
        )

    if st.r1_phase == "Open" and st.r1_free >= 1 and st.r1_spent == 0:
        out.append(
            (
                "Spend(1,1)",
                st._replace(r1_free=st.r1_free - 1, r1_spent=st.r1_spent + 1),
            )
        )

    if st.r1_phase == "Open" and st.obl_state == "Unused" and st.r1_free >= reserve_amt:
        out.append(
            (
                f"ReserveObligation(1,0,{reserve_amt})",
                st._replace(
                    r1_free=st.r1_free - reserve_amt,
                    r1_escrow=st.r1_escrow + reserve_amt,
                    obl_state="Reserved",
                    obl_cost=reserve_amt,
                ),
            )
        )

    if st.obl_state == "Reserved" and st.r1_phase in ("Open", "CancelRequested", "Draining"):
        out.append(
            (
                "CommitObligation(0)",
                st._replace(
                    r1_escrow=st.r1_escrow - st.obl_cost,
                    r1_spent=st.r1_spent + st.obl_cost,
                    obl_state="Committed",
                    obl_settle_count=st.obl_settle_count + 1,
                ),
            )
        )

    if st.obl_state == "Reserved" and st.r1_phase in ("Open", "CancelRequested", "Draining", "Finalizing"):
        out.append(
            (
                "AbortObligation(0)",
                st._replace(
                    r1_escrow=st.r1_escrow - st.obl_cost,
                    r1_free=st.r1_free + st.obl_cost,
                    obl_state="Aborted",
                    obl_settle_count=st.obl_settle_count + 1,
                ),
            )
        )

    if mutant == "duplicate-settle" and st.obl_state == "Committed":
        out.append(
            (
                "AbortObligation_MUTANT_DUPLICATE(0)",
                st._replace(
                    r1_free=st.r1_free + st.obl_cost,
                    obl_state="Aborted",
                    obl_settle_count=st.obl_settle_count + 1,
                ),
            )
        )

    if st.r1_phase == "Open" and st.r1_guests == 0:
        out.append(("EnterGuest(1)", st._replace(r1_guests=1)))

    if st.r1_guests > 0 and st.r1_phase in ("Open", "CancelRequested", "Draining"):
        out.append(("LeaveGuest(1)", st._replace(r1_guests=st.r1_guests - 1)))

    if st.r1_phase == "Open":
        out.append(("RequestCancel(1)", st._replace(r1_phase="CancelRequested")))
    elif st.r1_phase == "CancelRequested":
        out.append(("EnterDrain(1)", st._replace(r1_phase="Draining")))
    elif st.r1_phase == "Draining" and (st.r1_guests == 0 or mutant == "close-with-guest"):
        out.append(("EnterFinalize(1)", st._replace(r1_phase="Finalizing")))
    elif st.r1_phase == "Finalizing":
        if st.r1_cleanup > 0 and st.obl_state == "Reserved":
            out.append(
                (
                    "ForcedFinalizeStep(1,0)",
                    st._replace(
                        r1_cleanup=st.r1_cleanup - 1,
                        r1_escrow=st.r1_escrow - st.obl_cost,
                        r1_free=st.r1_free + st.obl_cost,
                        obl_state="Aborted",
                        obl_settle_count=st.obl_settle_count + 1,
                    ),
                )
            )
        can_close = (st.r1_guests == 0 or mutant == "close-with-guest") and (
            mutant == "premature-close" or st.obl_state != "Reserved"
        )
        if can_close:
            out.append(
                (
                    "CloseRegion(1)",
                    st._replace(
                        r1_phase="Closed",
                        r0_free=st.r0_free + st.r1_free,
                        r0_spent=st.r0_spent + st.r1_spent,
                        r1_free=0,
                        r1_spent=0,
                    ),
                )
            )

    return out


def check_m1(mutant: str = "none", max_depth: int = 8) -> dict[str, object]:
    if mutant not in ("none", "premature-close", "duplicate-settle", "close-with-guest"):
        raise ValueError(f"unsupported M1 mutant: {mutant}")
    if not (1 <= max_depth <= 12):
        raise ValueError(f"max_depth {max_depth} outside allowed 1..=12")
    root_budget = 6
    carve_amt = 3
    reserve_amt = 1
    cleanup_reserve = 2
    model_path = MODEL_FILES["M1"]
    model_sha = sha256_file(model_path)
    checker_sha = sha256_file(Path(__file__))
    check_upstream_names()
    exercised: set[str] = set()

    init = M1State(
        r1_phase="Unallocated",
        r0_free=root_budget,
        r0_spent=0,
        r1_free=0,
        r1_spent=0,
        r1_escrow=0,
        r1_cleanup=0,
        obl_state="Unused",
        obl_cost=0,
        r1_guests=0,
        obl_settle_count=0,
    )
    visited: set[M1State] = {init}
    queue: deque[tuple[M1State, list[str]]] = deque([(init, [])])
    transitions_checked = 0
    closed_states = 0
    forced_finalize_steps = 0
    guests_exercised = 0

    while queue:
        cur, trace = queue.popleft()
        if cur.r1_phase == "Closed":
            closed_states += 1
        if len(trace) >= max_depth:
            continue
        for action, nxt in m1_next_states(cur, carve_amt, reserve_amt, cleanup_reserve, mutant):
            transitions_checked += 1
            rules = upstream_rules(action)
            exercised.update(rules)
            if action.startswith("ForcedFinalizeStep"):
                forced_finalize_steps += 1
            elif action.startswith("EnterGuest"):
                guests_exercised += 1
            viol = m1_check_invariants(nxt, root_budget, cleanup_reserve)
            if viol is not None:
                inv_name, detail = viol
                return {
                    "model": "M1",
                    "unit": "fos-9me",
                    "evidence_class": "Simulated",
                    "status": "failed",
                    "mutant": mutant,
                    "model_sha256": model_sha,
                    "checker_sha256": checker_sha,
                    "bounds": {
                        "regions": [0, 1],
                        "obligations": [0],
                        "root_budget": root_budget,
                        "cleanup_reserve": cleanup_reserve,
                        "max_depth": max_depth,
                    },
                    "non_claims": [
                        "Bounded model does not cover scheduler fairness beyond cancel lane",
                        "Does not certify native Rust kernel implementation or hardware",
                    ],
                    "states_explored": len(visited),
                    "transitions_checked": transitions_checked,
                    "closed_states_reached": closed_states,
                    "forced_finalize_reached": forced_finalize_steps,
                    "guests_exercised": guests_exercised,
                    "violated_invariant": inv_name,
                    "first_bad_transition": action,
                    "upstream_rules": list(rules),
                    "detail": detail,
                    "minimized_trace": [*trace, action],
                    "observed_state": nxt._asdict(),
                }
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, action]))

    non_vacuous = (
        len(visited) > 10
        and closed_states > 0
        and forced_finalize_steps > 0
        and guests_exercised > 0
    )
    return {
        "model": "M1",
        "unit": "fos-9me",
        "evidence_class": "Simulated",
        "status": "passed" if non_vacuous else "failed",
        "mutant": mutant,
        "model_sha256": model_sha,
        "checker_sha256": checker_sha,
        "bounds": {
            "regions": [0, 1],
            "obligations": [0],
            "root_budget": root_budget,
            "cleanup_reserve": cleanup_reserve,
            "max_depth": max_depth,
        },
        "non_claims": [
            "Bounded model does not cover scheduler fairness beyond cancel lane",
            "Does not certify native Rust kernel implementation or hardware",
        ],
        "states_explored": len(visited),
        "transitions_checked": transitions_checked,
        "closed_states_reached": closed_states,
        "forced_finalize_reached": forced_finalize_steps,
        "guests_exercised": guests_exercised,
        "upstream_rules_exercised": sorted(exercised),
        "violated_invariant": None if non_vacuous else "VacuousExploration",
        "first_bad_transition": None,
        "detail": "all bounded M1 invariants held" if non_vacuous else "vacuous state space",
        "minimized_trace": None,
    }


# ---------------------------------------------------------------------------
# 2. M2 Bounded State-Space Checker (`fos-eo8`, FOS-INV-02 / 03)
# ---------------------------------------------------------------------------


class SlotEntry(NamedTuple):
    live: bool
    gen: int
    owner: int
    obj: int
    rights: int
    max_granted: int


class M2State(NamedTuple):
    obj_live: tuple[bool, bool]
    obj_revoked: tuple[bool, bool]
    slots: tuple[SlotEntry, SlotEntry]
    # Compact set of issued (slot, gen, obj) tokens for stale-access probing.
    issued: frozenset[tuple[int, int, int]]
    bad_access: bool


def m2_check_invariants(st: M2State, max_gen: int) -> tuple[str, str] | None:
    for idx, slot in enumerate(st.slots):
        if not (0 <= slot.gen <= max_gen):
            return ("FOS-INV-03:InvGenerationBound", f"slot {idx} gen {slot.gen} out of range")
        if slot.live and (slot.rights & ~slot.max_granted) != 0:
            return (
                "FOS-INV-02:InvRightsNeverGrow",
                f"slot {idx} rights {slot.rights:#x} exceed max_granted {slot.max_granted:#x}",
            )
    if st.bad_access:
        return (
            "FOS-INV-03:InvNoStaleOrRevokedAccess",
            "obsolete generation or revoked handle succeeded in Access",
        )
    return None


def m2_next_states(st: M2State, max_gen: int, mutant: str) -> list[tuple[str, M2State]]:
    out: list[tuple[str, M2State]] = []

    # 1. Create(region, obj, slot)
    for o in (0, 1):
        if st.obj_live[o]:
            continue
        for s in (0, 1):
            cur_s = st.slots[s]
            if cur_s.live or cur_s.gen >= max_gen:
                continue
            r = 1 if o == 0 else 2
            new_gen = cur_s.gen + 1
            new_slots = list(st.slots)
            new_slots[s] = SlotEntry(True, new_gen, r, o, RIGHTS_ALL, RIGHTS_ALL)
            new_obj_live = list(st.obj_live)
            new_obj_live[o] = True
            out.append(
                (
                    f"Create(r={r},obj={o},slot={s},gen={new_gen})",
                    M2State(
                        obj_live=(new_obj_live[0], new_obj_live[1]),
                        obj_revoked=st.obj_revoked,
                        slots=(new_slots[0], new_slots[1]),
                        issued=st.issued | {(s, new_gen, o)},
                        bad_access=st.bad_access,
                    ),
                )
            )
            break  # lowest free slot per object keeps branching tight

    # 2. Duplicate(src, dst, mask) — attenuated to READ|TRANSFER
    attenuated_mask = RIGHT_READ | RIGHT_TRANSFER
    for src in (0, 1):
        dst = 1 - src
        ss = st.slots[src]
        ds = st.slots[dst]
        if (
            ss.live
            and not ds.live
            and ds.gen < max_gen
            and not st.obj_revoked[ss.obj]
            and (ss.rights & RIGHT_DUPLICATE) != 0
        ):
            new_gen = ds.gen + 1
            granted = ss.rights & attenuated_mask
            new_slots = list(st.slots)
            new_slots[dst] = SlotEntry(True, new_gen, ss.owner, ss.obj, granted, granted)
            out.append(
                (
                    f"Duplicate(src={src},dst={dst},gen={new_gen},mask=READ|TRANSFER)",
                    st._replace(
                        slots=(new_slots[0], new_slots[1]),
                        issued=st.issued | {(dst, new_gen, ss.obj)},
                    ),
                )
            )

    # 3. Transfer(src, dst, target_region)
    for src in (0, 1):
        dst = 1 - src
        ss = st.slots[src]
        ds = st.slots[dst]
        if (
            ss.live
            and not ds.live
            and ds.gen < max_gen
            and not st.obj_revoked[ss.obj]
            and (ss.rights & RIGHT_TRANSFER) != 0
        ):
            target = 2 if ss.owner == 1 else 1
            new_gen = ds.gen + 1
            transferred_rights = ss.rights
            if mutant == "amplify-on-transfer" and (ss.rights & RIGHT_WRITE) == 0:
                transferred_rights = ss.rights | RIGHT_WRITE
            new_slots = list(st.slots)
            new_slots[src] = ss._replace(live=False)
            new_slots[dst] = SlotEntry(
                True, new_gen, target, ss.obj, transferred_rights, ss.rights
            )
            out.append(
                (
                    f"Transfer(src={src},dst={dst},target={target},gen={new_gen})",
                    st._replace(
                        slots=(new_slots[0], new_slots[1]),
                        issued=st.issued | {(dst, new_gen, ss.obj)},
                    ),
                )
            )

    # 4. Tier 1 ReleaseEntry(s) & Tier 2 RevokeObject(s)
    for s in (0, 1):
        ss = st.slots[s]
        if not ss.live:
            continue
        new_slots = list(st.slots)
        new_slots[s] = ss._replace(live=False)
        out.append((f"ReleaseEntry(slot={s},gen={ss.gen})", st._replace(slots=(new_slots[0], new_slots[1]))))
        if not st.obj_revoked[ss.obj] and (ss.rights & RIGHT_REVOKE) != 0:
            new_rev = list(st.obj_revoked)
            new_rev[ss.obj] = True
            out.append(
                (
                    f"RevokeObject(slot={s},obj={ss.obj})",
                    st._replace(obj_revoked=(new_rev[0], new_rev[1])),
                )
            )

    # 5. Stale-generation AND Tier-2 revoked-object access probes!
    for s, g, o in sorted(st.issued):
        cur_s = st.slots[s]
        is_stale_on_reused_slot = cur_s.live and cur_s.gen > g
        is_live_but_revoked = cur_s.live and cur_s.gen == g and st.obj_revoked[cur_s.obj]
        if mutant == "accept-stale-gen" and is_stale_on_reused_slot:
            out.append(
                (
                    f"Access_MUTANT_STALE(slot={s},old_gen={g},cur_gen={cur_s.gen},old_obj={o})",
                    st._replace(bad_access=True),
                )
            )
        elif mutant == "accept-revoked-object" and is_live_but_revoked:
            out.append(
                (
                    f"Access_MUTANT_REVOKED(slot={s},gen={g},obj={cur_s.obj})",
                    st._replace(bad_access=True),
                )
            )

    return out


def check_m2(mutant: str = "none", max_depth: int = 7) -> dict[str, object]:
    if mutant not in ("none", "amplify-on-transfer", "accept-stale-gen", "accept-revoked-object"):
        raise ValueError(f"unsupported M2 mutant: {mutant}")
    if not (1 <= max_depth <= 12):
        raise ValueError(f"max_depth {max_depth} outside allowed 1..=12")
    max_gen = 3
    model_path = MODEL_FILES["M2"]
    model_sha = sha256_file(model_path)
    checker_sha = sha256_file(Path(__file__))
    check_upstream_names()
    exercised: set[str] = set()

    empty = SlotEntry(False, 0, 1, 0, 0, 0)
    init = M2State(
        obj_live=(False, False),
        obj_revoked=(False, False),
        slots=(empty, empty),
        issued=frozenset(),
        bad_access=False,
    )
    visited: set[M2State] = {init}
    queue: deque[tuple[M2State, list[str]]] = deque([(init, [])])
    transitions_checked = 0
    transfers = 0
    slot_reuses = 0
    tier1_releases = 0
    tier2_revocations = 0
    stale_probes_refused = 0
    revoked_probes_refused = 0

    while queue:
        cur, trace = queue.popleft()
        # Actively verify clean refusal of stale-generation & Tier-2 revoked handles at every state.
        for s, g, _o in cur.issued:
            cs = cur.slots[s]
            if cs.live and cs.gen > g:
                stale_probes_refused += 1
            elif cs.live and cs.gen == g and cur.obj_revoked[cs.obj]:
                revoked_probes_refused += 1
        if len(trace) >= max_depth:
            continue
        for action, nxt in m2_next_states(cur, max_gen, mutant):
            transitions_checked += 1
            rules = upstream_rules(action)
            exercised.update(rules)
            if action.startswith("Transfer("):
                transfers += 1
            elif action.startswith("ReleaseEntry("):
                tier1_releases += 1
            elif action.startswith("RevokeObject("):
                tier2_revocations += 1
            if "gen=2" in action or "gen=3" in action:
                slot_reuses += 1

            viol = m2_check_invariants(nxt, max_gen)
            if viol is not None:
                inv_name, detail = viol
                return {
                    "model": "M2",
                    "unit": "fos-eo8",
                    "evidence_class": "Simulated",
                    "status": "failed",
                    "mutant": mutant,
                    "model_sha256": model_sha,
                    "checker_sha256": checker_sha,
                    "bounds": {
                        "regions": [1, 2],
                        "slots": [0, 1],
                        "objects": [0, 1],
                        "max_gen": max_gen,
                        "max_depth": max_depth,
                    },
                    "non_claims": [
                        "Bounded model does not cover handle-table physical memory layout",
                        "Does not certify native hardware or Rust implementation",
                    ],
                    "states_explored": len(visited),
                    "transitions_checked": transitions_checked,
                    "transfers_explored": transfers,
                    "slot_reuses_explored": slot_reuses,
                    "tier1_releases_explored": tier1_releases,
                    "tier2_revocations_explored": tier2_revocations,
                    "stale_probes_refused": stale_probes_refused,
                    "revoked_probes_refused": revoked_probes_refused,
                    "violated_invariant": inv_name,
                    "first_bad_transition": action,
                    "upstream_rules": list(rules),
                    "detail": detail,
                    "minimized_trace": [*trace, action],
                }
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*trace, action]))

    non_vacuous = (
        len(visited) > 20
        and transfers > 0
        and slot_reuses > 0
        and tier1_releases > 0
        and tier2_revocations > 0
        and stale_probes_refused > 0
        and revoked_probes_refused > 0
    )
    return {
        "model": "M2",
        "unit": "fos-eo8",
        "evidence_class": "Simulated",
        "status": "passed" if non_vacuous else "failed",
        "mutant": mutant,
        "model_sha256": model_sha,
        "checker_sha256": checker_sha,
        "bounds": {
            "regions": [1, 2],
            "slots": [0, 1],
            "objects": [0, 1],
            "max_gen": max_gen,
            "max_depth": max_depth,
        },
        "non_claims": [
            "Bounded model does not cover handle-table physical memory layout",
            "Does not certify native hardware or Rust implementation",
        ],
        "states_explored": len(visited),
        "transitions_checked": transitions_checked,
        "transfers_explored": transfers,
        "slot_reuses_explored": slot_reuses,
        "tier1_releases_explored": tier1_releases,
        "tier2_revocations_explored": tier2_revocations,
        "stale_probes_refused": stale_probes_refused,
        "revoked_probes_refused": revoked_probes_refused,
        "upstream_rules_exercised": sorted(exercised),
        "violated_invariant": None if non_vacuous else "VacuousExploration",
        "first_bad_transition": None,
        "detail": "all bounded M2 invariants held" if non_vacuous else "vacuous state space",
        "minimized_trace": None,
    }


# ---------------------------------------------------------------------------
# 3. Axiomatic RC11 Weak-Memory Checker (`fos-lkr`)
# ---------------------------------------------------------------------------


def transitive_closure(nodes: set[str], edges: set[tuple[str, str]]) -> set[tuple[str, str]]:
    adj: dict[str, set[str]] = {n: set() for n in nodes}
    for u, v in edges:
        adj.setdefault(u, set()).add(v)
    closure: set[tuple[str, str]] = set()
    for start in nodes:
        seen: set[str] = set()
        stack = list(adj.get(start, ()))
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            closure.add((start, cur))
            stack.extend(adj.get(cur, ()))
    return closure


# This is a single frozen litmus dialect, not a C interpreter. Match the whole
# program after the optional leading documentation comment. Never search for a
# plausible instruction inside a different program or a comment.
PUBLICATION = re.compile(b" ".join(rb"""
    C MP_release_acquire_publication
    \{ payload = (?P<initial_payload>0); ready = (?P<initial_ready>0); \}
    P0\(atomic_int\* payload, atomic_int\* ready\) \{
        atomic_store_explicit\(payload, (?P<payload>42), memory_order_relaxed\);
        atomic_store_explicit\(ready, (?P<ready>1), memory_order_release\);
    \}
    P1\(atomic_int\* payload, atomic_int\* ready\) \{
        int r0 = atomic_load_explicit\(ready, memory_order_(?P<load>acquire|relaxed)\);
        int r1 = -1;
        if \(r0 == (?P=ready)\) \{
            r1 = atomic_load_explicit\(payload, memory_order_relaxed\);
        \}
    \}
    exists \(1:r0=(?P=ready) /\\ 1:r1=(?P=initial_payload)\)
""".split()))


class Publication(NamedTuple):
    source_sha256: str
    effective: bytes
    initial_payload: int
    initial_ready: int
    payload: int
    ready: int
    load: str


def publication(raw: bytes, ordering: str) -> Publication:
    if ordering not in ("release-acquire", "release-relaxed"):
        raise ValueError(f"unsupported ordering: {ordering}")
    if not raw or len(raw) > 65536:
        raise ValueError("missing or oversized publication fixture")
    program = re.sub(rb"\A(C MP_release_acquire_publication\s+)\(\*.*?\*\)", rb"\1", raw,
                     count=1, flags=re.DOTALL)
    source = b" ".join(program.split())
    match = PUBLICATION.fullmatch(source)
    if not match or match["load"] != b"acquire":
        raise ValueError("unsupported publication fixture or ordering")
    if ordering == "release-relaxed":
        start, end = match.span("load")
        source = source[:start] + b"relaxed" + source[end:]
        match = PUBLICATION.fullmatch(source)
        if not match:
            raise ValueError("invalid ready-load mutation")
    return Publication(hashlib.sha256(raw).hexdigest(), source,
                       int(match["initial_payload"]), int(match["initial_ready"]),
                       int(match["payload"]), int(match["ready"]), match["load"].decode("ascii"))


def read_publication(fixture: Path | None = None) -> bytes:
    with (fixture or MODEL_FILES["WM-MP"]).open("rb") as stream:
        return stream.read(65537)


def check_weak_memory(ordering: str = "release-acquire", *, fixture: Path | None = None) -> dict[str, object]:
    try:
        raw = read_publication(fixture)
    except OSError:
        return dict(model="WM-MP", unit="fos-lkr", status="did-not-run", error_code="MissingFixture")
    if len(raw) <= 65536 and not raw.strip():
        return dict(model="WM-MP", unit="fos-lkr", status="did-not-run", error_code="EmptyFixture")
    try:
        program = publication(raw, ordering)
    except ValueError:
        return dict(model="WM-MP", unit="fos-lkr", status="failed", error_code="UnsupportedPublication")
    reader_ready_order = program.load

    # Candidate executions over Message-Passing (MP):
    #   I_p: W(payload, 0), I_r: W(ready, 0)
    #   P0: W_p = W_rlx(payload, 42) --sb--> W_r = W_rel(ready, 1)
    #   P1: R_r = R_<ord>(ready) -> r0; if r0 == 1: R_p = R_rlx(payload) -> r1
    consistent: list[dict[str, object]] = []
    stale_witnesses: list[dict[str, object]] = []

    candidates = []
    for source, value in (("I_r", program.initial_ready), ("W_r", program.ready)):
        if value != program.ready:
            candidates.append((source, value, None, None))
        else:
            for writer, data in (("W_p", program.payload), ("I_p", program.initial_payload)):
                candidates.append((source, value, writer, data))

    for rf_ready, r0, rf_payload, r1 in candidates:
        nodes = {"I_p", "I_r", "W_p", "W_r", "R_r"}
        sb: set[tuple[str, str]] = {
            ("I_p", "W_p"),
            ("I_r", "W_r"),
            ("I_r", "R_r"),
            ("W_p", "W_r"),
        }
        co: set[tuple[str, str]] = {("I_p", "W_p"), ("I_r", "W_r")}
        rf: dict[str, str] = {"R_r": rf_ready}
        if rf_payload is not None:
            nodes.add("R_p")
            sb.add(("I_p", "R_p"))
            sb.add(("R_r", "R_p"))
            rf["R_p"] = rf_payload

        sw: set[tuple[str, str]] = set()
        if rf_ready == "W_r" and reader_ready_order == "acquire":
            sw.add(("W_r", "R_r"))

        hb = transitive_closure(nodes, sb | sw)

        # A read cannot see an older write if a newer one happens before
        # the read. With one non-initial store per location this suffices.
        fr = {(read, later) for read, source in rf.items()
              for earlier, later in co if earlier == source}
        coherent = (not any((n, n) in hb for n in nodes)
                    and not any((later, read) in hb for read, later in fr))

        if coherent:
            rec: dict[str, object] = {
                "r0_ready": r0,
                "r1_payload": r1,
                "rf": rf,
                "sw": sorted([list(e) for e in sw]),
                "co": sorted([list(e) for e in co]),
                "fr": sorted([list(e) for e in fr]),
                "schedule": [
                    "I_p: W(payload=0)",
                    "I_r: W(ready=0)",
                    "P0: W_rlx(payload=42)",
                    "P0: W_rel(ready=1)",
                    f"P1: R_{reader_ready_order}(ready)->{r0} [rf={rf_ready}]",
                    *(
                        [f"P1: R_rlx(payload)->{r1} [rf={rf_payload}]"]
                        if rf_payload is not None
                        else []
                    ),
                ],
            }
            consistent.append(rec)
            if r0 == program.ready and r1 == program.initial_payload:
                stale_witnesses.append(rec)

    passed = len(consistent) == 2 and len(stale_witnesses) == 0
    return {
        "model": "WM-MP",
        "unit": "fos-lkr",
        "evidence_class": "Simulated",
        "ordering": ordering,
        "reader_ready_order": reader_ready_order,
        "status": "passed" if passed else "failed",
        "model_sha256": program.source_sha256,
        "effective_sha256": hashlib.sha256(program.effective).hexdigest(),
        "first_mismatch_step": 6 if stale_witnesses else None,
        "bounds": {
            "threads": 2,
            "locations": ["payload", "ready"],
            "values": {"payload": [program.initial_payload, program.payload],
                       "ready": [program.initial_ready, program.ready]},
        },
        "non_claims": [
            "Abstract axiomatic RC11 model; native microarchitecture requires separate GenMC/herd7/HIL evidence",
        ],
        "candidates_explored": len(candidates),
        "consistent_executions": len(consistent),
        "stale_witness_count": len(stale_witnesses),
        "stale_witness": stale_witnesses[0] if stale_witnesses else None,
        "consistent_outcomes": [
            {"r0_ready": c["r0_ready"], "r1_payload": c["r1_payload"]} for c in consistent
        ],
    }


# ---------------------------------------------------------------------------
# 4. Proof-Lane Manifest Checker (`fos-wa8`)
# ---------------------------------------------------------------------------


def build_valid_g0_receipts(m1_res: dict[str, object], m2_res: dict[str, object]) -> list[dict[str, object]]:
    # Rehashing at packaging time would attribute stale observations to new files.
    return [
        {
            "id": result.get("model"),
            "owner": G0_SUBJECTS[mid][0],
            "due_gate": "G0",
            "tool": "TLA+",
            "engine": BOUNDED_ENGINE,
            "tool_digest": result.get("checker_sha256"),
            "input_path": MODEL_FILES[mid].relative_to(ROOT).as_posix(),
            "input_sha256": result.get("model_sha256"),
            "bounds": result.get("bounds"),
            "non_claims": result.get("non_claims"),
            "checked_states": result.get("states_explored"),
            "mutant": result.get("mutant"),
            "status": result.get("status"),
        }
        for mid, result in (("M1", m1_res), ("M2", m2_res))
    ]


def check_manifest(
    manifest_path: Path,
    receipts: list[dict[str, object]],
    root: Path = ROOT,
) -> dict[str, object]:
    if manifest_path.is_symlink():
        return dict(unit="fos-wa8", evidence_class="Static", status="failed",
                    error_code="SymlinkManifest", due_models_checked=[], manifest_sha256=None,
                    mismatch_count=1,
                    first_mismatch=dict(code="SymlinkManifest", model_id="*", expected="regular file", observed="symlink"),
                    mismatches=[dict(code="SymlinkManifest", model_id="*", expected="regular file", observed="symlink")])
    try:
        data = manifest_path.read_bytes()
    except OSError:
        return dict(unit="fos-wa8", evidence_class="Static", status="did-not-run",
                    error_code="ManifestUnavailable", due_models_checked=[], manifest_sha256=None)
    try:
        raw = tomllib.loads(data.decode())
    except ValueError:
        raw = {}
    models = raw.get("models")
    models_is_valid_list = isinstance(models, list) and all(isinstance(row, dict) for row in models)
    due_g0 = (
        [row for row in models if isinstance(row, dict) and row.get("due_gate") == "G0"]
        if isinstance(models, list)
        else []
    )
    due_ids = set(G0_SUBJECTS)

    by_id: dict[str, dict[str, object]] = {}
    mismatches: list[dict[str, object]] = []

    if type(raw.get("schema")) is not int or raw["schema"] != 1:
        mismatches.append(dict(code="InvalidSchema", model_id="*", expected=1, observed="invalid"))
    if not models_is_valid_list:
        mismatches.append(dict(code="ManifestInventory", model_id="*", expected="list of model tables", observed="malformed"))
    ids = [row.get("id") for row in due_g0 if isinstance(row, dict) and isinstance(row.get("id"), str)]
    if len(due_g0) != len(due_ids) or sorted(ids) != sorted(due_ids):
        mismatches.append(dict(code="ManifestInventory" if due_g0 else "EmptyManifest", model_id="*",
                               expected=sorted(due_ids), observed=ids))
    for row in due_g0:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or row["id"] not in due_ids:
            continue
        mid = row["id"]
        owner, invariants = G0_SUBJECTS[mid]
        required = dict(owner=owner, task=owner, tool="TLA+", receipt_status="pending",
                        due_gate="G0", receipt_gate="G0")
        refs = row.get("invariants")
        if (any(row.get(key) != value for key, value in required.items())
                or not isinstance(refs, list) or not all(isinstance(ref, str) for ref in refs)
                or sorted(refs) != invariants):
            mismatches.append(dict(code="ManifestBinding", model_id=mid,
                                   expected="pending G0 subject with required links", observed="mismatch"))

    for rec in receipts:
        if not isinstance(rec, dict):
            mismatches.append(
                {
                    "code": "MalformedReceipt",
                    "model_id": "*",
                    "expected": "receipt object",
                    "observed": type(rec).__name__,
                }
            )
            continue
        rid = str(rec.get("id", ""))
        if rid not in due_ids:
            mismatches.append(
                {
                    "code": "UnexpectedSubject",
                    "model_id": rid,
                    "expected": f"one of {sorted(due_ids)}",
                    "observed": rid,
                }
            )
            continue
        if rid in by_id:
            mismatches.append(
                {
                    "code": "DuplicateReceipt",
                    "model_id": rid,
                    "expected": "unique receipt per model",
                    "observed": f"duplicate receipt for {rid}",
                }
            )
        else:
            by_id[rid] = rec

    checker_digest = sha256_file(Path(__file__))
    for mid, (owner, _) in G0_SUBJECTS.items():
        rec = by_id.get(mid)
        if rec is None:
            mismatches.append(
                {
                    "code": "MissingSubject",
                    "model_id": mid,
                    "expected": f"receipt for due G0 model {mid}",
                    "observed": "missing",
                }
            )
            continue
        if rec.get("owner") != owner:
            mismatches.append(
                {
                    "code": "OwnerMismatch",
                    "model_id": mid,
                    "expected": owner,
                    "observed": rec.get("owner"),
                }
            )
            continue
        if rec.get("due_gate") != "G0":
            mismatches.append(
                {
                    "code": "GateMismatch",
                    "model_id": mid,
                    "expected": "G0",
                    "observed": rec.get("due_gate"),
                }
            )
            continue
        if (rec.get("tool") != "TLA+" or rec.get("engine") != BOUNDED_ENGINE
                or rec.get("tool_digest") != checker_digest):
            mismatches.append(
                {
                    "code": "StaleToolDigest",
                    "model_id": mid,
                    "expected": checker_digest,
                    "observed": f"{rec.get('tool')}:{rec.get('tool_digest')}",
                }
            )
            continue
        raw_input_rel = rec.get("input_path")
        if not isinstance(raw_input_rel, str) or not raw_input_rel or Path(raw_input_rel).is_absolute():
            mismatches.append(
                {
                    "code": "WrongModelInputPath",
                    "model_id": mid,
                    "expected": MODEL_FILES[mid].relative_to(ROOT).as_posix() if mid in MODEL_FILES else "relative path",
                    "observed": repr(raw_input_rel),
                }
            )
            continue
        input_rel = raw_input_rel
        resolved_root = root.resolve()
        rel_path = Path(input_rel)
        input_file = (resolved_root / rel_path).resolve()
        if (
            ".." in rel_path.parts
            or _has_symlink_component(resolved_root, rel_path)
            or not input_file.is_relative_to(resolved_root)
            or not input_file.is_file()
        ):
            mismatches.append(
                {
                    "code": "MissingInputFile",
                    "model_id": mid,
                    "expected": input_rel,
                    "observed": "not found, symlinked, or outside root",
                }
            )
            continue
        expected_model_file = MODEL_FILES.get(mid)
        if expected_model_file is not None and input_file != (resolved_root / expected_model_file.relative_to(ROOT)).resolve():
            mismatches.append(
                {
                    "code": "WrongModelInputPath",
                    "model_id": mid,
                    "expected": expected_model_file.relative_to(ROOT).as_posix(),
                    "observed": input_rel,
                }
            )
            continue
        actual_sha = sha256_file(input_file)
        if rec.get("input_sha256") != actual_sha:
            mismatches.append(
                {
                    "code": "StaleInputDigest",
                    "model_id": mid,
                    "expected": actual_sha,
                    "observed": rec.get("input_sha256"),
                }
            )
            continue
        if not rec.get("bounds") or not rec.get("non_claims"):
            mismatches.append(
                {
                    "code": "MissingScopeOrNonClaims",
                    "model_id": mid,
                    "expected": "non-empty bounds and non_claims",
                    "observed": "missing",
                }
            )
            continue
        states = rec.get("checked_states", 0)
        if rec.get("status") != "passed" or type(states) is not int or states <= 0:
            mismatches.append(
                {
                    "code": "PendingOrVacuousReceipt",
                    "model_id": mid,
                    "expected": "status=passed with checked_states>0",
                    "observed": f"status={rec.get('status')}, checked_states={states}",
                }
            )
            continue
        replay = check_m1() if mid == "M1" else check_m2()
        try:
            bounds_match = (
                json.dumps(rec["bounds"], sort_keys=True, allow_nan=False)
                == json.dumps(replay["bounds"], sort_keys=True, allow_nan=False)
            )
        except (TypeError, ValueError):
            bounds_match = False
        if (replay["status"] != "passed" or rec.get("mutant") != "none"
                or states != replay["states_explored"] or rec["non_claims"] != replay["non_claims"]
                or not bounds_match):
            mismatches.append(dict(code="ReplayMismatch", model_id=mid,
                                   expected="clean bounded replay with exact scope and count", observed="mismatch"))

    return {
        "unit": "fos-wa8",
        "evidence_class": "Static",
        "status": "passed" if not mismatches else "failed",
        "manifest_sha256": hashlib.sha256(data).hexdigest(),
        "due_models_checked": sorted(ids),
        "mismatch_count": len(mismatches),
        "first_mismatch": mismatches[0] if mismatches else None,
        "mismatches": mismatches,
    }


# Full 22/22 proof-lane manifest catalog (M1-M22, plan §29.7 & registries/proof_manifest.toml).
FULL_MANIFEST_SUBJECTS: dict[str, tuple[str, str, str, str, str | None, list[str], tuple[str, ...]]] = {
    "M1": ("NUC.02", "G0", "TLA+", "models/M1_regions.tla", "models/M1_regions.cfg", ["FOS-INV-04", "FOS-INV-06", "FOS-INV-07"], ()),
    "M2": ("NUC.01", "G0", "TLA+", "models/M2_handles.tla", "models/M2_handles.cfg", ["FOS-INV-02", "FOS-INV-03"], ()),
    "M3": ("NUC.07", "G1", "TLA+", "models/M3_rings.tla", "models/M3_rings.cfg", ["FOS-INV-28"], ()),
    "M4": ("NUC.09", "G1", "TLA+", "models/M4_pager.tla", "models/M4_pager.cfg", ["FOS-INV-16", "FOS-INV-31"], ()),
    "M5": ("SEC.03", "G1", "TLA+", "models/M5_effects.tla", "models/M5_effects.cfg", ["FOS-INV-13", "FOS-INV-29"], ()),
    "M6": ("STA.08", "G3", "TLA+", "models/M6_updates.tla", "models/M6_updates.cfg", ["FOS-INV-26"], ()),
    "M7": ("SEC.04", "G1", "Lean", "models/M7_labels.lean", None, ["FOS-INV-12"], ()),
    "M8": ("STO.14", "G2", "TLA+", "models/M8_path_leases.tla", "models/M8_path_leases.cfg", ["FOS-INV-18"], ()),
    "M9": ("STA.06", "G2", "TLA+", "models/M9_subscriptions.tla", "models/M9_subscriptions.cfg", ["FOS-INV-40", "FOS-INV-43"], ("LivenessConverges",)),
    "M10": ("AGT.18", "G3", "TLA+", "models/M10_missions.tla", "models/M10_missions.cfg", ["FOS-INV-44"], ()),
    "M11": ("SEC.15", "G4", "TLA+", "models/M11_noninterference.tla", "models/M11_noninterference.cfg", ["FOS-INV-45"], ()),
    "M12": ("RUN.12", "G4", "TLA+", "models/M12_shared_work.tla", "models/M12_shared_work.cfg", ["FOS-INV-46"], ()),
    "M13": ("NET.14", "G5", "TLA+", "models/M13_portable_authority.tla", "models/M13_portable_authority.cfg", ["FOS-INV-47"], ("LivenessMajorityRecovery",)),
    "M14": ("RUN.13", "G3", "TLA+", "models/M14_pool_admission.tla", "models/M14_pool_admission.cfg", ["FOS-INV-51"], ("LivenessPoolProgress",)),
    "M15": ("AGT.10", "G3", "TLA+", "models/M15_decision_memory.tla", "models/M15_decision_memory.cfg", ["FOS-INV-53", "FOS-INV-54"], ()),
    "M16": ("NUC.24", "G2", "TLA+", "models/M16_term_custody.tla", "models/M16_term_custody.cfg", ["FOS-INV-55", "FOS-INV-56"], ()),
    "M17": ("NUC.05", "G1", "TLA+", "models/M17_vm_codevault.tla", "models/M17_vm_codevault.cfg", ["FOS-INV-11", "FOS-INV-27"], ()),
    "M18": ("SEC.04", "G1", "TLA+", "models/M18_dynamic_labels.tla", "models/M18_dynamic_labels.cfg", ["FOS-INV-12"], ()),
    "M19": ("NUC.19", "G1", "TLA+", "models/M19_dma_irq.tla", "models/M19_dma_irq.cfg", ["FOS-INV-24"], ()),
    "M20": ("STO.04", "G1", "TLA+", "models/M20_fs_publish.tla", "models/M20_fs_publish.cfg", ["FOS-INV-50"], ()),
    "M21": ("AGT.05", "G2", "TLA+", "models/M21_session_undo.tla", "models/M21_session_undo.cfg", ["FOS-INV-13", "FOS-INV-29"], ()),
    "M22": ("LAB.14", "G1", "TLA+", "models/M22_contract_comp.tla", "models/M22_contract_comp.cfg", ["FOS-INV-57"], ()),
}

_CFG_KEYWORDS_FULL = frozenset(
    {
        "SPECIFICATION", "INIT", "NEXT", "CONSTANTS", "CONSTANT",
        "INVARIANTS", "INVARIANT", "PROPERTIES", "PROPERTY",
        "SYMMETRY", "CONSTRAINT", "CONSTRAINTS", "ACTION_CONSTRAINT",
        "ACTION_CONSTRAINTS", "CHECK_DEADLOCK", "VIEW", "ALIAS", "POSTCONDITION",
    }
)


def _parse_cfg_tokens(cfg_text: str) -> dict[str, set[str]]:
    cleaned = _strip_tla_comments(cfg_text)
    invs: set[str] = set()
    props: set[str] = set()
    specs: set[str] = set()
    section: str | None = None
    for tok in cleaned.split():
        if tok in _CFG_KEYWORDS_FULL:
            section = tok
            continue
        if section in ("INVARIANTS", "INVARIANT"):
            invs.add(tok)
        elif section in ("PROPERTIES", "PROPERTY"):
            props.add(tok)
        elif section in ("SPECIFICATION", "INIT", "NEXT"):
            specs.add(tok)
    return {"invariants": invs, "properties": props, "specs": specs}


def check_full_manifest(manifest_path: Path = PROOF_MANIFEST_PATH, root: Path = ROOT) -> dict[str, object]:
    """Verify all 22/22 proof_manifest.toml entries (G0-G5) and their on-disk model/cfg files."""
    if manifest_path.is_symlink():
        return {
            "unit": "fos-lab10-manifest-22",
            "evidence_class": "Static",
            "status": "failed",
            "error_code": "SymlinkManifest",
            "models_checked": [],
            "model_count": 0,
            "manifest_sha256": None,
            "mismatch_count": 1,
            "first_mismatch": {"code": "SymlinkManifest", "model_id": "*", "expected": "regular file", "observed": "symlink"},
            "mismatches": [{"code": "SymlinkManifest", "model_id": "*", "expected": "regular file", "observed": "symlink"}],
        }
    try:
        data = manifest_path.read_bytes()
    except OSError:
        return {
            "unit": "fos-lab10-manifest-22",
            "evidence_class": "Static",
            "status": "did-not-run",
            "error_code": "ManifestUnavailable",
            "models_checked": [],
            "manifest_sha256": None,
        }
    try:
        raw = tomllib.loads(data.decode("utf-8"))
    except ValueError:
        raw = {}

    mismatches: list[dict[str, object]] = []
    if type(raw.get("schema")) is not int or raw["schema"] != 1:
        mismatches.append({"code": "InvalidSchema", "model_id": "*", "expected": 1, "observed": "invalid"})

    models = raw.get("models")
    if not isinstance(models, list) or not all(isinstance(r, dict) for r in models):
        mismatches.append(
            {
                "code": "ManifestInventory",
                "model_id": "*",
                "expected": "list of model tables",
                "observed": "malformed",
            }
        )
    rows = [r for r in models if isinstance(r, dict)] if isinstance(models, list) else []
    ids = [str(r.get("id", "")) for r in rows]
    expected_ids = sorted(FULL_MANIFEST_SUBJECTS)
    if len(rows) != len(expected_ids) or sorted(ids) != expected_ids:
        mismatches.append(
            {
                "code": "ManifestInventory",
                "model_id": "*",
                "expected": expected_ids,
                "observed": sorted(ids),
            }
        )

    by_id = {str(r.get("id", "")): r for r in rows if isinstance(r.get("id"), str)}
    resolved_root = root.resolve()
    digests: dict[str, dict[str, str | None]] = {}

    for mid, (task, gate, tool, rel_src, rel_cfg, invs, req_props) in FULL_MANIFEST_SUBJECTS.items():
        row = by_id.get(mid)
        if row is None:
            mismatches.append({"code": "MissingSubject", "model_id": mid, "expected": task, "observed": "missing"})
            continue
        refs = row.get("invariants")
        if (
            row.get("task") != task
            or row.get("owner") != task
            or row.get("due_gate") != gate
            or row.get("receipt_gate") != gate
            or row.get("tool") != tool
            or row.get("receipt_status") != "pending"
            or not isinstance(refs, list)
            or not all(isinstance(x, str) for x in refs)
            or sorted(refs) != sorted(invs)
        ):
            mismatches.append(
                {
                    "code": "ManifestBinding",
                    "model_id": mid,
                    "expected": f"{task}/{gate}/{tool}",
                    "observed": f"{row.get('task')}/{row.get('due_gate')}/{row.get('tool')}",
                }
            )

        src_rel = Path(rel_src)
        src_file = (resolved_root / src_rel).resolve()
        if (
            _has_symlink_component(resolved_root, src_rel)
            or not src_file.is_relative_to(resolved_root)
            or not src_file.is_file()
            or src_file.stat().st_size == 0
        ):
            mismatches.append({"code": "MissingModelFile", "model_id": mid, "expected": rel_src, "observed": "missing_or_symlink"})
            continue
        src_sha = sha256_file(src_file)
        cfg_sha: str | None = None
        if rel_cfg is not None:
            cfg_rel = Path(rel_cfg)
            cfg_file = (resolved_root / cfg_rel).resolve()
            if (
                _has_symlink_component(resolved_root, cfg_rel)
                or not cfg_file.is_relative_to(resolved_root)
                or not cfg_file.is_file()
                or cfg_file.stat().st_size == 0
            ):
                mismatches.append({"code": "MissingCfgFile", "model_id": mid, "expected": rel_cfg, "observed": "missing_or_symlink"})
                continue
            cfg_sha = sha256_file(cfg_file)
            tokens = _parse_cfg_tokens(cfg_file.read_text(encoding="utf-8"))
            if not tokens["specs"] or "TypeOK" not in tokens["invariants"] or len(tokens["invariants"]) < 2:
                mismatches.append(
                    {
                        "code": "InvalidCfgDirectives",
                        "model_id": mid,
                        "expected": "SPECIFICATION + TypeOK + semantic invariants",
                        "observed": sorted(tokens["invariants"]),
                    }
                )
            missing_props = [p for p in req_props if p not in tokens["properties"]]
            if missing_props:
                mismatches.append(
                    {
                        "code": "MissingTemporalProperty",
                        "model_id": mid,
                        "expected": list(req_props),
                        "observed": sorted(tokens["properties"]),
                    }
                )
        digests[mid] = {"source_sha256": src_sha, "cfg_sha256": cfg_sha}

    return {
        "unit": "fos-lab10-manifest-22",
        "evidence_class": "Static",
        "status": "passed" if not mismatches else "failed",
        "manifest_sha256": hashlib.sha256(data).hexdigest(),
        "models_checked": sorted(digests),
        "model_count": len(digests),
        "digests": digests,
        "mismatch_count": len(mismatches),
        "first_mismatch": mismatches[0] if mismatches else None,
        "mismatches": mismatches,
    }


# ---------------------------------------------------------------------------
# 5. Independent Trace Refinement Mapper `fos-refine` (`fos-czq`)
# ---------------------------------------------------------------------------


def canonical_valid_history() -> list[dict[str, object]]:
    """Independent concrete M1+M2 history matching the 12-unit hand-worked trace."""
    return [
        {"step": 1, "kind": "CarveChild", "parent": 0, "child": 1, "cost": 5},
        {"step": 2, "kind": "Stutter", "note": "scheduler_yield"},
        {"step": 3, "kind": "ReserveObligation", "region": 1, "ticket": 0, "cost": 1},
        {"step": 4, "kind": "CreateHandle", "region": 1, "slot": 0, "gen": 1, "obj": 0, "rights": RIGHTS_ALL},
        {
            "step": 5,
            "kind": "DuplicateHandle",
            "src_slot": 0,
            "dst_slot": 1,
            "gen": 1,
            "rights": RIGHT_READ | RIGHT_TRANSFER,
        },
        {
            "step": 6,
            "kind": "TransferHandle",
            "src_slot": 1,
            "dst_slot": 2,
            "target_region": 2,
            "gen": 1,
            "rights": RIGHT_READ | RIGHT_TRANSFER,
        },
        {"step": 7, "kind": "ReleaseHandle", "slot": 2, "gen": 1},
        {"step": 8, "kind": "CreateHandle", "region": 2, "slot": 2, "gen": 2, "obj": 1, "rights": RIGHTS_ALL},
        {"step": 9, "kind": "RejectStaleAccess", "slot": 2, "attempted_gen": 1, "live_gen": 2},
        {"step": 10, "kind": "RequestCancel", "region": 1},
        {"step": 11, "kind": "EnterDrain", "region": 1},
        {"step": 12, "kind": "AbortObligation", "ticket": 0},
        {"step": 13, "kind": "EnterFinalize", "region": 1},
        {"step": 14, "kind": "CloseRegion", "region": 1},
    ]


REQUIRED_REFINEMENT_KINDS = frozenset(
    {
        "CarveChild",
        "ReserveObligation",
        "CloseRegion",
        "CreateHandle",
        "DuplicateHandle",
        "TransferHandle",
    }
)


def check_refinement(history: list[dict[str, object]], max_consecutive_stutters: int = 2) -> dict[str, object]:
    if not history:
        return {
            "unit": "fos-czq",
            "evidence_class": "Simulated",
            "status": "failed",
            "error_code": "EmptyOrIncompleteHistory",
            "first_mismatch_step": 0,
            "detail": "empty history cannot discharge refinement (vacuity rejected)",
            "covered_kinds": [],
            "missing_required_kinds": sorted(REQUIRED_REFINEMENT_KINDS),
        }

    # Abstract M1 + M2 state maintained independently by fos-refine.
    r1_phase = "Unallocated"
    tickets: dict[int, str] = {}
    slots: dict[int, tuple[bool, int, int, int]] = {}  # slot -> (live, gen, owner, rights)
    seen_kinds: set[str] = set()
    consecutive_stutters = 0
    prev_step = 0

    def fail(step: int, code: str, detail: str) -> dict[str, object]:
        return {
            "unit": "fos-czq",
            "evidence_class": "Simulated",
            "status": "failed",
            "error_code": code,
            "first_mismatch_step": step,
            "detail": detail,
            "covered_kinds": sorted(seen_kinds),
            "missing_required_kinds": sorted(REQUIRED_REFINEMENT_KINDS - seen_kinds),
        }

    def req_int(ev: dict[str, object], key: str) -> int:
        if key not in ev or type(ev[key]) is not int:
            raise ValueError(f"missing or non-int field `{key}`")
        return int(ev[key])

    for idx, ev in enumerate(history, start=1):
        if not isinstance(ev, dict):
            return fail(idx, "MalformedHistoryEvent", "history entry is not a dict")
        raw_step = ev.get("step", idx)
        if type(raw_step) is not int or raw_step <= prev_step:
            return fail(
                idx,
                "NonMonotoneStep",
                f"step {raw_step!r} is not strictly greater than previous step {prev_step}",
            )
        step = raw_step
        prev_step = step
        kind = str(ev.get("kind", ""))
        if kind == "Stutter":
            consecutive_stutters += 1
            if consecutive_stutters > max_consecutive_stutters:
                return fail(step, "StutterBoundExceeded", f"exceeded {max_consecutive_stutters} consecutive stutters")
            continue
        consecutive_stutters = 0
        seen_kinds.add(kind)

        try:
            if kind == "CarveChild":
                if r1_phase != "Unallocated":
                    return fail(step, "InvalidPhase", f"CarveChild from phase {r1_phase}")
                r1_phase = "Open"
            elif kind == "ReserveObligation":
                if r1_phase != "Open":
                    return fail(step, "InvalidPhase", f"ReserveObligation from phase {r1_phase}")
                tid = req_int(ev, "ticket")
                if tid in tickets:
                    return fail(step, "DuplicateReservation", f"ticket {tid} already allocated")
                tickets[tid] = "Reserved"
            elif kind in ("CommitObligation", "AbortObligation"):
                if kind == "CommitObligation" and r1_phase not in ("Open", "CancelRequested", "Draining"):
                    return fail(step, "InvalidPhase", f"CommitObligation from phase {r1_phase}")
                if kind == "AbortObligation" and r1_phase not in ("Open", "CancelRequested", "Draining", "Finalizing"):
                    return fail(step, "InvalidPhase", f"AbortObligation from phase {r1_phase}")
                tid = req_int(ev, "ticket")
                cur = tickets.get(tid)
                if cur != "Reserved":
                    return fail(step, "DuplicateCommit", f"{kind} on ticket {tid} in state {cur}")
                tickets[tid] = "Committed" if kind == "CommitObligation" else "Aborted"
            elif kind == "RequestCancel":
                if r1_phase != "Open":
                    return fail(step, "InvalidPhase", f"RequestCancel from {r1_phase}")
                r1_phase = "CancelRequested"
            elif kind == "EnterDrain":
                if r1_phase != "CancelRequested":
                    return fail(step, "InvalidPhase", f"EnterDrain from {r1_phase}")
                r1_phase = "Draining"
            elif kind == "EnterFinalize":
                if r1_phase != "Draining":
                    return fail(step, "InvalidPhase", f"EnterFinalize from {r1_phase}")
                r1_phase = "Finalizing"
            elif kind == "CloseRegion":
                if r1_phase != "Finalizing":
                    return fail(step, "PrematureClose", f"CloseRegion from {r1_phase} (expected Finalizing)")
                unresolved = [t for t, st in tickets.items() if st == "Reserved"]
                if unresolved:
                    return fail(step, "PrematureClose", f"CloseRegion with unresolved tickets {unresolved}")
                r1_phase = "Closed"
                # Closing region 1 retires all handle entries owned by region 1 (M1+M2 coupling).
                for s_id, (s_live, s_gen, s_owner, _s_rights) in list(slots.items()):
                    if s_live and s_owner == 1:
                        slots[s_id] = (False, s_gen, s_owner, 0)
            elif kind == "CreateHandle":
                owner = req_int(ev, "region")
                slot = req_int(ev, "slot")
                gen = req_int(ev, "gen")
                rights = req_int(ev, "rights")
                if gen <= 0:
                    return fail(step, "ReorderedGeneration", f"slot {slot} create gen {gen} must be positive")
                if rights < 0 or (rights & ~RIGHTS_ALL) != 0:
                    return fail(step, "RightsAmplification", f"create rights {rights:#x} outside RIGHTS_ALL")
                if owner == 1 and r1_phase != "Open":
                    return fail(step, "InvalidPhase", f"CreateHandle in region 1 while {r1_phase}")
                prev = slots.get(slot)
                if prev is not None and (prev[0] or gen <= prev[1]):
                    return fail(step, "ReorderedGeneration", f"slot {slot} create gen {gen} violates previous {prev}")
                slots[slot] = (True, gen, owner, rights)
            elif kind == "DuplicateHandle":
                src = req_int(ev, "src_slot")
                dst = req_int(ev, "dst_slot")
                gen = req_int(ev, "gen")
                rights = req_int(ev, "rights")
                if gen <= 0:
                    return fail(step, "ReorderedGeneration", f"duplicate dst slot {dst} gen {gen} must be positive")
                if rights < 0 or (rights & ~RIGHTS_ALL) != 0:
                    return fail(step, "RightsAmplification", f"duplicate rights {rights:#x} outside RIGHTS_ALL")
                sp = slots.get(src)
                if sp is None or not sp[0] or (sp[3] & RIGHT_DUPLICATE) == 0:
                    return fail(step, "InvalidSourceHandle", f"cannot duplicate slot {src}")
                if (rights & ~sp[3]) != 0:
                    return fail(step, "RightsAmplification", f"duplicate rights {rights:#x} exceed source {sp[3]:#x}")
                dp = slots.get(dst)
                if dp is not None and (dp[0] or gen <= dp[1]):
                    return fail(step, "ReorderedGeneration", f"duplicate dst slot {dst} gen {gen} violates {dp}")
                slots[dst] = (True, gen, sp[2], rights)
            elif kind == "TransferHandle":
                src = req_int(ev, "src_slot")
                dst = req_int(ev, "dst_slot")
                target = req_int(ev, "target_region")
                gen = req_int(ev, "gen")
                rights = req_int(ev, "rights")
                if gen <= 0:
                    return fail(step, "ReorderedGeneration", f"transfer dst slot {dst} gen {gen} must be positive")
                if rights < 0 or (rights & ~RIGHTS_ALL) != 0:
                    return fail(step, "RightsAmplification", f"transfer rights {rights:#x} outside RIGHTS_ALL")
                if target == 1 and r1_phase != "Open":
                    return fail(step, "InvalidPhase", f"TransferHandle into region 1 while {r1_phase}")
                sp = slots.get(src)
                if sp is None or not sp[0] or (sp[3] & RIGHT_TRANSFER) == 0:
                    return fail(step, "InvalidSourceHandle", f"cannot transfer slot {src}")
                if (rights & ~sp[3]) != 0:
                    return fail(step, "RightsAmplification", f"transfer rights {rights:#x} exceed source {sp[3]:#x}")
                dp = slots.get(dst)
                if dp is not None and (dp[0] or gen <= dp[1]):
                    return fail(step, "ReorderedGeneration", f"transfer dst slot {dst} gen {gen} violates {dp}")
                slots[src] = (False, sp[1], sp[2], 0)
                slots[dst] = (True, gen, target, rights)
            elif kind == "ReleaseHandle":
                slot = req_int(ev, "slot")
                gen = req_int(ev, "gen")
                sp = slots.get(slot)
                if sp is None or not sp[0] or sp[1] != gen:
                    return fail(step, "ReorderedGeneration", f"release slot {slot} gen {gen} mismatches {sp}")
                slots[slot] = (False, sp[1], sp[2], 0)
            elif kind == "RejectStaleAccess":
                slot = req_int(ev, "slot")
                attempted_gen = req_int(ev, "attempted_gen")
                if attempted_gen <= 0:
                    return fail(step, "ReorderedGeneration", f"attempted_gen {attempted_gen} must be positive")
                sp = slots.get(slot)
                if sp is None or (sp[0] and sp[1] <= attempted_gen):
                    return fail(step, "ReorderedGeneration", f"expected stale/retired handle on slot {slot}")
                if "live_gen" in ev and req_int(ev, "live_gen") != sp[1]:
                    return fail(step, "ReorderedGeneration", f"live_gen {ev.get('live_gen')} mismatches slot {slot} gen {sp[1]}")
            elif kind == "AcceptStaleAccess":
                return fail(step, "ReorderedGeneration", "concrete trace accepted a stale handle generation")
            else:
                return fail(step, "UnknownHistoryEvent", f"unmapped concrete event kind `{kind}`")
        except ValueError as exc:
            return fail(step, "MalformedHistoryEvent", str(exc))

    missing = sorted(REQUIRED_REFINEMENT_KINDS - seen_kinds)
    if missing:
        return {
            "unit": "fos-czq",
            "evidence_class": "Simulated",
            "status": "failed",
            "error_code": "EmptyOrIncompleteHistory",
            "first_mismatch_step": len(history),
            "detail": f"history omitted required event kinds: {missing}",
            "covered_kinds": sorted(seen_kinds),
            "missing_required_kinds": missing,
        }

    return {
        "unit": "fos-czq",
        "evidence_class": "Simulated",
        "status": "passed",
        "error_code": None,
        "first_mismatch_step": None,
        "steps_mapped": len(history),
        "covered_kinds": sorted(seen_kinds),
        "missing_required_kinds": [],
        "terminal_region_phase": r1_phase,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.10 G0 readiness checker (fos-zqz0o).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_m1 = sub.add_parser("m1-check")
    p_m1.add_argument(
        "--mutant",
        choices=("none", "premature-close", "duplicate-settle", "close-with-guest"),
        default="none",
    )
    p_m1.add_argument("--max-depth", type=int, default=8)

    p_m2 = sub.add_parser("m2-check")
    p_m2.add_argument(
        "--mutant",
        choices=("none", "amplify-on-transfer", "accept-stale-gen", "accept-revoked-object"),
        default="none",
    )
    p_m2.add_argument("--max-depth", type=int, default=7)

    p_wm = sub.add_parser("weak-memory-check")
    p_wm.add_argument("--ordering", choices=("release-acquire", "release-relaxed"), default="release-acquire")

    p_man = sub.add_parser("manifest-check")
    p_man.add_argument(
        "--mutate",
        choices=(
            "none",
            "drop-m1",
            "wrong-gate",
            "wrong-owner",
            "stale-input",
            "stale-tool",
            "wrong-input-path",
            "unexpected-subject",
            "stale-producer",
            "swap-models",
            "reduced-depth",
            "false-count",
        ),
        default="none",
    )

    p_ref = sub.add_parser("refine-check")
    p_ref.add_argument(
        "--case",
        choices=("valid", "empty", "drop-required", "premature-close", "duplicate-commit", "stale-accept"),
        default="valid",
    )

    sub.add_parser("manifest-all-check", help="Verify all 22/22 proof_manifest.toml entries and on-disk model/cfg files")

    args = parser.parse_args(argv)
    ext = probe_external_tools()

    if args.cmd == "m1-check":
        if not (1 <= args.max_depth <= 12):
            print(json.dumps({"status": "unavailable", "error": "max-depth must be in 1..=12"}))
            return 2
        res = check_m1(args.mutant, args.max_depth)
    elif args.cmd == "m2-check":
        if not (1 <= args.max_depth <= 12):
            print(json.dumps({"status": "unavailable", "error": "max-depth must be in 1..=12"}))
            return 2
        res = check_m2(args.mutant, args.max_depth)
    elif args.cmd == "weak-memory-check":
        res = check_weak_memory(args.ordering)
    elif args.cmd == "manifest-check":
        m1 = check_m1("none")
        m2 = check_m2("none")
        receipts = build_valid_g0_receipts(m1, m2)
        if args.mutate == "drop-m1":
            receipts = [r for r in receipts if r["id"] != "M1"]
        elif args.mutate == "wrong-gate":
            receipts[0]["due_gate"] = "G1"
        elif args.mutate == "wrong-owner":
            receipts[1]["owner"] = "NUC.99"
        elif args.mutate == "stale-input":
            receipts[0]["input_sha256"] = "0" * 64
        elif args.mutate == "stale-tool":
            receipts[1]["tool_digest"] = "tla-drifted-version"
        elif args.mutate == "wrong-input-path":
            # Confused-subject substitution: point M1 at M2's real file with M2's valid hash!
            receipts[0]["input_path"] = "models/M2_handles.tla"
            receipts[0]["input_sha256"] = sha256_file(MODEL_FILES["M2"])
        elif args.mutate == "unexpected-subject":
            receipts.append({**receipts[0], "id": "M99"})
        elif args.mutate == "stale-producer":
            receipts = build_valid_g0_receipts(dict(m1, model_sha256="0" * 64), m2)
        elif args.mutate == "swap-models":
            receipts = build_valid_g0_receipts(m2, m1)
        elif args.mutate == "reduced-depth":
            receipts[0]["bounds"] = dict(m1["bounds"], max_depth=1)
        elif args.mutate == "false-count":
            receipts[1]["checked_states"] = 1
        res = check_manifest(PROOF_MANIFEST_PATH, receipts)
    elif args.cmd == "manifest-all-check":
        res = check_full_manifest(PROOF_MANIFEST_PATH, ROOT)
    elif args.cmd == "refine-check":
        hist = canonical_valid_history()
        if args.case == "empty":
            hist = []
        elif args.case == "drop-required":
            # Keep every remaining step transition-valid while omitting TransferHandle
            # so ONLY the explicit coverage gate catches the incomplete run.
            hist = [e for e in hist if int(e["step"]) not in (6, 7, 8, 9)]
        elif args.case == "premature-close":
            hist = [e for e in hist if e["kind"] != "AbortObligation"]
        elif args.case == "duplicate-commit":
            hist = [*hist[:12], {"step": 13, "kind": "CommitObligation", "ticket": 0}, *hist[12:]]
        elif args.case == "stale-accept":
            hist = [
                ({"step": 9, "kind": "AcceptStaleAccess", "slot": 2, "attempted_gen": 1} if e["step"] == 9 else e)
                for e in hist
            ]
        res = check_refinement(hist)
    else:
        return 2

    res["external_tools"] = ext
    print(json.dumps(res, indent=2, sort_keys=True))
    return {"passed": 0, "did-not-run": 2}.get(res.get("status"), 1)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError:
        print(json.dumps(dict(status="did-not-run", error_code="InputUnavailable")))
        sys.exit(2)
