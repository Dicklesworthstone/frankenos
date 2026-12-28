#!/usr/bin/env python3
"""NUC.12 G1 (`fos-u5o0i` / `fos-1m35`) integrated E2E harness for evidence rings,
ordinary/teardown/supervision reserves, per-zone audit budget & fair share (`fos-3c5l`),
telemetry overflow gaps, sticky `audit-degraded` (`FOS-INV-33`), and scoped `INSPECT`
subtree enumeration with cut revalidation (`fos-14yn`).

Prerequisites: Python 3.11+ and the `fos-nucleus-region` binary, built by
`cargo build --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml` (on rch); the
region crate's `tests/nuc02_e2e.rs` builds it and runs this script.

Invocation:
  python3 -IB scripts/test_nuc12_e2e.py --bin <path-to-fos-nucleus-region>

Setup and teardown: each case starts from a fresh in-memory runtime inside the binary, so there
is nothing to prepare or tear down. Each run writes `events.jsonl` (one row per step per attempt,
then one terminal row per case) to a fresh directory under BIG_SCRATCH, never the checkout, and
keeps it for replay. Each case runs twice and the two traces must match.

Both cases print their steps and judge nothing. They are compared step by step with tables
written here from §7.10 rules 1-3, §7.10 introspection and FOS-INV-33; the fos-14yn cuts are
derived by walking the fixture's region tree. Every expected `Err(...)` step is a negative
control. Seeded wrong traces (a permit minted while degraded, a moved handle, a sibling object
in a cut, a stale cut accepted, a lost step) must each be caught at the step they corrupt, or
the run fails. The frozen case list is reconciled with the terminal rows, and every case must
map to focused unit tests that exist.

The third case (`fos-vlfai`) varies operation order: 64 seeded sequences of 32 operations
(reserve, commit, release, permitted or denied move, teardown, supervision restart, cancelled
wait, drain with and without gap, permit check, enumeration) run through `nuc12 explore`, and
after every operation the printed state is compared with `EvidenceModel`, which applies §7.10
on its own. The first bad owner, generation or balance is named with its seed and operations.
It fails if any required outcome never occurs in the campaign or if a seeded wrong owner,
generation or balance is not caught at its own step.

The fos-gkmu6 case covers §7.10 tracing: per-CPU static tracepoint rings, enabled for a region's
subtree only by a holder of INSPECT, never charging a zone, overwriting the oldest record when
full and handing the overwritten count to the drain as a gap. Its drains are derived from the
overwrite rule (`trace_drain`); seeded faults cover a traced sibling, enabling without INSPECT,
a charged zone, an uncounted overwrite and reordered records.

The fos-5danj case tears down real regions through the finalizer with the consumer stopped and
the teardown reserve full: each region closes and returns its protected CPU, and only the lost
records are counted.

Exit codes: 0 passed, 1 failed, 2 did not run (missing binary).
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REGION_CRATE = ROOT / "crates" / "nucleus" / "fos-nucleus-region"
FIXTURES = tuple(
    REGION_CRATE / "src" / name for name in ("main.rs", "evidence.rs", "warden.rs", "nuc02_steps.rs")
)
UNIT_TEST_FILE = REGION_CRATE / "tests" / "nuc02.rs"
# Focused controls, as "<test file stem>::<name>". The NUC.12 checks run in
# verify_nuc12_and_sec02_unit_suite (reserve binding, teardown kinds, ring overflow, cut
# revalidation) and verify_sec03_unit_suite (Warden refuses R2/R3 while degraded), which this
# test chains through.
UNIT_TESTS: dict[str, list[str]] = {
    "fos-3c5l": ["nuc02::fos_vn5h_two_granule_hand_worked_12_unit_cost_trace"],
    "fos-14yn": ["nuc02::fos_vn5h_two_granule_hand_worked_12_unit_cost_trace"],
    "fos-vlfai": ["nuc02::fos_vn5h_two_granule_hand_worked_12_unit_cost_trace"],
    "fos-gkmu6": ["nuc02::fos_vn5h_two_granule_hand_worked_12_unit_cost_trace"],
    "fos-5danj": ["nuc02::fos_vn5h_two_granule_hand_worked_12_unit_cost_trace"],
}
UNIT_SUITES = ("verify_nuc12_and_sec02_unit_suite", "verify_sec03_unit_suite")

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-3c5l-saturate-ordinary-preserve-handle-allow-teardown", "fos-3c5l"),
    ("fos-14yn-telemetry-overflow-audit-degraded-and-scoped-enum", "fos-14yn"),
    ("fos-gkmu6-tracepoint-rings-scoped-by-inspect", "fos-gkmu6"),
    ("fos-5danj-region-teardown-completes-with-consumer-stopped", "fos-5danj"),
)

# Written from §7.10, not from the binary. Ordinary slots 2, teardown reserve 2, supervision
# reserve 2; init is region 0 and the boot chain is blockd and witnessd; each zone is funded
# for three ordinary records; the consumer is stopped until a step drains it.
FOS_3C5L_STEPS: list[tuple[str, str]] = [
    # Rule 3: the supervision reserve has no caller until init and its chain are bound, once.
    ("supervision restart before bind", "Err(NotSupervisor)"),
    ("bind init to blockd and witnessd", "Ok(())"),
    ("bind again", "Err(InvalidConfig)"),
    # Rule 2: zone 1 may not take zone 2's guaranteed first slot.
    ("zone 1 first ordinary record", "Ok(())"),
    ("zone 1 second slot while zone 2 has none", "Err(WouldBlockAuditCapacity)"),
    ("zone 2 first ordinary record", "Ok(())"),
    ("ordinary ring", "2"),
    # Rule 1: kind S returns at once on a full ring and the handle stays put.
    ("kind-S handle move on full ring", "Err(WouldBlockAuditCapacity)"),
    ("handle 501 after refusal", "owner=1 gen=1"),
    ("cancel blocking wait", "Ok(())"),
    ("ordinary ring after cancel", "2"),
    # Rule 3: teardown never waits, and only teardown records use its reserve.
    ("teardown reserve offered a flow denial", "Err(NotTeardownRecord)"),
    ("teardown forced finalization", "Ok(true)"),
    ("teardown ring", "1"),
    ("region 1 restarts blockd", "Err(NotSupervisor)"),
    ("init spawns an ordinary service", "Err(NotSupervisor)"),
    ("init restarts blockd", "Ok(true)"),
    ("init restarts witnessd", "Ok(true)"),
    ("audit degraded", "false"),
    # A full supervision reserve never blocks recovery: the restart is counted and latched.
    ("init restarts blockd on a full reserve", "Ok(false)"),
    ("after supervision overflow", "degraded=true supervision_drops=1 supervision_ring=2"),
    # FOS-INV-33: no new R2/R3 permit while degraded; a retry returns its intent; R1 proceeds.
    ("R2 publish before the overflow is observed", "Ok(FreshReservation { permit_id: 1, intent_id: 1 })"),
    ("retry of that R2 publish while degraded", "Ok(ExistingIntent { intent_id: 1, receipt: None })"),
    ("new R2 publish while degraded", "Err(AuditDegraded)"),
    ("R3 egress while degraded", "Err(AuditDegraded)"),
    ("R1 egress while degraded", "Ok(FreshReservation { permit_id: 2, intent_id: 2 })"),
    ("permits while degraded", "2"),
    # The state clears only when witnessd has drained and recorded the gap.
    ("drain without a gap record", "cleared=false degraded=true"),
    ("R2 publish before the gap is recorded", "Err(AuditDegraded)"),
    ("drain with a gap record", "cleared=true degraded=false supervision_drops_recorded=1"),
    ("R2 publish after the gap is recorded", "Ok(FreshReservation { permit_id: 3, intent_id: 3 })"),
    # The label-denied move retried after drain records exactly one denial.
    ("denied handle move after drain", "Ok(false)"),
    ("ordinary ring after retry", "1"),
    ("handle 501 after retry", "owner=1 gen=1"),
    # Zone 1 spends its third record, then exhausts its own allowance; zone 2 proceeds.
    ("zone 1 third ordinary record", "Ok(())"),
    ("zone 1 past its allowance", "Err(BudgetExhausted)"),
    ("zone 1 tombstone", "Ok(true)"),
    ("zone 2 after zone 1 exhausts", "Ok(())"),
    ("zones migrated", "100"),
    ("evidence invariants", "Ok(())"),
    ("warden invariants", "Ok(())"),
]

# fos-14yn fixture: root 0 -> 1 -> 3 and root 0 -> 2 -> 4; handles in registration order with
# (owner, generation). The expected cuts come from walking this tree, not from the binary.
TREE: dict[int, int | None] = {0: None, 1: 0, 2: 0, 3: 1, 4: 2}


def beneath(region: int, anchor: int) -> bool:
    cursor: int | None = region
    while cursor is not None:
        if cursor == anchor:
            return True
        cursor = TREE[cursor]
    return False


def expected_cut(handles: dict[int, tuple[int, int]], anchor: int, witness_head: int) -> str:
    objects = [f"{h}@r{owner}g{gen}" for h, (owner, gen) in handles.items() if beneath(owner, anchor)]
    stamps = ",".join(f"+{i}" for i in range(len(objects)))
    return f"objects={','.join(objects)} stamps={stamps} end=+{len(objects)} witness_head={witness_head}"


HANDLES_START = {1001: (1, 1), 1002: (3, 1), 2001: (2, 1), 2002: (4, 1)}
# 2003 enters region 4; 1002 moves to region 1 (generation 2); 1003 enters region 3.
HANDLES_MOVED = {1001: (1, 1), 1002: (1, 2), 2001: (2, 1), 2002: (4, 1), 2003: (4, 1)}
HANDLES_END = {**HANDLES_MOVED, 1003: (3, 1)}
# Telemetry cap 3 with 8 emitted; teardown reserve 1 with one forced finalization and two
# revocations offered; drops are indexed by AuditKind (Revocation = 4).
REVOCATION_DROPS = "[0, 0, 0, 0, 2, 0, 0, 0]"
FOS_14YN_STEPS: list[tuple[str, str]] = [
    ("telemetry drops", "5"),
    ("teardown forced finalization", "Ok(true)"),
    ("teardown revocation on a full reserve", "Ok(false)"),
    ("second revocation on a full reserve", "Ok(false)"),
    ("audit drops by kind", REVOCATION_DROPS),
    ("audit degraded", "true"),
    ("R2 permit gate", "Err(AuditDegraded)"),
    ("R3 permit gate", "Err(AuditDegraded)"),
    ("R1 permit gate", "Ok(())"),
    ("enumerate region 1 without INSPECT", "Err(MissingInspectRight)"),
    ("enumerate unknown region 9", "Err(InvalidRegion)"),
    ("enumerate region 1", expected_cut(HANDLES_START, 1, 0)),
    ("enumerate region 2", expected_cut(HANDLES_START, 2, 0)),
    ("enumerate leaf 3", expected_cut(HANDLES_START, 3, 0)),
    ("enumerate root", expected_cut(HANDLES_START, 0, 0)),
    ("oracle on region 1 cut", "Ok(())"),
    ("revalidate region 1 cut", "Ok(())"),
    ("object 2003 enters region 4", "Ok(())"),
    ("revalidate region 1 cut after a sibling change", "Ok(())"),
    ("move 1002 from region 3 to region 1", "Ok(true)"),
    ("revalidate region 1 cut after the move", "Err(StaleCut)"),
    ("enumerate region 1 again", expected_cut(HANDLES_MOVED, 1, 0)),
    ("object 1003 enters region 3", "Ok(())"),
    ("revalidate second cut after an object enters", "Err(StaleCut)"),
    ("drain without a gap record", "cleared=false degraded=true"),
    ("R3 permit gate before the gap is recorded", "Err(AuditDegraded)"),
    ("drain with a gap record", f"cleared=true degraded=false telemetry_gaps=5 audit_drops={REVOCATION_DROPS}"),
    ("R3 permit gate after the gap is recorded", "Ok(())"),
    # witnessd holds the one queued teardown record from the first drain plus the explicit
    # gap record the second drain appended.
    ("enumerate root after drain", expected_cut(HANDLES_END, 0, 2)),
    ("evidence invariants", "Ok(())"),
]

# fos-gkmu6, §7.10 Tracing: per-CPU rings of static tracepoints, enabled per region by
# capability (INSPECT). Fixture: 2 CPUs, rings of TRACE_CAP records, tree 0 -> 1 -> 3 and 0 -> 2.
# A hit is recorded when a region at or above it enabled that tracepoint; recording never waits
# and charges no zone; a full ring overwrites its oldest record and counts it.
TRACE_CAP = 3


def trace_drain(hits: list[tuple[int, int, str, int]]) -> str:
    """The overwrite rule: the ring keeps the newest TRACE_CAP hits, oldest first; the rest are
    the gap. Each hit is (per-CPU sequence, region, tracepoint, argument)."""
    kept = hits[-TRACE_CAP:]
    records = ",".join(f"{seq}@r{region}:{point}:{arg}" for seq, region, point, arg in kept)
    return f"gap={len(hits) - len(kept)} records=[{records}]"


CPU1_EXITS = [(seq, 3, "SyscallExit", seq) for seq in range(6)]
FOS_GKMU6_STEPS: list[tuple[str, str]] = [
    ("trace before tracing is configured", "Ok(false)"),
    ("enable before tracing is configured", "Err(InvalidConfig)"),
    ("configure zero CPUs", "Err(InvalidConfig)"),
    ("configure 2 CPUs of 3 records", "Ok(())"),
    ("configure again", "Err(InvalidConfig)"),
    ("enable region 1 holding READ only", "Err(MissingInspectRight)"),
    ("enable unknown region 9", "Err(InvalidRegion)"),
    ("enable an undefined tracepoint bit", "Err(InvalidConfig)"),
    ("enable schedule, syscalls and IPC on region 1", "Ok(())"),
    ("schedule in region 1 on CPU 0", "Ok(true)"),
    ("syscall entry in child region 3 on CPU 0", "Ok(true)"),
    ("fault in region 1, not enabled", "Ok(false)"),
    ("schedule in sibling region 2", "Ok(false)"),
    ("schedule in parent region 0", "Ok(false)"),
    ("IPC on CPU 2, which does not exist", "Err(InvalidCpu)"),
    ("six syscall exits in region 3 on CPU 1", "[" + ", ".join(["Ok(true)"] * 6) + "]"),
    ("audit state after tracing", "zone1=0/0 ring=0 td=0 sup=0 degraded=false"),
    ("invariants with CPU 1 overwritten", "Ok(())"),
    ("drain CPU 1", trace_drain(CPU1_EXITS)),
    ("drain CPU 1 again", trace_drain([])),
    ("drain CPU 0", trace_drain([(0, 1, "Schedule", 10), (1, 3, "SyscallEntry", 11)])),
    ("enable fault on child region 3", "Ok(())"),
    ("fault in region 3", "Ok(true)"),
    ("fault in parent region 1", "Ok(false)"),
    ("disable region 1", "Ok(())"),
    ("schedule in region 3 after disabling region 1", "Ok(false)"),
    ("fault in region 3, still enabled there", "Ok(true)"),
    # CPU 0's sequence carries on across the drain: two hits before it, so these are 2 and 3.
    ("drain CPU 0 after the changes", trace_drain([(2, 3, "Fault", 20), (3, 3, "Fault", 23)])),
    ("drain CPU 9", "Err(InvalidCpu)"),
    ("evidence invariants", "Ok(())"),
]

# fos-5danj, §7.10 rule 3 and FOS-INV-33 on real regions: the region closes whether or not its
# record fits. Reserve of one: region 0's ForcedFinalization takes it, so region 1 loses both its
# ForcedFinalization and the ComponentFault its unisolated lock holder causes. Each foreign
# mapping holds 2 protected CPU units, spent at close.
def evidence_state(td: int, degraded: bool, lost: tuple[str, ...] = (), ring: int = 1) -> str:
    return f"ring={ring} td={td} degraded={str(degraded).lower()} drops={drops_by_kind(lost)}"


def drops_by_kind(lost: tuple[str, ...]) -> list[int]:
    kinds = ("FlowDenial", "ForcedFinalization", "ComponentFault", "ObligationLeak", "Revocation",
             "EffectPermit", "SupervisionRestart", "BudgetExhaustedTombstone")
    return [lost.count(kind) for kind in kinds]


REGION_1_LOST = ("ForcedFinalization", "ComponentFault")
FOS_5DANJ_STEPS: list[tuple[str, str]] = [
    ("ordinary reservation with the ring full", "Err(WouldBlockAuditCapacity)"),
    ("finalize region 0 before it is cancelled", "Err(RegionNotCancelled)"),
    ("evidence after the refused finalization", evidence_state(0, False)),
    ("region 0 cancelled", "phase=Draining protected=2 spent=0"),
    ("finalize region 0", "members=1 guests=0 mappings=1 faulted=false dropped=0"),
    ("region 0 after teardown", "phase=Closed protected=0 spent=2"),
    ("R2 permit with the reserve full and nothing lost", "Ok(())"),
    ("region 1 cancelled", "phase=Draining protected=2 spent=0"),
    ("finalize region 1 with the reserve full", "members=0 guests=1 mappings=1 faulted=true dropped=2"),
    ("region 1 after teardown", "phase=Closed protected=0 spent=2"),
    ("evidence after region 1", evidence_state(1, True, REGION_1_LOST)),
    ("finalize region 1 again", "Err(RegionNotCancelled)"),
    ("evidence after the repeat", evidence_state(1, True, REGION_1_LOST)),
    ("R2 permit after the loss", "Err(AuditDegraded)"),
    ("drain without a gap record", "cleared=false " + evidence_state(0, True, REGION_1_LOST, ring=0)),
    ("finalize region 2 while degraded", "members=1 guests=0 mappings=0 faulted=false dropped=0"),
    ("region 2 after teardown", "phase=Closed protected=0 spent=0"),
    ("R2 permit before the gap is recorded", "Err(AuditDegraded)"),
    ("drain recording the gap",
     f"cleared=true recorded={drops_by_kind(REGION_1_LOST)} " + evidence_state(0, False, ring=0)),
    ("R2 permit after the gap is recorded", "Ok(())"),
    ("finalizer invariants", "Ok(())"),
    ("evidence invariants", "Ok(())"),
]

EXPECTED_STEPS: dict[str, list[tuple[str, str]]] = {
    "fos-3c5l": FOS_3C5L_STEPS,
    "fos-14yn": FOS_14YN_STEPS,
    "fos-gkmu6": FOS_GKMU6_STEPS,
    "fos-5danj": FOS_5DANJ_STEPS,
}


def first_step_divergence(expected: list[tuple[str, str]], payload: object) -> str | None:
    steps = payload.get("steps") if isinstance(payload, dict) else None
    if not isinstance(steps, list):
        return f"no steps in payload: {payload!r}"
    observed = [tuple(step) if isinstance(step, list) else step for step in steps]
    for index in range(max(len(expected), len(observed))):
        want = expected[index] if index < len(expected) else None
        got = observed[index] if index < len(observed) else None
        if want != got:
            return f"step {index}: expected {want!r}, observed {got!r}"
    return None


def _set_step(steps: list, label: str, value: str) -> list:
    return [[name, value if name == label else seen] for name, seen in steps]


# Each seeded wrong trace must be caught at the step it corrupts.
SEEDED_FAULTS: dict[str, tuple[tuple[str, str, object], ...]] = {"fos-3c5l": (
    (
        "permit minted while degraded",
        "new R2 publish while degraded",
        lambda st: _set_step(st, "new R2 publish while degraded", "Ok(FreshReservation { permit_id: 2, intent_id: 2 })"),
    ),
    (
        "handle moved on refusal",
        "handle 501 after refusal",
        lambda st: _set_step(st, "handle 501 after refusal", "owner=2 gen=2"),
    ),
    (
        "ordinary spawn used the supervision reserve",
        "init spawns an ordinary service",
        lambda st: _set_step(st, "init spawns an ordinary service", "Ok(true)"),
    ),
    (
        "degraded cleared without a gap record",
        "drain without a gap record",
        lambda st: _set_step(st, "drain without a gap record", "cleared=true degraded=false"),
    ),
    ("last step lost", "warden invariants", lambda st: st[:-1]),
), "fos-14yn": (
    (
        "sibling object in region 1 cut",
        "enumerate region 1",
        lambda st: _set_step(
            st,
            "enumerate region 1",
            "objects=1001@r1g1,1002@r3g1,2001@r2g1 stamps=+0,+1,+2 end=+3 witness_head=0",
        ),
    ),
    (
        "stale cut accepted",
        "revalidate region 1 cut after the move",
        lambda st: _set_step(st, "revalidate region 1 cut after the move", "Ok(())"),
    ),
    (
        "telemetry gap miscounted",
        "telemetry drops",
        lambda st: _set_step(st, "telemetry drops", "4"),
    ),
    (
        "degraded cleared without a gap record",
        "drain without a gap record",
        lambda st: _set_step(st, "drain without a gap record", "cleared=true degraded=false"),
    ),
    ("last step lost", "evidence invariants", lambda st: st[:-1]),
), "fos-gkmu6": (
    (
        "sibling region traced",
        "schedule in sibling region 2",
        lambda st: _set_step(st, "schedule in sibling region 2", "Ok(true)"),
    ),
    (
        "enabled without INSPECT",
        "enable region 1 holding READ only",
        lambda st: _set_step(st, "enable region 1 holding READ only", "Ok(())"),
    ),
    (
        "tracing charged the zone",
        "audit state after tracing",
        lambda st: _set_step(st, "audit state after tracing", "zone1=1/1 ring=0 td=0 sup=0 degraded=false"),
    ),
    (
        "overwrite not counted",
        "drain CPU 1",
        lambda st: _set_step(st, "drain CPU 1", trace_drain(CPU1_EXITS[-TRACE_CAP:])),
    ),
    (
        "records reordered",
        "drain CPU 1",
        lambda st: _set_step(st, "drain CPU 1", "gap=3 records=[3@r3:SyscallExit:3,5@r3:SyscallExit:5,4@r3:SyscallExit:4]"),
    ),
    ("last step lost", "evidence invariants", lambda st: st[:-1]),
), "fos-5danj": (
    (
        "region left open when its record did not fit",
        "region 1 after teardown",
        lambda st: _set_step(st, "region 1 after teardown", "phase=Draining protected=2 spent=0"),
    ),
    (
        "refused finalization wrote a record",
        "evidence after the refused finalization",
        lambda st: _set_step(st, "evidence after the refused finalization", evidence_state(1, False)),
    ),
    (
        "server fault drop not counted",
        "evidence after region 1",
        lambda st: _set_step(st, "evidence after region 1", evidence_state(1, True, REGION_1_LOST[:1])),
    ),
    (
        "permit issued after the loss",
        "R2 permit after the loss",
        lambda st: _set_step(st, "R2 permit after the loss", "Ok(())"),
    ),
    ("last step lost", "evidence invariants", lambda st: st[:-1]),
)}


def seeded_fault_escapes(unit: str, payload: dict) -> list[str]:
    expected = EXPECTED_STEPS[unit]
    labels = [name for name, _ in expected]
    escapes: list[str] = []
    for name, step, corrupt in SEEDED_FAULTS[unit]:
        found = first_step_divergence(expected, {"steps": corrupt(payload["steps"])})
        if found is None or not found.startswith(f"step {labels.index(step)}:"):
            escapes.append(f"{name}: {found!r}")
    return escapes


EXPLORE_CASE = ("fos-vlfai-seeded-orders", "fos-vlfai")
EXPLORE_OPS = (
    "R1", "R2", "C1", "C2", "L1", "L2", "M501d", "M501p", "M502d", "M502p", "TF", "TR", "TD",
    "Sb", "Sw", "S1", "Sx", "W1", "D0", "D1", "P", "E0", "E1", "E2",
)
EXPLORE_SEEDS = 64
EXPLORE_LEN = 32
# Each outcome must occur somewhere in the campaign, or the exploration proved nothing about it.
EXPLORE_REQUIRED = (
    "Err(WouldBlockAuditCapacity)", "Err(BudgetExhausted)", "Err(NotTeardownRecord)",
    "Err(NotSupervisor)", "Err(AuditDegraded)", "Ok(false)", "Ok(true)", "cleared=true",
)


class EvidenceModel:
    """§7.10 on its own, for the `nuc12 explore` fixture: ordinary ring 3, teardown reserve 1,
    supervision reserve 1; zones 1 and 2 share CPU 0 and may each charge three ordinary records
    (a released reservation refunds its charge, a drain does not); init (region 0) may restart
    blockd and witnessd only; regions 1 and 3 belong to zone 1, region 2 to zone 2."""

    ORDINARY, TEARDOWN, SUPERVISION, ALLOWANCE = 3, 1, 1, 3
    PARENT = {0: None, 1: 0, 2: 0, 3: 1}
    KIND = {"TF": 1, "TR": 4}  # AuditKind ForcedFinalization, Revocation

    def __init__(self) -> None:
        self.ring: list[int] = []  # zone of each undrained ordinary record
        self.reserved: dict[int, list[int]] = {1: [], 2: []}
        self.used = {1: 0, 2: 0}
        self.tomb = {1: 0, 2: 0}
        self.td = self.sup = self.deg = self.supdrops = self.wh = 0
        self.drops = [0] * 8
        self.handles = {501: [1, 1], 502: [2, 1]}

    def pending(self, zone: int) -> int:
        return self.ring.count(zone) + len(self.reserved[zone])

    def admit(self, zone: int) -> str | None:
        """Rule 2: a zone's own allowance first, then capacity, leaving a neighbour its first slot."""
        if self.ALLOWANCE - self.used[zone] < 1:
            self.tomb[zone] = 1
            return "Err(BudgetExhausted)"
        free = self.ORDINARY - len(self.ring) - sum(len(r) for r in self.reserved.values())
        owed = 0
        if self.pending(zone) > 0:
            owed = sum(1 for other in (1, 2) if other != zone and self.pending(other) == 0
                       and self.ALLOWANCE - self.used[other] >= 1)
        if free == 0 or free <= owed:
            return "Err(WouldBlockAuditCapacity)"
        self.used[zone] += 1
        return None

    def beneath(self, region: int | None, anchor: int) -> bool:
        while region is not None:
            if region == anchor:
                return True
            region = self.PARENT[region]
        return False

    def apply(self, op: str) -> str:
        kind, arg = op[0], op[1:]
        if kind == "R":
            refused = self.admit(int(arg))
            if refused:
                return refused
            self.reserved[int(arg)].append(1)
            return "Ok(())"
        if kind in "CL":
            zone = int(arg)
            if not self.reserved[zone]:
                return "no reservation"
            self.reserved[zone].pop(0)
            if kind == "C":
                self.ring.append(zone)
            else:
                self.used[zone] -= 1
            return "Ok(())"
        if kind == "M":
            handle, deny = int(arg[:3]), arg.endswith("d")
            owner = self.handles[handle][0]
            zone = 2 if owner == 2 else 1
            refused = self.admit(zone)
            if refused:
                return refused
            if deny:  # the denial is the audited record; the handle stays put
                self.ring.append(zone)
                return "Ok(false)"
            self.used[zone] -= 1  # the unused denial slot is released
            self.handles[handle] = [2 if zone == 1 else 3, self.handles[handle][1] + 1]
            return "Ok(true)"
        if kind == "T":
            if op not in self.KIND:
                return "Err(NotTeardownRecord)"
            if self.td < self.TEARDOWN:
                self.td += 1
                return "Ok(true)"
            self.drops[self.KIND[op]] += 1
            self.deg = 1
            return "Ok(false)"
        if kind == "S":
            if op not in ("Sb", "Sw"):
                return "Err(NotSupervisor)"
            if self.sup < self.SUPERVISION:
                self.sup += 1
                return "Ok(true)"
            self.supdrops += 1
            self.deg = 1
            return "Ok(false)"
        if kind == "W":
            return "Ok(())"  # a cancelled waiter emits nothing
        if kind == "D":
            self.wh += len(self.ring) + self.td + self.sup
            self.ring, self.td, self.sup = [], 0, 0
            cleared = False
            if arg == "1":
                cleared = self.deg == 1
                self.drops, self.supdrops, self.deg = [0] * 8, 0, 0
                self.wh += 1  # the gap is itself a witness record
            return f"cleared={'true' if cleared else 'false'}"
        if kind == "P":
            return "Err(AuditDegraded)" if self.deg else "Ok(())"
        if kind == "E":
            return ",".join(f"{h}@r{o}g{g}" for h, (o, g) in self.handles.items()
                            if self.beneath(o, int(arg)))
        raise ValueError(op)

    def state(self) -> str:
        zones = [f"{self.used[z]}/{self.pending(z)}/{self.tomb[z]}" for z in (1, 2)]
        h = {k: f"r{o}g{g}" for k, (o, g) in self.handles.items()}
        return (f"ring={len(self.ring)} td={self.td} sup={self.sup} deg={self.deg} "
                f"drops=[{', '.join(map(str, self.drops))}] supdrops={self.supdrops} "
                f"z1={zones[0]} z2={zones[1]} h501={h[501]} h502={h[502]} wh={self.wh}")


def explore_ops(seed: int) -> list[str]:
    rng = random.Random(seed)
    return [rng.choice(EXPLORE_OPS) for _ in range(EXPLORE_LEN)]


def model_trace(ops: list[str]) -> list[tuple[str, str]]:
    model = EvidenceModel()
    rows = []
    for op in ops:
        result = model.apply(op)
        rows.append((op, f"{result} | {model.state()}"))
    return rows + [("evidence invariants", "Ok(())")]


def _bump(pattern: str, step: list, shift) -> list | None:
    match = re.search(pattern, step[1])
    if match is None:
        return None
    a, b = match.span(1)
    return [step[0], step[1][:a] + shift(match.group(1)) + step[1][b:]]


# Wrong owner, generation and balance, each seeded into an observed trace at a late step.
EXPLORE_FAULTS = (
    ("bad owner", r"h501=r(\d)", lambda v: "3" if v != "3" else "1"),
    ("bad generation", r"h502=r\dg(\d+)", lambda v: str(int(v) + 1)),
    ("bad balance", r"z1=(\d)/", lambda v: str(int(v) + 1)),
)


def explore_fault_escapes(ops: list[str], steps: list) -> list[str]:
    expected = model_trace(ops)
    escapes = []
    for name, pattern, shift in EXPLORE_FAULTS:
        for index in range(len(steps) // 2, len(steps)):
            bumped = _bump(pattern, steps[index], shift)
            if bumped is not None:
                break
        else:
            escapes.append(f"{name}: no step to seed")
            continue
        corrupt = steps[:index] + [bumped] + steps[index + 1:]
        found = first_step_divergence(expected, {"steps": corrupt})
        if found is None or not found.startswith(f"step {index}:"):
            escapes.append(f"{name}: {found!r}")
    return escapes


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _decode_unique(raw: str) -> dict[str, Any]:
    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r}")
            out[key] = value
        return out

    def reject_const(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant {token!r}")

    try:
        parsed = json.loads(raw, object_pairs_hook=no_dups, parse_constant=reject_const)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def strip_rust_comments_and_literals(text: str) -> str:
    """Strip Rust line/block comments and string/raw-string literals while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            out.append("  ")
            i += 2
            continue
        # Raw strings: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        raw_start = None
        if ch == "r":
            raw_start = i + 1
        elif ch in ("b", "c") and nxt == "r":
            raw_start = i + 2
        if raw_start is not None:
            j = raw_start
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                hashes = j - raw_start
                out.append(" " * (j + 1 - i))
                i = j + 1
                closing = '"' + ("#" * hashes)
                end_pos = text.find(closing, i)
                if end_pos == -1:
                    end_pos = n
                    tail_end = n
                else:
                    tail_end = end_pos + len(closing)
                for k in range(i, tail_end):
                    out.append("\n" if text[k] == "\n" else " ")
                i = tail_end
                continue
        if ch == '"' or (ch in ("b", "c") and nxt == '"'):
            if ch != '"':
                out.append(" ")
                i += 1
            out.append(" ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append("\n" if text[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                if c == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _run_nuc12_cmd(bin_path: Path, argv: list[str], canary: str) -> tuple[int, str, str, int, bool]:
    env = dict(os.environ, FOS_NUC12_CANARY=canary)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), *argv],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = canary in out or canary in err
        if leaked:
            return -1, "", "timed out after 30s (canary redacted)", elapsed_ms, True
        return -1, "", "timed out after 30s", elapsed_ms, False
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return -1, "", f"os error: {exc}", elapsed_ms, False

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    if leaked:
        return proc.returncode, "", "", elapsed_ms, True
    return proc.returncode, out, err, elapsed_ms, False


def explore(bin_path: Path, canary: str, run_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Seeded orders through the driver, each step compared with the model's state."""
    case_id, unit = EXPLORE_CASE
    rows: list[dict[str, Any]] = []
    first: str | None = None
    seen: Counter = Counter()
    leaked = False
    elapsed = 0
    escapes: list[str] = ["seed 0 did not run clean"]
    for seed in range(EXPLORE_SEEDS):
        ops = explore_ops(seed)
        rc, out, err, ms, lk = _run_nuc12_cmd(bin_path, ["nuc12", "explore", *ops], canary)
        elapsed += ms
        leaked |= lk
        parse_err: str | None = None
        payload: dict[str, Any] = {}
        if not lk and rc == 0 and not err.strip():
            try:
                payload = _decode_unique(out)
            except ValueError as exc:
                parse_err = f"parse error: {exc}"
        expected = model_trace(ops)
        observed = payload.get("steps") if not lk else None
        for index, want in enumerate(expected):
            got = observed[index] if isinstance(observed, list) and index < len(observed) else None
            got = tuple(got) if isinstance(got, list) else got
            rows.append({"run": run_id, "attempt": "attempt-1", "case": case_id, "unit": unit,
                         "seed": seed, "step": index, "op": want[0], "expected": want,
                         "observed": got, "match": (not lk) and (want == got)})
        for _, value in expected:
            seen[value.split(" | ")[0]] += 1
        divergence = (
            "canary leaked" if lk
            else f"exit {rc} err={err[:200]!r}" if rc != 0
            else f"unexpected stderr {err[:200]!r}" if err.strip()
            else parse_err if parse_err is not None
            else f"unexpected check {payload.get('check')!r}" if payload.get("check") != "explore"
            else first_step_divergence(expected, payload)
        )
        if divergence and first is None:
            first = f"seed {seed} ops {' '.join(ops)}: {divergence}"
        if seed == 0 and not divergence:
            r_rc, r_out, r_err, r_ms, r_lk = _run_nuc12_cmd(bin_path, ["nuc12", "explore", *ops], canary)
            elapsed += r_ms
            leaked |= r_lk
            if r_lk and first is None:
                first = "seed 0 replay leaked canary"
            elif (r_rc != 0 or r_err.strip() or r_out != out) and first is None:
                first = f"seed 0 replay differs (rc={r_rc} err={r_err[:120]!r})"
            escapes = explore_fault_escapes(ops, payload["steps"])
    unexercised = [want for want in EXPLORE_REQUIRED if seen[want] == 0]
    if first is None and escapes:
        first = f"seeded faults not caught: {escapes}"
    if first is None and unexercised:
        first = f"outcomes never exercised: {unexercised}"
    ok = first is None and not leaked
    return ({
        "run": run_id, "attempt": "attempt-1", "case": case_id, "unit": unit,
        "status": "passed" if ok else "failed", "evidence_class": "Simulated",
        "first_divergence": "canary leaked" if leaked else first, "leaked_canary": leaked,
        "elapsed_ms": elapsed, "seeds": EXPLORE_SEEDS, "ops_per_seed": EXPLORE_LEN,
        "steps_compared": len(rows), "outcomes": dict(sorted(seen.items())),
        "seeded_faults": len(EXPLORE_FAULTS), "seeded_faults_escaped": escapes,
        "unit_tests": UNIT_TESTS.get(unit, []),
        "replay_cmd": "fos-nucleus-region nuc12 explore <the seed's ops, from events.jsonl>",
    }, rows)


def safe_scratch_base() -> Path:
    candidates = [Path(os.environ["BIG_SCRATCH"])] if os.environ.get("BIG_SCRATCH") else []
    candidates += [Path("/Volumes/SANDISK_SSD/scratch"), Path(tempfile.gettempdir())]
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved != ROOT and ROOT not in resolved.parents:
            return resolved
    return Path(tempfile.gettempdir())


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_tree_short() -> str:
    try:
        tree = subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True,
            stderr=subprocess.DEVNULL, timeout=10,
        ).strip()
        dirty = subprocess.run(
            ["git", "diff", "--quiet", "HEAD", "--", str(REGION_CRATE), str(Path(__file__).resolve())],
            cwd=ROOT, stderr=subprocess.DEVNULL, timeout=10,
        ).returncode
        return tree[:12] + ("-dirty" if dirty else "")
    except Exception:
        return "unbound"


def unit_test_gaps(test_file: Path = UNIT_TEST_FILE) -> list[str]:
    try:
        text = strip_rust_comments_and_literals(test_file.read_text(encoding="utf-8"))
    except OSError as exc:
        return [f"unreadable {test_file}: {exc}"]
    gaps = [f"{unit}: no focused unit tests" for _, unit in (*FROZEN_CASES, EXPLORE_CASE)
            if not UNIT_TESTS.get(unit)]
    for unit, tests in UNIT_TESTS.items():
        for test in tests:
            name = test.split("::", 1)[1]
            if not re.search(rf"#\[test\]\s*(?:#\[[^\]]*\]\s*)*fn\s+{re.escape(name)}\s*\(", text):
                gaps.append(f"{unit}: no test {test}")
    for suite in UNIT_SUITES:
        if (
            not re.search(rf"(?:^|\n)\s*(?:pub\s+)?fn\s+{re.escape(suite)}\s*\(", text)
            or not re.search(rf"(?:^|\n)\s+{re.escape(suite)}\s*\(\s*\)\s*;", text)
        ):
            gaps.append(f"unit suite {suite} is not defined and called")
    return gaps


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    return _run_nuc12_cmd(bin_path, ["nuc12", case_id], canary)


def step_rows(run_id: str, attempt: str, case_id: str, unit: str, payload: object) -> list[dict[str, Any]]:
    expected = EXPECTED_STEPS[unit]
    steps = payload.get("steps") if isinstance(payload, dict) else None
    observed = steps if isinstance(steps, list) else []
    rows = []
    for index in range(max(len(expected), len(observed))):
        want = expected[index] if index < len(expected) else None
        got = observed[index] if index < len(observed) else None
        got = tuple(got) if isinstance(got, list) else got
        rows.append({
            "run": run_id, "attempt": attempt, "case": case_id, "unit": unit, "step": index,
            "expected": want, "observed": got, "match": want == got,
        })
    return rows


def evaluate(
    bin_path: Path,
    scratch_base: Path | None = None,
    fixtures: tuple[Path, ...] = FIXTURES,
) -> tuple[int, dict[str, Any]]:
    run_id = f"nuc12-{uuid.uuid4().hex[:10]}"
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "run": run_id, "reason": f"missing binary {bin_path}"}

    base = scratch_base if scratch_base is not None else safe_scratch_base()
    out_dir = base / f"nuc12-e2e-{run_id}"
    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / "events.jsonl"
    canary = f"CANARY_NUC12_{uuid.uuid4().hex[:10]}"
    fixture_sha: dict[str, str] = {}
    fixture_gaps: list[str] = []
    for p in fixtures:
        try:
            rel = str(p.relative_to(ROOT))
        except ValueError:
            rel = str(p)
        if p.is_file():
            fixture_sha[rel] = sha256_file(p)
        else:
            fixture_gaps.append(f"missing fixture: {rel}")
    fixture_digest = hashlib.sha256(json.dumps(fixture_sha, sort_keys=True).encode()).hexdigest()[:16]
    rows: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        ok = False
        detail = "ok"
        escapes: list[str] = []
        if leaked:
            detail = "canary leaked"
        elif rc1 != 0 or rc2 != 0:
            detail = f"exit codes rc1={rc1} rc2={rc2} err1={err1[:200]!r} err2={err2[:200]!r}"
        elif err1.strip() or err2.strip():
            detail = f"unexpected stderr err1={err1[:200]!r} err2={err2[:200]!r}"
        else:
            try:
                p1 = _decode_unique(out1)
                p2 = _decode_unique(out2)
                if unit in EXPECTED_STEPS:
                    rows += step_rows(run_id, "attempt-1", case_id, unit, p1)
                    rows += step_rows(run_id, "attempt-2", case_id, unit, p2)
                if p1 != p2:
                    detail = "non-deterministic replay"
                elif unit not in EXPECTED_STEPS:
                    detail = f"no expectation table for {unit}"
                elif p1.get("check") != unit:
                    detail = f"unexpected check {p1.get('check')!r}"
                else:
                    divergence = first_step_divergence(EXPECTED_STEPS[unit], p1)
                    escapes = [] if divergence else seeded_fault_escapes(unit, p1)
                    if divergence:
                        detail = divergence
                    elif escapes:
                        detail = f"seeded faults not caught: {escapes}"
                    else:
                        ok = True
            except ValueError as exc:
                detail = f"parse error: {exc}; stdout={out1[:200]!r}; stderr={err1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1+attempt-2",
            "case": case_id,
            "unit": unit,
            "status": "passed" if ok and not leaked else "failed",
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:{fixture_digest}".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else (None if ok else detail),
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "steps_expected": len(EXPECTED_STEPS.get(unit, [])),
            "seeded_faults": len(SEEDED_FAULTS.get(unit, ())),
            "seeded_faults_escaped": escapes,
            "unit_tests": UNIT_TESTS.get(unit, []),
            "replay_cmd": f"fos-nucleus-region nuc12 {case_id}",
        })

    explored, explore_rows = explore(bin_path, canary, run_id)
    events.append(explored)
    rows += explore_rows
    all_cases = (*FROZEN_CASES, EXPLORE_CASE)
    expected_names = tuple(c[0] for c in all_cases)
    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["status"] == "passed")
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    negative_controls = sum(
        1 for steps in EXPECTED_STEPS.values() for _, want in steps if want.startswith("Err(")
    )
    gaps = fixture_gaps + unit_test_gaps()
    if negative_controls == 0:
        gaps.append("no negative controls")
    ok_all = (
        not gaps
        and failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(all_cases)
    )
    with events_path.open("w", encoding="utf-8") as fh:
        for row in rows + events:
            fh.write(json.dumps(row, sort_keys=True) + "\n")

    summary = {
        "run": run_id,
        "tree": git_tree_short(),
        "target": f"{platform.machine()}-{platform.system().lower()}",
        "embedding": "Simulated",
        "evidence_class": "Simulated",
        "binary_sha256": sha256_file(bin_path),
        "fixture_sha256": fixture_sha,
        "events_path": str(events_path),
        "cases_total": len(all_cases),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "negative_controls": negative_controls,
        "steps_compared": len(rows),
        "gaps": gaps,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    return (0 if ok_all else 1), summary


def _write_fake_bin(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def run_unit_tests() -> int:
    # 1. Real unit_test_gaps() passes on the repo's nuc02.rs and rejects commented-out suites.
    assert unit_test_gaps() == [], unit_test_gaps()
    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        commented = tmp / "commented.rs"
        commented.write_text(
            "// #[test] fn fos_vn5h_two_granule_hand_worked_12_unit_cost_trace() {}\n"
            "/* fn verify_nuc12_and_sec02_unit_suite() {} verify_nuc12_and_sec02_unit_suite(); */\n"
            'const S: &str = "fn verify_sec03_unit_suite() {}\\n verify_sec03_unit_suite();";\n',
            encoding="utf-8",
        )
        cgaps = unit_test_gaps(commented)
        assert len(cgaps) >= 3, cgaps

        # 2. Seeded faults & explore faults are all caught on synthetic clean traces.
        for unit, steps in EXPECTED_STEPS.items():
            payload = {"check": unit, "steps": [[k, v] for k, v in steps]}
            assert first_step_divergence(steps, payload) is None
            assert seeded_fault_escapes(unit, payload) == []
        seed0_ops = explore_ops(0)
        seed0_steps = [[op, val] for op, val in model_trace(seed0_ops)]
        assert explore_fault_escapes(seed0_ops, seed0_steps) == []

        # 3. _decode_unique rejects duplicate keys, non-dict, NaN.
        for bad in ('{"check":"fos-3c5l","check":"fos-14yn"}', "[]", '{"x":NaN}'):
            try:
                _decode_unique(bad)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected _decode_unique to reject {bad!r}")

        # 4. Missing binary exits 2 (did-not-run).
        rc, summary = evaluate(tmp / "missing", scratch_base=tmp)
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)

        # 5. Clean mock binary passes all 5 cases (4 frozen + explore with 64 seeds & seed-0 replay).
        mock_data = tmp / "mock_data.json"
        mock_data.write_text(
            json.dumps({
                "frozen": {
                    case_id: {"check": unit, "steps": [[k, v] for k, v in EXPECTED_STEPS[unit]]}
                    for case_id, unit in FROZEN_CASES
                },
                "explore": {
                    " ".join(explore_ops(s)): {
                        "check": "explore",
                        "steps": [[op, val] for op, val in model_trace(explore_ops(s))],
                    }
                    for s in range(EXPLORE_SEEDS)
                },
            }),
            encoding="utf-8",
        )
        clean_bin = _write_fake_bin(
            tmp / "clean.py",
            f"import json, os, pathlib, sys\n"
            f"DATA = json.loads(pathlib.Path({str(mock_data)!r}).read_text(encoding='utf-8'))\n"
            "assert 'FOS_NUC12_CANARY' in os.environ\n"
            "if sys.argv[2] == 'explore':\n"
            "    print(json.dumps(DATA['explore'][' '.join(sys.argv[3:])]))\n"
            "else:\n"
            "    print(json.dumps(DATA['frozen'][sys.argv[2]]))\n",
        )
        rc, summary = evaluate(clean_bin, scratch_base=tmp)
        assert rc == 0 and summary["cases_passed"] == 5 and summary["gaps"] == [], (rc, summary)

        # 6. Missing fixture is recorded in gaps and fails the run (no silent skipping).
        rc, summary = evaluate(clean_bin, scratch_base=tmp, fixtures=(*FIXTURES, tmp / "gone.rs"))
        assert rc == 1 and any("missing fixture:" in g for g in summary["gaps"]), summary

        # 7. Seed-0 replay canary leak is detected and never written into events.jsonl or summary.
        state_file = tmp / "replay_count.txt"
        replay_leak_bin = _write_fake_bin(
            tmp / "replay_leak.py",
            f"import json, os, pathlib, sys\n"
            f"DATA = json.loads(pathlib.Path({str(mock_data)!r}).read_text(encoding='utf-8'))\n"
            f"STATE = pathlib.Path({str(state_file)!r})\n"
            "if sys.argv[2] == 'explore':\n"
            "    key = ' '.join(sys.argv[3:])\n"
            "    n = int(STATE.read_text()) if STATE.exists() else 0\n"
            "    STATE.write_text(str(n + 1))\n"
            "    if n == 1:\n"
            "        sys.stderr.write(os.environ['FOS_NUC12_CANARY'])\n"
            "    print(json.dumps(DATA['explore'][key]))\n"
            "else:\n"
            "    print(json.dumps(DATA['frozen'][sys.argv[2]]))\n",
        )
        rc, summary = evaluate(replay_leak_bin, scratch_base=tmp)
        assert rc == 1 and summary["events"][-1]["leaked_canary"] is True, summary
        assert "CANARY_NUC12_" not in json.dumps(summary), summary
        assert "CANARY_NUC12_" not in Path(summary["events_path"]).read_text(encoding="utf-8")

        # 8. Duplicate JSON key in frozen case fails closed.
        dup_bin = _write_fake_bin(
            tmp / "dup.py",
            f"import json, pathlib, sys\n"
            f"DATA = json.loads(pathlib.Path({str(mock_data)!r}).read_text(encoding='utf-8'))\n"
            "if sys.argv[2] == 'explore':\n"
            "    print(json.dumps(DATA['explore'][' '.join(sys.argv[3:])]))\n"
            "elif sys.argv[2].startswith('fos-3c5l'):\n"
            "    raw = json.dumps(DATA['frozen'][sys.argv[2]])\n"
            "    print('{\"check\":\"bogus\",' + raw[1:])\n"
            "else:\n"
            "    print(json.dumps(DATA['frozen'][sys.argv[2]]))\n",
        )
        rc, summary = evaluate(dup_bin, scratch_base=tmp)
        assert rc == 1 and summary["events"][0]["status"] == "failed", summary
        assert "duplicate JSON key" in (summary["events"][0]["first_divergence"] or ""), summary

    print(json.dumps({"unit": "test_nuc12_e2e", "status": "passed", "checks": 8}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.12 G1 Introspection & evidence rings E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", action="store_true", help="Run harness unit self-tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()
    if not args.bin:
        print(json.dumps({"status": "did-not-run", "reason": "--bin not provided"}))
        return 2
    rc, summary = evaluate(Path(args.bin).resolve())
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
