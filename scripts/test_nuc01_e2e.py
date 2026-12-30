#!/usr/bin/env python3
"""E2E and static/Miri verification runner for NUC.01 (fos-zkltf, fos-27m).

Prerequisite: the `fos-nucleus-object` CLI, built by
`cargo build --manifest-path crates/nucleus/fos-nucleus-object/Cargo.toml` (or pass
`--bin`); the miri lane also needs the pinned nightly with Miri. Invocation:
`python3 scripts/test_nuc01_e2e.py --lane simulated|descriptor-aliases|miri|full [--bin PATH]`. Each run
writes `events.jsonl` to a fresh directory under BIG_SCRATCH (never the checkout) and
keeps it for replay; there is nothing else to tear down.

Every CLI case carries its replay command. Step rows are compared step by step with
tables written here from docs/spec/nucleus-objects.md; every expected `Err(...)` step
is a negative control, and an unexpected success fails the run. The frozen case list
is reconciled with the terminal events: a missing, duplicate or foreign result never
passes, and a run with no negative controls fails.

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every required case in the requested lane passed)
  1 = failed (at least one case failed)
  2 = did-not-run (missing binary, toolchain, or unrun G1/G2 native mapping/descriptor lane)
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import platform
import tempfile
import time
import tomllib
import uuid

ROOT = Path(__file__).resolve().parents[1]
CRATE_DIR = ROOT / "crates" / "nucleus" / "fos-nucleus-object"
DEFAULT_BIN = ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-nucleus-object"
MIRI_TIMEOUT_S = 180


def miri_tmpdir() -> str:
    """TMPDIR for `cargo miri`, outside this repository.

    `cargo miri` builds its sysroot in a scratch Cargo project under TMPDIR.
    When TMPDIR sits inside the checkout (RCH workers put it there), the root
    [workspace] claims that project and every Miri case fails before running.
    """
    base = Path(tempfile.gettempdir()).resolve()
    if base == ROOT or ROOT in base.parents:
        base = Path("/tmp")
    return str(base)


def safe_scratch_base() -> Path:
    candidates: list[Path] = []
    if os.environ.get("BIG_SCRATCH"):
        candidates.append(Path(os.environ["BIG_SCRATCH"]))
    candidates.append(Path("/Volumes/SANDISK_SSD/scratch"))
    candidates.append(Path(miri_tmpdir()))
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved != ROOT and ROOT not in resolved.parents:
            return resolved
    return Path("/tmp")

FORBIDDEN_ALLOC_PATTERNS = (
    (re.compile(r"\bvec!\s*[\[\(\{]"), "vec! macro"),
    (re.compile(r"\bBox::new\s*\("), "Box::new"),
    (re.compile(r"\bVec::with_capacity\s*\("), "Vec::with_capacity"),
    (re.compile(r"\.push\s*\("), "infallible .push("),
    (re.compile(r"\.reserve\s*\("), "infallible .reserve("),
    (re.compile(r"\.reserve_exact\s*\("), "infallible .reserve_exact("),
)


# `lifetime-trace` (`fos-vet`), written from docs/spec/nucleus-objects.md, not from a
# run. Regions: root 0, home 1, receiver 2. Tables: A 0, B 1, stranger 2. Each object
# charges one unit to its home and each entry one unit to its owner.
READ, WRITE, DUPLICATE, TRANSFER = 1, 2, 4, 16
HOME, RECEIVER = 1, 2
TABLE_A, TABLE_B = 0, 1


def handle(slot: int, generation: int) -> str:
    return f"HandleValue {{ slot: {slot}, generation: SlotGeneration({generation}) }}"


A1, A2, B1 = handle(0, 1), handle(1, 1), handle(0, 1)
CREATED = READ | WRITE | DUPLICATE | TRANSFER
SENT = READ | TRANSFER
LIFETIME_STEPS: list[tuple[str, str]] = [
    ("a_creates", f"{A1} charges=[2, 0]"),
    ("b_reads_object_id", "Err(StaleHandle)"),
    ("a_duplicates", f"{A2} charges=[3, 0]"),
    ("b_reads_a_handle_number", "Err(StaleHandle)"),
    # The entry owner and its charge move to the receiver; the home stays.
    ("a_transfers_to_b", f"{B1} owner={RECEIVER} home={HOME} rights=Rights({READ}) charges=[2, 1]"),
    ("b_reads", "Ok(7)"),
    ("b_writes", "Err(RightsDenied)"),
    ("a_reads_sent_handle", "Err(StaleHandle)"),
    # Read, duplicate and revoke with the object ID and every handle number.
    ("stranger_uses_every_number", "Err(StaleHandle)"),
    ("object_revoked_retired", "Some((false, false))"),
    ("a_releases", "Ok(()) Some((false, false)) charges=[1, 1]"),
    ("b_reads_after_a_closed", "Ok(7)"),
    # The last reference retires the object, and its home stops paying for it.
    ("b_releases", "Ok(()) Some((false, true)) charges=[0, 0]"),
    ("b_releases_again", "Err(StaleHandle)"),
    ("event", f"ObjectCreated {{ object_id: 0, kind: ValueCell, home: {HOME}, generation: ObjectGeneration(1), handle: {A1}, rights: Rights({CREATED}), memory_charge: 1 }}"),
    ("event", f"HandlePublished {{ table_id: {TABLE_A}, handle: {A2}, object_id: 0, owner: {HOME}, rights: Rights({SENT}), revocation_depth: 0 }}"),
    ("event", f"HandleTransferred {{ src_table: {TABLE_A}, old_handle: {A2}, dst_table: {TABLE_B}, new_handle: {B1}, object_id: 0, old_owner: {HOME}, new_owner: {RECEIVER}, home: {HOME} }}"),
    ("event", f"HandleReleased {{ table_id: {TABLE_A}, handle: {A1}, object_id: 0, owner: {HOME} }}"),
    ("event", f"HandleReleased {{ table_id: {TABLE_B}, handle: {B1}, object_id: 0, owner: {RECEIVER} }}"),
    ("event", f"FinalReferenceRetired {{ object_id: 0, home: {HOME} }}"),
]
STALE, REVOKED, DENIED = "Err(StaleHandle)", "Err(Revoked)", "Err(RightsDenied)"

# `slot-reuse` (`fos-s4e`): one table of two slots whose generations stop at 2.
SLOT_REUSE_STEPS: list[tuple[str, str]] = [
    ("create", handle(0, 1)),
    ("release", "Ok(())"),
    # The slot comes back under the next generation; the object starts at 1.
    ("create_reuses_slot", handle(0, 2)),
    ("old_key_reads", STALE),
    ("old_key_closes", STALE),
    ("old_key_duplicates", STALE),
    ("replacement_reads", "Ok(20)"),
    ("replacement_object_generation", "Some(ObjectGeneration(1))"),
    ("replacement_closes", "Ok(())"),
    # Released at the limit, the slot retires instead of wrapping.
    ("slots_after_limit", '["RetiredExhausted"]'),
    ("create_skips_retired_slot", f"Ok({handle(1, 1)})"),
    ("create_when_exhausted", "Err(SlotsExhausted)"),
    ("old_keys_read", f"[{STALE}, {STALE}]"),
    ("restored_slots", '["RetiredExhausted", "Occupied"]'),
    ("restore_counter_past_limit", "Err(InvalidSnapshot)"),
    ("restore_counter_at_limit", 'Ok ["RetiredExhausted", "Empty"]'),
]

# `lookup-checks` (`fos-07u`): staleness, then revocation, then kind, then rights.
LOOKUP_STEPS: list[tuple[str, str]] = [
    ("read_only_writes", DENIED),
    ("wrong_kind", "Err(WrongObjectKind)"),
    ("closed_key_reads", STALE),
    ("control_read", "Ok(123)"),
    ("revoke", "Ok(Retired)"),
    ("read_after_revoke", REVOKED),
    ("write_after_revoke", REVOKED),
    ("read_only_writes_after_revoke", REVOKED),
    ("wrong_kind_after_revoke", REVOKED),
    ("closed_key_after_revoke", STALE),
    ("payload", "Some(123)"),
]

# `attenuation` (`fos-umt`): holder A creates with READ|WRITE|DUPLICATE|TRANSFER|
# DERIVE_REVOCABLE; table B has one slot; holders are counted in A, B and C.
ATTENUATION_STEPS: list[tuple[str, str]] = [
    # Asking for REVOKE, REHOME and EXECUTE as well yields only the intersection.
    ("duplicate_asks_for_more", f"Ok(Rights({READ | TRANSFER}))"),
    ("before_sends", "charges=[4, 0] holders=[3, 0, 0]"),
    ("send_without_transfer", DENIED),
    ("after_refused_send", "source=Ok(5) charges=[4, 0] holders=[3, 0, 0]"),
    ("send_to_full_table", "Err(SlotsExhausted)"),
    # The receiver's 2 is B's filler object and entry; nothing of the sender's moved.
    ("after_full_refusal", "source=Ok(5) charges=[4, 2] holders=[3, 0, 0]"),
    # The filler is gone with its entry, and the receiver pays for the sent entry alone.
    ("send", f"{handle(0, 2)} rights=Ok(Rights({READ})) source={STALE} charges=[3, 1] holders=[2, 1, 0]"),
    ("derived_send_chain_depth", "Ok(1)"),
    ("revoke_cell", "Ok(Retired)"),
    ("derived_recipient_reads", REVOKED),
    ("direct_recipient_reads", "Ok(5)"),
    ("home", f"Some({HOME})"),
]
# `selective-drain` (`fos-58i`): a derivative held in table B by a member who is then
# paused, with one mapping and one stalled DMA consumer, and a sibling from the same root.
SELECTIVE_DRAIN_STEPS: list[tuple[str, str]] = [
    # The mapping is torn down at once; the stalled DMA keeps the cell draining.
    ("first_revoke", "Ok(Draining)"),
    ("second_revoke", "Ok(Draining)"),
    ("retired_signal", "Ok(false)"),
    ("fence_events", "1"),
    # Revocation is checked before the paused member's Busy.
    ("paused_holder_reads", REVOKED),
    ("resumed_holder_reads", REVOKED),
    ("resumed_holder_maps", REVOKED),
    ("resumed_holder_derives", REVOKED),
    ("sibling_reads", "Ok(88)"),
    ("sibling_maps", "Ok(())"),
    ("consumers_active", "[Some(false), Some(true)]"),
    ("quiesce", "Ok(())"),
    ("third_revoke", "Ok(Retired)"),
    ("fourth_revoke", "Ok(Retired)"),
    ("retired_signal_after_drain", "Ok(true)"),
    ("consumers_active_after_drain", "[Some(false), Some(false)]"),
    ("fence_events_after_drain", "1"),
    ("teardowns", "[1, 1]"),
    ("sibling_reads_after", "Ok(88)"),
    ("root_reads", "Ok(88)"),
]


def liabilities(*pairs: tuple[int, int]) -> str:
    return "[" + ", ".join(f"({mem}, {protected})" for mem, protected in pairs) + "]"


# `rehome-moves` (`fos-574`): regions home 1, receiver 2, poor 3 (limit 2), closing 4
# (Draining); each open child holds one protected unit for its own close. An object
# charges 1 + pages memory and 1 teardown unit, plus 1 and 1 for each entry; a
# revocable derivation adds its entry, the revoker object and the revoker's entry.
X_MEMORY, X_TEARDOWN = 1 + 2, 1
HOME_BEFORE = (X_MEMORY + 1 + 1 + 3, 1 + X_TEARDOWN + 1 + 1 + 3)
REHOME_STEPS: list[tuple[str, str]] = [
    ("before", liabilities(HOME_BEFORE, (0, 1), (0, 1), (0, 1))),
    ("unfunded", "Err(BudgetExhausted)"),
    ("closing_destination", "Err(RegionClosing)"),
    ("without_rehome_right", DENIED),
    # Derivation strips REHOME, so the cell check behind it is not reached.
    ("revocation_derived", DENIED),
    ("custody_bound_with_rehome", "Err(NotRehomeable)"),
    ("after_refusals", f"unchanged=True home=Some({HOME})".replace("True", "true")),
    ("move", "Ok(())"),
    # Only the object's own charge moves; every entry stays with its owner.
    ("after_move", liabilities((HOME_BEFORE[0] - X_MEMORY, HOME_BEFORE[1] - X_TEARDOWN),
                               (X_MEMORY, 1 + X_TEARDOWN), (0, 1), (0, 1))),
    ("read_only_after_move", f"(Ok(Rights({READ})), Ok(1), {DENIED})"),
    ("derived_after_move", "(Ok(1), Ok(1))"),
    # X (two pages) from 1 to 2 and Y (one page) from 2 to 1, in either order.
    ("x_then_y", "homes=[2, 1] before=[(4, 3), (3, 3)] after=[(3, 3), (4, 3)] totals=(7, 6)->(7, 6)"),
    ("y_then_x", "homes=[2, 1] before=[(4, 3), (3, 3)] after=[(3, 3), (4, 3)] totals=(7, 6)->(7, 6)"),
]
# `grant-race` (`fos-heu`): whole-object revocation against publication, both orders,
# for a handle and a consumer and for the atomic grant table (slots 0 and 1).
GRANT_RACE_STEPS: list[tuple[str, str]] = [
    ("publish_first_revoke", "Ok(Retired)"),
    ("publish_first_grant_reads", REVOKED),
    # The fence tears the published mapping down; nothing stays active.
    ("publish_first_consumer_active", "Some(false)"),
    ("publish_first_census", "(0, 0)"),
    ("publish_first_generation", "Some(ObjectGeneration(2))"),
    ("fence_first_revoke", "Ok(Retired)"),
    ("fence_first_duplicate", REVOKED),
    ("fence_first_map", REVOKED),
    # No slot, consumer or charge was added by the refused publications.
    ("fence_first_nothing_left", "true"),
    ("fence_first_generation", "Some(ObjectGeneration(2))"),
    ("atomic_publish_first_grant", "Ok(1)"),
    # (new generation, grants claimed by the home, grants stalled)
    ("atomic_publish_first_revoke", "(2, 1, 0)"),
    # (old grant live, (published, claimed), still active, retired)
    ("atomic_publish_first_state", "(false, (1, 1), 0, true)"),
    ("atomic_fence_first_revoke", "(2, 0, 0)"),
    ("atomic_fence_first_grants", f"[{REVOKED}, {REVOKED}]"),
    ("atomic_fence_first_state", "([false, false], (0, 0), 0, true)"),
]

# `fos-37ycc` (NUC.01 G2): Linux descriptor aliases (`dup`/`dup2`, `fork`/`exec`, `SCM_RIGHTS`).
DESCRIPTOR_DUP_STEPS: list[tuple[str, str]] = [
    ("dup_alias", "fd=1 same_raw=true refcount=Some(2) charges=[3, 0]"),
    ("dup2_and_noop", "fd2=2 cloexec2=Ok(true) noop=0 cloexec0=Ok(false) refcount=Some(3)"),
    ("close_fd0_siblings_live", "fd0=Err(BadFd) fd1=Ok(42) fd2=Ok(42) refcount=Some(2) charges=[3, 0]"),
    ("fd0_reused", "fd=0 gen=Some(2) refcount=Some(3)"),
    ("dup2_overwrites_target", "fd3=Ok(42) displaced_raw=Err(StaleHandle) refcount=Some(4)"),
    ("exec_cloexec", "closed=1 fd2=Err(BadFd) fd0=Ok(42) fd1=Ok(42) fd3=Ok(42)"),
    ("revoke_whole", "Ok(Retired)"),
    (
        "revoked_aliases",
        "fd0=Err(Object(Revoked)) fd1=Err(Object(Revoked)) fd3_write=Err(Object(Revoked)) dup_revoked=Err(Object(Revoked))",
    ),
    (
        "final_close_and_stale",
        "raw_h0=Err(StaleHandle) fd1=Err(BadFd) refcount=Some(0) retired=true invariants=Ok(())",
    ),
    (
        "slot_exhaustion_via_fd",
        f"g1={handle(0, 1)} g2={handle(0, 2)} g3={handle(1, 1)} old_reads=[{STALE}, {STALE}]",
    ),
]
DESCRIPTOR_FORK_STEPS: list[tuple[str, str]] = [
    ("unfunded_fork_rollback", "res=Err(Object(BudgetExhausted)) poor_mem=0 table_poor_occupied=0"),
    (
        "child_inherited",
        "shared_ofd=true rc=Some(2) cloexec1=Ok(true) der_depth=Ok(1) der_write=Err(Object(RightsDenied)) child_mem=3",
    ),
    (
        "parent_closed_child_live",
        "parent_fd0=Err(BadFd) parent_raw=Err(StaleHandle) child_fd0=Ok(77) child_fd1=Ok(77)",
    ),
    ("child_exec_cloexec", "closed=1 fd1=Err(BadFd) fd0=Ok(77)"),
    (
        "selective_revoke_child",
        "outcome=Retired fd2_read=Err(Object(Revoked)) fd2_dup=Err(Object(Revoked)) sib_fd0=Ok(77) sib_fd3=Ok(77) cell_active=0",
    ),
    ("home_close_fences_child", "retire=Retired fd0=Err(Object(Revoked)) fd3=Err(Object(Revoked))"),
    (
        "child_cleanup_stale",
        f"child_mem=0 raw=[{STALE}, {STALE}, {STALE}] invariants=Ok(())",
    ),
]
DESCRIPTOR_SCM_STEPS: list[tuple[str, str]] = [
    ("send_without_transfer", "res=Err(Object(RightsDenied)) in_flight=Ok(0)"),
    (
        "sender_closed_in_flight",
        "sender_fd0=Err(BadFd) sender_raw=Err(StaleHandle) in_flight=Ok(1) flight_mem=1",
    ),
    ("full_receiver_preserves_flight", "res=Err(FdTableFull) in_flight=Ok(1)"),
    # recv_mem = 1 (fd_b handle entry) + 1 (Mapping consumer registered through fd_b2).
    (
        "delivered_attenuated",
        "fd_b=0 cloexec=Ok(true) read=Ok(55) write=Err(Object(RightsDenied)) flight_mem=0 recv_mem=2 obj_home=1",
    ),
    ("in_flight_revocation_rejected", "res=Err(Object(Revoked)) in_flight=Ok(0) flight_mem=0"),
    ("channel_close_drains_flight", "released=1 flight_mem=0 send_after_close=Err(ChannelClosed)"),
    (
        "home_close_fences_scm_aliases",
        "retire=Retired fd_b=Err(Object(Revoked)) fd_b2=Err(Object(Revoked)) active_revoked_maps=0",
    ),
    (
        "receiver_cleanup_stale",
        "recv_mem=0 raw_b=Err(StaleHandle) fd_b=Err(BadFd) invariants=Ok(())",
    ),
]
EXPECTED_STEPS: dict[str, list[tuple[str, str]]] = {
    "fos_vet_lifetime_trace": LIFETIME_STEPS,
    "fos_s4e_slot_reuse": SLOT_REUSE_STEPS,
    "fos_07u_lookup_checks": LOOKUP_STEPS,
    "fos_umt_attenuation": ATTENUATION_STEPS,
    "fos_58i_selective_drain": SELECTIVE_DRAIN_STEPS,
    "fos_574_rehome_moves": REHOME_STEPS,
    "fos_heu_grant_race": GRANT_RACE_STEPS,
    "fos_37ycc_descriptor_dup_lifecycle": DESCRIPTOR_DUP_STEPS,
    "fos_37ycc_descriptor_fork_inheritance": DESCRIPTOR_FORK_STEPS,
    "fos_37ycc_descriptor_scm_rights": DESCRIPTOR_SCM_STEPS,
}


# Rows that report a summary instead of steps. Values come from the fixtures and
# the charge rules: an object charges 1 + pages, and each table entry charges 1.
RACE_MAPPINGS = 5000
FUZZ_STEPS, FUZZ_SEED = 10000, 9001
ALIAS_FUZZ_STEPS, ALIAS_FUZZ_SEED = 2000, 0x37CC_2026
EXPECTED_FIELDS: dict[str, dict[str, object]] = {
    # memory_object(42, 2) homed in region 1 with one home entry; the receiver
    # holds one transferred entry until it releases it.
    "fos_zkltf_scenario": {
        "check": "scenario",
        "first_failed_lookup": "Revoked",
        "old_slot_lookup": "StaleHandle",
        "payload_unchanged": 42,
        "home_memory_charge": (1 + 2) + 1,
        "recv_slot_charge_before_release": 1,
        "recv_slot_charge_after_release": 0,
        "revoked_object_mappings": 0,
    },
    # memory_object(77, 3) needs 4 units; region 3 has a limit of 2, region 4
    # (the fourth child) has 10. The handle moves to the process parent, region 1.
    "fos_574_object_and_handle_rehome": {
        "check": "rehome",
        "unfunded_refused": "BudgetExhausted",
        "lent_rehome_denied": True,
        "cross_process_handle_rehome_denied": True,
        "object_home": 4,
        "entry_owner_after_handle_rehome": 1,
    },
    # A table of 2 slots with maximum generation 2 retires both slots.
    "fos_s4e_gen_exhaust_and_restore": {
        "check": "gen-exhaust",
        "retired_exhausted_slots": 2,
        "allocation_after_exhaustion": "SlotsExhausted",
    },
    "fos_heu_58i_revocation_race_5000_mappings": {
        "check": "revocation-race",
        "mappings": RACE_MAPPINGS,
        "remaining_active": 0,
        "sticky_retired": True,
    },
    "fos_93u_fuzz_rights_10000_steps": {
        "check": "fuzz-rights",
        "steps": FUZZ_STEPS,
        "seed": FUZZ_SEED,
        "rights_gains": 0,
        "revoked_object_mappings": 0,
    },
    "fos_37ycc_descriptor_alias_fuzz_2000_steps": {
        "check": "descriptor-alias-fuzz",
        "steps": ALIAS_FUZZ_STEPS,
        "seed": ALIAS_FUZZ_SEED,
        "rights_gains": 0,
        "revoked_object_mappings": 0,
        "revoked_cell_mappings": 0,
    },
}


def _is_int(value: object) -> bool:
    return type(value) is int


def _decode_unique(text: str) -> dict:
    def _unique(pairs: list[tuple[str, object]]) -> dict:
        if len(pairs) != len(dict(pairs)):
            raise ValueError("duplicate JSON key")
        return dict(pairs)

    def _reject_constant(token: str) -> object:
        raise ValueError(f"non-standard JSON constant: {token}")

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_unique,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise ValueError("expected JSON object")
    return decoded


def race_relations(p: dict) -> list[tuple[str, bool]]:
    """Scheduling decides the split, never the totals: the first half is published
    before the race, every grant is published or rejected once, each published
    grant is claimed once, and at most one grant in 8 is stalled."""
    published, rejected = p.get("published"), p.get("rejected_during_race")
    claimed, stalled = p.get("claimed_once"), p.get("rev_stalled_observed")
    if not all(_is_int(v) for v in (published, rejected, claimed, stalled)):
        return [("integer race fields required", False)]
    return [
        ("published + rejected_during_race == mappings", published + rejected == RACE_MAPPINGS),
        ("published >= mappings / 2", published >= RACE_MAPPINGS // 2),
        ("claimed_once == published", claimed == published),
        ("rev_stalled_observed <= ceil(mappings / 8)", 0 <= stalled <= -(-RACE_MAPPINGS // 8)),
        ("initial_sel_outcome in Draining|Retired", p.get("initial_sel_outcome") in ("Draining", "Retired")),
    ]


def fuzz_relations(p: dict) -> list[tuple[str, bool]]:
    accepted, refused = p.get("accepted"), p.get("refused")
    if not (_is_int(accepted) and _is_int(refused)):
        return [("integer fuzz fields required", False)]
    return [
        ("accepted > 0 and refused > 0", accepted > 0 and refused > 0),
        ("accepted + refused <= steps", accepted + refused <= FUZZ_STEPS),
    ]


def alias_fuzz_relations(p: dict) -> list[tuple[str, bool]]:
    vals = (
        p.get("accepted"),
        p.get("refused"),
        p.get("forks"),
        p.get("scm_transfers"),
        p.get("stale_refusals"),
        p.get("revoked_refusals"),
    )
    if not all(_is_int(v) for v in vals):
        return [("integer alias-fuzz fields required", False)]
    accepted, refused, forks, scm_transfers, stale_refusals, revoked_refusals = vals
    return [
        ("accepted > 0 and refused > 0", accepted > 0 and refused > 0),
        ("forks > 0 and scm_transfers > 0", forks > 0 and scm_transfers > 0),
        ("stale_refusals > 0 and revoked_refusals > 0", stale_refusals > 0 and revoked_refusals > 0),
    ]


RELATIONS = {
    "fos_heu_58i_revocation_race_5000_mappings": race_relations,
    "fos_93u_fuzz_rights_10000_steps": fuzz_relations,
    "fos_37ycc_descriptor_alias_fuzz_2000_steps": alias_fuzz_relations,
}


def _exact_json_eq(got: object, want: object) -> bool:
    """Compare JSON values with strict bool-vs-int separation (recursively)."""
    if isinstance(want, bool):
        return isinstance(got, bool) and got is want
    if isinstance(want, int):
        return isinstance(got, int) and not isinstance(got, bool) and got == want
    if isinstance(want, str):
        return isinstance(got, str) and got == want
    if isinstance(want, list):
        return (
            isinstance(got, list)
            and len(got) == len(want)
            and all(_exact_json_eq(a, b) for a, b in zip(got, want))
        )
    if isinstance(want, dict):
        return (
            isinstance(got, dict)
            and got.keys() == want.keys()
            and all(_exact_json_eq(got[k], want[k]) for k in want)
        )
    return got == want


def first_field_divergence(name: str, payload: object) -> str | None:
    if not isinstance(payload, dict):
        return f"no payload: {payload!r}"
    for field, want in EXPECTED_FIELDS[name].items():
        got = payload.get(field)
        if not _exact_json_eq(got, want):
            return f"{field}: expected {want!r}, observed {got!r}"
    for relation, holds in RELATIONS.get(name, lambda _: [])(payload):
        if not holds:
            return f"relation failed: {relation}"
    return None

# Focused unit tests in tests/nuc01.rs behind each case, covering its normal,
# boundary and failure paths. A name missing from the test file or from the
# frozen landing-gate list is a gap.
UNIT_TESTS: dict[str, list[str]] = {
    "static_no_std_no_unsafe_fallible_alloc_and_dep_edges": [
        "fos_07u_umt_lookup_order_attenuation_transfer_and_oom_rollback",
    ],
    "fos_vet_lifetime_trace": [
        "fos_vet_two_holders_trace_transfer_close_and_retirement_and_bare_ids_grant_nothing",
    ],
    "fos_s4e_slot_reuse": [
        "fos_s4e_umt_old_keys_refused_sends_and_sent_revocation_chains",
        "fos_vet_s4e_object_kinds_slot_generation_exhaustion_and_restore",
    ],
    "fos_07u_lookup_checks": ["fos_07u_umt_lookup_order_attenuation_transfer_and_oom_rollback"],
    "fos_umt_attenuation": [
        "fos_s4e_umt_old_keys_refused_sends_and_sent_revocation_chains",
        "fos_07u_umt_lookup_order_attenuation_transfer_and_oom_rollback",
    ],
    "fos_58i_selective_drain": [
        "fos_58i_574_one_fence_sibling_survives_and_rehomes_are_atomic_and_order_free",
        "fos_58i_heu_selective_and_whole_object_revocation_and_concurrent_race",
    ],
    "fos_574_rehome_moves": [
        "fos_58i_574_one_fence_sibling_survives_and_rehomes_are_atomic_and_order_free",
        "fos_574_object_rehome_and_handle_rehome_separation",
    ],
    "fos_heu_grant_race": [
        "fos_heu_publication_and_whole_object_fence_in_both_orders",
        "fos_58i_heu_selective_and_whole_object_revocation_and_concurrent_race",
    ],
    "fos_zkltf_scenario": [
        "fos_vet_two_holders_trace_transfer_close_and_retirement_and_bare_ids_grant_nothing",
    ],
    "fos_heu_58i_revocation_race_5000_mappings": [
        "fos_58i_heu_selective_and_whole_object_revocation_and_concurrent_race",
    ],
    "fos_574_object_and_handle_rehome": [
        "fos_574_object_rehome_and_handle_rehome_separation",
        "fos_574_unfunded_entry_promotion_is_refused_without_state_change",
    ],
    "fos_s4e_gen_exhaust_and_restore": [
        "fos_vet_s4e_object_kinds_slot_generation_exhaustion_and_restore",
    ],
    "fos_93u_fuzz_rights_10000_steps": [
        "fos_93u_fuzz_handle_calls_finds_no_rights_gain_and_preserves_census",
    ],
    "fos_37ycc_descriptor_dup_lifecycle": [
        "fos_574_unfunded_entry_promotion_is_refused_without_state_change",
    ],
    "fos_37ycc_descriptor_fork_inheritance": [
        "fos_574_unfunded_entry_promotion_is_refused_without_state_change",
    ],
    "fos_37ycc_descriptor_scm_rights": [
        "fos_574_unfunded_entry_promotion_is_refused_without_state_change",
    ],
    "fos_37ycc_descriptor_alias_fuzz_2000_steps": [
        "fos_574_unfunded_entry_promotion_is_refused_without_state_change",
    ],
    "live_miri_weak_memory": ["fos_heu_publication_and_whole_object_fence_in_both_orders"],
}


def unit_test_gaps() -> list[str]:
    tests = strip_rust_comments_and_literals((CRATE_DIR / "tests" / "nuc01.rs").read_text(encoding="utf-8"))
    gate = (ROOT / "scripts" / "landing_gate.py").read_text(encoding="utf-8")
    gaps = []
    for case, names in UNIT_TESTS.items():
        for name in names:
            if not re.search(rf"#\[test\]\s*(?:#\[[^\]]*\]\s*)*fn\s+{re.escape(name)}\s*\(", tests):
                gaps.append(f"{case}: unit test {name} not in tests/nuc01.rs")
            elif f'"{name}"' not in gate:
                gaps.append(f"{case}: unit test {name} not frozen in landing_gate.py")
    return gaps


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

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


def strip_rust_comments_and_literals(source: str) -> str:
    """Strip // comments, nested /* */ comments, string literals, and char literals."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch in ("r", "b") and (
            (ch == "r" and (nxt == '"' or nxt == "#"))
            or (ch == "b" and nxt == "r" and i + 2 < n and source[i + 2] in ('"', "#"))
        ):
            start = i + (2 if ch == "b" else 1)
            hashes = 0
            while start + hashes < n and source[start + hashes] == "#":
                hashes += 1
            if start + hashes < n and source[start + hashes] == '"':
                out.append('""')
                i = start + hashes + 1
                closing = '"' + "#" * hashes
                end = source.find(closing, i)
                if end == -1:
                    out.extend("\n" for c in source[i:] if c == "\n")
                    break
                out.extend("\n" for c in source[i:end] if c == "\n")
                i = end + len(closing)
                continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    out.append('"')
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "'":
            # Distinguish lifetime ('a) from char literal ('x' / '\n').
            if i + 2 < n and source[i + 1] == "\\":
                end = source.find("'", i + 2)
                if end != -1 and end - i <= 8:
                    out.append("' '")
                    i = end + 1
                    continue
            elif i + 2 < n and source[i + 2] == "'":
                out.append("' '")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


LOCAL_EDGES = {
    "dependencies": {
        "fos-frame-sync": "../../frame/fos-frame-sync",
        "fos-nucleus-collections": "../fos-nucleus-collections",
    },
}


def dependency_errors(source: str) -> list[str]:
    try:
        manifest = tomllib.loads(source)
    except tomllib.TOMLDecodeError as exc:
        return [f"Cargo.toml: invalid TOML ({exc})"]
    errors: list[str] = []
    for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
        paths = LOCAL_EDGES.get(kind, {})
        actual = manifest.get(kind, {})
        if not isinstance(actual, dict):
            errors.append(f"Cargo.toml: invalid {kind} (§32.1)")
            continue
        for name in sorted(actual.keys() | paths.keys()):
            if name not in paths or actual.get(name) != {"path": paths[name]}:
                errors.append(f"Cargo.toml: missing or unexpected {kind}.{name} or source (§32.1)")
    for key in ("target", "patch", "replace", "dev_dependencies", "build_dependencies"):
        if manifest.get(key):
            errors.append(f"Cargo.toml: unexpected [{key}] outside the local dependency graph (§32.1)")
    return errors


def check_static_hygiene(crate_dir: Path = CRATE_DIR) -> list[str]:
    errors: list[str] = []
    lib_path = crate_dir / "src" / "lib.rs"
    src_cleaned = strip_rust_comments_and_literals(lib_path.read_text(encoding="utf-8"))
    if "#![no_std]" not in src_cleaned:
        errors.append("src/lib.rs missing #![no_std]")
    if "#![forbid(unsafe_code)]" not in src_cleaned:
        errors.append("src/lib.rs missing #![forbid(unsafe_code)]")
    for rs_path in sorted((crate_dir / "src").rglob("*.rs")):
        if rs_path.name == "main.rs":
            continue
        cleaned = strip_rust_comments_and_literals(rs_path.read_text(encoding="utf-8"))
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            for pat, label in FORBIDDEN_ALLOC_PATTERNS:
                if pat.search(line):
                    rel = rs_path.relative_to(crate_dir)
                    errors.append(f"{rel}:{lineno}: forbidden infallible allocation ({label})")

    errors.extend(dependency_errors((crate_dir / "Cargo.toml").read_text(encoding="utf-8")))
    return errors


def git_tree_short() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).strip()
        # The fixture and binary digests pin the exact inputs; mark a tree with
        # uncommitted changes to this unit so HEAD is never mistaken for it.
        dirty = subprocess.run(
            ["git", "diff", "--quiet", "HEAD", "--", str(CRATE_DIR), str(Path(__file__).resolve())],
            cwd=ROOT,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).returncode
        return out[:12] + ("-dirty" if dirty else "")
    except Exception:
        return "unbound"


def _obj_contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if canary in cur:
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and canary in k:
                    return True
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _text_contains_canary(text: str | bytes | None, canary: str) -> bool:
    if not canary or not text:
        return False
    s = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else text
    if canary in s:
        return True
    if "\\" in s:
        try:
            if _obj_contains_canary(json.loads(s), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in s.splitlines():
            if "\\" not in line:
                continue
            try:
                if _obj_contains_canary(json.loads(line), canary):
                    return True
            except (ValueError, RecursionError):
                pass
        if "\\u" in s or "\\/" in s:
            unescaped = re.sub(
                r"\\u([0-9a-fA-F]{4})",
                lambda m: chr(int(m.group(1), 16)),
                s.replace("\\/", "/"),
            )
            if canary in unescaped:
                return True
    return False


def run_cli_case(binary: Path, name: str, args: list[str], canary: str = "") -> dict:
    env = os.environ.copy()
    env["FOS_NUC01_CANARY"] = canary
    started = time.monotonic()
    try:
        proc = subprocess.run(
            [str(binary), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary)
        return {
            "case": name,
            "command": [str(binary), *args],
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "status": "failed",
            "reason": "canary leaked" if leaked else "did not finish within 120s",
            "returncode": None,
            "payload": None,
            "stderr": "" if leaked else "did not finish within 120s",
        }
    except OSError as exc:
        return {
            "case": name,
            "command": [str(binary), *args],
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "status": "failed",
            "reason": f"exec error: {exc}",
            "returncode": None,
            "payload": None,
            "stderr": str(exc),
        }
    leaked = _text_contains_canary(proc.stdout, canary) or _text_contains_canary(proc.stderr, canary)
    if leaked:
        return {
            "case": name,
            "command": [str(binary), *args],
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "status": "failed",
            "reason": "canary leaked",
            "returncode": proc.returncode,
            "payload": None,
            "stderr": "",
        }
    ok = proc.returncode == 0
    payload = None
    parse_reason = None
    if ok:
        raw = proc.stdout.strip()
        if not raw:
            ok = False
            parse_reason = "empty stdout"
        else:
            try:
                # Require a single JSON object on stdout; preceding error/garbage lines fail closed.
                payload = _decode_unique(raw)
                if _obj_contains_canary(payload, canary):
                    return {
                        "case": name,
                        "command": [str(binary), *args],
                        "elapsed_ms": int((time.monotonic() - started) * 1000),
                        "status": "failed",
                        "reason": "canary leaked",
                        "returncode": proc.returncode,
                        "payload": None,
                        "stderr": "",
                    }
            except (ValueError, RecursionError) as exc:
                ok = False
                parse_reason = f"parse error: {exc}"
                payload = {"parse_error": str(exc), "stdout": raw[:200]}
    return {
        "case": name,
        "command": [str(binary), *args],
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "status": "passed" if ok else "failed",
        "reason": parse_reason or ("command failed" if proc.returncode != 0 else None),
        "returncode": proc.returncode,
        "payload": payload,
        "stderr": proc.stderr.strip(),
    }


def miri_available() -> bool:
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    try:
        proc = subprocess.run(
            ["cargo", "miri", "--version"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def run_live_miri(target_dir: Path) -> dict:
    if not miri_available():
        return {
            "case": "live_miri_weak_memory",
            "status": "did-not-run",
            "returncode": None,
            "stdout_tail": "",
            "stderr_tail": "cargo miri is not available",
        }
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    env["CARGO_TARGET_DIR"] = str(target_dir.resolve())
    env["MIRIFLAGS"] = "-Zmiri-preemption-rate=0.2 -Zmiri-seed=42"
    try:
        proc = subprocess.run(
            ["cargo", "miri", "test", "--locked", "--offline", "-j", "1"],
            cwd=CRATE_DIR,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return {
            "case": "live_miri_weak_memory",
            "status": "failed",
            "returncode": None,
            "stdout_tail": "",
            "stderr_tail": f"did not finish within {MIRI_TIMEOUT_S}s",
        }
    ok = (
        proc.returncode == 0
        and re.search(r"test result: ok\. [1-9]\d* passed; 0 failed;", proc.stdout) is not None
        and "test result: FAILED." not in proc.stdout
    )
    return {
        "case": "live_miri_weak_memory",
        "status": "passed" if ok else "failed",
        "returncode": proc.returncode,
        "stdout_tail": "\n".join(proc.stdout.strip().splitlines()[-12:]),
        "stderr_tail": "\n".join(proc.stderr.strip().splitlines()[-12:]),
    }


def run_unit_tests() -> int:
    """Positive and planted-negative controls for NUC.01 harness parsers & hygiene checks."""
    # 1. JSON decoder: rejects duplicate keys, non-dict, NaN, and garbage prefix lines.
    assert _decode_unique('{"check": "scenario", "ok": true}') == {"check": "scenario", "ok": True}
    for bad in (
        '{"a": 1, "a": 2}',
        '["not", "dict"]',
        '{"x": NaN}',
        'garbage\n{"check": "scenario"}',
        "",
    ):
        try:
            _decode_unique(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad!r}")

    # 2. Bool-is-int rejection in field, nested-list, and relation checks.
    assert not _exact_json_eq([True, 2], [1, 2])
    assert _exact_json_eq([1, 2], [1, 2])
    bad_scenario = dict(EXPECTED_FIELDS["fos_zkltf_scenario"], recv_slot_charge_before_release=True)
    assert first_field_divergence("fos_zkltf_scenario", bad_scenario) is not None
    assert first_field_divergence("fos_zkltf_scenario", dict(EXPECTED_FIELDS["fos_zkltf_scenario"])) is None
    bad_fuzz = dict(EXPECTED_FIELDS["fos_93u_fuzz_rights_10000_steps"], accepted=True, refused=1)
    assert first_field_divergence("fos_93u_fuzz_rights_10000_steps", bad_fuzz) is not None
    good_fuzz = dict(EXPECTED_FIELDS["fos_93u_fuzz_rights_10000_steps"], accepted=10, refused=5)
    assert first_field_divergence("fos_93u_fuzz_rights_10000_steps", good_fuzz) is None

    # 3. TOML dependency hygiene: catches [target.*.dependencies], crates.io source, and [patch].
    assert not dependency_errors((CRATE_DIR / "Cargo.toml").read_text(encoding="utf-8"))
    for bad_toml in (
        '[dependencies]\nfos-frame-sync = { version = "1.0" }\nfos-nucleus-collections = { path = "../fos-nucleus-collections" }\n',
        '[dependencies]\nfos-frame-sync = { path = "../../frame/fos-frame-sync" }\nfos-nucleus-collections = { path = "../fos-nucleus-collections" }\n[target."cfg(unix)".dependencies]\ntokio = "1"\n',
        '[dependencies]\nfos-frame-sync = { path = "../../frame/fos-frame-sync" }\nfos-nucleus-collections = { path = "../fos-nucleus-collections" }\n[patch.crates-io]\ntokio = { path = "../x" }\n',
    ):
        assert dependency_errors(bad_toml), f"expected dependency error for:\n{bad_toml}"

    # 4. Static hygiene: real crate clean; catches commented #![no_std] and raw-string-hidden vec!.
    assert not check_static_hygiene(CRATE_DIR)
    assert not unit_test_gaps()
    with tempfile.TemporaryDirectory(prefix="nuc01-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        fake_crate = tmp / "crate"
        (fake_crate / "src").mkdir(parents=True)
        (fake_crate / "Cargo.toml").write_text((CRATE_DIR / "Cargo.toml").read_text(encoding="utf-8"), encoding="utf-8")
        (fake_crate / "src" / "lib.rs").write_text(
            '// #![no_std]\n#![forbid(unsafe_code)]\npub fn f() { let _ = r#"""#; let _ = vec![1]; }\n',
            encoding="utf-8",
        )
        errs = check_static_hygiene(fake_crate)
        assert any("missing #![no_std]" in e for e in errs), errs
        assert any("vec! macro" in e for e in errs), errs

        # 5. CLI runner: garbage prefix fails closed; canary leak redacts payload & stderr.
        garbage_bin = tmp / "garbage.py"
        garbage_bin.write_text('#!/usr/bin/env python3\nprint("WARN: panic")\nprint(\'{"check":"scenario"}\')\n', encoding="utf-8")
        garbage_bin.chmod(garbage_bin.stat().st_mode | stat.S_IXUSR)
        ev = run_cli_case(garbage_bin, "fos_zkltf_scenario", ["scenario"], canary="CANARY_UNIT")
        assert ev["status"] == "failed", ev

        leak_bin = tmp / "leak.py"
        leak_bin.write_text('#!/usr/bin/env python3\nimport json, os\nprint(json.dumps({"leak": os.environ["FOS_NUC01_CANARY"]}))\n', encoding="utf-8")
        leak_bin.chmod(leak_bin.stat().st_mode | stat.S_IXUSR)
        ev = run_cli_case(leak_bin, "fos_zkltf_scenario", ["scenario"], canary="CANARY_UNIT_SECRET")
        assert ev["status"] == "failed" and ev["reason"] == "canary leaked", ev
        assert "CANARY_UNIT_SECRET" not in json.dumps(ev), ev

        esc_leak_bin = tmp / "esc_leak.py"
        esc_leak_bin.write_text(
            '#!/usr/bin/env python3\nimport os\nc = os.environ["FOS_NUC01_CANARY"]\nprint(\'{"leak":"\\\\u0043\' + c[1:] + \'"}\')\n',
            encoding="utf-8",
        )
        esc_leak_bin.chmod(esc_leak_bin.stat().st_mode | stat.S_IXUSR)
        ev_esc = run_cli_case(esc_leak_bin, "fos_zkltf_scenario", ["scenario"], canary="CANARY_UNIT_ESC")
        assert ev_esc["status"] == "failed" and ev_esc["reason"] == "canary leaked" and ev_esc["payload"] is None, ev_esc
        assert "CANARY_UNIT_ESC" not in json.dumps(ev_esc), ev_esc

    print(json.dumps({"unit_tests": "passed", "harness": "test_nuc01_e2e.py"}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.01 E2E verification harness")
    parser.add_argument(
        "--lane",
        choices=("simulated", "descriptor-aliases", "miri", "full"),
        default="simulated",
    )
    parser.add_argument("--bin", dest="binary", type=Path, default=DEFAULT_BIN)
    parser.add_argument("--unit", action="store_true", help="Run harness self-unit tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()

    run_id = f"nuc01-{uuid.uuid4().hex[:8]}"
    out_dir = safe_scratch_base() / f"nuc01-e2e-{hashlib.sha256(run_id.encode()).hexdigest()[:10]}"
    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / "events.jsonl"

    if not args.binary.is_file():
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "lane": args.lane,
                    "error": f"binary not found: {args.binary}",
                    "run": run_id,
                },
                indent=2,
            )
        )
        return 2

    events: list[dict] = []
    hygiene_errors = check_static_hygiene()
    events.append(
        {
            "case": "static_no_std_no_unsafe_fallible_alloc_and_dep_edges",
            "status": "passed" if not hygiene_errors else "failed",
            "errors": hygiene_errors,
        }
    )

    base_cli_cases = [
        ("fos_vet_lifetime_trace", ["lifetime-trace"]),
        ("fos_s4e_slot_reuse", ["slot-reuse"]),
        ("fos_07u_lookup_checks", ["lookup-checks"]),
        ("fos_umt_attenuation", ["attenuation"]),
        ("fos_58i_selective_drain", ["selective-drain"]),
        ("fos_574_rehome_moves", ["rehome-moves"]),
        ("fos_heu_grant_race", ["grant-race"]),
        ("fos_zkltf_scenario", ["scenario"]),
        ("fos_heu_58i_revocation_race_5000_mappings", ["revocation-race", str(RACE_MAPPINGS)]),
        ("fos_574_object_and_handle_rehome", ["rehome"]),
        ("fos_s4e_gen_exhaust_and_restore", ["gen-exhaust"]),
        ("fos_93u_fuzz_rights_10000_steps", ["fuzz-rights", str(FUZZ_STEPS), str(FUZZ_SEED)]),
    ]
    descriptor_alias_cases = [
        ("fos_37ycc_descriptor_dup_lifecycle", ["descriptor-dup-lifecycle"]),
        ("fos_37ycc_descriptor_fork_inheritance", ["descriptor-fork-inheritance"]),
        ("fos_37ycc_descriptor_scm_rights", ["descriptor-scm-rights"]),
        (
            "fos_37ycc_descriptor_alias_fuzz_2000_steps",
            ["descriptor-alias-fuzz", str(ALIAS_FUZZ_STEPS), str(ALIAS_FUZZ_SEED)],
        ),
    ]
    if args.lane == "descriptor-aliases":
        cli_cases = descriptor_alias_cases
    elif args.lane == "full":
        cli_cases = base_cli_cases + descriptor_alias_cases
    else:
        cli_cases = base_cli_cases
    canary = f"nuc01-canary-{uuid.uuid4().hex}"
    for name, cli_args in cli_cases:
        event = run_cli_case(args.binary, name, cli_args, canary)
        expected_steps = EXPECTED_STEPS.get(name)
        event["judged"] = "steps" if expected_steps is not None else "fields"
        if expected_steps is None and event.get("reason") is None:
            event["expected_fields"] = EXPECTED_FIELDS[name]
            divergence = (
                first_field_divergence(name, event["payload"])
                if event["status"] == "passed"
                else "command failed"
            )
            if divergence is not None:
                event["status"] = "failed"
                event["first_divergence"] = divergence
        if expected_steps is not None and event.get("reason") is None:
            event["expected_steps"] = expected_steps
            divergence = (
                first_step_divergence(expected_steps, event["payload"])
                if event["status"] == "passed"
                else "command failed"
            )
            if divergence is not None:
                event["status"] = "failed"
                event["first_divergence"] = divergence
        events.append(event)

    miri_status = "did-not-run"
    if args.lane in ("miri", "full"):
        miri_target = out_dir / "miri-target"
        miri_target.mkdir(parents=True, exist_ok=True)
        miri_ev = run_live_miri(miri_target)
        events.append(miri_ev)
        miri_status = miri_ev["status"]

    # Reconcile the frozen case list with the terminal events.
    frozen = ["static_no_std_no_unsafe_fallible_alloc_and_dep_edges", *(name for name, _ in cli_cases)]
    if args.lane in ("miri", "full"):
        frozen.append("live_miri_weak_memory")
    seen = Counter(ev["case"] for ev in events)
    gaps = [f"missing result: {case}" for case in frozen if seen[case] == 0]
    gaps += [f"duplicate result: {case}" for case in frozen if seen[case] > 1]
    gaps += [f"foreign result: {case}" for case in seen if case not in frozen]
    negative_controls = sum(
        1
        for case_name in frozen
        for _, observed in EXPECTED_STEPS.get(case_name, ())
        if "Err(" in observed
    )
    if negative_controls == 0:
        gaps.append("no negative controls")

    gaps += [f"unmapped case: {case}" for case in frozen if case not in UNIT_TESTS]
    gaps += unit_test_gaps()
    for step, ev in enumerate(events, start=1):
        ev.update({"run": run_id, "attempt": 1, "step": step, "unit_tests": UNIT_TESTS.get(ev["case"], [])})
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    failures = [ev["case"] for ev in events if ev["status"] == "failed"]
    failures += [gap for gap in gaps if not gap.startswith("missing result")]
    unrun = [ev["case"] for ev in events if ev["status"] == "did-not-run"]
    unrun += [gap.removeprefix("missing result: ") for gap in gaps if gap.startswith("missing result")]
    missing_lanes: list[str] = list(unrun)
    if args.lane == "full":
        missing_lanes.append("g1_nuc05_real_mappings")

    alias_case_names = {name for name, _ in descriptor_alias_cases}
    alias_events = [ev for ev in events if ev["case"] in alias_case_names]
    qualifies_g2_descriptor_aliases = (
        len(alias_events) == len(descriptor_alias_cases)
        and all(ev["status"] == "passed" for ev in alias_events)
        and not hygiene_errors
        and not gaps
    )

    if failures:
        status = "failed"
        rc = 1
    elif missing_lanes:
        status = "did-not-run"
        rc = 2
    else:
        status = "passed"
        rc = 0

    evidence_class = (
        "Simulated+Static+MiriWeakMemory"
        if miri_status == "passed"
        else "Simulated+Static"
    )
    failure_details = {
        ev["case"]: {
            "first_divergence": ev.get("first_divergence"),
            "reason": ev.get("reason"),
            "stderr": ev.get("stderr"),
        }
        for ev in events
        if ev["status"] == "failed"
    }
    summary = {
        "cases_expected": len(frozen),
        "cases_failed": len(failures),
        "cases_passed": sum(1 for ev in events if ev["status"] == "passed"),
        "cases_total": len(events),
        "cases_unrun": len(unrun),
        "binary_sha256": sha256_file(args.binary),
        "embedding": "Simulated",
        "fixture_sha256": sha256_file(CRATE_DIR / "src" / "main.rs"),
        "gaps": gaps,
        "negative_controls": negative_controls,
        "target": f"{platform.machine()}-{platform.system().lower()}",
        "events_path": str(events_path),
        "evidence_class": evidence_class,
        "failures": failures,
        "failure_details": failure_details,
        "infallible_alloc_lint": "clean" if not hygiene_errors else "failed",
        "lane": args.lane,
        "live_miri_weak_memory": miri_status,
        "missing_lanes": missing_lanes,
        "qualifies_g1_real_mappings": False,
        "qualifies_g2_descriptor_aliases": qualifies_g2_descriptor_aliases,
        "qualifies_miri_weak_memory": miri_status == "passed",
        "run": run_id,
        "status": status,
        "tree": git_tree_short(),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
