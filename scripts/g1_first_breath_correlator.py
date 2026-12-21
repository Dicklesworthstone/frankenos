#!/usr/bin/env python3
"""Independent G1 First-Breath correlator, challenge protocol, and Simulated harness (fos-gmu0o.2).

Composes §33.2 First Breath items 1–5 and the G1 BusyBox leg without touching any frozen gate,
architecture floor, or deadline.

Core guarantees enforced by the independent correlator:
  1. Fresh non-secret peer challenge nonces chosen AFTER supervised readiness (unavailable at
     image build time); stale nonces or stale peer HTTP responses fail at the first mismatch.
  2. Strict binding of `boot_id`, `owner_generation` / service generation, and `sync_frontier`
     across FOUR independent sources: boot manifest, restricted audit ring, isolated peer,
     and a second independent offline disk-cut reader.
  3. Durability ordering (`write_seq < sync_frontier <= reopen_seq < echo_tx_seq`): early sync
     or a skipped durable write is rejected before accepting any echo or success line.
  4. Controlled service stop -> retired gen-1 handle probe refused with zero disk mutation,
     zero packet delivery, and preserved pending outcome (no silent resubmission) -> fresh
     gen-2 service restart -> distinct Round 2 request end-to-end.
  5. Audit-volatile serial posture: only fixed approved public serial codes are permitted, and
     any canary leak fails closed.
  6. Honest three-state reporting (`passed` / `failed` / `did_not_run`): unrun prerequisites
     are always reported separately from guest/simulated failures (Doctrine C5).

Usage:
    python3 -IB scripts/g1_first_breath_correlator.py --unit
    python3 -IB scripts/g1_first_breath_correlator.py --run-simulated --nucleus-bin <path> [--ffsd-bin <path>]
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import unittest
import uuid
from typing import Any


ROOT = Path(__file__).resolve().parent.parent

APPROVED_SERIAL_CODES: frozenset[str] = frozenset({
    "FOS_BOOT_OK",
    "FOS_INIT_READY",
    "FOS_SVC_START",
    "FOS_SVC_READY",
    "FOS_REQ_HTTP_OK",
    "FOS_FS_SYNC_OK",
    "FOS_NET_ECHO_OK",
    "FOS_SVC_STOP",
    "FOS_HANDLE_REFUSED",
    "FOS_SVC_RESTART",
    "FOS_TEARDOWN_OK",
})

ALLOWED_LAUNCH_ROUTES: frozenset[str] = frozenset({
    "simulated-supervised-init",
    "sealed-init-elf",
})

ALLOWED_RETIRED_REFUSAL_CODES: frozenset[str] = frozenset({
    "REVOKED_AUTHORITY",
    "STALE_HANDLE",
    "STALE_GENERATION",
    "BAD_HANDLE",
    "PERMISSION_DENIED",
})

REQUIRED_SERVICES: tuple[str, ...] = ("blockd", "ffsd", "netd", "client")
RESTARTABLE_SERVICES: tuple[str, ...] = ("blockd", "ffsd", "netd")
AUDIT_RING_CAPACITY: int = 64

REQUIRED_TRANSITION_ORDER: tuple[str, ...] = (
    "T1_BOOT_AND_SUPERVISED_READY",
    "T2_ROUND1_FRESH_HTTP_CHALLENGE",
    "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT",
    "T4_ROUND1_REOPEN_AND_TCP_ECHO",
    "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
    "T6_SERVICE_RESTART_FRESH_GENERATION",
    "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
    "T8_TEARDOWN_AND_AUDIT_POSTURE",
)

SCRUBBED_REPORT_FIELDS: tuple[str, ...] = (
    "tree",
    "run",
    "architecture",
    "boot_id",
    "build_digest",
    "fixture_digest",
    "granule",
    "step",
    "launch_route",
    "owner_generation",
    "charge",
    "sync_frontier",
    "sent_len",
    "received_len",
    "sent_sha256",
    "received_sha256",
    "teardown",
    "expected",
    "actual",
    "replay_cmd",
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and bool(re.fullmatch(r"[0-9a-f]{64}", val))


def _dict_or_empty(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _int_eq(val: Any, expected: int) -> bool:
    return type(val) is int and val == expected


def _safe_int(val: Any, default: int = 0) -> int:
    return val if type(val) is int else default


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_nonfinite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _strict_json_loads(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nonfinite_constant,
    )


def contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(contains_canary(k, canary) or contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(contains_canary(item, canary) for item in obj)
    return False


def make_challenge_body(boot_id: str, round_num: int, nonce: str) -> bytes:
    """Deterministic challenge HTTP body derived from fresh runtime nonce."""
    return f"FOS-G1-CHALLENGE|boot={boot_id}|round={round_num}|nonce={nonce}\n".encode("utf-8")


def _fail(
    transition: str,
    code: str,
    detail: str,
    step: int,
    base_report: dict[str, Any],
    *,
    owner_generation: int | None = None,
    sync_frontier: int | None = None,
    sent_len: int | None = None,
    received_len: int | None = None,
    sent_sha256: str | None = None,
    received_sha256: str | None = None,
    expected: str = "valid_transition",
) -> dict[str, Any]:
    rep = dict(base_report)
    rep["step"] = step
    if owner_generation is not None:
        rep["owner_generation"] = owner_generation
    if sync_frontier is not None:
        rep["sync_frontier"] = sync_frontier
    if sent_len is not None:
        rep["sent_len"] = sent_len
    if received_len is not None:
        rep["received_len"] = received_len
    if sent_sha256 is not None:
        rep["sent_sha256"] = sent_sha256
    if received_sha256 is not None:
        rep["received_sha256"] = received_sha256
    rep["expected"] = expected
    rep["actual"] = f"{code}: {detail}"
    rep["verdict"] = "failed"
    rep["first_mismatch_transition"] = transition
    rep["first_mismatch_code"] = code
    return rep


def correlate_first_breath(
    observation: dict[str, Any],
    *,
    expected_nonces: tuple[str, str],
    canary: str = "",
    expected_boot_id: str | None = None,
    expected_arch: str | None = None,
    expected_granule: int | None = None,
    expected_embedding: str | None = None,
) -> dict[str, Any]:
    """Independently correlate a complete First-Breath run from four distinct observation sources.

    Returns a scrubbed report containing every required `fos-gmu0o.2` field plus:
      - `verdict`: "passed" or "failed"
      - `first_mismatch_transition`: None on pass, else the exact first failing transition ID
      - `first_mismatch_code`: None on pass, else the typed refusal code
    """
    obs = _dict_or_empty(observation)
    manifest = _dict_or_empty(obs.get("manifest"))
    audit_ring = obs.get("audit_ring")
    serial_lines = obs.get("serial_lines")
    peer = _dict_or_empty(obs.get("peer"))
    disk = _dict_or_empty(obs.get("disk_reader"))
    client = _dict_or_empty(obs.get("client"))

    boot_id = manifest.get("boot_id", "")
    nonce1_expected, nonce2_expected = expected_nonces

    base_report: dict[str, Any] = {
        "tree": str(manifest.get("tree", "")),
        "run": str(manifest.get("run", "")),
        "embedding": str(manifest.get("embedding", "Simulated")),
        "architecture": str(manifest.get("architecture", "")),
        "boot_id": str(boot_id),
        "build_digest": str(manifest.get("build_digest", "")),
        "fixture_digest": str(manifest.get("fixture_digest", "")),
        "granule": manifest.get("granule", 0),
        "step": 0,
        "launch_route": str(manifest.get("launch_route", "")),
        "owner_generation": 0,
        "charge": _safe_int(client.get("total_charge")),
        "sync_frontier": 0,
        "sent_len": 0,
        "received_len": 0,
        "sent_sha256": "",
        "received_sha256": "",
        "teardown": str(client.get("teardown", "unknown")),
        "expected": "all_8_transitions_matched",
        "actual": "pending",
        "replay_cmd": str(manifest.get("replay_cmd", "")),
        "verdict": "failed",
        "first_mismatch_transition": None,
        "first_mismatch_code": None,
    }

    # --- Global fail-closed audit-volatile canary check ---
    if canary and contains_canary(observation, canary):
        return _fail(
            "T8_TEARDOWN_AND_AUDIT_POSTURE",
            "CANARY_LEAKED",
            "unredacted canary observed in output or audit state",
            8,
            base_report,
            expected="zero_canary_leaks",
        )

    # --- T1: Boot manifest, authorized launch route, granule, and supervised readiness ---
    arch = manifest.get("architecture")
    granule = manifest.get("granule")
    embedding = manifest.get("embedding")
    launch_route = manifest.get("launch_route")
    valid_arch_granule = (arch == "x86_64" and granule == 4096) or (
        arch == "aarch64" and granule in (4096, 16384)
    )
    valid_embedding_route = (
        embedding == "Simulated" and launch_route == "simulated-supervised-init"
    ) or (embedding == "Native" and launch_route == "sealed-init-elf")
    if (
        not isinstance(observation, dict)
        or not isinstance(boot_id, str)
        or not boot_id.strip()
        or not isinstance(manifest.get("tree"), str)
        or not manifest["tree"].strip()
        or not isinstance(manifest.get("run"), str)
        or not manifest["run"].strip()
        or type(granule) is not int
        or not valid_arch_granule
        or launch_route not in ALLOWED_LAUNCH_ROUTES
        or not valid_embedding_route
        or not is_sha256_hex(manifest.get("build_digest"))
        or not is_sha256_hex(manifest.get("fixture_digest"))
        or (expected_arch is not None and arch != expected_arch)
        or (expected_granule is not None and granule != expected_granule)
        or (expected_embedding is not None and embedding != expected_embedding)
    ):
        return _fail(
            "T1_BOOT_AND_SUPERVISED_READY",
            "INVALID_BOOT_MANIFEST",
            "missing or unauthorized boot_id, tree, run, granule, launch_route, arch, embedding, or digests",
            1,
            base_report,
            expected="authorized_boot_manifest",
        )

    if expected_boot_id is not None and boot_id != expected_boot_id:
        return _fail(
            "T1_BOOT_AND_SUPERVISED_READY",
            "BOOT_ID_MISMATCH",
            f"manifest boot_id={boot_id!r} != expected {expected_boot_id!r}",
            1,
            base_report,
            expected=f"boot_id={expected_boot_id}",
        )

    if not isinstance(audit_ring, list) or not audit_ring:
        return _fail(
            "T1_BOOT_AND_SUPERVISED_READY",
            "MISSING_AUDIT_RING",
            "restricted audit ring is empty",
            1,
            base_report,
            expected="non_empty_audit_ring",
        )

    if len(audit_ring) > AUDIT_RING_CAPACITY:
        return _fail(
            "T1_BOOT_AND_SUPERVISED_READY",
            "AUDIT_RING_OVERFLOW",
            f"restricted audit ring length {len(audit_ring)} exceeds capacity bound {AUDIT_RING_CAPACITY}",
            1,
            base_report,
            expected=f"audit_ring_len<={AUDIT_RING_CAPACITY}",
        )

    # Collect non-contradictory collector/coverage gaps; contradictions ALWAYS take precedence!
    coverage_gaps: list[tuple[str, str]] = []
    audit_meta = obs.get("audit_meta")
    if audit_meta is not None:
        if not isinstance(audit_meta, dict):
            return _fail(
                "T1_BOOT_AND_SUPERVISED_READY",
                "AUDIT_ORDER_VIOLATION",
                "audit_meta must be a JSON object when supplied",
                1,
                base_report,
                expected="audit_meta_object",
            )
        cap = audit_meta.get("capacity")
        if type(cap) is not int or cap < 1 or cap > AUDIT_RING_CAPACITY or len(audit_ring) > cap:
            return _fail(
                "T1_BOOT_AND_SUPERVISED_READY",
                "AUDIT_RING_OVERFLOW",
                f"invalid audit_meta.capacity={cap!r} for ring len={len(audit_ring)}",
                1,
                base_report,
                expected=f"1<=capacity<={AUDIT_RING_CAPACITY}",
            )
        gap_flag = audit_meta.get("gap_detected")
        trunc_flag = audit_meta.get("truncated")
        dropped = audit_meta.get("dropped_events", 0)
        if type(gap_flag) is not bool or type(trunc_flag) is not bool or type(dropped) is not int or dropped < 0:
            return _fail(
                "T1_BOOT_AND_SUPERVISED_READY",
                "AUDIT_ORDER_VIOLATION",
                f"audit_meta requires boolean gap_detected/truncated and non-negative int dropped_events: {audit_meta}",
                1,
                base_report,
                expected="valid_audit_meta_indicators",
            )
        if gap_flag or dropped > 0:
            coverage_gaps.append(("AUDIT_SLICE_GAP", f"audit collector reported gap_detected={gap_flag} dropped_events={dropped}"))
        if trunc_flag:
            coverage_gaps.append(("AUDIT_TRUNCATED", "audit collector reported truncated bounded slice"))
        if audit_meta.get("budget_exhausted") is True:
            coverage_gaps.append(("AUDIT_BUDGET_EXHAUSTED", "audit collector reported budget exhaustion"))
        if audit_meta.get("observation_enabled") is False:
            coverage_gaps.append(("OBSERVATION_OFF_SWITCH", "audit observation off switch was active"))
        if audit_meta.get("clock_skew_detected") is True:
            coverage_gaps.append(("AUDIT_CLOCK_SKEW_UNWITNESSED", "audit collector reported unresolved clock skew"))

    # Role-agnostic per-service lifecycle replay over the ordered restricted audit ring (fos-nfxov).
    prev_seq = -1
    ready_gen1: set[str] = set()
    svc_cur_state: dict[str, str] = {s: "unstarted" for s in REQUIRED_SERVICES}
    svc_cur_gen: dict[str, int] = {s: 0 for s in REQUIRED_SERVICES}
    svc_timeline: dict[str, list[tuple[int, str, int]]] = {s: [] for s in REQUIRED_SERVICES}
    svc_ready_gens: dict[str, set[int]] = {s: set() for s in REQUIRED_SERVICES}
    svc_stopped_gens: dict[str, set[int]] = {s: set() for s in REQUIRED_SERVICES}
    svc_stopped_seqs: dict[str, dict[int, int]] = {s: {} for s in REQUIRED_SERVICES}
    svc_closed_gens: dict[str, set[int]] = {s: set() for s in REQUIRED_SERVICES}
    svc_refusals: dict[str, list[tuple[int, int]]] = {s: [] for s in REQUIRED_SERVICES}
    svc_dispatches: dict[str, list[dict[str, Any]]] = {s: [] for s in REQUIRED_SERVICES}
    deferred_lifecycle_errors: list[tuple[int, str, str, str, int, int]] = []

    for ev in audit_ring:
        if not isinstance(ev, dict):
            return _fail(
                "T1_BOOT_AND_SUPERVISED_READY",
                "AUDIT_ORDER_VIOLATION",
                "non-object entry in restricted audit ring",
                1,
                base_report,
                expected="audit_ring_objects",
            )
        seq = ev.get("seq")
        if type(seq) is not int or seq <= prev_seq:
            return _fail(
                "T1_BOOT_AND_SUPERVISED_READY",
                "AUDIT_ORDER_VIOLATION",
                f"non-monotonic audit ring sequence {seq} after {prev_seq}",
                1,
                base_report,
                expected="strictly_monotonic_audit_seq",
            )
        prev_seq = seq
        if ev.get("boot_id") != boot_id:
            return _fail(
                "T1_BOOT_AND_SUPERVISED_READY",
                "BOOT_ID_MISMATCH",
                f"audit event seq={seq} carries foreign boot_id={ev.get('boot_id')!r}",
                1,
                base_report,
                expected=f"boot_id={boot_id}",
            )
        ev_type = ev.get("event")
        svc = ev.get("service")
        gen = ev.get("generation")

        if isinstance(svc, str) and svc in REQUIRED_SERVICES:
            if ev_type == "service_ready":
                if type(gen) is not int or gen < 1:
                    return _fail(
                        "T1_BOOT_AND_SUPERVISED_READY",
                        "LIFECYCLE_CONTRADICTION",
                        f"invalid generation {gen!r} on service_ready({svc}, seq={seq})",
                        1,
                        base_report,
                        expected="positive_int_generation",
                    )
                cur_st = svc_cur_state[svc]
                cur_g = svc_cur_gen[svc]
                if gen < cur_g:
                    deferred_lifecycle_errors.append((
                        seq,
                        "T6_SERVICE_RESTART_FRESH_GENERATION",
                        "STALE_SERVICE_GENERATION",
                        f"service_ready({svc}, gen={gen}, seq={seq}) regressed below gen={cur_g}",
                        6,
                        gen,
                    ))
                    continue
                if gen == cur_g and cur_st in ("ready", "paused", "draining"):
                    deferred_lifecycle_errors.append((
                        seq,
                        "T1_BOOT_AND_SUPERVISED_READY",
                        "LIFECYCLE_CONTRADICTION",
                        f"duplicate service_ready({svc}, gen={gen}, seq={seq}) while state={cur_st}",
                        1,
                        gen,
                    ))
                    continue
                if gen > cur_g and cur_st in ("ready", "paused", "draining"):
                    deferred_lifecycle_errors.append((
                        seq,
                        "T6_SERVICE_RESTART_FRESH_GENERATION",
                        "OVERLAPPING_GENERATION",
                        f"service_ready({svc}, gen={gen}, seq={seq}) while predecessor gen={cur_g} still {cur_st}",
                        6,
                        gen,
                    ))
                    svc_ready_gens[svc].add(gen)
                    continue
                if cur_g > 0 and gen > cur_g + 1:
                    deferred_lifecycle_errors.append((
                        seq,
                        "T6_SERVICE_RESTART_FRESH_GENERATION",
                        "LIFECYCLE_CONTRADICTION",
                        f"service_ready({svc}, gen={gen}, seq={seq}) skipped generation after gen={cur_g}",
                        6,
                        gen,
                    ))
                    svc_ready_gens[svc].add(gen)
                    continue
                svc_cur_state[svc] = "ready"
                svc_cur_gen[svc] = gen
                svc_ready_gens[svc].add(gen)
                svc_timeline[svc].append((seq, "ready", gen))
                if gen == 1:
                    ready_gen1.add(svc)
            elif ev_type in ("service_paused", "service_draining"):
                target_st = "paused" if ev_type == "service_paused" else "draining"
                if type(gen) is not int or gen != svc_cur_gen[svc] or svc_cur_state[svc] not in ("ready", "paused"):
                    deferred_lifecycle_errors.append((
                        seq,
                        "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
                        "LIFECYCLE_CONTRADICTION",
                        f"{ev_type}({svc}, gen={gen}, seq={seq}) invalid from state={svc_cur_state[svc]} gen={svc_cur_gen[svc]}",
                        5,
                        _safe_int(gen),
                    ))
                    continue
                svc_cur_state[svc] = target_st
                svc_timeline[svc].append((seq, target_st, gen))
            elif ev_type == "service_stopped":
                if type(gen) is not int or gen != svc_cur_gen[svc] or svc_cur_state[svc] not in ("ready", "paused", "draining"):
                    deferred_lifecycle_errors.append((
                        seq,
                        "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
                        "LIFECYCLE_CONTRADICTION",
                        f"service_stopped({svc}, gen={gen}, seq={seq}) invalid from state={svc_cur_state[svc]} gen={svc_cur_gen[svc]}",
                        5,
                        _safe_int(gen),
                    ))
                    continue
                svc_cur_state[svc] = "stopped"
                svc_stopped_gens[svc].add(gen)
                svc_stopped_seqs[svc][gen] = seq
                svc_timeline[svc].append((seq, "stopped", gen))
            elif ev_type in ("service_closed", "predecessor_closed"):
                if type(gen) is not int or gen != svc_cur_gen[svc] or svc_cur_state[svc] not in ("stopped", "draining"):
                    deferred_lifecycle_errors.append((
                        seq,
                        "T6_SERVICE_RESTART_FRESH_GENERATION",
                        "LIFECYCLE_CONTRADICTION",
                        f"{ev_type}({svc}, gen={gen}, seq={seq}) invalid from state={svc_cur_state[svc]} gen={svc_cur_gen[svc]}",
                        6,
                        _safe_int(gen),
                    ))
                    continue
                svc_cur_state[svc] = "closed"
                svc_closed_gens[svc].add(gen)
                svc_timeline[svc].append((seq, "closed", gen))
            elif ev_type == "retired_handle_refused":
                if type(gen) is not int or gen not in svc_stopped_gens[svc] or seq <= svc_stopped_seqs[svc][gen]:
                    deferred_lifecycle_errors.append((
                        seq,
                        "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
                        "LIFECYCLE_CONTRADICTION",
                        f"retired_handle_refused({svc}, gen={gen}, seq={seq}) without earlier service_stopped",
                        5,
                        _safe_int(gen),
                    ))
                    continue
                svc_refusals[svc].append((seq, gen))
            elif ev_type in ("service_receive", "service_send"):
                if type(gen) is not int or gen != svc_cur_gen[svc] or svc_cur_state[svc] != "ready":
                    deferred_lifecycle_errors.append((
                        seq,
                        "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
                        "DISPATCH_WHILE_INACTIVE",
                        f"{ev_type}({svc}, gen={gen}, seq={seq}) forbidden while state={svc_cur_state[svc]} cur_gen={svc_cur_gen[svc]}",
                        5,
                        _safe_int(gen),
                    ))
                    continue
                svc_dispatches[svc].append(ev)

    if isinstance(audit_meta, dict):
        first_s = audit_meta.get("first_seq")
        last_s = audit_meta.get("last_seq")
        if first_s is not None and not _int_eq(first_s, audit_ring[0]["seq"]):
            return _fail(
                "T1_BOOT_AND_SUPERVISED_READY",
                "AUDIT_ORDER_VIOLATION",
                f"audit_meta.first_seq={first_s!r} != audit_ring[0].seq={audit_ring[0]['seq']}",
                1,
                base_report,
                expected=f"first_seq={audit_ring[0]['seq']}",
            )
        if last_s is not None and not _int_eq(last_s, audit_ring[-1]["seq"]):
            return _fail(
                "T1_BOOT_AND_SUPERVISED_READY",
                "AUDIT_ORDER_VIOLATION",
                f"audit_meta.last_seq={last_s!r} != audit_ring[-1].seq={audit_ring[-1]['seq']}",
                1,
                base_report,
                expected=f"last_seq={audit_ring[-1]['seq']}",
            )

    def _flush_lifecycle_errors(up_to_seq: int | None = None, *, sync_frontier: int = 0) -> dict[str, Any] | None:
        for ev_seq, tr, code, detail, step_num, gen_val in deferred_lifecycle_errors:
            if up_to_seq is None or ev_seq <= up_to_seq:
                return _fail(
                    tr,
                    code,
                    detail,
                    step_num,
                    base_report,
                    owner_generation=gen_val,
                    sync_frontier=sync_frontier,
                    expected="valid_per_service_lifecycle_transition",
                )
        return None

    def _service_state_at(svc_name: str, query_seq: int) -> tuple[str, int]:
        st = "unstarted"
        g = 0
        for ev_seq, ev_st, ev_g in svc_timeline[svc_name]:
            if ev_seq <= query_seq:
                st = ev_st
                g = ev_g
            else:
                break
        return st, g

    def _service_active_throughout(
        svc_name: str, start_seq: int, end_seq: int, expected_gen: int
    ) -> tuple[bool, str, str]:
        st_start, g_start = _service_state_at(svc_name, start_seq)
        if st_start != "ready":
            return (
                False,
                "SERVICE_STOPPED_BEFORE_ROUND",
                f"{svc_name} is {st_start}(gen={g_start}) at seq={start_seq}; expected ready(gen={expected_gen})",
            )
        if g_start != expected_gen:
            return (
                False,
                "STALE_SERVICE_GENERATION",
                f"{svc_name} generation at seq={start_seq} is {g_start}; expected {expected_gen}",
            )
        for ev_seq, ev_st, ev_g in svc_timeline[svc_name]:
            if start_seq < ev_seq <= end_seq and (ev_st != "ready" or ev_g != expected_gen):
                return (
                    False,
                    "SERVICE_STOPPED_DURING_ROUND",
                    f"{svc_name} transitioned to {ev_st}(gen={ev_g}) at seq={ev_seq} during [{start_seq}, {end_seq}]",
                )
        return True, "", ""

    def _validate_send_witness(
        round_name: str,
        step_num: int,
        transition: str,
        witness: Any,
        *,
        issued_seq: int,
        write_seq: int,
        echo_rx_seq: int,
        expected_gens: dict[str, int],
    ) -> dict[str, Any] | None:
        if witness is None:
            return None
        if not isinstance(witness, dict):
            return _fail(
                transition,
                "INVALID_SEND_WITNESS",
                f"{round_name}.send_witness must be a JSON object",
                step_num,
                base_report,
                expected="send_witness_object",
            )
        w_svc = witness.get("service")
        w_gen = witness.get("generation")
        w_boot = witness.get("boot_id")
        if w_boot is not None and w_boot != boot_id:
            return _fail(
                transition,
                "BOOT_ID_MISMATCH",
                f"{round_name} send_witness boot_id={w_boot!r} != {boot_id!r}",
                step_num,
                base_report,
                expected=f"boot_id={boot_id}",
            )
        if not isinstance(w_svc, str) or w_svc not in REQUIRED_SERVICES:
            return _fail(
                transition,
                "INVALID_SEND_WITNESS",
                f"{round_name} send_witness references unknown service {w_svc!r}",
                step_num,
                base_report,
                expected=f"service in {REQUIRED_SERVICES}",
            )
        if not _int_eq(w_gen, expected_gens[w_svc]):
            return _fail(
                transition,
                "STALE_SERVICE_GENERATION",
                f"{round_name} send_witness({w_svc}) gen={w_gen!r} != expected {expected_gens[w_svc]}",
                step_num,
                base_report,
                owner_generation=_safe_int(w_gen),
                expected=f"{w_svc}.gen={expected_gens[w_svc]}",
            )
        rx_ts = witness.get("receive_ts")
        tx_ts = witness.get("send_ts")
        rx_seq = witness.get("receive_seq")
        tx_seq = witness.get("send_seq")
        causal_witness = witness.get("causal_witness")
        if (
            rx_ts is not None
            and tx_ts is not None
            and rx_ts == tx_ts
            and not (type(rx_seq) is int and type(tx_seq) is int and rx_seq < tx_seq)
            and not (isinstance(causal_witness, str) and causal_witness.strip())
        ):
            return _fail(
                transition,
                "INCOMPARABLE_TIMESTAMP_NO_WITNESS",
                f"{round_name} send_witness has tied/incomparable timestamps ({rx_ts}=={tx_ts}) without causal ordering witness",
                step_num,
                base_report,
                owner_generation=expected_gens[w_svc],
                expected="receive_seq<send_seq or causal_witness",
            )
        if witness.get("recorder_lost_send") is True or tx_seq is None:
            # Check if client entry write_seq is distinct from missing service-side send_seq.
            coverage_gaps.append((
                "OWNERSHIP_UNPROVEN_MISSING_SEND_WITNESS",
                f"{round_name} service-side send witness for {w_svc} missing (client write_seq={write_seq} cannot substitute)",
            ))
            return None
        if type(rx_seq) is not int or type(tx_seq) is not int or rx_seq < issued_seq or tx_seq <= rx_seq:
            return _fail(
                transition,
                "INVALID_SEND_WITNESS",
                f"{round_name} send_witness order invalid: issued={issued_seq} rx={rx_seq} tx={tx_seq}",
                step_num,
                base_report,
                owner_generation=expected_gens[w_svc],
                expected="issued_seq <= receive_seq < send_seq",
            )
        st_rx, g_rx = _service_state_at(w_svc, rx_seq)
        st_tx, g_tx = _service_state_at(w_svc, tx_seq)
        if st_rx != "ready" or g_rx != expected_gens[w_svc] or st_tx != "ready" or g_tx != expected_gens[w_svc]:
            return _fail(
                transition,
                "DISPATCH_WHILE_INACTIVE",
                f"{round_name} send_witness({w_svc}) dispatched while inactive: at rx={st_rx}(g{g_rx}), at tx={st_tx}(g{g_tx})",
                step_num,
                base_report,
                owner_generation=expected_gens[w_svc],
                expected=f"{w_svc} ready(gen={expected_gens[w_svc]}) at receive and send",
            )
        # Allow earlier completed send before a later stop + subsequent observation (`tx_seq <= obs_seq`)!
        obs_seq = witness.get("observed_seq", echo_rx_seq)
        if type(obs_seq) is not int or obs_seq < tx_seq:
            return _fail(
                transition,
                "INVALID_SEND_WITNESS",
                f"{round_name} send_witness observed_seq={obs_seq} precedes send_seq={tx_seq}",
                step_num,
                base_report,
                owner_generation=expected_gens[w_svc],
                expected="send_seq <= observed_seq",
            )
        return None

    missing_svcs = [s for s in REQUIRED_SERVICES if s not in ready_gen1]
    if missing_svcs:
        return _fail(
            "T1_BOOT_AND_SUPERVISED_READY",
            "MISSING_SUPERVISED_SERVICES",
            f"services not ready at generation 1: {missing_svcs}",
            1,
            base_report,
            expected=f"ready_services={list(REQUIRED_SERVICES)}",
        )

    init_ready_seq = max(
        ev["seq"]
        for ev in audit_ring
        if ev.get("event") == "service_ready"
        and _int_eq(ev.get("generation"), 1)
        and ev.get("service") in REQUIRED_SERVICES
    )

    # --- T2: Round 1 fresh peer challenge + HTTP consumption ---
    p1 = _dict_or_empty(peer.get("round1"))
    c1 = _dict_or_empty(client.get("round1"))
    d1 = _dict_or_empty(disk.get("round1"))

    if p1.get("boot_id") != boot_id or c1.get("boot_id") != boot_id:
        return _fail(
            "T2_ROUND1_FRESH_HTTP_CHALLENGE",
            "BOOT_ID_MISMATCH",
            f"round1 boot_id mismatch: peer={p1.get('boot_id')!r}, client={c1.get('boot_id')!r}",
            2,
            base_report,
            owner_generation=1,
            expected=f"boot_id={boot_id}",
        )

    if (
        p1.get("nonce") != nonce1_expected
        or c1.get("nonce") != nonce1_expected
        or not isinstance(nonce1_expected, str)
        or not nonce1_expected.strip()
    ):
        return _fail(
            "T2_ROUND1_FRESH_HTTP_CHALLENGE",
            "STALE_NONCE",
            f"round1 nonce mismatch: expected={nonce1_expected!r}, peer={p1.get('nonce')!r}, client={c1.get('nonce')!r}",
            2,
            base_report,
            owner_generation=1,
            expected=f"nonce={nonce1_expected}",
        )

    if type(p1.get("issued_seq")) is not int or p1["issued_seq"] <= init_ready_seq:
        return _fail(
            "T2_ROUND1_FRESH_HTTP_CHALLENGE",
            "PRECOMPUTED_CHALLENGE",
            f"round1 challenge issued_seq={p1.get('issued_seq')} not after init_ready_seq={init_ready_seq}",
            2,
            base_report,
            owner_generation=1,
            expected=f"issued_seq>{init_ready_seq}",
        )

    # Every required service must actually be ready at generation 1 when Round 1 starts!
    r1_end_seq = p1.get("echo_rx_seq") if type(p1.get("echo_rx_seq")) is int else p1["issued_seq"]
    lc_err_r1 = _flush_lifecycle_errors(r1_end_seq)
    if lc_err_r1 is not None:
        return lc_err_r1
    for svc_name in REQUIRED_SERVICES:
        ok_svc, err_code, err_detail = _service_active_throughout(svc_name, p1["issued_seq"], r1_end_seq, 1)
        if not ok_svc:
            return _fail(
                "T2_ROUND1_FRESH_HTTP_CHALLENGE",
                err_code,
                f"round1 lifecycle violation: {err_detail}",
                2,
                base_report,
                owner_generation=1,
                expected=f"{svc_name} ready(gen=1) throughout round1",
            )

    r1_witness_err = _validate_send_witness(
        "round1",
        2,
        "T2_ROUND1_FRESH_HTTP_CHALLENGE",
        c1.get("send_witness"),
        issued_seq=p1["issued_seq"],
        write_seq=_safe_int(c1.get("write_seq")),
        echo_rx_seq=r1_end_seq,
        expected_gens={s: 1 for s in REQUIRED_SERVICES},
    )
    if r1_witness_err is not None:
        return r1_witness_err

    if not _int_eq(c1.get("owner_generation"), 1) or not _int_eq(p1.get("service_generation"), 1):
        return _fail(
            "T2_ROUND1_FRESH_HTTP_CHALLENGE",
            "STALE_SERVICE_GENERATION",
            f"round1 expected gen=1, got client={c1.get('owner_generation')}, peer={p1.get('service_generation')}",
            2,
            base_report,
            owner_generation=_safe_int(c1.get("owner_generation")),
            expected="owner_generation=1",
        )

    expected_body1 = make_challenge_body(boot_id, 1, nonce1_expected)
    expected_sha1 = sha256_hex(expected_body1)
    expected_len1 = len(expected_body1)

    if (
        not _int_eq(p1.get("http_status"), 200)
        or not _int_eq(p1.get("http_sent_len"), expected_len1)
        or p1.get("http_sent_sha256") != expected_sha1
        or not _int_eq(c1.get("http_status"), 200)
        or not _int_eq(c1.get("http_received_len"), expected_len1)
        or c1.get("http_received_sha256") != expected_sha1
    ):
        return _fail(
            "T2_ROUND1_FRESH_HTTP_CHALLENGE",
            "STALE_PEER_RESPONSE",
            "round1 HTTP response len/digest/status disagrees with fresh challenge body",
            2,
            base_report,
            owner_generation=1,
            sent_len=_safe_int(p1.get("http_sent_len")),
            received_len=_safe_int(c1.get("http_received_len")),
            sent_sha256=str(p1.get("http_sent_sha256", "")),
            received_sha256=str(c1.get("http_received_sha256", "")),
            expected=f"http_200 len={expected_len1} sha256={expected_sha1}",
        )

    # --- T3: Round 1 ext4 write, sync_frontier ordering, and independent second disk-cut reader ---
    write1_seq = c1.get("write_seq")
    sync1_frontier = c1.get("sync_frontier")
    if (
        type(write1_seq) is not int
        or type(sync1_frontier) is not int
        or write1_seq <= p1["issued_seq"]
        or sync1_frontier <= write1_seq
    ):
        return _fail(
            "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT",
            "EARLY_SYNC",
            f"round1 sync_frontier={sync1_frontier} must be strictly after write_seq={write1_seq}",
            3,
            base_report,
            owner_generation=1,
            sync_frontier=_safe_int(sync1_frontier),
            expected="issued_seq < write_seq < sync_frontier",
        )

    if d1.get("file_present") is not True:
        return _fail(
            "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT",
            "SKIPPED_DURABLE_WRITE",
            f"independent disk reader saw no durable file at cut (present={d1.get('file_present')})",
            3,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected=f"disk_file len={expected_len1} sha256={expected_sha1}",
        )

    if d1.get("boot_id") != boot_id:
        return _fail(
            "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT",
            "BOOT_ID_MISMATCH",
            f"round1 disk reader saw boot_id={d1.get('boot_id')!r} (expected {boot_id!r})",
            3,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected=f"disk.boot_id={boot_id}",
        )

    if not _int_eq(d1.get("owner_generation"), 1):
        return _fail(
            "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT",
            "STALE_SERVICE_GENERATION",
            f"round1 disk reader saw owner_generation={d1.get('owner_generation')!r}",
            3,
            base_report,
            owner_generation=_safe_int(d1.get("owner_generation")),
            sync_frontier=sync1_frontier,
            expected="disk.owner_generation=1",
        )

    if not _int_eq(d1.get("sync_frontier"), sync1_frontier):
        return _fail(
            "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT",
            "EARLY_SYNC",
            f"disk cut sync_frontier={d1.get('sync_frontier')} != client sync_frontier={sync1_frontier}",
            3,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected=f"disk.sync_frontier={sync1_frontier}",
        )

    if not _int_eq(d1.get("file_len"), expected_len1) or d1.get("file_sha256") != expected_sha1:
        return _fail(
            "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT",
            "SKIPPED_DURABLE_WRITE",
            f"independent disk reader mismatch: present={d1.get('file_present')}, len={d1.get('file_len')}, sha256={d1.get('file_sha256')}",
            3,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected=f"disk_file len={expected_len1} sha256={expected_sha1}",
        )

    # --- T4: Round 1 reopen from mounted ext4 + TCP echo independently verified at peer ---
    reopen1_seq = c1.get("reopen_seq")
    echo1_tx_seq = c1.get("echo_tx_seq")
    echo1_rx_seq = p1.get("echo_rx_seq")
    if (
        type(reopen1_seq) is not int
        or type(echo1_tx_seq) is not int
        or type(echo1_rx_seq) is not int
        or reopen1_seq < sync1_frontier
        or echo1_tx_seq <= reopen1_seq
        or echo1_rx_seq < echo1_tx_seq
    ):
        return _fail(
            "T4_ROUND1_REOPEN_AND_TCP_ECHO",
            "EARLY_SYNC",
            f"round1 reopen/echo ordering invalid: sync={sync1_frontier} reopen={reopen1_seq} tx={echo1_tx_seq} rx={echo1_rx_seq}",
            4,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected="sync_frontier <= reopen_seq < echo_tx_seq <= echo_rx_seq",
        )

    if type(p1.get("echo_packets")) is not int or p1["echo_packets"] < 1:
        return _fail(
            "T4_ROUND1_REOPEN_AND_TCP_ECHO",
            "PLAUSIBLE_SUCCESS_NO_PACKET",
            f"client reported round1 success but isolated peer observed echo_packets={p1.get('echo_packets')}",
            4,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            sent_len=_safe_int(c1.get("echo_sent_len")),
            received_len=_safe_int(p1.get("echo_received_len")),
            sent_sha256=str(c1.get("echo_sent_sha256", "")),
            received_sha256=str(p1.get("echo_received_sha256", "")),
            expected="peer.echo_packets>=1",
        )

    if (
        not _int_eq(c1.get("echo_sent_len"), expected_len1)
        or c1.get("echo_sent_sha256") != expected_sha1
        or not _int_eq(p1.get("echo_received_len"), expected_len1)
        or p1.get("echo_received_sha256") != expected_sha1
    ):
        return _fail(
            "T4_ROUND1_REOPEN_AND_TCP_ECHO",
            "ECHO_DIGEST_MISMATCH",
            "round1 TCP echo bytes at client/peer disagree with synced disk cut",
            4,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            sent_len=_safe_int(c1.get("echo_sent_len")),
            received_len=_safe_int(p1.get("echo_received_len")),
            sent_sha256=str(c1.get("echo_sent_sha256", "")),
            received_sha256=str(p1.get("echo_received_sha256", "")),
            expected=f"echo len={expected_len1} sha256={expected_sha1}",
        )

    # --- T5: Supervised service stop, pending outcome preservation, retired gen-1 handle refusal ---
    restart = _dict_or_empty(obs.get("restart"))
    target_svc = restart.get("service")
    stop_seq = restart.get("stop_seq")
    probe = _dict_or_empty(restart.get("retired_probe"))
    d_stop = _dict_or_empty(disk.get("post_stop"))
    p_stop = _dict_or_empty(peer.get("post_stop"))

    if (
        target_svc not in RESTARTABLE_SERVICES
        or type(stop_seq) is not int
        or stop_seq <= echo1_rx_seq
    ):
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "LOST_RESTART",
            f"missing controlled stop for supervised service after round1 (service={target_svc!r}, stop_seq={stop_seq})",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected=f"controlled_stop seq>{echo1_rx_seq}",
        )

    # Role-agnostic single-restart target validation: derive restarted service(s) independently
    # from the replayed audit ring and keep all unaffected services strictly at generation 1!
    restarted_from_audit = [
        s for s in REQUIRED_SERVICES
        if (1 in svc_stopped_gens[s]) or any(g > 1 for g in svc_ready_gens[s])
    ]
    if len(restarted_from_audit) > 1:
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "AMBIGUOUS_RESTART_TARGET",
            f"multiple services changed generation in single-restart fixture: {restarted_from_audit}",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected=f"single restarted service={target_svc}",
        )
    if len(restarted_from_audit) == 1 and restarted_from_audit[0] != target_svc:
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "RESTART_TARGET_MISMATCH",
            f"audit ring restarted {restarted_from_audit[0]!r}, but restart metadata claims {target_svc!r}",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected=f"restarted_service={target_svc}",
        )

    has_stop_audit = any(
        ev.get("event") == "service_stopped"
        and ev.get("service") == target_svc
        and _int_eq(ev.get("generation"), 1)
        and _int_eq(ev.get("seq"), stop_seq)
        for ev in audit_ring
    )
    if not has_stop_audit:
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "LOST_RESTART",
            f"audit ring missing service_stopped(service={target_svc}, gen=1, seq={stop_seq})",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected="audit_ring.service_stopped(gen=1)",
        )

    if (
        not _int_eq(probe.get("handle_generation"), 1)
        or probe.get("refused") is not True
        or probe.get("error_code") not in ALLOWED_RETIRED_REFUSAL_CODES
        or type(probe.get("seq")) is not int
        or probe["seq"] <= stop_seq
    ):
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "RETIRED_HANDLE_ACCEPTED",
            f"retired generation-1 handle probe was not refused cleanly: {probe}",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected="retired_handle refused with typed stale/revoked error",
        )

    has_refused_audit = any(
        ev.get("event") == "retired_handle_refused"
        and ev.get("service") == target_svc
        and _int_eq(ev.get("generation"), 1)
        and _int_eq(ev.get("seq"), probe["seq"])
        for ev in audit_ring
    )
    if not has_refused_audit:
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "RETIRED_HANDLE_ACCEPTED",
            f"audit ring missing retired_handle_refused(service={target_svc}, gen=1, seq={probe['seq']})",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected="audit_ring.retired_handle_refused(gen=1)",
        )

    if (
        d_stop.get("boot_id") != boot_id
        or d_stop.get("file_sha256") != expected_sha1
        or not _int_eq(d_stop.get("sync_frontier"), sync1_frontier)
    ):
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "RETIRED_HANDLE_DISK_MUTATION",
            "disk cut changed during retired-handle probe after service stop",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected=f"disk unchanged sha256={expected_sha1} sync={sync1_frontier}",
        )

    if "boot_id" in p_stop and p_stop["boot_id"] != boot_id:
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "BOOT_ID_MISMATCH",
            f"peer post_stop carries foreign boot_id={p_stop.get('boot_id')!r}",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected=f"boot_id={boot_id}",
        )

    if not _int_eq(p_stop.get("packets_received"), 0):
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "RETIRED_HANDLE_PACKET_LEAK",
            f"isolated peer received {p_stop.get('packets_received')} packet(s) from retired handle",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected="peer.post_stop.packets_received=0",
        )

    pending = _dict_or_empty(restart.get("pending_outcome"))
    if (
        not isinstance(pending.get("id"), str)
        or not pending["id"].strip()
        or pending.get("preserved") is not True
        or pending.get("silent_resubmit") is not False
        or not _int_eq(pending.get("dispatch_count"), 1)
    ):
        return _fail(
            "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
            "PENDING_OUTCOME_VIOLATION",
            f"pending outcome lost or silently resubmitted across stop/restart: {pending}",
            5,
            base_report,
            owner_generation=1,
            sync_frontier=sync1_frontier,
            expected="pending_outcome preserved=true silent_resubmit=false dispatch_count=1",
        )

    # Optional separately funded broker settlement across closure (Plan B1 / fos-nfxov AC #6):
    # may settle an earlier completed dispatch ONCE without originating new requests or using old authority.
    broker = restart.get("broker_settlement")
    if broker is not None:
        if not isinstance(broker, dict):
            return _fail(
                "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
                "BROKER_SETTLEMENT_VIOLATION",
                "restart.broker_settlement must be a JSON object",
                5,
                base_report,
                owner_generation=1,
                sync_frontier=sync1_frontier,
                expected="broker_settlement_object",
            )
        if broker.get("originated_new_request") is True or broker.get("used_old_authority") is True:
            return _fail(
                "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
                "BROKER_ORIGINATED_NEW_REQUEST",
                f"broker settlement illegally originated new request or used old authority: {broker}",
                5,
                base_report,
                owner_generation=1,
                sync_frontier=sync1_frontier,
                expected="originated_new_request=false used_old_authority=false",
            )
        old_reg_for_broker = restart.get("old_region_id")
        if (
            type(broker.get("owner_region_id")) is not int
            or broker.get("owner_region_id") == old_reg_for_broker
            or type(broker.get("funding_budget")) is not int
            or broker["funding_budget"] <= 0
            or not isinstance(broker.get("purpose"), str)
            or not broker["purpose"].strip()
            or not isinstance(broker.get("original_intent_id"), str)
            or not broker["original_intent_id"].strip()
            or type(broker.get("original_send_seq")) is not int
            or broker["original_send_seq"] >= stop_seq
            or type(broker.get("settlement_seq")) is not int
            or broker["settlement_seq"] <= stop_seq
            or broker.get("debt_settled") is not True
            or not _int_eq(broker.get("settlement_count"), 1)
        ):
            return _fail(
                "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY",
                "BROKER_SETTLEMENT_VIOLATION",
                f"invalid separately funded broker settlement: {broker}",
                5,
                base_report,
                owner_generation=1,
                sync_frontier=sync1_frontier,
                expected="separately_funded_single_settlement_of_prior_send",
            )

    # --- T6: Clean predecessor closure and fresh generation-2 replacement startup ---
    new_gen = restart.get("new_generation")
    old_region = restart.get("old_region_id")
    new_region = restart.get("new_region_id")
    restart_ready_seq = restart.get("restart_ready_seq")
    if (
        not _int_eq(new_gen, 2)
        or type(old_region) is not int
        or type(new_region) is not int
        or new_region == old_region
        or restart.get("predecessor_closed") is not True
        or not _int_eq(restart.get("max_concurrent_instances"), 1)
        or type(restart_ready_seq) is not int
        or restart_ready_seq <= probe["seq"]
    ):
        return _fail(
            "T6_SERVICE_RESTART_FRESH_GENERATION",
            "LOST_RESTART",
            f"replacement service restart missing fresh generation/region closure: {restart}",
            6,
            base_report,
            owner_generation=_safe_int(new_gen),
            sync_frontier=sync1_frontier,
            expected="predecessor_closed=true new_generation=2 new_region!=old_region",
        )

    has_restart_audit = any(
        ev.get("event") == "service_ready"
        and ev.get("service") == target_svc
        and _int_eq(ev.get("generation"), 2)
        and _int_eq(ev.get("seq"), restart_ready_seq)
        for ev in audit_ring
    )
    if not has_restart_audit:
        return _fail(
            "T6_SERVICE_RESTART_FRESH_GENERATION",
            "LOST_RESTART",
            f"audit ring missing service_ready(service={target_svc}, gen=2, seq={restart_ready_seq})",
            6,
            base_report,
            owner_generation=2,
            sync_frontier=sync1_frontier,
            expected="audit_ring.service_ready(gen=2)",
        )

    lc_err_t6 = _flush_lifecycle_errors(restart_ready_seq, sync_frontier=sync1_frontier)
    if lc_err_t6 is not None:
        return lc_err_t6

    # --- T7: Round 2 distinct challenge after restart under generation 2 ---
    p2 = _dict_or_empty(peer.get("round2"))
    c2 = _dict_or_empty(client.get("round2"))
    d2 = _dict_or_empty(disk.get("round2"))

    if (
        not isinstance(nonce2_expected, str)
        or not nonce2_expected.strip()
        or nonce2_expected == nonce1_expected
        or p2.get("nonce") != nonce2_expected
        or c2.get("nonce") != nonce2_expected
    ):
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "STALE_NONCE",
            f"round2 requires distinct fresh nonce!=round1: expected={nonce2_expected!r}, peer={p2.get('nonce')!r}, client={c2.get('nonce')!r}",
            7,
            base_report,
            owner_generation=2,
            sync_frontier=sync1_frontier,
            expected=f"distinct nonce={nonce2_expected}",
        )

    if d2.get("file_present") is not True:
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "SKIPPED_DURABLE_WRITE",
            "round2 independent disk reader saw no durable file at post-restart cut",
            7,
            base_report,
            owner_generation=2,
            sync_frontier=sync1_frontier,
            expected="disk_file present=true",
        )

    if p2.get("boot_id") != boot_id or c2.get("boot_id") != boot_id or d2.get("boot_id") != boot_id:
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "BOOT_ID_MISMATCH",
            f"round2 boot_id mismatch: peer={p2.get('boot_id')!r}, client={c2.get('boot_id')!r}, disk={d2.get('boot_id')!r}",
            7,
            base_report,
            owner_generation=2,
            sync_frontier=sync1_frontier,
            expected=f"boot_id={boot_id}",
        )

    if (
        not _int_eq(c2.get("owner_generation"), 2)
        or not _int_eq(p2.get("service_generation"), 2)
        or not _int_eq(d2.get("owner_generation"), 2)
    ):
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "STALE_SERVICE_GENERATION",
            f"round2 must run under generation 2: client={c2.get('owner_generation')}, peer={p2.get('service_generation')}, disk={d2.get('owner_generation')}",
            7,
            base_report,
            owner_generation=_safe_int(c2.get("owner_generation")),
            sync_frontier=sync1_frontier,
            expected="owner_generation=2",
        )

    if type(p2.get("issued_seq")) is not int or p2["issued_seq"] <= restart_ready_seq:
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "PRECOMPUTED_CHALLENGE",
            f"round2 challenge issued_seq={p2.get('issued_seq')} not after restart_ready_seq={restart_ready_seq}",
            7,
            base_report,
            owner_generation=2,
            sync_frontier=sync1_frontier,
            expected=f"issued_seq>{restart_ready_seq}",
        )

    # Replay the ordered per-service lifecycle across Round 2 (fos-nfxov):
    # - `target_svc` MUST be ready at generation 2 at `p2.issued_seq` AND remain ready throughout
    #   Round 2 (catching an extra `service_stopped(target, gen=2)` after ready and before Round 2!).
    # - Every unaffected service (`svc != target_svc`) MUST remain ready at generation 1!
    expected_r2_gens = {s: (2 if s == target_svc else 1) for s in REQUIRED_SERVICES}
    r2_end_seq = p2.get("echo_rx_seq") if type(p2.get("echo_rx_seq")) is int else p2["issued_seq"]
    for svc_name in REQUIRED_SERVICES:
        ok_svc, err_code, err_detail = _service_active_throughout(
            svc_name, p2["issued_seq"], r2_end_seq, expected_r2_gens[svc_name]
        )
        if not ok_svc:
            return _fail(
                "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
                err_code,
                f"round2 lifecycle violation: {err_detail}",
                7,
                base_report,
                owner_generation=expected_r2_gens[svc_name],
                sync_frontier=sync1_frontier,
                expected=f"{svc_name} ready(gen={expected_r2_gens[svc_name]}) throughout round2",
            )

    # If per-role generation maps are supplied on Round 2, validate every unaffected role stays gen 1!
    for src_label, src_obj in (("client.round2", c2), ("peer.round2", p2), ("disk_reader.round2", d2)):
        role_gens = src_obj.get("service_generations")
        if role_gens is not None:
            if not isinstance(role_gens, dict):
                return _fail(
                    "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
                    "STALE_SERVICE_GENERATION",
                    f"{src_label}.service_generations must be a dict",
                    7,
                    base_report,
                    owner_generation=2,
                    sync_frontier=sync1_frontier,
                    expected=f"service_generations={expected_r2_gens}",
                )
            for role_name, want_g in expected_r2_gens.items():
                if role_name in role_gens and not _int_eq(role_gens[role_name], want_g):
                    return _fail(
                        "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
                        "STALE_SERVICE_GENERATION",
                        f"{src_label}.service_generations[{role_name!r}]={role_gens[role_name]!r} != expected {want_g} (target={target_svc})",
                        7,
                        base_report,
                        owner_generation=_safe_int(role_gens[role_name]),
                        sync_frontier=sync1_frontier,
                        expected=f"{role_name}={want_g}",
                    )

    r2_witness_err = _validate_send_witness(
        "round2",
        7,
        "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
        c2.get("send_witness"),
        issued_seq=p2["issued_seq"],
        write_seq=_safe_int(c2.get("write_seq")),
        echo_rx_seq=r2_end_seq,
        expected_gens=expected_r2_gens,
    )
    if r2_witness_err is not None:
        return r2_witness_err

    expected_body2 = make_challenge_body(boot_id, 2, nonce2_expected)
    expected_sha2 = sha256_hex(expected_body2)
    expected_len2 = len(expected_body2)

    if (
        not _int_eq(p2.get("http_status"), 200)
        or not _int_eq(p2.get("http_sent_len"), expected_len2)
        or p2.get("http_sent_sha256") != expected_sha2
        or not _int_eq(c2.get("http_status"), 200)
        or not _int_eq(c2.get("http_received_len"), expected_len2)
        or c2.get("http_received_sha256") != expected_sha2
    ):
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "STALE_PEER_RESPONSE",
            "round2 HTTP response disagrees with fresh post-restart challenge",
            7,
            base_report,
            owner_generation=2,
            sync_frontier=sync1_frontier,
            sent_len=_safe_int(p2.get("http_sent_len")),
            received_len=_safe_int(c2.get("http_received_len")),
            sent_sha256=str(p2.get("http_sent_sha256", "")),
            received_sha256=str(c2.get("http_received_sha256", "")),
            expected=f"http_200 len={expected_len2} sha256={expected_sha2}",
        )

    write2_seq = c2.get("write_seq")
    sync2_frontier = c2.get("sync_frontier")
    reopen2_seq = c2.get("reopen_seq")
    echo2_tx_seq = c2.get("echo_tx_seq")
    echo2_rx_seq = p2.get("echo_rx_seq")
    if (
        type(write2_seq) is not int
        or type(sync2_frontier) is not int
        or type(reopen2_seq) is not int
        or type(echo2_tx_seq) is not int
        or type(echo2_rx_seq) is not int
        or write2_seq <= p2["issued_seq"]
        or sync2_frontier <= write2_seq
        or sync2_frontier <= sync1_frontier
        or not _int_eq(d2.get("sync_frontier"), sync2_frontier)
        or reopen2_seq < sync2_frontier
        or echo2_tx_seq <= reopen2_seq
        or echo2_rx_seq < echo2_tx_seq
    ):
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "EARLY_SYNC",
            "round2 write/sync/reopen/echo sequence ordering invalid",
            7,
            base_report,
            owner_generation=2,
            sync_frontier=_safe_int(sync2_frontier, sync1_frontier),
            expected="sync1 < write2 < sync2 <= reopen2 < echo2_tx <= echo2_rx",
        )

    if (
        d2.get("file_present") is not True
        or not _int_eq(d2.get("file_len"), expected_len2)
        or d2.get("file_sha256") != expected_sha2
    ):
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "SKIPPED_DURABLE_WRITE",
            "round2 independent disk reader mismatch at post-restart durability cut",
            7,
            base_report,
            owner_generation=2,
            sync_frontier=sync2_frontier,
            expected=f"disk_file len={expected_len2} sha256={expected_sha2}",
        )

    if type(p2.get("echo_packets")) is not int or p2["echo_packets"] < 1:
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "PLAUSIBLE_SUCCESS_NO_PACKET",
            f"round2 reported success but isolated peer observed echo_packets={p2.get('echo_packets')}",
            7,
            base_report,
            owner_generation=2,
            sync_frontier=sync2_frontier,
            sent_len=_safe_int(c2.get("echo_sent_len")),
            received_len=_safe_int(p2.get("echo_received_len")),
            sent_sha256=str(c2.get("echo_sent_sha256", "")),
            received_sha256=str(p2.get("echo_received_sha256", "")),
            expected="peer.round2.echo_packets>=1",
        )

    if (
        not _int_eq(c2.get("echo_sent_len"), expected_len2)
        or c2.get("echo_sent_sha256") != expected_sha2
        or not _int_eq(p2.get("echo_received_len"), expected_len2)
        or p2.get("echo_received_sha256") != expected_sha2
    ):
        return _fail(
            "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART",
            "ECHO_DIGEST_MISMATCH",
            "round2 TCP echo bytes disagree with synced disk cut",
            7,
            base_report,
            owner_generation=2,
            sync_frontier=sync2_frontier,
            sent_len=_safe_int(c2.get("echo_sent_len")),
            received_len=_safe_int(p2.get("echo_received_len")),
            sent_sha256=str(c2.get("echo_sent_sha256", "")),
            received_sha256=str(p2.get("echo_received_sha256", "")),
            expected=f"echo2 len={expected_len2} sha256={expected_sha2}",
        )

    # --- T8: Teardown, zero leaked obligations, and audit-volatile fixed serial codes ---
    if not isinstance(serial_lines, list) or not serial_lines:
        return _fail(
            "T8_TEARDOWN_AND_AUDIT_POSTURE",
            "NON_PUBLIC_SERIAL_CODE",
            "missing approved fixed public serial output lines",
            8,
            base_report,
            owner_generation=2,
            sync_frontier=sync2_frontier,
            sent_len=expected_len1 + expected_len2,
            received_len=expected_len1 + expected_len2,
            sent_sha256=expected_sha2,
            received_sha256=expected_sha2,
            expected="approved_public_serial_codes",
        )
    for line in serial_lines:
        if not isinstance(line, str) or line not in APPROVED_SERIAL_CODES:
            return _fail(
                "T8_TEARDOWN_AND_AUDIT_POSTURE",
                "NON_PUBLIC_SERIAL_CODE",
                f"unapproved serial line under audit-volatile posture: {line!r}",
                8,
                base_report,
                owner_generation=2,
                sync_frontier=sync2_frontier,
                sent_len=expected_len1 + expected_len2,
                received_len=expected_len1 + expected_len2,
                sent_sha256=expected_sha2,
                received_sha256=expected_sha2,
                expected="approved_public_serial_codes_only",
            )

    missing_serial = sorted(APPROVED_SERIAL_CODES - set(serial_lines))
    if missing_serial:
        return _fail(
            "T8_TEARDOWN_AND_AUDIT_POSTURE",
            "INCOMPLETE_SERIAL_TRACE",
            f"missing required approved serial codes: {missing_serial}",
            8,
            base_report,
            owner_generation=2,
            sync_frontier=sync2_frontier,
            sent_len=expected_len1 + expected_len2,
            received_len=expected_len1 + expected_len2,
            sent_sha256=expected_sha2,
            received_sha256=expected_sha2,
            expected="all_approved_public_serial_codes",
        )

    has_teardown_audit = any(
        ev.get("event") == "teardown_clean"
        and _int_eq(ev.get("generation"), 2)
        and type(ev.get("seq")) is int
        and ev["seq"] > echo2_rx_seq
        for ev in audit_ring
    )
    if not has_teardown_audit:
        return _fail(
            "T8_TEARDOWN_AND_AUDIT_POSTURE",
            "UNCLEAN_TEARDOWN",
            f"audit ring missing teardown_clean(gen=2, seq>{echo2_rx_seq})",
            8,
            base_report,
            owner_generation=2,
            sync_frontier=sync2_frontier,
            sent_len=expected_len1 + expected_len2,
            received_len=expected_len1 + expected_len2,
            sent_sha256=expected_sha2,
            received_sha256=expected_sha2,
            expected="audit_ring.teardown_clean(gen=2)",
        )

    if type(client.get("total_charge")) is not int or client["total_charge"] <= 0:
        return _fail(
            "T8_TEARDOWN_AND_AUDIT_POSTURE",
            "INVALID_BUDGET_CHARGE",
            f"client.total_charge must be a positive integer, got {client.get('total_charge')!r}",
            8,
            base_report,
            owner_generation=2,
            sync_frontier=sync2_frontier,
            sent_len=expected_len1 + expected_len2,
            received_len=expected_len1 + expected_len2,
            sent_sha256=expected_sha2,
            received_sha256=expected_sha2,
            expected="client.total_charge>0",
        )

    if (
        client.get("teardown") != "clean"
        or not _int_eq(client.get("leaked_obligations"), 0)
        or not _int_eq(client.get("surviving_gen1_handles"), 0)
    ):
        return _fail(
            "T8_TEARDOWN_AND_AUDIT_POSTURE",
            "UNCLEAN_TEARDOWN",
            f"teardown={client.get('teardown')!r} leaked={client.get('leaked_obligations')} surviving_gen1={client.get('surviving_gen1_handles')}",
            8,
            base_report,
            owner_generation=2,
            sync_frontier=sync2_frontier,
            sent_len=expected_len1 + expected_len2,
            received_len=expected_len1 + expected_len2,
            sent_sha256=expected_sha2,
            received_sha256=expected_sha2,
            expected="teardown=clean leaked_obligations=0 surviving_gen1_handles=0",
        )

    rep = dict(base_report)
    rep["step"] = 8
    rep["owner_generation"] = 2
    rep["sync_frontier"] = sync2_frontier
    rep["sent_len"] = expected_len1 + expected_len2
    rep["received_len"] = expected_len1 + expected_len2
    rep["sent_sha256"] = expected_sha2
    rep["received_sha256"] = expected_sha2
    rep["teardown"] = "clean"
    rep["restarted_service"] = target_svc
    rep["unaffected_services"] = sorted(s for s in REQUIRED_SERVICES if s != target_svc)
    rep["expected_round2_generations"] = expected_r2_gens

    lc_err_all = _flush_lifecycle_errors(None, sync_frontier=sync2_frontier)
    if lc_err_all is not None:
        return lc_err_all

    # Only after ZERO contradictions were found across T1..T8, withhold credit on missing coverage!
    if coverage_gaps:
        gap_code, gap_detail = coverage_gaps[0]
        rep["verdict"] = "did_not_run"
        rep["ownership_proven"] = False
        rep["first_mismatch_transition"] = "T8_TEARDOWN_AND_AUDIT_POSTURE"
        rep["first_mismatch_code"] = gap_code
        rep["expected"] = "complete_untruncated_witnessed_audit_slice"
        rep["actual"] = gap_detail
        rep["coverage_gaps"] = [{"code": c, "detail": d} for c, d in coverage_gaps]
        return rep

    rep["expected"] = "all_8_transitions_matched"
    rep["actual"] = "all_8_transitions_matched"
    rep["verdict"] = "passed"
    rep["ownership_proven"] = True
    rep["first_mismatch_transition"] = None
    rep["first_mismatch_code"] = None
    return rep


def build_valid_simulated_fixture(
    *,
    boot_id: str = "boot-sim-0001",
    nonce1: str = "nonce-r1-fresh-a1b2",
    nonce2: str = "nonce-r2-fresh-c3d4",
    granule: int = 4096,
    arch: str = "x86_64",
    restart_service: str = "ffsd",
) -> dict[str, Any]:
    """Build a canonical valid Simulated First-Breath four-source observation for unit controls."""
    body1 = make_challenge_body(boot_id, 1, nonce1)
    sha1 = sha256_hex(body1)
    len1 = len(body1)
    body2 = make_challenge_body(boot_id, 2, nonce2)
    sha2 = sha256_hex(body2)
    len2 = len(body2)
    return {
        "manifest": {
            "tree": "sim-fixture-tree",
            "run": "run-sim-fixture",
            "embedding": "Simulated",
            "architecture": arch,
            "boot_id": boot_id,
            "build_digest": sha256_hex(b"fos-nucleus-region-sim-build"),
            "fixture_digest": sha256_hex(b"fos-gmu0o.2-sim-fixture"),
            "granule": granule,
            "launch_route": "simulated-supervised-init",
            "replay_cmd": "python3 -IB scripts/g1_first_breath_correlator.py --unit",
        },
        "audit_ring": [
            {"seq": 1, "boot_id": boot_id, "event": "service_ready", "service": "blockd", "generation": 1},
            {"seq": 2, "boot_id": boot_id, "event": "service_ready", "service": "ffsd", "generation": 1},
            {"seq": 3, "boot_id": boot_id, "event": "service_ready", "service": "netd", "generation": 1},
            {"seq": 4, "boot_id": boot_id, "event": "service_ready", "service": "client", "generation": 1},
            {"seq": 11, "boot_id": boot_id, "event": "service_stopped", "service": restart_service, "generation": 1},
            {"seq": 12, "boot_id": boot_id, "event": "retired_handle_refused", "service": restart_service, "generation": 1},
            {"seq": 14, "boot_id": boot_id, "event": "service_ready", "service": restart_service, "generation": 2},
            {"seq": 24, "boot_id": boot_id, "event": "teardown_clean", "service": "init", "generation": 2},
        ],
        "serial_lines": [
            "FOS_BOOT_OK",
            "FOS_INIT_READY",
            "FOS_SVC_START",
            "FOS_SVC_READY",
            "FOS_REQ_HTTP_OK",
            "FOS_FS_SYNC_OK",
            "FOS_NET_ECHO_OK",
            "FOS_SVC_STOP",
            "FOS_HANDLE_REFUSED",
            "FOS_SVC_RESTART",
            "FOS_TEARDOWN_OK",
        ],
        "peer": {
            "round1": {
                "boot_id": boot_id,
                "service_generation": 1,
                "nonce": nonce1,
                "issued_seq": 5,
                "http_status": 200,
                "http_sent_len": len1,
                "http_sent_sha256": sha1,
                "echo_packets": 1,
                "echo_received_len": len1,
                "echo_received_sha256": sha1,
                "echo_rx_seq": 10,
            },
            "post_stop": {
                "packets_received": 0,
            },
            "round2": {
                "boot_id": boot_id,
                "service_generation": 2,
                "nonce": nonce2,
                "issued_seq": 15,
                "http_status": 200,
                "http_sent_len": len2,
                "http_sent_sha256": sha2,
                "echo_packets": 1,
                "echo_received_len": len2,
                "echo_received_sha256": sha2,
                "echo_rx_seq": 20,
            },
        },
        "disk_reader": {
            "round1": {
                "boot_id": boot_id,
                "owner_generation": 1,
                "sync_frontier": 7,
                "file_present": True,
                "file_len": len1,
                "file_sha256": sha1,
            },
            "post_stop": {
                "boot_id": boot_id,
                "sync_frontier": 7,
                "file_sha256": sha1,
            },
            "round2": {
                "boot_id": boot_id,
                "owner_generation": 2,
                "sync_frontier": 17,
                "file_present": True,
                "file_len": len2,
                "file_sha256": sha2,
            },
        },
        "client": {
            "total_charge": 12,
            "teardown": "clean",
            "leaked_obligations": 0,
            "surviving_gen1_handles": 0,
            "round1": {
                "boot_id": boot_id,
                "owner_generation": 1,
                "nonce": nonce1,
                "http_status": 200,
                "http_received_len": len1,
                "http_received_sha256": sha1,
                "write_seq": 6,
                "sync_frontier": 7,
                "reopen_seq": 8,
                "echo_tx_seq": 9,
                "echo_sent_len": len1,
                "echo_sent_sha256": sha1,
            },
            "round2": {
                "boot_id": boot_id,
                "owner_generation": 2,
                "nonce": nonce2,
                "http_status": 200,
                "http_received_len": len2,
                "http_received_sha256": sha2,
                "write_seq": 16,
                "sync_frontier": 17,
                "reopen_seq": 18,
                "echo_tx_seq": 19,
                "echo_sent_len": len2,
                "echo_sent_sha256": sha2,
            },
        },
        "restart": {
            "service": restart_service,
            "stop_seq": 11,
            "old_region_id": 2,
            "new_region_id": 6,
            "new_generation": 2,
            "predecessor_closed": True,
            "max_concurrent_instances": 1,
            "restart_ready_seq": 14,
            "retired_probe": {
                "seq": 12,
                "handle_generation": 1,
                "refused": True,
                "error_code": "REVOKED_AUTHORITY",
            },
            "pending_outcome": {
                "id": "pending-r1-receipt-0001",
                "preserved": True,
                "silent_resubmit": False,
                "dispatch_count": 1,
            },
        },
    }


def evaluate_prerequisites(
    *,
    nucleus_bin: Path | None,
    ffsd_bin: Path | None,
    native_guest_evidence: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Report prerequisite statuses honestly using passed / failed / did_not_run."""
    prereqs: dict[str, dict[str, Any]] = {
        "RTM.07": {"status": "did_not_run", "embedding": "Simulated", "reason": "nucleus_bin not supplied"},
        "NET.02": {"status": "did_not_run", "embedding": "Simulated", "reason": "nucleus_bin not supplied"},
        "GFT.07": {"status": "did_not_run", "embedding": "Simulated", "reason": "nucleus_bin not supplied"},
        "STO.05": {"status": "did_not_run", "embedding": "Hosted+Simulated", "reason": "ffsd_bin not supplied"},
        "FRM.Native": {
            "status": "did_not_run",
            "embedding": "Native",
            "reason": "native x86 QEMU boot prerequisite not supplied (kept strictly separate from Simulated)",
        },
    }
    if nucleus_bin is not None:
        if not nucleus_bin.is_file():
            for key in ("RTM.07", "NET.02", "GFT.07"):
                prereqs[key] = {"status": "did_not_run", "embedding": "Simulated", "reason": f"missing binary {nucleus_bin}"}
        else:
            for key, script in (
                ("RTM.07", ROOT / "scripts" / "test_rtm07_e2e.py"),
                ("NET.02", ROOT / "scripts" / "test_net02_e2e.py"),
                ("GFT.07", ROOT / "scripts" / "test_gft07_e2e.py"),
            ):
                if not script.is_file():
                    prereqs[key] = {"status": "did_not_run", "embedding": "Simulated", "reason": f"missing harness {script.name}"}
                    continue
                proc = subprocess.run(
                    [sys.executable, "-IB", str(script), "--bin", str(nucleus_bin)],
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                    timeout=90,
                    check=False,
                )
                prereqs[key] = {
                    "status": (
                        "passed"
                        if proc.returncode == 0
                        else ("did_not_run" if proc.returncode == 2 else "failed")
                    ),
                    "embedding": "Simulated",
                    "exit_code": proc.returncode,
                    "harness": script.name,
                }
    if ffsd_bin is not None:
        sto_script = ROOT / "scripts" / "test_sto05_e2e.py"
        if not ffsd_bin.is_file() or not sto_script.is_file():
            prereqs["STO.05"] = {"status": "did_not_run", "embedding": "Hosted+Simulated", "reason": "missing ffsd binary or harness"}
        else:
            proc = subprocess.run(
                [sys.executable, "-IB", str(sto_script), "--bin", str(ffsd_bin)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
            prereqs["STO.05"] = {
                "status": (
                    "passed"
                    if proc.returncode == 0
                    else ("did_not_run" if proc.returncode == 2 else "failed")
                ),
                "embedding": "Hosted+Simulated",
                "exit_code": proc.returncode,
                "harness": sto_script.name,
            }
    if native_guest_evidence is not None and not native_guest_evidence.is_file():
        prereqs["FRM.Native"]["reason"] = f"missing native evidence {native_guest_evidence}"
    return prereqs


def run_simulated_campaign(
    nucleus_bin: Path,
    *,
    ffsd_bin: Path | None = None,
    granule: int = 4096,
    arch: str = "x86_64",
) -> tuple[int, dict[str, Any]]:
    """Run good + seeded-fault First-Breath runs against the real `fos-nucleus-region` binary."""
    if not ((arch == "x86_64" and granule == 4096) or (arch == "aarch64" and granule in (4096, 16384))):
        return 1, {
            "bead": "fos-gmu0o.2",
            "embedding": "Simulated",
            "status": "failed",
            "reason": f"invalid architecture/granule pair: arch={arch!r}, granule={granule!r}",
        }

    prereqs = evaluate_prerequisites(nucleus_bin=nucleus_bin, ffsd_bin=ffsd_bin)
    if not nucleus_bin.is_file():
        return 2, {
            "status": "did_not_run",
            "embedding": "Simulated",
            "reason": f"missing nucleus binary: {nucleus_bin}",
            "prerequisites": prereqs,
        }

    run_id = f"g1-fb-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_G1FB_{uuid.uuid4().hex[:10]}"
    build_digest = sha256_file(nucleus_bin)
    fix_digest = sha256_file(Path(__file__).resolve())

    def invoke(fault: str) -> tuple[dict[str, Any] | None, tuple[str, str], str, bool]:
        boot_id = f"sim-{run_id}-{fault}-{uuid.uuid4().hex[:6]}"
        nonce1 = f"n1-{uuid.uuid4().hex[:12]}"
        nonce2 = f"n2-{uuid.uuid4().hex[:12]}"
        cmd = [
            str(nucleus_bin),
            "first-breath",
            "--boot-id",
            boot_id,
            "--nonce-1",
            nonce1,
            "--nonce-2",
            nonce2,
            "--granule",
            str(granule),
            "--arch",
            arch,
            "--fault",
            fault,
        ]
        env = {**os.environ, "FOS_G1_FIRST_BREATH_CANARY": canary}
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60, check=False)
        replay = (
            f"fos-nucleus-region first-breath --boot-id <boot> --nonce-1 <n1> "
            f"--nonce-2 <n2> --granule {granule} --arch {arch} --fault {fault}"
        )
        raw_canary_leaked = bool(canary and (canary in proc.stdout or canary in proc.stderr))
        if raw_canary_leaked:
            return None, (nonce1, nonce2), boot_id, True
        if proc.returncode != 0:
            safe_stderr = proc.stderr[:300]
            raise RuntimeError(f"first-breath fault={fault} rc={proc.returncode} stderr={safe_stderr!r}")
        obs = _strict_json_loads(proc.stdout)
        if not isinstance(obs, dict):
            raise ValueError(f"first-breath fault={fault} did not emit a JSON object")
        obs.setdefault("manifest", {})
        if isinstance(obs["manifest"], dict):
            obs["manifest"]["run"] = run_id
            obs["manifest"]["build_digest"] = build_digest
            obs["manifest"]["fixture_digest"] = fix_digest
            obs["manifest"]["replay_cmd"] = replay
        return obs, (nonce1, nonce2), boot_id, False

    def _raw_canary_fail_report(boot_id: str, fault: str) -> dict[str, Any]:
        return _fail(
            "T8_TEARDOWN_AND_AUDIT_POSTURE",
            "CANARY_LEAKED",
            f"unredacted canary observed in raw subprocess stdout/stderr (fault={fault})",
            8,
            {
                "tree": "",
                "run": run_id,
                "embedding": "Simulated",
                "architecture": arch,
                "boot_id": boot_id,
                "build_digest": build_digest,
                "fixture_digest": fix_digest,
                "granule": granule,
                "step": 8,
                "launch_route": "simulated-supervised-init",
                "owner_generation": 0,
                "charge": 0,
                "sync_frontier": 0,
                "sent_len": 0,
                "received_len": 0,
                "sent_sha256": "",
                "received_sha256": "",
                "teardown": "unknown",
                "expected": "zero_canary_leaks",
                "actual": "pending",
                "replay_cmd": (
                    f"fos-nucleus-region first-breath --boot-id <boot> --nonce-1 <n1> "
                    f"--nonce-2 <n2> --granule {granule} --arch {arch} --fault {fault}"
                ),
            },
            expected="zero_canary_leaks",
        )

    good_obs, good_nonces, good_boot_id, good_canary_leaked = invoke("none")
    if good_canary_leaked or good_obs is None:
        good_report = _raw_canary_fail_report(good_boot_id, "none")
    else:
        good_report = correlate_first_breath(
            good_obs,
            expected_nonces=good_nonces,
            canary=canary,
            expected_boot_id=good_boot_id,
            expected_arch=arch,
            expected_granule=granule,
            expected_embedding="Simulated",
        )

    fault_expect = {
        "stale-peer-response": ("T2_ROUND1_FRESH_HTTP_CHALLENGE", "STALE_PEER_RESPONSE"),
        "skipped-durable-write": ("T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT", "SKIPPED_DURABLE_WRITE"),
        "retired-handle-leak": ("T5_SERVICE_STOP_AND_RETIRED_AUTHORITY", "RETIRED_HANDLE_ACCEPTED"),
    }
    fault_reports: dict[str, dict[str, Any]] = {}
    all_faults_caught = True
    for fault_name, (want_tr, want_code) in fault_expect.items():
        f_obs, f_nonces, f_boot_id, f_canary_leaked = invoke(fault_name)
        if f_canary_leaked or f_obs is None:
            f_rep = _raw_canary_fail_report(f_boot_id, fault_name)
        else:
            f_rep = correlate_first_breath(
                f_obs,
                expected_nonces=f_nonces,
                canary=canary,
                expected_boot_id=f_boot_id,
                expected_arch=arch,
                expected_granule=granule,
                expected_embedding="Simulated",
            )
        caught = (
            f_rep["verdict"] == "failed"
            and f_rep["first_mismatch_transition"] == want_tr
            and f_rep["first_mismatch_code"] == want_code
        )
        f_rep["seeded_fault_caught"] = caught
        if not caught:
            all_faults_caught = False
        fault_reports[fault_name] = f_rep

    prereq_failures = [k for k, v in prereqs.items() if v["status"] == "failed"]
    unrun_prereqs = [k for k, v in prereqs.items() if v["status"] == "did_not_run"]
    required_sim_prereqs = ["RTM.07", "NET.02", "GFT.07"]
    if ffsd_bin is not None:
        required_sim_prereqs.append("STO.05")
    missing_required_prereqs = [
        k for k in required_sim_prereqs if prereqs[k]["status"] == "did_not_run"
    ]
    sim_failed = (
        good_report["verdict"] != "passed"
        or not all_faults_caught
        or bool(prereq_failures)
    )
    if sim_failed:
        status = "failed"
        rc = 1
    elif missing_required_prereqs:
        status = "did_not_run"
        rc = 2
    else:
        status = "passed"
        rc = 0

    summary = {
        "bead": "fos-gmu0o.2",
        "embedding": "Simulated",
        "run": run_id,
        "status": status,
        "native_prerequisite_status": prereqs["FRM.Native"]["status"],
        "unrun_prerequisites": unrun_prereqs,
        "failed_prerequisites": prereq_failures,
        "prerequisites": prereqs,
        "good_run": good_report,
        "seeded_fault_controls": fault_reports,
    }
    return rc, summary


class FirstBreathCorrelatorUnitTests(unittest.TestCase):
    """Comprehensive adversarial controls for fos-gmu0o.2 Acceptance Criteria."""

    def _base(self) -> tuple[dict[str, Any], tuple[str, str]]:
        n1 = "nonce-r1-fresh-a1b2"
        n2 = "nonce-r2-fresh-c3d4"
        return build_valid_simulated_fixture(nonce1=n1, nonce2=n2), (n1, n2)

    def test_01_good_simulated_run_passes_and_emits_all_scrubbed_fields(self) -> None:
        obs, nonces = self._base()
        rep = correlate_first_breath(obs, expected_nonces=nonces, canary="CANARY_SECRET_XYZ")
        self.assertEqual(rep["verdict"], "passed", rep)
        self.assertIsNone(rep["first_mismatch_transition"])
        self.assertIsNone(rep["first_mismatch_code"])
        for field in SCRUBBED_REPORT_FIELDS:
            self.assertIn(field, rep, f"missing required report field {field}")
        self.assertEqual(rep["owner_generation"], 2)
        self.assertEqual(rep["sync_frontier"], 17)
        self.assertEqual(rep["teardown"], "clean")

    def test_02_rejects_stale_nonce_at_round1_first_mismatch(self) -> None:
        obs, nonces = self._base()
        obs["client"]["round1"]["nonce"] = "stale-prebaked-nonce"
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["first_mismatch_transition"], "T2_ROUND1_FRESH_HTTP_CHALLENGE")
        self.assertEqual(rep["first_mismatch_code"], "STALE_NONCE")

    def test_03_rejects_stale_nonce_reused_at_round2(self) -> None:
        obs, (n1, n2) = self._base()
        obs["peer"]["round2"]["nonce"] = n1
        obs["client"]["round2"]["nonce"] = n1
        rep = correlate_first_breath(obs, expected_nonces=(n1, n2))
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["first_mismatch_transition"], "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART")
        self.assertEqual(rep["first_mismatch_code"], "STALE_NONCE")

    def test_04_rejects_correct_bytes_from_different_boot(self) -> None:
        obs, nonces = self._base()
        # Exact same valid bytes & sha256 on disk, but from a different boot_id!
        obs["disk_reader"]["round1"]["boot_id"] = "boot-previous-9999"
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["first_mismatch_transition"], "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT")
        self.assertEqual(rep["first_mismatch_code"], "BOOT_ID_MISMATCH")

    def test_05_rejects_stale_service_generation_after_restart(self) -> None:
        obs, nonces = self._base()
        obs["disk_reader"]["round2"]["owner_generation"] = 1
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["first_mismatch_transition"], "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART")
        self.assertEqual(rep["first_mismatch_code"], "STALE_SERVICE_GENERATION")

    def test_06_rejects_early_sync_before_write_or_after_echo(self) -> None:
        obs_a, nonces = self._base()
        # Sync recorded BEFORE write completed
        obs_a["client"]["round1"]["sync_frontier"] = obs_a["client"]["round1"]["write_seq"]
        obs_a["disk_reader"]["round1"]["sync_frontier"] = obs_a["client"]["round1"]["write_seq"]
        rep_a = correlate_first_breath(obs_a, expected_nonces=nonces)
        self.assertEqual(rep_a["verdict"], "failed")
        self.assertEqual(rep_a["first_mismatch_transition"], "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT")
        self.assertEqual(rep_a["first_mismatch_code"], "EARLY_SYNC")

        obs_b, nonces = self._base()
        # Reopen happened before sync_frontier
        obs_b["client"]["round1"]["reopen_seq"] = obs_b["client"]["round1"]["sync_frontier"] - 1
        rep_b = correlate_first_breath(obs_b, expected_nonces=nonces)
        self.assertEqual(rep_b["verdict"], "failed")
        self.assertEqual(rep_b["first_mismatch_transition"], "T4_ROUND1_REOPEN_AND_TCP_ECHO")
        self.assertEqual(rep_b["first_mismatch_code"], "EARLY_SYNC")

    def test_07_rejects_lost_restart_without_closure_or_audit_stop(self) -> None:
        obs_a, nonces = self._base()
        obs_a["restart"]["predecessor_closed"] = False
        rep_a = correlate_first_breath(obs_a, expected_nonces=nonces)
        self.assertEqual(rep_a["verdict"], "failed")
        self.assertEqual(rep_a["first_mismatch_transition"], "T6_SERVICE_RESTART_FRESH_GENERATION")
        self.assertEqual(rep_a["first_mismatch_code"], "LOST_RESTART")

        obs_b, nonces = self._base()
        obs_b["audit_ring"] = [e for e in obs_b["audit_ring"] if e.get("event") != "service_stopped"]
        rep_b = correlate_first_breath(obs_b, expected_nonces=nonces)
        self.assertEqual(rep_b["verdict"], "failed")
        self.assertEqual(rep_b["first_mismatch_transition"], "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY")
        self.assertEqual(rep_b["first_mismatch_code"], "LOST_RESTART")

    def test_08_rejects_plausible_success_line_with_no_packet(self) -> None:
        obs, nonces = self._base()
        # Client & serial claim success, disk is synced, but isolated peer received 0 packets!
        obs["peer"]["round1"]["echo_packets"] = 0
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["first_mismatch_transition"], "T4_ROUND1_REOPEN_AND_TCP_ECHO")
        self.assertEqual(rep["first_mismatch_code"], "PLAUSIBLE_SUCCESS_NO_PACKET")

    def test_09_rejects_stale_peer_response(self) -> None:
        obs, nonces = self._base()
        stale_body = b"STALE-CACHED-HTTP-RESPONSE\n"
        obs["peer"]["round1"]["http_sent_len"] = len(stale_body)
        obs["peer"]["round1"]["http_sent_sha256"] = sha256_hex(stale_body)
        obs["client"]["round1"]["http_received_len"] = len(stale_body)
        obs["client"]["round1"]["http_received_sha256"] = sha256_hex(stale_body)
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["first_mismatch_transition"], "T2_ROUND1_FRESH_HTTP_CHALLENGE")
        self.assertEqual(rep["first_mismatch_code"], "STALE_PEER_RESPONSE")

    def test_10_rejects_skipped_durable_write_via_second_disk_reader(self) -> None:
        obs, nonces = self._base()
        obs["disk_reader"]["round1"]["file_present"] = False
        obs["disk_reader"]["round1"]["boot_id"] = ""
        obs["disk_reader"]["round1"]["owner_generation"] = 0
        obs["disk_reader"]["round1"]["file_len"] = 0
        obs["disk_reader"]["round1"]["file_sha256"] = ""
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["first_mismatch_transition"], "T3_ROUND1_EXT4_PERSIST_AND_DISK_CUT")
        self.assertEqual(rep["first_mismatch_code"], "SKIPPED_DURABLE_WRITE")

    def test_11_rejects_retired_handle_acceptance_disk_mutation_and_packet_leak(self) -> None:
        obs_acc, nonces = self._base()
        obs_acc["restart"]["retired_probe"]["refused"] = False
        rep_acc = correlate_first_breath(obs_acc, expected_nonces=nonces)
        self.assertEqual(rep_acc["first_mismatch_transition"], "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY")
        self.assertEqual(rep_acc["first_mismatch_code"], "RETIRED_HANDLE_ACCEPTED")

        obs_disk, nonces = self._base()
        obs_disk["disk_reader"]["post_stop"]["file_sha256"] = sha256_hex(b"corrupted-by-retired-handle")
        rep_disk = correlate_first_breath(obs_disk, expected_nonces=nonces)
        self.assertEqual(rep_disk["first_mismatch_transition"], "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY")
        self.assertEqual(rep_disk["first_mismatch_code"], "RETIRED_HANDLE_DISK_MUTATION")

        obs_pkt, nonces = self._base()
        obs_pkt["peer"]["post_stop"]["packets_received"] = 1
        rep_pkt = correlate_first_breath(obs_pkt, expected_nonces=nonces)
        self.assertEqual(rep_pkt["first_mismatch_transition"], "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY")
        self.assertEqual(rep_pkt["first_mismatch_code"], "RETIRED_HANDLE_PACKET_LEAK")

        # Bool-as-int spoofing (False == 0, True == 1) and non-object sections must fail closed.
        obs_bool_pkt, nonces = self._base()
        obs_bool_pkt["peer"]["post_stop"]["packets_received"] = False
        rep_bool_pkt = correlate_first_breath(obs_bool_pkt, expected_nonces=nonces)
        self.assertEqual(rep_bool_pkt["verdict"], "failed")
        self.assertEqual(rep_bool_pkt["first_mismatch_code"], "RETIRED_HANDLE_PACKET_LEAK")

        obs_bool_leak, nonces = self._base()
        obs_bool_leak["client"]["leaked_obligations"] = False
        rep_bool_leak = correlate_first_breath(obs_bool_leak, expected_nonces=nonces)
        self.assertEqual(rep_bool_leak["verdict"], "failed")
        self.assertEqual(rep_bool_leak["first_mismatch_code"], "UNCLEAN_TEARDOWN")

        obs_bool_gen, nonces = self._base()
        obs_bool_gen["client"]["round1"]["owner_generation"] = True
        rep_bool_gen = correlate_first_breath(obs_bool_gen, expected_nonces=nonces)
        self.assertEqual(rep_bool_gen["verdict"], "failed")
        self.assertEqual(rep_bool_gen["first_mismatch_code"], "STALE_SERVICE_GENERATION")

        obs_bad_ring, nonces = self._base()
        obs_bad_ring["audit_ring"] = ["not-a-dict"]
        rep_bad_ring = correlate_first_breath(obs_bad_ring, expected_nonces=nonces)
        self.assertEqual(rep_bad_ring["verdict"], "failed")
        self.assertEqual(rep_bad_ring["first_mismatch_code"], "AUDIT_ORDER_VIOLATION")

        obs_bad_section, nonces = self._base()
        obs_bad_section["peer"] = "not-a-dict"
        rep_bad_section = correlate_first_breath(obs_bad_section, expected_nonces=nonces)
        self.assertEqual(rep_bad_section["verdict"], "failed")
        self.assertEqual(rep_bad_section["first_mismatch_code"], "BOOT_ID_MISMATCH")

    def test_12_rejects_pending_outcome_silent_resubmission(self) -> None:
        obs, nonces = self._base()
        obs["restart"]["pending_outcome"]["silent_resubmit"] = True
        obs["restart"]["pending_outcome"]["dispatch_count"] = 2
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["first_mismatch_transition"], "T5_SERVICE_STOP_AND_RETIRED_AUTHORITY")
        self.assertEqual(rep["first_mismatch_code"], "PENDING_OUTCOME_VIOLATION")

    def test_13_rejects_canary_leak_and_unapproved_serial_line(self) -> None:
        obs_c, nonces = self._base()
        obs_c["serial_lines"].append("LEAKED_CANARY_TOKEN")
        rep_c = correlate_first_breath(obs_c, expected_nonces=nonces, canary="CANARY_TOKEN")
        self.assertEqual(rep_c["verdict"], "failed")
        self.assertEqual(rep_c["first_mismatch_code"], "CANARY_LEAKED")

        obs_s, nonces = self._base()
        obs_s["serial_lines"].append("FREEFORM_SECRET_DUMP nonce=abc")
        rep_s = correlate_first_breath(obs_s, expected_nonces=nonces)
        self.assertEqual(rep_s["verdict"], "failed")
        self.assertEqual(rep_s["first_mismatch_transition"], "T8_TEARDOWN_AND_AUDIT_POSTURE")
        self.assertEqual(rep_s["first_mismatch_code"], "NON_PUBLIC_SERIAL_CODE")

    def test_14_unrun_prerequisites_reported_separately_from_failures(self) -> None:
        prereqs = evaluate_prerequisites(nucleus_bin=None, ffsd_bin=None)
        for key in ("RTM.07", "NET.02", "GFT.07", "STO.05", "FRM.Native"):
            self.assertEqual(prereqs[key]["status"], "did_not_run")
        # Never report missing prerequisites as "passed" or conflate with "failed"!
        self.assertTrue(all(v["status"] != "passed" for v in prereqs.values()))
        self.assertTrue(all(v["status"] != "failed" for v in prereqs.values()))

    def test_15_rejects_extra_service_stopped_gen2_before_round2_challenge(self) -> None:
        # Exact fos-nfxov defect: service_stopped(ffsd, gen=2, seq=57) after ready(ffsd, gen=2, seq=56)
        # and before fresh Round 2 challenge at seq=60 MUST fail, never pass!
        obs, nonces = self._base()
        bid = obs["manifest"]["boot_id"]
        obs["restart"]["restart_ready_seq"] = 56
        obs["peer"]["round2"]["issued_seq"] = 60
        obs["client"]["round2"]["write_seq"] = 61
        obs["client"]["round2"]["sync_frontier"] = 62
        obs["disk_reader"]["round2"]["sync_frontier"] = 62
        obs["client"]["round2"]["reopen_seq"] = 63
        obs["client"]["round2"]["echo_tx_seq"] = 64
        obs["peer"]["round2"]["echo_rx_seq"] = 65
        obs["audit_ring"] = [
            {"seq": 1, "boot_id": bid, "event": "service_ready", "service": "blockd", "generation": 1},
            {"seq": 2, "boot_id": bid, "event": "service_ready", "service": "ffsd", "generation": 1},
            {"seq": 3, "boot_id": bid, "event": "service_ready", "service": "netd", "generation": 1},
            {"seq": 4, "boot_id": bid, "event": "service_ready", "service": "client", "generation": 1},
            {"seq": 11, "boot_id": bid, "event": "service_stopped", "service": "ffsd", "generation": 1},
            {"seq": 12, "boot_id": bid, "event": "retired_handle_refused", "service": "ffsd", "generation": 1},
            {"seq": 56, "boot_id": bid, "event": "service_ready", "service": "ffsd", "generation": 2},
            {"seq": 57, "boot_id": bid, "event": "service_stopped", "service": "ffsd", "generation": 2},
            {"seq": 70, "boot_id": bid, "event": "teardown_clean", "service": "init", "generation": 2},
        ]
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "failed", rep)
        self.assertEqual(rep["first_mismatch_transition"], "T7_ROUND2_DISTINCT_REQUEST_AFTER_RESTART")
        self.assertEqual(rep["first_mismatch_code"], "SERVICE_STOPPED_BEFORE_ROUND")

        # Also catch an unaffected service stopping before Round 2!
        obs_net, nonces = self._base()
        obs_net["audit_ring"].insert(
            7, {"seq": 15, "boot_id": bid, "event": "service_stopped", "service": "netd", "generation": 1}
        )
        rep_net = correlate_first_breath(obs_net, expected_nonces=nonces)
        self.assertEqual(rep_net["verdict"], "failed")
        self.assertEqual(rep_net["first_mismatch_code"], "AMBIGUOUS_RESTART_TARGET")

    def test_16_role_agnostic_single_restart_supports_ffsd_netd_and_blockd_preserving_unaffected_gen1(self) -> None:
        n1, n2 = "nonce-r1-fresh-a1b2", "nonce-r2-fresh-c3d4"
        for svc in RESTARTABLE_SERVICES:
            obs = build_valid_simulated_fixture(nonce1=n1, nonce2=n2, restart_service=svc)
            want_gens = {s: (2 if s == svc else 1) for s in REQUIRED_SERVICES}
            obs["client"]["round2"]["service_generations"] = dict(want_gens)
            obs["peer"]["round2"]["service_generations"] = dict(want_gens)
            obs["disk_reader"]["round2"]["service_generations"] = dict(want_gens)
            rep = correlate_first_breath(obs, expected_nonces=(n1, n2))
            self.assertEqual(rep["verdict"], "passed", f"{svc} failed: {rep}")
            self.assertEqual(rep["restarted_service"], svc)
            self.assertEqual(rep["expected_round2_generations"], want_gens)

            # Claiming an unaffected service also advanced to generation 2 MUST fail!
            other = next(s for s in REQUIRED_SERVICES if s != svc)
            bad = copy.deepcopy(obs)
            bad["client"]["round2"]["service_generations"][other] = 2
            rep_bad = correlate_first_breath(bad, expected_nonces=(n1, n2))
            self.assertEqual(rep_bad["verdict"], "failed")
            self.assertEqual(rep_bad["first_mismatch_code"], "STALE_SERVICE_GENERATION")

        # Audit ring restarts netd while restart metadata claims ffsd -> RESTART_TARGET_MISMATCH!
        mismatch = build_valid_simulated_fixture(nonce1=n1, nonce2=n2, restart_service="netd")
        mismatch["restart"]["service"] = "ffsd"
        rep_mm = correlate_first_breath(mismatch, expected_nonces=(n1, n2))
        self.assertEqual(rep_mm["verdict"], "failed")
        self.assertEqual(rep_mm["first_mismatch_code"], "RESTART_TARGET_MISMATCH")

    def test_17_rejects_dispatch_while_paused_draining_stopped_and_validates_causal_witness(self) -> None:
        obs, nonces = self._base()
        bid = obs["manifest"]["boot_id"]
        # Suspend ffsd after receive (seq=6) and before send (seq=8) -> DISPATCH_WHILE_INACTIVE!
        obs["audit_ring"].insert(4, {"seq": 6, "boot_id": bid, "event": "service_receive", "service": "ffsd", "generation": 1})
        obs["audit_ring"].insert(5, {"seq": 7, "boot_id": bid, "event": "service_paused", "service": "ffsd", "generation": 1})
        obs["audit_ring"].insert(6, {"seq": 8, "boot_id": bid, "event": "service_send", "service": "ffsd", "generation": 1})
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "failed")
        self.assertEqual(rep["first_mismatch_code"], "DISPATCH_WHILE_INACTIVE")

        # Earlier completed send (seq=8) BEFORE stop (seq=11) with later observation (seq=12) is valid!
        obs_ok, nonces = self._base()
        obs_ok["client"]["round1"]["send_witness"] = {
            "boot_id": bid,
            "service": "ffsd",
            "generation": 1,
            "request_id": "req-r1-01",
            "receive_seq": 6,
            "send_seq": 8,
            "observed_seq": 12,
        }
        rep_ok = correlate_first_breath(obs_ok, expected_nonces=nonces)
        self.assertEqual(rep_ok["verdict"], "passed", rep_ok)

        # Tied timestamps without causal ordering witness MUST fail!
        obs_tied, nonces = self._base()
        obs_tied["client"]["round1"]["send_witness"] = {
            "boot_id": bid,
            "service": "ffsd",
            "generation": 1,
            "request_id": "req-r1-tied",
            "receive_ts": 1000,
            "send_ts": 1000,
        }
        rep_tied = correlate_first_breath(obs_tied, expected_nonces=nonces)
        self.assertEqual(rep_tied["verdict"], "failed")
        self.assertEqual(rep_tied["first_mismatch_code"], "INCOMPARABLE_TIMESTAMP_NO_WITNESS")

    def test_18_broker_settlement_allowed_once_across_closure_but_refuses_new_request_or_old_authority(self) -> None:
        obs, nonces = self._base()
        obs["restart"]["broker_settlement"] = {
            "owner_region_id": 99,
            "funding_budget": 100,
            "purpose": "settle-r1-prior-receipt",
            "original_intent_id": "pending-r1-receipt-0001",
            "original_send_seq": 9,
            "settlement_seq": 13,
            "debt_settled": True,
            "settlement_count": 1,
            "originated_new_request": False,
            "used_old_authority": False,
        }
        rep = correlate_first_breath(obs, expected_nonces=nonces)
        self.assertEqual(rep["verdict"], "passed", rep)

        # Broker originating new request or using old authority is forbidden!
        obs_new = copy.deepcopy(obs)
        obs_new["restart"]["broker_settlement"]["originated_new_request"] = True
        rep_new = correlate_first_breath(obs_new, expected_nonces=nonces)
        self.assertEqual(rep_new["verdict"], "failed")
        self.assertEqual(rep_new["first_mismatch_code"], "BROKER_ORIGINATED_NEW_REQUEST")

        obs_old = copy.deepcopy(obs)
        obs_old["restart"]["broker_settlement"]["used_old_authority"] = True
        rep_old = correlate_first_breath(obs_old, expected_nonces=nonces)
        self.assertEqual(rep_old["verdict"], "failed")
        self.assertEqual(rep_old["first_mismatch_code"], "BROKER_ORIGINATED_NEW_REQUEST")

        # Duplicate settlement or sharing predecessor region is forbidden!
        obs_dup = copy.deepcopy(obs)
        obs_dup["restart"]["broker_settlement"]["settlement_count"] = 2
        rep_dup = correlate_first_breath(obs_dup, expected_nonces=nonces)
        self.assertEqual(rep_dup["verdict"], "failed")
        self.assertEqual(rep_dup["first_mismatch_code"], "BROKER_SETTLEMENT_VIOLATION")

        obs_same_reg = copy.deepcopy(obs)
        obs_same_reg["restart"]["broker_settlement"]["owner_region_id"] = obs["restart"]["old_region_id"]
        rep_same = correlate_first_breath(obs_same_reg, expected_nonces=nonces)
        self.assertEqual(rep_same["verdict"], "failed")
        self.assertEqual(rep_same["first_mismatch_code"], "BROKER_SETTLEMENT_VIOLATION")

    def test_19_rejects_contradiction_before_missing_coverage_and_enforces_audit_capacity_and_lost_send(self) -> None:
        # (a) Contradiction MUST take precedence over missing coverage!
        obs_both, nonces = self._base()
        obs_both["audit_meta"] = {
            "capacity": 64,
            "first_seq": 1,
            "last_seq": 24,
            "gap_detected": True,
            "truncated": True,
            "dropped_events": 3,
        }
        obs_both["client"]["round1"]["nonce"] = "wrong-contradictory-nonce"
        rep_both = correlate_first_breath(obs_both, expected_nonces=nonces)
        self.assertEqual(rep_both["verdict"], "failed")
        self.assertEqual(rep_both["first_mismatch_code"], "STALE_NONCE")

        # (b) With zero contradictions, gap_detected / lost send / off-switch withholds credit honestly!
        obs_gap, nonces = self._base()
        obs_gap["audit_meta"] = {
            "capacity": 64,
            "first_seq": 1,
            "last_seq": 24,
            "gap_detected": True,
            "truncated": False,
            "dropped_events": 1,
        }
        rep_gap = correlate_first_breath(obs_gap, expected_nonces=nonces)
        self.assertEqual(rep_gap["verdict"], "did_not_run")
        self.assertFalse(rep_gap["ownership_proven"])
        self.assertEqual(rep_gap["first_mismatch_code"], "AUDIT_SLICE_GAP")

        obs_lost, nonces = self._base()
        obs_lost["client"]["round2"]["send_witness"] = {
            "boot_id": obs_lost["manifest"]["boot_id"],
            "service": "ffsd",
            "generation": 2,
            "recorder_lost_send": True,
        }
        rep_lost = correlate_first_breath(obs_lost, expected_nonces=nonces)
        self.assertEqual(rep_lost["verdict"], "did_not_run")
        self.assertFalse(rep_lost["ownership_proven"])
        self.assertEqual(rep_lost["first_mismatch_code"], "OWNERSHIP_UNPROVEN_MISSING_SEND_WITNESS")

        obs_off, nonces = self._base()
        obs_off["audit_meta"] = {
            "capacity": 64,
            "first_seq": 1,
            "last_seq": 24,
            "gap_detected": False,
            "truncated": False,
            "dropped_events": 0,
            "observation_enabled": False,
        }
        rep_off = correlate_first_breath(obs_off, expected_nonces=nonces)
        self.assertEqual(rep_off["verdict"], "did_not_run")
        self.assertEqual(rep_off["first_mismatch_code"], "OBSERVATION_OFF_SWITCH")

        # (c) Exceeding the 64-entry audit ring capacity fails closed!
        obs_ovf, nonces = self._base()
        bid = obs_ovf["manifest"]["boot_id"]
        for extra_seq in range(25, 95):
            obs_ovf["audit_ring"].append(
                {"seq": extra_seq, "boot_id": bid, "event": "heartbeat", "service": "init", "generation": 2}
            )
        rep_ovf = correlate_first_breath(obs_ovf, expected_nonces=nonces)
        self.assertEqual(rep_ovf["verdict"], "failed")
        self.assertEqual(rep_ovf["first_mismatch_code"], "AUDIT_RING_OVERFLOW")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="G1 First-Breath independent correlator and Simulated harness (fos-gmu0o.2)"
    )
    parser.add_argument("--unit", action="store_true", help="Run independent correlator unit controls")
    parser.add_argument("--run-simulated", action="store_true", help="Run Simulated campaign against compiled binaries")
    parser.add_argument("--nucleus-bin", type=Path, default=None, help="Compiled fos-nucleus-region binary")
    parser.add_argument("--ffsd-bin", type=Path, default=None, help="Optional compiled ffsd binary for STO.05")
    parser.add_argument("--granule", type=int, choices=(4096, 16384), default=4096)
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    args = parser.parse_args()

    if args.unit or not args.run_simulated:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(FirstBreathCorrelatorUnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if args.nucleus_bin is None:
        print(json.dumps({"status": "did_not_run", "reason": "--nucleus-bin required for --run-simulated"}))
        return 2

    rc, report = run_simulated_campaign(
        args.nucleus_bin.resolve(),
        ffsd_bin=args.ffsd_bin.resolve() if args.ffsd_bin else None,
        granule=args.granule,
        arch=args.arch,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
