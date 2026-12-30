#!/usr/bin/env python3
"""LAB.10 G1 readiness integrated unit + E2E harness (`fos-znmx` / `fos-98ty9`).

Joins every required LAB.10 G1 readiness unit row against `models/M3..M22`
via `scripts/check_lab10_g1.py`:
  - `fos-5j7e` (`M3`):  A completion ring and its channel call (sleep/wake, blocked cancel, hole & stale activation)
  - `fos-09ht` (`M4`):  Pager epochs & write-back (flush, failed flush, lost server, cut & power cut)
  - `fos-p8wr` (`M5`):  Effect state machine, permits & receipts (lost-reply Unknown + M1 close)
  - `fos-4onb` (`M7`):  Label algebra (incomparable LUB commutativity & downward flow gate)
  - `fos-f0zn` (`M17`): VM & CodeVault (stale RX translation across writable alias)
  - `fos-o5nk` (`M18`): Dynamic label propagation (retained floor after context pop)
  - `fos-lykt` (`M19`): Guarded DMA & IRQ handoff (delayed DMA past same-slot queue reset)
  - `fos-l4ew` (`M20`): Filesystem publication (cancel one of two staged mutations)
  - `fos-37m9` (`M22`): Contract composition (adapter losing cleanup payer on one outcome)
  - `fos-znmx`:         Proof receipt bundle + stale input/tool/missing/forged/gate controls

Prerequisites:
  - Python 3.11+ (stdlib only)

Invocation:
  python3 -IB scripts/test_lab10_g1_e2e.py --unit
  python3 -IB scripts/test_lab10_g1_e2e.py --e2e
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import uuid
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab10_g1 as lab10_g1  # noqa: E402
import fos_refine as refine  # noqa: E402

CHECKER_SCRIPT = ROOT / "scripts" / "check_lab10_g1.py"

FROZEN_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-5j7e-m3-clean", ["model-check", "--model", "M3", "--mutant", "none"], 0),
    ("fos-5j7e-m3-sleep-past-wake", ["model-check", "--model", "M3", "--mutant", "sleep-past-wake"], 1),
    ("fos-5j7e-m3-double-consume-reply", ["model-check", "--model", "M3", "--mutant", "double-consume-reply"], 1),
    ("fos-5j7e-m3-complete-after-close", ["model-check", "--model", "M3", "--mutant", "complete-after-close"], 1),
    ("fos-5j7e-m3-reuse-buffer-before-return", ["model-check", "--model", "M3", "--mutant", "reuse-buffer-before-return"], 1),
    ("fos-9qmnm-m3-old-return-frees-the-buffer", ["model-check", "--model", "M3", "--mutant", "old-return-frees-the-buffer"], 1),
    ("fos-9qmnm-m3-reserved-index-hole", ["model-check", "--model", "M3", "--mutant", "reserved-index-hole"], 1),
    ("fos-9qmnm-m3-units-use-up-the-reserve", ["model-check", "--model", "M3", "--mutant", "units-use-up-the-reserve"], 1),
    ("fos-9qmnm-m3-split-unit", ["model-check", "--model", "M3", "--mutant", "split-unit"], 1),
    ("fos-9qmnm-m3-linked-operation-forgotten", ["model-check", "--model", "M3", "--mutant", "linked-operation-forgotten"], 1),
    ("fos-9qmnm-m3-successor-starts-after-an-error", ["model-check", "--model", "M3", "--mutant", "successor-starts-after-an-error"], 1),
    ("fos-9qmnm-m3-poller-sleeps-past-an-entry", ["model-check", "--model", "M3", "--mutant", "poller-sleeps-past-an-entry"], 1),
    ("fos-9qmnm-m3-owner-ignores-the-flag", ["model-check", "--model", "M3", "--mutant", "owner-ignores-the-flag"], 1),
    ("fos-9qmnm-m3-room-without-a-wake", ["model-check", "--model", "M3", "--mutant", "room-without-a-wake"], 1),
    ("fos-9qmnm-m3-cancel-drops-a-taken-event", ["model-check", "--model", "M3", "--mutant", "cancel-drops-a-taken-event"], 1),
    ("fos-9qmnm-m3-cancel-behind-a-blocked-head", ["model-check", "--model", "M3", "--mutant", "cancel-behind-a-blocked-head"], 1),
    ("fos-9qmnm-m3-stale-activation-takes-an-entry", ["model-check", "--model", "M3", "--mutant", "stale-activation-takes-an-entry"], 1),
    ("fos-9qmnm-m3-late-answer-counts", ["model-check", "--model", "M3", "--mutant", "late-answer-counts"], 1),
    ("fos-09ht-m4-clean", ["model-check", "--model", "M4", "--mutant", "none"], 0),
    ("fos-a5k7-m4-young-debt", ["model-check", "--model", "M4", "--mutant", "young-debt"], 1),
    ("fos-a5k7-m4-late-answer-counts", ["model-check", "--model", "M4", "--mutant", "late-answer-counts"], 1),
    ("fos-a5k7-m4-old-ticket-counts", ["model-check", "--model", "M4", "--mutant", "old-ticket-counts"], 1),
    ("fos-a5k7-m4-failed-cut-forgotten", ["model-check", "--model", "M4", "--mutant", "failed-cut-forgotten"], 1),
    ("fos-a5k7-m4-cut-beside-an-old-image", ["model-check", "--model", "M4", "--mutant", "cut-beside-an-old-image"], 1),
    ("fos-a5k7-m4-page-behind-a-cut", ["model-check", "--model", "M4", "--mutant", "page-behind-a-cut"], 1),
    ("fos-a5k7-m4-cut-in-another-ticket", ["model-check", "--model", "M4", "--mutant", "cut-in-another-ticket"], 1),
    ("fos-a5k7-m4-good-write-hides-a-failure", ["model-check", "--model", "M4", "--mutant", "good-write-hides-a-failure"], 1),
    ("fos-a5k7-m4-lost-server-hides-a-failed-flush", ["model-check", "--model", "M4", "--mutant", "lost-server-hides-a-failed-flush"], 1),
    ("fos-a5k7-m4-void-ticket-kept", ["model-check", "--model", "M4", "--mutant", "void-ticket-kept"], 1),
    ("fos-p8wr-m5-clean", ["model-check", "--model", "M5", "--mutant", "none"], 0),
    ("fos-p8wr-m5-redispatch-on-unknown", ["model-check", "--model", "M5", "--mutant", "redispatch-on-unknown"], 1),
    ("fos-p8wr-m5-spend-stale-gen", ["model-check", "--model", "M5", "--mutant", "spend-stale-gen"], 1),
    ("fos-p8wr-m5-dispatch-without-intent", ["model-check", "--model", "M5", "--mutant", "dispatch-without-intent"], 1),
    ("fos-p8wr-m5-confirm-prefix-without-dispatch", ["model-check", "--model", "M5", "--mutant", "confirm-prefix-without-dispatch"], 1),
    ("fos-4onb-m7-clean", ["model-check", "--model", "M7", "--mutant", "none"], 0),
    ("fos-4onb-m7-asymmetric-join", ["model-check", "--model", "M7", "--mutant", "asymmetric-join"], 1),
    ("fos-4onb-m7-unauthorized-downward-flow", ["model-check", "--model", "M7", "--mutant", "unauthorized-downward-flow"], 1),
    ("fos-4onb-m7-unauthorized-integrity-rise", ["model-check", "--model", "M7", "--mutant", "unauthorized-integrity-rise"], 1),
    ("fos-4onb-m7-unauthorized-taint-clear", ["model-check", "--model", "M7", "--mutant", "unauthorized-taint-clear"], 1),
    ("fos-f0zn-m17-clean", ["model-check", "--model", "M17", "--mutant", "none"], 0),
    ("fos-f0zn-m17-stale-exec-alias-wx", ["model-check", "--model", "M17", "--mutant", "stale-exec-alias-wx"], 1),
    ("fos-f0zn-m17-retire-before-shootdown", ["model-check", "--model", "M17", "--mutant", "retire-before-shootdown"], 1),
    ("fos-f0zn-m17-retire-while-walker-active", ["model-check", "--model", "M17", "--mutant", "retire-while-walker-active"], 1),
    ("fos-f0zn-m17-flip-without-icache-sync", ["model-check", "--model", "M17", "--mutant", "flip-without-icache-sync"], 1),
    ("fos-o5nk-m18-clean", ["model-check", "--model", "M18", "--mutant", "none"], 0),
    ("fos-o5nk-m18-restore-lower-floor-on-pop", ["model-check", "--model", "M18", "--mutant", "restore-lower-floor-on-pop"], 1),
    ("fos-o5nk-m18-release-before-copier-ack", ["model-check", "--model", "M18", "--mutant", "release-before-copier-ack"], 1),
    ("fos-o5nk-m18-expose-before-edge-cut", ["model-check", "--model", "M18", "--mutant", "expose-before-edge-cut"], 1),
    ("fos-o5nk-m18-expose-despite-overflow", ["model-check", "--model", "M18", "--mutant", "expose-despite-overflow"], 1),
    ("fos-lykt-m19-clean", ["model-check", "--model", "M19", "--mutant", "none"], 0),
    ("fos-lykt-m19-reuse-pinned-after-reset", ["model-check", "--model", "M19", "--mutant", "reuse-pinned-after-reset"], 1),
    ("fos-lykt-m19-arm-with-pending-edge", ["model-check", "--model", "M19", "--mutant", "arm-with-pending-edge"], 1),
    ("fos-lykt-m19-release-pin-before-dev-cache", ["model-check", "--model", "M19", "--mutant", "release-pin-before-dev-cache"], 1),
    ("fos-lykt-m19-arm-ignoring-port-overflow", ["model-check", "--model", "M19", "--mutant", "arm-ignoring-port-overflow"], 1),
    ("fos-l4ew-m20-clean", ["model-check", "--model", "M20", "--mutant", "none"], 0),
    ("fos-l4ew-m20-visible-after-cancel", ["model-check", "--model", "M20", "--mutant", "visible-after-cancel"], 1),
    ("fos-l4ew-m20-abandoned-pin", ["model-check", "--model", "M20", "--mutant", "abandoned-pin"], 1),
    ("fos-l4ew-m20-commit-stale-gen-after-remount", ["model-check", "--model", "M20", "--mutant", "commit-stale-gen-after-remount"], 1),
    ("fos-l4ew-m20-drop-pin-before-durable", ["model-check", "--model", "M20", "--mutant", "drop-pin-before-durable"], 1),
    ("fos-l4ew-m20-journal-ahead-of-apply", ["model-check", "--model", "M20", "--mutant", "journal-ahead-of-apply"], 1),
    ("fos-37m9-m22-clean", ["model-check", "--model", "M22", "--mutant", "none"], 0),
    ("fos-37m9-m22-lose-cleanup-payer", ["model-check", "--model", "M22", "--mutant", "lose-cleanup-payer"], 1),
    ("fos-37m9-m22-rewind-spent-unit", ["model-check", "--model", "M22", "--mutant", "rewind-spent-unit"], 1),
    ("fos-37m9-m22-resurrect-stale-client", ["model-check", "--model", "M22", "--mutant", "resurrect-stale-client"], 1),
    ("fos-37m9-m22-seal-with-undurable-range", ["model-check", "--model", "M22", "--mutant", "seal-with-undurable-range"], 1),
    ("fos-37m9-m22-upgrade-format-with-reader1", ["model-check", "--model", "M22", "--mutant", "upgrade-format-with-reader1"], 1),
    ("fos-znmx-receipts-valid", ["receipt-check", "--mutate", "none"], 0),
    ("fos-znmx-receipts-stale-input", ["receipt-check", "--mutate", "stale-input"], 1),
    ("fos-znmx-receipts-stale-tool", ["receipt-check", "--mutate", "stale-tool"], 1),
    ("fos-znmx-receipts-drop-m22", ["receipt-check", "--mutate", "drop-m22"], 1),
    ("fos-znmx-receipts-forged-count", ["receipt-check", "--mutate", "forged-count"], 1),
    ("fos-znmx-receipts-wrong-gate", ["receipt-check", "--mutate", "wrong-gate"], 1),
    ("fos-znmx-invalid-mutant-exit-2", ["model-check", "--model", "M3", "--mutant", "not-a-mutant"], 2),
)

EXPECTED_VIOLATIONS: dict[str, str] = {
    "fos-5j7e-m3-sleep-past-wake": "M3:InvNoLostWake",
    "fos-5j7e-m3-double-consume-reply": "M3:InvSingleTerminalReply",
    "fos-5j7e-m3-complete-after-close": "M3:InvNoCompletionAfterClose",
    "fos-5j7e-m3-reuse-buffer-before-return": "M3:InvBufferReturnBeforeReuse",
    "fos-9qmnm-m3-old-return-frees-the-buffer": "M3:InvBufferReturnBeforeReuse",
    "fos-9qmnm-m3-reserved-index-hole": "M3:InvNoHole",
    "fos-9qmnm-m3-units-use-up-the-reserve": "M3:InvRoom",
    "fos-9qmnm-m3-split-unit": "M3:InvUnitWhole",
    "fos-9qmnm-m3-linked-operation-forgotten": "M3:InvLinkFollowsOk",
    "fos-9qmnm-m3-successor-starts-after-an-error": "M3:InvLinkFollowsOk",
    "fos-9qmnm-m3-poller-sleeps-past-an-entry": "M3:InvPollerSeesEntries",
    "fos-9qmnm-m3-owner-ignores-the-flag": "M3:InvPollerSeesEntries",
    "fos-9qmnm-m3-room-without-a-wake": "M3:InvPollerSeesEntries",
    "fos-9qmnm-m3-cancel-drops-a-taken-event": "M3:InvTakenEventHasRecord",
    "fos-9qmnm-m3-cancel-behind-a-blocked-head": "M3:InvCancelReaches",
    "fos-9qmnm-m3-stale-activation-takes-an-entry": "M3:InvNoStaleActivation",
    "fos-9qmnm-m3-late-answer-counts": "M3:InvOneAnswer",
    "fos-a5k7-m4-young-debt": "M4:InvNoFalseSync",
    "fos-a5k7-m4-late-answer-counts": "M4:InvNoFalseSync",
    "fos-a5k7-m4-old-ticket-counts": "M4:InvNoFalseSync",
    "fos-a5k7-m4-failed-cut-forgotten": "M4:InvNoFalseSync",
    "fos-a5k7-m4-cut-beside-an-old-image": "M4:InvCutAlone",
    "fos-a5k7-m4-page-behind-a-cut": "M4:InvCutAlone",
    "fos-a5k7-m4-cut-in-another-ticket": "M4:InvCutIsOwed",
    "fos-a5k7-m4-good-write-hides-a-failure": "M4:InvFailureStays",
    "fos-a5k7-m4-lost-server-hides-a-failed-flush": "M4:InvFailureStays",
    "fos-a5k7-m4-void-ticket-kept": "M4:InvGoesOn",
    "fos-p8wr-m5-redispatch-on-unknown": "M5:InvOneUsePerPermit",
    "fos-p8wr-m5-spend-stale-gen": "M5:InvCurrentGenSpend",
    "fos-p8wr-m5-dispatch-without-intent": "M5:InvIntentBeforeDispatch",
    "fos-p8wr-m5-confirm-prefix-without-dispatch": "M5:InvPrefixRecoveryMonotone",
    "fos-4onb-m7-asymmetric-join": "M7:InvJoinCommutative",
    "fos-4onb-m7-unauthorized-downward-flow": "M7:InvOnlyDeclassificationFlowsDown",
    "fos-4onb-m7-unauthorized-integrity-rise": "M7:InvOnlyEndorseRaisesIntegrity",
    "fos-4onb-m7-unauthorized-taint-clear": "M7:InvOnlySanitizeClearsTaint",
    "fos-f0zn-m17-stale-exec-alias-wx": "M17:InvFrameWxorX",
    "fos-f0zn-m17-retire-before-shootdown": "M17:InvNoRetireWhileLiveOrStale",
    "fos-f0zn-m17-retire-while-walker-active": "M17:InvNoRetireWhileLiveOrStale",
    "fos-f0zn-m17-flip-without-icache-sync": "M17:InvExecRequiresSyncedIcache",
    "fos-o5nk-m18-restore-lower-floor-on-pop": "M18:InvRetainedFloorMonotone",
    "fos-o5nk-m18-release-before-copier-ack": "M18:InvJoinBeforeRelease",
    "fos-o5nk-m18-expose-before-edge-cut": "M18:InvJoinAndCutBeforeExposure",
    "fos-o5nk-m18-expose-despite-overflow": "M18:InvOverflowFailsClosed",
    "fos-lykt-m19-reuse-pinned-after-reset": "M19:InvNoPrematureDmaReuse",
    "fos-lykt-m19-arm-with-pending-edge": "M19:InvNoLostIrqEdge",
    "fos-lykt-m19-release-pin-before-dev-cache": "M19:InvResetGroupQuiescence",
    "fos-lykt-m19-arm-ignoring-port-overflow": "M19:InvNoLostIrqEdge",
    "fos-l4ew-m20-visible-after-cancel": "M20:InvTxDecisionAgreement",
    "fos-l4ew-m20-abandoned-pin": "M20:InvPinSafety",
    "fos-l4ew-m20-commit-stale-gen-after-remount": "M20:InvStaleGenFenced",
    "fos-l4ew-m20-drop-pin-before-durable": "M20:InvPinSafety",
    "fos-l4ew-m20-journal-ahead-of-apply": "M20:InvContiguousJournalPrefix",
    "fos-37m9-m22-lose-cleanup-payer": "M22:InvCleanupPayerPreserved",
    "fos-37m9-m22-rewind-spent-unit": "M22:InvMonotoneSpend",
    "fos-37m9-m22-resurrect-stale-client": "M22:InvNoAuthorityResurrection",
    "fos-37m9-m22-seal-with-undurable-range": "M22:InvPrefixFloorAndReaderCompat",
    "fos-37m9-m22-upgrade-format-with-reader1": "M22:InvPrefixFloorAndReaderCompat",
}

EXPECTED_RECEIPT_ERRORS: dict[str, str] = {
    "fos-znmx-receipts-stale-input": "StaleInputDigest",
    "fos-znmx-receipts-stale-tool": "StaleToolDigest",
    "fos-znmx-receipts-drop-m22": "MissingSubject",
    "fos-znmx-receipts-forged-count": "ReplayMismatch",
    "fos-znmx-receipts-wrong-gate": "GateMismatch",
}


MAX_JSON_DEPTH = 128


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _to_bytes(value: object) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace")
    return b""


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _check_json_depth(value: object, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        if isinstance(cur, dict):
            nxt = depth + 1
            for item in cur.values():
                if isinstance(item, (dict, list)):
                    stack.append((item, nxt))
        elif isinstance(cur, list):
            nxt = depth + 1
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, nxt))


def _strict_json_loads(raw: str | bytes) -> object:
    def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, TypeError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    _check_json_depth(parsed)
    return parsed


def _contains_canary(obj: object, canary: str) -> bool:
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


def _text_contains_canary(raw: bytes | str | None, canary: str) -> bool:
    if not canary or not raw:
        return False
    if isinstance(raw, bytes):
        if canary.encode() in raw:
            return True
        text = raw.decode("utf-8", errors="replace")
    else:
        text = raw
        if canary in text:
            return True
    if "\\" in text:
        try:
            if _contains_canary(json.loads(text), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in text.splitlines():
            if "\\" not in line:
                continue
            try:
                if _contains_canary(json.loads(line), canary):
                    return True
            except (ValueError, RecursionError):
                pass
        if "\\u" in text or "\\/" in text:
            unescaped = re.sub(
                r"\\u([0-9a-fA-F]{4})",
                lambda m: chr(int(m.group(1), 16)),
                text.replace("\\/", "/"),
            )
            if canary in unescaped:
                return True
    return False


def make_scratch_dir() -> Path:
    raw = os.environ.get("BIG_SCRATCH", "").strip()
    root_res = ROOT.resolve()
    base = Path(tempfile.gettempdir()).resolve()
    if raw:
        try:
            cand = Path(raw).resolve()
            if cand != root_res and root_res not in cand.parents:
                base = cand
        except OSError:
            pass
    path = base / f"lab10-g1-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _is_pos_int(v: object, minimum: int = 1) -> bool:
    return type(v) is int and v >= minimum


def _is_trace(v: object) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(item, str) and item for item in v)


def validate_case(case_id: str, payload: dict[str, Any]) -> str | None:
    if case_id == "fos-znmx-invalid-mutant-exit-2":
        if payload.get("status") != "unavailable" or payload.get("code") != "INVALID_ARG":
            return f"expected unavailable/INVALID_ARG, got {payload}"
        return None
    if payload.get("evidence_class") != "FixtureReadiness":
        return f"wrong evidence_class: {payload.get('evidence_class')}"
    if payload.get("qualifies_product_integration") is not False:
        return "qualifies_product_integration must be False"
    if payload.get("qualifies_native_evidence") is not False:
        return "qualifies_native_evidence must be False"

    if case_id == "fos-znmx-receipts-valid":
        if (
            payload.get("status") != "passed"
            or type(payload.get("mismatch_count")) is not int
            or payload["mismatch_count"] != 0
        ):
            return f"expected valid receipts, got {payload}"
        if payload.get("due_models_checked") != list(lab10_g1.G1_MODEL_META.keys()):
            return "due_models_checked mismatch"
        return None

    if case_id in EXPECTED_RECEIPT_ERRORS:
        expected_code = EXPECTED_RECEIPT_ERRORS[case_id]
        fm = payload.get("first_mismatch")
        if payload.get("status") != "failed" or not isinstance(fm, dict) or fm.get("code") != expected_code:
            return f"expected {expected_code}, got {fm}"
        return None

    if case_id in EXPECTED_VIOLATIONS:
        expected_inv = EXPECTED_VIOLATIONS[case_id]
        if (
            payload.get("status") != "failed"
            or payload.get("violated_invariant") != expected_inv
            or not isinstance(payload.get("first_bad_transition"), str)
            or not payload["first_bad_transition"]
            or not _is_trace(payload.get("minimized_trace"))
        ):
            return f"expected violation {expected_inv}, got {payload.get('violated_invariant')}"
        return None

    # Clean model cases
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "fos-5j7e-m3-clean": lambda p: p.get("status") == "passed" and _is_pos_int(p.get("park_races_checked")) and _is_pos_int(p.get("closed_states_reached")) and _is_pos_int(p.get("buf_reuses_checked")),
        "fos-09ht-m4-clean": lambda p: p.get("status") == "passed" and all(_is_pos_int(p.get(name)) for name in (
            "halves_back_in_the_other_order", "images_newer_than_their_ticket", "old_answers_after_a_failed_flush",
            "old_images_beside_a_waiting_cut", "cuts_owed_again", "flushes_of_a_lost_server",
            "all_durable_after_a_failure", "failures_told_after_the_repair")),
        "fos-p8wr-m5-clean": lambda p: p.get("status") == "passed" and _is_pos_int(p.get("unknown_caller_closed_reconciled")) and _is_pos_int(p.get("stale_refused_states")),
        "fos-4onb-m7-clean": lambda p: p.get("status") == "passed" and type(p.get("incomparable_lub_ab")) is int and p.get("incomparable_lub_ab") == 3 and type(p.get("incomparable_lub_ba")) is int and p.get("incomparable_lub_ba") == 3 and _is_pos_int(p.get("unauthorized_downward_flows_blocked")) and _is_pos_int(p.get("unauthorized_integrity_rises_blocked")) and _is_pos_int(p.get("unauthorized_taint_clears_blocked")),
        "fos-f0zn-m17-clean": lambda p: p.get("status") == "passed" and _is_pos_int(p.get("flips_reached")) and _is_pos_int(p.get("retires_reached")) and _is_pos_int(p.get("pins_exercised")) and _is_pos_int(p.get("walkers_preempted")),
        "fos-o5nk-m18-clean": lambda p: p.get("status") == "passed" and _is_pos_int(p.get("popped_with_retained_floor")) and _is_pos_int(p.get("peer_acked")) and _is_pos_int(p.get("edges_cut")) and _is_pos_int(p.get("overflows_denied")),
        "fos-lykt-m19-clean": lambda p: p.get("status") == "passed" and _is_pos_int(p.get("delayed_dma_past_reset_states")) and _is_pos_int(p.get("safe_reuses")) and _is_pos_int(p.get("port_overflows_seen")),
        "fos-l4ew-m20-clean": lambda p: p.get("status") == "passed" and _is_pos_int(p.get("cancel_boundary_reconciled")) and _is_pos_int(p.get("remount_stale_fenced")),
        "fos-37m9-m22-clean": lambda p: p.get("status") == "passed" and _is_pos_int(p.get("fair_recovered_success_states")),
    }
    fn = checks.get(case_id)
    if fn is None:
        return f"no validator for {case_id}"
    return None if fn(payload) else f"clean check failed for {case_id}: {payload}"


def reconcile_events(events: list[dict[str, Any]], expected_cases: list[str], expected_run: str) -> dict[str, Any]:
    dict_events: list[dict[str, Any]] = []
    malformed_rows = 0
    for e in events:
        if not isinstance(e, dict) or not isinstance(e.get("case"), str) or not e["case"]:
            malformed_rows += 1
            continue
        dict_events.append(e)
    seen = Counter(str(e["case"]) for e in dict_events)
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    foreign_runs = sorted({str(e.get("run", "")) for e in dict_events if e.get("run") != expected_run})
    unexpected = sorted(set(seen) - set(expected_cases))
    missing = sorted(set(expected_cases) - set(seen))
    passed: list[str] = []
    failed: list[str] = []
    for e in dict_events:
        case = str(e["case"])
        if case not in expected_cases or seen[case] != 1:
            continue
        if (
            e.get("run") == expected_run
            and "first_divergence" in e
            and e["first_divergence"] is None
            and e.get("leaked_canary") is False
        ):
            passed.append(case)
        else:
            failed.append(case)
    errors: list[str] = []
    if not expected_cases or len(set(expected_cases)) != len(expected_cases):
        errors.append("empty or duplicate expected_cases")
    if malformed_rows:
        errors.append(f"malformed_rows: {malformed_rows}")
    if duplicates:
        errors.append(f"duplicates: {duplicates}")
    if foreign_runs:
        errors.append(f"foreign_runs: {foreign_runs}")
    if unexpected:
        errors.append(f"unexpected: {unexpected}")
    if missing:
        errors.append(f"missing: {missing}")
    if failed:
        errors.append(f"failed: {failed}")
    return {
        "ok": not errors,
        "status": "passed" if not errors else "failed",
        "expected": len(expected_cases),
        "passed": len(passed),
        "failed": len(failed) + len(set(duplicates).intersection(expected_cases)) + malformed_rows,
        "unrun": len(missing),
        "errors": errors,
    }


def run_e2e(*, run_tlc: bool = False) -> int:
    run_id = f"lab10-g1-{uuid.uuid4().hex[:10]}"
    attempt = "attempt-1"
    scratch = make_scratch_dir()
    canary = f"CANARY_LAB10_G1_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    any_unavailable = False
    any_failed = False
    for step, (case_id, cli_args, expected_exit) in enumerate(FROZEN_CASES, start=1):
        env = os.environ.copy()
        env["FOS_LAB10_G1_CANARY"] = canary
        t0 = time.monotonic()
        timed_out = False
        try:
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER_SCRIPT), *cli_args],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                # A receipt check replays all nine models: 12 s of CPU time, 32 s by the clock on a loaded machine.
                timeout=120,
            )
            rc_obs: int | None = proc.returncode
            stdout_b, stderr_b = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc_obs = 124
            stdout_b = _to_bytes(exc.stdout)
            stderr_b = _to_bytes(exc.stderr)
        except OSError:
            rc_obs = None
            stdout_b = b""
            stderr_b = b""
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        payload: dict[str, Any] | None = None
        try:
            parsed = _strict_json_loads(stdout_b)
            if isinstance(parsed, dict):
                payload = parsed
        except (ValueError, UnicodeDecodeError, RecursionError):
            payload = None
        leaked = (
            _text_contains_canary(stdout_b, canary)
            or _text_contains_canary(stderr_b, canary)
            or (payload is not None and _contains_canary(payload, canary))
        )

        divergence: str | None = None
        if leaked:
            any_failed = True
            divergence = "canary leaked"
        elif timed_out:
            any_failed = True
            divergence = "checker timed out"
        elif rc_obs is None:
            any_unavailable = True
            divergence = "checker unavailable"
        elif rc_obs != expected_exit:
            any_failed = True
            divergence = f"exit expected {expected_exit}, observed {rc_obs}"
        elif payload is None:
            any_failed = True
            divergence = "missing or invalid JSON object"
        else:
            divergence = validate_case(case_id, payload)
            if divergence is not None:
                any_failed = True

        events.append({
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "fixture": sha256_bytes(f"{case_id}:{' '.join(cli_args)}".encode())[:16],
            "expected": {"exit": expected_exit},
            "observed": {
                "exit": rc_obs,
                "status": None if leaked else ("did-not-run" if rc_obs is None else (payload.get("status") if payload else None)),
                "violated_invariant": None if leaked else (payload.get("violated_invariant") if payload else None),
            },
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": f"python3 -IB scripts/check_lab10_g1.py {' '.join(cli_args)}",
        })

    reconciliation = reconcile_events(events, [c[0] for c in FROZEN_CASES], run_id)
    events_path = scratch / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    ext_tools = lab10_g1.probe_external_tools(run_lean=True)
    lean_ok = ext_tools.get("external_lean_lane") != "failed"
    tlc_status = "did-not-run"
    if run_tlc:
        tlc_res = refine.run_model_suite(refine.G1_STANDALONE_MODELS, os.getenv("FOS_TLC_JAR"))
        tlc_status = tlc_res["status"]
        ext_tools["external_tlc_lane"] = tlc_status
        ext_tools["external_tlc_detail"] = {
            "run": tlc_res.get("run"),
            "counts": tlc_res.get("counts"),
            "first_divergence": tlc_res.get("first_divergence"),
            "models": [
                {
                    "model": m.get("model"),
                    "status": m.get("status"),
                    "distinct": (m.get("observed") or {}).get("distinct"),
                    "depth": (m.get("observed") or {}).get("depth"),
                    "mutants_passed": (m.get("observed") or {}).get("mutants_passed"),
                    "unreachable_actions": (m.get("observed") or {}).get("unreachable_actions"),
                    "python_agreed": (m.get("observed") or {}).get("python_agreed"),
                }
                for m in tlc_res.get("models", [])
            ],
        }
    tlc_failed = run_tlc and tlc_status == "failed"
    tlc_unrun = run_tlc and tlc_status == "did-not-run"
    if any_failed or not lean_ok or tlc_failed or (not any_unavailable and not reconciliation["ok"]):
        overall = "failed"
        rc = 1
    elif any_unavailable or tlc_unrun:
        overall = "did-not-run"
        rc = 2
    else:
        overall = "passed"
        rc = 0
    summary = {
        "run": run_id,
        "attempt": attempt,
        "evidence_class": "FixtureReadiness",
        "qualifies_product_integration": False,
        "qualifies_native_evidence": False,
        "status": overall,
        "reconciliation": reconciliation,
        "external_tools": ext_tools,
        "events_path": str(events_path),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


class Lab10G1UnitTests(unittest.TestCase):
    def test_all_nine_g1_models_clean_and_corrupted_counterparts(self) -> None:
        for mid, fn in lab10_g1.CHECKERS.items():
            clean = fn("none")
            self.assertEqual(clean["status"], "passed", f"{mid} clean failed: {clean}")
            self.assertEqual(clean["evidence_class"], "FixtureReadiness")
            self.assertFalse(clean["qualifies_product_integration"])
            self.assertGreater(int(clean["states_explored"]), 0)

        for case_id, expected_inv in EXPECTED_VIOLATIONS.items():
            # Find CLI args for this mutant case
            args = next(a for c, a, _ in FROZEN_CASES if c == case_id)
            mid = args[2]
            mutant = args[4]
            res = lab10_g1.CHECKERS[mid](mutant)
            self.assertEqual(res["status"], "failed", f"{case_id} should fail")
            self.assertEqual(res["violated_invariant"], expected_inv)
            self.assertTrue(res["minimized_trace"])

    def test_g1_receipts_and_stale_receipt_rejection(self) -> None:
        valid = lab10_g1.build_valid_g1_receipts()
        self.assertEqual(len(valid), 9)
        ok = lab10_g1.check_g1_receipts(valid)
        self.assertEqual(ok["status"], "passed")
        self.assertEqual(ok["mismatch_count"], 0)

        stale_input = [dict(r) for r in valid]
        stale_input[0]["input_sha256"] = "0" * 64
        bad = lab10_g1.check_g1_receipts(stale_input)
        self.assertEqual(bad["status"], "failed")
        self.assertEqual(bad["first_mismatch"]["code"], "StaleInputDigest")

        stale_tool = [dict(r) for r in valid]
        stale_tool[1]["tool_digest"] = "f" * 64
        bad2 = lab10_g1.check_g1_receipts(stale_tool)
        self.assertEqual(bad2["status"], "failed")
        self.assertEqual(bad2["first_mismatch"]["code"], "StaleToolDigest")

        dropped = [r for r in valid if r["id"] != "M22"]
        bad3 = lab10_g1.check_g1_receipts(dropped)
        self.assertEqual(bad3["status"], "failed")
        self.assertEqual(bad3["first_mismatch"]["code"], "MissingSubject")

        bool_forged = [dict(r) for r in valid]
        bool_forged[0]["checked_states"] = True
        bad4 = lab10_g1.check_g1_receipts(bool_forged)
        self.assertEqual(bad4["status"], "failed")
        self.assertEqual(bad4["first_mismatch"]["code"], "ReplayMismatch")

        bad_tool = [dict(r) for r in valid]
        bad_tool[0]["tool"] = "ForgedTool"
        bad5 = lab10_g1.check_g1_receipts(bad_tool)
        self.assertEqual(bad5["status"], "failed")
        self.assertEqual(bad5["first_mismatch"]["code"], "ToolMismatch")

        bad_unit = [dict(r) for r in valid]
        bad_unit[0]["unit"] = "fos-wrong"
        bad6 = lab10_g1.check_g1_receipts(bad_unit)
        self.assertEqual(bad6["status"], "failed")
        self.assertEqual(bad6["first_mismatch"]["code"], "UnitMismatch")

        bad_non_dict = ["not-a-dict", *valid[1:]]
        bad7 = lab10_g1.check_g1_receipts(bad_non_dict)
        self.assertEqual(bad7["status"], "failed")
        self.assertEqual(bad7["first_mismatch"]["code"], "MalformedReceipt")

        bad_abs_path = [dict(r) for r in valid]
        bad_abs_path[0]["input_path"] = str((lab10_g1.MODELS_DIR / "M3_rings.tla").resolve())
        bad8 = lab10_g1.check_g1_receipts(bad_abs_path)
        self.assertEqual(bad8["status"], "failed")
        self.assertEqual(bad8["first_mismatch"]["code"], "WrongModelInputPath")

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(lab10_g1.shutil, "which", return_value=None),
                mock.patch.dict(os.environ, {"FOS_TLC_JAR": td}),
            ):
                self.assertEqual(lab10_g1.probe_external_tools()["external_tlc_detected"], "false")

    def test_reconciler_rejects_missing_duplicate_foreign_and_canary_leak(self) -> None:
        base = [
            {"run": "r1", "case": "c1", "first_divergence": None, "leaked_canary": False},
            {"run": "r1", "case": "c2", "first_divergence": None, "leaked_canary": False},
        ]
        self.assertTrue(reconcile_events(base, ["c1", "c2"], "r1")["ok"])
        self.assertFalse(reconcile_events([], [], "r1")["ok"])
        self.assertFalse(reconcile_events(base[:1], ["c1", "c2"], "r1")["ok"])
        self.assertFalse(reconcile_events(base + [base[0]], ["c1", "c2"], "r1")["ok"])
        self.assertFalse(reconcile_events([dict(base[0], run="foreign"), base[1]], ["c1", "c2"], "r1")["ok"])
        self.assertFalse(reconcile_events([dict(base[0], leaked_canary=True), base[1]], ["c1", "c2"], "r1")["ok"])
        # Omitted first_divergence, non-dict rows, and non-string cases must fail closed cleanly.
        self.assertFalse(reconcile_events([{"run": "r1", "case": "c1", "leaked_canary": False}, base[1]], ["c1", "c2"], "r1")["ok"])
        self.assertFalse(reconcile_events(["bad-row", base[0], base[1]], ["c1", "c2"], "r1")["ok"])  # type: ignore[list-item]
        self.assertFalse(reconcile_events([dict(base[0], case=123), base[1]], ["c1", "c2"], "r1")["ok"])
        # Strict JSON rejects duplicates, NaN/Infinity, and excessive depth; canary check catches Unicode escapes.
        self.assertEqual(_strict_json_loads('{"status": "passed"}'), {"status": "passed"})
        for bad_json in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}', "[" * 1500 + "]" * 1500):
            with self.assertRaises(ValueError):
                _strict_json_loads(bad_json)
        tok = "CANARY_LAB10_G1_deadbeef"
        escaped = json.dumps({"msg": "\\u0043ANARY_LAB10_G1_deadbeef"}).replace("\\\\u0043", "\\u0043")
        self.assertNotIn(tok, escaped)
        self.assertTrue(_contains_canary(_strict_json_loads(escaped), tok))
        self.assertTrue(_text_contains_canary(b"stderr: \\u0043ANARY_LAB10_G1_deadbeef", tok))
        self.assertFalse(_contains_canary({"msg": "clean"}, tok))
        # Timed-out checker subprocess must fail (exit 1), never downgrade to did-not-run (exit 2).
        import io
        buf = io.StringIO()
        with (
            mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 1)),
            mock.patch.object(lab10_g1, "probe_external_tools", return_value={"external_lean_lane": "did-not-run"}),
            mock.patch.object(sys, "stdout", buf),
        ):
            rc_timeout = run_e2e(run_tlc=False)
        self.assertEqual(rc_timeout, 1)
        rep_timeout = json.loads(buf.getvalue())
        self.assertEqual(rep_timeout["status"], "failed")
        # validate_case rejects bool-as-int, float-as-int, stringified/non-numeric counts, and non-list traces.
        common = {
            "evidence_class": "FixtureReadiness",
            "qualifies_product_integration": False,
            "qualifies_native_evidence": False,
        }
        m3_ok = {**common, "status": "passed", "park_races_checked": 2, "closed_states_reached": 1, "buf_reuses_checked": 1}
        self.assertIsNone(validate_case("fos-5j7e-m3-clean", m3_ok))
        for bad_val in (True, "1", "bad", 1.5, None, 0):
            self.assertIsNotNone(validate_case("fos-5j7e-m3-clean", {**m3_ok, "park_races_checked": bad_val}))
        rcpt_ok = {**common, "status": "passed", "mismatch_count": 0, "due_models_checked": list(lab10_g1.G1_MODEL_META.keys())}
        self.assertIsNone(validate_case("fos-znmx-receipts-valid", rcpt_ok))
        self.assertIsNotNone(validate_case("fos-znmx-receipts-valid", {**rcpt_ok, "mismatch_count": False}))
        m7_ok = {
            **common, "status": "passed", "incomparable_lub_ab": 3, "incomparable_lub_ba": 3,
            "unauthorized_downward_flows_blocked": 1, "unauthorized_integrity_rises_blocked": 1,
            "unauthorized_taint_clears_blocked": 1,
        }
        self.assertIsNone(validate_case("fos-4onb-m7-clean", m7_ok))
        self.assertIsNotNone(validate_case("fos-4onb-m7-clean", {**m7_ok, "incomparable_lub_ab": 3.0}))
        viol_ok = {
            **common, "status": "failed", "violated_invariant": "M5:InvOneUsePerPermit",
            "first_bad_transition": "Redispatch", "minimized_trace": ["Dispatch", "Redispatch"],
        }
        self.assertIsNone(validate_case("fos-p8wr-m5-redispatch-on-unknown", viol_ok))
        self.assertIsNotNone(validate_case("fos-p8wr-m5-redispatch-on-unknown", {**viol_ok, "first_bad_transition": True}))
        self.assertIsNotNone(validate_case("fos-p8wr-m5-redispatch-on-unknown", {**viol_ok, "minimized_trace": "none"}))
        self.assertIsNotNone(validate_case("fos-p8wr-m5-redispatch-on-unknown", {**viol_ok, "minimized_trace": [""]}))

    def test_m7_lean_kernel_proof_and_negative_downward_flow_control(self) -> None:
        res = lab10_g1.verify_m7_lean()
        if res["status"] == "did-not-run":
            self.assertIn("lean not found", res.get("reason", ""))
            return
        self.assertEqual(res["status"], "passed", res)
        self.assertEqual(res["theorems_verified"], 23)
        self.assertEqual(res["positive_exit"], 0)
        self.assertTrue(res["positive_sorry_free"])
        self.assertTrue(res["positive_axioms_clean"])
        self.assertTrue(res["negative_downward_flow_rejected"])
        self.assertTrue(res["negative_integrity_rise_rejected"])
        self.assertTrue(res["negative_taint_strip_via_declassify_rejected"])

        # Regression controls: empty file, permissive `flowsTo := true`, custom axiom, and missing path.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            missing = lab10_g1.verify_m7_lean(tmp / "missing.lean")
            self.assertEqual(missing["status"], "did-not-run")

            empty = tmp / "empty.lean"
            empty.write_text("", encoding="utf-8")
            empty_res = lab10_g1.verify_m7_lean(empty)
            self.assertEqual(empty_res["status"], "failed", empty_res)
            self.assertFalse(empty_res["positive_axioms_clean"])
            self.assertFalse(empty_res["negative_downward_flow_rejected"])

            orig = (lab10_g1.MODELS_DIR / "M7_labels.lean").read_text(encoding="utf-8")
            permissive_src = orig.replace(
                "def flowsTo (src dst : Label) : Bool :=\n  (src.bits &&& dst.bits) == src.bits",
                "def flowsTo (_src _dst : Label) : Bool := true",
            )
            self.assertNotEqual(permissive_src, orig)
            permissive = tmp / "permissive.lean"
            permissive.write_text(permissive_src, encoding="utf-8")
            perm_res = lab10_g1.verify_m7_lean(permissive)
            self.assertEqual(perm_res["status"], "failed", perm_res)
            self.assertFalse(perm_res["negative_downward_flow_rejected"])

            perm_int_src = orig.replace(
                "def Integrity.ge (src dst : Integrity) : Bool :=\n  decide (dst.rank <= src.rank)",
                "def Integrity.ge (_src _dst : Integrity) : Bool := true",
            )
            self.assertNotEqual(perm_int_src, orig)
            perm_int = tmp / "permissive_int.lean"
            perm_int.write_text(perm_int_src, encoding="utf-8")
            perm_int_res = lab10_g1.verify_m7_lean(perm_int)
            self.assertEqual(perm_int_res["status"], "failed", perm_int_res)
            self.assertFalse(perm_int_res["negative_integrity_rise_rejected"])

            perm_taint_src = orig.replace(
                "def bitSubset (a b : BitVec 2) : Bool :=\n  (a &&& b) == a",
                "def bitSubset (_a _b : BitVec 2) : Bool := true",
            )
            self.assertNotEqual(perm_taint_src, orig)
            perm_taint = tmp / "permissive_taint.lean"
            perm_taint.write_text(perm_taint_src, encoding="utf-8")
            perm_taint_res = lab10_g1.verify_m7_lean(perm_taint)
            self.assertEqual(perm_taint_res["status"], "failed", perm_taint_res)
            self.assertFalse(perm_taint_res["negative_taint_strip_via_declassify_rejected"])

            cheated_src = orig.replace(
                "theorem join_comm (a b : Label) : join a b = join b a := by\n"
                "  cases a with | mk ab =>\n"
                "  cases b with | mk bb =>\n"
                "  simp [join]\n"
                "  revert ab bb\n"
                "  decide",
                "axiom cheat_join_comm (a b : Label) : join a b = join b a\n"
                "theorem join_comm (a b : Label) : join a b = join b a := cheat_join_comm a b",
            )
            self.assertNotEqual(cheated_src, orig)
            cheated = tmp / "cheated.lean"
            cheated.write_text(cheated_src, encoding="utf-8")
            cheat_res = lab10_g1.verify_m7_lean(cheated)
            self.assertEqual(cheat_res["status"], "failed", cheat_res)
            self.assertFalse(cheat_res["positive_axioms_clean"])


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.10 G1 readiness unit + E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run unit tests")
    parser.add_argument("--e2e", action="store_true", help="Run every frozen case through the CLI")
    parser.add_argument(
        "--tlc",
        action="store_true",
        help="Also run real standalone TLC + per-invariant .tla mutants on all 8 G1 TLA+ models (exit 2 if FOS_TLC_JAR missing)",
    )
    args = parser.parse_args()
    if not args.unit and not args.e2e:
        args.unit = True
        args.e2e = True
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab10G1UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if args.e2e:
        return run_e2e(run_tlc=args.tlc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
