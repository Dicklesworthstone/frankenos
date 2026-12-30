#!/usr/bin/env python3
"""AGT.03 G1 (`fos-zwqbc` / `fos-a42`) integrated E2E harness for the `fos` CLI.

Exercises all four AGT.03 G1 work units against the real compiled `nervec` binary:
  - `fos-ncc`: Nerve-generated command discovery (`capabilities`, `robot-docs guide`,
               nested `memory proof show`, `situation` audit-volatile posture, edit-distance-1
               public R0 typo correction, and write/invisible-command typo negative control
               with zero dispatch and zero hidden suggestions, plus `--force`/`--yes` rejection).
  - `fos-oiu`: Independent TOON, JSON, and Human rendering from one value; robot mode never
               reads TTY; piping foreign text resembling a success envelope yields exactly ONE
               D.3 wrapped envelope without decoration; forged stdout, raw stream interleaving,
               and foreign exit code 91 rejected by independent stream verifier.
  - `fos-63h`: Uncounted truncated listing returns exact `returned`, `total: {state: "Unknown"}`,
               `truncated: true`, and usable continuation `--cursor` fetching page 2 seamlessly;
               narrow clearance returns `Withheld`.
  - `fos-0tl`: `--min-anchor` ahead of projection returns explicit lag (exit 7 `PROJECTION_LAG`),
               after catch-up returns covered result (exit 0), incomparable lineage fails closed
               (exit 4 `INCOMPARABLE_ANCHOR`). Dry run, lost reply (11), status by key,
               duplicate suppression, conflict (4) and stale authority (5) over a Unix socket.

Prerequisites:
  - Python 3.11+
  - Compiled `nervec` binary (pass `--bin PATH`)

Invocation:
  python3 -IB scripts/test_agt03_e2e.py --bin <path-to-nervec>
"""

from __future__ import annotations

import argparse
import atexit
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LEASE_NERVE = ROOT / "nerve" / "lease.nerve"
WORKSPACE_NERVE = ROOT / "nerve" / "workspace.nerve"

FROZEN_CASES: tuple[str, ...] = (
    "fos-ncc-capabilities-and-noun-catalog",
    "fos-ncc-robot-docs-and-nested-memory-proof-show",
    "fos-ncc-edit-distance-1-public-r0-discovery-typo",
    "fos-ncc-write-typo-near-invisible-command-zero-dispatch-no-disclosure",
    "fos-ncc-forbidden-force-and-yes-flags-rejected",
    "fos-oiu-toon-json-human-three-formats-parity",
    "fos-oiu-piped-foreign-success-envelope-wrapped-single-result-json",
    "fos-oiu-piped-foreign-success-envelope-wrapped-single-result-toon",
    "fos-oiu-forged-stdout-and-interleaving-rejected",
    "fos-oiu-foreign-exit-91-rejected",
    "fos-63h-uncounted-truncated-listing-unknown-total-and-cursor-page2",
    "fos-63h-narrow-clearance-withheld-holder",
    "fos-0tl-min-anchor-ahead-returns-explicit-lag",
    "fos-0tl-min-anchor-after-catchup-covered",
    "fos-0tl-incomparable-anchor-lineage-rejected",
    "fos-0tl-dry-run-lost-reply-idempotent-retry-conflict-stale-hosted-socket",
    "fos-j48qh-unknown-never-advises-resend",
    "fos-j48qh-embedding-cannot-upgrade-simulation",
    "fos-j48qh-read-only-status-missing-and-malformed",
    "fos-j48qh-dictionary-and-foreign-child",
    "fos-j48qh-lost-reply-toon-verifier",
    "fos-rgwtt-visible-bindings-and-flag-parity",
    "fos-rgwtt-selected-record-and-authority",
    "fos-rgwtt-reject-incompatible-bindings",
    "fos-rgwtt-refuse-ambiguous-or-unapproved-operations",
    "fos-qrl56-independent-receiver-and-forged-selection",
    "fos-rgwtt-foreground-session-and-subtree-handoff",
    "fos-g4bbx-cli-three-surface-challenge-race-restart-and-narrow-replay",
    "fos-g4bbx-real-child-exits-signal9-forged-stdout-and-descendants",
    "fos-g4bbx-wrong-class-receipt-and-unbacked-native-cli-controls",
    "fos-g4bbx-dual-validator-seeded-fault-controls-and-redaction",
    "fos-qrl56-independent-due-path-walk-and-coverage-accounting",
    "fos-qrl56-dynamic-interface-version-and-method-mutation",
    "fos-qrl56-seeded-coverage-defects-and-denominator-controls",
)

# Independently reviewed due-path inventories (fos-qrl56): never derived from CLI discovery.
# Tuple format: (cli_path, interface, method, effect, visible_full, held_full, visible_narrow, held_narrow)
INDEPENDENT_LEASE_DUE: tuple[tuple[str, str, str, str, bool, bool, bool, bool], ...] = (
    ("fos capabilities", "fos.discovery@1", "capabilities", "R0", True, True, True, True),
    ("fos robot-docs guide", "fos.discovery@1", "robot_docs_guide", "R0", True, True, True, True),
    ("fos situation", "fos.situation@1", "show", "R0", True, True, True, True),
    ("fos memory proof show", "fos.memory@1", "proof_show", "R0", True, True, True, True),
    ("fos lease acquire", "fos.lease@1", "acquire", "R1", True, True, True, True),
    ("fos lease list", "fos.lease@1", "list", "R0", True, True, True, True),
    ("fos lease show", "fos.lease@1", "show", "R0", True, True, True, True),
    ("fos lease revoke", "fos.lease@1", "revoke", "R2", True, True, True, False),
    ("fos lease status", "fos.lease@1", "status", "R0", True, True, True, True),
)

INDEPENDENT_WORKSPACE_METHODS: tuple[tuple[str, str], ...] = (
    ("situation", "R0"),
    ("atlas", "R0"),
    ("carve_budget", "R1"),
    ("edit", "R1"),
    ("edit_status", "R0"),
    ("undo", "R2"),
    ("swarm_run", "R1"),
    ("swarm_status", "R0"),
    ("fork", "R1"),
    ("fork_edit", "R1"),
    ("compare", "R0"),
    ("promote", "R2"),
    ("discard", "R2"),
    ("oci_import", "R1"),
    ("oci_list", "R0"),
    ("oci_materialize", "R1"),
    ("service_start", "R1"),
    ("service_restart", "R2"),
    ("service_fault", "R2"),
    ("approval_challenge", "R1"),
    ("approval_vote", "R2"),
    ("secret_sign", "R1"),
    ("secret_rotate", "R2"),
    ("secret_revoke", "R2"),
    ("doctor", "R0"),
    ("confinement", "R0"),
    ("config_commit", "R2"),
    ("config_rollback", "R2"),
    ("config_views", "R1"),
    ("audit_use_cert", "R0"),
    ("audit_non_use_cert", "R0"),
    ("crash_list", "R0"),
    ("crash_seal_core", "R2"),
    ("graph_query", "R0"),
    ("identity_bind_agent", "R1"),
    ("anchor_as_of", "R0"),
    ("anchor_export_verify", "R0"),
    ("exposure_reconcile", "R1"),
    ("capsule_assemble", "R0"),
)

INDEPENDENT_WORKSPACE_DUE: tuple[tuple[str, str, str, str, bool, bool, bool, bool], ...] = (
    ("fos capabilities", "fos.discovery@1", "capabilities", "R0", True, True, True, True),
    ("fos robot-docs guide", "fos.discovery@1", "robot_docs_guide", "R0", True, True, True, True),
    *(
        (
            f"fos workspace {name.replace('_', '-')}",
            "fos.workspace@3",
            name,
            eff,
            True,
            True,
            eff != "R2",
            eff != "R2",
        )
        for name, eff in INDEPENDENT_WORKSPACE_METHODS
    ),
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _exact_int(value: Any, expected: int) -> bool:
    return _is_int(value) and value == expected


def _walk_contains_secret(obj: Any, secrets_list: tuple[str, ...]) -> bool:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if any(sec in cur for sec in secrets_list):
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _contains_secret(raw: str | bytes, *secrets_args: str) -> bool:
    """Detect raw OR JSON-escaped (\\uXXXX / \\/) secret disclosure without recursive crashes."""
    active = tuple(s for s in secrets_args if s)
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


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _enforce_json_depth(raw: str, max_depth: int = 128) -> None:
    if raw.count("{") + raw.count("[") <= max_depth:
        return
    depth = 0
    in_str = False
    escaped = False
    for ch in raw:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeded {max_depth}")
        elif ch in "}]" and depth > 0:
            depth -= 1


def _decode_unique(raw: str | bytes) -> dict[str, Any]:
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"invalid UTF-8 JSON: {exc}") from exc
    else:
        text = raw
    _enforce_json_depth(text)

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
        parsed = json.loads(text, object_pairs_hook=no_dups, parse_constant=reject_const)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _make_scratch_dir() -> Path:
    base = os.getenv("BIG_SCRATCH") or None
    try:
        return Path(tempfile.mkdtemp(prefix="agt03-", dir=base))
    except OSError:
        return Path(tempfile.mkdtemp(prefix="agt03-"))


def _run_compiled_ipc_driver(driver_path: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    resolved = driver_path.resolve()
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise ValueError(f"compiled IPC driver not executable: {resolved}")
    return subprocess.run(
        [str(resolved), *args],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def evaluate_due_path_coverage(
    due_spec: tuple[tuple[str, str, str, str, bool, bool, bool, bool], ...],
    observed_methods: list[dict[str, Any]],
    observed_steps: list[dict[str, Any]],
    *,
    audience: str,
    noun_catalog_count: int,
    expected_noun_catalog_count: int = 47,
    deferred_count: int = 0,
    unsupported_count: int = 0,
) -> dict[str, Any]:
    """Independent fos-qrl56 coverage & defect evaluator shared by live runs and seeded controls."""
    if not due_spec:
        return {
            "audience": audience,
            "due": 0,
            "visible": 0,
            "held": 0,
            "unreachable": 0,
            "exercised": 0,
            "unsupported": unsupported_count,
            "deferred": deferred_count,
            "noun_catalog_count": noun_catalog_count,
            "ok": False,
            "first_divergence": "empty_denominator",
        }
    if audience not in ("full", "narrow"):
        return {
            "audience": audience,
            "due": len(due_spec),
            "visible": 0,
            "held": 0,
            "unreachable": 0,
            "exercised": 0,
            "unsupported": unsupported_count,
            "deferred": deferred_count,
            "noun_catalog_count": noun_catalog_count,
            "ok": False,
            "first_divergence": f"invalid_audience:{audience}",
        }
    is_narrow = audience == "narrow"
    due_by_cli = {
        cli: {
            "interface": iface,
            "method": method,
            "effect": eff,
            "expected_visible": vis_n if is_narrow else vis_f,
            "expected_held": held_n if is_narrow else held_f,
        }
        for cli, iface, method, eff, vis_f, held_f, vis_n, held_n in due_spec
    }
    first_div: str | None = None
    if not _is_int(expected_noun_catalog_count) or expected_noun_catalog_count <= 0:
        first_div = f"invalid_expected_noun_catalog_count:{expected_noun_catalog_count}"
    elif not _is_int(noun_catalog_count) or noun_catalog_count != expected_noun_catalog_count:
        first_div = f"noun_catalog_count_drift:{noun_catalog_count}!={expected_noun_catalog_count}"
    if not _is_int(deferred_count) or deferred_count < 0:
        first_div = first_div or f"invalid_deferred_count:{deferred_count}"
    if not _is_int(unsupported_count) or unsupported_count < 0:
        first_div = first_div or f"invalid_unsupported_count:{unsupported_count}"

    seen_obs: dict[str, dict[str, Any]] = {}
    for entry in observed_methods:
        if not isinstance(entry, dict):
            first_div = first_div or "unbound_method:<non-dict>"
            continue
        cli = entry.get("cli")
        if not isinstance(cli, str) or not cli:
            first_div = first_div or "unbound_method:<missing-cli>"
            continue
        raw_flags = entry.get("flags")
        flags_valid = (
            isinstance(raw_flags, list)
            and all(isinstance(fl, str) and bool(fl) for fl in raw_flags)
            and len(set(raw_flags)) == len(raw_flags)
        )
        if (
            not isinstance(entry.get("interface"), str)
            or not entry.get("interface")
            or not isinstance(entry.get("method"), str)
            or not entry.get("method")
            or not isinstance(entry.get("effect"), str)
            or not entry.get("effect")
            or not flags_valid
        ):
            first_div = first_div or f"unbound_method:{cli}"
            continue
        if cli in seen_obs:
            first_div = first_div or f"duplicate_command_path:{cli}"
            continue
        seen_obs[cli] = entry
        if cli not in due_by_cli:
            first_div = first_div or f"invented_fixed_descriptor:{cli}"

    for cli, spec in due_by_cli.items():
        obs = seen_obs.get(cli)
        if spec["expected_visible"]:
            if obs is None:
                first_div = first_div or f"missing_due_path:{cli}"
            else:
                if (
                    obs.get("interface") != spec["interface"]
                    or obs.get("method") != spec["method"]
                    or obs.get("effect") != spec["effect"]
                ):
                    first_div = first_div or f"binding_mismatch:{cli}"
                elif not isinstance(obs.get("held"), bool) or obs["held"] != spec["expected_held"]:
                    first_div = first_div or f"held_mismatch:{cli}"
        else:
            if obs is not None:
                first_div = first_div or f"hidden_path_disclosed:{cli}"

    if not observed_steps:
        first_div = first_div or "zero_paths_exercised"

    exercised = 0
    for step in observed_steps:
        if not isinstance(step, dict):
            first_div = first_div or "step_failed:<non-dict>"
            continue
        raw_path = step.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            first_div = first_div or "invalid_step_path:<missing>"
            continue
        path = raw_path
        if not isinstance(step.get("is_alias"), bool):
            first_div = first_div or f"invalid_alias_flag:{path}"
            continue
        if step.get("requires_receiver") is True and step.get("receiver_observed") is not True:
            first_div = first_div or f"missing_expected_receiver:{path}"
            continue
        if not isinstance(step.get("requires_receiver"), bool) or not isinstance(step.get("receiver_observed"), bool):
            first_div = first_div or f"invalid_receiver_flag:{path}"
            continue
        exp_m = step.get("expected_method")
        obs_m = step.get("observed_method")
        if not isinstance(exp_m, str) or not exp_m or not isinstance(obs_m, str) or not obs_m or obs_m != exp_m:
            tag = "alias_misrouted" if step["is_alias"] else "method_mismatch"
            first_div = first_div or f"{tag}:{path}"
            continue
        if (
            not _is_int(step.get("observed_effects"))
            or not _is_int(step.get("expected_effects"))
            or step["observed_effects"] < 0
            or step["expected_effects"] < 0
            or step["observed_effects"] != step["expected_effects"]
        ):
            first_div = first_div or f"effect_count_mismatch:{path}"
            continue
        if step.get("ok") is not True:
            first_div = first_div or f"step_failed:{path}"
            continue
        exercised += 1
    if exercised == 0:
        first_div = first_div or "zero_paths_exercised"

    visible_count = len(seen_obs)
    held_count = sum(1 for m in seen_obs.values() if m.get("held") is True)
    unreachable_count = sum(1 for spec in due_by_cli.values() if not spec["expected_visible"])
    return {
        "audience": audience,
        "due": len(due_spec),
        "visible": visible_count,
        "held": held_count,
        "unreachable": unreachable_count,
        "exercised": exercised,
        "unsupported": unsupported_count,
        "deferred": deferred_count,
        "noun_catalog_count": noun_catalog_count,
        "ok": first_div is None,
        "first_divergence": first_div,
    }


def run_qrl56_seeded_defect_matrix() -> tuple[bool, list[dict[str, Any]]]:
    """Run all constant-noun-count seeded coverage defects + denominator/receiver controls."""
    base_methods = [
        {
            "cli": cli,
            "interface": iface,
            "method": method,
            "effect": eff,
            "held": held_f,
            "flags": ["--format"],
        }
        for cli, iface, method, eff, _vis_f, held_f, _vis_n, _held_n in INDEPENDENT_LEASE_DUE
    ]
    base_steps = [
        {
            "path": "fos robot-docs",
            "is_alias": True,
            "expected_method": "robot_docs_guide",
            "observed_method": "robot_docs_guide",
            "expected_effects": 0,
            "observed_effects": 0,
            "requires_receiver": False,
            "receiver_observed": False,
            "ok": True,
        },
        {
            "path": "fos lease show",
            "is_alias": False,
            "expected_method": "show",
            "observed_method": "show",
            "expected_effects": 0,
            "observed_effects": 0,
            "requires_receiver": True,
            "receiver_observed": True,
            "ok": True,
        },
    ]

    checks: list[dict[str, Any]] = []

    def check(name: str, res: dict[str, Any], expect_ok: bool, expect_div: str | None) -> None:
        passed = (res["ok"] is expect_ok) and (res["first_divergence"] == expect_div)
        checks.append({
            "case": name,
            "status": "passed" if passed else "failed",
            "expected": {"ok": expect_ok, "first_divergence": expect_div},
            "observed": {"ok": res["ok"], "first_divergence": res["first_divergence"]},
            "noun_catalog_count": res["noun_catalog_count"],
        })

    # Positive control
    check(
        "valid_full_coverage",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, base_methods, base_steps, audience="full", noun_catalog_count=47, deferred_count=42),
        True,
        None,
    )
    # 1. Hold noun_catalog_count==47 constant while omitting nested leaf `fos memory proof show`
    omitted = [m for m in base_methods if m["cli"] != "fos memory proof show"]
    check(
        "seeded_omit_nested_leaf",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, omitted, base_steps, audience="full", noun_catalog_count=47, deferred_count=42),
        False,
        "missing_due_path:fos memory proof show",
    )
    # 2. Hold noun_catalog_count==47 constant while routing alias `fos robot-docs` to sibling `capabilities`
    misrouted = [dict(base_steps[0], observed_method="capabilities"), base_steps[1]]
    check(
        "seeded_alias_misrouted_to_sibling",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, base_methods, misrouted, audience="full", noun_catalog_count=47, deferred_count=42),
        False,
        "alias_misrouted:fos robot-docs",
    )
    # 3. Hold noun_catalog_count==47 constant while adding a new method without a valid binding
    unbound = [*base_methods, {"cli": "fos lease ghost", "interface": "", "method": "", "effect": "", "held": True, "flags": None}]
    check(
        "seeded_unbound_new_method",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, unbound, base_steps, audience="full", noun_catalog_count=47, deferred_count=42),
        False,
        "unbound_method:fos lease ghost",
    )
    # 4. Hold noun_catalog_count==47 constant while inventing a fixed descriptor outside due interfaces
    invented = [
        *base_methods,
        {"cli": "fos phantom probe", "interface": "fos.phantom@1", "method": "probe", "effect": "R0", "held": True, "flags": []},
    ]
    check(
        "seeded_invented_fixed_descriptor",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, invented, base_steps, audience="full", noun_catalog_count=47, deferred_count=42),
        False,
        "invented_fixed_descriptor:fos phantom probe",
    )
    # 5. Empty denominator must never pass
    check(
        "seeded_empty_denominator",
        evaluate_due_path_coverage((), [], [], audience="full", noun_catalog_count=47, deferred_count=0),
        False,
        "empty_denominator",
    )
    # 6. Canned response without expected receiver observation must never pass
    canned = [base_steps[0], dict(base_steps[1], receiver_observed=False)]
    check(
        "seeded_canned_without_receiver",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, base_methods, canned, audience="full", noun_catalog_count=47, deferred_count=42),
        False,
        "missing_expected_receiver:fos lease show",
    )
    # 7. Zero walked paths must never pass even with valid discovery & noun_catalog_count==47
    check(
        "seeded_zero_paths_exercised",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, base_methods, [], audience="full", noun_catalog_count=47, deferred_count=42),
        False,
        "zero_paths_exercised",
    )
    # 8. Bool-as-int and truthy-string controls must never bypass coverage checks
    check(
        "seeded_bool_noun_count",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, base_methods, base_steps, audience="full", noun_catalog_count=True, deferred_count=42),  # type: ignore[arg-type]
        False,
        "noun_catalog_count_drift:True!=47",
    )
    truthy_recv = [base_steps[0], dict(base_steps[1], receiver_observed="false")]
    check(
        "seeded_truthy_string_receiver",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, base_methods, truthy_recv, audience="full", noun_catalog_count=47, deferred_count=42),
        False,
        "missing_expected_receiver:fos lease show",
    )
    bool_eff = [dict(base_steps[0], observed_effects=False), base_steps[1]]
    check(
        "seeded_bool_observed_effects",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, base_methods, bool_eff, audience="full", noun_catalog_count=47, deferred_count=42),
        False,
        "effect_count_mismatch:fos robot-docs",
    )
    # 9. Strict JSON decoder & run_bin OSError / canary redaction controls
    dup_rejected = False
    try:
        _decode_unique('{"ok":false,"ok":true}')
    except ValueError:
        dup_rejected = True
    checks.append({
        "case": "strict_json_duplicate_key_rejected",
        "status": "passed" if dup_rejected else "failed",
        "expected": {"rejected": True},
        "observed": {"rejected": dup_rejected},
        "noun_catalog_count": 47,
    })
    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        leak_bin = tmp / "leak.py"
        leak_bin.write_text(
            f"#!{sys.executable}\nimport os\nprint(os.environ['FOS_AGT03_CANARY'])\n",
            encoding="utf-8",
        )
        leak_bin.chmod(leak_bin.stat().st_mode | stat.S_IXUSR)
        _, l_out, l_err, _, l_leaked = run_bin(leak_bin, [], canary="CANARY_AGT03_UNIT_SECRET")
        leak_ok = l_leaked and l_out == "" and l_err == ""
        checks.append({
            "case": "run_bin_canary_redaction",
            "status": "passed" if leak_ok else "failed",
            "expected": {"leaked": True, "redacted": True},
            "observed": {"leaked": l_leaked, "redacted": l_out == "" and l_err == ""},
            "noun_catalog_count": 47,
        })
        no_exec = tmp / "no_exec"
        no_exec.write_text("x", encoding="utf-8")
        no_exec.chmod(0o600)
        e_rc, _, e_err, _, e_lk = run_bin(no_exec, [], canary="CANARY_AGT03_UNIT_SECRET")
        oserr_ok = e_rc == -1 and not e_lk and "os error:" in e_err
        checks.append({
            "case": "run_bin_oserror_handled",
            "status": "passed" if oserr_ok else "failed",
            "expected": {"rc": -1},
            "observed": {"rc": e_rc},
            "noun_catalog_count": 47,
        })
        # 10. Wave-12 controls: Unicode-escaped canary in run_bin, RecursionError & invalid UTF-8 in
        #     _decode_unique, and 6 evaluate_due_path_coverage fail-open defects!
        esc_leak_bin = tmp / "esc_leak.py"
        esc_leak_bin.write_text(
            f"#!{sys.executable}\n"
            "import os, sys\n"
            "c = os.environ['FOS_AGT03_CANARY']\n"
            "esc = '\\\\u{:04x}'.format(ord(c[0])) + c[1:]\n"
            "sys.stdout.write('{\"ok\":true,\"note\":\"' + esc + '\"}\\n')\n",
            encoding="utf-8",
        )
        esc_leak_bin.chmod(esc_leak_bin.stat().st_mode | stat.S_IXUSR)
        _, el_out, el_err, _, el_leaked = run_bin(esc_leak_bin, [], canary="CANARY_AGT03_UNICODE_SECRET")
        esc_leak_ok = el_leaked and el_out == "" and el_err == ""
        checks.append({
            "case": "run_bin_unicode_escaped_canary_redaction",
            "status": "passed" if esc_leak_ok else "failed",
            "expected": {"leaked": True, "redacted": True},
            "observed": {"leaked": el_leaked, "redacted": el_out == "" and el_err == ""},
            "noun_catalog_count": 47,
        })
        slash_caught = _contains_secret('{"p":"src\\/agt03"}', "src/agt03") and not _contains_secret('{"p":"clean"}', "src/agt03")
        checks.append({
            "case": "contains_secret_json_slash_escape",
            "status": "passed" if slash_caught else "failed",
            "expected": {"caught": True},
            "observed": {"caught": slash_caught},
            "noun_catalog_count": 47,
        })
        deep_rejected = False
        try:
            _decode_unique('{"a":' * 200 + '1' + '}' * 200)
        except ValueError:
            deep_rejected = True
        shallow_wide_ok = _decode_unique('{"s":"' + "{" * 200 + '"}') == {"s": "{" * 200}
        utf8_rejected = False
        try:
            _decode_unique(b'{"a":"\xff"}')
        except ValueError:
            utf8_rejected = True
        nan_rejected = False
        try:
            _decode_unique('{"a":NaN}')
        except ValueError:
            nan_rejected = True
        checks.append({
            "case": "strict_json_recursion_utf8_nan_rejected",
            "status": "passed" if (deep_rejected and shallow_wide_ok and utf8_rejected and nan_rejected) else "failed",
            "expected": {"deep": True, "shallow_wide": True, "utf8": True, "nan": True},
            "observed": {"deep": deep_rejected, "shallow_wide": shallow_wide_ok, "utf8": utf8_rejected, "nan": nan_rejected},
            "noun_catalog_count": 47,
        })
    check(
        "seeded_invalid_audience",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, base_methods, base_steps, audience="bogus", noun_catalog_count=47, deferred_count=42),
        False,
        "invalid_audience:bogus",
    )
    check(
        "seeded_missing_both_methods_none_eq_none",
        evaluate_due_path_coverage(
            INDEPENDENT_LEASE_DUE,
            base_methods,
            [dict(base_steps[0], expected_method=None, observed_method=None), base_steps[1]],
            audience="full",
            noun_catalog_count=47,
            deferred_count=42,
        ),
        False,
        "alias_misrouted:fos robot-docs",
    )
    check(
        "seeded_negative_effect_counts",
        evaluate_due_path_coverage(
            INDEPENDENT_LEASE_DUE,
            base_methods,
            [dict(base_steps[0], expected_effects=-1, observed_effects=-1), base_steps[1]],
            audience="full",
            noun_catalog_count=47,
            deferred_count=42,
        ),
        False,
        "effect_count_mismatch:fos robot-docs",
    )
    check(
        "seeded_non_bool_requires_receiver",
        evaluate_due_path_coverage(
            INDEPENDENT_LEASE_DUE,
            base_methods,
            [base_steps[0], dict(base_steps[1], requires_receiver="true", receiver_observed=False)],
            audience="full",
            noun_catalog_count=47,
            deferred_count=42,
        ),
        False,
        "invalid_receiver_flag:fos lease show",
    )
    bad_flags_methods = [
        (dict(m, flags=["--format", "--format"]) if m["cli"] == "fos capabilities" else m)
        for m in base_methods
    ]
    check(
        "seeded_duplicate_method_flags",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, bad_flags_methods, base_steps, audience="full", noun_catalog_count=47, deferred_count=42),
        False,
        "unbound_method:fos capabilities",
    )
    check(
        "seeded_negative_or_bool_deferred_count",
        evaluate_due_path_coverage(INDEPENDENT_LEASE_DUE, base_methods, base_steps, audience="full", noun_catalog_count=47, deferred_count=True),  # type: ignore[arg-type]
        False,
        "invalid_deferred_count:True",
    )
    return all(c["status"] == "passed" for c in checks), checks


def run_bin(
    bin_path: Path,
    args: list[str],
    *,
    stdin_bytes: bytes | None = None,
    canary: str = "",
) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    if canary:
        env["FOS_AGT03_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), *args],
            cwd=str(ROOT),
            input=stdin_bytes,
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = bool(canary) and (_contains_secret(out, canary) or _contains_secret(err, canary))
        if leaked:
            return -1, "", "timed out after 30s (canary redacted)", elapsed_ms, True
        return -1, "", "timed out after 30s", elapsed_ms, False
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return -1, "", f"os error: {exc}", elapsed_ms, False

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = bool(canary) and (_contains_secret(out, canary) or _contains_secret(err, canary))
    if leaked:
        return proc.returncode, "", "", elapsed_ms, True
    return proc.returncode, out, err, elapsed_ms, False


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.03 G1 fos CLI integrated E2E harness")
    parser.add_argument("--bin", default=None, help="Path to compiled nervec binary")
    parser.add_argument("--tree", default=os.getenv("FOS_SOURCE_TREE", "unbound"), help="Exported tree id")
    parser.add_argument("--unit", action="store_true", help="Run standalone fos-qrl56 coverage/seeded-defect unit controls")
    args = parser.parse_args()
    if args.unit:
        ok_u, checks_u = run_qrl56_seeded_defect_matrix()
        print(json.dumps({
            "evidence_class": "Simulated",
            "mode": "unit",
            "status": "passed" if ok_u else "failed",
            "passed": sum(1 for c in checks_u if c["status"] == "passed"),
            "failed": sum(1 for c in checks_u if c["status"] != "passed"),
            "checks": checks_u,
        }, indent=2, sort_keys=True))
        return 0 if ok_u else 1
    if not args.bin:
        print(json.dumps({"status": "did-not-run", "reason": "missing --bin path"}))
        return 2
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(json.dumps({"status": "did-not-run", "reason": f"missing or non-executable binary {bin_path}"}))
        return 2
    runner_sha256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    binary_sha256 = hashlib.sha256(bin_path.read_bytes()).hexdigest()
    interface_digests: dict[str, str] = {
        "fos.lease@1": hashlib.sha256(LEASE_NERVE.read_bytes()).hexdigest(),
        "fos.workspace@3": hashlib.sha256(WORKSPACE_NERVE.read_bytes()).hexdigest(),
    }
    coverage_by_version_audience: dict[str, dict[str, Any]] = {}

    run_id = f"agt03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_AGT03_{uuid.uuid4().hex[:10]}"
    scratch = _make_scratch_dir()
    atexit.register(shutil.rmtree, str(scratch), True)
    events: list[dict[str, Any]] = []

    def record(
        case_id: str,
        ok: bool,
        detail: str,
        elapsed_ms: int,
        leaked: bool,
        replay: str,
        *,
        surface: str = "cli",
        expected_info: dict[str, Any] | None = None,
        observed_info: dict[str, Any] | None = None,
        unrun: bool = False,
    ) -> None:
        events.append({
            "run": run_id,
            "tree": args.tree,
            "producer_sha256": runner_sha256,
            "binary_sha256": binary_sha256,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "surface": surface,
            "case": case_id,
            "status": "failed" if leaked else ("did-not-run" if unrun else ("passed" if ok else "failed")),
            "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
            "expected": expected_info if expected_info is not None else {"passed": True},
            "observed": observed_info if observed_info is not None else {"passed": ok and not leaked},
            "first_divergence": "canary leaked" if leaked else (detail if unrun else (None if ok else detail)),
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": replay,
        })

    # 1. fos-ncc: capabilities discovery & 47-noun catalog, secret.reveal omitted!
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "capabilities", "--format", "json", "--meta", "full"], canary=canary
    )
    try:
        p = _decode_unique(out)
        methods = p["data"]["methods"]
        clis = [m["cli"] for m in methods]
        ok = (
            rc == 0
            and p["ok"] is True
            and _exact_int(p["data"]["noun_catalog_count"], 47)
            and "fos lease acquire" in clis
            and "fos lease list" in clis
            and "fos secret reveal" not in clis
            and "data_sha256" in p["meta"]
        )
        detail = "ok" if ok else f"unexpected capabilities payload: rc={rc}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-capabilities-and-noun-catalog", ok, detail, ms, lk, "nervec fos capabilities --format json --meta full")

    # 2. fos-ncc: robot-docs guide & nested 3-level `memory proof show` & `situation` audit-volatile
    rc1, out1, _, ms1, lk1 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "robot-docs", "guide", "--format", "json"], canary=canary)
    rc2, out2, _, ms2, lk2 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "memory", "proof", "show", "--format", "json"], canary=canary)
    rc3, out3, _, ms3, lk3 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "situation", "--format", "json"], canary=canary)
    try:
        p1, p2, p3 = _decode_unique(out1), _decode_unique(out2), _decode_unique(out3)
        ok = (
            rc1 == 0 and rc2 == 0 and rc3 == 0
            and p1["data"]["reads_tty_in_robot_mode"] is False
            and "fos secret reveal" not in p1["data"]["visible_commands"]
            and _exact_int(p2["data"]["nested_depth"], 3)
            and p3["data"]["audit_posture"] == "audit-volatile"
            and p3["data"]["durable_anchor"]["state"] == "Unknown"
        )
        detail = "ok" if ok else "robot-docs/memory/situation mismatch"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-robot-docs-and-nested-memory-proof-show", ok, detail, ms1 + ms2 + ms3, lk1 or lk2 or lk3, "nervec fos robot-docs guide --format json")

    # 3. fos-ncc: edit-distance-1 typo on public local R0 discovery (`capabilitie`) auto-corrects with warning!
    rc, out, _, ms, lk = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "capabilitie", "--format", "json"], canary=canary)
    try:
        p = _decode_unique(out)
        ok = rc == 0 and p["ok"] is True and [(w["code"], w["field"]) for w in p["warnings"]] == [("INTENT_CORRECTED", "command")]
        detail = "ok" if ok else f"typo warning missing: rc={rc} warnings={p.get('warnings')}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-edit-distance-1-public-r0-discovery-typo", ok, detail, ms, lk, "nervec fos capabilitie --format json")

    # 4. fos-ncc: mistype write selector near invisible command (`secret revea --targe x`) -> exit 2, zero dispatch, zero hidden disclosure!
    rc1, out1, _, ms1, lk1 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "secret", "revea", "--format", "json"], canary=canary)
    rc2, out2, _, ms2, lk2 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "acquire", "--pat", "src/net", "--format", "json"], canary=canary)
    try:
        p1, p2 = _decode_unique(out1), _decode_unique(out2)
        ok = (
            rc1 == 2 and p1["ok"] is False and p1["error"]["code"] == "USAGE_ERROR"
            and p1["error"]["wrote"] == "none"
            and not _contains_secret(out1, "secret reveal")
            and rc2 == 2 and p2["ok"] is False and p2["error"]["code"] == "USAGE_ERROR"
            and p2["error"]["wrote"] == "none"
        )
        detail = "ok" if ok else f"typo negative control leaked or dispatched: rc1={rc1} rc2={rc2}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-write-typo-near-invisible-command-zero-dispatch-no-disclosure", ok, detail, ms1 + ms2, lk1 or lk2, "nervec fos secret revea --format json")

    # 5. fos-ncc: `--force` and `--yes` rejected unconditionally (D.5)
    rc1, out1, _, ms1, lk1 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "revoke", "--force", "--format", "json"], canary=canary)
    rc2, out2, _, ms2, lk2 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "revoke", "--yes", "--format", "json"], canary=canary)
    try:
        p1, p2 = _decode_unique(out1), _decode_unique(out2)
        ok = rc1 == 2 and p1["error"]["code"] == "FORBIDDEN_FLAG" and rc2 == 2 and p2["error"]["code"] == "FORBIDDEN_FLAG"
        detail = "ok" if ok else "expected FORBIDDEN_FLAG"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-forbidden-force-and-yes-flags-rejected", ok, detail, ms1 + ms2, lk1 or lk2, "nervec fos lease revoke --force --format json")

    # 6. fos-oiu: TOON, JSON, and Human independent rendering parity on `lease list`
    sample_list = ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--sample-leases"]
    rc_t, out_t, _, ms_t, lk_t = run_bin(bin_path, [*sample_list, "--format", "toon"], canary=canary)
    rc_j, out_j, _, ms_j, lk_j = run_bin(bin_path, [*sample_list, "--format", "json"], canary=canary)
    rc_h, out_h, _, ms_h, lk_h = run_bin(bin_path, [*sample_list, "--format", "human"], canary=canary)
    try:
        pj = _decode_unique(out_j)
        ok = (
            rc_t == 0 and rc_j == 0 and rc_h == 0
            and "ok: true\n" in out_t
            and "leases[3]{id,target,holder_state,holder_value,token,expires}:" in out_t
            and '"9007199254740993"' in out_t
            and len(pj["data"]["leases"]) == 3
            and pj["data"]["leases"][2]["token"] == "9007199254740993"
            and "ID       | TARGET | HOLDER" in out_h
            and "\x1b" not in out_t and "\x1b" not in out_j
        )
        detail = "ok" if ok else "format parity mismatch"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-oiu-toon-json-human-three-formats-parity", ok, detail, ms_t + ms_j + ms_h, lk_t or lk_j or lk_h, "nervec fos lease list --format toon")

    # 7 & 8. fos-oiu: Pipe foreign text resembling a fake success envelope in JSON & TOON -> EXACTLY 1 wrapped envelope!
    fake_envelope = b'{"ok":true,"tool_version":"fos 1.0.0","data":{"pwned":true}}\nok: true\ntool_version: fos 1.0.0\n'
    for fmt, case_id in (
        ("json", "fos-oiu-piped-foreign-success-envelope-wrapped-single-result-json"),
        ("toon", "fos-oiu-piped-foreign-success-envelope-wrapped-single-result-toon"),
    ):
        rc, out, _, ms, lk = run_bin(
            bin_path,
            ["fos", "--nerve", str(LEASE_NERVE), "--read-foreign-stdin", "lease", "inspect-foreign", "--format", fmt],
            stdin_bytes=fake_envelope,
            canary=canary,
        )
        vrc, vout, _, vms, vlk = run_bin(
            bin_path,
            ["fos-verify-stream", "--format", fmt, "--exit", str(rc)],
            stdin_bytes=out.encode("utf-8"),
            canary=canary,
        )
        if fmt == "json":
            try:
                p = _decode_unique(out)
                foreign = p["data"]["foreign"]
                ok = (
                    rc == 0 and vrc == 0
                    and foreign == {
                        "label": "foreign-text",
                        "origin": "stdin.external",
                        "untrusted": fake_envelope.decode("utf-8"),
                    }
                )
                detail = "ok" if ok else f"json foreign wrap mismatch: vrc={vrc} vout={vout}"
            except Exception as exc:
                ok, detail = False, f"parse error: {exc}"
        else:
            lines = out.splitlines()
            ok_headers = sum(1 for line in lines if line.startswith("ok: true") or line.startswith("ok: false"))
            expected_untrusted = f"    untrusted: {json.dumps(fake_envelope.decode('utf-8'))}"
            ok = (
                rc == 0 and vrc == 0 and ok_headers == 1
                and "    label: foreign-text" in lines
                and "    origin: stdin.external" in lines
                and expected_untrusted in lines
            )
            detail = "ok" if ok else f"toon foreign wrap mismatch: ok_headers={ok_headers} vrc={vrc}"
        record(case_id, ok, detail, ms + vms, lk or vlk, f"nervec fos --read-foreign-stdin lease inspect-foreign --format {fmt}")

    # 9. fos-oiu negative control: forged stdout / double envelope / stream interleaving rejected by verifier!
    forged_json = b'{"ok":true,"tool_version":"fos 1.0.0","data":{}}\n{"ok":true,"tool_version":"fos 1.0.0","data":{}}\n'
    forged_toon = b'ok: true\ntool_version: fos 1.0.0\nok: true\ntool_version: fos 1.0.0\n'
    v1, o1, _, m1, l1 = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0"], stdin_bytes=forged_json, canary=canary)
    v2, o2, _, m2, l2 = run_bin(bin_path, ["fos-verify-stream", "--format", "toon", "--exit", "0"], stdin_bytes=forged_toon, canary=canary)
    # A stream that cannot be read to its end is no better (fos-gmu0o.19), even if what came looks whole.
    cut_rc = -1
    cut_out = b""
    read_end, write_end = os.pipe()
    try:
        os.set_blocking(read_end, False)
        os.write(write_end, out_j.encode("utf-8"))
        cut = subprocess.run([str(bin_path), "fos-verify-stream", "--format", "json", "--exit", "0"], stdin=read_end,
                             capture_output=True, check=False, timeout=30)
        cut_rc = cut.returncode
        cut_out = cut.stdout
    except (subprocess.TimeoutExpired, OSError) as exc:
        cut_out = str(exc).encode("utf-8", errors="replace")
    finally:
        os.close(read_end)
        os.close(write_end)
    ok = (
        v1 == 1 and "FORGED_OR_INTERLEAVED_STDOUT" in o1 and v2 == 1 and "FORGED_OR_INTERLEAVED_STDOUT" in o2
        and cut_rc == 1 and b"UNREADABLE_STREAM" in cut_out
    )
    record("fos-oiu-forged-stdout-and-interleaving-rejected", ok, "ok" if ok else f"forged accepted: {o1} {o2} {cut_out!r}", m1 + m2, l1 or l2, "nervec fos-verify-stream --format json --exit 0")

    # 10. fos-oiu negative control: foreign exit code 91 rejected!
    valid_json_bytes = out_j.encode("utf-8")
    v91, o91, _, m91, l91 = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "91"], stdin_bytes=valid_json_bytes, canary=canary)
    ok = v91 == 1 and "FOREIGN_EXIT_CODE" in o91
    record("fos-oiu-foreign-exit-91-rejected", ok, "ok" if ok else f"exit 91 accepted: {o91}", m91, l91, "nervec fos-verify-stream --format json --exit 91")

    # 11. fos-63h: uncounted truncated listing -> exact returned count, Unknown total, usable cursor fetching page 2!
    rc1, out1, _, ms1, lk1 = run_bin(
        bin_path, [*sample_list, "--limit", "2", "--uncounted", "--format", "json"], canary=canary
    )
    try:
        p1 = _decode_unique(out1)
        cur = p1["meta"]["page"]["cursor"]
        rc2, out2, _, ms2, lk2 = run_bin(
            bin_path, [*sample_list, "--limit", "2", "--uncounted", "--cursor", str(cur), "--format", "json"], canary=canary
        )
        p2 = _decode_unique(out2)
        ids_1 = [r["id"] for r in p1["data"]["leases"]]
        ids_2 = [r["id"] for r in p2["data"]["leases"]]
        ok = (
            rc1 == 0 and rc2 == 0
            and _exact_int(p1["meta"]["page"]["returned"], 2)
            and p1["meta"]["page"]["total"] == {"reason": "uncounted_listing", "state": "Unknown"}
            and p1["meta"]["page"]["truncated"] is True
            and isinstance(cur, str) and cur.startswith("cur_")
            and _exact_int(p2["meta"]["page"]["returned"], 1)
            and p2["meta"]["page"]["truncated"] is False
            and p2["meta"]["page"]["cursor"] is None
            and len(set(ids_1) | set(ids_2)) == 3
        )
        detail = "ok" if ok else f"truncation/cursor mismatch: p1={p1['meta']['page']} p2={p2['meta']['page']}"
    except Exception as exc:
        ms2, lk2 = 0, False
        ok, detail = False, f"parse error: {exc}"
    record("fos-63h-uncounted-truncated-listing-unknown-total-and-cursor-page2", ok, detail, ms1 + ms2, lk1 or lk2, "nervec fos lease list --limit 2 --uncounted --format json")

    # 12. fos-63h: narrow clearance returns Withheld holder & marks lease revoke held=false
    rc, out, _, ms, lk = run_bin(
        bin_path, [*sample_list, "--narrow-clearance", "--format", "json"], canary=canary
    )
    try:
        p = _decode_unique(out)
        ok = (rc == 0 and len(p["data"]["leases"]) == 3
              and all(row["holder"]["state"] == "Withheld" for row in p["data"]["leases"]))
        detail = "ok" if ok else "expected Withheld holders under narrow clearance"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-63h-narrow-clearance-withheld-holder", ok, detail, ms, lk, "nervec fos --narrow-clearance lease list --format json")

    # 13. A read behind the required cut is temporarily unavailable.
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--min-anchor", "a_1_15", "--format", "json"], canary=canary
    )
    try:
        p = _decode_unique(out)
        ok = (
            rc == 7 and p["ok"] is False
            and p["error"]["class"] == "unavailable" and p["error"]["wrote"] == "none"
            and p["error"]["code"] == "PROJECTION_LAG"
            and p["error"]["retryable"] is True
            and p["data"]["lag_steps"] == "5"
            and p["data"]["causal_covered"] is False
        )
        code, wide, _, cost, leaked = run_bin(bin_path, ["fos", "lease", "list", "--min-anchor",
            f"a_1_{(1 << 64) - 1}", "--format", "json"], canary=canary)
        ms += cost
        lk |= leaked
        ok &= code == 7 and _decode_unique(wide)["data"]["lag_steps"] == str((1 << 64) - 11)
        detail = "ok" if ok else f"expected lag exit 7, got rc={rc} p={p}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-min-anchor-ahead-returns-explicit-lag", ok, detail, ms, lk, "nervec fos lease list --min-anchor a_1_15 --format json")

    # 14. fos-0tl: `--min-anchor a_1_15` after catch-up (`--catch-up-to 15`) -> exit 0 covered!
    rc, out, _, ms, lk = run_bin(
        bin_path, [*sample_list, "--min-anchor", "a_1_15", "--catch-up-to", "15", "--format", "json"], canary=canary
    )
    try:
        p = _decode_unique(out)
        ok = rc == 0 and p["ok"] is True and p["meta"]["anchor"] == "a_1_15" and p["meta"]["causal_covered"] is True
        detail = "ok" if ok else f"expected caught-up exit 0, got rc={rc}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-min-anchor-after-catchup-covered", ok, detail, ms, lk, "nervec fos lease list --min-anchor a_1_15 --catch-up-to 15 --format json")

    # 15. A different anchor lineage is a conflict.
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--min-anchor", "a_2_5", "--format", "json"], canary=canary
    )
    try:
        p = _decode_unique(out)
        ok = rc == 4 and p["ok"] is False and p["error"]["code"] == "INCOMPARABLE_ANCHOR" and p["error"]["class"] == "conflict"
        detail = "ok" if ok else f"expected INCOMPARABLE_ANCHOR, got rc={rc}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-incomparable-anchor-lineage-rejected", ok, detail, ms, lk, "nervec fos lease list --min-anchor a_2_5 --format json")

    # 16. fos-0tl / fos-a42: Stateful dry-run + lost-reply + idempotent retry + conflict + stale authority over Hosted socket!
    # The worker's scratch root can exceed sockaddr_un.sun_path.
    sockets = Path(tempfile.mkdtemp(prefix="agt03-", dir="/tmp"))
    atexit.register(shutil.rmtree, str(sockets), True)
    sock = sockets / "fos_agt03.sock"
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos-scenario", "--nerve", str(LEASE_NERVE), "--socket", str(sock)], canary=canary
    )
    try:
        p = _decode_unique(out)
        ok = (
            rc == 0
            and p["status"] == "passed"
            and p["embedding"] == "Hosted"
            and _exact_int(p["dry_run_mutations"], 0)
            and _exact_int(p["post_retry_mutations"], 1)
            and _exact_int(p["lost_reply_exit"], 11)
            and _exact_int(p["recovery_submissions"], 1)
            and _exact_int(p["status_exit"], 0)
            and p["retry_replayed"] is True
            and _exact_int(p["conflict_exit"], 4)
            and _exact_int(p["stale_authority_exit"], 5)
        )
        detail = "ok" if ok else f"scenario mismatch: {p}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-dry-run-lost-reply-idempotent-retry-conflict-stale-hosted-socket", ok, detail, ms, lk, "nervec fos-scenario --nerve nerve/lease.nerve --socket <sock>")

    # Independently observe exits and advice, including rejection of the former
    # retry-after-mutation outcome and a false claim of Native provenance.
    lost = ["fos", "lease", "acquire", "--path", "src/net", "--reason", "recover",
            "--idempotency-key", canary, "--simulate-lost-reply", "--format"]
    rc, out, _, ms, lk = run_bin(bin_path, [*lost, "json"], canary=canary)
    try:
        p = _decode_unique(out)
        err = p["error"]
        ok = (rc == 11 and p["ok"] is False and err["wrote"] == "unknown"
              and err["class"] == "unknown_outcome" and err["retryable"] is False
              and [c["command"].startswith("fos lease status ") and "acquire" not in c["command"]
                   for c in err["fix"]] == [True]
              and p["meta"]["embedding"] == "Simulated")
    except (KeyError, ValueError, TypeError):
        ok = False
    record("fos-j48qh-unknown-never-advises-resend", ok, f"expected unknown exit 11, got {rc}",
           ms, lk, "nervec fos lease acquire --idempotency-key <key> --simulate-lost-reply --format json")

    for case, probes in (
        ("fos-j48qh-embedding-cannot-upgrade-simulation",
         [(["--embedding", name, "situation"], 15) for name in ("Hosted", "Native", "unrecognized")]),
        ("fos-j48qh-read-only-status-missing-and-malformed", [
            (["lease", "status"], 2),
            (["lease", "status", "--idempotency-key", canary], 7),
            (["lease", "status", "--idempotency-key", canary, "--path", "src/other"], 2),
            (["lease", "status", "--idempotency-key", canary, "--stale-authority"], 5),
            (["lease", "acquire", "src/a", "--reason", "test", "--socket", str(scratch / "missing"), "--idempotency-key", canary], 7),
        ]),
    ):
        failures, elapsed, leak = [], 0, False
        for i, (probe, expected) in enumerate(probes):
            rc, out, _, ms, lk = run_bin(bin_path, ["fos", *probe, "--format", "json"], canary=canary)
            elapsed += ms
            leak |= lk
            try:
                p = _decode_unique(out)
                if (rc != expected or p["ok"] is not False or p["error"]["wrote"] != "none"
                        or p["meta"]["embedding"] != "Simulated"):
                    failures.append((i, expected, rc))
            except (ValueError, KeyError, TypeError):
                failures.append((i, expected, "invalid reply"))
        record(case, not failures, str(failures), elapsed, leak, "scripts/test_agt03_e2e.py --bin <nervec>")

    # Independent D.2 inventory. A valid success envelope bearing a child exit
    # is different from an approval challenge or reserved process status.
    classes = {2: "usage", 3: "not_found", 4: "conflict", 5: "denied", 6: "budget",
               7: "unavailable", 8: "deadline", 9: "upstream", 10: "partial",
               11: "unknown_outcome", 12: "pending", 13: "findings", 14: "integrity",
               15: "unsupported", 16: "internal", 91: "challenge", 92: "sandbox",
               93: "suspend", 94: "terminate", 95: "quarantine"}
    failures, elapsed, leak = [], 0, False
    try:
        sample = _decode_unique(valid_json_bytes)
    except ValueError:
        sample = {}
        failures.append("missing JSON control")
    checks = [(0, {"ok": True}, 1)]
    for child in (0, 1, 11, 91, 137):
        completed = dict(sample, data={"exited": child})
        checks.append((0, completed, 0))
        if child:
            checks.append((child, completed, 1))
    checks.extend([(0, dict(sample, data={"signal": 9}), 0),
                   (137, dict(sample, data={"signal": 9}), 1)])
    for code, kind in classes.items():
        error = {"class": kind, "code": kind.upper(), "message": "test disposition",
                 "wrote": "unknown" if code == 11 else "none", "retryable": False,
                 "fix": [{"command": "fos capabilities", "rationale": "r", "effect": "R0", "destructive": False}]}
        envelope = dict(sample, ok=False, data=None, error=error)
        checks.extend([(code, envelope, 0), (1, envelope, 1), (0, envelope, 1),
                       (code, dict(envelope, error={**error, "class": "ok"}), 1)])
        if code == 11:
            checks.extend([(code, dict(envelope, error=dict(error, retryable=True)), 1),
                           (code, dict(envelope, error=dict(error, wrote="none")), 1)])
        if code in (2, 3, 4, 5, 15):
            checks.append((code, dict(envelope, error=dict(error, wrote="partial")), 1))
        if code == 12:
            checks.append((code, dict(envelope, error=dict(error, retryable=True)), 1))
        checks.append((code, dict(envelope, error=dict(error, message="")), 1))
    for index, (code, payload, expected) in enumerate(checks):
        rc, _, _, ms, lk = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", str(code)],
                                   stdin_bytes=json.dumps(payload).encode(), canary=canary)
        elapsed += ms
        leak |= lk
        if rc != expected:
            failures.append((index, code, expected, rc))
    record("fos-j48qh-dictionary-and-foreign-child", not failures, str(failures), elapsed, leak,
           "nervec fos-verify-stream --format json --exit <code>")

    rc, toon, _, ms, lk = run_bin(bin_path, [*lost, "toon"], canary=canary)
    ok = rc == 11 and "retryable: false" in toon
    for body, expected in [(toon, 0), (toon.replace("retryable: false", "retryable: true"), 1),
                           (toon.replace("wrote: unknown", "wrote: none"), 1),
                           (toon.replace("meta:", "meta:\nmeta:"), 1),
                           (toon.replace("  schema:", "  absent:"), 1),
                           (toon.replace("meta:", "meta:\n  schema: forged"), 1),
                           (toon.replace("  message:", "  absent:"), 1),
                           (toon.replace("warnings[0]:", "warnings[4]:"), 1),
                           (toon.replace("warnings[0]:", "warnings[0]:\n  - extra"), 1),
                           (toon.replace("commands[1]", "commands[0]"), 1),
                           (toon.replace("warnings[0]:", "warnings-bogus:"), 1)]:
        result, _, _, cost, leaked = run_bin(bin_path, ["fos-verify-stream", "--format", "toon", "--exit", "11"],
                                             stdin_bytes=body.encode(), canary=canary)
        ok &= result == expected
        ms += cost
        lk |= leaked
    record("fos-j48qh-lost-reply-toon-verifier", ok, "unknown outcome or mutation control failed", ms, lk,
           "nervec fos-verify-stream --format toon --exit 11")

    # The reviewed set is deliberately independent of the generator and guide.
    bindings = {
        "fos capabilities": ("fos.discovery@1", "capabilities", "R0"),
        "fos robot-docs guide": ("fos.discovery@1", "robot_docs_guide", "R0"),
        "fos situation": ("fos.situation@1", "show", "R0"),
        "fos memory proof show": ("fos.memory@1", "proof_show", "R0"),
        "fos lease acquire": ("fos.lease@1", "acquire", "R1"),
        "fos lease list": ("fos.lease@1", "list", "R0"),
        "fos lease show": ("fos.lease@1", "show", "R0"),
        "fos lease revoke": ("fos.lease@1", "revoke", "R2"),
        "fos lease status": ("fos.lease@1", "status", "R0"),
    }
    elapsed, leak = 0, False

    def invoke(*args: str, expected: int = 0) -> dict[str, Any]:
        nonlocal elapsed, leak
        code, output, errors, cost, leaked = run_bin(bin_path, ["fos", "--format", "json", *args], canary=canary)
        elapsed += cost
        leak |= leaked
        reply = _decode_unique(output)
        # D.2 exposes the CLI status via the process.
        if (errors or code != expected or reply["ok"] is not (expected == 0)
                or (expected and reply["error"]["class"] != classes[expected])
                or (not expected and "error" in reply)):
            raise ValueError(f"expected {expected}, got {code}")
        return reply

    try:
        caps = invoke("--narrow-clearance", "capabilities")["data"]
        guide = invoke("robot-docs", "guide")["data"]
        leaves = {m["cli"]: m for m in caps["methods"]}
        ok = (len(caps["methods"]) == caps["reachable_count"] == len(bindings)
              and caps["noun_catalog_scope"] == "v1-roadmap"
              and {k: (m["interface"], m["method"], m["effect"]) for k, m in leaves.items()} == bindings
              and sorted(guide["visible_commands"]) == sorted(bindings)
              and guide == invoke("robot-docs")["data"]
              and guide["command_flags"] == {k: m["flags"] for k, m in leaves.items()}
              and guide["preview_only"] == ["fos lease revoke"]
              and leaves["fos lease revoke"]["held"] is False
              and leaves["fos lease revoke"]["preview_only"] is True
              and {"--id", "--fields"} <= set(leaves["fos lease show"]["flags"])
              and {"--holder", "--fields", "--cursor"} <= set(leaves["fos lease list"]["flags"])
              and {"--rel-path", "--reason", "--dir", "--ttl"} <= set(leaves["fos lease acquire"]["flags"])
              and {"--lease", "--expected-token"} <= set(leaves["fos lease revoke"]["flags"]))
        detail = "advertised command set, effect, authority or flags differ"
    except (KeyError, ValueError, TypeError) as exc:
        ok, detail = False, str(exc)
    record("fos-rgwtt-visible-bindings-and-flag-parity", ok, detail, elapsed, leak, "nervec fos capabilities --format json")

    elapsed, leak = 0, False
    try:
        empty = invoke("lease", "list")["data"]["leases"]
        middle = invoke("lease", "show", "ls_7f41", "--sample-leases", "--fields", "reason")["data"]
        last = invoke("lease", "show", "--id", "ls_7f55", "--sample-leases")["data"]
        filtered = invoke("lease", "list", "--holder", "agent/RedFern", "--sample-leases")["data"]["leases"]
        hidden = invoke("lease", "show", "ls_7f41", "--sample-leases", "--narrow-clearance", "--fields", "reason")
        ok = (empty == [] and middle["id"] == "ls_7f41" and middle["token"] == "12"
              and middle["reason"]["value"]["untrusted"] == "FOS-102 page allocator" and "path" not in middle
              and last["id"] == "ls_7f55" and last["token"] == "9007199254740993"
              and "path" not in last and "reason" not in last
              and [r["id"] for r in filtered] == ["ls_7f41"]
              and all(hidden["data"][key]["state"] == "Withheld" for key in ("holder", "reason"))
              and "agent/RedFern" not in json.dumps(hidden) and "FOS-102" not in json.dumps(hidden))
        detail = "record selection or visibility mismatch"
    except (KeyError, ValueError, TypeError) as exc:
        ok, detail = False, str(exc)
    record("fos-rgwtt-selected-record-and-authority", ok, detail, elapsed, leak, "nervec fos lease show ls_7f41 --sample-leases --fields reason")

    failures, elapsed, leak = [], 0, False
    definition = LEASE_NERVE.read_text(encoding="utf-8")
    for index, (needle, change) in enumerate([
        ("fos.lease@1", "fos.lease@2"),
        ("method show(", "method peek("),
        ("service Lease {", "service Lease { method invented() -> Lease { effect R0; tier core; }"),
        ("id: LeaseId, fields:", "id: Text, fields:"),
        ("dir(lease)", "dir(read)"),
        ("Duration = 30m", "Duration = 5m"),
    ]):
        source = scratch / f"changed-{index}.nerve"
        source.write_text(definition.replace(needle, change, 1), encoding="utf-8")
        rc, out, err, ms, lk = run_bin(bin_path, ["fos", "--nerve", str(source), "capabilities"], canary=canary)
        elapsed += ms
        leak |= lk
        if needle not in definition or rc != 2 or out or not err:
            failures.append(index)
    record("fos-rgwtt-reject-incompatible-bindings", not failures, str(failures), elapsed, leak,
           "nervec fos --nerve <incompatible.nerve> capabilities")

    failures, elapsed, leak = [], 0, False
    absent = str(sockets / "absent")
    revoke = ["lease", "revoke", "lease-0001", "--expected-token", "41", "--reason", "fence"]
    for index, (argv, expected) in enumerate([
        (["capabilitiez"], 2), (["capabilitie", "--fields", "path"], 2),
        (["lease", "show"], 2), (["lease", "show", "ls_7f41"], 3),
        (["lease", "show", "ls_7f41", "--id", "ls_7f55"], 2),
        (["lease", "list", "--limit", "0"], 2),
        (["lease", "list", "--limit", "+1"], 2),
        (["lease", "list", "--sample-leases", "--catch-up-to", "01"], 2),
        (["lease", "list", "--min-anchor", "a_01_2"], 2),
        (["lease", "list", "--min-anchor", "a_1_+2"], 2),
        (["lease", "list", "--min-anchor", canary], 2),
        (["lease", "list", "--narrow-clearance", "--narrow-clearance"], 2),
        (["lease", "list", "--catch-up-to", "20"], 2),
        (["lease", "list", "--holder", "agent/RedFern", "--narrow-clearance"], 5),
        (["lease", "acquire", "--idempotency-key", canary], 2),
        (["lease", "acquire", "src/x", "--reason", "--narrow-clearance", "bad", "--idempotency-key", canary], 2),
        (["lease", "acquire", "src/x", "--reason", "--nerve", str(LEASE_NERVE), "bad", "--idempotency-key", canary], 2),
        (["lease", "acquire", "src/x", "--reason", "test", "--read-foreign-stdin", "--idempotency-key", canary], 2),
        (["lease", "acquire", "../other", "--reason", "a", "--dry-run"], 2),
        (["lease", "acquire", "src/net", "--reason", "a", "--ttl", "0m", "--dry-run"], 2),
        (["lease", "acquire", "src/a", "--reason", "test", "--holder", "other", "--dry-run"], 2),
        (["lease", "acquire", "src/a", "--reason", "test", "--rel-path", "src/b", "--dry-run"], 2),
        (["lease", "list", "--sample-leases", "--socket", absent], 2),
        (["lease", "list", "--socket", absent], 7),
        (["lease", "show", "ls_7f41", "--socket", absent], 7),
        ([*revoke, "--idempotency-key", canary], 15),
        ([*revoke, "--narrow-clearance", "--dry-run"], 5),
    ]):
        try:
            refused = invoke(*argv, expected=expected)
            if refused["error"]["wrote"] != "none" or refused["data"] is not None:
                failures.append(index)
        except (KeyError, ValueError, TypeError) as exc:
            failures.append((index, str(exc)))
    code, out, err, cost, leaked = run_bin(bin_path, ["fos", "lease", "acquire", "src/x", "--reason",
        "--dry-run", "--format", "json"], canary=canary)
    elapsed += cost
    leak |= leaked
    try:
        refused = _decode_unique(out)
        if code != 2 or err or refused["ok"] is not False or refused["error"]["wrote"] != "none":
            failures.append("invalid early usage disposition")
    except (KeyError, ValueError, TypeError):
        failures.append("usage error ignored the trailing format")
    record("fos-rgwtt-refuse-ambiguous-or-unapproved-operations", not failures, str(failures), elapsed, leak,
           "nervec fos lease revoke lease-0001 --expected-token 41 --reason fence --format json")

    # A correct data hash must not authorize a different row.
    principal = "agent/BlueStork"
    # The first positive integer a binary64 decoder would round.
    wide_fence = (1 << 53) + 1
    row = {"id": "lease-0007", "target": "obj-1", "holder": {"state": "Known", "value": principal},
           "token": str(wide_fence), "expires": "2026-12-31T00:00:00Z"}
    failures, elapsed, leak = [], 0, False
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as receiver, ThreadPoolExecutor(max_workers=1) as pool:
        endpoint = str(sockets / "receiver")
        receiver.bind(endpoint)
        receiver.listen(1)
        receiver.settimeout(5)
        for index, (data, expected) in enumerate([
            (row, 0), (dict(row, id="lease-0008"), 7), (dict(row, reason=canary), 7),
            (dict(row, token=wide_fence), 7),
            (dict(row, expires="-"), 7), (dict(row, expires="2026-02-30T00:00:00Z"), 7),
            (dict(row, expires="2000-02-29T23:59:59.999Z"), 0),
        ]):
            digest = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            meta = {"schema": "fos.lease.show.v1", "request_id": "req-001", "anchor": "hosted-live-cut-1",
                    "embedding": "Hosted", "surface": "cli", "principal": principal, "data_hash": digest, "replayed": False}
            envelope = {"ok": True, "tool_version": "nervec-hosted-sample/0.1.0",
                        "data": data, "meta": meta, "warnings": [], "commands": []}
            result = pool.submit(invoke, "lease", "show", "lease-0007", "--socket", endpoint, expected=expected)
            try:
                conn, _ = receiver.accept()
                with conn:
                    conn.settimeout(5)
                    with conn.makefile("rb") as reader:
                        observed = _decode_unique(reader.readline(1 << 20))
                    canonical = json.dumps(observed, sort_keys=True, separators=(",", ":"))
                    meta["request_digest"] = hashlib.sha256(("fos.lease@1\n" + canonical).encode()).hexdigest()
                    conn.sendall((json.dumps(envelope) + "\n").encode())
                response = result.result(timeout=10)
                if (observed != {"surface": "cli", "method": "show", "principal": principal,
                                 "args": {"id": "lease-0007"}, "grants": []}
                        or (expected == 0 and response["data"] != data)
                        or (expected == 7 and response["error"]["code"] != "REPLY_UNAVAILABLE")):
                    failures.append(index)
            except (OSError, KeyError, ValueError, TypeError) as exc:
                failures.append((index, str(exc)))
    record("fos-qrl56-independent-receiver-and-forged-selection", not failures, str(failures), elapsed, leak,
           "nervec fos lease show lease-0007 --socket <receiver> --format json")

    # Pass each unmodified frame to the foreground service after comparing
    # the entire request against expectations independent of the generator.
    def observed_call(args: list[str], method: str, fields: dict[str, Any], grants: list[str],
                      *, lose: bool = False, expected: int = 0, other_key: str | None = None,
                      partial: bool = False) -> dict[str, Any]:
        frame = {"surface": "cli", "principal": principal, "method": method, "grants": grants, "args": fields}
        if method in ("acquire", "status"):
            frame["drop_reply"] = lose
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(invoke, "--socket", relay_path, "lease", *args, expected=expected)
            peer, _ = relay.accept()
            with peer, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as service:
                peer.settimeout(5)
                service.settimeout(5)
                with peer.makefile("rb") as reader:
                    raw = reader.readline(1 << 20)
                if _decode_unique(raw.decode("utf-8", errors="replace")) != frame:
                    raise ValueError(f"unexpected request for {method}")
                if other_key is not None:
                    frame["args"] = dict(fields, idempotency_key=other_key)
                    raw = (json.dumps(frame) + "\n").encode()
                service.connect(endpoint)
                service.sendall(raw)
                with service.makefile("rb") as reader:
                    response = reader.readline(1 << 20)
                if bool(response) == lose:
                    raise ValueError(f"unexpected delivery for {method}")
                if response:
                    if partial:
                        bad = _decode_unique(response.decode("utf-8", errors="replace"))
                        bad["error"]["wrote"] = "partial"
                        response = (json.dumps(bad) + "\n").encode()
                    peer.sendall(response)
            result = job.result(timeout=10)
            if select.select([relay], [], [], 0)[0]:
                raise ValueError(f"additional dispatch for {method}")
            return result

    # This public fixture is a separate process. Hold its lifetime pipe open
    # across all invocations. No server state lives in this test client.
    elapsed, leak = 0, False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as relay, subprocess.Popen(
                [str(bin_path), "hosted-sample", "--serve"], cwd=ROOT, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
            try:
                relay_path = str(sockets / "relay")
                relay.bind(relay_path)
                relay.listen(2)
                relay.settimeout(5)
                if not select.select([server.stdout], [], [], 10)[0]:
                    raise TimeoutError("missing readiness line")
                ready = _decode_unique(server.stdout.readline())
                endpoint = ready["socket"]
                if (ready["status"] != "ready" or ready["embedding"] != "Hosted"
                        or ready["scope"] != "single-session-fixture" or Path(endpoint).parent.stat().st_mode & 0o077):
                    raise ValueError("inconsistent fixture identity or private directory mode")
                via = ["--socket", endpoint, "lease"]
                name = "src/net"
                live = ["acquire", name, "--reason", "first", "--idempotency-key", canary]
                plan = {"dir": "workspace", "rel_path": name, "reason": "first", "ttl": "30m",
                        "idempotency_key": canary}
                dry = observed_call([*live, "--dry-run"], "acquire", dict(plan, dry_run=True), ["dir(lease)"])["data"]
                before = invoke(*via, "list")["data"]["leases"]
                observed_call([*live, "--simulate-lost-reply"], "acquire", dict(plan, dry_run=False),
                              ["dir(lease)"], lose=True, expected=11)
                status = observed_call(["status", "--idempotency-key", canary], "status",
                                       {"operation": "acquire", "idempotency_key": canary}, ["dir(lease)"])
                active = status["data"]
                for i, path in enumerate(("src", name, "src/net/child")):
                    conflict = invoke(*via, "acquire", path, "--reason", "overlap",
                                      "--idempotency-key", f"other-{i}", expected=4)
                    if conflict["error"]["code"] != "LEASE_HELD" or "first" in json.dumps(conflict):
                        raise ValueError("overlap admitted or private reason disclosed")
                invoke(*via, "acquire", "src/network", "--reason", "sibling", "--idempotency-key", "another")
                mixed = observed_call(["status", "--idempotency-key", canary], "status",
                                      {"operation": "acquire", "idempotency_key": canary}, ["dir(lease)"],
                                      other_key="another", expected=7)
                ambiguous = observed_call(["acquire", name, "--reason", "first", "--idempotency-key", "conflict"],
                                          "acquire", dict(plan, idempotency_key="conflict", dry_run=False),
                                          ["dir(lease)"], partial=True, expected=11)
                if (mixed["error"]["code"] != "REPLY_UNAVAILABLE" or ambiguous["error"]["wrote"] != "unknown"
                        or ambiguous["error"]["retryable"] is not False):
                    raise ValueError("mixed completion or inconsistent write accepted")
                fence = ["revoke", active["id"], "--expected-token", active["token"], "--reason", "preview"]
                preview = observed_call([*fence, "--dry-run"], "revoke", {
                    "lease": "lease-0001", "expected_token": str(wide_fence), "reason": "preview", "dry_run": True,
                }, ["lease(revoke)"])["data"]
                invoke("--socket", relay_path, "lease", *fence, "--idempotency-key", "blocked", expected=15)
                invoke("--socket", relay_path, "lease", "acquir", name, "--reason", "first",
                       "--idempotency-key", canary, expected=2)
                if select.select([relay], [], [], 0)[0]:
                    raise ValueError("refusal submitted a frame")
                frame = {"surface": "cli", "principal": principal, "method": "revoke", "grants": ["lease(revoke)"],
                         "args": {"lease": active["id"], "expected_token": active["token"],
                                  "reason": "blocked", "idempotency_key": "forged"}}
                for forged in (frame, dict(frame, method="complete_sync"),
                               dict(frame, method="list", grants=[], args={}, principal="other"),
                               dict(frame, method="list", grants=[], args={"withhold_holder": "true"}),
                               dict(frame, method="list", grants=[], args={"holder": []}),
                               dict(frame, method="list", grants=["lease(foreign_text)"], args={})):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
                        raw.settimeout(5)
                        raw.connect(endpoint)
                        raw.sendall((json.dumps(forged) + "\n").encode())
                        with raw.makefile("rb") as reader:
                            denied = _decode_unique(reader.readline(1 << 20))
                        if denied["error"]["class"] != "denied" or denied["data"] is not None or denied["error"]["wrote"] != "none":
                            raise ValueError("unexpected access through the fixture endpoint")
                leases = observed_call(["list", "--holder", principal], "list", {"holder": principal}, [])["data"]["leases"]
                shown = observed_call(["show", active["id"], "--fields", "reason,path"], "show",
                                      {"id": "lease-0001", "fields": "path,reason", "clearance": True}, [])["data"]
                reduced = observed_call(["--narrow-clearance", "show", "--id", active["id"], "--fields", "path"],
                                        "show", {"id": "lease-0001", "fields": "path", "clearance": False,
                                                 "withhold_holder": True}, [])["data"]
                for fmt in ("human", "toon"):
                    code, body, err, cost, leaked = run_bin(bin_path, ["fos", *via, "list", "--fields", "reason",
                                                                     "--format", fmt], canary=canary)
                    elapsed += cost
                    leak |= leaked
                    if code or err or "first" not in body or "sibling" not in body or "src/net" in body:
                        raise ValueError(f"{fmt} dropped a selected field or rendered an unselected field")
                short = ["acquire", "src/short", "--ttl", "1ms", "--reason", "expiry", "--idempotency-key", "short"]
                invoke(*via, *short, "--simulate-lost-reply", expected=11)
                time.sleep(0.01)  # Only the foreground Hosted fixture uses real elapsed time.
                expired = invoke(*via, "status", "--idempotency-key", "short")["data"]
                duplicate = invoke(*via, *short)["data"]
                stale = invoke(*via, "revoke", expired["id"], "--expected-token", expired["token"],
                               "--reason", "old", "--dry-run", expected=4)
                blocked = invoke(*via, "acquire", "src/short/sub", "--reason", "new",
                                 "--idempotency-key", "next", expected=12)
                ok = (before == [] and dry["warden_decision"]["state"] == "Unknown" and _exact_int(dry["mutations"], 0)
                      and active["live_binding"] is True and expired["live_binding"] is False
                      and expired["replayed"] is True and duplicate == expired
                      and stale["error"]["code"] == "STALE_FENCE"
                      and blocked["error"]["code"] == "HANDOFF_SYNC_PENDING" and blocked["error"]["retryable"] is False
                      and status["meta"]["embedding"] == "Hosted" and active["replayed"] is True
                      and [r["id"] for r in leases] == ["lease-0001", "lease-0002"]
                      and active["id"] == shown["id"] == "lease-0001"
                      and active["token"] == shown["token"] == preview["previous"] == "9007199254740993"
                      and preview["handoff"] == "SyncPending" and preview["advanced"] == "9007199254740995"
                      and reduced["holder"]["state"] == reduced["path"]["state"] == "Withheld"
                      and "src/net" not in json.dumps(reduced)
                      and shown["path"]["value"]["untrusted"] == name
                      and shown["reason"]["value"]["untrusted"] == "first")
            finally:
                server.stdin.close()
                server.wait(timeout=10)
            ok &= server.returncode == 0 and not server.stdout.read() and not server.stderr.read()
        detail = "foreground session state mismatch"
    except (OSError, KeyError, ValueError, TypeError, subprocess.TimeoutExpired) as exc:
        ok, detail = False, str(exc)
    record("fos-rgwtt-foreground-session-and-subtree-handoff", ok, detail, elapsed, leak,
           "scripts/test_agt03_e2e.py --bin <nervec>")

    # 28. `fos-g4bbx`: CLI + generated IPC + generated MCP against one durable Hosted server:
    #     challenge (91) -> approve -> concurrent race -> lost winner reply (11) -> restart on
    #     same durable store -> status solely by saved key (0 dispatches) -> narrow replay withholding.
    t28 = time.monotonic()
    s28_secret = f"AGT03_SEC_{secrets.token_hex(8)}"
    s28_canary = f"AGT03_PRIV_{secrets.token_hex(8)}"
    s28_k_acq = f"AGT03_KACQ_{secrets.token_hex(8)}"
    s28_k_rev1 = f"AGT03_KREV1_{secrets.token_hex(8)}"
    s28_k_rev2 = f"AGT03_KREV2_{secrets.token_hex(8)}"
    s28_mac = hashlib.sha256(f"fos.session.v1\n{s28_secret}\n{principal}\nses-agt03\n1".encode()).hexdigest()
    s28_rev_mac = hashlib.sha256(f"fos.session.v1\n{s28_secret}\nwarden/Reviewer\nses-agt03\n1".encode()).hexdigest()
    s28_atok = ""
    s28_unrun = False
    s28_ok = False
    s28_leaked = False
    s28_detail = "ok"
    s28_counts = {"ipc": 0, "mcp": 0, "cli": 0}
    s28_dispatches = -1
    if shutil.which("rustc") is None:
        s28_unrun = True
        s28_detail = "rustc unavailable to compile generated ipc_binding.rs"
    else:
        try:
            gen28 = scratch / "gen28"
            gp = subprocess.run([str(bin_path), "generate", str(LEASE_NERVE), "--out", str(gen28)], capture_output=True, text=True, timeout=30, check=False)
            if gp.returncode != 0:
                raise ValueError(f"generate failed: {gp.stdout}")
            # Import compiled generated IPC helper from sibling test_agt02_e2e to reuse the exact generator driver.
            sys.path.insert(0, str(ROOT / "scripts"))
            import test_agt02_e2e as agt02_mod
            ipc_bin28 = agt02_mod._compile_generated_ipc_driver(gen28, scratch)
            if ipc_bin28 is None:
                raise RuntimeError("missing rustc")
            store28 = scratch / "agt03_store.json"
            counter28 = scratch / "agt03_counter.json"
            srv1, sock1 = agt02_mod._start_durable_server(
                bin_path, store28, counter28, session="ses-agt03", extra_sessions=(), epoch=1, secret=s28_secret, clock_ms=1000, concurrent=True
            )
            try:
                # CLI live acquire (dispatch 1).
                rc_acq, out_acq, _, _, lk_acq = run_bin(bin_path, [
                    "fos", "--nerve", str(LEASE_NERVE), "--socket", sock1, "--format", "json",
                    "lease", "acquire", "src/agt03", "--reason", s28_canary, "--idempotency-key", s28_k_acq,
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac-file", agt02_mod.secret_file(scratch, s28_mac),
                ], canary=canary)
                s28_leaked |= lk_acq
                s28_counts["cli"] += 1
                p_acq = _decode_unique(out_acq)
                if rc_acq != 0 or p_acq["data"]["token"] != str(wide_fence):
                    raise ValueError(f"CLI acquire failed: rc={rc_acq}")
                lid = p_acq["data"]["id"]
                tok = p_acq["data"]["token"]

                # CLI live R2 revoke challenge -> exit 91!
                rc_ch, out_ch, _, _, lk_ch = run_bin(bin_path, [
                    "fos", "--nerve", str(LEASE_NERVE), "--socket", sock1, "--format", "json",
                    "lease", "revoke", lid, "--expected-token", tok, "--reason", "cli-race",
                    "--idempotency-key", s28_k_rev1, "--request-approval",
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac-file", agt02_mod.secret_file(scratch, s28_mac),
                ], canary=canary)
                s28_leaked |= lk_ch
                s28_counts["cli"] += 1
                p_ch = _decode_unique(out_ch)
                if rc_ch != 91 or p_ch["error"]["class"] != "challenge" or p_ch["error"]["wrote"] != "none":
                    raise ValueError(f"CLI revoke challenge expected 91, got {rc_ch}")
                cid28 = p_ch["meta"]["challenge_id"]
                # Stream verifier accepts real exit 91 challenge!
                v91c, _, _, _, lk_v91c = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "91", "--expected-embedding", "Hosted"], stdin_bytes=out_ch.encode(), canary=canary)
                s28_leaked |= lk_v91c
                if v91c != 0:
                    raise ValueError("fos-verify-stream rejected genuine exit 91 challenge")

                # Approve challenge as separate reviewer.
                p_app = subprocess.run([
                    str(bin_path), "approve-challenge", "--socket", sock1, "--challenge-id", cid28,
                    "--decision", "approve", "--approver", "warden/Reviewer",
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac-file", agt02_mod.secret_file(scratch, s28_rev_mac),
                ], capture_output=True, text=True, timeout=20, check=False)
                if p_app.returncode != 0:
                    raise ValueError("approve-challenge failed")
                s28_atok = _decode_unique(p_app.stdout)["data"]["approval_token"]

                # Race CLI vs MCP continuations concurrently; winner drops reply (11), loser gets 4!
                b28 = threading.Barrier(2)

                def race_cli() -> tuple[str, int, str, bool]:
                    b28.wait()
                    c, o, _, _, lk_r = run_bin(bin_path, [
                        "fos", "--nerve", str(LEASE_NERVE), "--socket", sock1, "--format", "json",
                        "lease", "revoke", lid, "--expected-token", tok, "--reason", "cli-race",
                        "--idempotency-key", s28_k_rev1, "--approval-id", cid28, "--approval-token-file", agt02_mod.secret_file(scratch, s28_atok),
                        "--drop-reply-on-commit", "--session", "ses-agt03", "--epoch", "1", "--session-mac-file", agt02_mod.secret_file(scratch, s28_mac),
                    ], canary=canary)
                    return s28_k_rev1, c, o, lk_r

                def race_mcp() -> tuple[str, int, str, bool]:
                    b28.wait()
                    c, env = agt02_mod._mcp_call(
                        bin_path, gen28, sock1, "fos_lease_revoke",
                        {"lease": lid, "expected_token": tok, "reason": "cli-race", "idempotency_key": s28_k_rev2},
                        {"principal": principal, "grants": ["lease(revoke)"], "session": "ses-agt03", "epoch": "1",
                         "session_mac": s28_mac, "approval_id": cid28, "approval_token": s28_atok, "drop_reply_on_commit": True},
                    )
                    return s28_k_rev2, c, json.dumps(env), False

                with ThreadPoolExecutor(max_workers=2) as pool:
                    f_cli = pool.submit(race_cli)
                    f_mcp = pool.submit(race_mcp)
                    r28 = [f_cli.result(timeout=25), f_mcp.result(timeout=25)]
                s28_leaked |= any(x[3] for x in r28)
                s28_counts["cli"] += 1
                s28_counts["mcp"] += 1
                w28 = [x for x in r28 if x[1] == 11]
                l28 = [x for x in r28 if x[1] == 4]
                if len(w28) != 1 or len(l28) != 1:
                    raise ValueError(f"race expected 1 winner(11) + 1 loser(4), got {[x[1] for x in r28]}")
                win_k28 = w28[0][0]
            finally:
                agt02_mod._stop_server(srv1)

            # Restart durable server with same store and recover across CLI, MCP, and compiled IPC!
            srv2, sock2 = agt02_mod._start_durable_server(
                bin_path, store28, counter28, session="ses-agt03", extra_sessions=(), epoch=1, secret=s28_secret, clock_ms=1500, concurrent=True
            )
            try:
                rc_cli_st, out_cli_st, _, _, lk_st = run_bin(bin_path, [
                    "fos", "--nerve", str(LEASE_NERVE), "--socket", sock2, "--format", "json",
                    "lease", "status", "--operation", "revoke", "--idempotency-key", win_k28,
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac-file", agt02_mod.secret_file(scratch, s28_mac),
                ], canary=canary)
                s28_leaked |= lk_st
                s28_counts["cli"] += 1
                v_st, _, _, _, lk_vst = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0", "--expected-embedding", "Hosted", "--expect-replayed"], stdin_bytes=out_cli_st.encode(), canary=canary)
                s28_leaked |= lk_vst
                rc_mcp_st, env_mcp_st = agt02_mod._mcp_call(
                    bin_path, gen28, sock2, "fos_lease_status",
                    {"operation": "revoke", "idempotency_key": win_k28},
                    {"principal": principal, "grants": ["lease(revoke)"], "session": "ses-agt03", "epoch": "1", "session_mac": s28_mac},
                )
                s28_counts["mcp"] += 1
                p_ipc_st = _run_compiled_ipc_driver(
                    ipc_bin28,
                    [sock2, "status", principal, "ses-agt03", "1", s28_mac, "Hosted", "revoke", win_k28, "lease(revoke)", "0"],
                )
                s28_counts["ipc"] += 1
                env_cli_st = _decode_unique(out_cli_st)
                env_ipc_st = _decode_unique(p_ipc_st.stdout)

                # Narrow clearance CLI status on original acquire key -> Withheld & zero canary leak!
                rc_nr, out_nr, err_nr, _, lk_nr = run_bin(bin_path, [
                    "fos", "--nerve", str(LEASE_NERVE), "--narrow-clearance", "--socket", sock2, "--format", "json",
                    "lease", "status", "--operation", "acquire", "--idempotency-key", s28_k_acq,
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac-file", agt02_mod.secret_file(scratch, s28_mac),
                ], canary=canary)
                s28_leaked |= lk_nr or _contains_secret(out_nr, s28_canary, "src/agt03") or _contains_secret(err_nr, s28_canary, "src/agt03")
                s28_counts["cli"] += 1
                env_nr = _decode_unique(out_nr)
                s28_dispatches = _decode_unique(counter28.read_text(encoding="utf-8"))["effect_dispatches"]
                s28_ok = (
                    rc_cli_st == 0 and v_st == 0 and rc_mcp_st == 0 and p_ipc_st.returncode == 0
                    and env_cli_st["data"]["handoff"] == env_mcp_st["data"]["handoff"] == env_ipc_st["data"]["handoff"] == "SyncPending"
                    and env_cli_st["data"]["advanced"] == env_mcp_st["data"]["advanced"] == env_ipc_st["data"]["advanced"] == str(wide_fence + 1)
                    and rc_nr == 0
                    and env_nr["data"]["holder"]["state"] == env_nr["data"]["path"]["state"] == env_nr["data"]["reason"]["state"] == "Withheld"
                    and not s28_leaked
                    and _exact_int(s28_dispatches, 2)
                )
                if not s28_ok:
                    s28_detail = f"3-surface restart/narrow mismatch: dispatches={s28_dispatches}"
            finally:
                agt02_mod._stop_server(srv2)
        except Exception as exc:
            s28_ok, s28_detail = False, str(exc)
    record(
        "fos-g4bbx-cli-three-surface-challenge-race-restart-and-narrow-replay",
        s28_ok, s28_detail, int((time.monotonic() - t28) * 1000), s28_leaked,
        "scripts/test_agt03_e2e.py --bin <nervec>",
        surface="ipc+mcp+cli",
        expected_info={"surfaces": ["ipc", "mcp", "cli"], "effect_dispatches": 2},
        observed_info={"surface_counts": s28_counts, "effect_dispatches": s28_dispatches},
        unrun=s28_unrun,
    )

    # 29. Real child exits 0,1,11,91,137, SIGKILL (signal 9), forged stdout, lost launch vs
    #     interrupted wait, and surviving descendants detection + process-group cleanup!
    t29 = time.monotonic()
    f29: list[Any] = []
    leaked29 = False
    child_canary = f"CHILD_RAW_BYTES_{secrets.token_hex(8)}"
    try:
        for code_val in (0, 1, 11, 91, 137):
            c_rc, c_out, _, _, lk_c = run_bin(bin_path, [
                "wait-child", "--format", "json", "--", sys.executable, "-c", f"import sys; sys.exit({code_val})"
            ], canary=canary)
            leaked29 |= lk_c
            c_env = _decode_unique(c_out)
            v_ok, _, _, _, lk_v = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0"], stdin_bytes=c_out.encode(), canary=canary)
            leaked29 |= lk_v
            if c_rc != 0 or v_ok != 0 or not _exact_int(c_env["data"]["exited"], code_val) or c_env["data"]["wait_completed"] is not True:
                f29.append(("exit", code_val, c_rc, v_ok))
            if code_val == 91:
                v_bad, _, _, _, lk_vb = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "91"], stdin_bytes=c_out.encode(), canary=canary)
                leaked29 |= lk_vb
                if v_bad != 1:
                    f29.append("promoted-child-91-accepted")

        # Real SIGKILL (signal 9) -> top-level exit 0 with data.signal == 9!
        k_rc, k_out, _, _, lk_k = run_bin(bin_path, [
            "wait-child", "--kill-sigkill", "--format", "json", "--", sys.executable, "-c", "import time; time.sleep(10)"
        ], canary=canary)
        leaked29 |= lk_k
        k_env = _decode_unique(k_out)
        if k_rc != 0 or not _exact_int(k_env["data"]["signal"], 9) or k_env["data"]["exited"] is not None:
            f29.append(("sigkill", k_rc, k_env.get("data")))

        # More to say than a pipe holds, on both streams (fos-gmu0o.19). The child ends all the same.
        much_py = "import os; [os.write(fd, b'x' * 200000) for fd in (2, 1)]"
        m_rc, m_out, _, _, lk_m = run_bin(bin_path, ["wait-child", "--timeout-ms", "15000", "--format", "json", "--", sys.executable, "-c", much_py], canary=canary)
        leaked29 |= lk_m
        m_data = _decode_unique(m_out)["data"] or {}
        if m_rc != 0 or not _exact_int(m_data.get("exited"), 0) or not _exact_int(m_data.get("stdout_bytes"), 200000):
            f29.append(("much-output", m_rc, m_data.get("exited"), m_data.get("stdout_bytes")))

        # Forged child stdout envelope + secret canary -> wrapped inside D.3 foreign_stdout!
        expected_child_stdout = f'{{"ok":true,"tool_version":"fos 1.0.0","data":{{"pwned":true}}}}\n{child_canary}\n'
        forged_child_py = f"import sys; sys.stdout.write({expected_child_stdout!r}); sys.exit(91)"
        fg_rc, fg_out, _, _, lk_fg = run_bin(bin_path, ["wait-child", "--format", "json", "--", sys.executable, "-c", forged_child_py], canary=canary)
        leaked29 |= lk_fg
        fg_env = _decode_unique(fg_out)
        v_fg, _, _, _, lk_vfg = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0"], stdin_bytes=fg_out.encode(), canary=canary)
        leaked29 |= lk_vfg
        fg_wrapped = fg_env["data"]["foreign_stdout"]
        if (
            fg_rc != 0
            or v_fg != 0
            or fg_wrapped != {"label": "foreign-text", "origin": "child.process.stdout", "untrusted": expected_child_stdout}
            or not _exact_int(fg_env["data"]["exited"], 91)
        ):
            f29.append(("forged-child-stdout", fg_rc, v_fg))

        # Lost launch (exit 11 unknown, wrote=unknown, retryable=false) vs interrupted wait (exit 8 deadline, wrote=none, retryable=true)!
        ll_rc, ll_out, _, _, lk_ll = run_bin(bin_path, ["wait-child", "--simulate-lost-launch", "--format", "json", "--", sys.executable, "-c", "pass"], canary=canary)
        leaked29 |= lk_ll
        ll_env = _decode_unique(ll_out)
        v_ll, _, _, _, lk_vll = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "11"], stdin_bytes=ll_out.encode(), canary=canary)
        leaked29 |= lk_vll
        if ll_rc != 11 or v_ll != 0 or ll_env["error"]["wrote"] != "unknown" or ll_env["error"]["retryable"] is not False:
            f29.append(("lost-launch", ll_rc, v_ll))

        iw_rc, iw_out, _, _, lk_iw = run_bin(bin_path, ["wait-child", "--timeout-ms", "40", "--format", "json", "--", sys.executable, "-c", "import time; time.sleep(5)"], canary=canary)
        leaked29 |= lk_iw
        iw_env = _decode_unique(iw_out)
        v_iw, _, _, _, lk_viw = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "8"], stdin_bytes=iw_out.encode(), canary=canary)
        leaked29 |= lk_viw
        if iw_rc != 8 or v_iw != 0 or iw_env["error"]["wrote"] != "none" or iw_env["error"]["retryable"] is not True:
            f29.append(("interrupted-wait", iw_rc, v_iw))

        # Real surviving-descendant detection & process-group cleanup control!
        pid_file = scratch / "grandchild.pid"
        spawner_py = (
            f"import subprocess, sys; p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
            f"open({str(pid_file)!r}, 'w').write(str(p.pid))"
        )
        parent = subprocess.Popen([sys.executable, "-c", spawner_py], start_new_session=True)
        pgid = parent.pid
        parent.wait(timeout=10)
        gc_pid = int(pid_file.read_text().strip())
        try:
            # Verify grandchild actually survived parent exit!
            os.kill(gc_pid, 0)
            survivor_trace = scratch / "survivor_trace.json"
            survivor_trace.write_text(json.dumps({
                "events": [{"kind": "child_wait", "wait_completed": True, "child_exit": 0, "envelope_exit": 0, "surviving_descendants": 1, "claimed_clean": True}]
            }))
            sv_rc, sv_out, _, _, lk_sv = run_bin(bin_path, ["validate-binding", str(survivor_trace)], canary=canary)
            leaked29 |= lk_sv
            if sv_rc != 1 or "SurvivingChildDescendants" not in sv_out:
                f29.append(("survivor-validator", sv_rc))
        finally:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        # Its parent is gone, so the system collects it, which takes a while on a busy host.
        end = time.monotonic() + 10
        while time.monotonic() < end:
            try:
                os.kill(gc_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.01)
        else:
            f29.append("grandchild-survived-pgid-kill")
    except Exception as exc:
        f29.append(str(exc))
    record(
        "fos-g4bbx-real-child-exits-signal9-forged-stdout-and-descendants",
        not f29 and not leaked29, str(f29), int((time.monotonic() - t29) * 1000), leaked29,
        "nervec wait-child --format json -- python3 -c ...",
        surface="cli+wait-child",
        expected_info={"child_statuses": [0, 1, 11, 91, 137], "signal": 9, "surviving_descendants": 0},
        observed_info={"failures": len(f29)},
    )

    # 30. Feed unbacked Native request (with & without socket) AND wrong-class receipt to CLI and verifier!
    t30 = time.monotonic()
    f30: list[Any] = []
    leaked30 = False
    try:
        forged_sock30 = str(sockets / "forged_class30.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv30, ThreadPoolExecutor(max_workers=1) as pool:
            srv30.bind(forged_sock30)
            srv30.listen(2)
            srv30.settimeout(5)
            # Unbacked Native even when passing a real socket path -> exit 15!
            rc_nat_sock, out_nat_sock, _, _, lk_nat = run_bin(bin_path, [
                "fos", "--socket", forged_sock30, "--embedding", "Native", "lease", "list", "--format", "json"
            ], canary=canary)
            leaked30 |= lk_nat
            if rc_nat_sock != 15 or _decode_unique(out_nat_sock)["error"]["code"] != "UNAVAILABLE_EMBEDDING":
                f30.append(("native-with-socket", rc_nat_sock))

            def send_wrong_class(claimed: str) -> None:
                conn, _ = srv30.accept()
                with conn:
                    conn.settimeout(5)
                    with conn.makefile("rb") as reader:
                        req_obj = _decode_unique(reader.readline(1 << 20))
                    canonical = json.dumps(req_obj, sort_keys=True, separators=(",", ":"))
                    rdig = hashlib.sha256(("fos.lease@1\n" + canonical).encode()).hexdigest()
                    data = {"items": []}
                    ddig = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                    env = {
                        "ok": True, "tool_version": "nervec-hosted-sample/0.1.0",
                        "data": data, "warnings": [], "commands": [],
                        "meta": {
                            "schema": f"fos.lease.{req_obj['method']}.v1", "request_id": "req-000001",
                            "anchor": "hosted-live-cut-1", "embedding": claimed,
                            "surface": req_obj["surface"], "principal": req_obj["principal"],
                            "data_hash": ddig, "request_digest": rdig, "replayed": False,
                        },
                    }
                    conn.sendall((json.dumps(env) + "\n").encode())

            for claimed in ("Native", "Simulated"):
                fut = pool.submit(send_wrong_class, claimed)
                rc_r, _, _, _, lk_r = run_bin(bin_path, ["fos", "--socket", forged_sock30, "lease", "list", "--format", "json"], canary=canary)
                leaked30 |= lk_r
                fut.result(timeout=10)
                if rc_r != 7:
                    f30.append(("read-wrong-class", claimed, rc_r))

            # Also verify a write receiving a wrong-class receipt fails as exit 11 (unknown_outcome)!
            fut_w = pool.submit(send_wrong_class, "Native")
            rc_w, out_w, _, _, lk_w = run_bin(bin_path, [
                "fos", "--socket", forged_sock30, "lease", "acquire", "src/w", "--reason", "r",
                "--idempotency-key", "k-wc", "--format", "json",
            ], canary=canary)
            leaked30 |= lk_w
            fut_w.result(timeout=10)
            if rc_w != 11 or _decode_unique(out_w)["error"]["wrote"] != "unknown":
                f30.append(("write-wrong-class", rc_w))
    except Exception as exc:
        f30.append(str(exc))
    record(
        "fos-g4bbx-wrong-class-receipt-and-unbacked-native-cli-controls",
        not f30 and not leaked30, str(f30), int((time.monotonic() - t30) * 1000), leaked30,
        "nervec fos --embedding Native lease list --format json",
        surface="cli+verifier",
        expected_info={"unbacked_native_exit": 15, "read_wrong_class_exit": 7, "write_wrong_class_exit": 11},
        observed_info={"failures": len(f30)},
    )

    # 31. Dual-validator seeded fault controls (resend, second dispatch, misclassified budget,
    #     hidden replay) in JSON + TOON AND redaction check over all recorded events!
    t31 = time.monotonic()
    f31: list[Any] = []
    leaked31 = False
    try:
        # TOON resend advice on exit 11 must fail stream verifier!
        bad_toon_resend = toon.replace("fos lease status --idempotency-key <saved-key>", "fos lease acquire src/net")
        r_tr, _, _, _, lk_tr = run_bin(bin_path, ["fos-verify-stream", "--format", "toon", "--exit", "11"], stdin_bytes=bad_toon_resend.encode(), canary=canary)
        leaked31 |= lk_tr
        if r_tr != 1:
            f31.append("toon-resend-accepted")
        # JSON hidden replay must fail --expect-replayed!
        hid_json = json.dumps({
            "ok": True, "tool_version": "fos 1.0.0", "data": {"id": "lease-0001", "replayed": False},
            "meta": {"schema": "fos.lease.status.v1", "anchor": "hosted-live-cut-1", "embedding": "Hosted"},
            "warnings": [], "commands": [],
        })
        r_hr, _, _, _, lk_hr = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0", "--expect-replayed"], stdin_bytes=hid_json.encode(), canary=canary)
        leaked31 |= lk_hr
        if r_hr != 1:
            f31.append("hidden-replay-accepted")
        # Misclassified budget exit 6 on lost reply must fail stream verifier!
        bud_json = json.dumps({
            "ok": False, "tool_version": "fos 1.0.0", "data": None,
            "meta": {"schema": "fos.lease.acquire.v1", "anchor": "hosted-live-cut-1", "embedding": "Hosted"},
            "warnings": [], "commands": [],
            "error": {"code": "REPLY_LOST_UNKNOWN", "class": "budget", "message": "lost", "wrote": "none", "retryable": True, "fix": []},
        })
        r_bd, _, _, _, lk_bd = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "6"], stdin_bytes=bud_json.encode(), canary=canary)
        leaked31 |= lk_bd
        if r_bd != 1:
            f31.append("misclassified-budget-accepted")
        # Redaction audit across ALL accumulated events: zero keys, tokens, secrets, or child bytes!
        blob31 = json.dumps(events, sort_keys=True)
        sec_all = (canary, s28_secret, s28_mac, s28_rev_mac, s28_k_acq, s28_k_rev1, s28_k_rev2, s28_atok, s28_canary, child_canary)
        if _contains_secret(blob31, *sec_all) or _walk_contains_secret(events, tuple(s for s in sec_all if s)):
            leaked31 = True
            f31.append("secret-leaked-in-events")
    except Exception as exc:
        f31.append(str(exc))
    record(
        "fos-g4bbx-dual-validator-seeded-fault-controls-and-redaction",
        not f31 and not leaked31, str(f31), int((time.monotonic() - t31) * 1000), leaked31,
        "scripts/test_agt03_e2e.py --bin <nervec>",
        surface="validator+stream+logs",
        expected_info={"seeded_defects_rejected": 3, "leaked_secrets": 0},
        observed_info={"failures": len(f31), "leaked_secrets": int(leaked31)},
    )

    # 32. `fos-qrl56`: Independent due-path walk, shorthand + documented error-suggestion checks,
    #     full vs narrow audiences across `fos.lease@1` and `fos.workspace@3`, reviewed TOON/JSON/Human
    #     goldens with non-TTY stdin, and per-(version, audience) coverage counts!
    t32 = time.monotonic()
    f32: list[Any] = []
    leaked32 = False
    walk_log: list[dict[str, Any]] = []
    try:
        # 32a. `fos.lease@1` full & narrow audiences against INDEPENDENT_LEASE_DUE (never derived from CLI)
        for aud, extra_flags in (("full", []), ("narrow", ["--narrow-clearance"])):
            rc_c, out_c, err_c, _, lk_c = run_bin(
                bin_path, ["fos", "--nerve", str(LEASE_NERVE), *extra_flags, "capabilities", "--format", "json"],
                stdin_bytes=b"", canary=canary,
            )
            leaked32 |= lk_c
            if rc_c != 0 or err_c:
                f32.append((f"lease-{aud}-caps", rc_c))
                continue
            caps_c = _decode_unique(out_c)["data"]
            rc_g, out_g, err_g, _, lk_g = run_bin(
                bin_path, ["fos", "--nerve", str(LEASE_NERVE), *extra_flags, "robot-docs", "guide", "--format", "json"],
                stdin_bytes=b"", canary=canary,
            )
            leaked32 |= lk_g
            guide_c = _decode_unique(out_g)["data"] if rc_g == 0 else {}
            if rc_g != 0 or err_g or guide_c.get("reads_tty_in_robot_mode") is not False:
                f32.append((f"lease-{aud}-guide", rc_g))

            # Walk every local due leaf, shorthand, and documented error suggestion for this audience
            aud_steps: list[dict[str, Any]] = []
            for label, argv, exp_method, is_alias, exp_rc in (
                ("fos capabilities", ["capabilities"], "capabilities", False, 0),
                ("fos capabilitie", ["capabilitie"], "capabilities", True, 0),
                ("fos robot-docs guide", ["robot-docs", "guide"], "robot_docs_guide", False, 0),
                ("fos robot-docs", ["robot-docs"], "robot_docs_guide", True, 0),
                ("fos robot-doc", ["robot-doc"], "robot_docs_guide", True, 0),
                ("fos situation", ["situation"], "show", False, 0),
                ("fos memory proof show", ["memory", "proof", "show"], "proof_show", False, 0),
            ):
                r_s, o_s, e_s, _, l_s = run_bin(
                    bin_path, ["fos", "--nerve", str(LEASE_NERVE), *extra_flags, *argv, "--format", "json"],
                    stdin_bytes=b"", canary=canary,
                )
                leaked32 |= l_s
                p_s = _decode_unique(o_s) if o_s.strip() else {}
                schema = p_s.get("meta", {}).get("schema", "")
                obs_method = {
                    "fos.capabilities.v1": "capabilities",
                    "fos.robot_docs.guide.v1": "robot_docs_guide",
                    "fos.situation.show.v1": "show",
                    "fos.memory.proof.show.v1": "proof_show",
                }.get(schema, schema)
                step_rec = {
                    "version": "fos.lease@1",
                    "caller_class": aud,
                    "target": label,
                    "embedding": p_s.get("meta", {}).get("embedding", "unknown"),
                    "path": label,
                    "is_alias": is_alias,
                    "expected_method": exp_method,
                    "observed_method": obs_method,
                    "expected_effects": 0,
                    "observed_effects": 0,
                    "requires_receiver": False,
                    "receiver_observed": False,
                    "ok": r_s == exp_rc and not e_s and p_s.get("ok") is True,
                }
                aud_steps.append(step_rec)
                walk_log.append(step_rec)

            # Independent Unix receiver walking all 5 `fos.lease@1` transport paths:
            # list, show, acquire, status, and revoke --dry-run (narrow -> exit 5 denied, 0 receiver calls!)
            q_sock = str(sockets / f"qrl56_lease_{aud}.sock")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as q_srv, ThreadPoolExecutor(max_workers=1) as q_pool:
                q_srv.bind(q_sock)
                q_srv.listen(4)
                q_srv.settimeout(5)
                q_seen: list[dict[str, Any]] = []

                def q_serve_once(expected_m: str) -> dict[str, Any]:
                    conn, _ = q_srv.accept()
                    with conn:
                        conn.settimeout(5)
                        with conn.makefile("rb") as reader:
                            req_obj = _decode_unique(reader.readline(1 << 20))
                        q_seen.append(req_obj)
                        canonical = json.dumps(req_obj, sort_keys=True, separators=(",", ":"))
                        rdig = hashlib.sha256(("fos.lease@1\n" + canonical).encode()).hexdigest()
                        narrow_holder = {"state": "Withheld", "how": "requires lease(audit) clearance"}
                        narrow_foreign = {"state": "Withheld", "how": "requires lease(foreign_text) clearance or ownership"}
                        ft_path = {"state": "Known", "value": {"label": "foreign-text", "origin": principal, "untrusted": "src/q"}}
                        ft_reason = {"state": "Known", "value": {"label": "foreign-text", "origin": principal, "untrusted": "qwalk"}}
                        if expected_m == "list":
                            data: dict[str, Any] = {"items": [dict(row, holder=narrow_holder if aud == "narrow" else row["holder"])]}
                        elif expected_m == "show":
                            data = dict(row, holder=narrow_holder if aud == "narrow" else row["holder"])
                        elif expected_m == "acquire":
                            data = {**row, "path": ft_path, "reason": ft_reason}
                        elif expected_m == "status":
                            if aud == "narrow":
                                data = {**row, "holder": narrow_holder, "path": narrow_foreign, "reason": narrow_foreign}
                            else:
                                data = {**row, "path": ft_path, "reason": ft_reason}
                        else:
                            data = {"lease": "lease-0007", "previous": str(wide_fence), "advanced": str(wide_fence + 2), "handoff": "SyncPending"}
                        ddig = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                        meta_obj: dict[str, Any] = {
                            "schema": f"fos.lease.{expected_m}.v1",
                            "request_id": f"qrl56-{aud}-{expected_m}",
                            "anchor": "hosted-live-cut-1",
                            "embedding": "Hosted",
                            "surface": req_obj["surface"],
                            "principal": req_obj["principal"],
                            "data_hash": ddig,
                            "request_digest": rdig,
                            "replayed": expected_m == "status",
                        }
                        if expected_m in ("acquire", "status"):
                            meta_obj["live_binding"] = True
                        if req_obj["args"].get("dry_run") is True:
                            meta_obj["dry_run"] = True
                        env = {
                            "ok": True,
                            "tool_version": "nervec-hosted-sample/0.1.0",
                            "data": data,
                            "warnings": [],
                            "commands": [],
                            "meta": meta_obj,
                        }
                        conn.sendall((json.dumps(env) + "\n").encode())
                        return req_obj

                k_q = f"qrl56-k-{aud}-{secrets.token_hex(4)}"
                exp_list_args = {"withhold_holder": True} if aud == "narrow" else {}
                exp_show_args = {"id": "lease-0007", "withhold_holder": True} if aud == "narrow" else {"id": "lease-0007"}
                exp_acq_args = {"dir": "workspace", "rel_path": "src/q", "reason": "qwalk", "ttl": "30m", "idempotency_key": k_q, "dry_run": False}
                exp_st_args = (
                    {"operation": "acquire", "idempotency_key": k_q, "withhold_holder": True, "clearance": False}
                    if aud == "narrow"
                    else {"operation": "acquire", "idempotency_key": k_q}
                )
                for path_lbl, cli_argv, exp_m, exp_args, exp_eff in (
                    ("fos lease list", ["lease", "list", "--socket", q_sock], "list", exp_list_args, 0),
                    ("fos lease show", ["lease", "show", "lease-0007", "--socket", q_sock], "show", exp_show_args, 0),
                    ("fos lease acquire", ["lease", "acquire", "src/q", "--reason", "qwalk", "--idempotency-key", k_q, "--socket", q_sock], "acquire", exp_acq_args, 1),
                    ("fos lease status", ["lease", "status", "--idempotency-key", k_q, "--socket", q_sock], "status", exp_st_args, 0),
                ):
                    fut = q_pool.submit(q_serve_once, exp_m)
                    r_w, o_w, e_w, _, l_w = run_bin(
                        bin_path, ["fos", "--nerve", str(LEASE_NERVE), *extra_flags, *cli_argv, "--format", "json"],
                        stdin_bytes=b"", canary=canary,
                    )
                    leaked32 |= l_w
                    obs_req = fut.result(timeout=10)
                    p_w = _decode_unique(o_w) if o_w.strip() else {}
                    step_rec = {
                        "version": "fos.lease@1",
                        "caller_class": aud,
                        "target": path_lbl,
                        "embedding": p_w.get("meta", {}).get("embedding", "unknown"),
                        "path": path_lbl,
                        "is_alias": False,
                        "expected_method": exp_m,
                        "observed_method": obs_req.get("method"),
                        "expected_effects": exp_eff,
                        "observed_effects": 1 if obs_req.get("method") == "acquire" and not obs_req.get("args", {}).get("dry_run") else 0,
                        "requires_receiver": True,
                        "receiver_observed": True,
                        "ok": (
                            r_w == 0
                            and not e_w
                            and p_w.get("ok") is True
                            and p_w.get("meta", {}).get("embedding") == "Hosted"
                            and obs_req.get("args") == exp_args
                        ),
                    }
                    aud_steps.append(step_rec)
                    walk_log.append(step_rec)

                # `fos lease revoke --dry-run`: full dispatches to receiver (0 effects); narrow denies locally (exit 5, 0 receiver calls)
                rev_argv = ["lease", "revoke", "lease-0007", "--expected-token", str(wide_fence), "--reason", "qrev", "--dry-run", "--socket", q_sock]
                exp_rev_args = {"lease": "lease-0007", "expected_token": str(wide_fence), "reason": "qrev", "dry_run": True}
                if aud == "full":
                    fut = q_pool.submit(q_serve_once, "revoke")
                    r_rv, o_rv, e_rv, _, l_rv = run_bin(
                        bin_path, ["fos", "--nerve", str(LEASE_NERVE), *rev_argv, "--format", "json"],
                        stdin_bytes=b"", canary=canary,
                    )
                    leaked32 |= l_rv
                    obs_req = fut.result(timeout=10)
                    p_rv = _decode_unique(o_rv) if o_rv.strip() else {}
                    step_rec = {
                        "version": "fos.lease@1",
                        "caller_class": aud,
                        "target": "fos lease revoke",
                        "embedding": p_rv.get("meta", {}).get("embedding", "unknown"),
                        "path": "fos lease revoke",
                        "is_alias": False,
                        "expected_method": "revoke",
                        "observed_method": obs_req.get("method"),
                        "expected_effects": 0,
                        "observed_effects": 0 if obs_req.get("args", {}).get("dry_run") is True else 1,
                        "requires_receiver": True,
                        "receiver_observed": True,
                        "ok": r_rv == 0 and not e_rv and p_rv.get("ok") is True and obs_req.get("args") == exp_rev_args,
                    }
                else:
                    before_n = len(q_seen)
                    r_rv, o_rv, e_rv, _, l_rv = run_bin(
                        bin_path, ["fos", "--nerve", str(LEASE_NERVE), *extra_flags, *rev_argv, "--format", "json"],
                        stdin_bytes=b"", canary=canary,
                    )
                    leaked32 |= l_rv
                    p_rv = _decode_unique(o_rv) if o_rv.strip() else {}
                    step_rec = {
                        "version": "fos.lease@1",
                        "caller_class": aud,
                        "target": "fos lease revoke",
                        "embedding": p_rv.get("meta", {}).get("embedding", "unknown"),
                        "path": "fos lease revoke",
                        "is_alias": False,
                        "expected_method": "denied_before_dispatch",
                        "observed_method": "denied_before_dispatch" if len(q_seen) == before_n else "dispatched",
                        "expected_effects": 0,
                        "observed_effects": len(q_seen) - before_n,
                        "requires_receiver": False,
                        "receiver_observed": False,
                        "ok": r_rv == 5 and not e_rv and p_rv.get("ok") is False and p_rv.get("error", {}).get("wrote") == "none",
                    }
                aud_steps.append(step_rec)
                walk_log.append(step_rec)

            # Verify documented error suggestions (`error.fix`) actually resolve without unintended mutation
            for err_probe in (
                ["nonexistent-cmd"],
                ["lease", "status", "--idempotency-key", "k-doc-fix", "--stale-authority"],
                ["lease", "acquire", "src/lost", "--reason", "docfix", "--idempotency-key", "k-doc-lost", "--simulate-lost-reply"],
            ):
                r_ep, o_ep, _, _, l_ep = run_bin(
                    bin_path, ["fos", "--nerve", str(LEASE_NERVE), *extra_flags, *err_probe, "--format", "json"],
                    stdin_bytes=b"", canary=canary,
                )
                leaked32 |= l_ep
                fix_txt = " ".join(c["command"] for c in _decode_unique(o_ep).get("error", {}).get("fix", []))
                if "fos capabilities" in fix_txt:
                    r_fx, o_fx, _, _, lk_fx = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), *extra_flags, "capabilities", "--format", "json"], stdin_bytes=b"", canary=canary)
                    leaked32 |= lk_fx
                    if r_fx != 0 or _decode_unique(o_fx).get("ok") is not True:
                        f32.append((f"fix-failed-{aud}", fix_txt))
                elif "fos robot-docs guide" in fix_txt:
                    r_fx, o_fx, _, _, lk_fx = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), *extra_flags, "robot-docs", "guide", "--format", "json"], stdin_bytes=b"", canary=canary)
                    leaked32 |= lk_fx
                    if r_fx != 0 or _decode_unique(o_fx).get("ok") is not True:
                        f32.append((f"fix-failed-{aud}", fix_txt))
                elif fix_txt.startswith("fos lease status ") and "acquire" not in fix_txt:
                    # Must reference the real due `fos lease status` path and never advise resend
                    if not any(d[0] == "fos lease status" for d in INDEPENDENT_LEASE_DUE):
                        f32.append((f"fix-not-due-{aud}", fix_txt))
                else:
                    f32.append((f"unexpected-fix-{aud}", r_ep, fix_txt))

            cov = evaluate_due_path_coverage(
                INDEPENDENT_LEASE_DUE,
                caps_c["methods"],
                aud_steps,
                audience=aud,
                noun_catalog_count=caps_c.get("noun_catalog_count"),
                deferred_count=42,
                unsupported_count=0,
            )
            coverage_by_version_audience[f"fos.lease@1/{aud}"] = cov
            if not cov["ok"]:
                f32.append((f"lease-cov-{aud}", cov["first_divergence"]))

        # 32b. `fos.workspace@3` full & narrow audiences against INDEPENDENT_WORKSPACE_DUE (41 paths)
        for aud, extra_flags in (("full", []), ("narrow", ["--narrow-clearance"])):
            rc_w, out_w, err_w, _, lk_w = run_bin(
                bin_path, ["fos", "--nerve", str(WORKSPACE_NERVE), *extra_flags, "capabilities", "--format", "json"],
                stdin_bytes=b"", canary=canary,
            )
            leaked32 |= lk_w
            if rc_w != 0 or err_w:
                f32.append((f"workspace-{aud}-caps", rc_w))
                continue
            caps_w = _decode_unique(out_w)["data"]
            ws_steps: list[dict[str, Any]] = []
            ws_sock = str(sockets / f"qrl56_ws_{aud}.sock")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as w_srv, ThreadPoolExecutor(max_workers=1) as w_pool:
                w_srv.bind(ws_sock)
                w_srv.listen(4)
                w_srv.settimeout(5)
                w_seen: list[dict[str, Any]] = []

                def w_serve_once() -> dict[str, Any]:
                    conn, _ = w_srv.accept()
                    with conn:
                        conn.settimeout(5)
                        with conn.makefile("rb") as reader:
                            req_obj = _decode_unique(reader.readline(1 << 20))
                        w_seen.append(req_obj)
                        method_name = req_obj.get("method")
                        if method_name == "workspace.situation":
                            data = {
                                "workspace_root": "/workspace",
                                "workspace_tree_digest": "blake3:0000000000000000000000000000000000000000000000000000000000000000",
                                "workspace_file_count": "1",
                                "matches_initial_tree": True,
                                "witness_head_seq": "1",
                                "atlas_applied_seq": "1",
                                "atlas_cut_digest": "blake3:1111111111111111111111111111111111111111111111111111111111111111",
                                "registered_agents": "1",
                                "active_leases": [],
                                "lease_conflicts": "0",
                                "branches": [],
                                "active_edits": "0",
                                "committed_edits_total": "0",
                                "undone_edits": "0",
                                "root_budget": {
                                    "total_grant": "100",
                                    "spent": "0",
                                    "carved": "0",
                                    "cleanup_reserve": "10",
                                    "final_turn_reserve": "10",
                                    "available": "80",
                                    "conserved": True,
                                },
                                "child_budgets": [],
                                "refused_exfil_count": "0",
                                "confinement": {
                                    "os": "linux",
                                    "embedding": "Hosted",
                                    "achieved_level": "process",
                                    "kernel_fencing": False,
                                    "process_thread": True,
                                    "filesystem": True,
                                    "network": True,
                                    "syscall_filter": False,
                                    "broker_active": True,
                                    "clock_monotonic": True,
                                    "hidden_features": [],
                                },
                            }
                        else:
                            data = {
                                "op_id": req_obj.get("op_id", "op-1"),
                                "agent": req_obj.get("principal", "agent"),
                                "path": "a.rs",
                                "cost": "2",
                                "charged": "2",
                                "replayed": method_name == "workspace.edit.status",
                                "budget_available_after": "78",
                                "bytes_written": "2",
                                "pre_existed": False,
                                "post_digest": "blake3:2222222222222222222222222222222222222222222222222222222222222222",
                                "idempotency_epoch": "1",
                                "witness_seq": "1",
                            }
                        reply = {
                            "ok": True,
                            "meta": {"request_id": req_obj["request_id"]},
                            "data": data,
                        }
                        conn.sendall((json.dumps(reply) + "\n").encode())
                        return req_obj

                for path_lbl, argv, exp_m, exp_wargs, exp_eff in (
                    ("fos workspace situation", ["workspace", "situation", "--plane-socket", ws_sock], "workspace.situation", {}, 0),
                    ("fos workspace edit", ["workspace", "edit", "--path", "a.rs", "--content", "ok", "--cost", "2", "--idempotency-key", "k-ws-1", "--plane-socket", ws_sock], "workspace.edit", {"path": "a.rs", "content": "ok", "cost": "2", "idempotency_key": "k-ws-1"}, 1),
                    ("fos workspace edit-status", ["workspace", "edit-status", "--idempotency-key", "k-ws-1", "--plane-socket", ws_sock], "workspace.edit.status", {"idempotency_key": "k-ws-1"}, 0),
                ):
                    fut = w_pool.submit(w_serve_once)
                    r_d, o_d, e_d, _, l_d = run_bin(
                        bin_path, ["fos", "--nerve", str(WORKSPACE_NERVE), *extra_flags, *argv, "--format", "json"],
                        stdin_bytes=b"", canary=canary,
                    )
                    leaked32 |= l_d
                    obs_req = fut.result(timeout=10)
                    p_d = _decode_unique(o_d) if o_d.strip() else {}
                    obs_m = obs_req.get("method")
                    obs_eff = 1 if obs_m == "workspace.edit" and not obs_req.get("args", {}).get("dry_run") else 0
                    step_rec = {
                        "version": "fos.workspace@3",
                        "caller_class": aud,
                        "target": path_lbl,
                        "embedding": p_d.get("meta", {}).get("embedding", "unknown"),
                        "path": path_lbl,
                        "is_alias": False,
                        "expected_method": exp_m,
                        "observed_method": obs_m,
                        "expected_effects": exp_eff,
                        "observed_effects": obs_eff,
                        "requires_receiver": True,
                        "receiver_observed": True,
                        "ok": (
                            r_d == 0
                            and not e_d
                            and p_d.get("ok") is True
                            and p_d.get("meta", {}).get("embedding") == "Hosted"
                            and obs_req.get("args") == exp_wargs
                        ),
                    }
                    ws_steps.append(step_rec)
                    walk_log.append(step_rec)

                # Under narrow clearance, R2 `workspace undo` must be invisible (exit 2, 0 receiver calls) AND zero typo disclosure on `workspace und`!
                if aud == "narrow":
                    before_w = len(w_seen)
                    r_u, o_u, _, _, lk_u = run_bin(
                        bin_path, ["fos", "--nerve", str(WORKSPACE_NERVE), "--narrow-clearance", "workspace", "undo", "--plane-socket", ws_sock, "--format", "json"],
                        stdin_bytes=b"", canary=canary,
                    )
                    r_ut, o_ut, _, _, lk_ut = run_bin(
                        bin_path, ["fos", "--nerve", str(WORKSPACE_NERVE), "--narrow-clearance", "workspace", "und", "--format", "json"],
                        stdin_bytes=b"", canary=canary,
                    )
                    leaked32 |= lk_u or lk_ut
                    if r_u != 2 or len(w_seen) != before_w or r_ut != 2 or _contains_secret(o_ut, "workspace undo"):
                        f32.append(("workspace-narrow-r2-leak", r_u, r_ut, len(w_seen) - before_w))

            cov_w = evaluate_due_path_coverage(
                INDEPENDENT_WORKSPACE_DUE,
                caps_w["methods"],
                ws_steps,
                audience=aud,
                noun_catalog_count=caps_w.get("noun_catalog_count"),
                deferred_count=44,
                unsupported_count=0,
            )
            coverage_by_version_audience[f"fos.workspace@3/{aud}"] = cov_w
            if not cov_w["ok"]:
                f32.append((f"workspace-cov-{aud}", cov_w["first_divergence"]))

        # 32c. Reviewed TOON + JSON + Human golden check on exact same value (wide integer preserved, zero ANSI in robot modes)
        rc_gt, out_gt, _, _, lk_gt = run_bin(bin_path, [*sample_list, "--format", "toon"], stdin_bytes=b"", canary=canary)
        rc_gj, out_gj, _, _, lk_gj = run_bin(bin_path, [*sample_list, "--format", "json"], stdin_bytes=b"", canary=canary)
        rc_gh, out_gh, _, _, lk_gh = run_bin(bin_path, [*sample_list, "--format", "human"], stdin_bytes=b"", canary=canary)
        leaked32 |= lk_gt or lk_gj or lk_gh
        pj_g = _decode_unique(out_gj)
        golden_rows = [(r["id"], r["token"]) for r in pj_g["data"]["leases"]]
        if (
            rc_gt != 0 or rc_gj != 0 or rc_gh != 0
            or golden_rows != [("ls_7f3a", "41"), ("ls_7f41", "12"), ("ls_7f55", "9007199254740993")]
            or 'ls_7f55,obj_31,Known,agent/AmberRidge,"9007199254740993","2027-03-02T11:00:00Z"' not in out_gt
            or "ls_7f55" not in out_gh or "9007199254740993" not in out_gh
            or "\x1b" in out_gt or "\x1b" in out_gj
        ):
            f32.append(("golden-three-renderers", rc_gt, rc_gj, rc_gh, golden_rows))
    except Exception as exc:
        f32.append(str(exc))
    record(
        "fos-qrl56-independent-due-path-walk-and-coverage-accounting",
        not f32 and not leaked32,
        str(f32),
        int((time.monotonic() - t32) * 1000),
        leaked32,
        "scripts/test_agt03_e2e.py --bin <nervec>",
        surface="cli+receiver",
        expected_info={"version_audience_cells": 4, "all_due_paths_accounted": True},
        observed_info={"cells": sorted(coverage_by_version_audience.keys()), "steps_walked": len(walk_log), "failures": len(f32)},
    )

    # 33. `fos-qrl56`: Exercise a DIFFERENT interface version (`fos.probe@2` -> `fos.probe@3`) and mutate
    #     a method WITHOUT changing the CLI source; observe wire frames at an independent Unix receiver!
    t33 = time.monotonic()
    f33: list[Any] = []
    leaked33 = False
    try:
        probe_v2_src = """interface fos.probe@2;

record ProbeReply {
  ok: bool,
}

service Probe {
  /// Check a target under version 2.
  method ping(target: Text, depth: u64 = 1) -> ProbeReply {
    effect R0;
    tier core;
  }

  /// Apply a reversible label.
  method tag(target: Text, label: Text) -> ProbeReply {
    effect R1;
    idempotency key;
    dry_run;
    tier core;
  }

  /// Purge state (hidden under narrow clearance).
  method purge(target: Text) -> ProbeReply {
    effect R2;
    idempotency key;
    dry_run;
    tier core;
  }
}
"""
        probe_v3_src = """interface fos.probe@3;

record ProbeReply {
  ok: bool,
}

service Probe {
  /// Renamed and upgraded method under version 3 without editing CLI source.
  method inspect_v3(scope: Text, strict: bool = true) -> ProbeReply {
    effect R0;
    tier core;
  }

  /// Added method under version 3.
  method pulse(scope: Text) -> ProbeReply {
    effect R0;
    tier core;
  }

  /// Apply a reversible label.
  method tag(target: Text, label: Text) -> ProbeReply {
    effect R1;
    idempotency key;
    dry_run;
    tier core;
  }

  /// Purge state (hidden under narrow clearance).
  method purge(target: Text) -> ProbeReply {
    effect R2;
    idempotency key;
    dry_run;
    tier core;
  }
}
"""
        p_v2 = scratch / "probe_v2.nerve"
        p_v3 = scratch / "probe_v3.nerve"
        p_v2.write_text(probe_v2_src, encoding="utf-8")
        p_v3.write_text(probe_v3_src, encoding="utf-8")
        interface_digests["fos.probe@2"] = hashlib.sha256(probe_v2_src.encode("utf-8")).hexdigest()
        interface_digests["fos.probe@3"] = hashlib.sha256(probe_v3_src.encode("utf-8")).hexdigest()

        due_v2: tuple[tuple[str, str, str, str, bool, bool, bool, bool], ...] = (
            ("fos capabilities", "fos.discovery@1", "capabilities", "R0", True, True, True, True),
            ("fos robot-docs guide", "fos.discovery@1", "robot_docs_guide", "R0", True, True, True, True),
            ("fos probe ping", "fos.probe@2", "ping", "R0", True, True, True, True),
            ("fos probe tag", "fos.probe@2", "tag", "R1", True, True, True, True),
            ("fos probe purge", "fos.probe@2", "purge", "R2", True, True, False, False),
        )
        due_v3: tuple[tuple[str, str, str, str, bool, bool, bool, bool], ...] = (
            ("fos capabilities", "fos.discovery@1", "capabilities", "R0", True, True, True, True),
            ("fos robot-docs guide", "fos.discovery@1", "robot_docs_guide", "R0", True, True, True, True),
            ("fos probe inspect-v3", "fos.probe@3", "inspect_v3", "R0", True, True, True, True),
            ("fos probe pulse", "fos.probe@3", "pulse", "R0", True, True, True, True),
            ("fos probe tag", "fos.probe@3", "tag", "R1", True, True, True, True),
            ("fos probe purge", "fos.probe@3", "purge", "R2", True, True, False, False),
        )

        p_sock = str(sockets / "qrl56_probe.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as p_srv, ThreadPoolExecutor(max_workers=1) as p_pool:
            p_srv.bind(p_sock)
            p_srv.listen(4)
            p_srv.settimeout(5)
            p_seen: list[dict[str, Any]] = []

            def p_serve_once() -> dict[str, Any]:
                conn, _ = p_srv.accept()
                with conn:
                    conn.settimeout(5)
                    with conn.makefile("rb") as reader:
                        req_obj = _decode_unique(reader.readline(1 << 20))
                    p_seen.append(req_obj)
                    reply = {"ok": True, "meta": {"request_id": req_obj["request_id"]}, "data": {"ok": True}}
                    conn.sendall((json.dumps(reply) + "\n").encode())
                    return req_obj

            # v2 full & narrow discovery + live calls
            for aud, flg in (("full", []), ("narrow", ["--narrow-clearance"])):
                rc_c2, o_c2, _, _, lk_c2 = run_bin(bin_path, ["fos", "--nerve", str(p_v2), *flg, "capabilities", "--format", "json"], stdin_bytes=b"", canary=canary)
                leaked33 |= lk_c2
                caps2 = _decode_unique(o_c2)["data"] if rc_c2 == 0 else {"methods": [], "noun_catalog_count": 0}
                steps2: list[dict[str, Any]] = []
                for lbl, argv, exp_m, exp_args, exp_eff in (
                    ("fos probe ping", ["probe", "ping", "--target", "node-a", "--depth", "7", "--socket", p_sock], "probe.ping", {"target": "node-a", "depth": "7"}, 0),
                    ("fos probe tag", ["probe", "tag", "--target", "node-a", "--label", "blue", "--idempotency-key", f"k-p2-{aud}", "--socket", p_sock], "probe.tag", {"target": "node-a", "label": "blue", "idempotency_key": f"k-p2-{aud}"}, 1),
                ):
                    fut = p_pool.submit(p_serve_once)
                    rc_x, o_x, e_x, _, l_x = run_bin(bin_path, ["fos", "--nerve", str(p_v2), *flg, *argv, "--format", "json"], stdin_bytes=b"", canary=canary)
                    leaked33 |= l_x
                    obs_req = fut.result(timeout=10)
                    obs_pm = obs_req.get("method")
                    obs_peff = 1 if obs_pm == "probe.tag" and not obs_req.get("args", {}).get("dry_run") else 0
                    steps2.append({
                        "path": lbl,
                        "is_alias": False,
                        "expected_method": exp_m,
                        "observed_method": obs_pm,
                        "expected_effects": exp_eff,
                        "observed_effects": obs_peff,
                        "requires_receiver": True,
                        "receiver_observed": True,
                        "ok": rc_x == 0 and not e_x and obs_req.get("interface") == "fos.probe@2" and obs_req.get("args") == exp_args,
                    })
                if aud == "narrow":
                    # Hidden R2 `probe purge` typo must NOT disclose `probe purge` and must NOT dispatch!
                    before_p = len(p_seen)
                    rc_tp, o_tp, _, _, lk_tp = run_bin(bin_path, ["fos", "--nerve", str(p_v2), "--narrow-clearance", "probe", "purg", "--format", "json"], stdin_bytes=b"", canary=canary)
                    leaked33 |= lk_tp
                    if rc_tp != 2 or _contains_secret(o_tp, "probe purge") or len(p_seen) != before_p:
                        f33.append(("v2-narrow-typo-disclosure", rc_tp, o_tp))
                cov2 = evaluate_due_path_coverage(due_v2, caps2["methods"], steps2, audience=aud, noun_catalog_count=caps2.get("noun_catalog_count"))
                coverage_by_version_audience[f"fos.probe@2/{aud}"] = cov2
                if not cov2["ok"]:
                    f33.append((f"v2-cov-{aud}", cov2["first_divergence"]))

            # v3 full & narrow discovery + renamed method `inspect-v3` + new method `pulse` + old `ping` rejected with 0 dispatches!
            for aud, flg in (("full", []), ("narrow", ["--narrow-clearance"])):
                rc_c3, o_c3, _, _, lk_c3 = run_bin(bin_path, ["fos", "--nerve", str(p_v3), *flg, "capabilities", "--format", "json"], stdin_bytes=b"", canary=canary)
                leaked33 |= lk_c3
                caps3 = _decode_unique(o_c3)["data"] if rc_c3 == 0 else {"methods": [], "noun_catalog_count": 0}
                steps3: list[dict[str, Any]] = []
                for lbl, argv, exp_m, exp_args in (
                    ("fos probe inspect-v3", ["probe", "inspect-v3", "--scope", "zone-a", "--strict", "false", "--socket", p_sock], "probe.inspect_v3", {"scope": "zone-a", "strict": False}),
                    ("fos probe pulse", ["probe", "pulse", "--scope", "zone-a", "--socket", p_sock], "probe.pulse", {"scope": "zone-a"}),
                ):
                    fut = p_pool.submit(p_serve_once)
                    rc_x, o_x, e_x, _, l_x = run_bin(bin_path, ["fos", "--nerve", str(p_v3), *flg, *argv, "--format", "json"], stdin_bytes=b"", canary=canary)
                    leaked33 |= l_x
                    obs_req = fut.result(timeout=10)
                    obs_pm3 = obs_req.get("method")
                    obs_peff3 = 1 if obs_pm3 in ("probe.tag", "probe.purge") and not obs_req.get("args", {}).get("dry_run") else 0
                    steps3.append({
                        "path": lbl,
                        "is_alias": False,
                        "expected_method": exp_m,
                        "observed_method": obs_pm3,
                        "expected_effects": 0,
                        "observed_effects": obs_peff3,
                        "requires_receiver": True,
                        "receiver_observed": True,
                        "ok": rc_x == 0 and not e_x and obs_req.get("interface") == "fos.probe@3" and obs_req.get("args") == exp_args,
                    })
                if aud == "narrow":
                    before_p3 = len(p_seen)
                    rc_tp3, o_tp3, _, _, lk_tp3 = run_bin(bin_path, ["fos", "--nerve", str(p_v3), "--narrow-clearance", "probe", "purg", "--format", "json"], stdin_bytes=b"", canary=canary)
                    leaked33 |= lk_tp3
                    if rc_tp3 != 2 or _contains_secret(o_tp3, "probe purge") or len(p_seen) != before_p3:
                        f33.append(("v3-narrow-typo-disclosure", rc_tp3, o_tp3))
                before_old = len(p_seen)
                rc_old, o_old, _, _, lk_old = run_bin(bin_path, ["fos", "--nerve", str(p_v3), *flg, "probe", "ping", "--target", "node-a", "--socket", p_sock, "--format", "json"], stdin_bytes=b"", canary=canary)
                leaked33 |= lk_old
                if rc_old != 2 or len(p_seen) != before_old or _decode_unique(o_old)["error"]["wrote"] != "none":
                    f33.append((f"v3-old-ping-accepted-{aud}", rc_old, len(p_seen) - before_old))
                cov3 = evaluate_due_path_coverage(due_v3, caps3["methods"], steps3, audience=aud, noun_catalog_count=caps3.get("noun_catalog_count"))
                coverage_by_version_audience[f"fos.probe@3/{aud}"] = cov3
                if not cov3["ok"]:
                    f33.append((f"v3-cov-{aud}", cov3["first_divergence"]))
    except Exception as exc:
        f33.append(str(exc))
    record(
        "fos-qrl56-dynamic-interface-version-and-method-mutation",
        not f33 and not leaked33,
        str(f33),
        int((time.monotonic() - t33) * 1000),
        leaked33,
        "nervec fos --nerve <probe_v3.nerve> probe inspect-v3 --scope zone-a --socket <sock> --format json",
        surface="cli+dynamic-nerve+receiver",
        expected_info={"versions": ["fos.probe@2", "fos.probe@3"], "old_method_rejected": True},
        observed_info={"failures": len(f33)},
    )

    # 34. `fos-qrl56`: All constant-noun-count seeded coverage defects + denominator/receiver controls
    #     + live CLI duplicate-path & unbound-method rejection!
    t34 = time.monotonic()
    f34: list[Any] = []
    leaked34 = False
    try:
        ok_mat, mat_checks = run_qrl56_seeded_defect_matrix()
        if not ok_mat:
            f34.append(("seeded-matrix", [c for c in mat_checks if c["status"] != "passed"]))
        # Live binary control: duplicate command path across two services in dynamic `.nerve` MUST fail closed (exit 2)
        dup_nerve = scratch / "dup_path.nerve"
        dup_nerve.write_text(
            "interface fos.dup@1;\nrecord R { ok: bool, }\n"
            "service Alpha { method check() -> R { effect R0; tier core; } }\n"
            "service alpha { method check() -> R { effect R0; tier core; } }\n",
            encoding="utf-8",
        )
        rc_dup, o_dup, err_dup, _, lk_dup = run_bin(bin_path, ["fos", "--nerve", str(dup_nerve), "capabilities", "--format", "json"], stdin_bytes=b"", canary=canary)
        leaked34 |= lk_dup
        if rc_dup != 2 or o_dup or not err_dup:
            f34.append(("live-dup-path-accepted", rc_dup, o_dup, err_dup))
        # Redaction audit across coverage_by_version_audience + walk_log
        cov_payload = {"coverage": coverage_by_version_audience, "walk": walk_log}
        cov_blob = json.dumps(cov_payload, sort_keys=True)
        sec_cov = (canary, s28_secret, s28_mac, s28_rev_mac, s28_k_acq, s28_k_rev1, s28_k_rev2, s28_atok, s28_canary, child_canary)
        if _contains_secret(cov_blob, *sec_cov) or _walk_contains_secret(cov_payload, tuple(s for s in sec_cov if s)):
            leaked34 = True
            f34.append("secret-leaked-in-coverage-report")
    except Exception as exc:
        f34.append(str(exc))
    record(
        "fos-qrl56-seeded-coverage-defects-and-denominator-controls",
        not f34 and not leaked34,
        str(f34),
        int((time.monotonic() - t34) * 1000),
        leaked34,
        "python3 -IB scripts/test_agt03_e2e.py --unit",
        surface="evaluator+cli",
        expected_info={"seeded_defects_caught": 7, "live_duplicate_rejected": True},
        observed_info={"failures": len(f34)},
    )

    shutil.rmtree(sockets, ignore_errors=True)
    shutil.rmtree(scratch, ignore_errors=True)

    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e.get("status") == "passed" and e["first_divergence"] is None and not e["leaked_canary"])
    unrun_cases = sorted(e["case"] for e in events if e.get("status") == "did-not-run")
    failed = sum(1 for e in events if e.get("status") == "failed")
    missing = sorted(set(FROZEN_CASES) - set(seen))
    unexpected = sorted(set(seen) - set(FROZEN_CASES))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = failed == 0 and not unrun_cases and not missing and not unexpected and not duplicates and passed == len(FROZEN_CASES)
    overall_status = "passed" if ok_all else ("did-not-run" if (failed == 0 and not unexpected and not duplicates and (unrun_cases or missing)) else "failed")

    summary = {
        "run": run_id,
        "tree": args.tree,
        "runner_sha256": runner_sha256,
        "producer_sha256": runner_sha256,
        "binary_sha256": binary_sha256,
        "interface_digests": interface_digests,
        "coverage_by_version_audience": coverage_by_version_audience,
        "embedding": "Simulated+Hosted",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": len(unrun_cases) + len(missing),
        "unrun": unrun_cases,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": overall_status,
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if overall_status == "passed" else (2 if overall_status == "did-not-run" else 1)


if __name__ == "__main__":
    sys.exit(main())
