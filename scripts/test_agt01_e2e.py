#!/usr/bin/env python3
"""AGT.01 G0 integrated end-to-end verification harness (`fos-a6k`).

Joins `fos-gad` (parser + effect-class rejection), `fos-ixi` (8-artifact codegen
+ 3-surface wire type rejection), `fos-jdt` (hosted Unix-domain socket sample
across IPC, MCP, CLI), and `fos-mqo` (DEC-87 evolution checker + independent
FOS-INV-57 binding validator) against the compiled `nervec` binary.

Prerequisites:
  Build `nervec` remotely via RCH or pass `--bin PATH`:
    RCH_REQUIRE_REMOTE=1 rch exec -- cargo build -j 1 --locked --offline \
      --manifest-path crates/tools/nervec/Cargo.toml

Invocation:
  python3 -IB scripts/test_agt01_e2e.py --bin crates/tools/nervec/target/debug/nervec
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LEASE_NERVE = ROOT / "nerve" / "lease.nerve"
REPLAY_CMD = "python3 -IB scripts/test_agt01_e2e.py --bin crates/tools/nervec/target/debug/nervec"
EMBEDDING = "Hosted+Contract"

FROZEN_CASES: tuple[str, ...] = (
    "clean-lease-parse",
    "fos-gad-missing-effect-class",
    "fos-gad-opaque-channel-rejected",
    "fos-gad-unsafe-open-enum-fallback-rejected",
    "fos-ixi-generate-eight-artifacts-a",
    "fos-ixi-generate-eight-artifacts-deterministic",
    "fos-ixi-v1-wire-accept-ipc",
    "fos-ixi-v1-wire-accept-mcp",
    "fos-ixi-v1-wire-accept-cli",
    "fos-ixi-generate-mutated-arg-type",
    "fos-ixi-mutated-wire-reject-ipc",
    "fos-ixi-mutated-wire-reject-mcp",
    "fos-ixi-mutated-wire-reject-cli",
    "fos-jdt-hosted-sample-three-surfaces",
    "fos-mqo-evolution-breaking-rejected",
    "fos-mqo-evolution-compatible-accepted",
    "fos-mqo-freeze-as-durable-rejected",
    "fos-mqo-cancelled-authority-reuse-rejected",
    "fos-mqo-collapsed-syncpending-ready-rejected",
    "fos-mqo-bare-u64-precision-loss-rejected",
    "fos-mqo-duplicate-json-key-rejected",
    "fos-mqo-clean-binding-trace-accepted",
    "clean-fixture-repeat-hosted-sample",
)

SURFACE_SCOPES: dict[str, str] = {
    "clean-lease-parse": "parser",
    "fos-gad-missing-effect-class": "parser",
    "fos-gad-opaque-channel-rejected": "parser",
    "fos-gad-unsafe-open-enum-fallback-rejected": "parser",
    "fos-ixi-generate-eight-artifacts-a": "codegen",
    "fos-ixi-generate-eight-artifacts-deterministic": "codegen",
    "fos-ixi-v1-wire-accept-ipc": "ipc",
    "fos-ixi-v1-wire-accept-mcp": "mcp",
    "fos-ixi-v1-wire-accept-cli": "cli",
    "fos-ixi-generate-mutated-arg-type": "codegen",
    "fos-ixi-mutated-wire-reject-ipc": "ipc",
    "fos-ixi-mutated-wire-reject-mcp": "mcp",
    "fos-ixi-mutated-wire-reject-cli": "cli",
    "fos-jdt-hosted-sample-three-surfaces": "hosted",
    "fos-mqo-evolution-breaking-rejected": "evolution",
    "fos-mqo-evolution-compatible-accepted": "evolution",
    "fos-mqo-freeze-as-durable-rejected": "binding",
    "fos-mqo-cancelled-authority-reuse-rejected": "binding",
    "fos-mqo-collapsed-syncpending-ready-rejected": "binding",
    "fos-mqo-bare-u64-precision-loss-rejected": "binding",
    "fos-mqo-duplicate-json-key-rejected": "binding",
    "fos-mqo-clean-binding-trace-accepted": "binding",
    "clean-fixture-repeat-hosted-sample": "hosted",
}


def build_case_fixtures(lease_text: str) -> dict[str, bytes]:
    """Deterministic fixture bytes for every frozen AGT.01 case."""
    no_eff = lease_text.replace("    effect R2;\n", "", 1)
    opaque_txt = "interface fos.bad@1;\nservice Bad { method send(raw: Opaque) -> Text { effect R1; } }\n"
    bad_enum_txt = (
        "interface fos.badenum@1;\n"
        "open enum State { Ready, Pending, unknown_fallback Ready; }\n"
        "service S { method status() -> State { effect R0; } }\n"
    )
    old_payload = json.dumps(
        {
            "expected_token": str((1 << 53) + 1),
            "lease": "lease-0001",
            "reason": "fence",
        }
    )
    mut_lease = lease_text.replace("expected_token: u64", "expected_token: Duration", 1)
    compat_txt = lease_text.replace(
        "  /// Show one lease visible to the caller.",
        "  method ping() -> bool { effect R0; tier core; }\n  /// Show one lease visible to the caller.",
        1,
    )
    freeze_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "buffer_freeze",
                    "frozen": True,
                    "publication_certified": False,
                    "reported_outcome": "Durable",
                }
            ],
        }
    )
    reuse_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "cancel_activation",
                    "activation_id": "act-99",
                    "after_fence": True,
                    "mount_funds_pending_sync": True,
                },
                {
                    "kind": "use_authority",
                    "activation_id": "act-99",
                    "binding_allowed": True,
                },
            ],
        }
    )
    collapsed_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "revoke_receipt",
                    "lease_id": "lease-0001",
                    "previous_fence": "9007199254740993",
                    "advanced_fence": "9007199254740994",
                    "server_handoff": "SyncPending",
                    "adapter_handoff": "Ready",
                    "idempotency_key": "k-dec87",
                }
            ],
        }
    )
    bare_u64_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "revoke_receipt",
                    "lease_id": "lease-0001",
                    "previous_fence": 42,
                    "advanced_fence": "43",
                    "server_handoff": "SyncPending",
                    "adapter_handoff": "SyncPending",
                }
            ],
        }
    )
    dup_json = '{"interface":"fos.lease@1","events":[],"events":[]}'
    clean_trace_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "buffer_freeze",
                    "frozen": True,
                    "publication_certified": False,
                    "reported_outcome": "Pending",
                },
                {
                    "kind": "revoke_receipt",
                    "lease_id": "lease-0001",
                    "previous_fence": "9007199254740993",
                    "advanced_fence": "9007199254740994",
                    "server_handoff": "SyncPending",
                    "adapter_handoff": "SyncPending",
                    "idempotency_key": "k-clean",
                },
                {
                    "kind": "cancel_activation",
                    "activation_id": "act-99",
                    "after_fence": True,
                    "mount_funds_pending_sync": True,
                },
                {
                    "kind": "use_authority",
                    "activation_id": "act-99",
                    "binding_allowed": False,
                },
            ],
        }
    )
    return {
        "clean-lease-parse": lease_text.encode("utf-8"),
        "fos-gad-missing-effect-class": no_eff.encode("utf-8"),
        "fos-gad-opaque-channel-rejected": opaque_txt.encode("utf-8"),
        "fos-gad-unsafe-open-enum-fallback-rejected": bad_enum_txt.encode("utf-8"),
        "fos-ixi-generate-eight-artifacts-a": lease_text.encode("utf-8"),
        "fos-ixi-generate-eight-artifacts-deterministic": lease_text.encode("utf-8"),
        "fos-ixi-v1-wire-accept-ipc": old_payload.encode("utf-8"),
        "fos-ixi-v1-wire-accept-mcp": old_payload.encode("utf-8"),
        "fos-ixi-v1-wire-accept-cli": old_payload.encode("utf-8"),
        "fos-ixi-generate-mutated-arg-type": mut_lease.encode("utf-8"),
        "fos-ixi-mutated-wire-reject-ipc": old_payload.encode("utf-8"),
        "fos-ixi-mutated-wire-reject-mcp": old_payload.encode("utf-8"),
        "fos-ixi-mutated-wire-reject-cli": old_payload.encode("utf-8"),
        "fos-jdt-hosted-sample-three-surfaces": b"hosted-sample-1",
        "fos-mqo-evolution-breaking-rejected": mut_lease.encode("utf-8"),
        "fos-mqo-evolution-compatible-accepted": compat_txt.encode("utf-8"),
        "fos-mqo-freeze-as-durable-rejected": freeze_txt.encode("utf-8"),
        "fos-mqo-cancelled-authority-reuse-rejected": reuse_txt.encode("utf-8"),
        "fos-mqo-collapsed-syncpending-ready-rejected": collapsed_txt.encode("utf-8"),
        "fos-mqo-bare-u64-precision-loss-rejected": bare_u64_txt.encode("utf-8"),
        "fos-mqo-duplicate-json-key-rejected": dup_json.encode("utf-8"),
        "fos-mqo-clean-binding-trace-accepted": clean_trace_txt.encode("utf-8"),
        "clean-fixture-repeat-hosted-sample": b"hosted-sample-repeat",
    }


def fixture_digests(lease_path: Path = LEASE_NERVE) -> dict[str, str]:
    """Materialize deterministic 64-hex fixture digests before launch and on offline verify."""
    fixtures = build_case_fixtures(lease_path.read_text(encoding="utf-8"))
    return {case: sha256_bytes(fixtures[case]) for case in FROZEN_CASES}


def reconcile_events(
    events: list[dict[str, Any]], expected_cases: tuple[str, ...] = FROZEN_CASES
) -> tuple[int, dict[str, Any]]:
    """Reconcile terminal E2E events against the frozen AGT.01 case list."""
    expected_set = set(expected_cases)
    seen: set[str] = set()
    passed: list[str] = []
    failed: list[str] = []
    duplicates: list[str] = []
    foreign: list[str] = []
    for ev in events:
        cid = str(ev.get("case", ""))
        if cid not in expected_set:
            foreign.append(cid)
            continue
        if cid in seen:
            duplicates.append(cid)
            continue
        seen.add(cid)
        if ev.get("first_divergence") is not None or ev.get("leaked_canary") or ev.get("matched") is False:
            failed.append(f"{cid}: {ev.get('first_divergence') or 'canary leaked'}")
        else:
            passed.append(cid)
    missing = [cid for cid in expected_cases if cid not in seen]
    if failed or duplicates or foreign:
        status = "failed"
        rc = 1
    elif missing or not expected_cases:
        status = "did-not-run"
        rc = 2
    else:
        status = "passed"
        rc = 0
    return rc, {
        "status": status,
        "cases_expected": len(expected_cases),
        "cases_total": len(events),
        "cases_passed": len(passed),
        "cases_failed": len(failed) + len(duplicates) + len(foreign),
        "cases_unrun": len(missing),
        "missing": missing,
        "duplicates": duplicates,
        "foreign": foreign,
        "failures": failed,
    }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def current_git_head() -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def make_scratch_dir() -> Path:
    base = Path(os.environ.get("BIG_SCRATCH") or tempfile.gettempdir()).absolute()
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="agt01-", dir=base))


def run_nervec(
    bin_path: Path, args: list[str], canary: str, scratch: Path
) -> tuple[int, str, str, dict[str, Any] | None, bool]:
    env = os.environ.copy()
    env["FOS_AGT01_CANARY_TOKEN"] = canary
    # Keep the Unix socket names relative to this run's private directory. Both
    # BIG_SCRATCH and TMPDIR can already exceed sun_path on a build worker.
    try:
        proc = subprocess.run(
            [str(bin_path.absolute()), *args],
            cwd=scratch,
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = bool(canary) and (canary in out or canary in err)
        if leaked:
            return -1, "", "timed out after 30s (canary redacted)", None, True
        return -1, "", "timed out after 30s", None, False
    except OSError as exc:
        return -1, "", f"os error: {exc}", None, False

    leaked = bool(canary) and (canary in proc.stdout or canary in proc.stderr)
    if leaked:
        return proc.returncode, "", "", None, True
    parsed: dict[str, Any] | None = None
    try:
        parsed = _decode_unique(proc.stdout)
    except ValueError:
        parsed = None
    return proc.returncode, proc.stdout, proc.stderr, parsed, False


def run_suite(bin_path: Path, events_path: Path | None, emit_rows: bool = False) -> int:
    if not bin_path.is_file() or not LEASE_NERVE.is_file():
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "reason": f"Missing nervec binary ({bin_path}) or nerve/lease.nerve",
                },
                indent=2,
            )
        )
        return 2

    gate_run = os.environ.get("FOS_AGT01_RUN")
    run_id = gate_run or f"agt01-{uuid.uuid4().hex[:8]}"
    attempt = f"fos-agt01-e2e-{uuid.uuid4().hex[:8]}"
    tree = os.environ.get("RCH_BUILD_SOURCE") or current_git_head()
    initial_sha = sha256_bytes(LEASE_NERVE.read_bytes())
    lease_text = LEASE_NERVE.read_text(encoding="utf-8")
    scratch = make_scratch_dir()
    canary = sha256_bytes(run_id.encode("utf-8")) if gate_run else f"CANARY_AGT01_{uuid.uuid4().hex[:10]}"
    show_rows = emit_rows or bool(gate_run)
    events: list[dict[str, Any]] = []
    failures: list[str] = []

    def exec_case(
        step: int,
        case_id: str,
        args: list[str],
        fixture_bytes: bytes,
        expected_exit: int,
        validator: Any,
    ) -> dict[str, Any] | None:
        t0 = time.monotonic()
        rc, stdout, stderr, payload, leaked = run_nervec(bin_path, args, canary, scratch)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif rc != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {rc} (stdout={stdout[:200]!r} stderr={stderr[:200]!r})"
        elif payload is None:
            divergence = f"non-JSON or duplicate-key stdout: {stdout[:200]!r}"
        else:
            divergence = validator(payload)

        fixture_digest = sha256_bytes(fixture_bytes)
        surfaces = None
        if case_id in ("fos-jdt-hosted-sample-three-surfaces", "clean-fixture-repeat-hosted-sample"):
            if isinstance(payload, dict) and isinstance(payload.get("report"), dict):
                raw_denoms = payload["report"].get("surface_denominators")
                if isinstance(raw_denoms, dict):
                    surfaces = raw_denoms

        ev = {
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "surface_scope": SURFACE_SCOPES[case_id],
            "surfaces": surfaces,
            "embedding": EMBEDDING,
            "target": "nervec",
            "tree": tree,
            "fixture": fixture_digest,
            "expected": expected_exit,
            "observed": rc,
            "matched": divergence is None and not leaked,
            "first_divergence": None if divergence is None else "mismatch",
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": REPLAY_CMD,
        }
        events.append(ev)
        if show_rows:
            print("row=agt01 " + json.dumps(ev, sort_keys=True), flush=True)
        if divergence is not None or leaked:
            failures.append(f"{case_id}: {divergence or 'canary leaked'}")
        return payload

    # 1. Clean parse of nerve/lease.nerve
    exec_case(
        1,
        "clean-lease-parse",
        ["parse", str(LEASE_NERVE)],
        lease_text.encode("utf-8"),
        0,
        lambda p: (
            None
            if (p.get("interface") == "fos.lease@1" and p.get("methods") == 4)
            else f"unexpected parse summary: {p}"
        ),
    )

    # 2. fos-gad: omit effect class from revoke -> MissingEffectClass naming revoke
    no_eff = lease_text.replace("    effect R2;\n", "", 1)
    no_eff_path = scratch / "no_effect.nerve"
    no_eff_path.write_text(no_eff, encoding="utf-8")
    exec_case(
        2,
        "fos-gad-missing-effect-class",
        ["parse", str(no_eff_path)],
        no_eff.encode("utf-8"),
        1,
        lambda p: (
            None
            if any(
                d.get("code") == "MissingEffectClass" and d.get("method") == "revoke"
                for d in p.get("diagnostics", [])
            )
            else f"missing MissingEffectClass for revoke: {p}"
        ),
    )

    # 3. fos-gad: opaque channel rejected
    opaque_txt = "interface fos.bad@1;\nservice Bad { method send(raw: Opaque) -> Text { effect R1; } }\n"
    opaque_path = scratch / "opaque.nerve"
    opaque_path.write_text(opaque_txt, encoding="utf-8")
    exec_case(
        3,
        "fos-gad-opaque-channel-rejected",
        ["parse", str(opaque_path)],
        opaque_txt.encode("utf-8"),
        1,
        lambda p: (
            None
            if any(d.get("code") == "OpaqueChannelForbidden" for d in p.get("diagnostics", []))
            else f"expected OpaqueChannelForbidden: {p}"
        ),
    )

    # 4. fos-gad: unsafe open enum unknown_fallback rejected
    bad_enum_txt = (
        "interface fos.badenum@1;\n"
        "open enum State { Ready, Pending, unknown_fallback Ready; }\n"
        "service S { method status() -> State { effect R0; } }\n"
    )
    bad_enum_path = scratch / "bad_enum.nerve"
    bad_enum_path.write_text(bad_enum_txt, encoding="utf-8")
    exec_case(
        4,
        "fos-gad-unsafe-open-enum-fallback-rejected",
        ["parse", str(bad_enum_path)],
        bad_enum_txt.encode("utf-8"),
        1,
        lambda p: (
            None
            if any(d.get("code") == "UnsafeUnknownFallback" for d in p.get("diagnostics", []))
            else f"expected UnsafeUnknownFallback: {p}"
        ),
    )

    # 5. fos-ixi: generate all 8 deterministic artifacts twice and verify identical manifest hash
    gen1 = scratch / "gen1"
    gen2 = scratch / "gen2"
    p5a = exec_case(
        5,
        "fos-ixi-generate-eight-artifacts-a",
        ["generate", str(LEASE_NERVE), "--out", str(gen1)],
        lease_text.encode("utf-8"),
        0,
        lambda p: (
            None if p.get("artifact_count") == 8 else f"expected 8 artifacts: {p}"
        ),
    )
    exec_case(
        6,
        "fos-ixi-generate-eight-artifacts-deterministic",
        ["generate", str(LEASE_NERVE), "--out", str(gen2)],
        lease_text.encode("utf-8"),
        0,
        lambda p: (
            None
            if (
                p.get("artifact_count") == 8
                and p5a is not None
                and p.get("manifest_sha256") == p5a.get("manifest_sha256")
            )
            else f"non-deterministic manifest hash: {p} vs {p5a}"
        ),
    )

    # 7-9. fos-ixi: old wire payload accepted on v1 across all 3 surfaces, then rejected after type change
    wide_fence_u64 = str((1 << 53) + 1)
    old_payload = json.dumps(
        {
            "expected_token": wide_fence_u64,
            "lease": "lease-0001",
            "reason": "fence",
        }
    )
    old_payload_path = scratch / "old_wire.json"
    old_payload_path.write_text(old_payload, encoding="utf-8")

    step_no = 7
    for surface in ("ipc", "mcp", "cli"):
        exec_case(
            step_no,
            f"fos-ixi-v1-wire-accept-{surface}",
            ["verify-wire", str(gen1), surface, "revoke", str(old_payload_path)],
            old_payload.encode("utf-8"),
            0,
            lambda p: None if p.get("status") == "passed" else f"expected pass: {p}",
        )
        step_no += 1

    mut_lease = lease_text.replace("expected_token: u64", "expected_token: Duration", 1)
    mut_lease_path = scratch / "lease_mutated.nerve"
    mut_lease_path.write_text(mut_lease, encoding="utf-8")
    gen_mut = scratch / "gen_mut"
    exec_case(
        step_no,
        "fos-ixi-generate-mutated-arg-type",
        ["generate", str(mut_lease_path), "--out", str(gen_mut)],
        mut_lease.encode("utf-8"),
        0,
        lambda p: None if p.get("artifact_count") == 8 else f"mutated codegen failed: {p}",
    )
    step_no += 1

    for surface in ("ipc", "mcp", "cli"):
        exec_case(
            step_no,
            f"fos-ixi-mutated-wire-reject-{surface}",
            ["verify-wire", str(gen_mut), surface, "revoke", str(old_payload_path)],
            old_payload.encode("utf-8"),
            1,
            lambda p: (
                None
                if (
                    p.get("code") == "WIRE_TYPE_REJECTED"
                    and "expected_token" in str(p.get("message", ""))
                )
                else f"expected WIRE_TYPE_REJECTED for expected_token: {p}"
            ),
        )
        step_no += 1

    # 14. fos-jdt: hosted sample over real Unix-domain socket across IPC, MCP, CLI
    exec_case(
        step_no,
        "fos-jdt-hosted-sample-three-surfaces",
        ["hosted-sample", "--socket", "lease1.sock"],
        b"hosted-sample-1",
        0,
        lambda p: (
            None
            if (
                p.get("report", {}).get("embedding") == "Hosted"
                and p.get("report", {}).get("old_token_fenced") is True
                and p.get("report", {}).get("sync_pending_blocked_successor") is True
                and p.get("report", {}).get("failed_sync_blocked_successor") is True
                and p.get("report", {}).get("reacquire_ok") is True
                and p.get("report", {}).get("narrower_grant_withheld") is True
                and p.get("report", {}).get("unknown_preserved_across_reconnect") is True
                and p.get("report", {}).get("revoke_receipt", {}).get("handoff") == "SyncPending"
            )
            else f"unexpected hosted sample report: {p}"
        ),
    )
    step_no += 1

    # 15. fos-mqo: evolution check rejects breaking arg type change
    exec_case(
        step_no,
        "fos-mqo-evolution-breaking-rejected",
        ["check", "--against", str(LEASE_NERVE), str(mut_lease_path)],
        mut_lease.encode("utf-8"),
        1,
        lambda p: (
            None
            if any(b.get("code") == "ChangedParamType" for b in p.get("breaking_changes", []))
            else f"expected ChangedParamType: {p}"
        ),
    )
    step_no += 1

    # 16. fos-mqo: evolution check accepts backward-compatible new R0 method
    compat_txt = lease_text.replace(
        "  /// Show one lease visible to the caller.",
        "  method ping() -> bool { effect R0; tier core; }\n  /// Show one lease visible to the caller.",
        1,
    )
    compat_path = scratch / "lease_compat.nerve"
    compat_path.write_text(compat_txt, encoding="utf-8")
    exec_case(
        step_no,
        "fos-mqo-evolution-compatible-accepted",
        ["check", "--against", str(LEASE_NERVE), str(compat_path)],
        compat_txt.encode("utf-8"),
        0,
        lambda p: None if p.get("status") == "passed" else f"expected pass: {p}",
    )
    step_no += 1

    # 17. fos-mqo: freeze-as-durable rejected independently (FOS-INV-57)
    freeze_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "buffer_freeze",
                    "frozen": True,
                    "publication_certified": False,
                    "reported_outcome": "Durable",
                }
            ],
        }
    )
    freeze_path = scratch / "trace_freeze.json"
    freeze_path.write_text(freeze_txt, encoding="utf-8")
    exec_case(
        step_no,
        "fos-mqo-freeze-as-durable-rejected",
        ["validate-binding", str(freeze_path)],
        freeze_txt.encode("utf-8"),
        1,
        lambda p: (
            None
            if any(v.get("code") == "FalseDurabilityClaim" for v in p.get("violations", []))
            else f"expected FalseDurabilityClaim: {p}"
        ),
    )
    step_no += 1

    # 18. fos-mqo: cancelled-authority reuse rejected independently (FOS-INV-57)
    reuse_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "cancel_activation",
                    "activation_id": "act-99",
                    "after_fence": True,
                    "mount_funds_pending_sync": True,
                },
                {
                    "kind": "use_authority",
                    "activation_id": "act-99",
                    "binding_allowed": True,
                },
            ],
        }
    )
    reuse_path = scratch / "trace_reuse.json"
    reuse_path.write_text(reuse_txt, encoding="utf-8")
    exec_case(
        step_no,
        "fos-mqo-cancelled-authority-reuse-rejected",
        ["validate-binding", str(reuse_path)],
        reuse_txt.encode("utf-8"),
        1,
        lambda p: (
            None
            if any(v.get("code") == "CancelledAuthorityReuse" for v in p.get("violations", []))
            else f"expected CancelledAuthorityReuse: {p}"
        ),
    )
    step_no += 1

    # 19. fos-mqo: collapsed SyncPending -> Ready rejected (DEC-87 binding test)
    collapsed_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "revoke_receipt",
                    "lease_id": "lease-0001",
                    "previous_fence": "9007199254740993",
                    "advanced_fence": "9007199254740994",
                    "server_handoff": "SyncPending",
                    "adapter_handoff": "Ready",
                    "idempotency_key": "k-dec87",
                }
            ],
        }
    )
    collapsed_path = scratch / "trace_collapsed.json"
    collapsed_path.write_text(collapsed_txt, encoding="utf-8")
    exec_case(
        step_no,
        "fos-mqo-collapsed-syncpending-ready-rejected",
        ["validate-binding", str(collapsed_path)],
        collapsed_txt.encode("utf-8"),
        1,
        lambda p: (
            None
            if any(v.get("code") == "CollapsedHandoffState" for v in p.get("violations", []))
            else f"expected CollapsedHandoffState: {p}"
        ),
    )
    step_no += 1

    # 20. fos-mqo: bare numeric u64 precision-loss rejected (Appendix D)
    bare_u64_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "revoke_receipt",
                    "lease_id": "lease-0001",
                    "previous_fence": 42,
                    "advanced_fence": "43",
                    "server_handoff": "SyncPending",
                    "adapter_handoff": "SyncPending",
                }
            ],
        }
    )
    bare_u64_path = scratch / "trace_bare_u64.json"
    bare_u64_path.write_text(bare_u64_txt, encoding="utf-8")
    exec_case(
        step_no,
        "fos-mqo-bare-u64-precision-loss-rejected",
        ["validate-binding", str(bare_u64_path)],
        bare_u64_txt.encode("utf-8"),
        1,
        lambda p: (
            None
            if any(v.get("code") == "WideIntPrecisionLoss" for v in p.get("violations", []))
            else f"expected WideIntPrecisionLoss: {p}"
        ),
    )
    step_no += 1

    # 21. fos-mqo: duplicate JSON key rejected before decode (Appendix D)
    dup_json = '{"interface":"fos.lease@1","events":[],"events":[]}'
    dup_path = scratch / "trace_dup.json"
    dup_path.write_text(dup_json, encoding="utf-8")
    exec_case(
        step_no,
        "fos-mqo-duplicate-json-key-rejected",
        ["validate-binding", str(dup_path)],
        dup_json.encode("utf-8"),
        2,
        lambda p: (
            None
            if "DuplicateKey" in str(p.get("message", ""))
            else f"expected DuplicateKey error: {p}"
        ),
    )
    step_no += 1

    # 22. fos-mqo: clean positive binding trace passes
    clean_trace_txt = json.dumps(
        {
            "interface": "fos.lease@1",
            "events": [
                {
                    "kind": "buffer_freeze",
                    "frozen": True,
                    "publication_certified": False,
                    "reported_outcome": "Pending",
                },
                {
                    "kind": "revoke_receipt",
                    "lease_id": "lease-0001",
                    "previous_fence": "9007199254740993",
                    "advanced_fence": "9007199254740994",
                    "server_handoff": "SyncPending",
                    "adapter_handoff": "SyncPending",
                    "idempotency_key": "k-clean",
                },
                {
                    "kind": "cancel_activation",
                    "activation_id": "act-99",
                    "after_fence": True,
                    "mount_funds_pending_sync": True,
                },
                {
                    "kind": "use_authority",
                    "activation_id": "act-99",
                    "binding_allowed": False,
                },
            ],
        }
    )
    clean_trace_path = scratch / "trace_clean.json"
    clean_trace_path.write_text(clean_trace_txt, encoding="utf-8")
    exec_case(
        step_no,
        "fos-mqo-clean-binding-trace-accepted",
        ["validate-binding", str(clean_trace_path)],
        clean_trace_txt.encode("utf-8"),
        0,
        lambda p: (
            None
            if (p.get("status") == "passed" and p.get("violations") == [])
            else f"expected clean trace pass: {p}"
        ),
    )
    step_no += 1

    # 23. Clean-fixture repeat on fresh socket + source immutability check
    final_sha = sha256_bytes(LEASE_NERVE.read_bytes())
    exec_case(
        step_no,
        "clean-fixture-repeat-hosted-sample",
        ["hosted-sample", "--socket", "lease2.sock"],
        b"hosted-sample-repeat",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and final_sha == initial_sha
                and p.get("report", {}).get("embedding") == "Hosted"
            )
            else f"repeat mismatch or source changed: {p}"
        ),
    )

    out_events = events_path or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    rc_rec, reconciled = reconcile_events(events, FROZEN_CASES)
    if show_rows:
        row_summary = {
            "run": run_id,
            "attempt": attempt,
            "tree": tree,
            "embedding": EMBEDDING,
            "expected": reconciled["cases_expected"],
            "passed": reconciled["cases_passed"],
            "failed": reconciled["failures"],
            "unrun": reconciled["missing"],
            "duplicates": reconciled["duplicates"],
            "foreign": reconciled["foreign"],
            "events": "events.jsonl",
            "replay_cmd": REPLAY_CMD,
            "source_sha256_unchanged": final_sha == initial_sha,
        }
        print("row=agt01-summary " + json.dumps(row_summary, sort_keys=True), flush=True)
    summary = {
        "run": run_id,
        "tree": tree,
        "status": reconciled["status"],
        "cases_expected": reconciled["cases_expected"],
        "cases_total": reconciled["cases_total"],
        "cases_passed": reconciled["cases_passed"],
        "cases_failed": reconciled["cases_failed"],
        "cases_unrun": reconciled["cases_unrun"],
        "missing": reconciled["missing"],
        "duplicates": reconciled["duplicates"],
        "foreign": reconciled["foreign"],
        "source_sha256_unchanged": final_sha == initial_sha,
        "events_path": str(out_events),
        "failures": failures,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc_rec


class Agt01ReconciliationUnitTests(unittest.TestCase):
    def _clean_events(self) -> list[dict[str, Any]]:
        return [
            {"case": cid, "first_divergence": None, "leaked_canary": False}
            for cid in FROZEN_CASES
        ]

    def test_complete_inventory_passes(self) -> None:
        rc, rec = reconcile_events(self._clean_events(), FROZEN_CASES)
        self.assertEqual(rc, 0)
        self.assertEqual(rec["cases_passed"], len(FROZEN_CASES))
        self.assertEqual(rec["cases_unrun"], 0)

    def test_omitting_only_mcp_reports_did_not_run(self) -> None:
        no_mcp = [
            ev for ev in self._clean_events() if SURFACE_SCOPES[ev["case"]] != "mcp"
        ]
        rc, rec = reconcile_events(no_mcp, FROZEN_CASES)
        self.assertEqual(rc, 2)
        self.assertEqual(rec["status"], "did-not-run")
        self.assertEqual(rec["cases_unrun"], 2)
        self.assertEqual(
            rec["missing"],
            ["fos-ixi-v1-wire-accept-mcp", "fos-ixi-mutated-wire-reject-mcp"],
        )

    def test_missing_case_reports_did_not_run(self) -> None:
        rc, rec = reconcile_events(self._clean_events()[:-1], FROZEN_CASES)
        self.assertEqual(rc, 2)
        self.assertEqual(rec["status"], "did-not-run")
        self.assertEqual(rec["cases_unrun"], 1)

    def test_duplicate_and_foreign_cases_fail(self) -> None:
        ev = self._clean_events()
        ev.append({"case": FROZEN_CASES[0], "first_divergence": None, "leaked_canary": False})
        rc_dup, rec_dup = reconcile_events(ev, FROZEN_CASES)
        self.assertEqual(rc_dup, 1)
        self.assertEqual(rec_dup["duplicates"], [FROZEN_CASES[0]])

        ev_for = self._clean_events()
        ev_for.append({"case": "foreign-case-id", "first_divergence": None, "leaked_canary": False})
        rc_for, rec_for = reconcile_events(ev_for, FROZEN_CASES)
        self.assertEqual(rc_for, 1)
        self.assertEqual(rec_for["foreign"], ["foreign-case-id"])

    def test_decode_unique_and_matched_false_rejected(self) -> None:
        self.assertEqual(_decode_unique('{"status":"passed"}'), {"status": "passed"})
        for bad in ('{"a":1,"a":2}', "[1,2]", '{"x":NaN}'):
            with self.assertRaises(ValueError):
                _decode_unique(bad)
        ev = self._clean_events()
        ev[0]["matched"] = False
        rc, rec = reconcile_events(ev, FROZEN_CASES)
        self.assertEqual(rc, 1)
        self.assertEqual(rec["cases_failed"], 1)

    def test_run_nervec_redacts_canary_and_handles_oserror(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            tmp = Path(td)
            leak_bin = tmp / "leak.py"
            leak_bin.write_text(
                f"#!{sys.executable}\nimport json, os\nprint(json.dumps({{'leak': os.environ['FOS_AGT01_CANARY_TOKEN']}}))\n",
                encoding="utf-8",
            )
            leak_bin.chmod(leak_bin.stat().st_mode | stat.S_IXUSR)
            rc, out, err, parsed, leaked = run_nervec(leak_bin, [], "SECRET_CANARY_AGT01", tmp)
            self.assertEqual(rc, 0)
            self.assertTrue(leaked)
            self.assertEqual(out, "")
            self.assertEqual(err, "")
            self.assertIsNone(parsed)

            no_exec = tmp / "no_exec"
            no_exec.write_text("x", encoding="utf-8")
            no_exec.chmod(0o600)
            rc, out, err, parsed, leaked = run_nervec(no_exec, [], "SECRET_CANARY_AGT01", tmp)
            self.assertEqual(rc, -1)
            self.assertFalse(leaked)
            self.assertIn("os error:", err)
            self.assertIsNone(parsed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AGT.01 G0 integrated E2E harness (fos-a6k).")
    parser.add_argument(
        "--bin",
        type=Path,
        default=ROOT / "crates" / "tools" / "nervec" / "target" / "debug" / "nervec",
        help="Path to compiled nervec binary",
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=None,
        help="Optional JSONL events output path",
    )
    parser.add_argument(
        "--emit-rows",
        action="store_true",
        help="Emit bounded row=agt01 and row=agt01-summary lines for landing_gate",
    )
    parser.add_argument(
        "--unit",
        action="store_true",
        help="Run unit tests for the frozen case reconciliation logic",
    )
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Agt01ReconciliationUnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    return run_suite(args.bin, args.events, emit_rows=args.emit_rows)


if __name__ == "__main__":
    sys.exit(main())
