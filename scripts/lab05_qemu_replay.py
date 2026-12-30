#!/usr/bin/env python3
"""LAB.05 / LAB.06 G1 dual-ISA QEMU TCG boot-order capture & minimization drill (`fos-bh532`, `fos-qqqcg`, `fos-dem2b`).

Implements plan §29.2 end-to-end on BOTH `x86_64` and `aarch64` over real file-backed QEMU TCG
`-icount` guests:
  1. Independent producer binding (`bash scripts/check.sh [--staged] --lab05`) validating every clean/fault EFI,
     `fos-lab` verifier binary, and verifier script against an independent build/export receipt
     (tree, arch, attempt, tool, enabled features, and actual on-disk SHA-256) before exact-tree
     credit. Repeated external tags or rehashed manifests are refused. `--standalone-diagnostic`
     permits local inspection with explicitly unverified provenance (`promotion_eligible=false`).
  2. Clean control using the normal `fos-boot.efi` image on both architectures.
  3. Controlled boot-protocol ordering fault capture using the dedicated feature-gated
     `fos-boot --features lab-boot-order` image (never enabled on normal guests; never authorized
     by the public validation key).
  4. Real cold-boot reproduction twice + real QMP mid-boot checkpoint restore (`ckpt_after_loader`)
     strictly before the earliest diverging transition.
  5. Real `ddmin` workload minimization by re-recording each candidate under pinned QEMU TCG,
     requiring independent observer agreement (`check_lab06.py` + `fos-lab verify-qemu-minimization`)
     on the exact earliest diverging transition while rejecting a real same-exit-code decoy.
  6. Immediate streaming persistence (`events.jsonl` flushed + `fsync`'d per event with monotonic
     `metadata_seq` independent of wall-clock order), immutable first-recording-error retention
     even without serial or manifest, scrubbed bounded public rows, graceful dependent `did-not-run`
     accounting on missing manifests, and truncated-tail reconciliation without synthesizing success.
  7. Separate `Simulated` lab regression verification + all 11 real-artifact negative controls.

Strict Doctrine C5 three-state verdict:
  0 = passed (verified exact-tree producer binding + every frozen dual-ISA positive, minimization,
      and negative control passed with nonzero actual replays)
  1 = failed (refused producer binding, failed control, decoy/tamper accepted, or interrupted run)
  2 = did-not-run (missing QEMU, qemu-img, EDK2 firmware, `fos-lab` binary, or UEFI images)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import copy
import fcntl
import hashlib
import hmac
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402

PRODUCER_MANIFEST_SCHEMA = "lab05-producer-manifest-v1"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
RR_HEADER_HEX_RE = re.compile(r"^[0-9a-f]{1,64}$")
SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
KEPT_RUN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")

DEFAULT_CLEAN_EFI = {
    "x86_64": ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi",
    "aarch64": ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi",
}
DEFAULT_FAULT_EFI = {
    "x86_64": ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot-lab-order.efi",
    "aarch64": ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot-lab-order.efi",
}
DEFAULT_FOS_LAB = (
    ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-lab"
    if sys.platform == "darwin"
    else ROOT / "target" / "debug" / "fos-lab"
)

REQUIRED_PRODUCER_ROLES: dict[str, dict[str, Any]] = {
    "x86_64-clean-efi": {
        "arch": "x86_64",
        "kind": "guest_efi",
        "allowed_producer_kinds": ("rch_clean_overlay_receipt", "exported_gate_build"),
        "expected_features": (),
        "forbidden_features": ("lab-boot-order", "lab-stall"),
        "allowed_tool_prefixes": ("cargo ", "rch:cargo "),
    },
    "aarch64-clean-efi": {
        "arch": "aarch64",
        "kind": "guest_efi",
        "allowed_producer_kinds": ("rch_clean_overlay_receipt", "exported_gate_build"),
        "expected_features": (),
        "forbidden_features": ("lab-boot-order", "lab-stall"),
        "allowed_tool_prefixes": ("cargo ", "rch:cargo "),
    },
    "x86_64-fault-efi": {
        "arch": "x86_64",
        "kind": "guest_efi",
        "allowed_producer_kinds": ("rch_clean_overlay_receipt", "exported_gate_build"),
        "expected_features": ("lab-boot-order",),
        "forbidden_features": ("lab-stall",),
        "allowed_tool_prefixes": ("cargo ", "rch:cargo "),
    },
    "aarch64-fault-efi": {
        "arch": "aarch64",
        "kind": "guest_efi",
        "allowed_producer_kinds": ("rch_clean_overlay_receipt", "exported_gate_build"),
        "expected_features": ("lab-boot-order",),
        "forbidden_features": ("lab-stall",),
        "allowed_tool_prefixes": ("cargo ", "rch:cargo "),
    },
    "fos-lab": {
        "arch": "host",
        "kind": "verifier_bin",
        "allowed_producer_kinds": ("rch_clean_overlay_receipt", "exported_gate_build"),
        "expected_features": (),
        "forbidden_features": ("lab-boot-order", "lab-stall"),
        "allowed_tool_prefixes": ("cargo ", "rch:cargo "),
    },
    "script-lab05-qemu-replay": {
        "arch": "host",
        "kind": "verifier_script",
        "allowed_producer_kinds": ("exported_tree_digest",),
        "expected_features": (),
        "forbidden_features": (),
        "allowed_tool_prefixes": ("git-export",),
    },
    "script-check-lab06": {
        "arch": "host",
        "kind": "verifier_script",
        "allowed_producer_kinds": ("exported_tree_digest",),
        "expected_features": (),
        "forbidden_features": (),
        "allowed_tool_prefixes": ("git-export",),
    },
    "script-test-lab05-e2e": {
        "arch": "host",
        "kind": "verifier_script",
        "allowed_producer_kinds": ("exported_tree_digest",),
        "expected_features": (),
        "forbidden_features": (),
        "allowed_tool_prefixes": ("git-export",),
    },
}

UNTRUSTED_PRODUCER_KINDS = frozenset({
    "external_tag",
    "rehashed_manifest",
    "self_reported",
    "env_label",
    "manual_label",
})

WORKLOAD_TO_INPUT: dict[str, tuple[str, str]] = {
    "nop=pad0": ("workload_nop", "pad0"),
    "nop=pad1": ("workload_nop", "pad1"),
    "checkpoint=after_loader": ("workload_checkpoint", "after_loader"),
    "order_fault=ready_before_handoff": ("workload_order_fault", "ready_before_handoff"),
    "decoy_refusal=decoy_same_exit": ("workload_decoy_refusal", "decoy_same_exit"),
}

INITIAL_WORKLOAD: tuple[str, ...] = (
    "nop=pad0",
    "nop=pad1",
    "checkpoint=after_loader",
    "order_fault=ready_before_handoff",
    "decoy_refusal=decoy_same_exit",
)

NEGATIVE_CONTROL_NAMES: tuple[str, ...] = (
    "generated-event-substitution",
    "modified-disk",
    "modified-checkpoint",
    "input-sequence-gap",
    "wrong-architecture",
    "unauthorized-disclosure",
    "unredacted-canary",
    "public-fixture-key-external-exec",
    "stale-guest-binary",
    "changed-oracle-rejects-old-defect",
    "smp-only-replay-gap-preserved",
)


def expected_drill_case_matrix() -> tuple[tuple[str, str], ...]:
    """Independent 1 + 15 + 15 = 31 `(arch, case)` matrix required for complete LAB.05 promotion."""
    rows: list[tuple[str, str]] = [("host-simulated", "old-lab05-simulated-regression")]
    for arch in ("x86_64", "aarch64"):
        rows.append((arch, f"lab05-{arch}-clean-control"))
        rows.append((arch, f"lab05-{arch}-orig-boot-order-capture"))
        rows.append((arch, f"lab05-{arch}-real-same-exit-decoy-rejected"))
        rows.append((arch, f"lab05-{arch}-minimized-executable-and-simulated-regression"))
        for neg in NEGATIVE_CONTROL_NAMES:
            rows.append((arch, f"lab05-{arch}-neg-{neg}"))
    return tuple(rows)


EXPECTED_DRILL_CASES: tuple[tuple[str, str], ...] = expected_drill_case_matrix()

# What the offline reader requires of a row (docs/spec/seam.md, `fos-mtuui`). The drill does not use
# these tables: a drill that forgets or renames something has to disagree with them.
ARCHES = ("x86_64", "aarch64")
SMP_GAP = "physical_smp_concurrency_unmodeled_in_single_vcpu_lab"
NEGATIVE_CONTROL_ANSWERS: dict[str, tuple[int, str | None]] = {
    "generated-event-substitution": (1, "GENERATED_EVENT_SUBSTITUTION"),
    "modified-disk": (1, "PROVENANCE_DIGEST_MISMATCH"),
    "modified-checkpoint": (1, "PROVENANCE_DIGEST_MISMATCH"),
    "input-sequence-gap": (1, "INPUT_SEQUENCE_GAP"),
    "wrong-architecture": (1, "ARCH_MISMATCH"),
    "unauthorized-disclosure": (1, "ACCESS_REFUSED"),
    "unredacted-canary": (1, "UNREDACTED_SECRET"),
    "public-fixture-key-external-exec": (1, "UNAUTHORIZED_EXTERNAL_EXECUTABLE"),
    "stale-guest-binary": (1, "STALE_GUEST_BINARY"),
    "changed-oracle-rejects-old-defect": (1, "ORACLE_VERSION_MISMATCH"),
    "smp-only-replay-gap-preserved": (0, None),
}
CAPTURE_STAGES = ("capture", "cold_replay", "checkpoint_capture", "checkpoint_restore")
CAPTURE_COUNTS = ("checkpoint_icount", "rr_log_bytes", "serial_bytes_observed",
                  "serial_ckpt_bytes_observed", "serial_repeat_bytes_observed", "stages_observed_count")
CAPTURE_DIGESTS = ("firmware_sha256", "guest_binary_sha256", "initial_disk_sha256", "manifest_sha256",
                   "rr_log_sha256", "serial_ckpt_sha256", "serial_cold_repeat_sha256", "serial_cold_sha256",
                   "snapshot_disk_sha256")
# The four captures of a guest that are kept: directory, end of the case name, role of the guest.
KEPT_CAPTURES: dict[str, tuple[str, str]] = {
    "clean_control": ("clean-control", "clean-efi"),
    "orig_fault": ("orig-boot-order-capture", "fault-efi"),
    "real_decoy": ("real-same-exit-decoy-rejected", "fault-efi"),
    "minimized_fault": ("minimized-executable-and-simulated-regression", "fault-efi"),
}


def required_of_case(arch: str, case: str, run: str, tree: str) -> dict[str, Any]:
    """The attempt, expected outcome and observations of one case, and what else its row must hold."""
    if arch == "host-simulated":
        outcome = {"status": "passed", "cases_passed": 13, "cases_failed": 0}
        return {"attempt": "old-regression", "expected": outcome, "observed": {"rc": 0, **outcome}}
    order, clean = f"lab05-order-{arch}", f"lab05-clean-{arch}"
    fault = f"StageOutOfOrder:{arch}:expected_handoff_got_ready"
    twice = {"reproduced_twice": True, "checkpoint_reproduced": True}
    about = {"status": "passed", "arch": arch, "candidate_tree": tree, "replay_gap": None}
    name = case.removeprefix(f"lab05-{arch}-")
    if name == "clean-control":
        expected = {"verify_rc": 0, "guest_verdict": "passed", **twice}
        return {"attempt": clean, "expected": expected, "capture": True,
                "positive": ("checkpoint_icount",),
                "observed": {**expected, "record_status": "passed", "verify_code": None}}
    if name == "orig-boot-order-capture":
        expected = {"guest_verdict": "failed_observed", "violated_transition": fault, **twice}
        return {"attempt": order, "expected": expected, "capture": True,
                "positive": ("checkpoint_icount",),
                "observed": {**about, **expected, "run_id": run, "attempt_id": order, "inputs_count": 6}}
    if name == "real-same-exit-decoy-rejected":
        expected = {"decoy_transition": f"BootStageFailed:{arch}:handoff:decoy_same_exit",
                    "min_check_rc": 1, "min_check_code": "DIVERGENCE_MISMATCH"}
        return {"attempt": order, "expected": expected, "capture": True,
                "observed": {**expected, "decoy_verify_rc": 0}}
    if name == "minimized-executable-and-simulated-regression":
        expected = {"violated_transition": fault, "original_input_count": 6, "minimized_input_count": 2,
                    "simulated_regression_extracted": True, **twice}
        return {"attempt": order, "expected": expected, "capture": True,
                "positive": ("checkpoint_icount", "re_recorded_candidates"), "observed": {**about, **expected}}
    control = name.removeprefix("neg-")
    rc, code = NEGATIVE_CONTROL_ANSWERS[control]
    observed: dict[str, Any] = {"rc": rc, "code": code, "replay_gap": None}
    if control == "smp-only-replay-gap-preserved":
        observed.update(replay_gap=SMP_GAP, simulated_regression_extracted=False)
    return {"attempt": f"{order}-{control}", "expected": {"rc": rc, "code": code}, "observed": observed}


def _json_kind(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return value.__class__.__qualname__


def same_json(left: Any, right: Any) -> bool:
    """Equal in type too, at every depth: 1 is not true."""
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(same_json(v, right[k]) for k, v in left.items())
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(map(same_json, left, right))
    return _json_kind(left) == _json_kind(right) and left == right


def judge_passed_row(row: dict[str, Any], *, strict: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """What a row that says `passed` contradicts, and what it leaves out."""
    arch, case = str(row.get("arch")), str(row.get("case"))
    wrong: list[dict[str, Any]] = []
    absent: list[dict[str, Any]] = []

    def note(where: list[dict[str, Any]], field: str, **more: Any) -> None:
        where.append({"arch": arch, "case": case, "field": field,
                      **{k: _scrub_nested(v) for k, v in more.items()}})

    def want(holder: Any, name: str, value: Any, at: str = "") -> None:
        found = holder.get(name) if isinstance(holder, dict) else None
        if same_json(found, value):
            return
        if found is None or (isinstance(found, (dict, list, str)) and not found):
            note(absent, at + name)
        else:
            note(wrong, at + name, expected=value, observed=found)

    def want_number(holder: Any, name: str, at: str) -> None:
        found = holder.get(name) if isinstance(holder, dict) else None
        if found is None:
            note(absent, at + name)
        elif type(found) is not int or found <= 0:
            note(wrong, at + name, expected="a positive number", observed=found)

    simulated = arch == "host-simulated"
    need = required_of_case(arch, case, str(row.get("run")), str(row.get("tree")))
    want(row, "evidence_class", "Simulated" if simulated else "NativeQemuTcg")
    want(row, "qualifies_hardware_or_unmodeled_smp", False)
    want(row, "attempt", need["attempt"])
    want(row, "expected", need["expected"])
    if strict:
        want(row, "exact_tree_admission", "verified")
        want(row, "promotion_eligible", True)
    if not simulated:
        want(row, "oracle_version", lab06.ORACLE_V2)
        want(row, "oracle_coverage_limit", lab06.ORACLE_COVERAGE_LIMIT)
    # A recording that failed, before this row or in it, is never the evidence of a pass.
    for name in ("first_failure", "error_code", "reason", "first_recording_error_seq"):
        if row.get(name) is not None:
            note(wrong, name, expected=None, observed=row[name])
    observed = row.get("observed")
    if observed is not None and not isinstance(observed, dict):
        note(wrong, "observed", expected="an object", observed=observed)
    for name, value in need["observed"].items():
        want(observed, name, value, "observed.")
    for name in need.get("positive", ()):
        want_number(observed, name, "observed.")
    if need.get("capture"):
        for container in ("stage_statuses", "counts", "digests"):
            val = row.get(container)
            if val is not None and not isinstance(val, dict):
                note(wrong, container, expected="an object", observed=val)
        for name in CAPTURE_STAGES:
            want(row.get("stage_statuses"), name, "passed", "stage_statuses.")
        for name in CAPTURE_COUNTS:
            want_number(row.get("counts"), name, "counts.")
        digests = row.get("digests") if isinstance(row.get("digests"), dict) else {}
        for name in CAPTURE_DIGESTS:
            found = digests.get(name)
            if found is None:
                note(absent, "digests." + name)
            elif not is_nonzero_hex64(found):
                note(wrong, "digests." + name, expected="a SHA-256", observed=found)
        first, second = digests.get("serial_cold_sha256"), digests.get("serial_cold_repeat_sha256")
        if None not in (first, second) and not same_json(first, second):
            note(wrong, "digests.serial_cold_repeat_sha256", expected=first, observed=second)
    return wrong, absent


def judge_rows_together(rows: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, Any]]:
    """What rows that passed say about the same capture, and contradict each other in."""
    wrong: list[dict[str, Any]] = []

    def digest(arch: str, name: str, field: str) -> str | None:
        found = rows.get((arch, f"lab05-{arch}-{name}"), {}).get("digests")
        value = found.get(field) if isinstance(found, dict) else None
        return value if isinstance(value, str) else None  # the row's own check has reported anything else

    def preview(value: Any) -> str:
        if isinstance(value, str) and is_nonzero_hex64(value):
            return value
        return lab06.scrub_public_text(str(value), max_len=64)

    def agree(arch: str, name: str, field: str, one: Any, other: Any, equal: bool = True) -> None:
        if one is not None and other is not None and same_json(one, other) is not equal:
            wrong.append({"arch": arch, "case": f"lab05-{arch}-{name}", "field": field,
                          "expected": ("" if equal else "not ") + preview(other), "observed": preview(one)})

    clean, orig, decoy, small = (case for case, _ in KEPT_CAPTURES.values())
    guests: set[str] = set()
    for arch in ARCHES:
        for name in (orig, decoy, small):
            agree(arch, name, "digests.firmware_sha256", digest(arch, name, "firmware_sha256"),
                  digest(arch, clean, "firmware_sha256"))
        for name in (decoy, small):
            agree(arch, name, "digests.guest_binary_sha256", digest(arch, name, "guest_binary_sha256"),
                  digest(arch, orig, "guest_binary_sha256"))
        for one, other in ((clean, orig), (decoy, orig), (decoy, clean), (small, orig), (small, decoy), (small, clean)):
            for field in ("manifest_sha256", "rr_log_sha256"):
                agree(arch, one, "digests." + field, digest(arch, one, field), digest(arch, other, field), False)
        for name in (clean, orig):
            guest = digest(arch, name, "guest_binary_sha256")
            if guest in guests:
                agree(arch, name, "digests.guest_binary_sha256", guest, guest, False)
            if guest is not None:
                guests.add(guest)
        for name, field, of in ((orig, "manifest_sha256", orig), (small, "original_manifest_sha256", orig),
                                (small, "minimized_manifest_sha256", small)):
            observed = rows.get((arch, f"lab05-{arch}-{name}"), {}).get("observed")
            if isinstance(observed, dict):
                agree(arch, name, "observed." + field, observed.get(field), digest(arch, of, "manifest_sha256"))
    return wrong


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def git_blob_sha1_file(path: Path) -> str:
    data = path.read_bytes()
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()  # ubs:ignore — Git blob object format mandates SHA-1 for git ls-tree comparison


def is_nonzero_hex40(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX40_RE.fullmatch(value)) and value != ("0" * 40)


def is_nonzero_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.fullmatch(value)) and value != ("0" * 64)


def current_tree_sha() -> str:
    if (ROOT / ".git").exists():
        p = subprocess.run(
            ["git", "-C", str(ROOT), "write-tree"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if p.returncode == 0 and is_nonzero_hex40(p.stdout.strip()):
            return p.stdout.strip()
    env_tree = os.environ.get("FOS_SOURCE_TREE", "")
    if is_nonzero_hex40(env_tree):
        return env_tree
    return "0" * 40


def make_scratch_dir() -> Path:
    return Path(tempfile.mkdtemp(prefix="lab05-qemu-", dir=os.getenv("BIG_SCRATCH"))).resolve()


def cleanup_scratch_on_pass(
    scratch: Path,
    events_path: Path | None,
    rc: int,
    *,
    first_error_path: Path | None = None,
) -> None:
    """Prune heavy build/QEMU scratch on passing runs while retaining failures/unrun for replay (fos-twvy0)."""
    if type(rc) is not int or rc != 0 or not scratch.exists():
        return
    resolved_scratch = scratch.resolve()
    keep: set[Path] = set()
    for p in (events_path, first_error_path):
        if p is not None and p.exists():
            rp = p.resolve()
            if rp.is_relative_to(resolved_scratch):
                keep.add(rp)
    if not keep:
        shutil.rmtree(scratch, ignore_errors=True)
        return
    for child in list(scratch.iterdir()):
        rc_path = child.resolve()
        if rc_path in keep:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)
        else:
            try:
                child.unlink(missing_ok=True)
            except OSError:
                pass


def redact_replay_cmd(cmd: str) -> str:
    """Produce a bounded redacted replay command without host absolute paths, QMP sockets, ESC bytes, or secrets."""
    out = lab06.PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_MATERIAL]", str(cmd or ""))
    out = lab06.ANSI_OSC_RE.sub("", out)
    out = lab06.ANSI_CSI_RE.sub("", out)
    out = out.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    out = lab06.CONTROL_CHARS_RE.sub("", out)
    out = lab06.SECRET_PATTERNS_RE.sub("[REDACTED_SECRET]", out)
    out = lab06.QMP_PATH_RE.sub("[REDACTED_QMP]", out)
    out = lab06.ABS_PATH_RE.sub("<PATH>", out)
    out = out.replace(lab06.MARKER_PREFIX, "FOS_BOOT_DIAG:")
    out = lab06.SPOOFED_STATUS_RE.sub("[REDACTED_STATUS]", out)
    out = " ".join(out.split())
    if len(out) > 320:
        return out[:317].rstrip() + "..."
    return out


SCRIPT_ROLES = {
    "script-lab05-qemu-replay": "scripts/lab05_qemu_replay.py",
    "script-check-lab06": "scripts/check_lab06.py",
    "script-test-lab05-e2e": "scripts/test_lab05_e2e.py",
}
PRODUCT_ROLES = {
    "x86_64-clean-efi": "x86_clean_efi",
    "aarch64-clean-efi": "arm_clean_efi",
    "x86_64-fault-efi": "x86_fault_efi",
    "aarch64-fault-efi": "arm_fault_efi",
    "fos-lab": "fos_lab",
}


def _cargo_product(role: str, target: str, log: str, directory: Path) -> Path:
    """Accept exactly the fresh binary Cargo named, inside this job's private target."""
    import landing_gate as gate

    spec = REQUIRED_PRODUCER_ROLES[role]
    guest = spec["kind"] == "guest_efi"
    name = "fos-boot" if guest else "fos-lab"
    src = f"crates/{'frame' if guest else 'lab'}/{name}/src/main.rs"
    product = Path(target) / ("release/fos-boot.efi" if guest else "debug/fos-lab")
    messages = [strict_json(line) for line in log.splitlines()
                if line.startswith(('{"reason":"compiler-artifact"', '{"reason":"build-finished"'))]
    binaries = [row for row in messages if row.get("executable")]
    finished = [row["success"] for row in messages if row["reason"] == "build-finished"]
    gate.require(len(binaries) == 1 and len(finished) == 1 and finished[0] is True,
                 f"{role} missing or ambiguous Cargo outcome")
    artifact = binaries[0]
    subject = artifact["target"]
    gate.require(subject["name"] == name and subject["kind"] == ["bin"]
                 and subject["src_path"].endswith("/" + src)
                 and artifact["executable"].endswith("/" + product.as_posix())
                 and artifact["profile"]["test"] is False and artifact["fresh"] is False
                 and artifact["features"] == list(spec["expected_features"]),
                 f"{role} foreign, stale or wrong-feature artifact")
    path = directory / product
    gate.require(path.resolve() == path and path.is_file() and path.stat().st_size > 0,
                 f"{role} missing returned binary")
    if guest:
        from check_frm01 import init_elf_from_efi
        init_elf_from_efi(path.read_bytes(), spec["arch"])
    else:
        gate.require(os.access(path, os.X_OK), "verifier is not executable")
    return path


def _export_inputs(base: str, tree: str, mode: str) -> tuple[list[str], list[str], dict, dict]:
    """Check the bytes of the exported runner as well as the worker source closure."""
    import landing_gate as gate

    gate.require(mode in ("staged", "committed") and is_nonzero_hex40(base) and is_nonzero_hex40(tree)
                 and ROOT.name.startswith(f"frankenos-{tree}.") and gate.ROOT == ROOT,
                 "expected check.sh export")
    gate.require(gate.git("cat-file", "-t", base) == "commit" and gate.git("cat-file", "-t", tree) == "tree",
                 "invalid Git subjects")
    remote, paths = gate.remote_cargo(argparse.Namespace(base=base, tree=tree, mode=mode))
    files = gate.exported_files()
    blobs = {}
    for entry in gate.git("ls-tree", "-rz", tree).rstrip("\0").split("\0"):
        header, path = entry.split("\t", 1)
        permissions, kind, blob = header.split()
        gate.require(kind == "blob" and permissions in ("100755", "100644")
                     and path in files and files[path][2] == (permissions == "100755")
                     and git_blob_sha1_file(ROOT / path) == blob, "export differs from selected Git tree")
        blobs[path] = blob
    gate.require(files.keys() == blobs.keys(), "unexpected export files")
    return remote, paths, files, blobs


class BuildUnavailable(Exception):
    """Remote admission, transport or availability did not yield an observed build."""


def offload_build(role: str, compiler: list[str], env: dict[str, str], scratch: Path,
                  overlay: list[str]) -> tuple[int, str, dict]:
    """Run one build on a worker. A refusal has started nothing, so it is asked again as the landing gate does."""
    import landing_gate as gate

    for attempt in range(1, gate.OFFLOAD_TRIES + 1):
        if not gate.matching_overlay(overlay):
            raise BuildUnavailable(f"{role} overlay changed before transfer")
        began = time.monotonic()
        with (scratch / f"{role}-{attempt}.log").open("x", encoding="utf-8") as stream:
            try:
                log, rc, ended = gate.run_rch(compiler, 900, env)
            except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
                stream.write((getattr(exc, "stdout", None) or b"").decode(errors="replace"))
                raise BuildUnavailable(f"{role} {type(exc).__name__}") from exc
            stream.write(log)
        if rc not in gate.OFFLOAD_REFUSED or ended["end"] != "refused" or attempt == gate.OFFLOAD_TRIES:
            break
        time.sleep(max(0, gate.OFFLOAD_PAUSE - (time.monotonic() - began)))
    return rc, log, ended


def build_from_export(selection: list[str], scratch: Path, run: str) -> tuple[dict, dict[str, Path]]:
    """Observe builds in-process. Never reload worker identities or command hashes from the candidate."""
    import landing_gate as gate

    base, tree, mode = selection
    remote, overlay, files, blobs = _export_inputs(base, tree, mode)
    gate.require(remote[:3] == ["rch", "exec", "--require-remote"], "remote-only builds required")
    products = {}
    observations = {}
    builds: set[str] = set()
    for role, path in SCRIPT_ROLES.items():
        observations[role] = dict(
            role=role, producer_kind="exported_tree_digest", tree=tree, arch="host",
            attempt=run, tool="git-export", features=[], executable_sha256=files[path][0],
            exported_tree_sha256=tree, git_blob_sha1=blobs[path],
        )

    commands: dict[str, tuple[str, list[str]]] = {}
    waiting: dict[str, concurrent.futures.Future] = {}
    pool = concurrent.futures.ThreadPoolExecutor(len(PRODUCT_ROLES))
    for role in PRODUCT_ROLES:
        spec = REQUIRED_PRODUCER_ROLES[role]
        arch = spec["arch"]
        features = list(spec["expected_features"])
        compiler = remote.copy()
        directory = scratch / role
        directory.mkdir(mode=0o700)
        env = dict(os.environ, RCH_REQUIRE_REMOTE="1", RCH_DISABLE_TARGET_REUSE="1",
                   CARGO_TARGET_DIR=str(directory))
        if arch == "host":
            os_target = "-apple-darwin" if sys.platform == "darwin" else "-unknown-linux-gnu"
            target = platform.machine().replace("arm64", "aarch64") + os_target
            gate.require(re.fullmatch(r"(x86_64|aarch64)-(unknown-linux-gnu|apple-darwin)", target),
                         "unsupported verifier host")
            if sys.platform == "darwin":
                env["RCH_WORKER"] = env.get("FOS_MACOS_CROSS_WORKER") or gate.G2_WORKERS
            compiler += ["zigbuild" if sys.platform == "darwin" else "build", "--target", target,
                         "-p", "fos-lab", "--bin", "fos-lab", "-j", "1",
                         "--config", "unstable.build-dir-new-layout=false"]
        else:
            target = arch + "-unknown-uefi"
            compiler += gate.frame.efi_build(arch)
            if features:
                compiler += ["--features", ",".join(features)]
        compiler += ["--locked", "--offline", "--message-format=json"]
        print(f"building {role} run={run}", file=sys.stderr, flush=True)
        commands[role] = target, compiler
        waiting[role] = pool.submit(offload_build, role, compiler, env, scratch, overlay)
    pool.shutdown()

    hard_error: Exception | None = None
    unavailable_error: BuildUnavailable | None = None
    for role, (target, compiler) in commands.items():
        spec = REQUIRED_PRODUCER_ROLES[role]
        directory = scratch / role
        try:
            rc, log, ended = waiting[role].result()
            if ended["end"] in gate.OFFLOAD_UNCONFIRMED:
                raise BuildUnavailable(f"{role} {ended['end']} {ended['attempt']}")
            if (rc in (102, 103, 120, 124) or not gate.settled(rc, ended, log)
                    or not gate.matching_overlay(overlay)):
                reason = re.search(r"\bRCH-[A-Z][0-9]{3}\b", log)
                raise BuildUnavailable(f"{role} {reason[0] if reason else 'no remote confirmation'}")
            gate.require(rc == 0, f"{role} remote build exited {rc}")
            if not gate.verify_source(log, compiler, files):
                raise BuildUnavailable(f"{role} missing source receipt")
            source = strict_json(re.search(r"(?m)^\[RCH\] source content receipt: (.+)$", log)[1])
            job = source["build_id"]
            gate.require(isinstance(job, str) and re.fullmatch(r"[1-9][0-9]*", job) and job not in builds,
                         f"{role} missing or reused build identity")
            builds.add(job)
            overlays = re.findall(r"(?m)^\[RCH\] clean-overlay receipt: base=([0-9a-f]{40}) "
                                  r"overlay-fingerprint=([0-9a-f]{64}) tree=([0-9a-f]{40})$", log)
            gate.require(len(overlays) == 1 and overlays[0][0] == base
                         and overlays[0][2] == gate.git("rev-parse", f"{base}^{{tree}}"),
                         f"{role} mismatched clean overlay")
            path = _cargo_product(role, target, log, directory)
            products[role] = path
            observations[role] = dict(
                role=role, producer_kind="rch_clean_overlay_receipt", tree=tree, arch=spec["arch"],
                attempt=f"{run}-{job}", tool="rch:" + gate.shell_join(compiler[compiler.index("--") + 1:]),
                features=list(spec["expected_features"]), executable_sha256=sha256_file(path), rch_tree_sha256=tree,
                rch_base_commit=base, rch_overlay_fingerprint=overlays[0][1], rch_worker=source["worker_id"],
                rch_job_id=job, source_receipt_sha256=source["receipt_root"],
            )
        except BuildUnavailable as exc:
            if unavailable_error is None:
                unavailable_error = exc
        except Exception as exc:
            if hard_error is None:
                hard_error = exc
    if hard_error is not None:
        raise hard_error
    if unavailable_error is not None:
        raise unavailable_error
    return observations, products


def verify_producer_manifest(
    manifest_data: Any,
    role_paths: dict[str, Path],
    *,
    expected_tree: str | None = None,
    env_source_tree: str | None = None,
    observed: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Independently bind every required guest EFI, `fos-lab` verifier, and script to an
    independent producer record (`fos-dem2b`).

    Refuses:
      - Missing or unknown roles, or duplicate role rows.
      - Untrusted producer kinds (`external_tag`, `rehashed_manifest`, `self_reported`, etc.).
      - Tree, architecture, tool, feature-set, or on-disk SHA-256 mismatches (and git blob
        mismatches for exported scripts).
      - Reused build receipts / attempt identities across compiled roles, or identical clean
        vs fault / cross-arch executable digests.
    """
    mismatches: list[dict[str, str]] = []
    bound_digests: dict[str, str] = {}
    bound_records: dict[str, dict[str, Any]] = {}

    for role, path in sorted(role_paths.items()):
        if path.is_file():
            bound_digests[role] = sha256_file(path)

    def add_mismatch(role: str, code: str, detail: str) -> None:
        mismatches.append({
            "role": role,
            "error_code": code,
            "detail": lab06.scrub_public_text(detail),
        })

    if not isinstance(manifest_data, dict):
        add_mismatch("manifest", "PRODUCER_MANIFEST_INVALID", "producer manifest must be a JSON object")
        return {
            "admitted": False,
            "exact_tree_admission": "refused",
            "promotion_eligible": False,
            "expected_tree": expected_tree or "",
            "error_code": "PRODUCER_MANIFEST_INVALID",
            "mismatched_artifacts": mismatches,
            "bound_digests": bound_digests,
            "bound_records": bound_records,
        }

    if manifest_data.get("schema") != PRODUCER_MANIFEST_SCHEMA:
        add_mismatch(
            "manifest",
            "PRODUCER_SCHEMA_MISMATCH",
            f"expected schema {PRODUCER_MANIFEST_SCHEMA}, got {manifest_data.get('schema')!r}",
        )

    manifest_tree = manifest_data.get("tree")
    if not is_nonzero_hex40(manifest_tree):
        add_mismatch("manifest", "PRODUCER_TREE_INVALID", "manifest tree must be 40 non-zero lowercase hex chars")
        manifest_tree_str = ""
    else:
        manifest_tree_str = str(manifest_tree)

    resolved_tree = expected_tree if expected_tree is not None else manifest_tree_str
    if not is_nonzero_hex40(resolved_tree):
        add_mismatch("manifest", "PRODUCER_TREE_INVALID", "expected_tree must be 40 non-zero lowercase hex chars")
    elif manifest_tree_str and manifest_tree_str != resolved_tree:
        add_mismatch(
            "manifest",
            "PRODUCER_TREE_MISMATCH",
            f"manifest tree {manifest_tree_str[:12]} != expected {resolved_tree[:12]}",
        )

    if env_source_tree:
        if not is_nonzero_hex40(env_source_tree):
            add_mismatch("manifest", "PRODUCER_TREE_INVALID", "FOS_SOURCE_TREE is malformed")
        elif resolved_tree and env_source_tree != resolved_tree:
            add_mismatch(
                "manifest",
                "PRODUCER_TREE_MISMATCH",
                f"FOS_SOURCE_TREE {env_source_tree[:12]} != producer tree {resolved_tree[:12]}",
            )

    records = manifest_data.get("records")
    if not isinstance(records, list) or not records:
        add_mismatch("manifest", "PRODUCER_RECORDS_MISSING", "manifest records must be a non-empty list")
        return {
            "admitted": False,
            "exact_tree_admission": "refused",
            "promotion_eligible": False,
            "expected_tree": resolved_tree,
            "error_code": mismatches[0]["error_code"],
            "mismatched_artifacts": mismatches,
            "bound_digests": bound_digests,
            "bound_records": bound_records,
        }

    seen_roles: set[str] = set()
    seen_compiled_receipts: dict[str, str] = {}
    seen_compiled_attempts: dict[str, str] = {}

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            add_mismatch(f"record[{idx}]", "PRODUCER_RECORD_INVALID", "producer record must be an object")
            continue
        role = rec.get("role")
        if not isinstance(role, str) or role not in REQUIRED_PRODUCER_ROLES:
            add_mismatch(str(role or f"record[{idx}]"), "PRODUCER_UNKNOWN_ROLE", f"unknown role {role!r}")
            continue
        if role in seen_roles:
            add_mismatch(role, "PRODUCER_IDENTITY_REUSED", f"duplicate producer record for role {role}")
            continue
        seen_roles.add(role)
        spec = REQUIRED_PRODUCER_ROLES[role]

        p_kind = rec.get("producer_kind")
        if not isinstance(p_kind, str) or p_kind in UNTRUSTED_PRODUCER_KINDS or p_kind not in spec["allowed_producer_kinds"]:
            add_mismatch(
                role,
                "PRODUCER_UNTRUSTED_BINDING",
                f"producer_kind {p_kind!r} cannot independently bind {role}",
            )
            continue

        r_tree = rec.get("tree")
        if not is_nonzero_hex40(r_tree) or (resolved_tree and r_tree != resolved_tree):
            add_mismatch(
                role,
                "PRODUCER_TREE_MISMATCH",
                f"record tree {str(r_tree)[:12]} != expected {resolved_tree[:12]}",
            )

        r_arch = rec.get("arch")
        if r_arch != spec["arch"]:
            add_mismatch(role, "PRODUCER_ARCH_MISMATCH", f"expected arch {spec['arch']}, got {r_arch!r}")

        r_attempt = rec.get("attempt")
        if not isinstance(r_attempt, str) or not TOKEN_RE.fullmatch(r_attempt):
            add_mismatch(role, "PRODUCER_ATTEMPT_INVALID", "attempt must be a non-empty bounded token")
        elif spec["kind"] in ("guest_efi", "verifier_bin"):
            if r_attempt in seen_compiled_attempts:
                add_mismatch(
                    role,
                    "PRODUCER_IDENTITY_REUSED",
                    f"attempt {r_attempt} reused from role {seen_compiled_attempts[r_attempt]}",
                )
            else:
                seen_compiled_attempts[r_attempt] = role

        r_tool = rec.get("tool")
        if (
            not isinstance(r_tool, str)
            or not r_tool.strip()
            or not any(r_tool.startswith(pfx) for pfx in spec["allowed_tool_prefixes"])
        ):
            add_mismatch(role, "PRODUCER_TOOL_INVALID", f"invalid tool descriptor for {role}")

        r_features = rec.get("features")
        if not isinstance(r_features, list) or any(not isinstance(f, str) or not f for f in r_features):
            add_mismatch(role, "PRODUCER_FEATURES_MISMATCH", "features must be a list of strings")
        else:
            norm_features = tuple(sorted(set(r_features)))
            if len(norm_features) != len(r_features):
                add_mismatch(role, "PRODUCER_FEATURES_MISMATCH", "duplicate feature entries")
            elif any(f in spec["forbidden_features"] for f in norm_features):
                add_mismatch(role, "PRODUCER_FEATURES_MISMATCH", f"forbidden feature enabled for {role}")
            elif norm_features != tuple(sorted(spec["expected_features"])):
                add_mismatch(
                    role,
                    "PRODUCER_FEATURES_MISMATCH",
                    f"expected features {list(spec['expected_features'])}, got {list(norm_features)}",
                )

        # Independent receipt fields per producer kind (external tags/rehashed manifests already rejected).
        receipt_key: str | None = None
        if p_kind == "rch_clean_overlay_receipt":
            rch_tree = rec.get("rch_tree_sha256")
            rch_base = rec.get("rch_base_commit")
            rch_fp = rec.get("rch_overlay_fingerprint")
            rch_worker = rec.get("rch_worker")
            rch_job = rec.get("rch_job_id")
            src_rcpt = rec.get("source_receipt_sha256")
            if not is_nonzero_hex40(rch_tree) or (resolved_tree and rch_tree != resolved_tree):
                add_mismatch(role, "PRODUCER_TREE_MISMATCH", "rch_tree_sha256 disagrees with expected tree")
            if not is_nonzero_hex40(rch_base) or not is_nonzero_hex64(rch_fp):
                add_mismatch(role, "PRODUCER_RECEIPT_INVALID", "invalid rch_base_commit or rch_overlay_fingerprint")
            if not isinstance(rch_worker, str) or not TOKEN_RE.fullmatch(rch_worker):
                add_mismatch(role, "PRODUCER_RECEIPT_INVALID", "missing or invalid rch_worker")
            if not isinstance(rch_job, str) or not TOKEN_RE.fullmatch(rch_job):
                add_mismatch(role, "PRODUCER_RECEIPT_INVALID", "missing or invalid rch_job_id")
            if not is_nonzero_hex64(src_rcpt):
                add_mismatch(role, "PRODUCER_RECEIPT_INVALID", "missing or invalid source_receipt_sha256")
            if isinstance(rch_job, str) and is_nonzero_hex64(src_rcpt):
                receipt_key = f"rch:{rch_job}:{src_rcpt}"
        elif p_kind == "exported_gate_build":
            exp_tree = rec.get("exported_tree_sha256")
            gate_run = rec.get("gate_run_id")
            bld_rcpt = rec.get("build_receipt_sha256")
            if not is_nonzero_hex40(exp_tree) or (resolved_tree and exp_tree != resolved_tree):
                add_mismatch(role, "PRODUCER_TREE_MISMATCH", "exported_tree_sha256 disagrees with expected tree")
            if not isinstance(gate_run, str) or not TOKEN_RE.fullmatch(gate_run):
                add_mismatch(role, "PRODUCER_RECEIPT_INVALID", "missing or invalid gate_run_id")
            if not is_nonzero_hex64(bld_rcpt):
                add_mismatch(role, "PRODUCER_RECEIPT_INVALID", "missing or invalid build_receipt_sha256")
            if isinstance(gate_run, str) and is_nonzero_hex64(bld_rcpt):
                receipt_key = f"gate:{gate_run}:{bld_rcpt}"
        elif p_kind == "exported_tree_digest":
            exp_tree = rec.get("exported_tree_sha256")
            blob_sha1 = rec.get("git_blob_sha1")
            if not is_nonzero_hex40(exp_tree) or (resolved_tree and exp_tree != resolved_tree):
                add_mismatch(role, "PRODUCER_TREE_MISMATCH", "exported_tree_sha256 disagrees with expected tree")
            if not is_nonzero_hex40(blob_sha1):
                add_mismatch(role, "PRODUCER_RECEIPT_INVALID", "missing or invalid git_blob_sha1")
            elif role in role_paths and role_paths[role].is_file():
                actual_blob = git_blob_sha1_file(role_paths[role])
                if not hmac.compare_digest(actual_blob, str(blob_sha1)):
                    add_mismatch(
                        role,
                        "PRODUCER_DIGEST_MISMATCH",
                        f"git blob mismatch for {role}: expected {str(blob_sha1)[:12]}, observed {actual_blob[:12]}",
                    )

        if receipt_key is not None and spec["kind"] in ("guest_efi", "verifier_bin"):
            if receipt_key in seen_compiled_receipts:
                add_mismatch(
                    role,
                    "PRODUCER_IDENTITY_REUSED",
                    f"build receipt reused from role {seen_compiled_receipts[receipt_key]}",
                )
            else:
                seen_compiled_receipts[receipt_key] = role

        rec_sha = rec.get("executable_sha256")
        if not is_nonzero_hex64(rec_sha):
            add_mismatch(role, "PRODUCER_DIGEST_INVALID", "executable_sha256 must be 64 non-zero lowercase hex chars")
        elif role not in role_paths or not role_paths[role].is_file():
            add_mismatch(role, "PRODUCER_ARTIFACT_MISSING", f"artifact file missing for role {role}")
        else:
            actual_sha = bound_digests[role]
            if not hmac.compare_digest(actual_sha, str(rec_sha)):
                add_mismatch(
                    role,
                    "PRODUCER_DIGEST_MISMATCH",
                    f"on-disk digest mismatch for {role}: producer={str(rec_sha)[:16]} actual={actual_sha[:16]}",
                )

        bound_records[role] = {
            "role": role,
            "producer_kind": p_kind,
            "tree": r_tree,
            "arch": r_arch,
            "attempt": r_attempt,
            "tool": lab06.scrub_public_text(str(r_tool or ""), max_len=96),
            "features": list(r_features) if isinstance(r_features, list) else [],
            "executable_sha256": bound_digests.get(role),
        }

    for required_role in sorted(REQUIRED_PRODUCER_ROLES):
        if required_role not in seen_roles:
            add_mismatch(required_role, "PRODUCER_ROLE_MISSING", f"missing independent producer record for {required_role}")

    products: dict[str, str] = {}
    for role, digest in bound_digests.items():
        if role in REQUIRED_PRODUCER_ROLES and REQUIRED_PRODUCER_ROLES[role]["kind"] != "verifier_script":
            if digest in products:
                add_mismatch(role, "PRODUCER_ROLE_COLLISION",
                             f"distinct roles {products[digest]} and {role} share identical executable digest")
            products[digest] = role

    # No field inside the candidate is a trust anchor, even if all labels and
    # hashes agree. Only the live export runner supplies these observations.
    for rec in records:
        if not isinstance(rec, dict) or not isinstance(rec.get("role"), str):
            continue
        role = rec["role"]
        if role not in bound_records:
            continue
        if not observed or role not in observed:
            add_mismatch(role, "PRODUCER_OBSERVATION_MISSING", "missing independent export observation")
        elif (
            not isinstance(observed[role], dict)
            or not same_json(rec, observed[role])
            or not is_nonzero_hex64(bound_digests.get(role))
            or not same_json(bound_digests.get(role), observed[role].get("executable_sha256"))
        ):
            add_mismatch(role, "PRODUCER_OBSERVATION_MISMATCH",
                         "artifact or receipt differs from the observed export build")

    admitted = len(mismatches) == 0
    return {
        "admitted": admitted,
        "exact_tree_admission": "verified" if admitted else "refused",
        "promotion_eligible": admitted,
        "expected_tree": resolved_tree,
        "error_code": None if admitted else mismatches[0]["error_code"],
        "mismatched_artifacts": mismatches,
        "bound_digests": bound_digests,
        "bound_records": bound_records,
    }


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token!r}")


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def strict_json(text: str) -> Any:
    """JSON in which no object has two keys with one name and no non-finite constants appear."""
    try:
        return json.loads(text, object_pairs_hook=_unique_json_pairs, parse_constant=_reject_json_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON at character {exc.pos}") from exc


_SHA256_KEYS = frozenset({
    "manifest_sha256",
    "guest_binary_sha256",
    "firmware_sha256",
    "initial_disk_sha256",
    "snapshot_disk_sha256",
    "rr_log_sha256",
    "serial_cold_sha256",
    "serial_cold_repeat_sha256",
    "serial_ckpt_sha256",
    "executable_sha256",
    "original_manifest_sha256",
    "minimized_manifest_sha256",
})


def _scrub_key(key: Any) -> str:
    raw = str(key)
    if SAFE_KEY_RE.fullmatch(raw) and not lab06.SECRET_PATTERNS_RE.search(raw):
        return raw
    return lab06.scrub_public_text(raw, max_len=128)


def _scrub_nested(value: Any) -> Any:
    if isinstance(value, str):
        return lab06.scrub_public_text(value, max_len=240)
    if isinstance(value, list):
        return [_scrub_nested(v) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            sk = _scrub_key(k)
            if sk == "replay_cmd" and isinstance(v, str):
                out[sk] = redact_replay_cmd(v)
            elif sk == "tree" and isinstance(v, str) and HEX40_RE.fullmatch(v):
                out[sk] = v
            elif sk in _SHA256_KEYS and isinstance(v, str) and HEX64_RE.fullmatch(v):
                out[sk] = v
            elif sk == "rr_log_header_hex" and isinstance(v, str) and RR_HEADER_HEX_RE.fullmatch(v):
                out[sk] = v
            elif sk in ("violated_transition", "decoy_transition", "oracle_version",
                        "oracle_coverage_limit", "evidence_class", "exact_tree_admission",
                        "error_code", "code", "stage", "status", "case", "arch", "attempt",
                        "run", "reason", "signal_name", "diagnostic_classification",
                        "next_discriminating_probe", "replay_gap", "guest_verdict",
                        "capture_status", "cold_replay_status", "checkpoint_capture_status",
                        "checkpoint_restore_status", "reduction_status") and isinstance(v, str):
                out[sk] = lab06.scrub_public_text(v, max_len=240)
            else:
                out[sk] = _scrub_nested(v)
        return out
    return value


class EventJournal:
    """Append-only fsync'd JSONL event recorder with monotonic `metadata_seq` and immutable first-error latch."""

    def __init__(
        self,
        events_path: Path,
        first_error_path: Path,
        *,
        run_id: str,
        tree: str,
        exact_tree_admission: str,
        promotion_eligible: bool,
    ) -> None:
        self.events_path = events_path
        self.first_error_path = first_error_path
        self.run_id = run_id
        self.tree = tree
        self.exact_tree_admission = exact_tree_admission
        self.promotion_eligible = promotion_eligible
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self.rows: list[dict[str, Any]] = []
        self.first_recording_error: dict[str, Any] | None = None

    def latch_first_recording_error(
        self,
        *,
        arch: str,
        case_name: str,
        attempt: str,
        rec: dict[str, Any],
    ) -> dict[str, Any]:
        """Persist the first real recording failure immutably; later cases or playback symptoms never overwrite it."""
        ff = rec.get("first_failure") if isinstance(rec.get("first_failure"), dict) else {}
        error_record = {
            "metadata_seq": self._seq + 1,
            "run": self.run_id,
            "tree": self.tree,
            "arch": arch,
            "case": case_name,
            "attempt": attempt,
            "stage": str(ff.get("stage") or rec.get("stage") or "capture"),
            "error_code": str(ff.get("error_code") or rec.get("error_code") or "QemuRecordFailed"),
            "qemu_returncode": ff.get("qemu_returncode"),
            "signal_name": ff.get("signal_name"),
            "scrubbed_context": lab06.scrub_public_text(
                str(ff.get("scrubbed_context") or rec.get("detail") or "")
            ),
            "diagnostic_classification": lab06.scrub_public_text(
                str(ff.get("diagnostic_classification") or "recorder_stage_failure")
            ),
            "next_discriminating_probe": lab06.scrub_public_text(
                str(ff.get("next_discriminating_probe") or "inspect_first_recording_error_on_copied_inputs")
            ),
            "replay_symptom_only": False,
            "stage_statuses": dict(rec["stage_statuses"]) if isinstance(rec.get("stage_statuses"), dict) else {},
            "non_secret_digests": dict(rec["non_secret_digests"]) if isinstance(rec.get("non_secret_digests"), dict) else {},
            "counts": dict(rec["counts"]) if isinstance(rec.get("counts"), dict) else {},
            "stages_observed": list(rec["stages_observed"]) if isinstance(rec.get("stages_observed"), list) else [],
        }
        if self.first_recording_error is None:
            scrubbed_err = _scrub_nested(error_record)
            self.first_recording_error = scrubbed_err
            tmp_path = self.first_error_path.with_suffix(".tmp")
            payload = json.dumps(scrubbed_err, sort_keys=True, indent=2, allow_nan=False) + "\n"
            with tmp_path.open("w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.first_error_path)
        return self.first_recording_error

    def append(self, row: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        enriched = dict(row)
        enriched["metadata_seq"] = self._seq
        enriched.setdefault("recorded_wall_ns", time.time_ns())
        enriched.setdefault("run", self.run_id)
        enriched.setdefault("tree", self.tree)
        enriched.setdefault("exact_tree_admission", self.exact_tree_admission)
        enriched.setdefault("promotion_eligible", self.promotion_eligible)
        enriched.setdefault("qualifies_hardware_or_unmodeled_smp", False)
        if "replay_cmd" in enriched and isinstance(enriched["replay_cmd"], str):
            enriched["replay_cmd"] = redact_replay_cmd(enriched["replay_cmd"])
        if self.first_recording_error is not None and "first_recording_error_seq" not in enriched:
            enriched["first_recording_error_seq"] = self.first_recording_error["metadata_seq"]
        scrubbed = _scrub_nested(enriched)
        line = json.dumps(scrubbed, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        with self.events_path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        self.rows.append(scrubbed)
        return scrubbed


def reconcile_events_bytes(
    raw_bytes: bytes,
    *,
    require_exact_tree: bool = True,
    expected_run: str | None = None,
    expected_tree: str | None = None,
    expected_cases: tuple[tuple[str, str], ...] | list[tuple[str, str]] | None = EXPECTED_DRILL_CASES,
) -> dict[str, Any]:
    """Judge raw `events.jsonl` bytes independently of host/guest wall-clock order.

    `passed` means that every row is there and holds what its case needs. The file cannot show where
    it comes from, so it never makes a run eligible: that takes `judge_kept_run`.
    """
    exp_list = list(expected_cases) if expected_cases is not None else None
    empty_missing = [f"{a}:{c}" for (a, c) in exp_list] if exp_list is not None else []
    if not raw_bytes:
        return {
            "status": "did-not-run",
            "exit_code": 2,
            "complete_count": 0,
            "expected_count": len(exp_list) if exp_list is not None else None,
            "truncated_tail": False,
            "truncated_tail_bytes": 0,
            "interior_malformed_lines": [],
            "invalid_status_rows": [],
            "foreign_run_rows": [],
            "foreign_tree_rows": [],
            "missing_expected_cases": empty_missing,
            "unexpected_or_duplicate_cases": [],
            "case_multiset_valid": False if exp_list else True,
            "run_tree_valid": False,
            "metadata_seq_valid": True,
            "wall_clock_monotonic": True,
            "first_recording_error": None,
            "first_failed_case": None,
            "passed_cases": [],
            "failed_cases": [],
            "did_not_run_cases": [],
            "exact_tree_admission": "did-not-run",
            "contradicted_rows": [],
            "unproven_rows": [],
            "promotion_eligible": False,
            "records": [],
        }

    ends_with_nl = raw_bytes.endswith(b"\n")
    raw_lines = raw_bytes[:-1].split(b"\n") if ends_with_nl else raw_bytes.split(b"\n")
    records: list[dict[str, Any]] = []
    truncated_tail = False
    truncated_tail_bytes = 0
    interior_malformed: list[int] = []

    for idx, raw_line in enumerate(raw_lines):
        is_last = idx == len(raw_lines) - 1
        if not raw_line.strip():
            continue
        if is_last and not ends_with_nl:
            truncated_tail = True
            truncated_tail_bytes = len(raw_line)
            continue
        try:
            obj = strict_json(raw_line.decode("utf-8"))
        except (ValueError, RecursionError):
            if is_last:
                truncated_tail = True
                truncated_tail_bytes = len(raw_line)
            else:
                interior_malformed.append(idx + 1)
            continue
        if not isinstance(obj, dict):
            if is_last:
                truncated_tail = True
                truncated_tail_bytes = len(raw_line)
            else:
                interior_malformed.append(idx + 1)
            continue
        records.append(obj)

    metadata_seq_valid = True
    expected_seq = 1
    prev_wall: int | None = None
    wall_clock_monotonic = True
    passed_cases: list[str] = []
    failed_cases: list[str] = []
    did_not_run_cases: list[str] = []
    invalid_status_rows: list[int] = []
    foreign_run_rows: list[dict[str, Any]] = []
    foreign_tree_rows: list[dict[str, Any]] = []
    observed_runs: set[str] = set()
    observed_trees: set[str] = set()
    observed_case_pairs: list[tuple[str, str]] = []
    first_recording_error: dict[str, Any] | None = None
    first_failed_case: dict[str, Any] | None = None
    admissions: set[str] = set()
    contradicted_rows: list[dict[str, Any]] = []
    unproven_rows: list[dict[str, Any]] = []
    passed_rows: dict[tuple[str, str], dict[str, Any]] = {}

    for row_idx, rec in enumerate(records, start=1):
        seq = rec.get("metadata_seq")
        if type(seq) is not int or seq != expected_seq:
            metadata_seq_valid = False
        expected_seq += 1

        wall = rec.get("recorded_wall_ns")
        if type(wall) is int:
            if prev_wall is not None and wall < prev_wall:
                wall_clock_monotonic = False
            prev_wall = wall

        adm = rec.get("exact_tree_admission")
        if isinstance(adm, str):
            admissions.add(adm)

        rec_run = rec.get("run")
        if isinstance(rec_run, str) and rec_run:
            observed_runs.add(rec_run)
        if expected_run is not None:
            if not isinstance(expected_run, str) or not expected_run or not same_json(rec_run, expected_run):
                foreign_run_rows.append({"row": row_idx, "expected": _scrub_nested(expected_run), "observed": _scrub_nested(rec_run)})
        elif not (isinstance(rec_run, str) and rec_run):
            foreign_run_rows.append({"row": row_idx, "expected": "<non-empty-run>", "observed": _scrub_nested(rec_run)})

        rec_tree = rec.get("tree")
        if isinstance(rec_tree, str) and rec_tree:
            observed_trees.add(rec_tree)
        if expected_tree is not None:
            if not is_nonzero_hex40(expected_tree) or not same_json(rec_tree, expected_tree):
                foreign_tree_rows.append({"row": row_idx, "expected": _scrub_nested(expected_tree), "observed": _scrub_nested(rec_tree)})
        elif not is_nonzero_hex40(rec_tree):
            foreign_tree_rows.append({"row": row_idx, "expected": "<40-hex-tree>", "observed": _scrub_nested(rec_tree)})

        arch_name = str(rec.get("arch", ""))
        case_name = str(rec.get("case", ""))
        observed_case_pairs.append((arch_name, case_name))
        st = rec.get("status")
        if st == "passed":
            passed_cases.append(case_name)
            if (arch_name, case_name) in EXPECTED_DRILL_CASES:
                wrong, absent = judge_passed_row(rec, strict=require_exact_tree)
                contradicted_rows.extend({"row": row_idx, **w} for w in wrong)
                unproven_rows.extend({"row": row_idx, **a} for a in absent)
                passed_rows.setdefault((arch_name, case_name), rec)
        elif st == "failed":
            failed_cases.append(case_name)
            if first_failed_case is None:
                first_failed_case = _scrub_nested({
                    "metadata_seq": seq,
                    "case": case_name,
                    "arch": rec.get("arch"),
                    "error_code": (
                        rec.get("first_failure", {}).get("error_code")
                        if isinstance(rec.get("first_failure"), dict)
                        else rec.get("error_code")
                    ),
                })
        elif st == "did-not-run":
            did_not_run_cases.append(case_name)
        else:
            invalid_status_rows.append(row_idx)

        ff = rec.get("first_failure")
        if (
            first_recording_error is None
            and isinstance(ff, dict)
            and ff.get("replay_symptom_only") is False
            and ff.get("error_code")
        ):
            first_recording_error = _scrub_nested({
                "metadata_seq": seq,
                "case": case_name,
                "arch": rec.get("arch"),
                "stage": ff.get("stage"),
                "error_code": ff.get("error_code"),
                "qemu_returncode": ff.get("qemu_returncode"),
                "signal_name": ff.get("signal_name"),
                "scrubbed_context": ff.get("scrubbed_context"),
                "diagnostic_classification": ff.get("diagnostic_classification"),
                "next_discriminating_probe": ff.get("next_discriminating_probe"),
                "replay_symptom_only": False,
            })

    contradicted_rows.extend(judge_rows_together(passed_rows))
    if expected_run is None and len(observed_runs) > 1:
        foreign_run_rows.append({"row": 0, "expected": "single_run_id", "observed": _scrub_nested(sorted(observed_runs))})
    if expected_tree is None and len(observed_trees) > 1:
        foreign_tree_rows.append({"row": 0, "expected": "single_tree", "observed": _scrub_nested(sorted(observed_trees))})
    run_tree_valid = (
        len(records) > 0
        and not foreign_run_rows
        and not foreign_tree_rows
        and len(observed_runs) == 1
        and len(observed_trees) == 1
    )

    missing_expected_cases: list[str] = []
    unexpected_or_duplicate_cases: list[str] = []
    case_multiset_valid = True
    if exp_list is not None:
        exp_counts: dict[tuple[str, str], int] = {}
        for pair in exp_list:
            exp_counts[pair] = exp_counts.get(pair, 0) + 1
        obs_counts: dict[tuple[str, str], int] = {}
        for pair in observed_case_pairs:
            obs_counts[pair] = obs_counts.get(pair, 0) + 1
        for pair, need in exp_counts.items():
            got = obs_counts.get(pair, 0)
            if got < need:
                for _ in range(need - got):
                    missing_expected_cases.append(f"{pair[0]}:{pair[1]}")
            elif got > need:
                for _ in range(got - need):
                    unexpected_or_duplicate_cases.append(f"duplicate:{pair[0]}:{pair[1]}")
        for pair, got in sorted(obs_counts.items()):
            if pair not in exp_counts:
                for _ in range(got):
                    unexpected_or_duplicate_cases.append(f"unexpected:{pair[0]}:{pair[1]}")
        case_multiset_valid = not missing_expected_cases and not unexpected_or_duplicate_cases

    if len(admissions) == 1:
        admission_state = next(iter(admissions))
    elif "refused" in admissions:
        admission_state = "refused"
    elif "unverified_standalone_diagnostic" in admissions:
        admission_state = "unverified_standalone_diagnostic"
    else:
        admission_state = "mixed_or_unknown"

    if not records and not truncated_tail and not interior_malformed:
        status = "did-not-run"
        exit_code = 2
    elif (
        failed_cases
        or interior_malformed
        or invalid_status_rows
        or not metadata_seq_valid
        or truncated_tail
        or foreign_run_rows
        or foreign_tree_rows
        or unexpected_or_duplicate_cases
        or contradicted_rows
    ):
        status = "failed"
        exit_code = 1
    elif require_exact_tree and admission_state != "verified":
        status = "failed"
        exit_code = 1
    elif did_not_run_cases or missing_expected_cases or unproven_rows:
        status = "did-not-run"
        exit_code = 2
    else:
        status = "passed"
        exit_code = 0

    return {
        "status": status,
        "exit_code": exit_code,
        "complete_count": len(records),
        "expected_count": len(exp_list) if exp_list is not None else None,
        "truncated_tail": truncated_tail,
        "truncated_tail_bytes": truncated_tail_bytes,
        "interior_malformed_lines": interior_malformed,
        "invalid_status_rows": invalid_status_rows,
        "foreign_run_rows": foreign_run_rows,
        "foreign_tree_rows": foreign_tree_rows,
        "missing_expected_cases": missing_expected_cases,
        "unexpected_or_duplicate_cases": unexpected_or_duplicate_cases,
        "case_multiset_valid": case_multiset_valid,
        "run_tree_valid": run_tree_valid,
        "metadata_seq_valid": metadata_seq_valid,
        "wall_clock_monotonic": wall_clock_monotonic,
        "first_recording_error": first_recording_error,
        "first_failed_case": first_failed_case,
        "passed_cases": passed_cases,
        "failed_cases": failed_cases,
        "did_not_run_cases": did_not_run_cases,
        "exact_tree_admission": admission_state,
        "contradicted_rows": contradicted_rows,
        "unproven_rows": unproven_rows,
        "promotion_eligible": False,
        "records": records,
    }


def reconcile_events_jsonl(
    events_path: Path,
    *,
    require_exact_tree: bool = True,
    expected_run: str | None = None,
    expected_tree: str | None = None,
    expected_cases: tuple[tuple[str, str], ...] | list[tuple[str, str]] | None = EXPECTED_DRILL_CASES,
) -> dict[str, Any]:
    """Reconcile a persisted `events.jsonl` file via `reconcile_events_bytes`."""
    raw = events_path.read_bytes() if events_path.is_file() else b""
    return reconcile_events_bytes(
        raw,
        require_exact_tree=require_exact_tree,
        expected_run=expected_run,
        expected_tree=expected_tree,
        expected_cases=expected_cases,
    )


KEPT_SCHEMA = "lab05-kept-run-v1"
KEPT_SETS = 2
KEPT_BYTES = 1 << 30
KEPT_SECONDS = 7 * 24 * 3600


class KeepRefused(Exception):
    """The run cannot be kept. Its scratch directory stays, and it is not eligible."""


def kept_root() -> Path:
    return Path(os.getenv("BIG_SCRATCH") or tempfile.gettempdir()) / "lab05-kept"


def kept_sources(scratch: Path, events: Path, producer: Path, fos_lab: Path) -> dict[str, Path]:
    """The files from which a passed run can be judged again, by their names in the kept set."""
    sources = {"events.jsonl": events, "producer.json": producer, "fos-lab": fos_lab}
    sources.update({name: ROOT / name for name in SCRIPT_ROLES.values()})
    for arch in ARCHES:
        for capture in KEPT_CAPTURES:
            for path in sorted((scratch / arch / capture).iterdir()):
                sources[f"{arch}/{capture}/{path.name}"] = path
    return sources


def _sync_directory(path: Path) -> None:
    handle = os.open(path, os.O_RDONLY)  # ubs:ignore — directory fd requires os.open(); closed unconditionally in finally
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def _is_safe_kept_relpath(name: Any) -> bool:
    if not isinstance(name, str) or not name or name == "index.json":
        return False
    if "\\" in name or "\x00" in name or name.startswith("/") or name.endswith("/"):
        return False
    return all(bool(part) and part not in (".", "..") for part in name.split("/"))


def check_kept_files(kept: Path, receipt: str | None) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """The index of a kept set, and every file that is not as the index and the receipt say."""
    problems: list[dict[str, str]] = []

    def problem(code: str, where: str, detail: str = "") -> None:
        problems.append({"code": code, "where": where, "detail": lab06.scrub_public_text(detail, max_len=160)})

    index_path = kept / "index.json"
    kept_resolved = kept.resolve()
    try:
        if index_path.is_symlink():
            problem("KEPT_FILE_IRREGULAR", "index.json", "index.json must not be a symlink")
            return {}, problems
        if index_path.exists() and (not index_path.is_file() or not index_path.resolve().is_relative_to(kept_resolved)):
            problem("KEPT_FILE_IRREGULAR", "index.json", "index.json must be a regular file inside kept run")
            return {}, problems
        raw = index_path.read_bytes()
        index = strict_json(raw.decode("utf-8"))
        files = index["files"]
        if index.get("schema") != KEPT_SCHEMA or not isinstance(files, dict) or not files:
            raise ValueError("not an index of a kept run")
        if not isinstance(index.get("run"), str) or not KEPT_RUN_RE.fullmatch(index["run"]):
            raise ValueError("invalid run in index")
        if not is_nonzero_hex40(index.get("tree")):
            raise ValueError("invalid tree in index")
        if type(index.get("published_ns")) is not int or index["published_ns"] <= 0:
            raise ValueError("no time of publication")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        problem("KEPT_INDEX_UNREADABLE", "index.json", str(exc))
        return {}, problems
    if receipt is not None and (not is_nonzero_hex64(receipt) or not hmac.compare_digest(sha256_bytes(raw), receipt)):
        problem("KEPT_RECEIPT_MISMATCH", "index.json", f"receipt {str(receipt)[:16]}, index {sha256_bytes(raw)[:16]}")
    there = {str(p.relative_to(kept)) for p in kept.rglob("*") if p.is_symlink() or not p.is_dir()}
    for name in sorted(there - files.keys() - {"index.json"}):
        problem("KEPT_FILE_UNKNOWN", lab06.scrub_public_text(name, max_len=160))
    for name, entry in sorted(files.items()):
        if not _is_safe_kept_relpath(name):
            problem("KEPT_FILE_IRREGULAR", lab06.scrub_public_text(str(name), max_len=160))
            continue
        path = kept / name
        if name not in there:
            problem("KEPT_FILE_MISSING", name)
        elif path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(kept_resolved):
            problem("KEPT_FILE_IRREGULAR", name)
        else:
            try:
                actual = {"bytes": path.stat().st_size, "sha256": sha256_file(path)}
            except OSError as exc:
                problem("KEPT_FILE_CHANGED", name, str(exc))
                continue
            if not isinstance(entry, dict) or not same_json(entry, actual):
                problem("KEPT_FILE_CHANGED", name)
    return index, problems


def publish_kept_run(root: Path, sources: dict[str, Path], *, run: str, tree: str) -> tuple[Path, str]:
    """Keep a run: write it beside the others, read it back, rename it, read it back, retire older ones.

    Whatever interrupts this, the sets that were usable before still are, or the new one is.
    """
    if not isinstance(run, str) or not KEPT_RUN_RE.fullmatch(run):
        raise KeepRefused("invalid run identifier")
    if not is_nonzero_hex40(tree):
        raise KeepRefused("invalid tree digest")
    if not sources:
        raise KeepRefused("no files to keep")
    for name in sources:
        if not _is_safe_kept_relpath(name):
            raise KeepRefused(f"unsafe kept path {name!r}")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (root / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # Nobody else publishes now, so these are what an interrupted driver left.
        for left in [*root.glob(".partial-*"), *root.glob(".retired-*")]:
            if left.is_dir() and not left.is_symlink():
                shutil.rmtree(left)
            else:
                left.unlink(missing_ok=True)
        kept, partial = root / run, root / f".partial-{run}"
        if kept.exists() or kept.is_symlink():
            raise KeepRefused(f"{run} is kept already")
        renamed = False
        try:
            size = 0
            for name, source in sorted(sources.items()):
                if source.is_symlink() or not source.is_file():
                    raise KeepRefused(f"{name} is no regular file")
                size += source.stat().st_size
            if size > KEPT_BYTES:
                raise KeepRefused(f"{size} bytes are more than {KEPT_BYTES}")
            files: dict[str, dict[str, Any]] = {}
            partial.mkdir(mode=0o700)
            partial_resolved = partial.resolve()
            for name, source in sorted(sources.items()):
                copy = partial / name
                if not copy.resolve().is_relative_to(partial_resolved):
                    raise KeepRefused(f"unsafe kept path {name!r}")
                copy.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                files[name] = {"bytes": source.stat().st_size, "sha256": sha256_file(source)}
                shutil.copyfile(source, copy)
                copy.chmod(0o700 if name == "fos-lab" else 0o600)
                with copy.open("rb") as stream:
                    os.fsync(stream.fileno())
            existing_max_ns = 0
            for prev in kept_runs(root):
                try:
                    prev_ns = strict_json((prev / "index.json").read_text(encoding="utf-8"))["published_ns"]
                    if type(prev_ns) is int and prev_ns > existing_max_ns:
                        existing_max_ns = prev_ns
                except (OSError, ValueError, KeyError, TypeError, RecursionError):
                    pass
            published_ns = max(time.time_ns(), existing_max_ns + 1)
            index = json.dumps({"schema": KEPT_SCHEMA, "run": run, "tree": tree, "files": files,
                                "published_ns": published_ns}, sort_keys=True, indent=1, allow_nan=False) + "\n"
            with (partial / "index.json").open("x", encoding="utf-8") as stream:
                stream.write(index)
                stream.flush()
                os.fsync(stream.fileno())
            receipt = sha256_bytes(index.encode("utf-8"))
            for directory in [partial, *(p for p in partial.rglob("*") if p.is_dir())]:
                _sync_directory(directory)
            for place in (partial, kept):
                if place == kept:
                    os.rename(partial, kept)
                    renamed = True
                    _sync_directory(root)
                _, problems = check_kept_files(place, receipt)
                if problems:
                    raise KeepRefused(f"read back: {problems[0]['code']} {problems[0]['where']}")
        except (OSError, KeepRefused) as exc:
            if partial.exists():
                shutil.rmtree(partial)
            if renamed and kept.exists():
                retired = root / f".retired-{run}"
                os.rename(kept, retired)
                shutil.rmtree(retired)
            raise exc if isinstance(exc, KeepRefused) else KeepRefused(str(exc)) from exc
        # Only now may an older one go, and never the run we just published.
        for old in kept_runs(root)[KEPT_SETS:]:
            if old == kept:
                continue
            retired = root / f".retired-{old.name}"
            os.rename(old, retired)
            shutil.rmtree(retired)
        return kept, receipt


def kept_runs(root: Path) -> list[Path]:
    """The kept sets, the newest first. One that cannot be read counts as the oldest."""
    def age(kept: Path) -> int:
        try:
            published = strict_json((kept / "index.json").read_text(encoding="utf-8"))["published_ns"]
            return published if type(published) is int else 0
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return 0
    return sorted((p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")), key=age, reverse=True)


def read_manifest(capture: Path) -> dict[str, str]:
    """A capture's manifest. A name that is there twice is malformed."""
    raw = (capture / "capture_manifest.txt").read_bytes().decode("utf-8")
    if "\r" in raw:
        raise ValueError("malformed capture manifest")
    lines = raw[:-1].split("\n") if raw.endswith("\n") else (raw.split("\n") if raw else [])
    rows = [line.split("=", 1) for line in lines]
    if any(len(row) != 2 or not row[0] for row in rows) or len({row[0] for row in rows}) != len(rows):
        raise ValueError("malformed capture manifest")
    return dict(rows)


def judge_kept_run(
    kept: Path,
    *,
    receipt: str | None,
    expected_run: str | None = None,
    expected_tree: str | None = None,
    fos_lab: Path | None = None,
) -> dict[str, Any]:
    """Judge a kept run from its files alone. Only this makes one eligible, and only with its receipt."""
    index, problems = check_kept_files(kept, receipt)
    run = expected_run if expected_run is not None else index.get("run")
    tree = expected_tree if expected_tree is not None else index.get("tree")
    unavailable: list[dict[str, str]] = []
    captures = comparisons = 0

    def problem(code: str, where: str, detail: str = "", to: list[dict[str, str]] = problems) -> None:
        to.append({"code": code, "where": where, "detail": lab06.scrub_public_text(detail, max_len=160)})

    kept_resolved = kept.resolve()

    def is_safe_regular(path: Path) -> bool:
        try:
            return not path.is_symlink() and path.is_file() and path.resolve().is_relative_to(kept_resolved)
        except OSError:
            return False

    events_file = kept / "events.jsonl"
    if not is_safe_regular(events_file):
        problem("KEPT_FILE_IRREGULAR", "events.jsonl", "events.jsonl is not a regular file inside kept run")
        result = reconcile_events_bytes(b"", expected_run=run, expected_tree=tree)
    else:
        try:
            result = reconcile_events_jsonl(events_file, expected_run=run, expected_tree=tree)
        except OSError as exc:
            problem("KEPT_FILE_CHANGED", "events.jsonl", str(exc))
            result = reconcile_events_bytes(b"", expected_run=run, expected_tree=tree)

    if index and not same_json([index.get("run"), index.get("tree")], [run, tree]):
        problem("KEPT_FOREIGN_RUN", "index.json", f"of run {index.get('run')}")

    # The producer records, against the files that they are about. The driver compared them with the
    # builds that it watched. The receipt stands for that, and without one nothing does.
    guests = {f"{arch}-{role}": kept / arch / capture / "guest.efi"
              for arch in ARCHES for capture, (_, role) in reversed(KEPT_CAPTURES.items())}
    role_paths = {**guests, "fos-lab": kept / "fos-lab",
                  **{role: kept / name for role, name in SCRIPT_ROLES.items()}}
    bound = receipt is not None and not problems
    producers: dict[str, str] = {}
    producer_file = kept / "producer.json"
    if not is_safe_regular(producer_file):
        problem("KEPT_FILE_IRREGULAR", "producer.json", "producer.json is not a regular file inside kept run")
    else:
        try:
            manifest = strict_json(producer_file.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict) or not isinstance(manifest.get("records"), list):
                raise ValueError("producer manifest missing records list")
            records = manifest["records"]
            observed = {r["role"]: r for r in records if isinstance(r, dict) and isinstance(r.get("role"), str)} if bound else None
            audit = verify_producer_manifest(manifest, role_paths, expected_tree=tree, observed=observed)
            producers = {r["role"]: r["executable_sha256"] for r in records
                         if isinstance(r, dict) and isinstance(r.get("role"), str)
                         and r["role"] in REQUIRED_PRODUCER_ROLES and is_nonzero_hex64(r.get("executable_sha256"))}
            if not same_json(manifest.get("run_id"), run):
                problem("KEPT_FOREIGN_PRODUCER", "producer.json", f"of run {manifest.get('run_id')}")
            for bad in audit["mismatched_artifacts"]:
                if bound or bad["error_code"] != "PRODUCER_OBSERVATION_MISSING":
                    problem(bad["error_code"], bad["role"], bad["detail"])
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            problem("PRODUCER_MANIFEST_UNREADABLE", "producer.json", str(exc))

    # Each row about a capture, against the capture.
    rows = {
        (r.get("arch"), r.get("case")): r
        for r in result["records"]
        if isinstance(r.get("arch"), str) and isinstance(r.get("case"), str)
    }
    checks: list[tuple[str, list[str], int, dict[str, Any]]] = []
    for arch in ARCHES:
        for name, (case, role) in KEPT_CAPTURES.items():
            where, row = f"{arch}/{name}", rows.get((arch, f"lab05-{arch}-{case}"), {})
            need = required_of_case(arch, f"lab05-{arch}-{case}", str(run), str(tree))
            guest = kept / where / "guest.efi"
            cap_manifest = kept / where / "capture_manifest.txt"
            orig_manifest = kept / arch / "orig_fault" / "capture_manifest.txt"
            pin_path = guests[f"{arch}-{role}"]
            if not all(is_safe_regular(p) for p in (guest, cap_manifest, orig_manifest, pin_path)):
                problem("KEPT_FILE_IRREGULAR", where, "capture file is not a regular file inside kept run")
                continue
            try:
                said = read_manifest(kept / where)
                said["manifest_sha256"] = sha256_file(cap_manifest)
                original = sha256_file(orig_manifest)
                pin = sha256_file(pin_path)
                if sha256_file(guest) != pin:
                    problem("KEPT_CAPTURE_FOREIGN", where, "another guest than the other captures of its role")
            except (OSError, ValueError) as exc:
                problem("KEPT_CAPTURE_UNREADABLE", where, str(exc))
                continue
            for field, value in (("run_id", run), ("candidate_tree", tree), ("arch", arch),
                                 ("attempt_id", need["attempt"]), ("capture_origin", "qemu_tcg_icount")):
                if not same_json(said.get(field), value):
                    problem("KEPT_CAPTURE_FOREIGN", where, f"{field}={said.get(field)}")
            digests = row.get("digests")
            if not isinstance(digests, dict):
                problem("KEPT_ROW_MISMATCH", where, "row is missing capture digests")
            else:
                for field in CAPTURE_DIGESTS:
                    if not is_nonzero_hex64(said.get(field)) or not same_json(digests.get(field), said.get(field)):
                        problem("KEPT_ROW_MISMATCH", where, f"{field} of the row is not the capture's")
            fw_sha = said.get("firmware_sha256")
            if not is_nonzero_hex64(fw_sha):
                problem("KEPT_CAPTURE_FOREIGN", where, "invalid firmware_sha256")
                continue
            pins = ["--arch", arch, "--tree", str(tree), "--guest-sha256", pin,
                    "--firmware-sha256", fw_sha]
            clean, decoy = name == "clean_control", name == "real_decoy"
            verdict = {"run_id": run, "attempt_id": need["attempt"], "manifest_sha256": said["manifest_sha256"],
                       "reproduced_twice": True, "checkpoint_reproduced": True, "replay_gap": None,
                       "guest_verdict": "passed" if clean else "failed_observed",
                       "violated_transition": None if clean else need["expected"].get(
                           "decoy_transition", f"StageOutOfOrder:{arch}:expected_handoff_got_ready")}
            checks.append((where, ["verify-qemu-capture", str(kept / where), *pins,
                                   *(["--allow-pass"] if clean else [])], 0, verdict))
            if decoy or name == "minimized_fault":
                agree = {"code": need["expected"]["min_check_code"]} if decoy else {
                    **need["expected"], "replay_gap": None, "original_manifest_sha256": original,
                    "minimized_manifest_sha256": said["manifest_sha256"]}
                checks.append((f"{arch}/orig_fault against {name}",
                               ["verify-qemu-minimization", str(kept / arch / "orig_fault"), str(kept / where), *pins],
                               1 if decoy else 0, agree))

    # The verifier of the set runs only if the receipt vouches for it.
    verifier = fos_lab if fos_lab is not None else (kept / "fos-lab" if bound and not problems else None)
    if verifier is None:
        problem("VERIFIER_UNAVAILABLE", "fos-lab", "the captures were not read again", unavailable)
        checks = []

    def ask(check: tuple[str, list[str], int, dict[str, Any]]) -> tuple[int, dict[str, Any]] | Exception:
        try:
            return run_fos_lab(verifier, check[1], timeout=120.0)
        except (OSError, subprocess.SubprocessError) as exc:
            return exc

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for (where, args, want_rc, want), answer in zip(checks, pool.map(ask, checks)):
            if isinstance(answer, Exception):
                problem("VERIFIER_DID_NOT_RUN", where, type(answer).__name__, unavailable)
                continue
            rc, got = answer
            wrong = [k for k, v in want.items() if not isinstance(got, dict) or not same_json(got.get(k), v)]
            if type(rc) is not int or rc != want_rc or not isinstance(got, dict) or wrong:
                code_str = got.get("code") if isinstance(got, dict) else None
                problem("CAPTURE_REFUSED", where, f"exit {rc}, {code_str}, {' '.join(wrong)}")
            elif args[0] == "verify-qemu-capture":
                captures += 1
            else:
                comparisons += 1

    expired = bool(index) and time.time_ns() - index["published_ns"] > KEPT_SECONDS * 10**9
    if problems:
        binding = "refused"
    elif receipt is None:
        binding = "no-receipt"
    elif unavailable or captures != 2 * len(KEPT_CAPTURES) or comparisons != 2 * len(ARCHES):
        binding = "unread-captures"
    else:
        binding = "expired" if expired else "verified"
    if problems:
        result.update(status="failed", exit_code=1)
    elif result["status"] == "passed" and binding != "verified":
        result.update(status="did-not-run", exit_code=2)
    result.update(
        evidence_binding=binding, binding_problems=problems + unavailable, captures_verified=captures,
        comparisons_verified=comparisons, run=run, tree=tree, producers=producers,
        promotion_eligible=result["status"] == "passed" and binding == "verified",
    )
    return result


def public_report(rec: dict[str, Any], *, run: str | None, tree: str | None) -> dict[str, Any]:
    """What the offline reader prints: no rows and no paths, and long lists cut with their length beside them."""
    listed = 20
    max_cases = max(len(EXPECTED_DRILL_CASES), listed)
    report = {k: v for k, v in rec.items() if k != "records"}
    for name in ("contradicted_rows", "unproven_rows", "binding_problems"):
        if name in report:
            report[f"{name}_count"] = len(report[name])
            report[name] = _scrub_nested(report[name][:listed])
    for name in ("foreign_run_rows", "foreign_tree_rows", "unexpected_or_duplicate_cases"):
        if name in report:
            report[name] = _scrub_nested(report[name][:listed])
    for name in ("passed_cases", "failed_cases", "did_not_run_cases", "missing_expected_cases"):
        if name in report:
            report[name] = _scrub_nested(report[name][:max_cases])
    for name in ("first_recording_error", "first_failed_case"):
        if name in report and report[name] is not None:
            report[name] = _scrub_nested(report[name])
    states: dict[tuple[str, str], str] = {}
    for row in rec["records"]:
        states.setdefault((str(row.get("arch")), str(row.get("case"))), str(row.get("status")))
    for state in ("contradicted", "unproven"):
        for row in rec[f"{state}_rows"]:
            states[(row["arch"], row["case"])] = state
    counts: dict[str, dict[str, Any]] = {}
    for arch, case in EXPECTED_DRILL_CASES:
        group = counts.setdefault(arch, {"embedding": "Simulated" if arch == "host-simulated" else "NativeQemuTcg",
                                         "expected": 0, "passed": 0})
        group["expected"] += 1
        state = states.get((arch, case), "missing")
        if state not in ("passed", "failed", "did-not-run", "contradicted", "unproven"):
            state = "missing"
        group[state] = group.get(state, 0) + 1
    first = next((found for found in (
        rec["first_recording_error"], rec["first_failed_case"], *rec["contradicted_rows"][:1],
        *rec.get("binding_problems", [])[:1], *rec["unproven_rows"][:1],
        *({"case": case, "field": "missing"} for case in rec["missing_expected_cases"][:1]),
    ) if found), None)
    replay = ["python3", "-IB", "scripts/lab05_qemu_replay.py", "--reconcile", "<kept run>", "--receipt", "<receipt>"]
    for option, value, valid in (("--expected-run", run, run is not None and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run)),
                                 ("--expected-tree", tree, is_nonzero_hex40(tree))):
        replay += [option, value] if valid else []
    handled_keys = {
        "contradicted_rows", "unproven_rows", "binding_problems",
        "foreign_run_rows", "foreign_tree_rows", "unexpected_or_duplicate_cases",
        "passed_cases", "failed_cases", "did_not_run_cases", "missing_expected_cases",
        "first_recording_error", "first_failed_case", "counts",
        "contradicted_rows_count", "unproven_rows_count", "binding_problems_count",
    }
    for k, v in list(report.items()):
        if k in handled_keys:
            continue
        if isinstance(v, list):
            report[k] = _scrub_nested(v[:listed])
        elif isinstance(v, (str, dict)):
            report[k] = _scrub_nested(v)
    report.update(run=_scrub_nested(run), tree=_scrub_nested(tree), counts=counts,
                  first_divergence=_scrub_nested(first), replay_cmd=" ".join(replay))
    return report


def run_fos_lab(fos_lab_bin: Path, args: list[str], timeout: float = 30.0) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [str(fos_lab_bin), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    payload: dict[str, Any] = {}
    for line in reversed(proc.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = strict_json(line)
            except (ValueError, RecursionError):
                break
            if isinstance(parsed, dict):
                payload = parsed
            break
    return proc.returncode, payload


def copy_capture_dir(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst)
    return dst


def rewrite_manifest_field(capture_dir: Path, key: str, value: str) -> None:
    if not key or "\n" in key or "\r" in key or "=" in key or "\n" in value or "\r" in value:
        raise ValueError("invalid manifest field key or value")
    mf = capture_dir / "capture_manifest.txt"
    raw = mf.read_bytes().decode("utf-8")
    if "\r" in raw:
        raise ValueError("malformed capture manifest")
    lines = raw[:-1].split("\n") if raw.endswith("\n") else (raw.split("\n") if raw else [])
    out: list[str] = []
    replaced = False
    for line in lines:
        if line.startswith(f"{key}="):
            out.append(f"{key}={value}")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        out.append(f"{key}={value}")
    mf.write_text("\n".join(out) + "\n", encoding="utf-8")


def workload_to_permitted_inputs(attempt_id: str, workload: list[str]) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = [("boot_cfg", f"attempt={attempt_id}")]
    for line in workload:
        items.append(WORKLOAD_TO_INPUT[line])
    return items


def ddmin_qemu_workload(
    arch: str,
    fault_efi: Path,
    fos_lab_bin: Path,
    base_dir: Path,
    attempt_prefix: str,
    tree: str,
    run_id: str,
    initial_workload: list[str],
    expected_transition: str,
    timeout_sec: float,
    *,
    expected_fault_sha256: str | None = None,
    expected_fw_sha256: str | None = None,
) -> dict[str, Any]:
    """Minimize permitted workload by RE-RECORDING each candidate under real QEMU TCG (`fos-bh532`)."""
    current = list(initial_workload)
    n = 2
    candidate_seq = 0
    re_recorded_candidates = 0
    rejected_decoys = 0
    rejected_clean = 0
    cache: dict[tuple[str, ...], bool] = {}

    def test_candidate(cand: list[str]) -> bool:
        nonlocal candidate_seq, re_recorded_candidates, rejected_decoys, rejected_clean
        key = tuple(cand)
        if key in cache:
            return cache[key]
        candidate_seq += 1
        re_recorded_candidates += 1
        c_attempt = f"{attempt_prefix}-cand-{candidate_seq}"
        c_dir = base_dir / f"cand_{candidate_seq:02d}"
        rec = lab06.record_qemu_tcg_capture(
            c_dir,
            arch,
            fault_efi,
            c_attempt,
            candidate_tree=tree,
            run_id=run_id,
            seed=77,
            fault_policy="lab_boot_order_v1",
            workload_lines=cand,
            permitted_inputs=workload_to_permitted_inputs(c_attempt, cand),
            clearance="Operator",
            timeout_sec=timeout_sec,
        )
        if type(rec.get("exit_code")) is not int or rec["exit_code"] != 0:
            cache[key] = False
            return False
        verify_args = ["verify-qemu-capture", str(c_dir), "--arch", arch, "--tree", tree, "--allow-pass"]
        if expected_fault_sha256:
            verify_args.extend(["--guest-sha256", expected_fault_sha256])
        if expected_fw_sha256:
            verify_args.extend(["--firmware-sha256", expected_fw_sha256])
        rc, verified = run_fos_lab(fos_lab_bin, verify_args)
        if type(rc) is not int or rc != 0:
            cache[key] = False
            return False
        violated = verified.get("violated_transition")
        matched = violated == expected_transition
        if not matched:
            if verified.get("guest_verdict") == "passed":
                rejected_clean += 1
            else:
                rejected_decoys += 1
        cache[key] = matched
        return matched

    while len(current) >= 2:
        length = len(current)
        chunk_size = (length + n - 1) // n
        reduced = False

        start = 0
        while start < length:
            end = min(start + chunk_size, length)
            sub = current[start:end]
            if sub and len(sub) < length and test_candidate(sub):
                current = sub
                n = 2
                reduced = True
                break
            start = end
        if reduced:
            continue

        start = 0
        while start < length:
            end = min(start + chunk_size, length)
            comp = current[:start] + current[end:]
            if comp and len(comp) < length and test_candidate(comp):
                current = comp
                n = max(n - 1, 2)
                reduced = True
                break
            start = end
        if reduced:
            continue

        if n >= length:
            break
        n = min(n * 2, length)

    return {
        "minimized_workload": current,
        "re_recorded_candidates": re_recorded_candidates,
        "rejected_decoys": rejected_decoys,
        "rejected_clean": rejected_clean,
    }


def _merge_stage_status(current: str, observed: str | None) -> str:
    if observed == "failed" or current == "failed":
        return "failed"
    if observed == "passed":
        return "passed"
    return current


def run_arch_drill(
    arch: str,
    clean_efi: Path,
    fault_efi: Path,
    fos_lab_bin: Path,
    scratch: Path,
    tree: str,
    run_id: str,
    timeout_sec: float,
    journal: EventJournal,
    *,
    bound_clean_sha256: str | None = None,
    bound_fault_sha256: str | None = None,
    expected_fw_sha256: str | None = None,
) -> dict[str, Any]:
    arch_dir = scratch / arch
    arch_dir.mkdir(parents=True, exist_ok=True)
    expected_transition = f"StageOutOfOrder:{arch}:expected_handoff_got_ready"
    actual_replays = 0
    failed_cases: list[str] = []
    did_not_run_cases: list[str] = []

    arch_stages: dict[str, str] = {
        "capture": "did-not-run",
        "cold_replay": "did-not-run",
        "checkpoint_capture": "did-not-run",
        "checkpoint_restore": "did-not-run",
        "reduction": "did-not-run",
    }

    def update_arch_stages(rec: dict[str, Any]) -> None:
        st = rec.get("stage_statuses")
        if isinstance(st, dict):
            for k in ("capture", "cold_replay", "checkpoint_capture", "checkpoint_restore"):
                arch_stages[k] = _merge_stage_status(arch_stages[k], st.get(k))

    def record_event(
        case_name: str,
        attempt: str,
        expected: dict[str, Any],
        observed: dict[str, Any],
        status: str,
        elapsed_ms: int,
        replay_cmd: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        if status == "failed":
            failed_cases.append(case_name)
        elif status == "did-not-run":
            did_not_run_cases.append(case_name)
        row: dict[str, Any] = {
            "run": run_id,
            "tree": tree,
            "arch": arch,
            "attempt": attempt,
            "case": case_name,
            "status": status,
            "evidence_class": "NativeQemuTcg",
            "expected": expected,
            "observed": observed,
            "oracle_version": lab06.ORACLE_V2,
            "oracle_coverage_limit": lab06.ORACLE_COVERAGE_LIMIT,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": replay_cmd,
        }
        if extra:
            row.update(extra)
        journal.append(row)

    def _recording_failure_payload(rec: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        ff = rec.get("first_failure") if isinstance(rec.get("first_failure"), dict) else {}
        obs = {
            "record_status": rec.get("status"),
            "stage": rec.get("stage"),
            "error_code": rec.get("error_code"),
            "stage_statuses": rec.get("stage_statuses"),
            "counts": rec.get("counts"),
            "stages_observed": rec.get("stages_observed"),
            "qemu_returncode": ff.get("qemu_returncode"),
            "signal_name": ff.get("signal_name"),
            "scrubbed_context": ff.get("scrubbed_context") or rec.get("detail"),
            "diagnostic_classification": ff.get("diagnostic_classification"),
            "next_discriminating_probe": ff.get("next_discriminating_probe"),
            "replay_symptom_only": False,
        }
        extra = {
            "first_failure": ff,
            "stage_statuses": rec.get("stage_statuses"),
            "counts": rec.get("counts"),
            "digests": dict(rec.get("non_secret_digests") or {
                "manifest_sha256": rec.get("manifest_sha256"),
                "guest_binary_sha256": rec.get("guest_binary_sha256"),
                "firmware_sha256": rec.get("firmware_sha256"),
                "initial_disk_sha256": rec.get("initial_disk_sha256"),
                "snapshot_disk_sha256": rec.get("snapshot_disk_sha256"),
                "rr_log_sha256": rec.get("rr_log_sha256"),
                "rr_log_header_hex": rec.get("rr_log_header_hex"),
            }),
        }
        return obs, extra

    clean_sha = bound_clean_sha256 or (sha256_file(clean_efi) if clean_efi.is_file() else None)
    fault_sha = bound_fault_sha256 or (sha256_file(fault_efi) if fault_efi.is_file() else None)
    if expected_fw_sha256 is None:
        fw_p = lab06.find_edk2_firmware(arch)
        if fw_p is not None and Path(fw_p).is_file():
            expected_fw_sha256 = sha256_file(Path(fw_p))

    # 1. Clean control on normal fos-boot.efi
    t0 = time.monotonic()
    clean_attempt = f"lab05-clean-{arch}"
    clean_dir = arch_dir / "clean_control"
    clean_rec = lab06.record_qemu_tcg_capture(
        clean_dir, arch, clean_efi, clean_attempt,
        candidate_tree=tree, run_id=run_id, seed=77, fault_policy="none",
        timeout_sec=timeout_sec,
    )
    update_arch_stages(clean_rec)
    clean_status = "failed"
    clean_obs: dict[str, Any]
    clean_extra: dict[str, Any]
    if type(clean_rec.get("exit_code")) is int and clean_rec["exit_code"] == 0:
        actual_replays += 2
        v_args = ["verify-qemu-capture", str(clean_dir), "--arch", arch, "--tree", tree, "--allow-pass"]
        if clean_sha:
            v_args.extend(["--guest-sha256", clean_sha])
        if expected_fw_sha256:
            v_args.extend(["--firmware-sha256", expected_fw_sha256])
        rc, ver = run_fos_lab(fos_lab_bin, v_args)
        clean_obs = {
            "record_status": "passed",
            "verify_rc": rc,
            "guest_verdict": ver.get("guest_verdict"),
            "reproduced_twice": ver.get("reproduced_twice"),
            "checkpoint_reproduced": ver.get("checkpoint_reproduced"),
            "checkpoint_icount": ver.get("checkpoint_icount"),
            "verify_code": ver.get("code"),
        }
        clean_ok = (
            type(rc) is int
            and rc == 0
            and ver.get("guest_verdict") == "passed"
            and ver.get("reproduced_twice") is True
            and ver.get("checkpoint_reproduced") is True
            and type(ver.get("checkpoint_icount")) is int
            and ver["checkpoint_icount"] > 0
        )
        clean_status = "passed" if clean_ok else "failed"
        clean_extra = {
            "stage_statuses": clean_rec.get("stage_statuses"),
            "counts": clean_rec.get("counts"),
            "digests": dict(clean_rec.get("non_secret_digests") or {
                "manifest_sha256": clean_rec.get("manifest_sha256"),
                "guest_binary_sha256": clean_rec.get("guest_binary_sha256"),
            }),
        }
    else:
        clean_status = "did-not-run" if type(clean_rec.get("exit_code")) is int and clean_rec["exit_code"] == 2 else "failed"
        if clean_status == "failed":
            journal.latch_first_recording_error(
                arch=arch, case_name=f"lab05-{arch}-clean-control", attempt=clean_attempt, rec=clean_rec
            )
        clean_obs, clean_extra = _recording_failure_payload(clean_rec)

    record_event(
        f"lab05-{arch}-clean-control",
        clean_attempt,
        {"verify_rc": 0, "guest_verdict": "passed", "reproduced_twice": True, "checkpoint_reproduced": True},
        clean_obs,
        clean_status,
        int((time.monotonic() - t0) * 1000),
        f"fos-lab verify-qemu-capture <clean_dir> --arch {arch} --tree {tree} --allow-pass",
        extra=clean_extra,
    )

    # 2. Controlled guest boot-order fault capture (cold x2 + checkpoint restore)
    t0 = time.monotonic()
    orig_attempt = f"lab05-order-{arch}"
    orig_dir = arch_dir / "orig_fault"
    orig_workload = list(INITIAL_WORKLOAD)
    orig_rec = lab06.record_qemu_tcg_capture(
        orig_dir, arch, fault_efi, orig_attempt,
        candidate_tree=tree, run_id=run_id, seed=77, fault_policy="lab_boot_order_v1",
        workload_lines=orig_workload,
        permitted_inputs=workload_to_permitted_inputs(orig_attempt, orig_workload),
        clearance="Operator",
        timeout_sec=timeout_sec,
    )
    update_arch_stages(orig_rec)
    orig_ok = False
    orig_status = "failed"
    orig_ver: dict[str, Any] = {}
    orig_obs: dict[str, Any]
    orig_extra: dict[str, Any]
    if type(orig_rec.get("exit_code")) is int and orig_rec["exit_code"] == 0:
        actual_replays += 2
        v_args = ["verify-qemu-capture", str(orig_dir), "--arch", arch, "--tree", tree]
        if fault_sha:
            v_args.extend(["--guest-sha256", fault_sha])
        if expected_fw_sha256:
            v_args.extend(["--firmware-sha256", expected_fw_sha256])
        rc, orig_ver = run_fos_lab(fos_lab_bin, v_args)
        orig_ok = (
            type(rc) is int
            and rc == 0
            and orig_ver.get("guest_verdict") == "failed_observed"
            and orig_ver.get("violated_transition") == expected_transition
            and orig_ver.get("reproduced_twice") is True
            and orig_ver.get("checkpoint_reproduced") is True
            and type(orig_ver.get("checkpoint_icount")) is int
            and orig_ver["checkpoint_icount"] > 0
            and orig_rec.get("cold_error_code") == "StageOutOfOrder"
        )
        orig_status = "passed" if orig_ok else "failed"
        orig_obs = orig_ver
        orig_extra = {
            "checkpoint_icount": orig_rec.get("checkpoint_icount"),
            "first_bad_event_index": orig_ver.get("first_bad_event_index"),
            "stage_statuses": orig_rec.get("stage_statuses"),
            "counts": orig_rec.get("counts"),
            "digests": dict(orig_rec.get("non_secret_digests") or {
                "manifest_sha256": orig_rec.get("manifest_sha256"),
                "guest_binary_sha256": orig_rec.get("guest_binary_sha256"),
                "initial_disk_sha256": orig_rec.get("initial_disk_sha256"),
                "snapshot_disk_sha256": orig_rec.get("snapshot_disk_sha256"),
                "rr_log_sha256": orig_rec.get("rr_log_sha256"),
            }),
        }
    else:
        orig_status = "did-not-run" if type(orig_rec.get("exit_code")) is int and orig_rec["exit_code"] == 2 else "failed"
        if orig_status == "failed":
            journal.latch_first_recording_error(
                arch=arch, case_name=f"lab05-{arch}-orig-boot-order-capture", attempt=orig_attempt, rec=orig_rec
            )
        orig_obs, orig_extra = _recording_failure_payload(orig_rec)

    record_event(
        f"lab05-{arch}-orig-boot-order-capture",
        orig_attempt,
        {"guest_verdict": "failed_observed", "violated_transition": expected_transition, "reproduced_twice": True, "checkpoint_reproduced": True},
        orig_obs,
        orig_status,
        int((time.monotonic() - t0) * 1000),
        f"fos-lab verify-qemu-capture <orig_dir> --arch {arch} --tree {tree}",
        extra=orig_extra,
    )

    orig_manifest_exists = (orig_dir / "capture_manifest.txt").is_file()

    # If `orig_fault` failed or produced no manifest, DO NOT crash with FileNotFoundError!
    # Explicitly account for every dependent decoy, minimization, and tamper control as `did-not-run`
    # while keeping the already-persisted recording error intact.
    if not orig_ok or not orig_manifest_exists:
        dep_reason = "missing_orig_capture_manifest" if not orig_manifest_exists else "orig_capture_failed"
        record_event(
            f"lab05-{arch}-real-same-exit-decoy-rejected",
            orig_attempt,
            {"decoy_transition": f"BootStageFailed:{arch}:handoff:decoy_same_exit", "min_check_rc": 1, "min_check_code": "DIVERGENCE_MISMATCH"},
            {"reason": dep_reason, "dependent_on": f"lab05-{arch}-orig-boot-order-capture"},
            "did-not-run",
            0,
            f"fos-lab verify-qemu-minimization <orig_dir> <decoy_dir> --arch {arch} --tree {tree}",
            extra={"reason": dep_reason},
        )
        record_event(
            f"lab05-{arch}-minimized-executable-and-simulated-regression",
            orig_attempt,
            {
                "violated_transition": expected_transition,
                "original_input_count": 6,
                "minimized_input_count": 2,
                "reproduced_twice": True,
                "checkpoint_reproduced": True,
                "simulated_regression_extracted": True,
            },
            {"reason": dep_reason, "dependent_on": f"lab05-{arch}-orig-boot-order-capture"},
            "did-not-run",
            0,
            f"fos-lab verify-qemu-minimization <orig_dir> <min_dir> --arch {arch} --tree {tree}",
            extra={"reason": dep_reason},
        )
        for neg_name in NEGATIVE_CONTROL_NAMES:
            record_event(
                f"lab05-{arch}-neg-{neg_name}",
                f"{orig_attempt}-{neg_name}",
                {"dependent_on": f"lab05-{arch}-orig-boot-order-capture"},
                {"reason": dep_reason, "orig_manifest_present": orig_manifest_exists},
                "did-not-run",
                0,
                f"fos-lab verify-qemu-capture <neg_{neg_name}> --arch {arch} --tree {tree}",
                extra={"reason": dep_reason},
            )
        return {
            "arch": arch,
            "actual_replay_count": actual_replays,
            "original_inputs": 6,
            "minimized_inputs": None,
            "re_recorded_candidates": 0,
            "rejected_decoys": 0,
            "rejected_clean": 0,
            "violated_transition": expected_transition,
            "capture_status": arch_stages["capture"],
            "cold_replay_status": arch_stages["cold_replay"],
            "checkpoint_capture_status": arch_stages["checkpoint_capture"],
            "checkpoint_restore_status": arch_stages["checkpoint_restore"],
            "reduction_status": "did-not-run",
            "failed_cases": failed_cases,
            "did_not_run_cases": did_not_run_cases,
        }

    # 3. Same-exit-code decoy executed in REAL QEMU TCG and rejected by independent observer!
    t0 = time.monotonic()
    decoy_attempt = orig_attempt
    decoy_dir = arch_dir / "real_decoy"
    decoy_workload = ["decoy_refusal=decoy_same_exit"]
    decoy_rec = lab06.record_qemu_tcg_capture(
        decoy_dir, arch, fault_efi, decoy_attempt,
        candidate_tree=tree, run_id=run_id, seed=77, fault_policy="lab_boot_order_v1",
        workload_lines=decoy_workload,
        permitted_inputs=workload_to_permitted_inputs(decoy_attempt, decoy_workload),
        clearance="Operator",
        timeout_sec=timeout_sec,
    )
    update_arch_stages(decoy_rec)
    decoy_status = "failed"
    decoy_obs: dict[str, Any]
    decoy_extra: dict[str, Any] = {}
    if type(decoy_rec.get("exit_code")) is int and decoy_rec["exit_code"] == 0:
        actual_replays += 2
        v_args = ["verify-qemu-capture", str(decoy_dir), "--arch", arch, "--tree", tree]
        if fault_sha:
            v_args.extend(["--guest-sha256", fault_sha])
        if expected_fw_sha256:
            v_args.extend(["--firmware-sha256", expected_fw_sha256])
        rc_dv, dv = run_fos_lab(fos_lab_bin, v_args)
        dm_args = ["verify-qemu-minimization", str(orig_dir), str(decoy_dir), "--arch", arch, "--tree", tree]
        if fault_sha:
            dm_args.extend(["--guest-sha256", fault_sha])
        if expected_fw_sha256:
            dm_args.extend(["--firmware-sha256", expected_fw_sha256])
        rc_dm, dm = run_fos_lab(fos_lab_bin, dm_args)
        decoy_obs = {
            "decoy_verify_rc": rc_dv,
            "decoy_transition": dv.get("violated_transition"),
            "min_check_rc": rc_dm,
            "min_check_code": dm.get("code"),
        }
        decoy_ok = (
            type(rc_dv) is int
            and rc_dv == 0
            and dv.get("violated_transition") == f"BootStageFailed:{arch}:handoff:decoy_same_exit"
            and type(rc_dm) is int
            and rc_dm == 1
            and dm.get("code") == "DIVERGENCE_MISMATCH"
        )
        decoy_status = "passed" if decoy_ok else "failed"
        decoy_extra = {
            "stage_statuses": decoy_rec.get("stage_statuses"),
            "counts": decoy_rec.get("counts"),
            "digests": dict(decoy_rec.get("non_secret_digests") or {}),
        }
    else:
        decoy_status = "did-not-run" if type(decoy_rec.get("exit_code")) is int and decoy_rec["exit_code"] == 2 else "failed"
        if decoy_status == "failed":
            journal.latch_first_recording_error(
                arch=arch, case_name=f"lab05-{arch}-real-same-exit-decoy-rejected", attempt=decoy_attempt, rec=decoy_rec
            )
        decoy_obs, decoy_extra = _recording_failure_payload(decoy_rec)
    record_event(
        f"lab05-{arch}-real-same-exit-decoy-rejected",
        decoy_attempt,
        {"decoy_transition": f"BootStageFailed:{arch}:handoff:decoy_same_exit", "min_check_rc": 1, "min_check_code": "DIVERGENCE_MISMATCH"},
        decoy_obs,
        decoy_status,
        int((time.monotonic() - t0) * 1000),
        f"fos-lab verify-qemu-minimization <orig_dir> <decoy_dir> --arch {arch} --tree {tree}",
        extra=decoy_extra or None,
    )

    # 4. Real ddmin workload minimization by RE-RECORDING each candidate under QEMU TCG!
    t0 = time.monotonic()
    min_attempt = orig_attempt
    min_dir = arch_dir / "minimized_fault"
    dd = ddmin_qemu_workload(
        arch, fault_efi, fos_lab_bin, arch_dir / "ddmin_candidates",
        f"lab05-dd-{arch}", tree, run_id, orig_workload, expected_transition, timeout_sec,
        expected_fault_sha256=fault_sha,
        expected_fw_sha256=expected_fw_sha256,
    )
    actual_replays += dd["re_recorded_candidates"] * 2
    min_workload = dd["minimized_workload"]
    min_rec = lab06.record_qemu_tcg_capture(
        min_dir, arch, fault_efi, min_attempt,
        candidate_tree=tree, run_id=run_id, seed=77, fault_policy="lab_boot_order_v1",
        workload_lines=min_workload,
        permitted_inputs=workload_to_permitted_inputs(min_attempt, min_workload),
        clearance="Operator",
        timeout_sec=timeout_sec,
    )
    update_arch_stages(min_rec)
    min_ok = False
    min_status = "failed"
    min_ver: dict[str, Any] = {}
    min_obs: dict[str, Any]
    min_extra: dict[str, Any]
    if type(min_rec.get("exit_code")) is int and min_rec["exit_code"] == 0:
        actual_replays += 2
        min_args = ["verify-qemu-minimization", str(orig_dir), str(min_dir), "--arch", arch, "--tree", tree]
        if fault_sha:
            min_args.extend(["--guest-sha256", fault_sha])
        if expected_fw_sha256:
            min_args.extend(["--firmware-sha256", expected_fw_sha256])
        rc_m, min_ver = run_fos_lab(fos_lab_bin, min_args)
        min_ok = (
            type(rc_m) is int
            and rc_m == 0
            and min_ver.get("violated_transition") == expected_transition
            and type(min_ver.get("original_input_count")) is int
            and min_ver["original_input_count"] == 6
            and type(min_ver.get("minimized_input_count")) is int
            and min_ver["minimized_input_count"] == 2
            and min_ver.get("reproduced_twice") is True
            and min_ver.get("checkpoint_reproduced") is True
            and min_ver.get("simulated_regression_extracted") is True
            and min_ver.get("replay_gap") is None
            and dd["re_recorded_candidates"] > 0
        )
        min_status = "passed" if min_ok else "failed"
        arch_stages["reduction"] = min_status
        min_obs = {
            **min_ver,
            "re_recorded_candidates": dd["re_recorded_candidates"],
            "rejected_decoys": dd["rejected_decoys"],
            "rejected_clean": dd["rejected_clean"],
        }
        min_extra = {
            "checkpoint_icount": min_rec.get("checkpoint_icount"),
            "stage_statuses": min_rec.get("stage_statuses"),
            "counts": min_rec.get("counts"),
            "digests": dict(min_rec.get("non_secret_digests") or {}),
        }
    else:
        min_status = "did-not-run" if type(min_rec.get("exit_code")) is int and min_rec["exit_code"] == 2 else "failed"
        arch_stages["reduction"] = min_status
        if min_status == "failed":
            journal.latch_first_recording_error(
                arch=arch, case_name=f"lab05-{arch}-minimized-executable-and-simulated-regression", attempt=min_attempt, rec=min_rec
            )
        min_obs, min_extra = _recording_failure_payload(min_rec)
        min_obs["re_recorded_candidates"] = dd["re_recorded_candidates"]

    record_event(
        f"lab05-{arch}-minimized-executable-and-simulated-regression",
        min_attempt,
        {
            "violated_transition": expected_transition,
            "original_input_count": 6,
            "minimized_input_count": 2,
            "reproduced_twice": True,
            "checkpoint_reproduced": True,
            "simulated_regression_extracted": True,
        },
        min_obs,
        min_status,
        int((time.monotonic() - t0) * 1000),
        f"fos-lab verify-qemu-minimization <orig_dir> <min_dir> --arch {arch} --tree {tree}",
        extra=min_extra,
    )

    # 5. Real-artifact negative & tamper controls on copies of `<orig_dir>` and `<min_dir>`!
    neg_dir = arch_dir / "negatives"
    neg_dir.mkdir(parents=True, exist_ok=True)
    other_arch = "aarch64" if arch == "x86_64" else "x86_64"
    min_manifest_exists = (min_dir / "capture_manifest.txt").is_file()

    def run_neg(
        name: str,
        setup_fn,
        cli_args_fn,
        expected_rc: int,
        expected_code: str | None = None,
        extra_check=None,
        *,
        needs_min_manifest: bool = False,
    ) -> None:
        t_n = time.monotonic()
        if needs_min_manifest and not min_manifest_exists:
            record_event(
                f"lab05-{arch}-neg-{name}",
                f"{orig_attempt}-{name}",
                {"rc": expected_rc, "code": expected_code},
                {"reason": "missing_min_capture_manifest", "dependent_on": f"lab05-{arch}-minimized-executable-and-simulated-regression"},
                "did-not-run",
                0,
                f"fos-lab verify-qemu-minimization <neg_{name}> <min_dir> --arch {arch} --tree {tree}",
                extra={"reason": "missing_min_capture_manifest"},
            )
            return
        copy_d = copy_capture_dir(orig_dir, neg_dir / name)
        setup_fn(copy_d)
        args = cli_args_fn(copy_d)
        rc_n, pay_n = run_fos_lab(fos_lab_bin, args)
        ok_n = type(rc_n) is int and rc_n == expected_rc and same_json(pay_n.get("code"), expected_code)
        if ok_n and extra_check is not None:
            ok_n = bool(extra_check(pay_n))
        record_event(
            f"lab05-{arch}-neg-{name}",
            f"{orig_attempt}-{name}",
            {"rc": expected_rc, "code": expected_code},
            {
                "rc": rc_n,
                "code": pay_n.get("code"),
                "simulated_regression_extracted": pay_n.get("simulated_regression_extracted"),
                "replay_gap": pay_n.get("replay_gap"),
            },
            "passed" if ok_n else "failed",
            int((time.monotonic() - t_n) * 1000),
            f"fos-lab {' '.join(args)}",
        )

    run_neg(
        "generated-event-substitution",
        lambda d: rewrite_manifest_field(d, "capture_origin", "generated_fixture"),
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "GENERATED_EVENT_SUBSTITUTION",
    )

    def flip_file_byte(path: Path) -> None:
        b = bytearray(path.read_bytes())
        b[0] ^= 0xFF
        path.write_bytes(bytes(b))

    run_neg(
        "modified-disk",
        lambda d: flip_file_byte(d / "initial_disk.raw"),
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "PROVENANCE_DIGEST_MISMATCH",
    )
    run_neg(
        "modified-checkpoint",
        lambda d: flip_file_byte(d / "snapshot_disk.qcow2"),
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "PROVENANCE_DIGEST_MISMATCH",
    )

    def inject_input_gap(d: Path) -> None:
        in_p = d / "inputs.txt"
        gapped = "\n".join(l for l in in_p.read_text(encoding="utf-8").splitlines() if not l.startswith("seq=2|")) + "\n"
        in_p.write_text(gapped, encoding="utf-8")
        rewrite_manifest_field(d, "inputs_sha256", sha256_bytes(gapped.encode("utf-8")))

    run_neg(
        "input-sequence-gap",
        inject_input_gap,
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "INPUT_SEQUENCE_GAP",
    )
    run_neg(
        "wrong-architecture",
        lambda _d: None,
        lambda d: ["verify-qemu-capture", str(d), "--arch", other_arch, "--tree", tree],
        1, "ARCH_MISMATCH",
    )
    run_neg(
        "unauthorized-disclosure",
        lambda _d: None,
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree, "--clearance", "Public"],
        1, "ACCESS_REFUSED",
    )

    def inject_canary(d: Path) -> None:
        s_p = d / "serial_cold.txt"
        leaky = s_p.read_text(encoding="utf-8") + "CANARY_SECRET_DISCLOSURE\n"
        s_p.write_text(leaky, encoding="utf-8")
        rewrite_manifest_field(d, "serial_cold_sha256", sha256_bytes(leaky.encode("utf-8")))

    run_neg(
        "unredacted-canary",
        inject_canary,
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "UNREDACTED_SECRET",
    )
    run_neg(
        "public-fixture-key-external-exec",
        lambda d: rewrite_manifest_field(d, "guest_signing_authority", "public_fixture_key_external_exec"),
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "UNAUTHORIZED_EXTERNAL_EXECUTABLE",
    )
    run_neg(
        "stale-guest-binary",
        lambda _d: None,
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree, "--guest-sha256", "a" * 64],
        1, "STALE_GUEST_BINARY",
    )
    run_neg(
        "changed-oracle-rejects-old-defect",
        lambda _d: None,
        lambda d: [
            "verify-qemu-minimization", str(d), str(min_dir), "--arch", arch, "--tree", tree,
            "--oracle-version", lab06.ORACLE_V3_STRICT_GUARD,
        ],
        1, "ORACLE_VERSION_MISMATCH",
        needs_min_manifest=True,
    )
    run_neg(
        "smp-only-replay-gap-preserved",
        lambda d: rewrite_manifest_field(d, "replay_gap", "physical_smp_concurrency_unmodeled_in_single_vcpu_lab"),
        lambda d: ["verify-qemu-minimization", str(d), str(min_dir), "--arch", arch, "--tree", tree],
        0, None,
        extra_check=lambda p: (
            p.get("simulated_regression_extracted") is False
            and p.get("replay_gap") == "physical_smp_concurrency_unmodeled_in_single_vcpu_lab"
            and is_nonzero_hex64(p.get("original_manifest_sha256"))
            and p.get("original_manifest_sha256") == p.get("minimized_manifest_sha256")
        ),
        needs_min_manifest=True,
    )

    return {
        "arch": arch,
        "actual_replay_count": actual_replays,
        "original_inputs": 6,
        "minimized_inputs": len(min_workload) + 1 if min_ok else None,
        "re_recorded_candidates": dd["re_recorded_candidates"],
        "rejected_decoys": dd["rejected_decoys"],
        "rejected_clean": dd["rejected_clean"],
        "violated_transition": expected_transition,
        "capture_status": arch_stages["capture"],
        "cold_replay_status": arch_stages["cold_replay"],
        "checkpoint_capture_status": arch_stages["checkpoint_capture"],
        "checkpoint_restore_status": arch_stages["checkpoint_restore"],
        "reduction_status": arch_stages["reduction"],
        "failed_cases": failed_cases,
        "did_not_run_cases": did_not_run_cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.05/LAB.06 G1 dual-ISA QEMU TCG capture & reduction drill.")
    parser.add_argument("--build-export", nargs=3, metavar=("BASE", "TREE", "MODE"),
                        help="Build via bash scripts/check.sh [--staged] --lab05")
    parser.add_argument("--fos-lab", type=Path)
    parser.add_argument("--x86-clean-efi", type=Path)
    parser.add_argument("--arm-clean-efi", type=Path)
    parser.add_argument("--x86-fault-efi", type=Path)
    parser.add_argument("--arm-fault-efi", type=Path)
    parser.add_argument("--producer-manifest", type=Path, help="Candidate to compare against observed build results")
    parser.add_argument("--expected-tree", default=None, help="Expected 40-hex source tree SHA-1 for exact-tree admission")
    parser.add_argument("--expected-run", default=None, help="Expected run_id for standalone --reconcile verification")
    parser.add_argument("--reconcile", type=Path, default=None,
                        help="Judge a kept run (its directory), or list the cases of an events.jsonl file, and exit")
    parser.add_argument("--receipt", default=None, metavar="SHA256",
                        help="The receipt that the driver printed for the kept run. Without it no run is eligible")
    parser.add_argument(
        "--standalone-diagnostic",
        action="store_true",
        help="Run local inspection with explicitly unverified provenance (never promotion-eligible)",
    )
    parser.add_argument("--events", type=Path, default=None, help="Optional explicit events.jsonl output path")
    parser.add_argument("--timeout", type=float, default=35.0)
    parser.add_argument("--unit", action="store_true", help="Run self-contained unit tests for LAB.05 binding, retention, redaction, and crash recovery")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case) for case in (
            Lab05BindingAndRetentionTests, Lab05KeptEvidenceTests))
        runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
        res = runner.run(suite)
        return 0 if res.wasSuccessful() else 1

    if not (math.isfinite(args.timeout) and args.timeout > 0):
        parser.error("--timeout must be a positive finite number")

    if args.reconcile is not None:
        if args.receipt is not None and not is_nonzero_hex64(args.receipt):
            parser.error("--receipt takes 64 lowercase hex digits")
        if args.reconcile.is_dir():
            if args.standalone_diagnostic:
                parser.error("a standalone run is not kept: name its events.jsonl")
            rec = judge_kept_run(args.reconcile, receipt=args.receipt, expected_run=args.expected_run,
                                 expected_tree=args.expected_tree, fos_lab=args.fos_lab)
        else:
            rec = reconcile_events_jsonl(
                args.reconcile,
                require_exact_tree=not args.standalone_diagnostic,
                expected_run=args.expected_run,
                expected_tree=args.expected_tree,
                expected_cases=EXPECTED_DRILL_CASES,
            )
            rec["evidence_binding"] = "none"
            if rec["status"] == "passed" and not args.standalone_diagnostic:
                # A complete list of cases. Nothing in it can be read again.
                rec.update(status="did-not-run", exit_code=2)
        print(json.dumps(public_report(rec, run=args.expected_run or rec.get("run"),
                                       tree=args.expected_tree or rec.get("tree")), indent=2, sort_keys=True))
        return int(rec["exit_code"])

    run_id = f"lab05-qemu-{uuid.uuid4().hex[:8]}"
    env_tree = os.environ.get("FOS_SOURCE_TREE", "") or None
    tree = args.build_export[1] if args.build_export else (args.expected_tree or current_tree_sha())
    scratch = make_scratch_dir()
    observed = None
    products = {
        "x86_64-clean-efi": DEFAULT_CLEAN_EFI["x86_64"], "aarch64-clean-efi": DEFAULT_CLEAN_EFI["aarch64"],
        "x86_64-fault-efi": DEFAULT_FAULT_EFI["x86_64"], "aarch64-fault-efi": DEFAULT_FAULT_EFI["aarch64"],
        "fos-lab": DEFAULT_FOS_LAB,
    }
    if args.build_export:
        print(f"tree={tree} run={run_id} scratch={scratch}", file=sys.stderr, flush=True)
        try:
            if args.expected_tree is not None and args.expected_tree != tree:
                raise ValueError("requested tree differs from export")
            observed, products = build_from_export(args.build_export, scratch, run_id)
            manifest_path = scratch / "producer.json"
            with manifest_path.open("x", encoding="utf-8") as stream:
                json.dump(dict(schema=PRODUCER_MANIFEST_SCHEMA, tree=tree, run_id=run_id,
                               records=list(observed.values())), stream, sort_keys=True)
            if args.producer_manifest is None:
                args.producer_manifest = manifest_path
        except (BuildUnavailable, ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
            missing = isinstance(exc, (BuildUnavailable, FileNotFoundError, subprocess.TimeoutExpired))
            rc = 2 if missing else 1
            print(json.dumps(dict(run=run_id, tree=tree, exit_code=rc,
                                  status="did-not-run" if missing else "failed",
                                  evidence_class="StaticProducerAudit", promotion_eligible=False,
                                  exact_tree_admission="did-not-run" if missing else "refused",
                                  error_code="BUILD_UNAVAILABLE" if missing else "BUILD_REFUSED",
                                  detail=lab06.scrub_public_text(str(exc)), qualifies_hardware_or_unmodeled_smp=False)))
            return rc
    for role, option in PRODUCT_ROLES.items():
        if getattr(args, option) is None:
            setattr(args, option, products[role])
    role_paths = {r: getattr(args, option) for r, option in PRODUCT_ROLES.items()}
    role_paths.update({r: ROOT / p for r, p in SCRIPT_ROLES.items()})

    # 1. Check ALL tool/binary prerequisites fail-closed (missing -> exit 2 did-not-run).
    missing: list[str] = []
    for arch in ("x86_64", "aarch64"):
        if not lab06.probe_host_qemu(arch).get("available"):
            missing.append(lab06.QEMU_BINARIES[arch])
        if lab06.find_edk2_firmware(arch) is None:
            missing.append(f"edk2-{arch}-code.fd")
    if shutil.which("qemu-img") is None:
        missing.append("qemu-img")
    for label, p in role_paths.items():
        if not p.is_file():
            missing.append(f"{label}:{p.name}")

    if missing:
        if not args.build_export:
            shutil.rmtree(scratch, ignore_errors=True)
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "did-not-run",
                    "exit_code": 2,
                    "evidence_class": "NativeQemuTcg",
                    "exact_tree_admission": "did-not-run",
                    "promotion_eligible": False,
                    "missing_prerequisites": missing,
                    "qualifies_hardware_or_unmodeled_smp": False,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    events_path = args.events if args.events is not None else (scratch / "events.jsonl")
    first_error_path = events_path.with_name("first_recording_error.json")

    # 2. Independent producer admission BEFORE accepting exact-tree credit!
    producer_audit: dict[str, Any]
    if args.producer_manifest is not None:
        try:
            raw_manifest = strict_json(args.producer_manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as exc:
            raw_manifest = None
            producer_audit = {
                "admitted": False,
                "exact_tree_admission": "refused",
                "promotion_eligible": False,
                "expected_tree": args.expected_tree or tree,
                "error_code": "PRODUCER_MANIFEST_UNREADABLE",
                "mismatched_artifacts": [{"role": "manifest", "error_code": "PRODUCER_MANIFEST_UNREADABLE", "detail": type(exc).__name__}],
                "bound_digests": {r: sha256_file(p) for r, p in role_paths.items() if p.is_file()},
                "bound_records": {},
            }
        else:
            producer_audit = verify_producer_manifest(
                raw_manifest,
                role_paths,
                expected_tree=tree,
                env_source_tree=env_tree,
                observed=observed,
            )
        if producer_audit.get("expected_tree"):
            tree = producer_audit["expected_tree"]
    else:
        producer_audit = {
            "admitted": False,
            "exact_tree_admission": "unverified_standalone_diagnostic" if args.standalone_diagnostic else "refused",
            "promotion_eligible": False,
            "expected_tree": tree,
            "error_code": None if args.standalone_diagnostic else "PRODUCER_MANIFEST_MISSING",
            "mismatched_artifacts": (
                []
                if args.standalone_diagnostic
                else [{"role": "manifest", "error_code": "PRODUCER_MANIFEST_MISSING", "detail": "independent --producer-manifest required for exact-tree credit"}]
            ),
            "bound_digests": {r: sha256_file(p) for r, p in role_paths.items() if p.is_file()},
            "bound_records": {},
        }

    if args.standalone_diagnostic:
        exact_tree_admission = "unverified_standalone_diagnostic"
        promotion_eligible = False
    else:
        exact_tree_admission = str(producer_audit["exact_tree_admission"])
        promotion_eligible = bool(producer_audit["promotion_eligible"])

    journal = EventJournal(
        events_path,
        first_error_path,
        run_id=run_id,
        tree=tree,
        exact_tree_admission=exact_tree_admission,
        promotion_eligible=promotion_eligible,
    )

    # Refuse exact-tree run immediately if producer admission failed and NOT standalone diagnostic.
    if not args.standalone_diagnostic and not producer_audit["admitted"]:
        journal.append({
            "arch": "host",
            "attempt": "producer-admission",
            "case": "lab05-producer-admission",
            "status": "failed",
            "evidence_class": "StaticProducerAudit",
            "error_code": producer_audit["error_code"],
            "expected": {"admitted": True, "exact_tree_admission": "verified"},
            "observed": {
                "admitted": False,
                "error_code": producer_audit["error_code"],
                "mismatched_artifacts": producer_audit["mismatched_artifacts"],
            },
            "digests": producer_audit["bound_digests"],
            "elapsed_ms": 0,
            "replay_cmd": "python3 -IB scripts/lab05_qemu_replay.py --producer-manifest <manifest.json> --fos-lab <fos-lab>",
        })
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "failed",
                    "exit_code": 1,
                    "evidence_class": "StaticProducerAudit",
                    "exact_tree_admission": "refused",
                    "promotion_eligible": False,
                    "error_code": producer_audit["error_code"],
                    "mismatched_artifacts": producer_audit["mismatched_artifacts"],
                    "bound_digests": producer_audit["bound_digests"],
                    "events_jsonl": str(events_path),
                    "qualifies_hardware_or_unmodeled_smp": False,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1

    per_arch: dict[str, Any] = {}
    all_failed: list[str] = []
    all_did_not_run: list[str] = []
    old_ok = False
    interrupted_reason: str | None = None

    try:
        # 3. Retain and run the existing LAB.05 Simulated regression harness (`test_lab05_e2e.py`)!
        t_old = time.monotonic()
        old_proc = subprocess.run(
            [sys.executable, "-IB", str(ROOT / "scripts" / "test_lab05_e2e.py"), "--bin", str(args.fos_lab)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60.0, check=False,
        )
        old_data: dict[str, Any] = {}
        if old_proc.stdout.strip():
            try:
                parsed_old = strict_json(old_proc.stdout)
                if isinstance(parsed_old, dict):
                    old_data = parsed_old
            except (ValueError, RecursionError):
                old_data = {}
        old_ok = (
            old_proc.returncode == 0
            and old_data.get("status") == "passed"
            and type(old_data.get("cases_passed")) is int
            and old_data["cases_passed"] == 13
            and type(old_data.get("cases_failed")) is int
            and old_data["cases_failed"] == 0
        )
        if not old_ok:
            all_failed.append("old-lab05-simulated-regression")
        journal.append({
            "arch": "host-simulated",
            "attempt": "old-regression",
            "case": "old-lab05-simulated-regression",
            "status": "passed" if old_ok else "failed",
            "evidence_class": "Simulated",
            "expected": {"status": "passed", "cases_passed": 13, "cases_failed": 0},
            "observed": {
                "rc": old_proc.returncode,
                "status": old_data.get("status"),
                "cases_passed": old_data.get("cases_passed"),
                "cases_failed": old_data.get("cases_failed"),
            },
            "elapsed_ms": int((time.monotonic() - t_old) * 1000),
            "replay_cmd": "python3 -IB scripts/test_lab05_e2e.py --bin <fos-lab>",
        })

        for arch, c_efi, f_efi in (
            ("x86_64", args.x86_clean_efi, args.x86_fault_efi),
            ("aarch64", args.arm_clean_efi, args.arm_fault_efi),
        ):
            res = run_arch_drill(
                arch,
                c_efi,
                f_efi,
                args.fos_lab,
                scratch,
                tree,
                run_id,
                args.timeout,
                journal,
                bound_clean_sha256=producer_audit["bound_digests"].get(f"{arch}-clean-efi"),
                bound_fault_sha256=producer_audit["bound_digests"].get(f"{arch}-fault-efi"),
            )
            per_arch[arch] = res
            all_failed.extend(res["failed_cases"])
            all_did_not_run.extend(res["did_not_run_cases"])
    except BaseException as exc:
        interrupted_reason = f"{type(exc).__name__}: {lab06.scrub_public_text(str(exc))}"
        all_failed.append("driver-interrupted")
        journal.append({
            "arch": "host",
            "attempt": "interruption",
            "case": "driver-interrupted",
            "status": "failed",
            "evidence_class": "NativeQemuTcg",
            "error_code": "DRIVER_INTERRUPTED",
            "observed": {"reason": interrupted_reason},
            "elapsed_ms": 0,
            "replay_cmd": "python3 -IB scripts/lab05_qemu_replay.py --producer-manifest <manifest.json>",
        })

    reconciled = reconcile_events_jsonl(
        events_path,
        require_exact_tree=not args.standalone_diagnostic,
        expected_run=run_id,
        expected_tree=tree,
        expected_cases=EXPECTED_DRILL_CASES,
    )
    passed_count = len(reconciled["passed_cases"])
    failed_count = len(all_failed)
    dnr_count = len(all_did_not_run)
    both_replayed = (
        set(per_arch.keys()) == {"x86_64", "aarch64"}
        and all(per_arch[a]["actual_replay_count"] > 0 for a in ("x86_64", "aarch64"))
    )
    if interrupted_reason is not None or failed_count > 0 or reconciled["exit_code"] == 1:
        verdict = "failed"
        rc = 1
    elif dnr_count > 0 or not both_replayed or reconciled["exit_code"] == 2 or not reconciled["case_multiset_valid"]:
        verdict = "did-not-run"
        rc = 2
    else:
        verdict = "passed"
        rc = 0

    # Keep what the run can be judged from again, and let that judgement decide.
    kept: dict[str, Any] = {"path": None, "receipt": None, "evidence_binding": None}
    final_promotion_eligible = False
    if verdict == "passed" and not args.standalone_diagnostic:
        try:
            place, receipt = publish_kept_run(
                kept_root(), kept_sources(scratch, events_path, args.producer_manifest, args.fos_lab),
                run=run_id, tree=tree,
            )
            judged = judge_kept_run(place, receipt=receipt, expected_run=run_id, expected_tree=tree)
            kept.update(path=str(place), receipt=receipt, evidence_binding=judged["evidence_binding"],
                        problems=judged["binding_problems"], captures_verified=judged["captures_verified"],
                        comparisons_verified=judged["comparisons_verified"])
            verdict, rc = judged["status"], judged["exit_code"]
            final_promotion_eligible = promotion_eligible and judged["promotion_eligible"]
        except (KeepRefused, OSError) as exc:
            verdict, rc = "did-not-run", 2
            kept.update(evidence_binding="not-kept", problems=[
                {"code": "NOT_KEPT", "where": run_id, "detail": lab06.scrub_public_text(str(exc), max_len=160)}])
    cleanup_scratch_on_pass(scratch, events_path, rc, first_error_path=first_error_path)
    summary = {
        "run": run_id,
        "tree": tree,
        "status": verdict,
        "exit_code": rc,
        "evidence_class": "NativeQemuTcg+Simulated",
        "exact_tree_admission": exact_tree_admission,
        "promotion_eligible": final_promotion_eligible,
        "producer_audit": {
            "admitted": producer_audit["admitted"],
            "error_code": producer_audit["error_code"],
            "mismatched_artifacts": producer_audit["mismatched_artifacts"],
            "bound_digests": producer_audit["bound_digests"],
        },
        "first_recording_error": journal.first_recording_error,
        "oracle_version": lab06.ORACLE_V2,
        "oracle_coverage_limit": lab06.ORACLE_COVERAGE_LIMIT,
        "cases_total": reconciled["complete_count"],
        "cases_expected": reconciled["expected_count"],
        "cases_passed": passed_count,
        "cases_failed": failed_count,
        "cases_did_not_run": dnr_count,
        "failed_cases": all_failed,
        "did_not_run_cases": all_did_not_run,
        "old_regression_passed": old_ok,
        "per_arch": per_arch,
        "reconciled": {
            "status": reconciled["status"],
            "complete_count": reconciled["complete_count"],
            "expected_count": reconciled["expected_count"],
            "case_multiset_valid": reconciled["case_multiset_valid"],
            "run_tree_valid": reconciled["run_tree_valid"],
            "missing_expected_cases": reconciled["missing_expected_cases"],
            "unexpected_or_duplicate_cases": reconciled["unexpected_or_duplicate_cases"],
            "truncated_tail": reconciled["truncated_tail"],
            "metadata_seq_valid": reconciled["metadata_seq_valid"],
            "wall_clock_monotonic": reconciled["wall_clock_monotonic"],
            "contradicted_rows": reconciled["contradicted_rows"],
            "unproven_rows": reconciled["unproven_rows"],
        },
        "kept_run": kept,
        "events_jsonl": str(events_path),
        "first_recording_error_json": str(first_error_path) if first_error_path.is_file() else None,
        "qualifies_hardware_or_unmodeled_smp": False,
        "replay_cmd": ("bash scripts/check.sh " + ("--staged " if args.build_export[2] == "staged" else "")
                       + "--lab05") if args.build_export else redact_replay_cmd(
            "python3 -IB scripts/lab05_qemu_replay.py --producer-manifest <manifest.json> "
            "--fos-lab <fos-lab> --x86-clean-efi <x86-clean> --arm-clean-efi <arm-clean> "
            "--x86-fault-efi <x86-fault> --arm-fault-efi <arm-fault>"
        ),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


# ---------------------------------------------------------------------------
# Unit tests (`python3 -IB scripts/lab05_qemu_replay.py --unit -v`)
# ---------------------------------------------------------------------------

def _make_valid_producer_fixture(tmp: Path, tree: str = "a" * 40) -> tuple[dict[str, Any], dict[str, Path]]:
    tmp.mkdir(parents=True, exist_ok=True)
    role_paths: dict[str, Path] = {}
    records: list[dict[str, Any]] = []
    for idx, (role, spec) in enumerate(sorted(REQUIRED_PRODUCER_ROLES.items()), start=1):
        p = tmp / f"{role}.bin"
        p.write_bytes(f"fixture-payload-{role}-{tree}-{idx}\n".encode("utf-8"))
        role_paths[role] = p
        digest = sha256_file(p)
        if spec["kind"] == "verifier_script":
            records.append({
                "role": role,
                "producer_kind": "exported_tree_digest",
                "tree": tree,
                "arch": spec["arch"],
                "attempt": f"export-{role}-1",
                "tool": "git-export",
                "features": list(spec["expected_features"]),
                "executable_sha256": digest,
                "exported_tree_sha256": tree,
                "git_blob_sha1": git_blob_sha1_file(p),
            })
        else:
            records.append({
                "role": role,
                "producer_kind": "rch_clean_overlay_receipt",
                "tree": tree,
                "arch": spec["arch"],
                "attempt": f"rch-build-{role}-{idx}",
                "tool": "rch:cargo build --locked --offline",
                "features": list(spec["expected_features"]),
                "executable_sha256": digest,
                "rch_tree_sha256": tree,
                "rch_base_commit": "b" * 40,
                "rch_overlay_fingerprint": sha256_bytes(f"fp-{role}".encode()),
                "rch_worker": "trj",
                "rch_job_id": f"j-{1000 + idx}",
                "source_receipt_sha256": sha256_bytes(f"src-{role}".encode()),
            })
    manifest = {
        "schema": PRODUCER_MANIFEST_SCHEMA,
        "tree": tree,
        "run_id": "unit-run-01",
        "records": records,
    }
    return manifest, role_paths


@contextlib.contextmanager
def swapped(name: str, value: Any) -> Any:
    """Give a name of this file another value. `mock.patch` needs the module's name for that, and the landing
    gate loads the file without registering one."""
    before = globals()[name]
    globals()[name] = value
    try:
        yield
    finally:
        globals()[name] = before


def _unit_tmpdir() -> tempfile.TemporaryDirectory[str]:
    return tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None)


class Lab05BindingAndRetentionTests(unittest.TestCase):
    def test_rewriting_artifact_and_receipt_never_supplies_an_observation(self) -> None:
        with _unit_tmpdir() as td:
            tmp = Path(td)
            real, paths = _make_valid_producer_fixture(tmp)
            observed = {r["role"]: r for r in real["records"]}
            unbound = verify_producer_manifest(real, paths, expected_tree=real["tree"])
            self.assertFalse(unbound["admitted"])
            self.assertEqual(unbound["error_code"], "PRODUCER_OBSERVATION_MISSING")
            for role, original in paths.items():
                foreign = tmp / ("other-" + role)
                foreign.write_bytes(b"second tree " + original.read_bytes())
                edited = copy.deepcopy(real)
                row = next(r for r in edited["records"] if r["role"] == role)
                row["executable_sha256"] = sha256_file(foreign)
                if "git_blob_sha1" in row:
                    row["git_blob_sha1"] = git_blob_sha1_file(foreign)
                else:
                    row["source_receipt_sha256"] = sha256_bytes(foreign.read_bytes())
                for change in ("artifact", "receipt", "attempt"):
                    with self.subTest(role=role, change=change):
                        candidate = dict(paths)
                        if change == "artifact":
                            candidate[role] = foreign
                        else:
                            row["executable_sha256"] = sha256_file(original)
                        if change == "attempt":
                            row.update(observed[role], attempt="substituted")
                        result = verify_producer_manifest(
                            edited, candidate, expected_tree=real["tree"], observed=observed,
                        )
                        self.assertFalse(result["promotion_eligible"])
                        self.assertEqual(
                            [(m["role"], m["error_code"]) for m in result["mismatched_artifacts"]
                             if m["error_code"] == "PRODUCER_OBSERVATION_MISMATCH"],
                            [(role, "PRODUCER_OBSERVATION_MISMATCH")],
                        )
            # Bool/int/float confusion between candidate record and independent observation must never pass.
            typed_obs = copy.deepcopy(observed)
            typed_obs["fos-lab"]["schema_ver"] = 1
            typed_obs["fos-lab"]["zero_flag"] = 0
            for bad_key, bad_val in (("schema_ver", True), ("schema_ver", 1.0), ("zero_flag", False)):
                confused = copy.deepcopy(real)
                row = next(r for r in confused["records"] if r["role"] == "fos-lab")
                row["schema_ver"] = 1
                row["zero_flag"] = 0
                row[bad_key] = bad_val
                res = verify_producer_manifest(confused, paths, expected_tree=real["tree"], observed=typed_obs)
                self.assertFalse(res["promotion_eligible"], (bad_key, bad_val))
                self.assertIn(
                    ("fos-lab", "PRODUCER_OBSERVATION_MISMATCH"),
                    [(m["role"], m["error_code"]) for m in res["mismatched_artifacts"]],
                )
            malformed_obs = dict(observed, **{"fos-lab": None})
            res_none = verify_producer_manifest(real, paths, expected_tree=real["tree"], observed=malformed_obs)
            self.assertFalse(res_none["promotion_eligible"])
            self.assertIn(
                ("fos-lab", "PRODUCER_OBSERVATION_MISMATCH"),
                [(m["role"], m["error_code"]) for m in res_none["mismatched_artifacts"]],
            )

    def test_producer_binding_accepts_valid_independent_records_and_refuses_swaps(self) -> None:
        with _unit_tmpdir() as td:
            tmp = Path(td)
            manifest, role_paths = _make_valid_producer_fixture(tmp, tree="1" * 40)
            observed = {r["role"]: dict(r) for r in manifest["records"]}
            ok = verify_producer_manifest(manifest, role_paths, expected_tree="1" * 40,
                                          env_source_tree="1" * 40, observed=observed)
            self.assertTrue(ok["admitted"], ok)
            self.assertEqual(ok["exact_tree_admission"], "verified")
            self.assertTrue(ok["promotion_eligible"])

            # Swap x86_64 clean EFI with bytes from another valid revision while keeping claimed tree unchanged!
            role_paths["x86_64-clean-efi"].write_bytes(b"other-valid-revision-clean-efi-bytes\n")
            swapped = verify_producer_manifest(manifest, role_paths, expected_tree="1" * 40)
            self.assertFalse(swapped["admitted"])
            self.assertEqual(swapped["exact_tree_admission"], "refused")
            self.assertEqual(swapped["error_code"], "PRODUCER_DIGEST_MISMATCH")
            # Swap fos-lab and script-check-lab06 separately — judge names each exact role!
            manifest2, role_paths2 = _make_valid_producer_fixture(tmp / "s2", tree="1" * 40)
            role_paths2["fos-lab"].write_bytes(b"different-fos-lab-binary\n")
            swapped_bin = verify_producer_manifest(manifest2, role_paths2, expected_tree="1" * 40)
            self.assertFalse(swapped_bin["admitted"])
            self.assertTrue(
                any(m["role"] == "fos-lab" and m["error_code"] == "PRODUCER_DIGEST_MISMATCH"
                    for m in swapped_bin["mismatched_artifacts"])
            )

            manifest3, role_paths3 = _make_valid_producer_fixture(tmp / "s3", tree="1" * 40)
            role_paths3["script-check-lab06"].write_bytes(b"# tampered script\n")
            swapped_script = verify_producer_manifest(manifest3, role_paths3, expected_tree="1" * 40)
            self.assertFalse(swapped_script["admitted"])
            self.assertTrue(
                any(m["role"] == "script-check-lab06" and m["error_code"] == "PRODUCER_DIGEST_MISMATCH"
                    for m in swapped_script["mismatched_artifacts"])
            )

    def test_producer_binding_refuses_external_tag_rehashed_manifest_reused_id_and_wrong_features(self) -> None:
        with _unit_tmpdir() as td:
            tmp = Path(td)
            # 1. external_tag and rehashed_manifest cannot supply independent binding
            for bad_kind in ("external_tag", "rehashed_manifest", "self_reported"):
                manifest, role_paths = _make_valid_producer_fixture(tmp, tree="2" * 40)
                manifest["records"][0]["producer_kind"] = bad_kind
                res = verify_producer_manifest(manifest, role_paths, expected_tree="2" * 40)
                self.assertFalse(res["admitted"])
                self.assertEqual(res["error_code"], "PRODUCER_UNTRUSTED_BINDING")

            # 2. Reused build receipt & attempt identity across roles refused
            manifest, role_paths = _make_valid_producer_fixture(tmp, tree="3" * 40)
            by_role = {r["role"]: r for r in manifest["records"]}
            by_role["aarch64-clean-efi"]["rch_job_id"] = by_role["x86_64-clean-efi"]["rch_job_id"]
            by_role["aarch64-clean-efi"]["source_receipt_sha256"] = by_role["x86_64-clean-efi"]["source_receipt_sha256"]
            reused = verify_producer_manifest(manifest, role_paths, expected_tree="3" * 40)
            self.assertFalse(reused["admitted"])
            self.assertTrue(any(m["error_code"] == "PRODUCER_IDENTITY_REUSED" for m in reused["mismatched_artifacts"]))

            # 3. Wrong feature set (lab-boot-order on clean EFI) refused
            manifest, role_paths = _make_valid_producer_fixture(tmp, tree="4" * 40)
            by_role = {r["role"]: r for r in manifest["records"]}
            by_role["x86_64-clean-efi"]["features"] = ["lab-boot-order"]
            feat_bad = verify_producer_manifest(manifest, role_paths, expected_tree="4" * 40)
            self.assertFalse(feat_bad["admitted"])
            self.assertTrue(any(m["role"] == "x86_64-clean-efi" and m["error_code"] == "PRODUCER_FEATURES_MISMATCH"
                                for m in feat_bad["mismatched_artifacts"]))

            # 4. Identical clean and fault EFI bytes refused even if manifest claims both hashes
            manifest, role_paths = _make_valid_producer_fixture(tmp, tree="5" * 40)
            same_bytes = role_paths["x86_64-clean-efi"].read_bytes()
            role_paths["x86_64-fault-efi"].write_bytes(same_bytes)
            by_role = {r["role"]: r for r in manifest["records"]}
            by_role["x86_64-fault-efi"]["executable_sha256"] = sha256_bytes(same_bytes)
            coll = verify_producer_manifest(manifest, role_paths, expected_tree="5" * 40)
            self.assertFalse(coll["admitted"])
            self.assertTrue(any(m["error_code"] == "PRODUCER_ROLE_COLLISION" for m in coll["mismatched_artifacts"]))

            # 5. FOS_SOURCE_TREE mismatch refused (lab05-qemu-24bf95e4 regression!)
            manifest, role_paths = _make_valid_producer_fixture(tmp, tree="e" * 40)
            stale_env = verify_producer_manifest(manifest, role_paths, expected_tree="e" * 40, env_source_tree="b" * 40)
            self.assertFalse(stale_env["admitted"])
            self.assertEqual(stale_env["error_code"], "PRODUCER_TREE_MISMATCH")

    def test_scrub_public_text_redacts_qmp_argv_esc_secrets_and_spoofed_status(self) -> None:
        raw = (
            "\x1b[31mFAIL\x1b[0m Command ['qemu-system-x86_64', '-qmp', 'unix:/Volumes/SANDISK_SSD/qmp_rec.sock,server=on'] "
            "-drive file=/Users/secret/disk.raw --guest-sha256 deadbeef CANARY_TOKEN_99 BEARER topsecret123 "
            "FOS_BOOT:ready status=\"passed\" " + ("x" * 400)
        )
        cleaned = lab06.scrub_public_text(raw)
        self.assertLessEqual(len(cleaned), lab06.PUBLIC_CONTEXT_MAX_LEN)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("qmp_rec.sock", cleaned)
        self.assertNotIn("/Volumes/SANDISK_SSD", cleaned)
        self.assertNotIn("/Users/secret", cleaned)
        self.assertNotIn("CANARY_TOKEN_99", cleaned)
        self.assertNotIn("topsecret123", cleaned)
        self.assertNotIn("FOS_BOOT:", cleaned)
        self.assertNotIn('status="passed"', cleaned)

        # _scrub_nested must preserve valid hex digests/trees, yet scrub non-hex digest fields and rogue keys.
        good_nested = _scrub_nested({
            "tree": "a" * 40,
            "manifest_sha256": "b" * 64,
            "rr_log_header_hex": "e00000000000000c",
        })
        self.assertEqual(good_nested["tree"], "a" * 40)
        self.assertEqual(good_nested["manifest_sha256"], "b" * 64)
        self.assertEqual(good_nested["rr_log_header_hex"], "e00000000000000c")
        tainted_nested = _scrub_nested({
            "tree": "\x1b[31m/Users/private/dir CANARY_TOKEN_99 FOS_BOOT:ready " + ("z" * 400),
            "manifest_sha256": "BEARER topsecret123 /Volumes/SANDISK/qmp_rec.sock",
            "rr_log_header_hex": "CANARY_HDR_7 /Users/private/hdr",
            "/Users/private/key CANARY_KEY_7": "ok",
        })
        dumped = json.dumps(tainted_nested)
        for leaked in ("\x1b", "/Users/", "/Volumes/", "CANARY_TOKEN_99", "topsecret123", "CANARY_HDR_7", "CANARY_KEY_7", "FOS_BOOT:"):
            self.assertNotIn(leaked, dumped)
        self.assertLessEqual(len(tainted_nested["tree"]), lab06.PUBLIC_CONTEXT_MAX_LEN)
        redacted_cmd = redact_replay_cmd(
            "fos-lab --x -----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY----- FOS_BOOT:ready status=\"passed\""
        )
        self.assertNotIn("PRIVATE KEY", redacted_cmd)
        self.assertNotIn("FOS_BOOT:", redacted_cmd)
        self.assertNotIn('status="passed"', redacted_cmd)

    def test_missing_orig_manifest_retains_first_failure_without_crash_and_accounts_dependents(self) -> None:
        with _unit_tmpdir() as td:
            tmp = Path(td)
            events_path = tmp / "events.jsonl"
            first_err_path = tmp / "first_recording_error.json"
            clean_efi = tmp / "clean.efi"
            fault_efi = tmp / "fault.efi"
            fos_lab_bin = tmp / "fos-lab"
            clean_efi.write_bytes(b"clean-x86-efi-v1")
            fault_efi.write_bytes(b"fault-x86-efi-v1")
            fos_lab_bin.write_bytes(b"fake-fos-lab")

            journal = EventJournal(
                events_path,
                first_err_path,
                run_id="unit-run-crash-free",
                tree="a" * 40,
                exact_tree_admission="verified",
                promotion_eligible=True,
            )

            # Simulate the exact real failures from fos-dem2b notes:
            # 1) x86_64 clean_control fails at capture with unfinalized 00000000 rr header & no manifest/serial!
            # 2) x86_64 orig_fault fails at checkpoint_restore with SIGABRT (-6) & no manifest!
            def fake_record(capture_dir: Path, arch: str, efi_path: Path, attempt_id: str, **kwargs: Any) -> dict[str, Any]:
                capture_dir.mkdir(parents=True, exist_ok=True)
                efi_sha = sha256_file(efi_path)
                if "clean" in attempt_id:
                    return {
                        "status": "failed",
                        "exit_code": 1,
                        "stage": "capture",
                        "error_code": "UnfinalizedReplayLogHeader",
                        "stage_statuses": {
                            "capture": "failed",
                            "cold_replay": "did-not-run",
                            "checkpoint_capture": "did-not-run",
                            "checkpoint_restore": "did-not-run",
                        },
                        "first_failure": {
                            "stage": "capture",
                            "error_code": "UnfinalizedReplayLogHeader",
                            "qemu_returncode": -9,
                            "signal_name": "SIGKILL",
                            "scrubbed_context": "rc=-9 rr_header=0000000000000000",
                            "diagnostic_classification": "unfinalized_rr_log_header_qemu_terminated_before_replay_finish",
                            "next_discriminating_probe": "reproduce_x86_64_cold_record_and_verify_guest_clean_exit_before_deadline",
                            "replay_symptom_only": False,
                        },
                        "non_secret_digests": {
                            "guest_binary_sha256": efi_sha,
                            "rr_log_header_hex": "0000000000000000",
                            "manifest_sha256": None,
                        },
                        "counts": {"serial_bytes_observed": 0, "rr_log_bytes": 4096, "stages_observed_count": 0, "checkpoint_icount": 0},
                        "stages_observed": [],
                        "guest_binary_sha256": efi_sha,
                        "manifest_sha256": None,
                    }
                return {
                    "status": "failed",
                    "exit_code": 1,
                    "stage": "checkpoint_restore",
                    "error_code": "CheckpointRestoreFailed",
                    "stage_statuses": {
                        "capture": "passed",
                        "cold_replay": "passed",
                        "checkpoint_capture": "passed",
                        "checkpoint_restore": "failed",
                    },
                    "first_failure": {
                        "stage": "checkpoint_restore",
                        "error_code": "CheckpointRestoreFailed",
                        "qemu_returncode": -6,
                        "signal_name": "SIGABRT",
                        "scrubbed_context": "rc=-6 replay_read_clock abort",
                        "diagnostic_classification": "qemu_sigabrt_during_checkpoint_restore",
                        "next_discriminating_probe": "verify_aarch64_checkpoint_icount_and_clock_on_copied_qcow2_preserving_original",
                        "replay_symptom_only": False,
                    },
                    "non_secret_digests": {
                        "guest_binary_sha256": efi_sha,
                        "rr_log_header_hex": "e00000000000000c",
                        "manifest_sha256": None,
                    },
                    "counts": {"serial_bytes_observed": 803, "rr_log_bytes": 16384, "stages_observed_count": 2, "checkpoint_icount": 643009253},
                    "stages_observed": ["loader", "ready"],
                    "guest_binary_sha256": efi_sha,
                    "manifest_sha256": None,
                }

            with mock.patch.object(lab06, "record_qemu_tcg_capture", side_effect=fake_record), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value=None):
                res = run_arch_drill(
                    "x86_64", clean_efi, fault_efi, fos_lab_bin, tmp / "scratch",
                    "a" * 40, "unit-run-crash-free", 5.0, journal,
                    bound_clean_sha256=sha256_file(clean_efi),
                    bound_fault_sha256=sha256_file(fault_efi),
                )

            # ZERO FileNotFoundError! Clean + orig failed; decoy + minimized + 11 negatives = 13 did-not-run!
            self.assertEqual(len(res["failed_cases"]), 2)
            self.assertEqual(len(res["did_not_run_cases"]), 13)
            self.assertEqual(res["capture_status"], "failed")
            self.assertEqual(res["checkpoint_restore_status"], "failed")
            self.assertEqual(res["reduction_status"], "did-not-run")

            # First-failure precedence: clean_control's UnfinalizedReplayLogHeader stayed latched and persisted!
            self.assertIsNotNone(journal.first_recording_error)
            assert journal.first_recording_error is not None
            self.assertEqual(journal.first_recording_error["error_code"], "UnfinalizedReplayLogHeader")
            self.assertEqual(journal.first_recording_error["stage"], "capture")
            self.assertEqual(journal.first_recording_error["non_secret_digests"]["guest_binary_sha256"], sha256_file(clean_efi))
            self.assertEqual(journal.first_recording_error["non_secret_digests"]["rr_log_header_hex"], "0000000000000000")
            self.assertTrue(first_err_path.is_file())

            # Events were already flushed to disk and reconcile cleanly with first_recording_error preserved!
            rec = reconcile_events_jsonl(events_path, expected_cases=None)
            self.assertEqual(rec["status"], "failed")
            self.assertEqual(rec["exit_code"], 1)
            self.assertEqual(rec["complete_count"], 15)
            self.assertEqual(rec["first_recording_error"]["error_code"], "UnfinalizedReplayLogHeader")
            self.assertEqual(rec["first_recording_error"]["metadata_seq"], 1)

    def test_reconcile_detects_truncated_tail_and_verifies_metadata_seq_independent_of_wall_clock(self) -> None:
        with _unit_tmpdir() as td:
            tmp = Path(td)
            events_path = tmp / "events.jsonl"
            row1 = {
                "metadata_seq": 1,
                "recorded_wall_ns": 2_000_000_000,
                "run": "unit-run-trunc",
                "tree": "a" * 40,
                "case": "lab05-x86_64-clean-control",
                "arch": "x86_64",
                "status": "failed",
                "exact_tree_admission": "verified",
                "first_failure": {
                    "stage": "capture",
                    "error_code": "UnfinalizedReplayLogHeader",
                    "qemu_returncode": -9,
                    "signal_name": "SIGKILL",
                    "scrubbed_context": "rc=-9",
                    "diagnostic_classification": "unfinalized_rr_log_header_qemu_terminated_before_replay_finish",
                    "next_discriminating_probe": "probe",
                    "replay_symptom_only": False,
                },
            }
            # Deliberately move wall-clock BACKWARDS on row 2 while metadata_seq advances cleanly 1 -> 2!
            row2 = {
                "metadata_seq": 2,
                "recorded_wall_ns": 1_000_000_000,
                "run": "unit-run-trunc",
                "tree": "a" * 40,
                "case": "lab05-aarch64-clean-control",
                "arch": "aarch64",
                "status": "passed",
                "exact_tree_admission": "verified",
            }
            truncated_row3 = '{"metadata_seq":3,"case":"lab05-aarch64-orig","status":"pass'
            events_path.write_text(
                json.dumps(row1) + "\n" + json.dumps(row2) + "\n" + truncated_row3,
                encoding="utf-8",
            )
            rec = reconcile_events_jsonl(events_path, expected_run="unit-run-trunc", expected_tree="a" * 40)
            self.assertTrue(rec["truncated_tail"])
            self.assertEqual(rec["complete_count"], 2)
            self.assertTrue(rec["metadata_seq_valid"])
            self.assertFalse(rec["wall_clock_monotonic"])
            self.assertEqual(rec["status"], "failed")
            self.assertEqual(rec["exit_code"], 1)
            self.assertFalse(rec["promotion_eligible"])
            self.assertEqual(rec["first_recording_error"]["error_code"], "UnfinalizedReplayLogHeader")

            # Even if all earlier complete rows passed, a truncated tail NEVER synthesizes `"passed"`!
            events_path2 = tmp / "events_pass_then_trunc.jsonl"
            row1_ok = dict(row2, metadata_seq=1, case="lab05-x86_64-clean-control", arch="x86_64")
            events_path2.write_text(json.dumps(row1_ok) + "\n" + '{"metadata_seq":2,"status":"pas', encoding="utf-8")
            rec2 = reconcile_events_jsonl(events_path2, expected_run="unit-run-trunc", expected_tree="a" * 40)
            self.assertTrue(rec2["truncated_tail"])
            self.assertEqual(rec2["status"], "failed")
            self.assertEqual(rec2["exit_code"], 1)
            self.assertFalse(rec2["promotion_eligible"])

            # Standalone diagnostic NEVER earns promotion credit under exact-tree requirement!
            events_path3 = tmp / "events_standalone.jsonl"
            row_diag = dict(row1_ok, exact_tree_admission="unverified_standalone_diagnostic")
            events_path3.write_text(json.dumps(row_diag) + "\n", encoding="utf-8")
            rec3 = reconcile_events_jsonl(events_path3, require_exact_tree=True, expected_run="unit-run-trunc", expected_tree="a" * 40)
            self.assertEqual(rec3["status"], "failed")
            self.assertEqual(rec3["exit_code"], 1)
            self.assertFalse(rec3["promotion_eligible"])

    def test_reconcile_31_row_matrix_prefixes_byte_cuts_foreign_run_tree_and_duplicates(self) -> None:
        """Exhaustive fos-dem2b AC #5 & fos-l86dy AC #6 reader controls on the exact 1+15+15=31 matrix."""
        self.assertEqual(len(EXPECTED_DRILL_CASES), 31)
        with _unit_tmpdir() as td:
            tmp = Path(td)
            run_id = "lab05-qemu-matrix31"
            tree = "7" * 40
            events_path = tmp / "full31.jsonl"
            first_err_path = tmp / "first_err.json"
            journal = EventJournal(
                events_path,
                first_err_path,
                run_id=run_id,
                tree=tree,
                exact_tree_admission="verified",
                promotion_eligible=True,
            )
            # Emit all 31 expected rows with deliberately backwards wall-clock timestamps!
            rows_raw: list[dict[str, Any]] = []
            for idx, (arch, case_name) in enumerate(EXPECTED_DRILL_CASES):
                rec = journal.append({
                    "arch": arch,
                    "attempt": required_of_case(arch, case_name, run_id, tree)["attempt"],
                    "case": case_name,
                    "status": "passed",
                    "evidence_class": "Simulated" if arch == "host-simulated" else "NativeQemuTcg",
                    "recorded_wall_ns": 10_000_000_000 - idx * 1_000_000,
                })
                rows_raw.append(rec)

            # Force backwards recorded_wall_ns directly into persisted JSONL (EventJournal stamps time_ns).
            for idx, rec in enumerate(rows_raw):
                rec["recorded_wall_ns"] = 10_000_000_000 - idx * 1_000_000
            full_bytes = "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows_raw).encode("utf-8")
            events_path.write_bytes(full_bytes)

            # 1. All 31 names with `passed` are a complete list and prove nothing (`fos-mtuui`).
            rec_full = reconcile_events_jsonl(events_path, expected_run=run_id, expected_tree=tree)
            self.assertEqual(rec_full["status"], "did-not-run", rec_full)
            self.assertEqual(rec_full["exit_code"], 2)
            self.assertFalse(rec_full["promotion_eligible"])
            self.assertEqual({p["row"] for p in rec_full["unproven_rows"]}, set(range(1, 32)))
            self.assertTrue(rec_full["case_multiset_valid"])
            self.assertTrue(rec_full["run_tree_valid"])
            self.assertFalse(rec_full["wall_clock_monotonic"])

            # Verify independent SECOND PROCESS `--reconcile` agrees on full fixture!
            proc_full = subprocess.run(
                [
                    sys.executable, "-IB", str(ROOT / "scripts" / "lab05_qemu_replay.py"),
                    "--reconcile", str(events_path),
                    "--expected-run", run_id,
                    "--expected-tree", tree,
                ],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0, check=False,
            )
            self.assertEqual(proc_full.returncode, 2, proc_full.stderr)
            sub_full = strict_json(proc_full.stdout)
            self.assertFalse(sub_full["promotion_eligible"])
            self.assertEqual(sub_full["complete_count"], 31)

            # 2. Exhaustively exercise EVERY SINGLE byte cut `0..=len(full_bytes)` (`fos-l86dy` AC #6)!
            #    - Only the complete full byte length has every case (1/1), and it is not eligible either.
            #    - All 30 shorter nonempty line-aligned prefixes are readable `did-not-run` (exit 2)
            #      and NOT promotion-eligible (0/30).
            #    - Every mid-line torn byte cut is `failed` (exit 1), `truncated_tail=True`, and NOT
            #      promotion-eligible (0/torn).
            nl_positions = [i + 1 for i, b in enumerate(full_bytes) if b == ord("\n")]
            self.assertEqual(len(nl_positions), 31)
            nl_set = set(nl_positions)
            complete_cuts = 0
            dnr_prefix_cuts = 0
            torn_failed_cuts = 0
            for cut in range(len(full_bytes) + 1):
                rc = reconcile_events_bytes(full_bytes[:cut], expected_run=run_id, expected_tree=tree)
                if cut == len(full_bytes):
                    self.assertFalse(rc["promotion_eligible"])
                    self.assertTrue(rc["case_multiset_valid"])
                    self.assertEqual(rc["status"], "did-not-run")
                    complete_cuts += 1
                elif cut == 0:
                    self.assertFalse(rc["promotion_eligible"])
                    self.assertEqual(rc["status"], "did-not-run")
                elif cut in nl_set:
                    self.assertFalse(rc["promotion_eligible"], f"prefix cut {cut} must not be eligible")
                    self.assertFalse(rc["case_multiset_valid"])
                    self.assertEqual(rc["status"], "did-not-run")
                    self.assertEqual(rc["exit_code"], 2)
                    self.assertFalse(rc["truncated_tail"])
                    dnr_prefix_cuts += 1
                else:
                    self.assertFalse(rc["promotion_eligible"], f"torn cut {cut} must not be eligible")
                    self.assertEqual(rc["status"], "failed")
                    self.assertEqual(rc["exit_code"], 1)
                    self.assertTrue(rc["truncated_tail"])
                    torn_failed_cuts += 1
            self.assertEqual(complete_cuts, 1)
            self.assertEqual(dnr_prefix_cuts, 30)
            self.assertEqual(torn_failed_cuts, len(full_bytes) - 31)

            # Check second-process `--reconcile` after completed rows (sample 1, 16, 30, 31)!
            prefix_path = tmp / "cut.jsonl"
            for row_idx in (1, 16, 30, 31):
                prefix_path.write_bytes(full_bytes[: nl_positions[row_idx - 1]])
                proc_p = subprocess.run(
                    [
                        sys.executable, "-IB", str(ROOT / "scripts" / "lab05_qemu_replay.py"),
                        "--reconcile", str(prefix_path),
                        "--expected-run", run_id,
                        "--expected-tree", tree,
                    ],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0, check=False,
                )
                sub_p = strict_json(proc_p.stdout)
                self.assertEqual(proc_p.returncode, 2)
                self.assertFalse(sub_p["promotion_eligible"])
                self.assertEqual(sub_p["complete_count"], row_idx)
                self.assertEqual(sub_p["case_multiset_valid"], row_idx == 31)

            # 3. At EVERY ONE of the 31 positions: replacing a case with a duplicate, replacing `run`
            #    with a foreign run, or replacing `tree` with a foreign tree MUST fail and withhold promotion!
            mut_path = tmp / "mut.jsonl"
            for pos in range(31):
                # (a) Duplicate another case in place of position `pos`!
                dup_rows = [dict(r) for r in rows_raw]
                other_pos = (pos + 1) % 31
                dup_rows[pos]["arch"] = rows_raw[other_pos]["arch"]
                dup_rows[pos]["case"] = rows_raw[other_pos]["case"]
                mut_path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in dup_rows), encoding="utf-8")
                rd = reconcile_events_jsonl(mut_path, expected_run=run_id, expected_tree=tree)
                self.assertFalse(rd["promotion_eligible"], f"dup at pos {pos}")
                self.assertEqual(rd["status"], "failed", f"dup at pos {pos}")
                self.assertFalse(rd["case_multiset_valid"])

                # (b) Foreign run at position `pos`!
                fr_rows = [dict(r) for r in rows_raw]
                fr_rows[pos]["run"] = "lab05-qemu-foreign99"
                mut_path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in fr_rows), encoding="utf-8")
                rf = reconcile_events_jsonl(mut_path, expected_run=run_id, expected_tree=tree)
                self.assertFalse(rf["promotion_eligible"], f"foreign run at pos {pos}")
                self.assertEqual(rf["status"], "failed", f"foreign run at pos {pos}")
                self.assertTrue(rf["foreign_run_rows"])

                # (c) Foreign tree at position `pos`!
                ft_rows = [dict(r) for r in rows_raw]
                ft_rows[pos]["tree"] = "8" * 40
                mut_path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in ft_rows), encoding="utf-8")
                rt = reconcile_events_jsonl(mut_path, expected_run=run_id, expected_tree=tree)
                self.assertFalse(rt["promotion_eligible"], f"foreign tree at pos {pos}")
                self.assertEqual(rt["status"], "failed", f"foreign tree at pos {pos}")
                self.assertTrue(rt["foreign_tree_rows"])

                # (d) Missing status at position `pos`!
                ms_rows = [dict(r) for r in rows_raw]
                ms_rows[pos].pop("status", None)
                mut_path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in ms_rows), encoding="utf-8")
                rms = reconcile_events_jsonl(mut_path, expected_run=run_id, expected_tree=tree)
                self.assertFalse(rms["promotion_eligible"], f"missing status at pos {pos}")
                self.assertEqual(rms["status"], "failed", f"missing status at pos {pos}")
                self.assertTrue(rms["invalid_status_rows"])

            # 4. First recording error stays ahead of any later playback symptom even on incomplete prefix!
            err_rows = [dict(r) for r in rows_raw[:5]]
            err_rows[1]["status"] = "failed"
            err_rows[1]["first_failure"] = {
                "stage": "capture",
                "error_code": "UnfinalizedReplayLogHeader",
                "qemu_returncode": -9,
                "signal_name": "SIGKILL",
                "scrubbed_context": "rc=-9",
                "diagnostic_classification": "unfinalized_rr_log_header_qemu_terminated_before_replay_finish",
                "next_discriminating_probe": "probe",
                "replay_symptom_only": False,
            }
            err_rows[3]["status"] = "failed"
            err_rows[3]["first_failure"] = {
                "stage": "cold_replay",
                "error_code": "ReplayPlaybackMismatch",
                "qemu_returncode": 1,
                "signal_name": None,
                "scrubbed_context": "later playback symptom",
                "diagnostic_classification": "playback_symptom",
                "next_discriminating_probe": "probe",
                "replay_symptom_only": True,
            }
            mut_path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in err_rows), encoding="utf-8")
            rerr = reconcile_events_jsonl(mut_path, expected_run=run_id, expected_tree=tree)
            self.assertEqual(rerr["status"], "failed")
            self.assertFalse(rerr["promotion_eligible"])
            self.assertEqual(rerr["first_recording_error"]["error_code"], "UnfinalizedReplayLogHeader")
            self.assertEqual(rerr["first_recording_error"]["metadata_seq"], 2)

    def test_record_qemu_tcg_capture_preserves_unfinalized_header_and_partial_serial_without_manifest(self) -> None:
        with _unit_tmpdir() as td:
            tmp = Path(td)
            # A worker's scratch path may already exceed the byte capacity of sun_path.
            scratch = tmp / ("é" * 60)
            scratch.mkdir()
            bound = []
            efi = tmp / "clean.efi"
            fw = tmp / "edk2.fd"
            efi.write_bytes(b"MZ-fake-efi-payload")
            fw.write_bytes(b"fake-edk2-firmware")
            cap_dir = tmp / "cap_x86"

            class _FakeProc:
                def __init__(self, argv: list[str], **kwargs: Any) -> None:
                    self.returncode = -9
                    # Write an unfinalized replay.bin with 00000000 header to simulate killed QEMU!
                    for tok in argv:
                        if "rrfile=" in tok:
                            for part in tok.split(","):
                                if part.startswith("rrfile="):
                                    Path(part.split("=", 1)[1]).write_bytes(b"\x00\x00\x00\x00" + b"\xaa" * 60)
                    r_fd, w_fd = os.pipe()
                    os.write(w_fd, b"\x1b[32mFOS_BOOT:loader arch=x86_64 attempt=att1 ok\nCANARY_LEAK_77\n")
                    os.close(w_fd)
                    self.stdout = os.fdopen(r_fd, "rb", buffering=0)
                    self.stderr = None

                def poll(self) -> int:
                    return -9

                def kill(self) -> None:
                    pass

                def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
                    self.stdout.close()
                    return b"", b"qemu-system-x86_64: -qmp unix:/tmp/qmp_rec.sock error CANARY_LEAK_77"

            def fake_subproc_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
                # Simulate qemu-img create creating snapshot_disk.qcow2
                if "qemu-img" in str(argv[0]):
                    Path(argv[-1]).write_bytes(b"QFI\xfb" + b"\x00" * 64)
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                return subprocess.CompletedProcess(argv, 0, b"", b"")

            class _FakeQmp:
                def __init__(self, sock_path: Path, timeout: float = 15.0) -> None:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
                        endpoint.bind(os.fspath(sock_path))
                    bound.append(sock_path)
                    raise TimeoutError(f"timed out connecting to unix:{sock_path}")

            with mock.patch.dict(os.environ, BIG_SCRATCH=str(scratch)), \
                 mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True, "version_line": "QEMU 11.1.3"}), \
                 mock.patch.object(lab06.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value=str(fw)), \
                 mock.patch.object(lab06.subprocess, "run", side_effect=fake_subproc_run), \
                 mock.patch.object(lab06.subprocess, "Popen", side_effect=_FakeProc), \
                 mock.patch.object(lab06, "QmpClient", side_effect=_FakeQmp):
                # A short socket path cannot make a comma in the drive options safe.
                refused = lab06.record_qemu_tcg_capture(
                    tmp / "bad,drive", "x86_64", efi, "att-bad",
                    candidate_tree="c" * 40, run_id="run-bad", timeout_sec=1.0,
                )
                self.assertEqual((refused["status"], refused["exit_code"], refused["error_code"]),
                                 ("did-not-run", 2, "InvalidQmpPath"))
                self.assertFalse((tmp / "bad,drive" / "initial_disk.raw").exists())
                res = lab06.record_qemu_tcg_capture(
                    cap_dir, "x86_64", efi, "att1",
                    candidate_tree="c" * 40, run_id="run-1", timeout_sec=1.0,
                )

            self.assertEqual(res["status"], "failed")
            self.assertEqual([path.name for path in bound], ["qmp_rec.sock"])
            self.assertFalse(bound[0].parent.exists())
            self.assertEqual(list(scratch.iterdir()), [])
            self.assertEqual(res["exit_code"], 1)
            self.assertEqual(res["stage"], "capture")
            self.assertIn(res["error_code"], ("QemuRecordTimeout", "UnfinalizedReplayLogHeader"))
            self.assertEqual(res["guest_binary_sha256"], sha256_file(efi))
            self.assertEqual(res["firmware_sha256"], sha256_file(fw))
            self.assertIsNone(res["manifest_sha256"])
            self.assertFalse((cap_dir / "capture_manifest.txt").exists())
            self.assertFalse((cap_dir / "serial_cold.txt").exists())
            self.assertEqual(res["rr_log_header_hex"], "00000000aaaaaaaa")
            self.assertNotIn("qmp_rec.sock", str(res["detail"]))
            self.assertNotIn("CANARY_LEAK_77", str(res["detail"]))
            self.assertNotIn("\x1b", str(res["detail"]))
            ff = res["first_failure"]
            assert isinstance(ff, dict)
            self.assertFalse(ff["replay_symptom_only"])
            self.assertEqual(ff["diagnostic_classification"], "unfinalized_rr_log_header_qemu_terminated_before_replay_finish")

    def test_record_qemu_tcg_capture_preserves_aarch64_checkpoint_restore_sigabrt_distinctly(self) -> None:
        with _unit_tmpdir() as td:
            tmp = Path(td)
            efi = tmp / "fault_arm.efi"
            fw = tmp / "edk2_arm.fd"
            efi.write_bytes(b"MZ-arm-fault-efi")
            fw.write_bytes(b"arm-edk2-fw")
            cap_dir = tmp / "cap_arm"
            serial_out = (
                b"FOS_BOOT:loader arch=aarch64 attempt=att-arm slot=0 trial=0 exit_boot_services=1 ok\n"
                b"FOS_BOOT:ready arch=aarch64 attempt=att-arm fault=order_before_handoff ok\n"
            )

            class _FakeReplaySaveProc:
                def __init__(self, argv: list[str], **kwargs: Any) -> None:
                    self.returncode = 0
                    r_fd, w_fd = os.pipe()
                    os.write(w_fd, serial_out)
                    os.close(w_fd)
                    self.stdout = os.fdopen(r_fd, "rb", buffering=0)
                    self.stderr = None

                def poll(self) -> int:
                    return 0

                def kill(self) -> None:
                    pass

                def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
                    self.stdout.close()
                    return b"", b""

            class _FakeQmpOk:
                def __init__(self, sock_path: Path, timeout: float = 15.0) -> None:
                    pass

                def cmd(self, execute: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
                    if execute == "query-replay":
                        return {"return": {"icount": 643009253}}
                    return {"return": {}}

                def close(self) -> None:
                    pass

            def fake_subproc_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
                if "qemu-img" in str(argv[0]):
                    Path(argv[-1]).write_bytes(b"QFI\xfb" + b"\x00" * 64)
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                joined = " ".join(str(x) for x in argv)
                if "rr=record" in joined:
                    for tok in argv:
                        if "rrfile=" in str(tok):
                            for part in str(tok).split(","):
                                if part.startswith("rrfile="):
                                    Path(part.split("=", 1)[1]).write_bytes(b"\xe0\x00\x00\x00\x00\x00\x00\x0c" + b"\x55" * 128)
                    return subprocess.CompletedProcess(argv, 0, serial_out, b"")
                if "rrsnapshot=ckpt_after_loader" in joined:
                    return subprocess.CompletedProcess(
                        argv,
                        -6,
                        b"",
                        b"qemu-system-aarch64: replay_read_clock assertion failed at /Users/private/replay.c",
                    )
                return subprocess.CompletedProcess(argv, 0, serial_out, b"")

            with mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True, "version_line": "QEMU 11.1.3"}), \
                 mock.patch.object(lab06.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value=str(fw)), \
                 mock.patch.object(lab06.subprocess, "run", side_effect=fake_subproc_run), \
                 mock.patch.object(lab06.subprocess, "Popen", side_effect=_FakeReplaySaveProc), \
                 mock.patch.object(lab06, "QmpClient", side_effect=_FakeQmpOk):
                res = lab06.record_qemu_tcg_capture(
                    cap_dir, "aarch64", efi, "att-arm",
                    candidate_tree="d" * 40, run_id="run-arm", timeout_sec=5.0,
                )

            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["stage"], "checkpoint_restore")
            self.assertEqual(res["error_code"], "CheckpointRestoreFailed")
            self.assertEqual(res["stage_statuses"], {
                "capture": "passed",
                "cold_replay": "passed",
                "checkpoint_capture": "passed",
                "checkpoint_restore": "failed",
            })
            self.assertEqual(res["checkpoint_icount"], 643009253)
            self.assertEqual(res["rr_log_header_hex"], "e00000000000000c")
            self.assertIsNone(res["manifest_sha256"])
            self.assertFalse((cap_dir / "capture_manifest.txt").exists())
            self.assertTrue((cap_dir / "serial_cold.txt").is_file())
            self.assertTrue((cap_dir / "serial_cold_repeat.txt").is_file())
            ff = res["first_failure"]
            assert isinstance(ff, dict)
            self.assertEqual(ff["qemu_returncode"], -6)
            self.assertEqual(ff["signal_name"], "SIGABRT")
            self.assertEqual(ff["diagnostic_classification"], "qemu_sigabrt_during_checkpoint_restore")
            self.assertNotIn("/Users/private", str(ff["scrubbed_context"]))

    def test_persisted_before_next_arch_and_main_refuses_missing_or_mismatched_producer(self) -> None:
        with _unit_tmpdir() as td:
            tmp = Path(td)
            manifest, role_paths = _make_valid_producer_fixture(tmp / "m", tree="9" * 40)
            # Replace script roles in manifest with actual repo scripts so CLI admission exercises real files.
            real_scripts = {
                "script-lab05-qemu-replay": ROOT / "scripts" / "lab05_qemu_replay.py",
                "script-check-lab06": ROOT / "scripts" / "check_lab06.py",
                "script-test-lab05-e2e": ROOT / "scripts" / "test_lab05_e2e.py",
            }
            for rec in manifest["records"]:
                if rec["role"] in real_scripts:
                    rp = real_scripts[rec["role"]]
                    rec["executable_sha256"] = sha256_file(rp)
                    rec["git_blob_sha1"] = git_blob_sha1_file(rp)

            mf_path = tmp / "producer.json"
            mf_path.write_text(json.dumps(manifest), encoding="utf-8")
            ev_missing = tmp / "ev_missing.jsonl"

            base_argv = [
                "--fos-lab", str(role_paths["fos-lab"]),
                "--x86-clean-efi", str(role_paths["x86_64-clean-efi"]),
                "--arm-clean-efi", str(role_paths["aarch64-clean-efi"]),
                "--x86-fault-efi", str(role_paths["x86_64-fault-efi"]),
                "--arm-fault-efi", str(role_paths["aarch64-fault-efi"]),
                "--expected-tree", "9" * 40,
            ]

            with mock.patch.dict(os.environ, {"BIG_SCRATCH": str(tmp)}), \
                 mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True, "version_line": "QEMU 11.1.3"}), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value="/fake/edk2.fd"), \
                 mock.patch.object(shutil, "which", return_value="/usr/bin/qemu-img"), \
                 mock.patch("sys.stdout", new_callable=lambda: __import__("io").StringIO()) as buf_missing:
                rc_miss = main([*base_argv, "--events", str(ev_missing)])
            self.assertEqual(rc_miss, 1)
            out_miss = strict_json(buf_missing.getvalue())
            self.assertEqual(out_miss["error_code"], "PRODUCER_MANIFEST_MISSING")
            self.assertEqual(out_miss["exact_tree_admission"], "refused")
            self.assertFalse(out_miss["promotion_eligible"])
            self.assertTrue(ev_missing.is_file())

            # Now test real interruption between x86_64 failure and aarch64 start!
            ev_int = tmp / "ev_interrupt.jsonl"
            seen_events_when_arm_started: list[dict[str, Any]] = []

            def fake_run_arch(
                arch: str,
                _c: Path,
                _f: Path,
                _bin: Path,
                _scratch: Path,
                _tree: str,
                _run: str,
                _timeout: float,
                journal: EventJournal,
                **pkwargs: Any,
            ) -> dict[str, Any]:
                if arch == "x86_64":
                    journal.latch_first_recording_error(
                        arch="x86_64",
                        case_name="lab05-x86_64-clean-control",
                        attempt="lab05-clean-x86_64",
                        rec={
                            "stage": "capture",
                            "error_code": "UnfinalizedReplayLogHeader",
                            "first_failure": {
                                "stage": "capture",
                                "error_code": "UnfinalizedReplayLogHeader",
                                "qemu_returncode": -9,
                                "signal_name": "SIGKILL",
                                "scrubbed_context": "rc=-9",
                                "diagnostic_classification": "unfinalized_rr_log_header_qemu_terminated_before_replay_finish",
                                "next_discriminating_probe": "probe",
                                "replay_symptom_only": False,
                            },
                            "stage_statuses": {"capture": "failed", "cold_replay": "did-not-run", "checkpoint_capture": "did-not-run", "checkpoint_restore": "did-not-run"},
                            "non_secret_digests": {"guest_binary_sha256": sha256_file(role_paths["x86_64-clean-efi"])},
                            "counts": {"serial_bytes_observed": 0, "rr_log_bytes": 4096},
                            "stages_observed": [],
                        },
                    )
                    journal.append({
                        "arch": "x86_64",
                        "attempt": "lab05-clean-x86_64",
                        "case": "lab05-x86_64-clean-control",
                        "status": "failed",
                        "first_failure": journal.first_recording_error,
                    })
                    return {"arch": "x86_64", "actual_replay_count": 0, "failed_cases": ["lab05-x86_64-clean-control"], "did_not_run_cases": []}
                # At the moment aarch64 starts, x86_64 failure MUST ALREADY be on disk!
                seen_events_when_arm_started.extend(reconcile_events_jsonl(ev_int)["records"])
                raise KeyboardInterrupt("simulated SIGINT before aarch64")

            fake_old_ok = subprocess.CompletedProcess(
                ["python3"], 0,
                json.dumps({"status": "passed", "cases_passed": 13, "cases_failed": 0}),
                "",
            )
            with mock.patch.dict(os.environ, {"BIG_SCRATCH": str(tmp)}), \
                 mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True, "version_line": "QEMU 11.1.3"}), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value="/fake/edk2.fd"), \
                 mock.patch.object(shutil, "which", return_value="/usr/bin/qemu-img"), \
                 mock.patch.object(subprocess, "run", return_value=fake_old_ok), \
                 swapped("run_arch_drill", fake_run_arch), \
                 mock.patch("sys.stdout", new_callable=lambda: __import__("io").StringIO()) as buf_int:
                seen = {r["role"]: dict(r) for r in manifest["records"]}
                with swapped("build_from_export", lambda *_: (seen, role_paths)):
                    rc_int = main([*base_argv, "--build-export", "b" * 40, "9" * 40, "staged",
                                   "--producer-manifest", str(mf_path), "--events", str(ev_int)])

            self.assertEqual(rc_int, 1)
            self.assertTrue(
                any(r.get("case") == "lab05-x86_64-clean-control" and r.get("status") == "failed"
                    for r in seen_events_when_arm_started),
                "x86_64 failure was not flushed to events.jsonl before aarch64 started!",
            )
            out_int = strict_json(buf_int.getvalue())
            self.assertEqual(out_int["status"], "failed")
            self.assertEqual(out_int["first_recording_error"]["error_code"], "UnfinalizedReplayLogHeader")
            self.assertFalse(out_int["promotion_eligible"])
            self.assertFalse(out_int["qualifies_hardware_or_unmodeled_smp"])
            # Independent process/reconciler reads the retained file and still gets the first error!
            rec_int = reconcile_events_jsonl(ev_int)
            self.assertEqual(rec_int["status"], "failed")
            self.assertEqual(rec_int["first_recording_error"]["error_code"], "UnfinalizedReplayLogHeader")

    def test_fos_l86dy_emulator_fault_modes_role_swaps_and_checkpoint_branch_separation(self) -> None:
        """Exercise `fos-l86dy` AC #1, #2, #4, #5: emulator faults, role swaps, standalone inspection,
        same-tree checkpoint swap across branches, and immutable original digest rechecks."""
        with _unit_tmpdir() as td:
            tmp = Path(td)
            manifest, role_paths = _make_valid_producer_fixture(tmp / "m", tree="5" * 40)

            # 1. Guest role swap (`x86_64-clean-efi` <-> `x86_64-fault-efi` bytes swapped while
            #    keeping claimed tree unchanged) -> refused naming both mismatched roles!
            orig_clean = role_paths["x86_64-clean-efi"].read_bytes()
            orig_fault = role_paths["x86_64-fault-efi"].read_bytes()
            role_paths["x86_64-clean-efi"].write_bytes(orig_fault)
            role_paths["x86_64-fault-efi"].write_bytes(orig_clean)
            swapped_roles = verify_producer_manifest(manifest, role_paths, expected_tree="5" * 40)
            self.assertFalse(swapped_roles["admitted"])
            bad_roles = {m["role"] for m in swapped_roles["mismatched_artifacts"]}
            self.assertIn("x86_64-clean-efi", bad_roles)
            self.assertIn("x86_64-fault-efi", bad_roles)
            role_paths["x86_64-clean-efi"].write_bytes(orig_clean)
            role_paths["x86_64-fault-efi"].write_bytes(orig_fault)

            # 2. Unavailable emulator -> exit 2 did-not-run and empty scratch removed (fos-twvy0)!
            scratch_base = tmp / "big_scratch"
            scratch_base.mkdir()
            with mock.patch.dict(os.environ, {"BIG_SCRATCH": str(scratch_base)}), \
                 mock.patch.object(lab06, "probe_host_qemu", return_value={"available": False}), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value="/fake/edk2.fd"), \
                 mock.patch.object(shutil, "which", return_value="/usr/bin/qemu-img"), \
                 mock.patch("sys.stdout", new_callable=lambda: __import__("io").StringIO()) as buf_unavail:
                rc_unavail = main([
                    "--fos-lab", str(role_paths["fos-lab"]),
                    "--x86-clean-efi", str(role_paths["x86_64-clean-efi"]),
                    "--arm-clean-efi", str(role_paths["aarch64-clean-efi"]),
                    "--x86-fault-efi", str(role_paths["x86_64-fault-efi"]),
                    "--arm-fault-efi", str(role_paths["aarch64-fault-efi"]),
                    "--expected-tree", "5" * 40,
                ])
            self.assertEqual(rc_unavail, 2)
            self.assertEqual(list(scratch_base.iterdir()), [])
            out_unavail = strict_json(buf_unavail.getvalue())
            self.assertEqual(out_unavail["status"], "did-not-run")
            self.assertFalse(out_unavail["promotion_eligible"])

            # 3. Nonzero recording exit, empty replay.bin, and malformed checkpoint QMP error ->
            #    each preserves `guest_binary_sha256`, omits `capture_manifest.txt`, and scrubs any
            #    apparent `FOS_BOOT:` / `status="passed"` diagnostic spoofing!
            efi = role_paths["x86_64-clean-efi"]
            fw = tmp / "edk2.fd"
            fw.write_bytes(b"fake-fw-bytes")
            orig_efi_sha = sha256_file(efi)

            def fake_qemu_img(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
                if "qemu-img" in str(argv[0]):
                    Path(argv[-1]).write_bytes(b"QFI\xfb" + b"\x00" * 64)
                return subprocess.CompletedProcess(argv, 0, b"", b"")

            class _FakeNzProc:
                def __init__(self, argv: list[str], **kwargs: Any) -> None:
                    self.returncode = 1
                    r_fd, w_fd = os.pipe()
                    os.close(w_fd)
                    self.stdout = os.fdopen(r_fd, "rb", buffering=0)
                    self.stderr = None

                def poll(self) -> int:
                    return 1

                def kill(self) -> None:
                    pass

                def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
                    self.stdout.close()
                    return b"", b'FOS_BOOT:ready status="passed" ok\nqemu failure CANARY_99'

            with mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True, "version_line": "QEMU 11.1.3"}), \
                 mock.patch.object(lab06.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value=str(fw)), \
                 mock.patch.object(lab06.subprocess, "run", side_effect=fake_qemu_img), \
                 mock.patch.object(lab06.subprocess, "Popen", side_effect=_FakeNzProc):
                rec_nz = lab06.record_qemu_tcg_capture(
                    tmp / "cap_nz", "x86_64", efi, "att-nz",
                    candidate_tree="5" * 40, run_id="r-nz", timeout_sec=2.0,
                )
            self.assertEqual(rec_nz["status"], "failed")
            self.assertEqual(rec_nz["guest_binary_sha256"], orig_efi_sha)
            self.assertIsNone(rec_nz["manifest_sha256"])
            self.assertNotIn("FOS_BOOT:", str(rec_nz["detail"]))
            self.assertNotIn('status="passed"', str(rec_nz["detail"]))
            self.assertNotIn("CANARY_99", str(rec_nz["detail"]))
            # Original guest digest unchanged after diagnosis!
            self.assertEqual(sha256_file(efi), orig_efi_sha)

            # Empty/missing replay.bin after QEMU returns 0:
            class _FakeEmptyRrProc:
                def __init__(self, argv: list[str], **kwargs: Any) -> None:
                    self.returncode = 0
                    for tok in argv:
                        if "rrfile=" in str(tok):
                            for part in str(tok).split(","):
                                if part.startswith("rrfile="):
                                    Path(part.split("=", 1)[1]).write_bytes(b"")
                    r_fd, w_fd = os.pipe()
                    os.write(w_fd, b"FOS_BOOT:loader arch=x86_64 attempt=att-empty slot=0 trial=0 exit_boot_services=1 ok\n")
                    os.close(w_fd)
                    self.stdout = os.fdopen(r_fd, "rb", buffering=0)
                    self.stderr = None

                def poll(self) -> int:
                    return 0

                def kill(self) -> None:
                    pass

                def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
                    self.stdout.close()
                    return b"", b""

            class _FakeQmpOk:
                def __init__(self, sock_path: Path, timeout: float = 15.0) -> None:
                    pass

                def cmd(self, execute: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
                    return {"return": {"icount": 100}}

                def close(self) -> None:
                    pass

            with mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True, "version_line": "QEMU 11.1.3"}), \
                 mock.patch.object(lab06.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value=str(fw)), \
                 mock.patch.object(lab06.subprocess, "run", side_effect=fake_qemu_img), \
                 mock.patch.object(lab06.subprocess, "Popen", side_effect=_FakeEmptyRrProc), \
                 mock.patch.object(lab06, "QmpClient", side_effect=_FakeQmpOk):
                rec_empty = lab06.record_qemu_tcg_capture(
                    tmp / "cap_empty", "x86_64", efi, "att-empty",
                    candidate_tree="5" * 40, run_id="r-empty", timeout_sec=2.0,
                )
            self.assertEqual(rec_empty["status"], "failed")
            self.assertEqual(rec_empty["guest_binary_sha256"], orig_efi_sha)
            self.assertFalse((tmp / "cap_empty" / "capture_manifest.txt").exists())

            # 4. Same-tree checkpoint binding separates two different attempts/branches sharing
            #    an identical terminal line!
            term = "FOS_BOOT:ready arch=x86_64 attempt=att-A fault=order_before_handoff ok\n"
            pre_a = "FOS_BOOT:loader arch=x86_64 attempt=att-A slot=0 trial=0 exit_boot_services=1 ok\n"
            pre_b = "FOS_BOOT:loader arch=x86_64 attempt=att-B slot=0 trial=0 exit_boot_services=1 ok\n"
            snap_a = sha256_bytes(b"qcow2-branch-a")
            snap_b = sha256_bytes(b"qcow2-branch-b")
            ckpt_a = lab06.compute_checkpoint_sha256("ckpt_after_loader", 12345, "loader", snap_a, pre_a)
            ckpt_b = lab06.compute_checkpoint_sha256("ckpt_after_loader", 12345, "loader", snap_b, pre_b)
            ckpt_swapped = lab06.compute_checkpoint_sha256("ckpt_after_loader", 12345, "loader", snap_b, pre_a)
            self.assertNotEqual(ckpt_a, ckpt_b)
            self.assertNotEqual(ckpt_a, ckpt_swapped)
            self.assertTrue(term.endswith("ok\n"))

            # 5. Standalone diagnostic mode is permitted for non-qualifying local inspection while
            #    explicitly withholding exact-tree promotion!
            ev_diag = tmp / "ev_diag.jsonl"
            fake_old_ok = subprocess.CompletedProcess(
                ["python3"], 0, json.dumps({"status": "passed", "cases_passed": 13, "cases_failed": 0}), ""
            )

            with mock.patch.dict(os.environ, {"BIG_SCRATCH": str(scratch_base)}), \
                 mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True, "version_line": "QEMU 11.1.3"}), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value="/fake/edk2.fd"), \
                 mock.patch.object(shutil, "which", return_value="/usr/bin/qemu-img"), \
                 mock.patch.object(subprocess, "run", return_value=fake_old_ok), \
                 mock.patch.object(lab06, "record_qemu_tcg_capture", side_effect=StandInGuests.record), \
                 swapped("run_fos_lab", StandInGuests.verify), \
                 mock.patch("sys.stdout", new_callable=lambda: __import__("io").StringIO()) as buf_diag:
                rc_diag = main([
                    "--fos-lab", str(role_paths["fos-lab"]),
                    "--x86-clean-efi", str(role_paths["x86_64-clean-efi"]),
                    "--arm-clean-efi", str(role_paths["aarch64-clean-efi"]),
                    "--x86-fault-efi", str(role_paths["x86_64-fault-efi"]),
                    "--arm-fault-efi", str(role_paths["aarch64-fault-efi"]),
                    "--standalone-diagnostic",
                    "--expected-tree", "5" * 40,
                    "--events", str(ev_diag),
                ])
            self.assertEqual(rc_diag, 0)
            # Passing run with external --events MUST leave zero lab05-qemu-* dirs in BIG_SCRATCH (fos-twvy0)!
            self.assertEqual(list(scratch_base.iterdir()), [])
            out_diag = strict_json(buf_diag.getvalue())
            self.assertEqual(out_diag["exact_tree_admission"], "unverified_standalone_diagnostic")
            self.assertFalse(out_diag["promotion_eligible"])
            self.assertFalse(out_diag["qualifies_hardware_or_unmodeled_smp"])
            # Exact-tree reconciler STILL rejects standalone diagnostic for promotion!
            rec_diag_strict = reconcile_events_jsonl(ev_diag, require_exact_tree=True, expected_run=out_diag["run"], expected_tree="5" * 40)
            self.assertFalse(rec_diag_strict["promotion_eligible"])
            self.assertEqual(rec_diag_strict["status"], "failed")
            # Standalone reconciliation (`--standalone-diagnostic`) MUST also withhold promotion_eligible
            # even when given a journal of 31 verified names!
            ev_ver = tmp / "ev_verified.jsonl"
            ver_j = EventJournal(ev_ver, tmp / "ev_ver_err.json", run_id="r-ver", tree="5" * 40,
                                 exact_tree_admission="verified", promotion_eligible=True)
            for arch_c, cname in EXPECTED_DRILL_CASES:
                ver_j.append({"arch": arch_c, "case": cname, "status": "passed",
                              "attempt": required_of_case(arch_c, cname, "r-ver", "5" * 40)["attempt"]})
            rec_ver_strict = reconcile_events_jsonl(ev_ver, require_exact_tree=True, expected_run="r-ver", expected_tree="5" * 40)
            self.assertFalse(rec_ver_strict["promotion_eligible"])
            self.assertEqual(rec_ver_strict["status"], "did-not-run")
            rec_ver_diag = reconcile_events_jsonl(ev_ver, require_exact_tree=False, expected_run="r-ver", expected_tree="5" * 40)
            self.assertFalse(rec_ver_diag["promotion_eligible"])
            self.assertEqual(rec_ver_diag["status"], "did-not-run")
            # The rows of the standalone run hold what they need, and are for diagnosis only.
            rec_own = reconcile_events_jsonl(ev_diag, require_exact_tree=False, expected_run=out_diag["run"], expected_tree="5" * 40)
            self.assertEqual((rec_own["status"], rec_own["promotion_eligible"]), ("passed", False), rec_own["unproven_rows"])

    def test_fos_twvy0_scratch_cleanup_prunes_heavy_artifacts_on_pass_and_keeps_failures(self) -> None:
        with _unit_tmpdir() as td:
            tmp = Path(td)
            # 1. Passing run with default in-scratch events.jsonl prunes heavy target/arch dirs, keeping only events.jsonl.
            s_pass = tmp / "lab05-qemu-pass"
            (s_pass / "x86_64" / "clean_control").mkdir(parents=True)
            (s_pass / "x86_64" / "clean_control" / "snapshot_disk.qcow2").write_bytes(b"q" * 2048)
            (s_pass / "target-fos-lab").mkdir()
            (s_pass / "target-fos-lab" / "fos-lab").write_bytes(b"b" * 2048)
            (s_pass / "producer.json").write_text("{}", encoding="utf-8")
            ev_pass = s_pass / "events.jsonl"
            ev_pass.write_text("{}\n", encoding="utf-8")
            cleanup_scratch_on_pass(s_pass, ev_pass, 0)
            self.assertEqual(sorted(p.name for p in s_pass.iterdir()), ["events.jsonl"])

            # 2. Passing run with external --events deletes the entire scratch directory.
            s_ext = tmp / "lab05-qemu-ext"
            (s_ext / "aarch64").mkdir(parents=True)
            (s_ext / "aarch64" / "initial_disk.raw").write_bytes(b"r" * 1024)
            ev_ext = tmp / "external_events.jsonl"
            ev_ext.write_text("{}\n", encoding="utf-8")
            cleanup_scratch_on_pass(s_ext, ev_ext, 0)
            self.assertFalse(s_ext.exists())
            self.assertTrue(ev_ext.is_file())

            # 3. Failing (rc=1), incomplete (rc=2), and bool False (False == 0!) preserve artifacts intact.
            for rc in (1, 2, False):
                s_keep = tmp / f"lab05-qemu-rc{rc}"
                (s_keep / "x86_64").mkdir(parents=True)
                (s_keep / "x86_64" / "replay.bin").write_bytes(b"rr" * 512)
                ev_keep = s_keep / "events.jsonl"
                ev_keep.write_text("{}\n", encoding="utf-8")
                cleanup_scratch_on_pass(s_keep, ev_keep, rc)
                self.assertTrue((s_keep / "x86_64" / "replay.bin").is_file())
                self.assertTrue(ev_keep.is_file())

            # 4. run_fos_lab must fail closed when the trailing JSON line is corrupt/duplicate/NaN instead of falling back.
            for bad_tail in (
                '{"status":"passed"}\n{"status":"passed","status":"failed"}\n',
                '{"status":"passed"}\n{"status":"passed","score":NaN}\n',
            ):
                fake_proc = subprocess.CompletedProcess(["fos-lab"], 0, bad_tail, "")
                with mock.patch.object(subprocess, "run", return_value=fake_proc):
                    rc_out, pay_out = run_fos_lab(Path("fos-lab"), ["check"])
                self.assertEqual((rc_out, pay_out), (0, {}))


class StandInGuests:
    """Captures of a few bytes with true digests, and a verifier that reads them, for `run_arch_drill`."""

    @staticmethod
    def transition(inputs: str, arch: str) -> str | None:
        if "ready_before_handoff" in inputs:
            return f"StageOutOfOrder:{arch}:expected_handoff_got_ready"
        return f"BootStageFailed:{arch}:handoff:decoy_same_exit" if "decoy_same_exit" in inputs else None

    @classmethod
    def record(cls, capture_dir: Path, arch: str, efi: Path, attempt: str, *, candidate_tree: str, run_id: str,
               permitted_inputs: list[tuple[str, str]] | None = None, **_kw: Any) -> dict[str, Any]:
        capture_dir.mkdir(parents=True)
        given = permitted_inputs or [("boot_cfg", f"attempt={attempt}")]
        inputs = "".join(f"seq={i}|{kind}|{value}\n" for i, (kind, value) in enumerate(given, 1))
        files = {"guest.efi": efi.read_bytes(), "inputs.txt": inputs.encode(),
                 "serial_cold.txt": f"serial {arch} {inputs}".encode()}
        files["serial_cold_repeat.txt"] = files["serial_cold.txt"]
        for name in ("initial_disk.raw", "snapshot_disk.qcow2", "replay.bin", "serial_ckpt.txt"):
            files[name] = f"{name} {arch} {inputs}".encode()
        for name, data in files.items():
            (capture_dir / name).write_bytes(data)
        digests = {field: sha256_bytes(files[name]) for field, name in {
            "guest_binary_sha256": "guest.efi", "initial_disk_sha256": "initial_disk.raw",
            "snapshot_disk_sha256": "snapshot_disk.qcow2", "rr_log_sha256": "replay.bin",
            "serial_cold_sha256": "serial_cold.txt", "serial_cold_repeat_sha256": "serial_cold_repeat.txt",
            "serial_ckpt_sha256": "serial_ckpt.txt"}.items()}
        digests["firmware_sha256"] = sha256_bytes(f"firmware {arch}".encode())
        manifest = {"capture_origin": "qemu_tcg_icount", "arch": arch, "candidate_tree": candidate_tree,
                    "run_id": run_id, "attempt_id": attempt, "replay_gap": "none", **digests,
                    "guest_signing_authority": "local_controlled_boot_image", "inputs_sha256": sha256_bytes(inputs.encode())}
        text = "".join(f"{k}={v}\n" for k, v in manifest.items())
        (capture_dir / "capture_manifest.txt").write_text(text, encoding="utf-8")
        seen = cls.transition(inputs, arch)
        return {
            "status": "passed", "exit_code": 0, "checkpoint_icount": 1000, "first_failure": None,
            "cold_error_code": "StageOutOfOrder" if seen and seen.startswith("Stage") else None,
            "stage_statuses": dict.fromkeys(CAPTURE_STAGES, "passed"),
            "counts": dict.fromkeys(CAPTURE_COUNTS, 7),
            "non_secret_digests": {**digests, "manifest_sha256": sha256_bytes(text.encode())},
        }

    @classmethod
    def verify(cls, _bin: Path, args: list[str], timeout: float = 30.0) -> tuple[int, dict[str, Any]]:
        def option(name: str) -> str | None:
            return args[args.index(name) + 1] if name in args else None

        def refuse(code: str) -> tuple[int, dict[str, Any]]:
            return 1, {"status": "faulted", "code": code}

        verdicts = []
        for capture in [Path(a) for a in args[1:3 if args[0] == "verify-qemu-minimization" else 2]]:
            said = read_manifest(capture)
            inputs = (capture / "inputs.txt").read_text(encoding="utf-8")
            for code, bad in (
                ("GENERATED_EVENT_SUBSTITUTION", said["capture_origin"] != "qemu_tcg_icount"),
                ("ARCH_MISMATCH", said["arch"] != option("--arch")),
                ("TREE_MISMATCH", said["candidate_tree"] != option("--tree")),
                ("ACCESS_REFUSED", option("--clearance") == "Public"),
                ("UNAUTHORIZED_EXTERNAL_EXECUTABLE", said["guest_signing_authority"] != "local_controlled_boot_image"),
                ("STALE_GUEST_BINARY", option("--guest-sha256") not in (None, said["guest_binary_sha256"])),
                ("ORACLE_VERSION_MISMATCH", option("--oracle-version") not in (None, lab06.ORACLE_V2)),
                ("UNREDACTED_SECRET", b"CANARY" in (capture / "serial_cold.txt").read_bytes()),
                ("PROVENANCE_DIGEST_MISMATCH", any(sha256_file(capture / name) != said[field] for field, name in (
                    ("guest_binary_sha256", "guest.efi"), ("initial_disk_sha256", "initial_disk.raw"),
                    ("snapshot_disk_sha256", "snapshot_disk.qcow2"), ("rr_log_sha256", "replay.bin"),
                    ("serial_cold_sha256", "serial_cold.txt"), ("inputs_sha256", "inputs.txt")))),
                ("INPUT_SEQUENCE_GAP", [line.split("|")[0] for line in inputs.splitlines()]
                 != [f"seq={i + 1}" for i in range(len(inputs.splitlines()))]),
            ):
                if bad:
                    return refuse(code)
            violated = cls.transition(inputs, said["arch"])
            if violated is None and "--allow-pass" not in args:
                return refuse("NO_FAILURE_OBSERVED")
            verdicts.append({
                "status": "passed", "evidence_class": "NativeQemuTcg", "arch": said["arch"],
                "candidate_tree": said["candidate_tree"], "run_id": said["run_id"], "attempt_id": said["attempt_id"],
                "manifest_sha256": sha256_file(capture / "capture_manifest.txt"), "checkpoint_icount": 1000,
                "inputs_count": len(inputs.splitlines()), "violated_transition": violated,
                "guest_verdict": "failed_observed" if violated else "passed", "reproduced_twice": True,
                "checkpoint_reproduced": True, "replay_gap": None if said["replay_gap"] == "none" else said["replay_gap"],
            })
        if args[0] == "verify-qemu-capture":
            return 0, verdicts[0]
        whole, small = verdicts
        if whole["violated_transition"] != small["violated_transition"]:
            return refuse("DIVERGENCE_MISMATCH")
        both = {k: whole[k] for k in ("status", "evidence_class", "arch", "candidate_tree", "violated_transition",
                                      "checkpoint_icount", "reproduced_twice", "checkpoint_reproduced", "replay_gap")}
        if whole["replay_gap"]:
            return 0, {
                **both,
                "simulated_regression_extracted": False,
                "original_manifest_sha256": whole["manifest_sha256"],
                "minimized_manifest_sha256": whole["manifest_sha256"],
            }
        return 0, {**both, "simulated_regression_extracted": True, "original_input_count": whole["inputs_count"],
                   "minimized_input_count": small["inputs_count"], "original_manifest_sha256": whole["manifest_sha256"],
                   "minimized_manifest_sha256": small["manifest_sha256"]}

    @classmethod
    def patches(cls) -> list[Any]:
        return [mock.patch.object(lab06, "record_qemu_tcg_capture", side_effect=cls.record),
                mock.patch.object(lab06, "find_edk2_firmware", return_value=None),
                swapped("run_fos_lab", cls.verify)]


def _stand_in_producer(tmp: Path, tree: str, run: str) -> tuple[dict[str, Any], dict[str, Path]]:
    """Producer records for stand-in products and for the real scripts of this tree."""
    manifest, paths = _make_valid_producer_fixture(tmp, tree)
    manifest["run_id"] = run
    for record in manifest["records"]:
        if record["role"] in SCRIPT_ROLES:
            paths[record["role"]] = script = ROOT / SCRIPT_ROLES[record["role"]]
            record.update(executable_sha256=sha256_file(script), git_blob_sha1=git_blob_sha1_file(script))
    return manifest, paths


OLD_REGRESSION_ROW: dict[str, Any] = {
    "arch": "host-simulated", "attempt": "old-regression", "case": "old-lab05-simulated-regression",
    "status": "passed", "evidence_class": "Simulated",
    "expected": {"status": "passed", "cases_passed": 13, "cases_failed": 0},
    "observed": {"rc": 0, "status": "passed", "cases_passed": 13, "cases_failed": 0},
    "elapsed_ms": 1, "replay_cmd": "python3 -IB scripts/test_lab05_e2e.py --bin <fos-lab>",
}


def _stand_in_run(tmp: Path, run: str = "lab05-qemu-standin1", tree: str = "7" * 40) -> dict[str, Any]:
    """A passed drill of both guests: its scratch directory, sources of a kept set and rows."""
    manifest, paths = _stand_in_producer(tmp / "products", tree, run)
    scratch = tmp / "scratch"
    scratch.mkdir(parents=True)
    producer = scratch / "producer.json"
    producer.write_text(json.dumps(manifest), encoding="utf-8")
    journal = EventJournal(scratch / "events.jsonl", scratch / "first_recording_error.json", run_id=run, tree=tree,
                           exact_tree_admission="verified", promotion_eligible=True)
    journal.append(OLD_REGRESSION_ROW)
    with contextlib.ExitStack() as patched:
        for patch in StandInGuests.patches():
            patched.enter_context(patch)
        for arch in ARCHES:
            run_arch_drill(arch, paths[f"{arch}-clean-efi"], paths[f"{arch}-fault-efi"], paths["fos-lab"],
                           scratch, tree, run, 1.0, journal)
    return {"run": run, "tree": tree, "scratch": scratch, "rows": journal.rows, "root": tmp / "kept",
            "sources": kept_sources(scratch, journal.events_path, producer, paths["fos-lab"])}


def _lines(rows: list[dict[str, Any]]) -> bytes:
    return "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows).encode("utf-8")


class Lab05KeptEvidenceTests(unittest.TestCase):
    """`fos-mtuui`: what a kept run still proves, and what it never did."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.held = _unit_tmpdir()
        cls.addClassCleanup(cls.held.cleanup)
        cls.drill = _stand_in_run(Path(cls.held.name))
        cls.rows = cls.drill["rows"]
        cls.row_of = {(r["arch"], r["case"]): i for i, r in enumerate(cls.rows)}

    def judge(self, rows: list[dict[str, Any]] | bytes, **options: Any) -> dict[str, Any]:
        raw = rows if isinstance(rows, bytes) else _lines(rows)
        return reconcile_events_bytes(raw, expected_run=self.drill["run"], expected_tree=self.drill["tree"], **options)

    def changed(self, index: int, edit: Any) -> list[dict[str, Any]]:
        rows = copy.deepcopy(self.rows)
        edit(rows[index])
        return rows

    def index_of(self, arch: str, end: str) -> int:
        return self.row_of[(arch, f"lab05-{arch}-{end}")]

    def keep(self, change: Any = None, *, root: Path | None = None) -> tuple[Path, str]:
        """A kept set of the drill. `change` gets a copy of its files first, so that index and receipt fit."""
        place = Path(tempfile.mkdtemp(dir=self.held.name))
        sources = dict(self.drill["sources"])
        if change is not None:
            for name, source in sources.items():
                (place / "files" / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, place / "files" / name)
            change(place / "files")
            sources = {str(p.relative_to(place / "files")): p for p in (place / "files").rglob("*") if p.is_file()}
        return publish_kept_run(root or place / "kept", sources, run=self.drill["run"], tree=self.drill["tree"])

    def read(self, kept: Path, receipt: str | None, **options: Any) -> dict[str, Any]:
        with swapped("run_fos_lab", options.pop("verify", StandInGuests.verify)):
            return judge_kept_run(kept, receipt=receipt, **{
                "expected_run": self.drill["run"], "expected_tree": self.drill["tree"], **options})

    def assert_refused(self, said: dict[str, Any], code: str, where: str | None = None) -> None:
        found = [(p["code"], p["where"]) for p in said["binding_problems"]]
        self.assertIn(code, [c for c, _ in found])
        if where is not None:
            self.assertIn((code, where), found)
        self.assertEqual((said["status"], said["exit_code"], said["promotion_eligible"]), ("failed", 1, False))
        self.assertEqual(said["evidence_binding"], "refused")

    def test_the_drill_and_the_reader_agree_and_a_file_of_rows_is_never_eligible(self) -> None:
        self.assertFalse(same_json(1, True))
        self.assertFalse(same_json(0, False))
        self.assertFalse(same_json(1, 1.0))
        self.assertTrue(same_json(True, True))
        for bad_json in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}', '{"a": 1, "a": 2}'):
            with self.assertRaises(ValueError):
                strict_json(bad_json)
        for bad_timeout in ("0", "-1", "nan", "inf"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                main(["--timeout", bad_timeout])
            self.assertEqual(cm.exception.code, 2)
        said = self.judge(self.rows)
        self.assertEqual((said["status"], said["contradicted_rows"], said["unproven_rows"]), ("passed", [], []))
        self.assertEqual(len(said["passed_cases"]), 31)
        self.assertFalse(said["promotion_eligible"])
        # Non-finite JSON constants, bare-CR line smuggling, all-zero sentinel trees, falsy error markers,
        # and non-object containers must all be refused (status == "failed").
        self.assertEqual(self.judge(_lines(self.rows).replace(b'"elapsed_ms":1', b'"elapsed_ms":NaN', 1))["status"], "failed")
        lines_cr = _lines(self.rows).splitlines(keepends=True)
        cr_smuggled = b"".join([lines_cr[0].rstrip(b"\n") + b"\r" + lines_cr[1], *lines_cr[2:]])
        self.assertEqual(self.judge(cr_smuggled)["status"], "failed")
        zero_tree_rows = [dict(r, tree="0" * 40) for r in self.rows]
        self.assertEqual(reconcile_events_bytes(_lines(zero_tree_rows))["status"], "failed")
        self.assertEqual(reconcile_events_bytes(_lines(zero_tree_rows), expected_tree="0" * 40)["status"], "failed")
        clean_idx = self.index_of("x86_64", "clean-control")
        for marker, val in (("first_recording_error_seq", 0), ("first_failure", False), ("error_code", ""), ("reason", {})):
            falsy_said = self.judge(self.changed(clean_idx, lambda r, m=marker, v=val: r.update({m: v})))
            self.assertEqual(falsy_said["status"], "failed", (marker, val))
        for container, val in (("observed", 42), ("stage_statuses", "passed"), ("counts", []), ("digests", True)):
            bad_obj = self.judge(self.changed(clean_idx, lambda r, c=container, v=val: r.update({c: v})))
            self.assertEqual(bad_obj["status"], "failed", (container, val))
            self.assertTrue(any(w["field"] == container for w in bad_obj["contradicted_rows"]), (container, val))
        names = ("metadata_seq", "run", "tree", "arch", "case", "status")
        bare = [{k: r[k] for k in names} for r in self.rows]
        bare[0]["exact_tree_admission"] = "verified"
        said = self.judge(bare)
        self.assertEqual((said["status"], said["exit_code"], said["promotion_eligible"]), ("did-not-run", 2, False))
        self.assertTrue(said["case_multiset_valid"])
        self.assertEqual({(p["arch"], p["case"]) for p in said["unproven_rows"]}, set(EXPECTED_DRILL_CASES))

    def test_each_field_that_a_case_needs_is_missed_and_checked(self) -> None:
        """Every leaf of every row is taken away, and changed to another value of its type and to another type."""
        # What the reader does not need. A new field has to be added here or to the reader's tables.
        free = {"elapsed_ms", "recorded_wall_ns", "replay_cmd", "checkpoint_icount", "first_bad_event_index",
                "observed.simulated_regression_extracted", "observed.rejected_clean", "observed.rejected_decoys",
                "observed.evidence_class", "observed.manifest_sha256", "observed.original_manifest_sha256",
                "observed.minimized_manifest_sha256", "digests.rr_log_header_hex", "digests.rr_log_bytes"}
        # Checked for all rows of a file by older code, which has its own tests.
        framed = {"metadata_seq", "run", "tree", "arch", "case", "status"}
        tried = {"away": 0, "changed": 0}
        for index, row in enumerate(self.rows):
            for name, value in row.items():
                leaves = [(name, k) for k in value] if isinstance(value, dict) else [(name,)]
                for leaf in leaves:
                    field = ".".join(leaf)
                    needed = field == "observed.simulated_regression_extracted" and "minimized" in row["case"]
                    if name in framed or (field in free and not needed):
                        continue
                    old = value[leaf[1]] if len(leaf) == 2 else value

                    def put(target: dict[str, Any], new: Any, leaf: tuple[str, ...] = leaf) -> None:
                        holder = target[leaf[0]] if len(leaf) == 2 else target
                        holder.pop(leaf[-1]) if new is None else holder.__setitem__(leaf[-1], new)

                    # An absent null says the same. An incomplete `expected` differs from the case's.
                    if old is not None:
                        away = self.judge(self.changed(index, lambda r: put(r, None)))
                        want = "failed" if name == "expected" else "did-not-run"
                        self.assertEqual(away["status"], want, (row["case"], field, away["contradicted_rows"]))
                        tried["away"] += 1
                    other = {bool: not old, int: -1, str: "0" * 64, list: [], type(None): "another"}[type(old)]
                    for new in (other, 1 if old is True else [old], *([0] if type(old) is int and old > 0 else [])):
                        said = self.judge(self.changed(index, lambda r, new=new: put(r, new)))
                        self.assertEqual(said["status"], "failed", (row["case"], field, new))
                        tried["changed"] += 1
        self.assertGreater(tried["away"], 300)
        self.assertGreater(tried["changed"], 700)

    def test_no_shape_of_a_value_stops_the_reader(self) -> None:
        shapes = (None, True, -1, 1.5, "", "x", [], [[]], {}, {"a": [1]})
        kinds = [0, *(self.index_of("x86_64", case) for case in (
            "clean-control", KEPT_CAPTURES["minimized_fault"][0], "neg-smp-only-replay-gap-preserved"))]
        for index in kinds:
            for name, old in self.rows[index].items():
                for shape in shapes:
                    if name in ("elapsed_ms", "recorded_wall_ns", "replay_cmd", "checkpoint_icount",
                                "first_bad_event_index") or same_json(shape, old) or (shape is None and old is None):
                        continue
                    said = self.judge(self.changed(index, lambda r, n=name, s=shape: r.update({n: s})))
                    if old or shape:  # an empty value where null was says the same
                        self.assertNotEqual(said["status"], "passed", (self.rows[index]["case"], name, shape))
                    self.assertFalse(said["promotion_eligible"])
        for line in (b"null", b"[]", b"3", b'"x"', b"{}", b"\xff", b"[" * 5000):
            self.assertNotEqual(self.judge(_lines(self.rows) + line + b"\n")["status"], "passed", line[:9])

    def test_a_recording_that_failed_is_no_evidence_and_outranks_what_is_missing(self) -> None:
        clean, small = self.index_of("x86_64", "clean-control"), self.index_of("x86_64", KEPT_CAPTURES["minimized_fault"][0])
        first = {"stage": "capture", "error_code": "RecordingTimeout", "replay_symptom_only": False}
        later = {"stage": "cold_replay", "error_code": "ReplayPlaybackMismatch", "replay_symptom_only": True}
        rows = self.changed(clean, lambda r: r.update(first_failure=first))
        rows[small]["first_failure"] = later
        said = self.judge(rows)
        self.assertEqual((said["status"], said["exit_code"]), ("failed", 1))
        self.assertEqual(said["first_recording_error"]["error_code"], "RecordingTimeout")
        self.assertEqual(said["contradicted_rows"][0]["case"], "lab05-x86_64-clean-control")
        # One stage says otherwise than the row.
        said = self.judge(self.changed(clean, lambda r: r["stage_statuses"].update(cold_replay="failed")))
        self.assertEqual((said["status"], said["contradicted_rows"][0]["field"]), ("failed", "stage_statuses.cold_replay"))
        # A case that failed is not hidden by one that is missing, and neither by a row that proves nothing.
        rows = self.changed(clean, lambda r: r.update(status="failed"))
        rows[small]["observed"] = {}
        said = self.judge(rows[:-1])
        self.assertEqual((said["status"], said["exit_code"]), ("failed", 1))
        self.assertTrue(said["missing_expected_cases"] and said["unproven_rows"])

    def test_rows_missing_at_either_end_or_inside_and_duplicate_keys(self) -> None:
        def numbered(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [dict(r, metadata_seq=i) for i, r in enumerate(rows, 1)]

        for gone in range(31):
            rest = self.rows[:gone] + self.rows[gone + 1:]
            for rows, status in ((numbered(rest), "did-not-run"), (rest, "did-not-run" if gone == 30 else "failed")):
                said = self.judge(rows)
                self.assertEqual((said["status"], said["promotion_eligible"]), (status, False), gone)
                self.assertEqual(said["missing_expected_cases"], [f"{self.rows[gone]['arch']}:{self.rows[gone]['case']}"])
        lines = _lines(self.rows).splitlines(keepends=True)
        for index in range(31):
            for twice in (b'{"status":"failed",', b'{"status":"passed",'):
                said = self.judge(b"".join([*lines[:index], twice + lines[index][1:], *lines[index + 1:]]))
                self.assertEqual((said["status"], said["exit_code"]), ("failed", 1), index)
                self.assertNotIn(self.rows[index]["case"], said["passed_cases"])

    def test_swapped_captures_and_decoys_are_noticed_in_the_rows(self) -> None:
        def swap(one: int, other: int, *names: str) -> list[dict[str, Any]]:
            rows = copy.deepcopy(self.rows)
            for name in names:
                rows[one][name], rows[other][name] = rows[other][name], rows[one][name]
            return rows

        for arch in ARCHES:
            clean, orig, decoy, small = (self.index_of(arch, case) for case, _ in KEPT_CAPTURES.values())
            for one, other in ((clean, orig), (orig, small), (decoy, small), (orig, decoy)):
                self.assertEqual(self.judge(swap(one, other, "digests"))["status"], "failed", (arch, one, other))
            # A decoy with the same exit is no minimized failure.
            rows = self.changed(small, lambda r: r["observed"].update(
                violated_transition=f"BootStageFailed:{arch}:handoff:decoy_same_exit"))
            self.assertEqual(self.judge(rows)["contradicted_rows"][0]["field"], "observed.violated_transition")
        orig = [self.index_of(arch, "orig-boot-order-capture") for arch in ARCHES]
        self.assertEqual(self.judge(swap(*orig, "digests"))["status"], "failed")

    def test_digests_that_are_well_formed_and_do_not_fit_together(self) -> None:
        """Each time one digest is another valid one, so only the comparison it is made for can tell."""
        def only(row: int, field: str, value: str) -> None:
            said = self.judge(self.changed(row, lambda r: r["digests"].update({field: value})))
            self.assertEqual(said["status"], "failed", (row, field))
            self.assertEqual({w["field"] for w in said["contradicted_rows"]}, {f"digests.{field}"}, (row, field))

        def of(row: int, field: str) -> str:
            return self.rows[row]["digests"][field]

        for arch in ARCHES:
            clean, orig, decoy, small = (self.index_of(arch, case) for case, _ in KEPT_CAPTURES.values())
            for row in (clean, orig, decoy, small):
                only(row, "serial_cold_repeat_sha256", "5" * 64)
            for row in (orig, decoy, small):
                only(row, "firmware_sha256", "5" * 64)
            for row in (decoy, small):
                only(row, "guest_binary_sha256", "5" * 64)
            for row, other in ((clean, orig), (decoy, orig), (decoy, clean), (small, orig), (small, decoy), (small, clean)):
                only(row, "rr_log_sha256", of(other, "rr_log_sha256"))
            only(decoy, "manifest_sha256", of(orig, "manifest_sha256"))
            only(decoy, "manifest_sha256", of(clean, "manifest_sha256"))
            # Even if small's observed.minimized_manifest_sha256 is updated to match clean, (small, clean) still catches it!
            clean_mf = of(clean, "manifest_sha256")
            small_eq_clean = self.judge(self.changed(small, lambda r, m=clean_mf: (
                r["digests"].update(manifest_sha256=m),
                r["observed"].update(minimized_manifest_sha256=m),
            )))
            self.assertEqual(small_eq_clean["status"], "failed")
            self.assertEqual({w["field"] for w in small_eq_clean["contradicted_rows"]}, {"digests.manifest_sha256"})
            only(clean, "guest_binary_sha256", of(orig, "guest_binary_sha256"))
        clean = [self.index_of(arch, "clean-control") for arch in ARCHES]
        only(clean[1], "guest_binary_sha256", of(clean[0], "guest_binary_sha256"))

    def test_the_unmodelled_gap_stays_a_gap(self) -> None:
        for arch in ARCHES:
            index = self.index_of(arch, "neg-smp-only-replay-gap-preserved")
            self.assertEqual(self.rows[index]["observed"]["replay_gap"], SMP_GAP)
            for edit in ({"replay_gap": None}, {"simulated_regression_extracted": True}):
                said = self.judge(self.changed(index, lambda r, edit=edit: r["observed"].update(edit)))
                self.assertNotEqual(said["status"], "passed", edit)
            said = self.judge(self.changed(index, lambda r: r.update(qualifies_hardware_or_unmodeled_smp=True)))
            self.assertEqual(said["status"], "failed")

    def test_a_kept_run_is_eligible_with_its_receipt_only(self) -> None:
        kept, receipt = self.keep()
        said = self.read(kept, receipt)
        self.assertEqual((said["status"], said["exit_code"], said["promotion_eligible"]), ("passed", 0, True), said["binding_problems"])
        self.assertEqual((said["evidence_binding"], said["captures_verified"], said["comparisons_verified"]), ("verified", 8, 4))
        ran: list[Any] = []

        def watched(program: Path, args: list[str], timeout: float = 30.0) -> tuple[int, dict[str, Any]]:
            ran.append(program)
            return StandInGuests.verify(program, args, timeout)

        said = self.read(kept, None, verify=watched)
        self.assertEqual((said["status"], said["evidence_binding"], ran), ("did-not-run", "no-receipt", []))
        said = self.read(kept, None, verify=watched, fos_lab=Path("another"))
        self.assertEqual((said["status"], said["captures_verified"], set(ran)), ("did-not-run", 8, {Path("another")}))
        self.assertFalse(said["promotion_eligible"])
        ran.clear()
        self.assert_refused(self.read(kept, "1" * 64, verify=watched), "KEPT_RECEIPT_MISMATCH")
        self.assertEqual(ran, [])
        self.assert_refused(self.read(kept, receipt, expected_run="lab05-qemu-another"), "KEPT_FOREIGN_RUN")
        self.assert_refused(self.read(kept, receipt, expected_tree="8" * 40), "KEPT_FOREIGN_RUN")
        # Old evidence is still legible, and called what it is.
        with mock.patch.object(time, "time_ns", return_value=time.time_ns() + (KEPT_SECONDS + 1) * 10**9):
            said = self.read(kept, receipt)
        self.assertEqual((said["status"], said["evidence_binding"], said["captures_verified"]), ("did-not-run", "expired", 8))
        self.assertFalse(said["promotion_eligible"])

    def test_only_a_refused_build_is_asked_for_again(self) -> None:
        import landing_gate as gate

        attempt = "rchw-0b9f5a3c-7c1d-4e0a-9b55-3f2a1c4d5e6f"

        def said(rc: int, last: bool, clear: bool) -> bytes:
            """rch's receipt: the command ended with this status, or nothing has started, or nobody knows."""
            if rc in (0, 101):
                body = dict(outcome="completed", location="remote", remote_exit_code=rc,
                            admission=dict(local_wrapper_id=attempt))
            else:
                started = False if clear or not last else None
                body = dict(outcome="refused", location="local", refusal=dict(
                    local_wrapper_id=attempt, command_started=started, evidence_conflict=False))
            return json.dumps(body).encode()

        held = _unit_tmpdir()
        self.addCleanup(held.cleanup)
        folder = Path(held.name)
        # What rch exits with at each try, whether its last refusal is certain, and the tries that are made.
        for number, (exits, clear, tries) in enumerate((
            ([0], True, 1), ([103, 120, 0], True, 3), ([103, 101], True, 2), ([101, 0], True, 1), ([102, 0], True, 1),
            ([103, 0], False, 1), ([103, 103, 0], False, 2), ([103] * 20, True, gate.OFFLOAD_TRIES),
        )):
            calls: list[list[str]] = []

            def invoke(command: list[str], *, calls=calls, exits=exits, clear=clear, tries=tries, **_: Any) -> Any:
                calls.append(command)
                rc = exits[len(calls) - 1]
                return subprocess.CompletedProcess(command, rc, said(rc, len(calls) == tries, clear),
                                                   f"try {len(calls)}".encode())

            logs = folder / f"logs-{number}"
            logs.mkdir()
            with mock.patch.object(subprocess, "run", side_effect=invoke), \
                    mock.patch.object(gate, "matching_overlay", return_value=True), \
                    mock.patch.object(time, "sleep") as pause:
                rc, log, ended = offload_build("fos-lab", ["rch", "exec", "--"], {}, logs, [])
            self.assertEqual((len(calls), rc, log), (tries, exits[tries - 1], f"try {tries}"))
            self.assertEqual((pause.call_count, len(list(logs.iterdir()))), (tries - 1, tries))
            self.assertEqual((logs / f"fos-lab-{tries}.log").read_text(), log)
            self.assertEqual(ended["end"], "completed" if rc in (0, 101) else "refused" if clear else "unrecognized")
        # The worker must get what was staged, and a build that nobody ends has no result.
        for overlay, run in ((False, None), (True, subprocess.TimeoutExpired(["rch"], 900, stderr=b"so far"))):
            with mock.patch.object(gate, "matching_overlay", return_value=overlay), \
                    mock.patch.object(subprocess, "run", side_effect=run) as started, \
                    self.assertRaises(BuildUnavailable):
                offload_build(f"fos-lab-{overlay}", ["rch", "exec", "--"], {}, folder, [])
            self.assertEqual(started.call_count, int(overlay))
        self.assertEqual((folder / "fos-lab-True-1.log").read_text(), "so far")

    def test_the_report_counts_by_guest_and_names_the_first_divergence(self) -> None:
        run, tree = self.drill["run"], self.drill["tree"]
        kept, receipt = self.keep()
        said = public_report(self.read(kept, receipt), run=run, tree=tree)
        self.assertEqual(said["counts"], {
            "host-simulated": {"embedding": "Simulated", "expected": 1, "passed": 1},
            **{arch: {"embedding": "NativeQemuTcg", "expected": 15, "passed": 15} for arch in ARCHES}})
        self.assertEqual(set(said["producers"]), set(REQUIRED_PRODUCER_ROLES))
        self.assertEqual((said["run"], said["tree"], said["first_divergence"]), (run, tree, None))
        # One case of each kind on one guest. The other guest's counts stay.
        rows = self.changed(self.index_of("x86_64", "clean-control"), lambda r: r.update(attempt="another"))
        rows[self.index_of("x86_64", "orig-boot-order-capture")]["status"] = "failed"
        rows[self.index_of("x86_64", "real-same-exit-decoy-rejected")]["status"] = "did-not-run"
        rows[self.index_of("x86_64", "neg-modified-disk")]["observed"] = {}
        gone = self.index_of("x86_64", "neg-wrong-architecture")
        rows = [dict(r, metadata_seq=i) for i, r in enumerate(rows[:gone] + rows[gone + 1:], 1)]
        said = public_report(self.judge(rows), run=run, tree=tree)
        self.assertEqual(said["counts"]["x86_64"], {
            "embedding": "NativeQemuTcg", "expected": 15, "passed": 10, "contradicted": 1, "failed": 1,
            "did-not-run": 1, "unproven": 1, "missing": 1})
        self.assertEqual(said["counts"]["aarch64"]["passed"], 15)
        self.assertEqual(said["first_divergence"]["case"], "lab05-x86_64-orig-boot-order-capture")
        # Nothing private and nothing endless, whatever a file or a caller says.
        names = ("metadata_seq", "run", "tree", "arch", "case", "status")
        bare = self.judge([{k: r[k] for k in names} for r in self.rows])
        said = public_report(bare, run="/Users/someone/run; rm", tree="x" * 4000)
        self.assertEqual((len(said["unproven_rows"]), said["unproven_rows_count"]), (20, len(bare["unproven_rows"])))
        self.assertNotIn("records", said)
        self.assertNotIn("/Users/", json.dumps(said))
        self.assertNotIn("someone", said["replay_cmd"])
        self.assertLess(len(json.dumps(said)), 16_000)

        # Even Unicode-escaped canaries/secrets/paths inside raw untrusted events.jsonl must be scrubbed and bounded.
        tainted_line = (
            '{"metadata_seq":1,"run":"/Users/victim \\u0043ANARY_RUN_1",'
            '"tree":"/Users/victim \\u0043ANARY_TREE_2 ' + ("z" * 4000) + '",'
            '"arch":"x86_64","case":"/Users/victim \\u0043ANARY_CASE_3","status":"failed",'
            '"exact_tree_admission":"verified","first_failure":{"stage":"capture","error_code":"ERR",'
            '"scrubbed_context":"\\u001b[31m/Users/victim \\u0043ANARY_FF_4 BEARER tok999 ' + ("q" * 4000) + '",'
            '"replay_symptom_only":false}}\n'
        ).encode("utf-8")
        tainted_rep = public_report(reconcile_events_bytes(tainted_line, expected_run=run, expected_tree=tree), run=run, tree=tree)
        dumped_tainted = json.dumps(tainted_rep)
        for leak in ("/Users/", "CANARY_RUN_1", "CANARY_TREE_2", "CANARY_CASE_3", "CANARY_FF_4", "tok999", "\x1b"):
            self.assertNotIn(leak, dumped_tainted)
        self.assertLess(len(dumped_tainted), 16_000)

    def test_no_file_of_a_kept_run_can_change_and_no_verifier_be_missing(self) -> None:
        kept, receipt = self.keep()
        names = sorted(self.drill["sources"])
        for name in names:
            path, away = kept / name, kept.parent / "away"
            data = path.read_bytes()
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            self.assert_refused(self.read(kept, receipt), "KEPT_FILE_CHANGED", name)
            path.write_bytes(data)
            os.rename(path, away)
            self.assert_refused(self.read(kept, receipt), "KEPT_FILE_MISSING", name)
            path.symlink_to(away)
            self.assert_refused(self.read(kept, receipt), "KEPT_FILE_IRREGULAR", name)
            path.unlink()
            os.rename(away, path)
        (kept / "x86_64" / "more.txt").write_text("x", encoding="utf-8")
        self.assert_refused(self.read(kept, receipt), "KEPT_FILE_UNKNOWN", "x86_64/more.txt")
        (kept / "x86_64" / "more.txt").unlink()
        self.assertTrue(self.read(kept, receipt)["promotion_eligible"])

        # Replacing index.json itself with a symlink to an external matching copy must be refused.
        idx_path = kept / "index.json"
        idx_bytes = idx_path.read_bytes()
        ext_idx = kept.parent / "external_index.json"
        ext_idx.write_bytes(idx_bytes)
        idx_path.unlink()
        idx_path.symlink_to(ext_idx)
        self.assert_refused(self.read(kept, receipt), "KEPT_FILE_IRREGULAR", "index.json")
        idx_path.unlink()
        idx_path.write_bytes(idx_bytes)
        ext_idx.unlink()

        # Non-ASCII / malformed receipt must fail cleanly without TypeError; non-positive published_ns / zero tree refused.
        self.assert_refused(self.read(kept, "\u00e9" * 64), "KEPT_RECEIPT_MISMATCH", "index.json")
        for bad_idx_edit in ({"published_ns": 0}, {"published_ns": -1}, {"tree": "0" * 40}, {"run": "../bad"}):
            mut_idx = strict_json(idx_bytes.decode("utf-8"))
            mut_idx.update(bad_idx_edit)
            idx_path.write_text(json.dumps(mut_idx), encoding="utf-8")
            self.assert_refused(self.read(kept, None), "KEPT_INDEX_UNREADABLE", "index.json")
        idx_path.write_bytes(idx_bytes)

        # read_manifest must reject CR, Unicode line-separator smuggling, and empty keys.
        bad_mf_dir = kept.parent / "bad_manifest_check"
        bad_mf_dir.mkdir(exist_ok=True)
        for bad_mf in (b"a=1\rb=2\n", b"=empty\n", b"a=1\n\n"):
            (bad_mf_dir / "capture_manifest.txt").write_bytes(bad_mf)
            with self.assertRaises(ValueError):
                read_manifest(bad_mf_dir)
        (bad_mf_dir / "capture_manifest.txt").write_bytes("arch=x86_64\u2028run_id=forged\n".encode("utf-8"))
        self.assertNotIn("run_id", read_manifest(bad_mf_dir))

        def absent(*_args: Any, **_kw: Any) -> tuple[int, dict[str, Any]]:
            raise subprocess.TimeoutExpired("fos-lab", 1)

        said = self.read(kept, receipt, verify=absent)
        self.assertEqual((said["status"], said["exit_code"], said["evidence_binding"]), ("did-not-run", 2, "unread-captures"))
        self.assertFalse(said["promotion_eligible"])

    def test_a_set_that_was_wrong_when_it_was_kept_is_refused(self) -> None:
        """Index and receipt fit here, so only what the files say about each other can tell."""
        def rewrite(files: Path, name: str, edit: Any) -> None:
            value = strict_json((files / name).read_text(encoding="utf-8"))
            edit(value)
            (files / name).write_text(json.dumps(value), encoding="utf-8")

        def swap(files: Path, one: str, other: str) -> None:
            os.rename(files / one, files / "third")
            os.rename(files / other, files / one)
            os.rename(files / "third", files / other)

        for role in REQUIRED_PRODUCER_ROLES:
            def foreign(files: Path, role: str = role) -> None:
                rewrite(files, "producer.json", lambda m: next(
                    r for r in m["records"] if r["role"] == role).update(executable_sha256="3" * 64))
            self.assert_refused(self.read(*self.keep(foreign)), "PRODUCER_DIGEST_MISMATCH", role)
        self.assert_refused(self.read(*self.keep(
            lambda f: rewrite(f, "producer.json", lambda m: m.update(run_id="another")))), "KEPT_FOREIGN_PRODUCER")
        self.assert_refused(self.read(*self.keep(
            lambda f: rewrite(f, "producer.json", lambda m: m["records"].pop()))), "PRODUCER_ROLE_MISSING")
        for one, other, code in (
            ("x86_64/orig_fault", "aarch64/orig_fault", "KEPT_CAPTURE_FOREIGN"),
            ("x86_64/real_decoy", "x86_64/minimized_fault", "KEPT_ROW_MISMATCH"),
            ("aarch64/clean_control", "aarch64/orig_fault", "KEPT_CAPTURE_FOREIGN"),
        ):
            self.assert_refused(self.read(*self.keep(lambda f, a=one, b=other: swap(f, a, b))), code)

        # A digest and its row together, and everything else that names them. What the capture is stays.
        def both(files: Path) -> None:
            capture = files / "x86_64" / "clean_control"
            (capture / "replay.bin").write_bytes(b"another log")
            old = read_manifest(capture)["rr_log_sha256"]
            before = sha256_file(capture / "capture_manifest.txt")
            rewrite_manifest_field(capture, "rr_log_sha256", sha256_bytes(b"another log"))
            events = (files / "events.jsonl").read_text(encoding="utf-8")
            events = events.replace(old, sha256_bytes(b"another log"))
            (files / "events.jsonl").write_text(
                events.replace(before, sha256_file(capture / "capture_manifest.txt")), encoding="utf-8")

        kept, receipt = self.keep()
        both(kept)
        index = strict_json((kept / "index.json").read_text(encoding="utf-8"))
        for name in index["files"]:
            index["files"][name] = {"bytes": (kept / name).stat().st_size, "sha256": sha256_file(kept / name)}
        (kept / "index.json").write_text(json.dumps(index), encoding="utf-8")
        self.assert_refused(self.read(kept, receipt), "KEPT_RECEIPT_MISMATCH")
        said = self.read(kept, None, fos_lab=Path("another"))
        self.assertEqual((said["status"], said["evidence_binding"], said["promotion_eligible"]), ("did-not-run", "no-receipt", False))

        # The verifier has the last word about each capture and each comparison.
        for bad in range(12):
            asked = iter(range(99))

            def wrong(program: Path, args: list[str], timeout: float = 30.0, bad: int = bad,
                      asked: Any = asked) -> tuple[int, dict[str, Any]]:
                rc, said = StandInGuests.verify(program, args, timeout)
                return (rc, said) if next(asked) != bad else (1 - rc, said)

            self.assert_refused(self.read(*self.keep(), verify=wrong), "CAPTURE_REFUSED")

        # Malformed kept artifacts (unhashable arch/case, missing capture digests, flag-shaped firmware_sha256,
        # and NaN in producer.json) must be refused cleanly without crashing.
        def corrupt_unhashable(files: Path) -> None:
            raw_lines = (files / "events.jsonl").read_text(encoding="utf-8").splitlines()
            parsed = [strict_json(ln) for ln in raw_lines]
            for r in parsed:
                if r.get("case") == "lab05-x86_64-clean-control":
                    r["arch"] = ["x86_64"]
            (files / "events.jsonl").write_text("\n".join(json.dumps(r) for r in parsed) + "\n", encoding="utf-8")
        self.assert_refused(self.read(*self.keep(corrupt_unhashable)), "KEPT_ROW_MISMATCH", "x86_64/clean_control")

        def corrupt_missing_digests(files: Path) -> None:
            raw_lines = (files / "events.jsonl").read_text(encoding="utf-8").splitlines()
            parsed = [strict_json(ln) for ln in raw_lines]
            for r in parsed:
                if r.get("case") == "lab05-x86_64-clean-control":
                    r["digests"] = []
            (files / "events.jsonl").write_text("\n".join(json.dumps(r) for r in parsed) + "\n", encoding="utf-8")
        self.assert_refused(self.read(*self.keep(corrupt_missing_digests)), "KEPT_ROW_MISMATCH", "x86_64/clean_control")

        def corrupt_fw_flag(files: Path) -> None:
            rewrite_manifest_field(files / "x86_64" / "clean_control", "firmware_sha256", "--allow-pass")
        self.assert_refused(self.read(*self.keep(corrupt_fw_flag)), "KEPT_CAPTURE_FOREIGN", "x86_64/clean_control")

        def corrupt_nan_producer(files: Path) -> None:
            (files / "producer.json").write_text('{"schema":"lab05-producer-manifest-v1","records":[NaN]}', encoding="utf-8")
        self.assert_refused(self.read(*self.keep(corrupt_nan_producer)), "PRODUCER_MANIFEST_UNREADABLE", "producer.json")

    def test_an_interrupted_publication_loses_no_usable_set(self) -> None:
        root = Path(tempfile.mkdtemp(dir=self.held.name)) / "kept"
        runs = [f"lab05-qemu-keep{n}" for n in range(9)]
        publish = lambda n: publish_kept_run(root, self.drill["sources"], run=runs[n], tree=self.drill["tree"])  # noqa: E731
        usable = lambda kept, receipt: self.assertEqual(check_kept_files(kept, receipt)[1], [])  # noqa: E731
        first, second = publish(0), publish(1)
        steps = {"copy": (shutil, "copyfile"), "sync": (os, "fsync"), "rename": (os, "rename"), "read": (hmac, "compare_digest")}
        for name, (module, function) in steps.items():
            real, calls = getattr(module, function), []

            def counted(*args: Any, real: Any = real, calls: list[int] = calls, stop: Any = None, **kw: Any) -> Any:
                calls.append(1)
                if stop is not None and len(calls) > stop:
                    raise KeyboardInterrupt
                return real(*args, **kw)

            for stop in ((0, 7) if name in ("copy", "sync") else (0, 1)):
                calls.clear()
                with mock.patch.object(module, function, side_effect=lambda *a, stop=stop, c=counted, **k: c(*a, stop=stop, **k)):
                    with self.assertRaises(KeyboardInterrupt):
                        publish(2)
                usable(*second)
                left = [p for p in root.iterdir() if p.is_dir()]
                if name != "rename" or stop == 0:
                    usable(*first)
                    # Published or not, a half-written set never has the name of a run.
                    for kept in kept_runs(root):
                        self.assertEqual(check_kept_files(kept, None)[1], [], (name, stop, kept.name))
                self.assertLessEqual(len(left), 4)
                if (root / runs[2]).exists():
                    os.rename(root / runs[2], root.parent / f"third-{name}-{stop}")
                    for path in root.glob(".retired-*"):
                        os.rename(path, root / runs[0])
        third = publish(3)
        self.assertEqual([p.name for p in kept_runs(root)], [runs[3], runs[1]])
        self.assertEqual(sorted(p.name for p in root.iterdir()), sorted([".lock", runs[1], runs[3]]))
        usable(*third)
        for n in range(4, 8):
            newest = publish(n)
            self.assertLessEqual(len(kept_runs(root)), KEPT_SETS)
            usable(*newest)
        # What cannot be kept leaves the others alone, and nothing of its own.
        before = sorted(p.name for p in root.iterdir())

        def damaged(source: Path, copy: Path) -> None:
            copy.write_bytes(source.read_bytes()[:-1] + b"?")

        for patch, why in (
            (swapped("KEPT_BYTES", 10), "bytes are more than"),
            (mock.patch.object(shutil, "copyfile", side_effect=OSError(28, "No space left on device")), "No space left"),
            (mock.patch.object(shutil, "copyfile", side_effect=damaged), "read back: KEPT_FILE_CHANGED"),
        ):
            with patch, self.assertRaisesRegex(KeepRefused, why):
                publish(8)
            self.assertEqual(sorted(p.name for p in root.iterdir()), before, why)
        with self.assertRaisesRegex(KeepRefused, "is kept already"):
            publish(7)
        # Path-traversal run names, all-zero trees, and unsafe source paths must all be refused cleanly.
        for bad_run in ("../escape", ".hidden", "a/b", "", "a\\b"):
            with self.assertRaisesRegex(KeepRefused, "invalid run"):
                publish_kept_run(root, self.drill["sources"], run=bad_run, tree=self.drill["tree"])
        with self.assertRaisesRegex(KeepRefused, "invalid tree"):
            publish_kept_run(root, self.drill["sources"], run="lab05-qemu-badtree", tree="0" * 40)
        sample_src = next(iter(self.drill["sources"].values()))
        for bad_name in ("../escape.txt", "/abs/path.txt", "index.json", "a/../../b", "a\\b", ""):
            with self.assertRaisesRegex(KeepRefused, "unsafe kept path"):
                publish_kept_run(root, {bad_name: sample_src}, run="lab05-qemu-badsrc", tree=self.drill["tree"])
        self.assertFalse((root.parent / "escape").exists())
        self.assertFalse((root.parent / "escape.txt").exists())
        self.assertEqual(sorted(p.name for p in root.iterdir()), before)
        usable(*newest)

        # Backward wall-clock jump must never cause publish_kept_run to delete the newly published set.
        with mock.patch.object(time, "time_ns", return_value=1):
            back_kept, back_rcpt = publish_kept_run(
                root, self.drill["sources"], run="lab05-qemu-backclock", tree=self.drill["tree"]
            )
        self.assertTrue(back_kept.is_dir())
        usable(back_kept, back_rcpt)

        # Non-regular symlink for events.jsonl / producer.json in kept run must be refused cleanly.
        sym_kept, sym_rcpt = self.keep()
        (sym_kept / "events.jsonl").unlink()
        (sym_kept / "events.jsonl").symlink_to("/etc/hosts")
        sym_judged = self.read(sym_kept, sym_rcpt)
        self.assertEqual(sym_judged["status"], "failed")
        self.assertTrue(
            any(p["code"] == "KEPT_FILE_IRREGULAR" and p["where"] == "events.jsonl"
                for p in sym_judged["binding_problems"]),
            sym_judged["binding_problems"],
        )

        # public_report scrubs arbitrary extra string/list fields so secrets/paths never escape.
        pub = public_report(
            {
                "records": [],
                "contradicted_rows": [],
                "unproven_rows": [],
                "binding_problems": [],
                "first_recording_error": None,
                "first_failed_case": None,
                "missing_expected_cases": [],
                "extra_secret": "CANARY_SECRET_12345 /Users/private/secret.pem",
            },
            run="run-1",
            tree=self.drill["tree"],
        )
        self.assertNotIn("CANARY_SECRET_12345", pub["extra_secret"])
        self.assertNotIn("/Users/private", pub["extra_secret"])

    def drive(self, tmp: Path, *more: Any) -> tuple[int, dict[str, Any], Path]:
        """The driver's main function with stand-in products and guests."""
        tree, base = "9" * 40, tmp / "big"
        base.mkdir()
        fixed = uuid.UUID(int=0xABCDEF01 << 96)
        manifest, paths = _stand_in_producer(tmp / "products", tree, f"lab05-qemu-{fixed.hex[:8]}")
        seen = {r["role"]: r for r in manifest["records"]}
        old = subprocess.CompletedProcess(["python3"], 0, json.dumps(OLD_REGRESSION_ROW["expected"]), "")
        out = io.StringIO()
        with contextlib.ExitStack() as patched:
            for patch in [*StandInGuests.patches(), *more,
                          mock.patch.object(uuid, "uuid4", return_value=fixed),
                          mock.patch.dict(os.environ, {"BIG_SCRATCH": str(base), "FOS_SOURCE_TREE": tree}),
                          mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True}),
                          mock.patch.object(lab06, "find_edk2_firmware", return_value="/no/firmware"),
                          mock.patch.object(shutil, "which", return_value="/usr/bin/qemu-img"),
                          mock.patch.object(subprocess, "run", return_value=old),
                          swapped("build_from_export", lambda *_: (seen, paths)),
                          contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO())]:
                patched.enter_context(patch)
            rc = main(["--build-export", "b" * 40, tree, "commit"])
        return rc, strict_json(out.getvalue()), base

    def test_the_driver_keeps_what_it_passed_and_clears_the_rest(self) -> None:
        with _unit_tmpdir() as td:
            rc, said, base = self.drive(Path(td))
            self.assertEqual((rc, said["status"], said["promotion_eligible"]), (0, "passed", True), said["kept_run"])
            self.assertEqual(said["kept_run"]["evidence_binding"], "verified")
            self.assertEqual([p.name for p in base.glob("lab05-qemu-*")], [Path(said["events_jsonl"]).parent.name])
            self.assertEqual([p.name for p in Path(said["events_jsonl"]).parent.iterdir()], ["events.jsonl"])
            kept, receipt = Path(said["kept_run"]["path"]), said["kept_run"]["receipt"]
            again = self.read(kept, receipt, expected_run=said["run"], expected_tree=said["tree"])
            self.assertTrue(again["promotion_eligible"])
            # The file that stays in the scratch directory is a list, in another process too.
            proc = subprocess.run(
                [sys.executable, "-IB", str(ROOT / "scripts" / "lab05_qemu_replay.py"), "--reconcile",
                 said["events_jsonl"], "--expected-run", said["run"], "--expected-tree", said["tree"]],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60.0, check=False)
            listed = strict_json(proc.stdout)
            self.assertEqual((proc.returncode, listed["status"], listed["promotion_eligible"]), (2, "did-not-run", False))
            self.assertEqual((len(listed["passed_cases"]), listed["evidence_binding"]), (31, "none"))

    def test_a_run_that_cannot_be_kept_is_not_eligible_and_stays(self) -> None:
        with _unit_tmpdir() as td:
            rc, said, base = self.drive(Path(td), swapped("KEPT_BYTES", 10))
            self.assertEqual((rc, said["status"], said["promotion_eligible"]), (2, "did-not-run", False))
            self.assertEqual(said["kept_run"]["problems"][0]["code"], "NOT_KEPT")
            self.assertTrue((Path(said["events_jsonl"]).parent / "x86_64" / "orig_fault" / "replay.bin").is_file())
            self.assertEqual(kept_runs(base / "lab05-kept"), [])


if __name__ == "__main__":
    sys.exit(main())
