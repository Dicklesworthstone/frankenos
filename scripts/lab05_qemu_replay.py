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
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import shutil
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
    return hashlib.sha1(header + data).hexdigest()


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
    if rc != 0 or not scratch.exists():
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
    out = lab06.ANSI_OSC_RE.sub("", str(cmd or ""))
    out = lab06.ANSI_CSI_RE.sub("", out)
    out = out.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    out = lab06.CONTROL_CHARS_RE.sub("", out)
    out = lab06.SECRET_PATTERNS_RE.sub("[REDACTED_SECRET]", out)
    out = lab06.QMP_PATH_RE.sub("[REDACTED_QMP]", out)
    out = lab06.ABS_PATH_RE.sub("<PATH>", out)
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
    messages = [gate.decode(line) for line in log.splitlines()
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
        if not gate.matching_overlay(overlay):
            raise BuildUnavailable(f"{role} overlay changed before transfer")
        with (scratch / f"{role}.log").open("xb") as stream:
            try:
                proc = subprocess.run(compiler, stdout=stream, stderr=subprocess.STDOUT, env=env,
                                      stdin=subprocess.DEVNULL, timeout=900, check=False)
            except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
                raise BuildUnavailable(f"{role} {type(exc).__name__}") from exc
        log = (scratch / f"{role}.log").read_text(errors="replace")
        if (proc.returncode in (102, 103, 120, 124) or gate.RCH_UNCONFIRMED.search(log)
                or not gate.matching_overlay(overlay)):
            reason = re.search(r"\bRCH-[A-Z][0-9]{3}\b", log)
            raise BuildUnavailable(f"{role} {reason[0] if reason else 'no remote confirmation'}")
        gate.require(proc.returncode == 0, f"{role} remote build exited {proc.returncode}")
        if not gate.verify_source(log, compiler, files):
            raise BuildUnavailable(f"{role} missing source receipt")
        source = gate.decode(re.search(r"(?m)^\[RCH\] source content receipt: (.+)$", log)[1])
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
            role=role, producer_kind="rch_clean_overlay_receipt", tree=tree, arch=arch,
            attempt=f"{run}-{job}", tool="rch:" + gate.shell_join(compiler[compiler.index("--") + 1:]),
            features=features, executable_sha256=sha256_file(path), rch_tree_sha256=tree,
            rch_base_commit=base, rch_overlay_fingerprint=overlays[0][1], rch_worker=source["worker_id"],
            rch_job_id=job, source_receipt_sha256=source["receipt_root"],
        )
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
        elif rec != observed[role] or bound_digests.get(role) != observed[role].get("executable_sha256"):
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


def _scrub_nested(value: Any) -> Any:
    if isinstance(value, str):
        return lab06.scrub_public_text(value, max_len=240)
    if isinstance(value, list):
        return [_scrub_nested(v) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if k == "replay_cmd" and isinstance(v, str):
                out[k] = redact_replay_cmd(v)
            elif k in ("tree", "manifest_sha256", "guest_binary_sha256", "firmware_sha256",
                       "initial_disk_sha256", "snapshot_disk_sha256", "rr_log_sha256",
                       "serial_cold_sha256", "serial_cold_repeat_sha256", "serial_ckpt_sha256",
                       "executable_sha256", "rr_log_header_hex") and isinstance(v, str):
                out[k] = v
            elif k in ("violated_transition", "decoy_transition", "oracle_version",
                       "oracle_coverage_limit", "evidence_class", "exact_tree_admission",
                       "error_code", "code", "stage", "status", "case", "arch", "attempt",
                       "run", "reason", "signal_name", "diagnostic_classification",
                       "next_discriminating_probe", "replay_gap", "guest_verdict",
                       "capture_status", "cold_replay_status", "checkpoint_capture_status",
                       "checkpoint_restore_status", "reduction_status") and isinstance(v, str):
                out[k] = lab06.scrub_public_text(v, max_len=240)
            else:
                out[k] = _scrub_nested(v)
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
            "stage_statuses": dict(rec.get("stage_statuses") or {}),
            "non_secret_digests": dict(rec.get("non_secret_digests") or {}),
            "counts": dict(rec.get("counts") or {}),
            "stages_observed": list(rec.get("stages_observed") or []),
        }
        if self.first_recording_error is None:
            scrubbed_err = _scrub_nested(error_record)
            self.first_recording_error = scrubbed_err
            tmp_path = self.first_error_path.with_suffix(".tmp")
            payload = json.dumps(scrubbed_err, sort_keys=True, indent=2) + "\n"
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
        line = json.dumps(scrubbed, sort_keys=True, separators=(",", ":")) + "\n"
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
    """Reconcile raw `events.jsonl` bytes independently of host/guest wall-clock order."""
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
            "promotion_eligible": False,
            "records": [],
        }

    ends_with_nl = raw_bytes.endswith(b"\n")
    raw_lines = raw_bytes.splitlines()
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
            obj = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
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
            if rec_run != expected_run:
                foreign_run_rows.append({"row": row_idx, "expected": expected_run, "observed": rec_run})
        elif not (isinstance(rec_run, str) and rec_run):
            foreign_run_rows.append({"row": row_idx, "expected": "<non-empty-run>", "observed": rec_run})

        rec_tree = rec.get("tree")
        if isinstance(rec_tree, str) and rec_tree:
            observed_trees.add(rec_tree)
        if expected_tree is not None:
            if rec_tree != expected_tree:
                foreign_tree_rows.append({"row": row_idx, "expected": expected_tree, "observed": rec_tree})
        elif not (isinstance(rec_tree, str) and HEX40_RE.match(rec_tree)):
            foreign_tree_rows.append({"row": row_idx, "expected": "<40-hex-tree>", "observed": rec_tree})

        arch_name = str(rec.get("arch", ""))
        case_name = str(rec.get("case", ""))
        observed_case_pairs.append((arch_name, case_name))
        st = rec.get("status")
        if st == "passed":
            passed_cases.append(case_name)
        elif st == "failed":
            failed_cases.append(case_name)
            if first_failed_case is None:
                first_failed_case = {
                    "metadata_seq": seq,
                    "case": case_name,
                    "arch": rec.get("arch"),
                    "error_code": (
                        rec.get("first_failure", {}).get("error_code")
                        if isinstance(rec.get("first_failure"), dict)
                        else rec.get("error_code")
                    ),
                }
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
            first_recording_error = {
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
            }

    if expected_run is None and len(observed_runs) > 1:
        foreign_run_rows.append({"row": 0, "expected": "single_run_id", "observed": sorted(observed_runs)})
    if expected_tree is None and len(observed_trees) > 1:
        foreign_tree_rows.append({"row": 0, "expected": "single_tree", "observed": sorted(observed_trees)})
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

    promotion_eligible = (
        require_exact_tree
        and admission_state == "verified"
        and not truncated_tail
        and not interior_malformed
        and not invalid_status_rows
        and metadata_seq_valid
        and run_tree_valid
        and case_multiset_valid
        and not failed_cases
        and not did_not_run_cases
        and len(passed_cases) > 0
    )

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
    ):
        status = "failed"
        exit_code = 1
    elif require_exact_tree and admission_state != "verified":
        status = "failed"
        exit_code = 1
    elif did_not_run_cases or missing_expected_cases:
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
        "promotion_eligible": promotion_eligible,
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
                payload = json.loads(line)
                break
            except json.JSONDecodeError:
                pass
    return proc.returncode, payload


def copy_capture_dir(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst)
    return dst


def rewrite_manifest_field(capture_dir: Path, key: str, value: str) -> None:
    mf = capture_dir / "capture_manifest.txt"
    lines = mf.read_text(encoding="utf-8").splitlines()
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
        if rec.get("exit_code") != 0:
            cache[key] = False
            return False
        verify_args = ["verify-qemu-capture", str(c_dir), "--arch", arch, "--tree", tree, "--allow-pass"]
        if expected_fault_sha256:
            verify_args.extend(["--guest-sha256", expected_fault_sha256])
        if expected_fw_sha256:
            verify_args.extend(["--firmware-sha256", expected_fw_sha256])
        rc, verified = run_fos_lab(fos_lab_bin, verify_args)
        if rc != 0:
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
    if clean_rec.get("exit_code") == 0:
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
            rc == 0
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
        clean_status = "did-not-run" if clean_rec.get("exit_code") == 2 else "failed"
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
    if orig_rec.get("exit_code") == 0:
        actual_replays += 2
        v_args = ["verify-qemu-capture", str(orig_dir), "--arch", arch, "--tree", tree]
        if fault_sha:
            v_args.extend(["--guest-sha256", fault_sha])
        if expected_fw_sha256:
            v_args.extend(["--firmware-sha256", expected_fw_sha256])
        rc, orig_ver = run_fos_lab(fos_lab_bin, v_args)
        orig_ok = (
            rc == 0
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
        orig_status = "did-not-run" if orig_rec.get("exit_code") == 2 else "failed"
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
    if decoy_rec.get("exit_code") == 0:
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
            rc_dv == 0
            and dv.get("violated_transition") == f"BootStageFailed:{arch}:handoff:decoy_same_exit"
            and rc_dm == 1
            and dm.get("code") == "DIVERGENCE_MISMATCH"
        )
        decoy_status = "passed" if decoy_ok else "failed"
    else:
        decoy_status = "did-not-run" if decoy_rec.get("exit_code") == 2 else "failed"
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
    if min_rec.get("exit_code") == 0:
        actual_replays += 2
        min_args = ["verify-qemu-minimization", str(orig_dir), str(min_dir), "--arch", arch, "--tree", tree]
        if fault_sha:
            min_args.extend(["--guest-sha256", fault_sha])
        if expected_fw_sha256:
            min_args.extend(["--firmware-sha256", expected_fw_sha256])
        rc_m, min_ver = run_fos_lab(fos_lab_bin, min_args)
        min_ok = (
            rc_m == 0
            and min_ver.get("violated_transition") == expected_transition
            and min_ver.get("original_input_count") == 6
            and min_ver.get("minimized_input_count") == 2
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
        min_extra = {"checkpoint_icount": min_rec.get("checkpoint_icount"), "digests": dict(min_rec.get("non_secret_digests") or {})}
    else:
        min_status = "did-not-run" if min_rec.get("exit_code") == 2 else "failed"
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
        ok_n = rc_n == expected_rc and (expected_code is None or pay_n.get("code") == expected_code)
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
    parser.add_argument("--reconcile", type=Path, default=None, help="Independently reconcile an existing events.jsonl file and exit")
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
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab05BindingAndRetentionTests)
        runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
        res = runner.run(suite)
        return 0 if res.wasSuccessful() else 1

    if args.reconcile is not None:
        rec = reconcile_events_jsonl(
            args.reconcile,
            require_exact_tree=not args.standalone_diagnostic,
            expected_run=args.expected_run,
            expected_tree=args.expected_tree,
            expected_cases=EXPECTED_DRILL_CASES,
        )
        out = {k: v for k, v in rec.items() if k != "records"}
        print(json.dumps(out, indent=2, sort_keys=True))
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
            from landing_gate import decode
            raw_manifest = decode(args.producer_manifest.read_text(encoding="utf-8"))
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
                parsed_old = json.loads(old_proc.stdout)
                if isinstance(parsed_old, dict):
                    old_data = parsed_old
            except json.JSONDecodeError:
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

    final_promotion_eligible = bool(
        promotion_eligible
        and verdict == "passed"
        and reconciled["promotion_eligible"]
        and reconciled["status"] == "passed"
    )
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
            "promotion_eligible": reconciled["promotion_eligible"],
            "complete_count": reconciled["complete_count"],
            "expected_count": reconciled["expected_count"],
            "case_multiset_valid": reconciled["case_multiset_valid"],
            "run_tree_valid": reconciled["run_tree_valid"],
            "missing_expected_cases": reconciled["missing_expected_cases"],
            "unexpected_or_duplicate_cases": reconciled["unexpected_or_duplicate_cases"],
            "truncated_tail": reconciled["truncated_tail"],
            "metadata_seq_valid": reconciled["metadata_seq_valid"],
            "wall_clock_monotonic": reconciled["wall_clock_monotonic"],
        },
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


class Lab05BindingAndRetentionTests(unittest.TestCase):
    def test_rewriting_artifact_and_receipt_never_supplies_an_observation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            real, paths = _make_valid_producer_fixture(tmp)
            observed = {r["role"]: r for r in real["records"]}
            unbound = verify_producer_manifest(real, paths, expected_tree=real["tree"])
            self.assertFalse(unbound["admitted"])
            self.assertEqual(unbound["error_code"], "PRODUCER_OBSERVATION_MISSING")
            for role, original in paths.items():
                foreign = tmp / ("other-" + role)
                foreign.write_bytes(b"second tree " + original.read_bytes())
                edited = json.loads(json.dumps(real))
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

    def test_producer_binding_accepts_valid_independent_records_and_refuses_swaps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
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
        with tempfile.TemporaryDirectory() as td:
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

    def test_missing_orig_manifest_retains_first_failure_without_crash_and_accounts_dependents(self) -> None:
        with tempfile.TemporaryDirectory() as td:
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
        with tempfile.TemporaryDirectory() as td:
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
        with tempfile.TemporaryDirectory() as td:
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
                    "attempt": f"att-{idx + 1}",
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

            # 1. Full 31-row fixture with backwards wall clock MUST pass and be promotion-eligible!
            rec_full = reconcile_events_jsonl(events_path, expected_run=run_id, expected_tree=tree)
            self.assertEqual(rec_full["status"], "passed", rec_full)
            self.assertEqual(rec_full["exit_code"], 0)
            self.assertTrue(rec_full["promotion_eligible"])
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
            self.assertEqual(proc_full.returncode, 0, proc_full.stderr)
            sub_full = json.loads(proc_full.stdout)
            self.assertTrue(sub_full["promotion_eligible"])
            self.assertEqual(sub_full["complete_count"], 31)

            # 2. Exhaustively exercise EVERY SINGLE byte cut `0..=len(full_bytes)` (`fos-l86dy` AC #6)!
            #    - Only the complete full byte length is promotion-eligible (1/1).
            #    - All 30 shorter nonempty line-aligned prefixes are readable `did-not-run` (exit 2)
            #      and NOT promotion-eligible (0/30).
            #    - Every mid-line torn byte cut is `failed` (exit 1), `truncated_tail=True`, and NOT
            #      promotion-eligible (0/torn).
            nl_positions = [i + 1 for i, b in enumerate(full_bytes) if b == ord("\n")]
            self.assertEqual(len(nl_positions), 31)
            nl_set = set(nl_positions)
            eligible_cuts = 0
            dnr_prefix_cuts = 0
            torn_failed_cuts = 0
            for cut in range(len(full_bytes) + 1):
                rc = reconcile_events_bytes(full_bytes[:cut], expected_run=run_id, expected_tree=tree)
                if cut == len(full_bytes):
                    self.assertTrue(rc["promotion_eligible"])
                    self.assertEqual(rc["status"], "passed")
                    eligible_cuts += 1
                elif cut == 0:
                    self.assertFalse(rc["promotion_eligible"])
                    self.assertEqual(rc["status"], "did-not-run")
                elif cut in nl_set:
                    self.assertFalse(rc["promotion_eligible"], f"prefix cut {cut} must not be eligible")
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
            self.assertEqual(eligible_cuts, 1)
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
                sub_p = json.loads(proc_p.stdout)
                if row_idx == 31:
                    self.assertEqual(proc_p.returncode, 0)
                    self.assertTrue(sub_p["promotion_eligible"])
                else:
                    self.assertEqual(proc_p.returncode, 2)
                    self.assertFalse(sub_p["promotion_eligible"])
                    self.assertEqual(sub_p["complete_count"], row_idx)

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
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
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
                    raise TimeoutError(f"timed out connecting to unix:{sock_path}")

            with mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True, "version_line": "QEMU 11.1.3"}), \
                 mock.patch.object(lab06.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value=str(fw)), \
                 mock.patch.object(lab06.subprocess, "run", side_effect=fake_subproc_run), \
                 mock.patch.object(lab06.subprocess, "Popen", side_effect=_FakeProc), \
                 mock.patch.object(lab06, "QmpClient", side_effect=_FakeQmp):
                res = lab06.record_qemu_tcg_capture(
                    cap_dir, "x86_64", efi, "att1",
                    candidate_tree="c" * 40, run_id="run-1", timeout_sec=1.0,
                )

            self.assertEqual(res["status"], "failed")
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
        with tempfile.TemporaryDirectory() as td:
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
        with tempfile.TemporaryDirectory() as td:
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
            out_miss = json.loads(buf_missing.getvalue())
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
                 mock.patch(f"{__name__}.run_arch_drill", side_effect=fake_run_arch), \
                 mock.patch("sys.stdout", new_callable=lambda: __import__("io").StringIO()) as buf_int:
                seen = {r["role"]: dict(r) for r in manifest["records"]}
                with mock.patch(f"{__name__}.build_from_export", return_value=(seen, role_paths)):
                    rc_int = main([*base_argv, "--build-export", "b" * 40, "9" * 40, "staged",
                                   "--producer-manifest", str(mf_path), "--events", str(ev_int)])

            self.assertEqual(rc_int, 1)
            self.assertTrue(
                any(r.get("case") == "lab05-x86_64-clean-control" and r.get("status") == "failed"
                    for r in seen_events_when_arm_started),
                "x86_64 failure was not flushed to events.jsonl before aarch64 started!",
            )
            out_int = json.loads(buf_int.getvalue())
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
        with tempfile.TemporaryDirectory() as td:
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
            out_unavail = json.loads(buf_unavail.getvalue())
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

            def fake_diag_arch(
                arch: str, _c: Path, _f: Path, _bin: Path, _scratch: Path, _tree: str, _run: str, _to: float, journal: EventJournal, **_kw: Any
            ) -> dict[str, Any]:
                for a_case, cname in EXPECTED_DRILL_CASES:
                    if a_case == arch:
                        journal.append({"arch": arch, "attempt": "diag", "case": cname, "status": "passed"})
                return {"arch": arch, "actual_replay_count": 2, "failed_cases": [], "did_not_run_cases": []}

            with mock.patch.dict(os.environ, {"BIG_SCRATCH": str(scratch_base)}), \
                 mock.patch.object(lab06, "probe_host_qemu", return_value={"available": True, "version_line": "QEMU 11.1.3"}), \
                 mock.patch.object(lab06, "find_edk2_firmware", return_value="/fake/edk2.fd"), \
                 mock.patch.object(shutil, "which", return_value="/usr/bin/qemu-img"), \
                 mock.patch.object(subprocess, "run", return_value=fake_old_ok), \
                 mock.patch(f"{__name__}.run_arch_drill", side_effect=fake_diag_arch), \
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
            out_diag = json.loads(buf_diag.getvalue())
            self.assertEqual(out_diag["exact_tree_admission"], "unverified_standalone_diagnostic")
            self.assertFalse(out_diag["promotion_eligible"])
            self.assertFalse(out_diag["qualifies_hardware_or_unmodeled_smp"])
            # Exact-tree reconciler STILL rejects standalone diagnostic for promotion!
            rec_diag_strict = reconcile_events_jsonl(ev_diag, require_exact_tree=True, expected_run=out_diag["run"], expected_tree="5" * 40)
            self.assertFalse(rec_diag_strict["promotion_eligible"])
            self.assertEqual(rec_diag_strict["status"], "failed")
            # Standalone reconciliation (`--standalone-diagnostic`) MUST also withhold promotion_eligible
            # even when given a verified 31-row journal!
            ev_ver = tmp / "ev_verified.jsonl"
            ver_j = EventJournal(ev_ver, tmp / "ev_ver_err.json", run_id="r-ver", tree="5" * 40,
                                 exact_tree_admission="verified", promotion_eligible=True)
            for arch_c, cname in EXPECTED_DRILL_CASES:
                ver_j.append({"arch": arch_c, "attempt": "ok", "case": cname, "status": "passed"})
            rec_ver_strict = reconcile_events_jsonl(ev_ver, require_exact_tree=True, expected_run="r-ver", expected_tree="5" * 40)
            self.assertTrue(rec_ver_strict["promotion_eligible"])
            self.assertEqual(rec_ver_strict["status"], "passed")
            rec_ver_diag = reconcile_events_jsonl(ev_ver, require_exact_tree=False, expected_run="r-ver", expected_tree="5" * 40)
            self.assertFalse(rec_ver_diag["promotion_eligible"])
            self.assertEqual(rec_ver_diag["status"], "passed")

    def test_fos_twvy0_scratch_cleanup_prunes_heavy_artifacts_on_pass_and_keeps_failures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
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

            # 3. Failing (rc=1) and incomplete (rc=2) runs preserve all capture/replay artifacts intact.
            for rc in (1, 2):
                s_keep = tmp / f"lab05-qemu-rc{rc}"
                (s_keep / "x86_64").mkdir(parents=True)
                (s_keep / "x86_64" / "replay.bin").write_bytes(b"rr" * 512)
                ev_keep = s_keep / "events.jsonl"
                ev_keep.write_text("{}\n", encoding="utf-8")
                cleanup_scratch_on_pass(s_keep, ev_keep, rc)
                self.assertTrue((s_keep / "x86_64" / "replay.bin").is_file())
                self.assertTrue(ev_keep.is_file())


if __name__ == "__main__":
    sys.exit(main())
