#!/usr/bin/env python3
"""LAB.01 (`fos-oul`) end-to-end integration verification harness.

Executes the real due subjects together on the exact selected Git tree:
  - LAB.01-ready (`fos-orevf`, Contract): `fos-seam` unit + 18 ordered `row=seam` steps
  - LAB.01-seam-compile-fail (`fos-oul`, CompileFail): 11 provenance compile-fail doctests
    across `fos-seam` (7) and `fos-seam-hosted` (4) including E0308 origin mixing
  - LAB.01-seam-simulated (`fos-oul`, Simulated): shared generic contract vectors on `fos-lab`
    (all 6 service families + simulated crash/replay/stream/reply-loss/poll tests)
  - HST.01-G0-linux (`fos-ch2`, Hosted, linux): real Linux host execution via RCH clean-overlay
    with verified source content receipt (27 ordered Hosted steps + 11 tests)
  - HST.01-G0-macos (`fos-ch2`, Hosted, macos): cross-built Mach-O `services` binary verified
    by codesign and run locally on Apple Silicon (27 ordered Hosted steps + 11 tests)
  - LAB.02-G0 (`fos-m5723`, Simulated): fresh-process `fos-lab` + `spark-replay` fixed-seed
    replay across `budgets` (ServiceTraffic/QueuedService), `unified`, and `objects 42`, plus
    single-event perturbation proving exact first-line divergence and a redacted reproducer

After collecting live receipts, executes live negative substitution controls proving that
substituting the real `LAB.01-ready` readiness receipt for a product cell (`HST.01-G0-linux`
or `LAB.02-G0`) or mixing embeddings (`Simulated` for `Hosted`) is rejected fail-closed.

Invocation:
  python3 -IB scripts/test_lab01_e2e.py --unit -v
  python3 -IB scripts/test_lab01_e2e.py [--mode committed|staged] [--events PATH]

Strict Doctrine C5 exit codes:
  0 = passed (every required cell + live substitution + perturbation control passed)
  1 = failed (any failed assertion, malformed receipt, or missed rejection)
  2 = did-not-run (missing host prerequisite such as Apple Silicon or RCH worker unavailable)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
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
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import landing_gate as gate  # noqa: E402
import test_hst01_e2e as hst01  # noqa: E402

DARWIN = "aarch64-apple-darwin"
PASS = gate.PASS
FAIL = gate.FAIL
MISSING = gate.MISSING

# Frozen independent subject inventory derived from fos-oul Description & Notes.
# Every product cell explicitly forbids readiness receipts and mismatched embeddings/OS.
REQUIRED_SUBJECTS: dict[str, dict[str, Any]] = {
    "LAB.01-ready": {
        "bead": "fos-orevf",
        "role": "readiness",
        "embedding": "Contract",
        "os": "linux",
        "target": "fos-seam/lib+doctests",
        "min_observations": 18,
        "observation_prefix": "row=seam ",
    },
    "LAB.01-seam-compile-fail": {
        "bead": "fos-oul",
        "role": "product",
        "embedding": "CompileFail",
        "os": "linux",
        "target": "fos-seam+fos-seam-hosted/doctests",
        "min_observations": 11,
        "observation_prefix": "doc=compile_fail ",
    },
    "LAB.01-seam-simulated": {
        "bead": "fos-oul",
        "role": "product",
        "embedding": "Simulated",
        "os": "linux",
        "target": "fos-seam-hosted/services:Simulated",
        "min_observations": 6,
        "observation_prefix": "row=service ",
    },
    "HST.01-G0-linux": {
        "bead": "fos-ch2",
        "role": "product",
        "embedding": "Hosted",
        "os": "linux",
        "target": "fos-seam-hosted/services:Hosted:linux",
        "min_observations": 27,
        "observation_prefix": "row=service ",
    },
    "HST.01-G0-macos": {
        "bead": "fos-ch2",
        "role": "product",
        "embedding": "Hosted",
        "os": "macos",
        "target": "fos-seam-hosted/services:Hosted:macos",
        "min_observations": 27,
        "observation_prefix": "row=service ",
    },
    "LAB.02-G0": {
        "bead": "fos-m5723",
        "role": "product",
        "embedding": "Simulated",
        "os": "macos",
        "target": "fos-lab+spark-replay:budgets+unified+objects",
        "min_observations": 5,
        "observation_prefix": "row=lab02 ",
    },
}

READINESS_BEADS = frozenset({"fos-orevf", "fos-ga2"})
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TREE_RE = re.compile(r"^[0-9a-f]{40}$")
SENSITIVE_RE = re.compile(
    r"((?i:CANARY[-_A-Z0-9]+)|sk-[A-Za-z0-9]{12,}|[A-Za-z0-9+/]{32,}={0,2}|0x[0-9a-fA-F]{16,})"
)
_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def safe_scratch_base() -> Path:
    candidates: list[Path] = []
    raw_scratch = os.environ.get("BIG_SCRATCH", "").strip()
    if raw_scratch:
        candidates.append(Path(raw_scratch))
    candidates.append(Path("/Volumes/SANDISK_SSD/scratch"))
    candidates.append(Path(tempfile.gettempdir()))
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved != ROOT and ROOT not in resolved.parents:
            return resolved
    return Path("/tmp")


def redact_text(text: str, *, max_len: int = 160) -> str:
    """Keep only bounded ASCII summary tokens; strip any secret-like or raw byte material."""
    unescaped = _UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    cleaned = SENSITIVE_RE.sub("<redacted>", unescaped)
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def extract_seam_observations(log: str) -> tuple[str, list[str], str | None]:
    """Validate the 18 ordered `row=seam` contract vectors independently."""
    verdict = gate.seam_vectors(log)
    rows = [line for line in log.splitlines() if line.startswith("row=seam ")]
    if verdict == PASS:
        return PASS, rows, None
    outcomes = {
        "ready": "Ok(7)/1",
        "oversize": "Err(Exhausted)/0",
        "cancel_pending": "Err(Cancelled)/0",
        "cancel_oversize": "Err(Cancelled)/0",
        "cancel_after_effect": "Ok(7)/1",
        "lost_reply": "Err(Unknown)/1",
    }
    expected = [
        f"row=seam case={case} step={step} expected={val} observed={val}"
        for case, outcome in outcomes.items()
        for step, val in enumerate(("pending/0", "pending/0", outcome))
    ]
    for idx, exp in enumerate(expected):
        if idx >= len(rows):
            return verdict, rows, f"missing_step:{idx}"
        if rows[idx] != exp:
            return verdict, rows, f"step_{idx}_mismatch"
    if len(rows) > len(expected):
        return FAIL, rows, f"extra_step:{len(expected)}"
    return verdict, rows, "incomplete_seam_vectors"


def extract_service_origin_observations(
    log: str, target_os: str, target_origin: str
) -> tuple[str, list[str], str | None]:
    """Extract and validate ordered `row=service` observations for a single (os, origin) slice."""
    wanted_all = gate.service_steps()
    wanted = {
        (origin, case, step): state
        for (origin, case, step), state in wanted_all.items()
        if origin == target_origin
    }
    seen: dict[tuple[str, str, int], str] = {}
    ordered_rows: list[str] = []
    status = PASS
    first_mismatch: str | None = None
    out_of_order = False
    valid_steps = {str(step): step for _, _, step in wanted}

    for line in log.splitlines():
        if not line.startswith("row=service "):
            continue
        match = re.fullmatch(
            r"row=service os=(\w+) origin=(\w+) case=(\w+) step=(\d+) "
            r"expected=(\w+) observed=(\w+)",
            line,
        )
        if not match:
            status = FAIL
            first_mismatch = first_mismatch or "malformed_service_row"
            continue
        row_os, row_origin, case, step_s, exp, obs = match.groups()
        if row_origin != target_origin:
            continue
        if row_os != target_os:
            status = FAIL
            first_mismatch = first_mismatch or f"os_mismatch:{row_os}"
            continue
        if step_s not in valid_steps:
            status = FAIL
            first_mismatch = first_mismatch or f"invalid_step:{case}/{step_s}"
            continue
        step = valid_steps[step_s]
        key = (row_origin, case, step)
        if key not in wanted:
            status = FAIL
            first_mismatch = first_mismatch or f"unexpected_case:{case}/{step}"
            continue
        if key in seen:
            status = FAIL
            first_mismatch = first_mismatch or f"duplicate_step:{case}/{step}"
            continue
        if step > 0 and (row_origin, case, step - 1) not in seen:
            out_of_order = True
            first_mismatch = first_mismatch or f"out_of_order:{case}/{step}"
        seen[key] = obs
        ordered_rows.append(line)
        if exp != wanted[key]:
            status = FAIL
            first_mismatch = first_mismatch or f"foreign_expectation:{case}/{step}"
        elif obs != wanted[key]:
            status = FAIL
            first_mismatch = first_mismatch or f"unexpected_observation:{case}/{step}"

    if status == PASS:
        if set(seen.keys()) != set(wanted.keys()):
            missing_keys = sorted(set(wanted.keys()) - set(seen.keys()))
            status = MISSING
            first_mismatch = first_mismatch or f"missing_step:{missing_keys[0][1]}/{missing_keys[0][2]}"
        elif out_of_order:
            status = FAIL
    return status, ordered_rows, first_mismatch


def extract_compile_fail_observations(log: str) -> tuple[str, list[str], str | None]:
    """Validate that every compile-fail doctest across `fos-seam` (7) and `fos-seam-hosted` (4) passed."""
    obs: list[str] = []
    seen_names: set[str] = set()
    failed: str | None = None
    for raw in log.splitlines():
        line = raw.strip()
        m = re.fullmatch(
            r"test (crates/lab/(?:fos-seam|fos-seam-hosted)/src/lib\.rs - \w+ \(line \d+\) - compile fail) \.\.\. (ok|FAILED|ignored.*)",
            line,
        )
        if not m:
            continue
        name, state = m.groups()
        if name in seen_names:
            return FAIL, obs, f"duplicate_compile_fail:{name}"
        seen_names.add(name)
        if state != "ok":
            failed = failed or f"compile_fail_{state}:{name}"
        obs.append(f"doc=compile_fail {name} status={state}")
    if failed:
        return FAIL, obs, failed
    seam_count = sum(1 for item in obs if "crates/lab/fos-seam/src/lib.rs" in item)
    hosted_count = sum(1 for item in obs if "crates/lab/fos-seam-hosted/src/lib.rs" in item)
    if seam_count > 7 or hosted_count > 4:
        return FAIL, obs, f"compile_fail_count:{seam_count}+{hosted_count}"
    if seam_count != 7 or hosted_count != 4:
        return MISSING, obs, f"compile_fail_count:{seam_count}+{hosted_count}"
    return PASS, obs, None


def reconcile_inventory(
    receipts: list[dict[str, Any]],
    *,
    expected_tree: str,
    expected_run: str,
    expected_digests: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Independently reconcile subject receipts against the frozen LAB.01 inventory.

    Rejects:
      - missing required cells (-> did not run, exit 2)
      - duplicate or unknown/foreign identities (-> failed, exit 1)
      - stale tree SHA, wrong run UUID, or mismatched/invalid subject digest (-> failed, exit 1)
      - readiness receipts substituted into any product cell (by role, bead, embedding,
        or `row=seam` observation content) (-> failed, exit 1)
      - cross-embedding (`Simulated` vs `Hosted`) or cross-OS (`linux` vs `macos`) substitutions
      - zero or insufficient observations or failed cell verdicts
    """
    if not isinstance(expected_tree, str) or not TREE_RE.fullmatch(expected_tree):
        raise ValueError("invalid expected_tree")
    if not isinstance(expected_run, str):
        raise ValueError("non-canonical expected_run")
    canonical_run = str(uuid.UUID(expected_run))
    if canonical_run != expected_run:
        raise ValueError("non-canonical expected_run")

    seen: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    foreign: list[str] = []
    stale: list[str] = []
    failed_cells: list[str] = []
    unrun_cells: list[str] = []
    passed_cells: list[str] = []
    first_mismatch: str | None = None

    for idx, rec in enumerate(receipts):
        if not isinstance(rec, dict):
            foreign.append(f"malformed_record:{idx}")
            first_mismatch = first_mismatch or f"malformed_record:{idx}"
            continue
        sid = rec.get("subject_id")
        if not isinstance(sid, str) or sid not in REQUIRED_SUBJECTS:
            foreign.append(str(sid))
            first_mismatch = first_mismatch or f"foreign_subject:{sid}"
            continue
        if sid in seen:
            duplicates.append(sid)
            first_mismatch = first_mismatch or f"duplicate_subject:{sid}"
            continue
        seen[sid] = rec
        spec = REQUIRED_SUBJECTS[sid]

        # 1. Run & tree freshness checks.
        if rec.get("run") != expected_run:
            foreign.append(f"{sid}:run")
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"foreign_run:{sid}"
            continue
        if rec.get("tree") != expected_tree:
            stale.append(f"{sid}:tree")
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"stale_tree:{sid}"
            continue

        # 2. Readiness-for-product substitution rejection (explicit fos-oul gate).
        obs = rec.get("observations")
        obs_valid = isinstance(obs, list) and all(isinstance(x, str) for x in obs)
        has_seam_row = isinstance(obs, list) and any(
            isinstance(item, str) and item.startswith("row=seam ") for item in obs
        )
        bead = rec.get("bead")
        if spec["role"] == "product":
            is_readiness_sub = (
                rec.get("role") == "readiness"
                or (isinstance(bead, str) and bead in READINESS_BEADS)
                or rec.get("embedding") == "Contract"
                or has_seam_row
            )
            if is_readiness_sub:
                failed_cells.append(sid)
                first_mismatch = first_mismatch or f"readiness_substitution:{sid}"
                continue
        else:
            if rec.get("role") != "readiness" or bead != spec["bead"]:
                failed_cells.append(sid)
                first_mismatch = first_mismatch or f"role_mismatch:{sid}"
                continue

        # 3. Embedding, OS, bead, and target provenance checks.
        if rec.get("embedding") != spec["embedding"]:
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"embedding_mismatch:{sid}"
            continue
        if rec.get("os") != spec["os"]:
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"os_mismatch:{sid}"
            continue
        if bead != spec["bead"]:
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"bead_mismatch:{sid}"
            continue
        if rec.get("target") != spec["target"]:
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"target_mismatch:{sid}"
            continue

        # 4. Terminal cell status (honestly distinguish unrun vs failed).
        status = rec.get("status")
        if status == MISSING:
            unrun_cells.append(sid)
            first_mismatch = first_mismatch or f"unrun:{sid}"
            continue
        if status != PASS:
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"cell_failed:{sid}:{rec.get('first_mismatch')}"
            continue

        # 5. Digest freshness & non-empty valid observation binding.
        digest = rec.get("subject_digest")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest) or digest == "0" * 64:
            stale.append(f"{sid}:digest")
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"invalid_digest:{sid}"
            continue
        if expected_digests and sid in expected_digests and digest != expected_digests[sid]:
            stale.append(f"{sid}:digest_mismatch")
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"stale_digest:{sid}"
            continue

        if not obs_valid:
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"malformed_observations:{sid}"
            continue
        obs_list = obs
        prefix = spec["observation_prefix"]
        if len(obs_list) < spec["min_observations"]:
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"insufficient_observations:{sid}"
            continue
        if not all(item.startswith(prefix) for item in obs_list):
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"foreign_observation_prefix:{sid}"
            continue
        if len(set(obs_list)) != len(obs_list):
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"duplicate_observations:{sid}"
            continue
        obs_count = rec.get("observed_count")
        if type(obs_count) is not int or obs_count != len(obs_list):
            failed_cells.append(sid)
            first_mismatch = first_mismatch or f"count_mismatch:{sid}"
            continue

        passed_cells.append(sid)

    missing_cells = sorted(set(REQUIRED_SUBJECTS) - set(seen))
    if missing_cells and first_mismatch is None:
        first_mismatch = f"missing_subject:{missing_cells[0]}"
    unrun_total = sorted(set(unrun_cells) | set(missing_cells))
    failed_total = sorted(set(failed_cells))
    passed_total = sorted(set(passed_cells) - set(failed_total) - set(unrun_total))

    if failed_total or duplicates or foreign or stale:
        exit_code = 1
        overall = FAIL
    elif unrun_total or len(passed_total) != len(REQUIRED_SUBJECTS):
        exit_code = 2
        overall = MISSING
    else:
        exit_code = 0
        overall = PASS

    summary = {
        "status": overall,
        "exit_code": exit_code,
        "expected": len(REQUIRED_SUBJECTS),
        "passed": len(passed_total),
        "failed": len(failed_total),
        "unrun": len(unrun_total),
        "passed_cells": passed_total,
        "failed_cells": failed_total,
        "unrun_cells": unrun_total,
        "missing": missing_cells,
        "duplicates": sorted(duplicates),
        "foreign": sorted(foreign),
        "stale": sorted(stale),
        "first_mismatch": first_mismatch,
    }
    return exit_code, summary


def build_minimized_reproducer(
    *,
    profile: str,
    tree: str,
    line_number: int,
    expected_token: str,
    observed_token: str,
    original_sha256: str,
    perturbed_sha256: str,
    stderr_text: str,
    replay_cmd: str,
) -> dict[str, Any]:
    """Build a minimal, redacted single-event perturbation reproducer."""
    return {
        "schema": "fos.lab01.reproducer.v1",
        "profile": profile,
        "tree": tree,
        "first_divergence_line": line_number,
        "expected_token": redact_text(expected_token, max_len=80),
        "observed_token": redact_text(observed_token, max_len=80),
        "original_trace_sha256": original_sha256,
        "perturbed_trace_sha256": perturbed_sha256,
        "diagnostic": redact_text(stderr_text, max_len=120),
        "replay_cmd": replay_cmd,
    }


def export_git_tree(mode: str, scratch: Path) -> tuple[str, str, Path, list[str]]:
    """Export the exact committed or staged Git tree into an isolated scratch checkout."""
    base = subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", "--verify", "HEAD"], text=True, timeout=30
    ).strip()
    if mode == "staged":
        tree = subprocess.check_output(
            ["git", "-C", str(ROOT), "write-tree"], text=True, timeout=30
        ).strip()
    else:
        tree = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", f"{base}^{{tree}}"], text=True, timeout=30
        ).strip()
    paths = [
        p
        for p in subprocess.check_output(
            ["git", "-C", str(ROOT), "diff", "--no-renames", "--name-only", "-z", base, tree],
            text=True,
            timeout=30,
        ).split("\0")
        if p
    ]
    export_dir = scratch / f"export-{tree[:12]}"
    export_dir.mkdir(mode=0o700)
    archive = subprocess.Popen(
        ["git", "-C", str(ROOT), "archive", "--format=tar", tree],
        stdout=subprocess.PIPE,
    )
    assert archive.stdout is not None
    try:
        extract = subprocess.run(
            ["tar", "-xf", "-", "-C", str(export_dir)],
            stdin=archive.stdout,
            capture_output=True,
            timeout=60,
            check=False,
        )
    except Exception:
        archive.kill()
        archive.wait(timeout=10)
        raise
    finally:
        archive.stdout.close()
    arc_rc = archive.wait(timeout=60)
    if arc_rc != 0 or extract.returncode != 0:
        raise RuntimeError(f"git archive export failed (arc={arc_rc}, tar={extract.returncode})")
    return base, tree, export_dir, paths


def exported_file_manifest(export_dir: Path) -> dict[str, list[Any]]:
    files: dict[str, list[Any]] = {}
    for path in export_dir.rglob("*"):
        if path.is_symlink():
            raise RuntimeError(f"unsupported symlink {path}")
        if path.is_file():
            files[path.relative_to(export_dir).as_posix()] = [
                sha256_file(path),
                path.stat().st_size,
                bool(path.stat().st_mode & 0o111),
            ]
    return files


def make_remote_prefix(base: str, paths: list[str]) -> list[str]:
    cmd = [
        "rch",
        "exec",
        "--require-remote",
        "--base",
        base,
        "--clean-overlay",
        "--source-content-receipt",
    ]
    if not paths:
        cmd.append("--no-overlay")
    else:
        for rel in paths:
            cmd.extend(["--overlay-path", rel])
    cmd.extend(["--", "cargo"])
    return cmd


def run_rch(
    cmd: list[str],
    expected_files: dict[str, list[Any]],
    *,
    env: dict[str, str] | None = None,
    worker_candidates: list[str] | None = None,
    timeout_s: int = 600,
    max_attempts: int = 4,
) -> tuple[int | None, str, dict[str, Any] | None, str]:
    """Run one remote Cargo command via RCH and verify its source-content receipt."""
    if cmd[:3] != ["rch", "exec", "--require-remote"]:
        raise ValueError("expected rch exec --require-remote command")
    base_env = dict(os.environ if env is None else env)
    base_env.setdefault("RCH_QUEUE_WHEN_BUSY", "1")
    base_env.setdefault("RCH_MAX_REMOTE_ATTEMPTS", "4")
    candidates = [w for w in (worker_candidates or []) if w]
    attempts = max(max_attempts, len(candidates)) if candidates else max_attempts
    last_rc: int | None = None
    last_log = ""
    last_reason = "rch_unrun"
    for attempt in range(1, attempts + 1):
        run_env = dict(base_env)
        if candidates:
            run_env["RCH_WORKER"] = candidates[(attempt - 1) % len(candidates)]
        try:
            log, rc, ended = gate.run_rch(cmd, timeout_s, run_env, str(ROOT))
        except (OSError, subprocess.TimeoutExpired) as exc:
            out = getattr(exc, "stdout", b"") or b""
            return None, out.decode(errors="replace"), None, f"rch_{type(exc).__name__}"
        if ended["end"] in gate.OFFLOAD_UNCONFIRMED:
            return None, log, None, f"{ended['end']}:{ended['attempt']}"
        if rc == 0 and gate.settled(rc, ended, log):
            try:
                ok = gate.verify_source(log, cmd, expected_files)
            except Exception as exc:  # noqa: BLE001
                return 1, log, None, f"source_receipt_invalid:{type(exc).__name__}"
            if not ok:
                return None, log, None, "missing_source_receipt"
            m = re.search(r"(?m)^\[RCH\] source content receipt: (.+)$", log)
            if not m:
                return None, log, None, "missing_source_receipt"
            receipt = gate.decode(m[1])
            source_meta = {
                "worker": receipt["worker_id"],
                "build": receipt["build_id"],
                "receipt_root": receipt["receipt_root"],
            }
            return 0, log, source_meta, "ok"
        code = re.search(r"\bRCH-[A-Z][0-9]{3}\b", log)
        last_rc = rc if gate.settled(rc, ended, log) else None
        last_log = log
        last_reason = code[0] if code else f"rch_exit_{rc}"
        # Only what rch says never started may be asked for again.
        if ended["end"] == "refused" and attempt < attempts:
            time.sleep(2)
            continue
        break
    return last_rc, last_log, None, last_reason


def verify_and_copy_macho(binary: Path, dest: Path) -> str:
    """Verify 64-bit arm64 Mach-O header and codesign, then copy to a private executable."""
    if binary.is_symlink() or not binary.is_file():
        raise ValueError(f"missing or symlinked Mach-O artifact {binary.name}")
    if dest.is_symlink():
        raise ValueError(f"refusing symlink destination {dest.name}")
    data = binary.read_bytes()
    if not data.startswith(bytes.fromhex("cffaedfe0c000001")):
        raise ValueError(f"wrong Mach-O architecture for {binary.name}")
    with dest.open("xb") as f:
        f.write(data)
    dest.chmod(0o500)
    subprocess.run(
        ["/usr/bin/codesign", "--verify", f"./{dest.name}"],
        cwd=str(dest.parent),
        check=True,
        timeout=30,
        capture_output=True,
    )
    return sha256_file(dest)


def run_lab02_fresh_process_replay(
    *,
    bin_dir: Path,
    tree: str,
    run_id: str,
    scratch: Path,
    replay_cmd: str,
) -> tuple[str, list[str], str | None, dict[str, Any] | None]:
    """Run fresh-process deterministic capture, clean replay, and single-event perturbation."""
    env = {"FOS_SOURCE_TREE": tree, "PATH": "/usr/bin:/bin", "TMPDIR": str(scratch)}
    observations: list[str] = []
    reproducer: dict[str, Any] | None = None

    def _run_tool(
        cmd: list[str], *, data: bytes | None = None
    ) -> tuple[subprocess.CompletedProcess[bytes] | None, str | None, str | None]:
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(bin_dir),
                input=data,
                capture_output=True,
                timeout=60,
                env=env,
                check=False,
            )
            return proc, None, None
        except subprocess.TimeoutExpired:
            return None, FAIL, f"{cmd[0].lstrip('./')}_timeout"
        except OSError:
            return None, MISSING, f"{cmd[0].lstrip('./')}_unavailable"

    # 1. `budgets` profile: exercises metered Simulated `fos-seam` ServiceTraffic + QueuedService!
    p1, st_err, reason_err = _run_tool(["./fos-lab", "budgets"])
    if p1 is None:
        return st_err or FAIL, observations, reason_err, None
    p2, st_err, reason_err = _run_tool(["./fos-lab", "budgets"])
    if p2 is None:
        return st_err or FAIL, observations, reason_err, None
    if p1.returncode != 0 or p2.returncode != 0 or p1.stderr or p2.stderr:
        return FAIL, observations, "budgets_capture_failed", None
    if p1.stdout != p2.stdout or not p1.stdout:
        return FAIL, observations, "budgets_nondeterministic", None
    try:
        trace_text = p1.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return FAIL, observations, "budgets_non_utf8", None
    trace_sha = sha256_bytes(p1.stdout)
    if "case=ServiceTraffic\n" not in trace_text or "case=QueuedService\n" not in trace_text:
        return FAIL, observations, "budgets_missing_seam_cases", None
    observations.append(
        f"row=lab02 profile=budgets deterministic=1 lines={len(trace_text.splitlines())} sha256={trace_sha[:16]}"
    )

    clean, st_err, reason_err = _run_tool(["./spark-replay", "budgets"], data=p1.stdout)
    if clean is None:
        return st_err or FAIL, observations, reason_err, None
    if clean.returncode != 0 or clean.stderr or clean.stdout != b"Simulated campaign replayed byte for byte\n":
        return FAIL, observations, "budgets_clean_replay_failed", None
    observations.append("row=lab02 profile=budgets clean_replay=ok")

    # Single-event perturbation: flip metered sync refusal `Err(Exhausted)` -> `Ok(())`.
    old_tok = "service=sync result=Err(Exhausted)"
    new_tok = "service=sync result=Ok(())"
    lines = trace_text.splitlines()
    hit_indices = [i + 1 for i, row in enumerate(lines) if old_tok in row]
    if not hit_indices:
        return FAIL, observations, "budgets_perturbation_anchor_missing", None
    expected_line = hit_indices[0]
    perturbed_text = trace_text.replace(old_tok, new_tok, 1)
    perturbed_bytes = perturbed_text.encode("utf-8")
    pert, st_err, reason_err = _run_tool(["./spark-replay", "budgets"], data=perturbed_bytes)
    if pert is None:
        return st_err or FAIL, observations, reason_err, None
    stderr_str = pert.stderr.decode(errors="replace")
    if pert.returncode != 1 or pert.stdout or f"budget replay diverged at line {expected_line}" not in stderr_str:
        return FAIL, observations, f"budgets_perturbation_missed:line={expected_line}", None
    reproducer = build_minimized_reproducer(
        profile="budgets",
        tree=tree,
        line_number=expected_line,
        expected_token=old_tok,
        observed_token=new_tok,
        original_sha256=trace_sha,
        perturbed_sha256=sha256_bytes(perturbed_bytes),
        stderr_text=stderr_str,
        replay_cmd=replay_cmd,
    )
    repro_path = scratch / f"minimized-reproducer-{run_id[:8]}.json"
    repro_path.write_text(json.dumps(reproducer, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    observations.append(
        f"row=lab02 profile=budgets perturbation=rejected first_line={expected_line}"
    )

    # 2. `unified` profile: LAB.02 unified scheduler + I/O + timer + task wake replay + perturbation.
    u_cap, st_err, reason_err = _run_tool(["./fos-lab", "unified"])
    if u_cap is None:
        return st_err or FAIL, observations, reason_err, reproducer
    if u_cap.returncode != 0 or u_cap.stderr or not u_cap.stdout:
        return FAIL, observations, "unified_capture_failed", reproducer
    u_clean, st_err, reason_err = _run_tool(["./spark-replay", "unified"], data=u_cap.stdout)
    if u_clean is None:
        return st_err or FAIL, observations, reason_err, reproducer
    if u_clean.returncode != 0 or u_clean.stderr or u_clean.stdout != b"Simulated campaign replayed byte for byte\n":
        return FAIL, observations, "unified_clean_replay_failed", reproducer
    try:
        u_text = u_cap.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return FAIL, observations, "unified_non_utf8", reproducer
    u_old = "result=Written(1) byte=66"
    u_new = "result=Cancelled byte=65"
    u_lines = [i + 1 for i, row in enumerate(u_text.splitlines()) if row == u_old]
    if not u_lines:
        return FAIL, observations, "unified_perturbation_anchor_missing", reproducer
    u_pert, st_err, reason_err = _run_tool(
        ["./spark-replay", "unified"],
        data=u_text.replace(u_old, u_new, 1).encode("utf-8"),
    )
    if u_pert is None:
        return st_err or FAIL, observations, reason_err, reproducer
    if u_pert.returncode != 1 or u_pert.stdout or f"diverged at line {u_lines[0]}" not in u_pert.stderr.decode(errors="replace"):
        return FAIL, observations, f"unified_perturbation_missed:line={u_lines[0]}", reproducer
    observations.append(
        f"row=lab02 profile=unified clean_replay=ok perturbation=rejected first_line={u_lines[0]}"
    )

    # 3. `objects 42` fixed-seed replay + foreign seed 43 refusal.
    o_cap, st_err, reason_err = _run_tool(["./fos-lab", "objects", "42"])
    if o_cap is None:
        return st_err or FAIL, observations, reason_err, reproducer
    if o_cap.returncode != 0 or o_cap.stderr or not o_cap.stdout:
        return FAIL, observations, "objects_capture_failed", reproducer
    o_clean, st_err, reason_err = _run_tool(["./spark-replay", "objects", "42"], data=o_cap.stdout)
    if o_clean is None:
        return st_err or FAIL, observations, reason_err, reproducer
    o_foreign, st_err, reason_err = _run_tool(["./spark-replay", "objects", "43"], data=o_cap.stdout)
    if o_foreign is None:
        return st_err or FAIL, observations, reason_err, reproducer
    if (
        o_clean.returncode != 0
        or o_clean.stdout != b"Simulated campaign replayed byte for byte\n"
        or o_foreign.returncode != 1
        or o_foreign.stdout
        or "object replay diverged at line 1" not in o_foreign.stderr.decode(errors="replace")
    ):
        return FAIL, observations, "objects_replay_or_foreign_seed_failed", reproducer
    observations.append("row=lab02 profile=objects seed=42 clean_replay=ok foreign_seed_43=rejected")
    return PASS, observations, None, reproducer


def run_live_substitution_probes(
    receipts: list[dict[str, Any]],
    *,
    tree: str,
    run_id: str,
    expected_digests: dict[str, str],
) -> tuple[bool, list[dict[str, Any]]]:
    """Substitute the real `LAB.01-ready` receipt for product cells and verify rejection."""
    by_id = {
        r["subject_id"]: r
        for r in receipts
        if isinstance(r, dict) and isinstance(r.get("subject_id"), str)
    }
    ready = by_id.get("LAB.01-ready")
    sim_rec = by_id.get("LAB.01-seam-simulated")
    probes: list[dict[str, Any]] = []
    if ready is None or sim_rec is None:
        return False, [{"probe": "setup", "passed": False, "reason": "missing_live_receipt"}]

    # Probe 1: Substitute raw `LAB.01-ready` receipt into `HST.01-G0-linux`.
    sub1 = dict(ready)
    sub1["subject_id"] = "HST.01-G0-linux"
    inv1 = [sub1 if (isinstance(r, dict) and r.get("subject_id") == "HST.01-G0-linux") else r for r in receipts]
    rc1, res1 = reconcile_inventory(
        inv1, expected_tree=tree, expected_run=run_id, expected_digests=expected_digests
    )
    probes.append(
        {
            "probe": "readiness_substituted_for_hst01_linux",
            "expected_exit": 1,
            "observed_exit": rc1,
            "expected_mismatch": "readiness_substitution:HST.01-G0-linux",
            "observed_mismatch": res1["first_mismatch"],
            "passed": rc1 == 1 and res1["first_mismatch"] == "readiness_substitution:HST.01-G0-linux",
        }
    )

    # Probe 2: Substitute raw `LAB.01-ready` receipt into `LAB.02-G0`.
    sub2 = dict(ready)
    sub2["subject_id"] = "LAB.02-G0"
    inv2 = [sub2 if (isinstance(r, dict) and r.get("subject_id") == "LAB.02-G0") else r for r in receipts]
    rc2, res2 = reconcile_inventory(
        inv2, expected_tree=tree, expected_run=run_id, expected_digests=expected_digests
    )
    probes.append(
        {
            "probe": "readiness_substituted_for_lab02",
            "expected_exit": 1,
            "observed_exit": rc2,
            "expected_mismatch": "readiness_substitution:LAB.02-G0",
            "observed_mismatch": res2["first_mismatch"],
            "passed": rc2 == 1 and res2["first_mismatch"] == "readiness_substitution:LAB.02-G0",
        }
    )

    # Probe 3: Forged `role="product"` header wrapping real `LAB.01-ready` `row=seam` steps.
    sub3 = dict(ready)
    sub3.update(
        subject_id="HST.01-G0-linux",
        role="product",
        bead="fos-ch2",
        embedding="Hosted",
        os="linux",
    )
    inv3 = [sub3 if (isinstance(r, dict) and r.get("subject_id") == "HST.01-G0-linux") else r for r in receipts]
    rc3, res3 = reconcile_inventory(
        inv3, expected_tree=tree, expected_run=run_id, expected_digests=expected_digests
    )
    probes.append(
        {
            "probe": "forged_product_header_wrapping_readiness_rows",
            "expected_exit": 1,
            "observed_exit": rc3,
            "expected_mismatch": "readiness_substitution:HST.01-G0-linux",
            "observed_mismatch": res3["first_mismatch"],
            "passed": rc3 == 1 and res3["first_mismatch"] == "readiness_substitution:HST.01-G0-linux",
        }
    )

    # Probe 4: Substitute `Simulated` product receipt into `HST.01-G0-linux` (`Hosted`).
    sub4 = dict(sim_rec)
    sub4["subject_id"] = "HST.01-G0-linux"
    sub4["bead"] = "fos-ch2"
    inv4 = [sub4 if (isinstance(r, dict) and r.get("subject_id") == "HST.01-G0-linux") else r for r in receipts]
    rc4, res4 = reconcile_inventory(
        inv4, expected_tree=tree, expected_run=run_id, expected_digests=expected_digests
    )
    probes.append(
        {
            "probe": "simulated_substituted_for_hosted_linux",
            "expected_exit": 1,
            "observed_exit": rc4,
            "expected_mismatch": "embedding_mismatch:HST.01-G0-linux",
            "observed_mismatch": res4["first_mismatch"],
            "passed": rc4 == 1 and res4["first_mismatch"] == "embedding_mismatch:HST.01-G0-linux",
        }
    )

    return all(p["passed"] for p in probes), probes


# ---------------------------------------------------------------------------
# Unit tests (`--unit`)
# ---------------------------------------------------------------------------


def _synthetic_receipts(tree: str, run_id: str) -> tuple[list[dict[str, Any]], dict[str, str]]:
    digests = {
        sid: sha256_bytes(f"subject:{sid}:{tree}".encode()) for sid in REQUIRED_SUBJECTS
    }
    receipts: list[dict[str, Any]] = []
    for sid, spec in REQUIRED_SUBJECTS.items():
        obs = [f"{spec['observation_prefix']}step={i}" for i in range(spec["min_observations"])]
        receipts.append(
            {
                "subject_id": sid,
                "role": spec["role"],
                "bead": spec["bead"],
                "tree": tree,
                "run": run_id,
                "attempt": 1,
                "target": spec["target"],
                "embedding": spec["embedding"],
                "os": spec["os"],
                "subject_digest": digests[sid],
                "expected_count": len(obs),
                "observed_count": len(obs),
                "observations": obs,
                "status": PASS,
                "first_mismatch": None,
            }
        )
    return receipts, digests


class Lab01UnitTests(unittest.TestCase):
    """Focused unit controls for the LAB.01 inventory matcher, parsers, and redactor."""

    def setUp(self) -> None:
        self.tree = "a" * 40
        self.run_id = str(uuid.uuid4())
        self.receipts, self.digests = _synthetic_receipts(self.tree, self.run_id)

    def test_clean_complete_inventory_passes(self) -> None:
        code, summary = reconcile_inventory(
            self.receipts,
            expected_tree=self.tree,
            expected_run=self.run_id,
            expected_digests=self.digests,
        )
        self.assertEqual(code, 0)
        self.assertEqual(summary["status"], PASS)
        self.assertEqual(summary["passed"], len(REQUIRED_SUBJECTS))
        self.assertEqual(summary["failed"], 0)
        self.assertEqual(summary["unrun"], 0)
        self.assertIsNone(summary["first_mismatch"])

    def test_missing_subject_reports_did_not_run(self) -> None:
        trimmed = [r for r in self.receipts if r["subject_id"] != "HST.01-G0-macos"]
        code, summary = reconcile_inventory(
            trimmed, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code, 2)
        self.assertEqual(summary["status"], MISSING)
        self.assertEqual(summary["missing"], ["HST.01-G0-macos"])
        self.assertEqual(summary["first_mismatch"], "missing_subject:HST.01-G0-macos")

    def test_duplicate_and_foreign_identities_fail_closed(self) -> None:
        duped = list(self.receipts) + [dict(self.receipts[0])]
        code, summary = reconcile_inventory(
            duped, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code, 1)
        self.assertEqual(summary["duplicates"], ["LAB.01-ready"])

        foreign = list(self.receipts) + [
            dict(self.receipts[0], subject_id="SURPRISE.99")
        ]
        code2, summary2 = reconcile_inventory(
            foreign, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code2, 1)
        self.assertEqual(summary2["foreign"], ["SURPRISE.99"])

    def test_stale_tree_wrong_run_and_stale_digest_fail_closed(self) -> None:
        bad_tree = [
            dict(r, tree="b" * 40) if r["subject_id"] == "LAB.02-G0" else r
            for r in self.receipts
        ]
        code, summary = reconcile_inventory(
            bad_tree, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code, 1)
        self.assertEqual(summary["stale"], ["LAB.02-G0:tree"])

        bad_run = [
            dict(r, run=str(uuid.uuid4())) if r["subject_id"] == "HST.01-G0-linux" else r
            for r in self.receipts
        ]
        code2, summary2 = reconcile_inventory(
            bad_run, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code2, 1)
        self.assertEqual(summary2["first_mismatch"], "foreign_run:HST.01-G0-linux")

        bad_digest = [
            dict(r, subject_digest="f" * 64) if r["subject_id"] == "HST.01-G0-macos" else r
            for r in self.receipts
        ]
        code3, summary3 = reconcile_inventory(
            bad_digest,
            expected_tree=self.tree,
            expected_run=self.run_id,
            expected_digests=self.digests,
        )
        self.assertEqual(code3, 1)
        self.assertEqual(summary3["first_mismatch"], "stale_digest:HST.01-G0-macos")

    def test_readiness_and_embedding_substitutions_are_rejected(self) -> None:
        ready = next(r for r in self.receipts if r["subject_id"] == "LAB.01-ready")
        ok, probes = run_live_substitution_probes(
            self.receipts, tree=self.tree, run_id=self.run_id, expected_digests=self.digests
        )
        self.assertTrue(ok, probes)
        self.assertEqual(len(probes), 4)

        # Also check macOS vs Linux OS mismatch rejection.
        linux_rec = next(r for r in self.receipts if r["subject_id"] == "HST.01-G0-linux")
        swapped_os = [
            dict(linux_rec, subject_id="HST.01-G0-macos")
            if r["subject_id"] == "HST.01-G0-macos"
            else r
            for r in self.receipts
        ]
        code, summary = reconcile_inventory(
            swapped_os, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code, 1)
        self.assertEqual(summary["first_mismatch"], "os_mismatch:HST.01-G0-macos")

        # Also check fos-ga2 bead readiness substitution even with fake product role.
        ga2_sub = dict(ready, subject_id="LAB.02-G0", role="product", bead="fos-ga2")
        inv_ga2 = [ga2_sub if r["subject_id"] == "LAB.02-G0" else r for r in self.receipts]
        code2, summary2 = reconcile_inventory(
            inv_ga2, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code2, 1)
        self.assertEqual(summary2["first_mismatch"], "readiness_substitution:LAB.02-G0")

    def test_service_observation_parser_handles_missing_duplicate_and_tampered_steps(self) -> None:
        steps = gate.service_steps()
        good_lines = [
            f"row=service os=linux origin={origin} case={case} step={step} expected={val} observed={val}"
            for (origin, case, step), val in steps.items()
        ]
        good_log = "\n".join(good_lines)
        st_sim, rows_sim, mm_sim = extract_service_origin_observations(
            good_log, "linux", "Simulated"
        )
        self.assertEqual(st_sim, PASS)
        self.assertEqual(len(rows_sim), 6)
        self.assertIsNone(mm_sim)

        st_host, rows_host, mm_host = extract_service_origin_observations(
            good_log, "linux", "Hosted"
        )
        self.assertEqual(st_host, PASS)
        self.assertEqual(len(rows_host), 27)
        self.assertIsNone(mm_host)

        # Missing one Hosted step -> MISSING.
        dropped = "\n".join(line for line in good_lines if "case=storage step=1" not in line)
        st_drop, _, mm_drop = extract_service_origin_observations(dropped, "linux", "Hosted")
        self.assertEqual(st_drop, MISSING)
        self.assertEqual(mm_drop, "missing_step:storage/1")

        # Tampered observation -> FAIL.
        tampered = good_log.replace("observed=reopened", "observed=corrupt", 1)
        st_tamp, _, mm_tamp = extract_service_origin_observations(tampered, "linux", "Hosted")
        self.assertEqual(st_tamp, FAIL)
        self.assertEqual(mm_tamp, "unexpected_observation:storage/1")

        # Duplicate step -> FAIL.
        duped = good_log + "\n" + rows_host[0]
        st_dup, _, mm_dup = extract_service_origin_observations(duped, "linux", "Hosted")
        self.assertEqual(st_dup, FAIL)
        self.assertIn("duplicate_step:", mm_dup or "")

        # Complete stream with reordered steps (step=1 before step=0, both present) -> FAIL, not MISSING.
        idx0 = next(i for i, line in enumerate(good_lines) if "origin=Hosted case=storage step=0 " in line)
        idx1 = next(i for i, line in enumerate(good_lines) if "origin=Hosted case=storage step=1 " in line)
        swapped = list(good_lines)
        swapped[idx0], swapped[idx1] = swapped[idx1], swapped[idx0]
        st_swap, _, mm_swap = extract_service_origin_observations("\n".join(swapped), "linux", "Hosted")
        self.assertEqual(st_swap, FAIL)
        self.assertEqual(mm_swap, "out_of_order:storage/1")

    def test_redaction_strips_private_canary_and_hex_secrets(self) -> None:
        raw = "budget replay diverged at line 99 token=CANARY-SECRET-DO-NOT-LEAK-42 key=0x0123456789abcdef0123456789abcdef"
        repro = build_minimized_reproducer(
            profile="budgets",
            tree=self.tree,
            line_number=99,
            expected_token="service=sync result=Err(Exhausted)",
            observed_token="service=sync result=Ok(())",
            original_sha256="1" * 64,
            perturbed_sha256="2" * 64,
            stderr_text=raw,
            replay_cmd="python3 -IB scripts/test_lab01_e2e.py",
        )
        rendered = json.dumps(repro)
        self.assertNotIn("CANARY-SECRET-DO-NOT-LEAK-42", rendered)
        self.assertNotIn("0123456789abcdef0123456789abcdef", rendered)
        self.assertIn("budget replay diverged at line 99", repro["diagnostic"])
        # Lowercase and Unicode-escaped canaries are also stripped.
        self.assertNotIn("canary_lower_99", redact_text("err canary_lower_99 ok"))
        self.assertNotIn("CANARY_ESC_77", redact_text(r"err \u0043ANARY_ESC_77 ok"))

    def test_malformed_observations_and_readiness_smuggling_fail_closed(self) -> None:
        # Malformed observations on a PASS receipt must fail (exit 1), never downgrade to unrun (exit 2).
        bad_obs = [
            dict(r, observations="not-a-list") if r["subject_id"] == "LAB.02-G0" else r
            for r in self.receipts
        ]
        code, summary = reconcile_inventory(
            bad_obs, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code, 1)
        self.assertEqual(summary["status"], FAIL)
        self.assertEqual(summary["first_mismatch"], "malformed_observations:LAB.02-G0")

        # Mixing a non-string into `row=seam ` observations must NOT bypass readiness substitution rejection.
        smuggled = [
            dict(r, observations=[123, "row=seam case=ready step=0 expected=pending/0 observed=pending/0"])
            if r["subject_id"] == "HST.01-G0-linux"
            else r
            for r in self.receipts
        ]
        code2, summary2 = reconcile_inventory(
            smuggled, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code2, 1)
        self.assertEqual(summary2["first_mismatch"], "readiness_substitution:HST.01-G0-linux")

        # Unhashable bead (list/dict) must fail closed, never raise TypeError.
        bad_bead = [
            dict(r, bead=["fos-orevf"]) if r["subject_id"] == "LAB.02-G0" else r
            for r in self.receipts
        ]
        code3, summary3 = reconcile_inventory(
            bad_bead, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code3, 1)
        self.assertEqual(summary3["first_mismatch"], "bead_mismatch:LAB.02-G0")

        # Duplicate observation inflation and mismatched target must fail closed.
        dup_obs = [
            dict(r, observations=["row=lab02 step=0"] * 5, observed_count=5)
            if r["subject_id"] == "LAB.02-G0"
            else r
            for r in self.receipts
        ]
        code4, summary4 = reconcile_inventory(
            dup_obs, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code4, 1)
        self.assertEqual(summary4["first_mismatch"], "duplicate_observations:LAB.02-G0")

        bad_target = [
            dict(r, target="spoofed-target") if r["subject_id"] == "LAB.02-G0" else r
            for r in self.receipts
        ]
        code5, summary5 = reconcile_inventory(
            bad_target, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code5, 1)
        self.assertEqual(summary5["first_mismatch"], "target_mismatch:LAB.02-G0")

        # Malformed entries in receipts must not crash live substitution probes.
        ok_probes, probes = run_live_substitution_probes(
            [{"bad": "no-subject-id"}, {"subject_id": ["unhashable"]}, *self.receipts],
            tree=self.tree,
            run_id=self.run_id,
            expected_digests=self.digests,
        )
        self.assertFalse(ok_probes)
        self.assertEqual(len(probes), 4)

    def test_empty_passing_receipt_and_non_int_observed_count_fail_closed(self) -> None:
        empty_pass = [
            dict(r, observations=[], observed_count=0)
            if r["subject_id"] == "LAB.02-G0"
            else r
            for r in self.receipts
        ]
        code, summary = reconcile_inventory(
            empty_pass, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code, 1)
        self.assertEqual(summary["status"], FAIL)
        self.assertEqual(summary["first_mismatch"], "insufficient_observations:LAB.02-G0")

        float_count = [
            dict(r, observed_count=float(r["observed_count"]))
            if r["subject_id"] == "LAB.02-G0"
            else r
            for r in self.receipts
        ]
        code2, summary2 = reconcile_inventory(
            float_count, expected_tree=self.tree, expected_run=self.run_id
        )
        self.assertEqual(code2, 1)
        self.assertEqual(summary2["first_mismatch"], "count_mismatch:LAB.02-G0")

    def test_lab02_fresh_process_replay_handles_unavailable_binary_as_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            st, obs, reason, repro = run_lab02_fresh_process_replay(
                bin_dir=Path(tmp),
                tree=self.tree,
                run_id=self.run_id,
                scratch=Path(tmp),
                replay_cmd="replay",
            )
            real_bin = Path(tmp) / "real.bin"
            real_bin.write_bytes(bytes.fromhex("cffaedfe0c000001") + b"\x00" * 16)
            sym_bin = Path(tmp) / "sym.bin"
            sym_bin.symlink_to(real_bin)
            with self.assertRaises(ValueError):
                verify_and_copy_macho(sym_bin, Path(tmp) / "out.bin")
        self.assertEqual(st, MISSING)
        self.assertEqual(obs, [])
        self.assertEqual(reason, "fos-lab_unavailable")
        self.assertIsNone(repro)


# ---------------------------------------------------------------------------
# End-to-end orchestration
# ---------------------------------------------------------------------------


def execute_e2e(mode: str, events_out: Path | None) -> int:
    run_id = str(uuid.uuid4())
    replay_cmd = f"python3 -IB scripts/test_lab01_e2e.py --mode {mode}"
    scratch = Path(
        tempfile.mkdtemp(prefix=f"fos-lab01-{run_id[:8]}-", dir=str(safe_scratch_base()))
    ).resolve()
    if events_out is not None and events_out.is_symlink():
        raise ValueError("refusing symlink events path")
    events_path = events_out.resolve() if events_out else (scratch / "events.jsonl")
    events_path.parent.mkdir(parents=True, exist_ok=True)

    base, tree, export_dir, overlay_paths = export_git_tree(mode, scratch)
    expected_files = exported_file_manifest(export_dir)
    remote = make_remote_prefix(base, overlay_paths)
    expected_digests: dict[str, str] = {}
    receipts: list[dict[str, Any]] = []
    darwin_workers = os.environ.get("FOS_MACOS_CROSS_WORKER", "vmi1152480,ts1")
    linux_raw = os.environ.get(
        "FOS_LINUX_RCH_WORKERS",
        os.environ.get(
            "RCH_WORKER",
            "vmi1264463,vmi1153651,vmi1293453,vmi1156319,ovh-a,vmi1227854,vmi1152480",
        ),
    )
    linux_workers = [w.strip() for w in linux_raw.split(",") if w.strip()]

    # -----------------------------------------------------------------------
    # Cells 1-4 (Linux): Single `-j 1` remote build+test covering:
    #   - LAB.01-ready (`fos-orevf`: 3 fos-seam unit tests + 18 `row=seam` steps)
    #   - LAB.01-seam-compile-fail (`fos-oul`: 7 fos-seam + 4 fos-seam-hosted doctests)
    #   - LAB.01-seam-simulated (`fos-oul`: 6 `origin=Simulated` service family steps)
    #   - HST.01-G0-linux (`fos-ch2`: 27 `origin=Hosted` Linux service steps + 11 tests)
    # Running one `-j 1` RCH command avoids triple disk-budget contention while verifying
    # every target against the exact same source-content receipt.
    # -----------------------------------------------------------------------
    t0 = time.monotonic()
    cmd_linux = remote + [
        "test", "--locked", "--offline", "-p", "fos-seam", "-p", "fos-seam-hosted",
        "-j", "1", "--", "--show-output",
    ]
    rc, log, src_meta, reason = run_rch(
        cmd_linux, expected_files, worker_candidates=linux_workers
    )
    elapsed_linux = int((time.monotonic() - t0) * 1000)

    seam_sha = sha256_file(export_dir / "crates/lab/fos-seam/src/lib.rs")
    hosted_lib_sha = sha256_file(export_dir / "crates/lab/fos-seam-hosted/src/lib.rs")
    doc_digest = sha256_bytes(f"{seam_sha}:{hosted_lib_sha}".encode())
    svc_sha = sha256_file(export_dir / "crates/lab/fos-seam-hosted/tests/services.rs")
    expected_digests["LAB.01-ready"] = seam_sha
    expected_digests["LAB.01-seam-compile-fail"] = doc_digest
    expected_digests["LAB.01-seam-simulated"] = svc_sha
    expected_digests["HST.01-G0-linux"] = svc_sha

    fallback_st = MISSING if rc in (None, 102, 103, 120, 124) else FAIL
    if rc == 0 and src_meta is not None:
        st_ready, seam_obs, mm_ready = extract_seam_observations(log)
        if st_ready == PASS and "test result: ok. 3 passed; 0 failed; 0 ignored;" not in log:
            st_ready, mm_ready = FAIL, "fos_seam_unit_count_mismatch"
        st_cf, cf_obs, mm_cf = extract_compile_fail_observations(log)
        if "test result: ok. 11 passed; 0 failed; 0 ignored;" in log:
            st_sim, obs_sim, mm_sim = extract_service_origin_observations(log, "linux", "Simulated")
            st_hst, obs_hst, mm_hst = extract_service_origin_observations(log, "linux", "Hosted")
        else:
            st_sim, obs_sim, mm_sim = FAIL, [], "services_unit_count_mismatch"
            st_hst, obs_hst, mm_hst = FAIL, [], "services_unit_count_mismatch"
    else:
        st_ready, seam_obs, mm_ready = fallback_st, [], reason
        st_cf, cf_obs, mm_cf = fallback_st, [], reason
        st_sim, obs_sim, mm_sim = fallback_st, [], reason
        st_hst, obs_hst, mm_hst = fallback_st, [], reason

    receipts.append(
        {
            "subject_id": "LAB.01-ready",
            "role": "readiness",
            "bead": "fos-orevf",
            "tree": tree,
            "run": run_id,
            "attempt": 1,
            "target": REQUIRED_SUBJECTS["LAB.01-ready"]["target"],
            "embedding": "Contract",
            "os": "linux",
            "command": " ".join(cmd_linux),
            "subject_digest": seam_sha,
            "fixture_digest": seam_sha,
            "expected_count": 18,
            "observed_count": len(seam_obs),
            "observations": seam_obs,
            "source": src_meta,
            "elapsed_ms": elapsed_linux,
            "replay_cmd": replay_cmd,
            "status": st_ready,
            "first_mismatch": mm_ready,
        }
    )
    receipts.append(
        {
            "subject_id": "LAB.01-seam-compile-fail",
            "role": "product",
            "bead": "fos-oul",
            "tree": tree,
            "run": run_id,
            "attempt": 1,
            "target": REQUIRED_SUBJECTS["LAB.01-seam-compile-fail"]["target"],
            "embedding": "CompileFail",
            "os": "linux",
            "command": " ".join(cmd_linux),
            "subject_digest": doc_digest,
            "fixture_digest": doc_digest,
            "expected_count": 11,
            "observed_count": len(cf_obs),
            "observations": cf_obs,
            "source": src_meta,
            "elapsed_ms": elapsed_linux,
            "replay_cmd": replay_cmd,
            "status": st_cf,
            "first_mismatch": mm_cf,
        }
    )
    receipts.append(
        {
            "subject_id": "LAB.01-seam-simulated",
            "role": "product",
            "bead": "fos-oul",
            "tree": tree,
            "run": run_id,
            "attempt": 1,
            "target": REQUIRED_SUBJECTS["LAB.01-seam-simulated"]["target"],
            "embedding": "Simulated",
            "os": "linux",
            "command": " ".join(cmd_linux),
            "subject_digest": svc_sha,
            "fixture_digest": svc_sha,
            "expected_count": 6,
            "observed_count": len(obs_sim),
            "observations": obs_sim,
            "source": src_meta,
            "elapsed_ms": elapsed_linux,
            "replay_cmd": replay_cmd,
            "status": st_sim,
            "first_mismatch": mm_sim,
        }
    )
    receipts.append(
        {
            "subject_id": "HST.01-G0-linux",
            "role": "product",
            "bead": "fos-ch2",
            "tree": tree,
            "run": run_id,
            "attempt": 1,
            "target": REQUIRED_SUBJECTS["HST.01-G0-linux"]["target"],
            "embedding": "Hosted",
            "os": "linux",
            "command": " ".join(cmd_linux),
            "subject_digest": svc_sha,
            "fixture_digest": svc_sha,
            "expected_count": 27,
            "observed_count": len(obs_hst),
            "observations": obs_hst,
            "source": src_meta,
            "elapsed_ms": elapsed_linux,
            "replay_cmd": replay_cmd,
            "status": st_hst,
            "first_mismatch": mm_hst,
        }
    )

    # -----------------------------------------------------------------------
    # Cell 5: HST.01-G0-macos (cross-built Darwin binary run on Apple Silicon)
    # -----------------------------------------------------------------------
    t0 = time.monotonic()
    is_apple_silicon = sys.platform == "darwin" and platform.machine() == "arm64"
    mac_scratch = scratch / "macos-services"
    mac_scratch.mkdir(mode=0o700)
    cmd_mac = remote + [
        "zigbuild", "--target", DARWIN, "--locked", "--offline",
        "-p", "fos-seam-hosted", "--test", "services", "-j", "1",
        "--message-format=json", "--config", "unstable.build-dir-new-layout=false",
    ]
    if not is_apple_silicon:
        st_mac, obs_mac, mm_mac, mac_digest, src_mac = MISSING, [], "requires_apple_silicon", "", None
    else:
        mac_target = mac_scratch / "target"
        mac_target.mkdir(mode=0o700)
        mac_env = dict(os.environ)
        mac_env.update(
            CARGO_TARGET_DIR=str(mac_target),
            RCH_DISABLE_TARGET_REUSE="1",
            RCH_WORKER=darwin_workers,
        )
        rc_b, log_b, src_mac, reason_b = run_rch(cmd_mac, expected_files, env=mac_env)
        if rc_b != 0 or src_mac is None:
            st_mac = MISSING if rc_b in (None, 102, 103, 120, 124) else FAIL
            obs_mac, mm_mac, mac_digest = [], reason_b, ""
        else:
            try:
                mac_digest = hst01.darwin_binary(log_b, mac_target)
                expected_digests["HST.01-G0-macos"] = mac_digest
                run_p = subprocess.run(
                    ["./services", "--show-output"],
                    cwd=str(mac_scratch),
                    timeout=60,
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    env={"TMPDIR": str(mac_scratch), "PATH": "/usr/bin:/bin"},
                )
                run_log = run_p.stdout.decode(errors="replace")
                if run_p.returncode != 0 or "test result: ok. 11 passed; 0 failed; 0 ignored;" not in run_log:
                    st_mac, obs_mac, mm_mac = FAIL, [], f"macos_services_exit_{run_p.returncode}"
                else:
                    st_mac, obs_mac, mm_mac = extract_service_origin_observations(
                        run_log, "macos", "Hosted"
                    )
                    # Also ensure Simulated slice ran cleanly on macOS without error.
                    st_msim, _, mm_msim = extract_service_origin_observations(
                        run_log, "macos", "Simulated"
                    )
                    if st_mac == PASS and st_msim != PASS:
                        st_mac, mm_mac = st_msim, f"macos_simulated:{mm_msim}"
            except Exception as exc:  # noqa: BLE001
                st_mac, obs_mac, mm_mac, mac_digest = FAIL, [], f"macos_exec:{type(exc).__name__}", ""

    receipts.append(
        {
            "subject_id": "HST.01-G0-macos",
            "role": "product",
            "bead": "fos-ch2",
            "tree": tree,
            "run": run_id,
            "attempt": 1,
            "target": REQUIRED_SUBJECTS["HST.01-G0-macos"]["target"],
            "embedding": "Hosted",
            "os": "macos",
            "command": " ".join(cmd_mac),
            "subject_digest": mac_digest,
            "fixture_digest": svc_sha,
            "expected_count": 27,
            "observed_count": len(obs_mac),
            "observations": obs_mac,
            "source": src_mac,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_cmd,
            "status": st_mac,
            "first_mismatch": mm_mac,
        }
    )

    # -----------------------------------------------------------------------
    # Cell 6: LAB.02-G0 (`fos-m5723`, Simulated — fresh-process replay + perturbation)
    # -----------------------------------------------------------------------
    t0 = time.monotonic()
    lab02_scratch = scratch / "lab02-replay"
    lab02_scratch.mkdir(mode=0o700)
    cmd_lab02 = remote + [
        "zigbuild", "--bins", "--target", DARWIN, "--locked", "--offline",
        "-p", "fos-lab", "-j", "1", "--config", "unstable.build-dir-new-layout=false",
    ]
    reproducer: dict[str, Any] | None = None
    if not is_apple_silicon:
        st_l2, obs_l2, mm_l2, l2_digest, src_l2 = MISSING, [], "requires_apple_silicon", "", None
    else:
        l2_target = lab02_scratch / "target"
        l2_target.mkdir(mode=0o700)
        l2_env = dict(os.environ)
        l2_env.update(
            CARGO_TARGET_DIR=str(l2_target),
            RCH_DISABLE_TARGET_REUSE="1",
            RCH_WORKER=darwin_workers,
        )
        rc_l2, log_l2, src_l2, reason_l2 = run_rch(cmd_lab02, expected_files, env=l2_env)
        if rc_l2 != 0 or src_l2 is None:
            st_l2 = MISSING if rc_l2 in (None, 102, 103, 120, 124) else FAIL
            obs_l2, mm_l2, l2_digest = [], reason_l2, ""
        else:
            try:
                bin_dir = l2_target / DARWIN / "debug"
                fos_lab_local = lab02_scratch / "fos-lab"
                spark_replay_local = lab02_scratch / "spark-replay"
                h_lab = verify_and_copy_macho(bin_dir / "fos-lab", fos_lab_local)
                h_rep = verify_and_copy_macho(bin_dir / "spark-replay", spark_replay_local)
                l2_digest = sha256_bytes(f"{h_lab}:{h_rep}".encode())
                expected_digests["LAB.02-G0"] = l2_digest
                st_l2, obs_l2, mm_l2, reproducer = run_lab02_fresh_process_replay(
                    bin_dir=lab02_scratch,
                    tree=tree,
                    run_id=run_id,
                    scratch=lab02_scratch,
                    replay_cmd=replay_cmd,
                )
            except Exception as exc:  # noqa: BLE001
                st_l2, obs_l2, mm_l2, l2_digest = FAIL, [], f"lab02_exec:{type(exc).__name__}", ""

    receipts.append(
        {
            "subject_id": "LAB.02-G0",
            "role": "product",
            "bead": "fos-m5723",
            "tree": tree,
            "run": run_id,
            "attempt": 1,
            "target": REQUIRED_SUBJECTS["LAB.02-G0"]["target"],
            "embedding": "Simulated",
            "os": "macos",
            "command": " ".join(cmd_lab02),
            "subject_digest": l2_digest,
            "fixture_digest": sha256_file(export_dir / "crates/lab/fos-lab/src/services.rs"),
            "expected_count": 5,
            "observed_count": len(obs_l2),
            "observations": obs_l2,
            "source": src_l2,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_cmd,
            "status": st_l2,
            "first_mismatch": mm_l2,
        }
    )

    # -----------------------------------------------------------------------
    # Reconcile inventory + run live readiness-substitution rejection probes!
    # -----------------------------------------------------------------------
    inv_rc, inv_summary = reconcile_inventory(
        receipts,
        expected_tree=tree,
        expected_run=run_id,
        expected_digests=expected_digests,
    )
    sub_ok, sub_probes = run_live_substitution_probes(
        receipts, tree=tree, run_id=run_id, expected_digests=expected_digests
    )

    final_rc = inv_rc
    if inv_rc == 0 and not sub_ok:
        final_rc = 1
        inv_summary["status"] = FAIL
        inv_summary["exit_code"] = 1
        inv_summary["first_mismatch"] = "live_substitution_probe_failed"

    with events_path.open("w", encoding="utf-8") as fh:
        for rec in receipts:
            fh.write(json.dumps(rec, sort_keys=True, allow_nan=False) + "\n")
        for probe in sub_probes:
            fh.write(json.dumps({"kind": "substitution_probe", "run": run_id, **probe}, sort_keys=True, allow_nan=False) + "\n")
        if reproducer is not None:
            fh.write(json.dumps({"kind": "minimized_reproducer", "run": run_id, **reproducer}, sort_keys=True, allow_nan=False) + "\n")
        fh.write(
            json.dumps(
                {
                    "kind": "summary",
                    "run": run_id,
                    "tree": tree,
                    "base": base,
                    "mode": mode,
                    "events_path": str(events_path),
                    "replay_cmd": replay_cmd,
                    "substitution_probes_passed": sum(1 for p in sub_probes if p["passed"]),
                    "substitution_probes_total": len(sub_probes),
                    "minimized_reproducer": reproducer,
                    **inv_summary,
                },
                sort_keys=True,
                allow_nan=False,
            )
            + "\n"
        )

    out_summary = {
        "run": run_id,
        "tree": tree,
        "base": base,
        "mode": mode,
        "events_path": str(events_path),
        "replay_cmd": replay_cmd,
        "substitution_probes_passed": sum(1 for p in sub_probes if p["passed"]),
        "substitution_probes_total": len(sub_probes),
        "minimized_reproducer": reproducer,
        **inv_summary,
    }
    print(json.dumps(out_summary, indent=2, sort_keys=True, allow_nan=False))
    return final_rc


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.01 (fos-oul) integration E2E harness.")
    parser.add_argument("--unit", action="store_true", help="Run focused inventory/parser unit controls.")
    parser.add_argument("--mode", choices=["committed", "staged"], default="committed")
    parser.add_argument("--events", type=Path, default=None)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab01UnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1

    return execute_e2e(args.mode, args.events)


if __name__ == "__main__":
    raise SystemExit(main())
