#!/usr/bin/env python3
"""Independent G0 verifier and evidence contract for GOV.04 G0 specifications (fos-z8knu).

Qualifies the combined G0 specifications obligation (`docs/spec`) across:
  - GOV.04: core three specifications (`nucleus-objects.md`, `seam.md`, `nerve.md`) +
    all package `CONTRACT.md` files across every layer (`frame`, `nucleus`, `drivers`,
    `services`, `tools`, `lab`) and §32.1 dependency layer rules.
  - GFT.01: `docs/spec/graft.md` template/failure contract + `registries/linux_abi.toml`
    and generated `x86_64` / `aarch64` dispatch and open-mode tables.
  - SEC.01: `docs/spec/security.md` template/failure contract + all 10 adversaries,
    all 8 effect families, and all 15 frozen `(actor, effect, boundary) -> scenario` rows.
  - FRM.18: `docs/spec/locking.md` template/failure contract + `fos-frame-sync`
    `CONTRACT.md` and `unsafe_ledger.toml` reconciliation.
  - Explicit negative controls (exact `fos-z8knu` Notes requirement): supply every
    required file while omitting the `## Failures` failure model from each specification,
    naming the exact incomplete specification contract; plus security boundary omission,
    GFT.01 missing ABI source, and FRM.18 missing package contract.

Usage:
    python3 -IB scripts/g0_spec_evidence.py --tree <tree> --run <run>
    python3 -IB scripts/g0_spec_evidence.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import gen_linux_abi as gen_abi  # noqa: E402
import probe_linux_abi as probe_abi  # noqa: E402
import test_graft_spec as graft_spec  # noqa: E402
import test_security_spec as security_spec  # noqa: E402
import test_spec_template as spec_tpl  # noqa: E402


OBLIGATION = "GOV.04 G0 specifications"
CHECKER = "g0-specs"
EMBEDDING = "Static"
TARGET = "docs/spec"
KIND = "specifications"
ROW_PREFIX = "row=g0-specs "
SUMMARY_PREFIX = "row=g0-specs-summary "
REPLAY_CMD = "python3 -IB scripts/g0_spec_evidence.py --tree <tree> --run <run>"

# All six G0 specifications required by fos-z8knu (GOV.04 + GFT.01 + SEC.01 + FRM.18),
# mapping filename -> (required work items in Scope, required citations in Invariants).
G0_SPECS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "nucleus-objects.md": (("NUC.01", "NUC.02", "LAB.11"), ("FOS-INV-02", "FOS-INV-03", "FOS-INV-04", "FOS-INV-05", "FOS-INV-06", "FOS-INV-07")),
    "seam.md": (("LAB.01", "LAB.02", "HST.01"), ("FOS-INV-09",)),
    "nerve.md": (("AGT.01", "AGT.02", "LAB.14"), ()),
    "graft.md": (("GFT.01",), ("FOS-INV-10",)),
    "security.md": (("SEC.01",), ("FOS-INV-02", "FOS-INV-03", "FOS-INV-10")),
    "locking.md": (("FRM.18",), ("FOS-INV-09",)),
}

# Frozen input files hashed into the lane fixture digest so any edit invalidates stale receipts.
FROZEN_INPUT_PATHS: tuple[str, ...] = (
    "scripts/g0_spec_evidence.py",
    "docs/spec/README.md",
    "docs/spec/nucleus-objects.md",
    "docs/spec/seam.md",
    "docs/spec/nerve.md",
    "docs/spec/graft.md",
    "docs/spec/security.md",
    "docs/spec/locking.md",
    "registries/linux_abi.toml",
    "registries/linux_abi_observations.json",
    "registries/linux_abi_layouts.json",
    "registries/linux_abi_constants.json",
    "registries/linux_abi_census.json",
    "registries/unsafe-crates.toml",
    "registries/unsafe_ledger.toml",
    "crates/frame/fos-frame-sync/CONTRACT.md",
)

# Frozen case inventory: (case_id, expected_exit_code, expected_diagnostic)
CASES: tuple[tuple[str, int, str], ...] = (
    ("gov04-core-three-specs", 0, "specs=3/3 sections=7/7 links=ok"),
    ("gov04-all-package-contracts", 0, "contracts=ok defects=0"),
    ("gft01-spec-and-abi-tables", 0, "spec=graft.md arches=x86_64,aarch64 syscalls=379 flags=487"),
    ("sec01-spec-and-threat-matrix", 0, "spec=security.md actors=10 families=8 boundaries=15"),
    ("frm18-spec-and-sync-contract", 0, "spec=locking.md crate=fos-frame-sync ledger=ok"),
    ("neg-omit-failures-nerve", 1, "incomplete_contract=docs/spec/nerve.md reason=missing_failures"),
    ("neg-omit-failures-graft", 1, "incomplete_contract=docs/spec/graft.md reason=missing_failures"),
    ("neg-omit-failures-security", 1, "incomplete_contract=docs/spec/security.md reason=missing_failures"),
    ("neg-omit-failures-locking", 1, "incomplete_contract=docs/spec/locking.md reason=missing_failures"),
    ("neg-omit-security-boundary", 1, "incomplete_contract=docs/spec/security.md reason=missing_boundary:A6/messaging/maild"),
    ("neg-corrupt-graft-abi-source", 1, "incomplete_contract=registries/linux_abi.toml reason=invalid_abi_registry"),
    ("neg-missing-frame-sync-contract", 1, "incomplete_contract=crates/frame/fos-frame-sync/CONTRACT.md reason=missing_contract"),
    ("repeat-clean-g0-specs", 0, "specs=6/6 deterministic=true"),
)

ROW_KEYS = frozenset({
    "attempt",
    "case",
    "diagnostic",
    "elapsed_ms",
    "embedding",
    "expected",
    "first_divergence",
    "fixture",
    "leaked_canary",
    "matched",
    "observed",
    "replay_cmd",
    "run",
    "step",
    "target",
    "tree",
})

SUMMARY_KEYS = frozenset({
    "attempt",
    "duplicates",
    "embedding",
    "expected",
    "failed",
    "fixture",
    "foreign",
    "passed",
    "replay_cmd",
    "run",
    "spec_bundle_sha256",
    "target",
    "tree",
    "unrun",
})


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fixture_digest(root: Path = ROOT) -> str:
    """Compute a deterministic SHA-256 over all frozen G0 specification inputs."""
    h = hashlib.sha256()
    root = Path(root).resolve()
    for rel in FROZEN_INPUT_PATHS:
        path = root / rel
        h.update(rel.encode("utf-8") + b"\0")
        if spec_tpl.local_file(root, path):
            h.update(hashlib.sha256(path.read_bytes()).hexdigest().encode("ascii") + b"\n")
        else:
            h.update(b"MISSING\n")
    return h.hexdigest()


def spec_bundle_digest(root: Path) -> str:
    """Compute a deterministic SHA-256 over the six G0 specification documents."""
    h = hashlib.sha256()
    root = Path(root).resolve()
    for name in sorted(G0_SPECS):
        path = root / "docs/spec" / name
        if not spec_tpl.local_file(root, path):
            raise FileNotFoundError(f"missing local file: docs/spec/{name}")
        h.update(name.encode("utf-8") + b"\0")
        h.update(path.read_bytes() + b"\0")
    return h.hexdigest()


def check_single_spec(root: Path, filename: str) -> list[str]:
    """Validate one G0 specification against the frozen 7-section template, links, and invariants."""
    root = Path(root).resolve()
    path = root / "docs/spec" / filename
    rel = f"docs/spec/{filename}"
    if not spec_tpl.local_file(root, path):
        return [f"{rel}: missing specification file"]
    try:
        text = path.read_text("utf-8")
    except (OSError, UnicodeError):
        return [f"{rel}: unreadable or invalid UTF-8"]

    defects: list[str] = []
    defects.extend(spec_tpl.check_links(root, path, text))
    parts = spec_tpl.sections(text)
    titles = [t for t, _ in parts if t in spec_tpl.SECTIONS]
    body = {t: b for t, b in parts}

    for title in spec_tpl.SECTIONS:
        cnt = titles.count(title)
        if cnt == 0:
            if title == "Failures":
                defects.append(f"{rel}: missing Failures")
            else:
                defects.append(f"{rel}: section {title!r} appears 0 times")
        elif cnt > 1:
            defects.append(f"{rel}: section {title!r} appears {cnt} times")
        elif not body.get(title, "").strip():
            if title == "Failures":
                defects.append(f"{rel}: missing Failures (empty section)")
            else:
                defects.append(f"{rel}: section {title!r} is empty")

    if len(set(titles)) == len(titles) and titles != [t for t in spec_tpl.SECTIONS if t in titles]:
        defects.append(f"{rel}: template sections out of order: {titles}")

    scope = body.get("Scope", "")
    tasks, required_invs = G0_SPECS[filename]
    for task in tasks:
        if task not in spec_tpl.TASK.findall(scope):
            defects.append(f"{rel}: Scope omits work item {task}")
    if "G0" not in spec_tpl.GATE.findall(scope):
        defects.append(f"{rel}: Scope omits required gate G0")
    if not spec_tpl.DECISION.search(scope):
        defects.append(f"{rel}: Scope names no decision")

    invariants_body = body.get("Invariants", "")
    claimed = spec_tpl.cited(invariants_body)
    for inv in required_invs:
        if inv not in claimed:
            defects.append(f"{rel}: Invariants omits {inv}")

    return defects


def check_gft01_tables(root: Path) -> list[str]:
    """Verify GFT.01 ABI registry and generated x86_64/aarch64 syscall & flag tables."""
    root = Path(root).resolve()
    reg_path = root / "registries/linux_abi.toml"
    obs_path = root / "registries/linux_abi_observations.json"
    lay_path = root / "registries/linux_abi_layouts.json"
    con_path = root / "registries/linux_abi_constants.json"
    cen_path = root / "registries/linux_abi_census.json"
    for rel, path in (
        ("registries/linux_abi.toml", reg_path),
        ("registries/linux_abi_observations.json", obs_path),
        ("registries/linux_abi_layouts.json", lay_path),
        ("registries/linux_abi_constants.json", con_path),
        ("registries/linux_abi_census.json", cen_path),
    ):
        if not spec_tpl.local_file(root, path):
            return [f"{rel}: missing file"]
    saved = (
        graft_spec.CENSUS,
        graft_spec.CONSTANTS,
        graft_spec.LAYOUTS,
        gen_abi.OBSERVATIONS,
        gen_abi.LAYOUT_OBSERVATIONS,
        gen_abi.CONSTANT_OBSERVATIONS,
        gen_abi.CENSUS_OBSERVATIONS,
    )
    try:
        graft_spec.CENSUS = cen_path
        graft_spec.CONSTANTS = con_path
        graft_spec.LAYOUTS = lay_path
        gen_abi.OBSERVATIONS = obs_path
        gen_abi.LAYOUT_OBSERVATIONS = lay_path
        gen_abi.CONSTANT_OBSERVATIONS = con_path
        gen_abi.CENSUS_OBSERVATIONS = cen_path
        rows, digest = gen_abi.load_toml_strict(reg_path)
        graft_spec.check_registry(rows)
        obs = _decode_unique(obs_path.read_text("utf-8"))
        for isa in ("x86_64", "aarch64"):
            extracted = gen_abi.validate_and_extract(rows, isa)
            module = gen_abi.render_rust_module(extracted, digest)
            graft_spec.generated_modes(module, isa, digest)
            isa_obs = obs[isa]
            reference = probe_abi.numbers(isa_obs["events"])
            graft_spec.check_dispatch(module, isa, graft_spec.dispatch_reference(isa, reference))
    except Exception as exc:  # noqa: BLE001 - converted to explicit static defect
        return [f"registries/linux_abi.toml: {exc}"]
    finally:
        (
            graft_spec.CENSUS,
            graft_spec.CONSTANTS,
            graft_spec.LAYOUTS,
            gen_abi.OBSERVATIONS,
            gen_abi.LAYOUT_OBSERVATIONS,
            gen_abi.CONSTANT_OBSERVATIONS,
            gen_abi.CENSUS_OBSERVATIONS,
        ) = saved
    return []


def check_sec01_matrix(root: Path) -> list[str]:
    """Verify SEC.01 threat matrix covers all 10 adversaries, 8 effect families, and 15 boundaries."""
    root = Path(root).resolve()
    sec_path = root / "docs/spec/security.md"
    if not spec_tpl.local_file(root, sec_path):
        return ["docs/spec/security.md: missing specification file"]
    try:
        text = sec_path.read_text("utf-8")
        keys = security_spec.check_map(text)
    except (OSError, UnicodeError):
        return ["docs/spec/security.md: unreadable or invalid UTF-8"]
    except ValueError as exc:
        return [f"docs/spec/security.md: {exc}"]
    actors = {a for a, _, _ in keys}
    families = {e for _, e, _ in keys}
    defects: list[str] = []
    if actors != {f"A{i}" for i in range(1, 11)}:
        defects.append(f"docs/spec/security.md: incomplete adversary coverage {sorted(actors)}")
    if len(families) != 8:
        defects.append(f"docs/spec/security.md: expected 8 effect families, observed {len(families)}")
    if len(keys) != 15:
        defects.append(f"docs/spec/security.md: expected 15 boundaries, observed {len(keys)}")
    for level in ("BROKERED_EFFECTS", "ATTESTED_PROFILE", "OBSERVE_ONLY", "COOPERATIVE_GATE"):
        if level not in text:
            defects.append(f"docs/spec/security.md: missing mediation level {level}")
    return defects


def check_frm18_sync(root: Path) -> list[str]:
    """Verify FRM.18 locking.md failure model + fos-frame-sync CONTRACT.md & unsafe ledger."""
    root = Path(root).resolve()
    defects: list[str] = []
    lock_path = root / "docs/spec/locking.md"
    if not spec_tpl.local_file(root, lock_path):
        return ["docs/spec/locking.md: missing specification file"]
    try:
        lock_text = lock_path.read_text("utf-8")
    except (OSError, UnicodeError):
        return ["docs/spec/locking.md: unreadable or invalid UTF-8"]
    parts = dict(spec_tpl.sections(lock_text))
    failures = parts.get("Failures", "").lower()
    for phrase in ("leaked guard", "cancellation", "spin"):
        if phrase not in failures:
            defects.append(f"docs/spec/locking.md: Failures omits {phrase!r}")

    sync_dir = root / "crates/frame/fos-frame-sync"
    contract = sync_dir / "CONTRACT.md"
    if not spec_tpl.local_file(root, contract):
        defects.append("crates/frame/fos-frame-sync: missing CONTRACT.md")
        return defects

    src_unsafe, sym_defects = spec_tpl.scan_crate_unsafe_sites(root, sync_dir)
    defects.extend(sym_defects)
    allow_map, ledger_counts, reg_defects = spec_tpl.load_unsafe_registries(root)
    defects.extend(reg_defects)
    if "fos-frame-sync" not in allow_map:
        defects.append("crates/frame/fos-frame-sync: missing from registries/unsafe-crates.toml")
    if src_unsafe and ledger_counts.get("fos-frame-sync", 0) < len(src_unsafe):
        defects.append(
            f"crates/frame/fos-frame-sync: unledgered unsafe sites ({len(src_unsafe)} source vs "
            f"{ledger_counts.get('fos-frame-sync', 0)} ledgered)"
        )
    return defects


def strip_failures_section(markdown: str) -> str:
    """Remove the `## Failures` section up to the next level-2 heading (negative control helper)."""
    lines = markdown.splitlines(keepends=True)
    out: list[str] = []
    skipping = False
    for line in lines:
        if line.startswith("## "):
            if line.strip() == "## Failures":
                skipping = True
                continue
            skipping = False
        if not skipping:
            out.append(line)
    return "".join(out)


def _copy_spec_sandbox(src_root: Path, dst_root: Path) -> None:
    """Create a lightweight isolated sandbox copy of spec, registries, plan, and fos-frame-sync."""
    dst_root.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_root / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md", dst_root / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md")
    shutil.copytree(src_root / "docs/spec", dst_root / "docs/spec", symlinks=True)
    shutil.copytree(src_root / "registries", dst_root / "registries", symlinks=True)
    (dst_root / "crates/frame").mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        src_root / "crates/frame/fos-frame-sync",
        dst_root / "crates/frame/fos-frame-sync",
        symlinks=True,
        ignore=shutil.ignore_patterns("target"),
    )
    # Create stub target paths referenced by relative markdown links inside docs/spec/locking.md etc.
    for rel in (
        "crates/lab/fos-lab/src/cpu/locking.rs",
        "crates/tools/registry-check/tests/graft.rs",
    ):
        src_file = src_root / rel
        if src_file.is_file():
            dst_file = dst_root / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)


def run_case(
    root: Path,
    scratch: Path,
    case_id: str,
    expected_rc: int,
    expected_diag: str,
    first_bundle_hash: list[str],
) -> tuple[int, str, str | None]:
    """Execute one frozen GOV.04 G0 specification case and return (observed_rc, diagnostic, divergence)."""
    if case_id == "gov04-core-three-specs":
        defects: list[str] = []
        for fname in ("nucleus-objects.md", "seam.md", "nerve.md"):
            defects.extend(check_single_spec(root, fname))
        if defects:
            return 1, f"defects={defects[0]}", defects[0]
        return 0, expected_diag, None

    if case_id == "gov04-all-package-contracts":
        _, defects = spec_tpl.check_tree(root)
        if defects:
            return 1, f"contracts=failed first={defects[0]}", defects[0]
        return 0, expected_diag, None

    if case_id == "gft01-spec-and-abi-tables":
        defects = check_single_spec(root, "graft.md") + check_gft01_tables(root)
        if defects:
            return 1, f"gft01=failed first={defects[0]}", defects[0]
        rows, _ = gen_abi.load_toml_strict(root / "registries/linux_abi.toml")
        diag = f"spec=graft.md arches=x86_64,aarch64 syscalls={len(rows['syscalls'])} flags={len(rows['flags'])}"
        if diag != expected_diag:
            return 1, diag, f"expected {expected_diag}, observed {diag}"
        return 0, diag, None

    if case_id == "sec01-spec-and-threat-matrix":
        defects = check_single_spec(root, "security.md") + check_sec01_matrix(root)
        if defects:
            return 1, f"sec01=failed first={defects[0]}", defects[0]
        return 0, expected_diag, None

    if case_id == "frm18-spec-and-sync-contract":
        defects = check_single_spec(root, "locking.md") + check_frm18_sync(root)
        if defects:
            return 1, f"frm18=failed first={defects[0]}", defects[0]
        return 0, expected_diag, None

    if case_id.startswith("neg-omit-failures-"):
        target_name = case_id.removeprefix("neg-omit-failures-") + ".md"
        box = scratch / case_id
        _copy_spec_sandbox(root, box)
        # Keep EVERY required file on disk, only remove the Failures section from target_name.
        target_path = box / "docs/spec" / target_name
        mutated = strip_failures_section(target_path.read_text("utf-8"))
        target_path.write_text(mutated, "utf-8")
        # Verify all 6 required spec files still exist.
        all_present = all((box / "docs/spec" / name).is_file() for name in G0_SPECS)
        defects = check_single_spec(box, target_name)
        needle = f"docs/spec/{target_name}: missing Failures"
        if all_present and any(needle in d for d in defects):
            return 1, f"incomplete_contract=docs/spec/{target_name} reason=missing_failures", None
        return 0, f"missed_failure_omission=docs/spec/{target_name}", f"expected {needle!r}, got {defects!r}"

    if case_id == "neg-omit-security-boundary":
        box = scratch / case_id
        _copy_spec_sandbox(root, box)
        sec_path = box / "docs/spec/security.md"
        lines = [
            ln for ln in sec_path.read_text("utf-8").splitlines()
            if not ln.startswith("| A6 | messaging | maild |")
        ]
        sec_path.write_text("\n".join(lines) + "\n", "utf-8")
        defects = check_sec01_matrix(box)
        if any("missing A6 / messaging / maild" in d for d in defects):
            return 1, expected_diag, None
        return 0, "missed_security_boundary_omission", f"unexpected defects={defects!r}"

    if case_id == "neg-corrupt-graft-abi-source":
        box = scratch / case_id
        _copy_spec_sandbox(root, box)
        reg = box / "registries/linux_abi.toml"
        data = tomllib.loads(reg.read_text("utf-8"))
        # Remove x86_64_source from the first syscall row cleanly.
        orig = reg.read_text("utf-8")
        mutated = re.sub(r'(?m)^x86_64_source\s*=.*\n', '', orig, count=1)
        if mutated == orig or not data.get("syscalls"):
            return 0, "failed_to_seed_abi_mutation", "mutation did not alter linux_abi.toml"
        reg.write_text(mutated, "utf-8")
        defects = check_gft01_tables(box)
        if defects:
            return 1, expected_diag, None
        return 0, "missed_corrupt_abi_source", "check_gft01_tables passed on missing x86_64_source"

    if case_id == "neg-missing-frame-sync-contract":
        box = scratch / case_id
        _copy_spec_sandbox(root, box)
        (box / "crates/frame/fos-frame-sync/CONTRACT.md").unlink()
        defects = check_frm18_sync(box)
        if any("crates/frame/fos-frame-sync: missing CONTRACT.md" in d for d in defects):
            return 1, expected_diag, None
        return 0, "missed_missing_sync_contract", f"unexpected defects={defects!r}"

    if case_id == "repeat-clean-g0-specs":
        defects = []
        for fname in sorted(G0_SPECS):
            defects.extend(check_single_spec(root, fname))
        if defects:
            return 1, f"repeat_failed={defects[0]}", defects[0]
        try:
            second_hash = spec_bundle_digest(root)
        except OSError as exc:
            return 1, "bundle_hash_unreadable", str(exc)
        if first_bundle_hash and second_hash != first_bundle_hash[0]:
            return 1, "bundle_hash_drifted", f"expected {first_bundle_hash[0]}, observed {second_hash}"
        return 0, expected_diag, None

    return 2, f"unknown_case={case_id}", f"unknown case {case_id}"


def _reject_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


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


def _decode_unique(text: str) -> dict:
    _enforce_json_depth(text)

    def _unique(pairs):
        if len(pairs) != len(dict(pairs)):
            raise ValueError("duplicate JSON key")
        return dict(pairs)

    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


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
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _text_contains_canary(text: str, canary: str) -> bool:
    if not canary or not text:
        return False
    if canary in text:
        return True
    if "\\u" in text or "\\U" in text or "\\/" in text:
        for line in io.StringIO(text):
            stripped = line.strip()
            if not stripped:
                continue
            starts = [i for i in (stripped.find("{"), stripped.find("[")) if i != -1]
            if not starts:
                continue
            try:
                if _contains_canary(json.loads(stripped[min(starts):]), canary):
                    return True
            except (ValueError, RecursionError):
                pass
    return False


def complete(log: str, manifest: dict, decode=_decode_unique, interrupted: bool = False) -> bool:
    """Independently verify captured `row=g0-specs` evidence against the frozen manifest.

    Returns True iff all frozen cases executed in order, matched exact expected diagnostics,
    and emitted a matching summary with zero leaked canary, zero duplicates, and exact
    run/tree/target/embedding/fixture bindings. Returns False for honest incomplete/zero runs.
    Raises ValueError on any contradiction, foreign receipt, forged summary, or leaked canary.
    """
    run = manifest["run"]
    tree = manifest["tree"]
    lane_row = manifest["subjects"][OBLIGATION]
    expected_fixture = lane_row["fixture"]
    if (
        not isinstance(run, str)
        or not run
        or not isinstance(tree, str)
        or not tree
        or not isinstance(expected_fixture, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected_fixture)
    ):
        raise ValueError("malformed g0-specs manifest identity")
    canary = hashlib.sha256(run.encode("utf-8")).hexdigest()
    if _text_contains_canary(log, canary):
        raise ValueError("unredacted g0-specs canary in log")

    lines = [
        line.rstrip("\r\n")
        for line in io.StringIO(log)
        if line.startswith("row=g0-specs")
    ]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()

    summary = None
    if lines and lines[-1].startswith(SUMMARY_PREFIX):
        summary = decode(lines.pop()[len(SUMMARY_PREFIX):])
        if _contains_canary(summary, canary):
            raise ValueError("unredacted g0-specs canary in summary")

    count = len(CASES)
    if not lines:
        if summary is not None:
            if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
                raise ValueError("malformed g0-specs summary")
            bundle = summary.get("spec_bundle_sha256")
            if (
                not isinstance(summary["attempt"], str)
                or not re.fullmatch(r"fos-g0-specs-[\w-]+", summary["attempt"])
                or summary["run"] != run
                or summary["tree"] != tree
                or summary["embedding"] != EMBEDDING
                or summary["target"] != TARGET
                or summary["fixture"] != expected_fixture
                or summary["replay_cmd"] != REPLAY_CMD
                or type(summary["passed"]) is not int
                or type(summary["expected"]) is not int
                or summary["passed"] != 0
                or summary["expected"] != count
                or summary["failed"] != []
                or summary["duplicates"] != []
                or summary["foreign"] != []
                or summary["unrun"] != [case for case, _, _ in CASES]
                or not isinstance(bundle, str)
                or not re.fullmatch(r"[0-9a-f]{64}", bundle)
            ):
                raise ValueError("forged g0-specs summary for zero rows")
        return False

    seen: set[int] = set()
    attempt: str | None = None
    prev_step = 0
    for line in lines:
        if not line.startswith(ROW_PREFIX):
            raise ValueError("unexpected g0-specs row prefix")
        row = decode(line[len(ROW_PREFIX):])
        if _contains_canary(row, canary):
            raise ValueError("unredacted g0-specs canary in row")
        if not isinstance(row, dict) or set(row.keys()) != ROW_KEYS:
            raise ValueError("malformed g0-specs row keys")
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step != prev_step + 1:
            raise ValueError("duplicate, unknown, or out-of-order g0-specs step")
        prev_step = step
        seen.add(step)
        case_id, expected_rc, expected_diag = CASES[step - 1]
        if attempt is None:
            attempt = row["attempt"]
        if (
            not isinstance(attempt, str)
            or not re.fullmatch(r"fos-g0-specs-[\w-]+", attempt)
            or row["attempt"] != attempt
            or row["run"] != run
            or row["tree"] != tree
            or row["case"] != case_id
            or row["embedding"] != EMBEDDING
            or row["target"] != TARGET
            or row["fixture"] != expected_fixture
            or row["replay_cmd"] != REPLAY_CMD
            or type(row["elapsed_ms"]) is not int
            or row["elapsed_ms"] < 0
            or type(row["expected"]) is not int
            or row["expected"] != expected_rc
            or type(row["observed"]) is not int
            or row["observed"] != expected_rc
            or row["diagnostic"] != expected_diag
            or row["matched"] is not True
            or row["first_divergence"] is not None
            or row["leaked_canary"] is not False
        ):
            raise ValueError(f"invalid g0-specs observation at step {step}")

    if summary is not None:
        if len(seen) != count:
            raise ValueError("forged g0-specs summary with omitted rows")
        if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
            raise ValueError("malformed g0-specs summary")
        bundle = summary.get("spec_bundle_sha256")
        if (
            not isinstance(bundle, str)
            or not re.fullmatch(r"[0-9a-f]{64}", bundle)
            or bundle == "0" * 64
        ):
            raise ValueError("invalid g0-specs bundle digest")
        want_summary = dict(
            run=run,
            attempt=attempt,
            tree=tree,
            embedding=EMBEDDING,
            target=TARGET,
            fixture=expected_fixture,
            expected=count,
            passed=count,
            failed=[],
            unrun=[],
            duplicates=[],
            foreign=[],
            replay_cmd=REPLAY_CMD,
            spec_bundle_sha256=bundle,
        )
        if any(
            (isinstance(summary[k], bool) != isinstance(v, bool))
            or not isinstance(summary[k], type(v))
            or summary[k] != v
            for k, v in want_summary.items()
        ):
            raise ValueError("invalid g0-specs summary")

    return len(seen) == count and summary is not None


def judge(log: str, rc: int | None, expected: dict, lane_row: dict) -> str:
    """Three-state landing-gate verifier callable for `GOV.04 G0 specifications`."""
    if lane_row.get("embedding") != EMBEDDING or lane_row.get("target") != TARGET:
        return "failed"
    if isinstance(rc, bool) or (rc is not None and not isinstance(rc, int)):
        return "failed"
    interrupted = rc is None or rc in (2, 102, 103, 120, 124) or rc < 0
    if rc != 0 and not interrupted:
        return "failed"
    try:
        done = complete(log, expected, _decode_unique, interrupted)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return "failed"
    if done and rc == 0:
        return "passed"
    return "did not run"


def run_cli(root: Path, tree: str, run_id: str) -> int:
    """Execute all frozen G0 specification cases and emit canonical `row=g0-specs` lines."""
    root = Path(root).resolve()
    fixture = fixture_digest(root)
    attempt = f"fos-g0-specs-{uuid.uuid4().hex[:12]}"
    canary = hashlib.sha256(run_id.encode("utf-8")).hexdigest()
    prev_canary = os.environ.get("FOS_G0_SPECS_CANARY")
    os.environ["FOS_G0_SPECS_CANARY"] = canary

    first_bundle: list[str] = []
    try:
        first_bundle.append(spec_bundle_digest(root))
    except OSError:
        first_bundle = []

    passed = 0
    failed: list[str] = []
    unrun: list[str] = []
    scratch_base = os.environ.get("BIG_SCRATCH") or None
    try:
        with tempfile.TemporaryDirectory(prefix="fos-g0-specs-", dir=scratch_base) as tmp:
            scratch = Path(tmp).resolve()
            for step, (case_id, expected_rc, expected_diag) in enumerate(CASES, 1):
                t0 = time.monotonic()
                observed_rc, diag, div = run_case(
                    root, scratch, case_id, expected_rc, expected_diag, first_bundle
                )
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                leaked = _text_contains_canary(diag, canary) or (
                    div is not None and _text_contains_canary(div, canary)
                )
                if leaked:
                    diag = "REDACTED_CANARY"
                    div = "canary leaked in diagnostic"
                matched = (observed_rc == expected_rc and diag == expected_diag and div is None and not leaked)
                if leaked:
                    failed.append(case_id)
                elif observed_rc == 2 and expected_rc != 2:
                    unrun.append(case_id)
                elif matched:
                    passed += 1
                else:
                    failed.append(case_id)
                row = dict(
                    run=run_id,
                    attempt=attempt,
                    tree=tree,
                    step=step,
                    case=case_id,
                    embedding=EMBEDDING,
                    target=TARGET,
                    fixture=fixture,
                    expected=expected_rc,
                    observed=observed_rc,
                    diagnostic=diag,
                    matched=matched,
                    first_divergence=div,
                    leaked_canary=leaked,
                    elapsed_ms=elapsed_ms,
                    replay_cmd=REPLAY_CMD,
                )
                print(ROW_PREFIX + json.dumps(row, sort_keys=True), flush=True)
    finally:
        if prev_canary is None:
            os.environ.pop("FOS_G0_SPECS_CANARY", None)
        else:
            os.environ["FOS_G0_SPECS_CANARY"] = prev_canary

    summary = dict(
        run=run_id,
        attempt=attempt,
        tree=tree,
        embedding=EMBEDDING,
        target=TARGET,
        fixture=fixture,
        expected=len(CASES),
        passed=passed,
        failed=failed,
        unrun=unrun,
        duplicates=[],
        foreign=[],
        replay_cmd=REPLAY_CMD,
        spec_bundle_sha256=first_bundle[0] if first_bundle else ("0" * 64),
    )
    print(SUMMARY_PREFIX + json.dumps(summary, sort_keys=True), flush=True)
    if failed:
        return 1
    if unrun or passed != len(CASES):
        return 2
    return 0


def verifier_descriptor(tree: str, run: str, root: Path = ROOT) -> dict:
    """Return the landing_gate.py QUALIFIED_G0_VERIFIERS entry for `GOV.04 G0 specifications`."""
    return dict(
        obligation=OBLIGATION,
        gate="G0",
        increment="GOV.04",
        target=TARGET,
        embedding=EMBEDDING,
        kind=KIND,
        min_cases=1,
        checker=CHECKER,
        fixture=fixture_digest(root),
        cases=[case_id for case_id, _, _ in CASES],
        command=[
            "python3", "-IB", "scripts/g0_spec_evidence.py",
            "--tree", tree, "--run", run,
        ],
        judge=judge,
        require_source_receipt=False,
        local_static=True,
    )


class G0SpecEvidenceTests(unittest.TestCase):
    """Self-contained controls for fos-z8knu (valid, omitted, foreign, zero cases, Notes control)."""

    def _run_live(self, tree: str, run_id: str) -> tuple[int, str, dict]:
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--tree", tree, "--run", run_id],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        manifest = dict(
            run=run_id,
            tree=tree,
            subjects={
                OBLIGATION: dict(
                    embedding=EMBEDDING,
                    target=TARGET,
                    fixture=fixture_digest(ROOT),
                    cases=[c for c, _, _ in CASES],
                )
            },
        )
        return proc.returncode, proc.stdout, manifest

    def test_live_tree_passes_and_judges_valid(self):
        run_id = "00000000-0000-0000-0000-000000002801"
        tree = "a" * 40
        rc, log, manifest = self._run_live(tree, run_id)
        self.assertEqual(rc, 0, log)
        self.assertEqual(judge(log, rc, manifest, manifest["subjects"][OBLIGATION]), "passed")

    def test_omitted_case_foreign_receipt_zero_cases_and_leaked_canary(self):
        run_id = "00000000-0000-0000-0000-000000002802"
        tree = "b" * 40
        rc, log, manifest = self._run_live(tree, run_id)
        self.assertEqual(rc, 0)
        lane_row = manifest["subjects"][OBLIGATION]
        lines = log.splitlines()

        # 1. Zero executed cases -> did not run.
        self.assertEqual(judge("", 0, manifest, lane_row), "did not run")

        # 2. Omitted case (drop step 13, keep summary claiming 13) -> failed.
        omitted_with_forged_summary = "\n".join(lines[:-2] + [lines[-1]])
        self.assertEqual(judge(omitted_with_forged_summary, 0, manifest, lane_row), "failed")

        # 3. Omitted case without summary (cleanly incomplete) -> did not run.
        incomplete_no_summary = "\n".join(lines[:-2])
        self.assertEqual(judge(incomplete_no_summary, 0, manifest, lane_row), "did not run")

        # 4. Foreign receipt (different run / different tree / wrong fixture) -> failed.
        for field, bad_val in (("run", "00000000-0000-0000-0000-00000000ffff"), ("tree", "c" * 40)):
            other = dict(manifest, **{field: bad_val})
            self.assertEqual(judge(log, 0, other, lane_row), "failed")

        bad_fixture_manifest = dict(
            manifest,
            subjects={OBLIGATION: dict(lane_row, fixture="0" * 64)},
        )
        self.assertEqual(
            judge(log, 0, bad_fixture_manifest, bad_fixture_manifest["subjects"][OBLIGATION]),
            "failed",
        )

        # 5. Leaked canary -> failed.
        canary = hashlib.sha256(run_id.encode("utf-8")).hexdigest()
        self.assertEqual(judge(log + "\n" + canary, 0, manifest, lane_row), "failed")

        # 6. Float-spoofed summary count (13.0 == 13) and NaN JSON constant -> failed.
        summary_line = lines[-1]
        float_summary_log = "\n".join(lines[:-1] + [summary_line.replace(f'"passed": {len(CASES)}', f'"passed": {len(CASES)}.0')])
        self.assertEqual(judge(float_summary_log, 0, manifest, lane_row), "failed")
        nan_log = "\n".join(lines[:-1] + [summary_line.replace('"duplicates": []', '"duplicates": NaN')])
        self.assertEqual(judge(nan_log, 0, manifest, lane_row), "failed")

        # 7. Canary leak paired with observed_rc=2 must record failure (exit 1), never unrun (exit 2).
        import contextlib
        import io
        from unittest import mock

        orig_run_case = run_case

        def _leaky_step1(r, sc, cid, erc, ediag, fb):
            if cid == CASES[0][0]:
                return 2, f"leaked={canary}", None
            return orig_run_case(r, sc, cid, erc, ediag, fb)

        buf = io.StringIO()
        with mock.patch(f"{__name__}.run_case", side_effect=_leaky_step1), contextlib.redirect_stdout(buf):
            leak_rc = run_cli(ROOT, tree, run_id)
        self.assertEqual(leak_rc, 1)
        leak_summary = _decode_unique(
            next(ln for ln in buf.getvalue().splitlines() if ln.startswith(SUMMARY_PREFIX))[len(SUMMARY_PREFIX):]
        )
        self.assertIn(CASES[0][0], leak_summary["failed"])
        self.assertNotIn(CASES[0][0], leak_summary["unrun"])

        # 8. Bool rc (False == 0, True == 1) and JSON-escaped canary MUST fail closed!
        self.assertEqual(judge(log, False, manifest, lane_row), "failed")
        self.assertEqual(judge(log, True, manifest, lane_row), "failed")
        esc_canary = "\\u%04x" % ord(canary[0]) + canary[1:]
        esc_row = lines[0].replace(CASES[0][2], esc_canary)
        self.assertEqual(judge("\n".join([esc_row] + lines[1:]), 0, manifest, lane_row), "failed")

        # 9. Zero-row summary claiming empty unrun list is forged -> failed.
        zero_forged = SUMMARY_PREFIX + json.dumps(
            dict(
                run=run_id,
                attempt="fos-g0-specs-1234567890ab",
                tree=tree,
                embedding=EMBEDDING,
                target=TARGET,
                fixture=lane_row["fixture"],
                expected=len(CASES),
                passed=0,
                failed=[],
                unrun=[],
                duplicates=[],
                foreign=[],
                replay_cmd=REPLAY_CMD,
                spec_bundle_sha256="a" * 64,
            )
        )
        self.assertEqual(judge(zero_forged, 2, manifest, lane_row), "failed")

        # 10. Non-row JSON-escaped canary leak (\uXXXX), Unicode U+2028 row injection, deep JSON
        #     nesting, and malformed manifest identity must ALL fail closed!
        non_row_leak = f'debug={{"leak":"{esc_canary}"}}\n' + log
        self.assertEqual(judge(non_row_leak, 0, manifest, lane_row), "failed")
        u2028_injected = "noise\u2028" + lines[0] + "\n" + "\n".join(lines[1:])
        self.assertEqual(judge(u2028_injected, 0, manifest, lane_row), "failed")
        with self.assertRaises(ValueError):
            _decode_unique('{"a":' * 200 + '1' + '}' * 200)
        self.assertEqual(judge(log, 0, dict(manifest, run=""), lane_row), "failed")
        self.assertIsNone(os.environ.get("FOS_G0_SPECS_CANARY"))

    def test_notes_control_missing_failures_names_exact_incomplete_contract(self):
        with tempfile.TemporaryDirectory(prefix="fos-z8knu-notes-") as tmp:
            box = Path(tmp) / "box"
            _copy_spec_sandbox(ROOT, box)
            for fname in ("nerve.md", "graft.md", "security.md", "locking.md"):
                sub = Path(tmp) / f"case-{fname}"
                _copy_spec_sandbox(ROOT, sub)
                p = sub / "docs/spec" / fname
                p.write_text(strip_failures_section(p.read_text("utf-8")), "utf-8")
                # Every required file is still present on disk.
                for req in G0_SPECS:
                    self.assertTrue((sub / "docs/spec" / req).is_file())
                defects = check_single_spec(sub, fname)
                self.assertTrue(
                    any(f"docs/spec/{fname}: missing Failures" in d for d in defects),
                    f"expected named incomplete contract for {fname}, got {defects}",
                )
            # Corrupt UTF-8 in security.md or locking.md returns a defect instead of UnicodeDecodeError.
            bad_utf8 = Path(tmp) / "case-bad-utf8"
            _copy_spec_sandbox(ROOT, bad_utf8)
            (bad_utf8 / "docs/spec/security.md").write_bytes(b"\xff\xfe\x00")
            (bad_utf8 / "docs/spec/locking.md").write_bytes(b"\xff\xfe\x00")
            self.assertTrue(any("UTF-8" in d for d in check_sec01_matrix(bad_utf8)))
            self.assertTrue(any("UTF-8" in d for d in check_frm18_sync(bad_utf8)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GOV.04 G0 specifications verifier (fos-z8knu).")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--tree", default="local")
    parser.add_argument("--run", default=None)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(G0SpecEvidenceTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    run_id = args.run or str(uuid.uuid4())
    return run_cli(args.root, args.tree, run_id)


if __name__ == "__main__":
    sys.exit(main())
