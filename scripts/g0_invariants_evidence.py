#!/usr/bin/env python3
"""Independent G0 verifier and evidence contract for Appendix C G0 checkers (fos-ov2g6).

Qualifies the `Appendix C G0 checkers` obligation (`registries/invariants.toml`) across:
  - Exact 1-to-1 reconciliation between Appendix C in `COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`
    and `registries/invariants.toml` for all eight G0 invariants (`FOS-INV-01`..`07`, `09`).
  - Live Rust source verification of every declared `checker` symbol (comment/string-stripped)
    so no phantom checker path can pass.
  - Live Rust test-symbol verification binding every G0 invariant to non-zero real check
    definitions (`executed_checks >= 1`).
  - Proof-lane manifest verification (`registries/proof_manifest.toml` + `models/M1_regions.tla`
    + `models/M2_handles.tla`) ensuring every due G0 model names an owner, live model file,
    and registered G0 invariants.
  - Exact `fos-ov2g6` Notes negative control: leave a registered G0 invariant with zero
    executed checks -> name that invariant (`FOS-INV-05`) and withhold the gate verdict
    (`did-not-run` / `withheld`); plus missing Rust checker symbol, missing registered
    invariant, illegal embedding promotion, and missing proof-manifest owner controls.

Usage:
    python3 -IB scripts/g0_invariants_evidence.py --tree <tree> --run <run>
    python3 -IB scripts/g0_invariants_evidence.py --self-test
"""
from __future__ import annotations

import argparse
import ast
import hashlib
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

import test_spec_template as spec_tpl  # noqa: E402


OBLIGATION = "Appendix C G0 checkers"
CHECKER = "g0-invariants"
EMBEDDING = "Static"
TARGET = "registries/invariants.toml"
KIND = "invariants"
ROW_PREFIX = "row=g0-invariants "
SUMMARY_PREFIX = "row=g0-invariants-summary "
REPLAY_CMD = "python3 -IB scripts/g0_invariants_evidence.py --tree <tree> --run <run>"

# Independently frozen G0 Appendix C invariants:
# id -> (owner, embedding, checker_path, source_file, symbol_kind, symbol_name, [(test_file, fn_name), ...])
G0_INVARIANTS: dict[str, dict] = {
    "FOS-INV-01": dict(
        owner="GOV.02",
        embedding="Static",
        checker="registry_check::registries::check_registry_texts",
        source_file="crates/tools/registry-check/src/registries.rs",
        symbol_kind="fn",
        symbol_name="check_registry_texts",
        checks=(
            ("crates/tools/registry-check/tests/gov02_e2e.rs", "gov02_e2e_harness_passes_all_cases"),
        ),
    ),
    "FOS-INV-02": dict(
        owner="NUC.01",
        embedding="Simulated",
        checker="fos_lab::oracle::Fault::Authority",
        source_file="crates/lab/fos-lab/src/oracle.rs",
        symbol_kind="enum_variant",
        enum_name="Fault",
        symbol_name="Authority",
        checks=(
            ("crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs", "fos_lt0_attenuated_transferred_handle_and_obsolete_generation_controls"),
            ("crates/lab/fos-refine/tests/refine.rs", "nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04"),
        ),
    ),
    "FOS-INV-03": dict(
        owner="NUC.01",
        embedding="Simulated",
        checker="fos_lab::oracle::Fault::Rights",
        source_file="crates/lab/fos-lab/src/oracle.rs",
        symbol_kind="enum_variant",
        enum_name="Fault",
        symbol_name="Rights",
        checks=(
            ("crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs", "fos_lt0_attenuated_transferred_handle_and_obsolete_generation_controls"),
            ("crates/lab/fos-refine/tests/refine.rs", "nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04"),
        ),
    ),
    "FOS-INV-04": dict(
        owner="NUC.02",
        embedding="Simulated",
        checker="fos_lab::oracle::Fault::Quiescence",
        source_file="crates/lab/fos-lab/src/oracle.rs",
        symbol_kind="enum_variant",
        enum_name="Fault",
        symbol_name="Quiescence",
        checks=(
            ("crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs", "fos_ofj_quiescence_and_obligation_linearity_controls"),
            ("crates/lab/fos-refine/tests/refine.rs", "nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04"),
        ),
    ),
    "FOS-INV-05": dict(
        owner="NUC.02",
        embedding="Simulated",
        checker="fos_lab::oracle::Fault::Ownership",
        source_file="crates/lab/fos-lab/src/oracle.rs",
        symbol_kind="enum_variant",
        enum_name="Fault",
        symbol_name="Ownership",
        checks=(
            ("crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs", "fos_vfw_live_census_and_foreign_reference_survival"),
            ("crates/lab/fos-refine/tests/refine.rs", "nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04"),
        ),
    ),
    "FOS-INV-06": dict(
        owner="NUC.02",
        embedding="Simulated",
        checker="fos_lab::oracle::Fault::ObligationLeaked",
        source_file="crates/lab/fos-lab/src/oracle.rs",
        symbol_kind="enum_variant",
        enum_name="Fault",
        symbol_name="ObligationLeaked",
        checks=(
            ("crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs", "fos_ofj_quiescence_and_obligation_linearity_controls"),
            ("crates/lab/fos-refine/tests/refine.rs", "nuc01_nuc02_funded_guests_grace_and_leak_oracle_agree_with_reference_and_lab04"),
        ),
    ),
    "FOS-INV-07": dict(
        owner="NUC.02",
        embedding="Simulated",
        checker="fos_lab::oracle::Fault::Budget",
        source_file="crates/lab/fos-lab/src/oracle.rs",
        symbol_kind="enum_variant",
        enum_name="Fault",
        symbol_name="Budget",
        checks=(
            ("crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs", "fos_1iq_budget_terms_and_double_refund_detection"),
            ("crates/lab/fos-refine/tests/refine.rs", "nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04"),
        ),
    ),
    "FOS-INV-09": dict(
        owner="LAB.02",
        embedding="Simulated",
        checker="fos_lab::replay",
        source_file="crates/lab/fos-lab/src/lib.rs",
        symbol_kind="fn",
        symbol_name="replay",
        checks=(
            ("crates/lab/fos-lab/tests/replay.rs", "budget_deadlines_and_cleanup_replay_across_processes"),
            ("crates/lab/fos-lab/tests/replay.rs", "replay_rejects_reassigned_or_prematurely_refunded_scheduler_tickets"),
        ),
    ),
}

G0_MODELS: dict[str, dict] = {
    "M1": dict(
        task="NUC.02",
        owner="NUC.02",
        due_gate="G0",
        tool="TLA+",
        file="models/M1_regions.tla",
        invariants=("FOS-INV-04", "FOS-INV-06", "FOS-INV-07"),
    ),
    "M2": dict(
        task="NUC.01",
        owner="NUC.01",
        due_gate="G0",
        tool="TLA+",
        file="models/M2_handles.tla",
        invariants=("FOS-INV-02", "FOS-INV-03"),
    ),
}

FROZEN_INPUT_PATHS: tuple[str, ...] = (
    "scripts/g0_invariants_evidence.py",
    "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md",
    "registries/invariants.toml",
    "registries/proof_manifest.toml",
    "models/M1_regions.tla",
    "models/M2_handles.tla",
    "crates/tools/registry-check/src/registries.rs",
    "crates/lab/fos-lab/src/oracle.rs",
    "crates/lab/fos-lab/src/lib.rs",
    "scripts/test_gov02_e2e.py",
    *sorted({rel for meta in G0_INVARIANTS.values() for rel, _ in meta["checks"]}),
)

# Frozen case inventory: (case_id, expected_exit_code, expected_diagnostic)
CASES: tuple[tuple[str, int, str], ...] = (
    *(
        (
            f"inv-{inv_id}",
            0,
            f"invariant={inv_id} owner={meta['owner']} embedding={meta['embedding']} checker=present checks={len(meta['checks'])}",
        )
        for inv_id, meta in G0_INVARIANTS.items()
    ),
    ("proof-manifest-g0-models", 0, "models=M1,M2 owners=ok files=present"),
    ("neg-zero-executed-checks-withheld", 2, "withheld invariant=FOS-INV-05 reason=ZeroExecutedChecks"),
    ("neg-missing-rust-checker-symbol", 1, "invariant=FOS-INV-07 reason=MissingCheckerSymbol"),
    ("neg-missing-registered-invariant", 1, "invariant=FOS-INV-09 reason=MissingRegisteredInvariant"),
    ("neg-embedding-promotion-rejected", 1, "invariant=FOS-INV-02 reason=EmbeddingMismatch"),
    ("neg-proof-manifest-missing-owner", 1, "model=M1 reason=MissingModelOwner"),
    ("repeat-clean-g0-invariants", 0, "invariants=8/8 withheld=0 deterministic=true"),
)

LIVE_INVARIANT_CASES = frozenset(f"inv-{inv_id}" for inv_id in G0_INVARIANTS)

ROW_KEYS = frozenset({
    "attempt",
    "case",
    "diagnostic",
    "elapsed_ms",
    "embedding",
    "executed_checks",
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
    "verdict",
})

SUMMARY_KEYS = frozenset({
    "attempt",
    "duplicates",
    "embedding",
    "expected",
    "failed",
    "fixture",
    "foreign",
    "invariants_sha256",
    "passed",
    "replay_cmd",
    "run",
    "target",
    "tree",
    "unrun",
    "withheld_invariants",
})


def fixture_digest(root: Path = ROOT) -> str:
    """Compute a deterministic SHA-256 over all frozen Appendix C G0 invariant inputs."""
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


def invariants_digest(root: Path) -> str:
    """Compute deterministic SHA-256 of registries/invariants.toml + registries/proof_manifest.toml."""
    h = hashlib.sha256()
    root = Path(root).resolve()
    for rel in ("registries/invariants.toml", "registries/proof_manifest.toml"):
        path = root / rel
        if not spec_tpl.local_file(root, path):
            raise FileNotFoundError(f"missing local file: {rel}")
        h.update(rel.encode("utf-8") + b"\0")
        h.update(path.read_bytes() + b"\0")
    return h.hexdigest()


_RUST_TEST_ATTR_RE = re.compile(
    r"^#\[\s*(?:(?:core|std)::prelude::(?:v1|rust_2015|rust_2018|rust_2021|rust_2024)::)?test\s*\]$"
)
_RUST_IGNORE_ATTR_RE = re.compile(
    r"^#\[\s*(?:(?:core|std)::prelude::(?:v1|rust_2015|rust_2018|rust_2021|rust_2024)::)?ignore\b"
)
_RUST_CFG_IGNORE_RE = re.compile(r"^#\[\s*cfg_attr\s*\([^]]*\bignore\b")
_RUST_CFG_ATTR_CFG_RE = re.compile(r"^#\[\s*cfg_attr\s*\([^]]*,\s*cfg\s*\(", re.DOTALL)
_RUST_CFG_ATTR_RE = re.compile(r"^#\[\s*cfg\s*\((.*)\)\s*\]$", re.DOTALL)
_RUST_CFG_TEST_ONLY_RE = re.compile(r"^\s*(?:test|all\s*\(\s*test\s*\))\s*$")
_RUST_MACRO_RULES_OPEN_RE = re.compile(r"\bmacro_rules!\s*[A-Za-z_][A-Za-z0-9_]*\s*([(\[{])")
_RUST_MACRO_RULES_BEFORE_BRACE_RE = re.compile(r"\bmacro_rules!\s*[A-Za-z_][A-Za-z0-9_]*\s*$")


def _extract_preceding_attrs(cleaned_src: str, pos: int) -> list[str]:
    """Return outer `#[...]` attributes immediately preceding `pos`."""
    attrs: list[str] = []
    cur = pos
    while True:
        while cur > 0 and cleaned_src[cur - 1].isspace():
            cur -= 1
        if cur <= 0 or cleaned_src[cur - 1] != "]":
            break
        depth = 0
        end = cur
        i = cur - 1
        while i >= 0:
            ch = cleaned_src[i]
            if ch == "]":
                depth += 1
            elif ch == "[":
                depth -= 1
                if depth == 0:
                    break
            i -= 1
        if depth != 0 or i <= 0 or cleaned_src[i - 1] != "#":
            break
        attrs.append(cleaned_src[i - 1 : end])
        cur = i - 1
    return attrs


def _attr_disables_item(attr: str, *, allow_cfg_test: bool) -> bool:
    if _RUST_CFG_ATTR_CFG_RE.match(attr):
        return True
    m = _RUST_CFG_ATTR_RE.match(attr)
    if not m:
        return False
    if allow_cfg_test and _RUST_CFG_TEST_ONLY_RE.match(m.group(1)):
        return False
    return True


def _python_has_live_symbol(source: str, sym: str) -> bool:
    """Return True iff `sym` appears in active Python code (never comments or standalone docstrings)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    docstring_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                docstring_nodes.add(id(node.body[0].value))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == sym:
            return True
        if isinstance(node, ast.Name) and node.id == sym:
            return True
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstring_nodes
            and sym in node.value
        ):
            return True
    return False


def _brace_depths(cleaned_src: str) -> list[int]:
    """Return brace depth immediately BEFORE each character in `cleaned_src`."""
    depths: list[int] = [0] * len(cleaned_src)
    depth = 0
    for i, ch in enumerate(cleaned_src):
        depths[i] = depth
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
    return depths


def _mask_inactive_blocks(cleaned_src: str, *, allow_cfg_test: bool) -> str:
    """Replace contents of `macro_rules!` (any delimiter) and disabled `#[cfg(...)]` brace blocks with spaces."""
    out = list(cleaned_src)
    n = len(cleaned_src)
    # Pass 1: mask all `macro_rules! name (...)`, `[...]`, and `{...}` bodies regardless of delimiter.
    closers = {"(": ")", "[": "]", "{": "}"}
    for m in _RUST_MACRO_RULES_OPEN_RE.finditer(cleaned_src):
        open_ch = m.group(1)
        close_ch = closers[open_ch]
        open_idx = m.end() - 1
        depth = 1
        j = open_idx + 1
        while j < n and depth > 0:
            ch = cleaned_src[j]
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
            if depth > 0 and out[j] != "\n":
                out[j] = " "
            j += 1

    # Pass 2: mask `{ ... }` bodies guarded by disabled `#[cfg(...)]` / `#[cfg_attr(..., cfg(...))]`
    # outer attributes, skipping any preceding inner attributes (`#![...]`) which lack trailing `;`.
    masked = "".join(out)
    i = 0
    while i < n:
        if masked[i] != "{":
            i += 1
            continue
        hdr_start = i
        while hdr_start > 0 and masked[hdr_start - 1] not in ";{}":
            hdr_start -= 1
        header = masked[hdr_start:i]
        is_macro = bool(_RUST_MACRO_RULES_BEFORE_BRACE_RE.search(header))
        item_start = hdr_start
        while item_start < i and masked[item_start].isspace():
            item_start += 1
        # Collect outer `#[...]` attributes while skipping leading inner `#![...]` attributes.
        header_attrs: list[str] = []
        p = item_start
        while p < i:
            if masked[p : p + 3] == "#![":
                d = 0
                q = p + 2
                while q < i:
                    if masked[q] == "[":
                        d += 1
                    elif masked[q] == "]":
                        d -= 1
                        if d == 0:
                            q += 1
                            break
                    q += 1
                if d != 0:
                    break
                p = q
                while p < i and masked[p].isspace():
                    p += 1
                continue
            if masked[p : p + 2] == "#[":
                d = 0
                q = p + 1
                while q < i:
                    if masked[q] == "[":
                        d += 1
                    elif masked[q] == "]":
                        d -= 1
                        if d == 0:
                            q += 1
                            break
                    q += 1
                if d != 0:
                    break
                header_attrs.append(masked[p:q])
                p = q
                while p < i and masked[p].isspace():
                    p += 1
                continue
            break
        is_disabled = is_macro or any(
            _attr_disables_item(a, allow_cfg_test=allow_cfg_test) for a in header_attrs
        )
        if not is_disabled:
            i += 1
            continue
        depth = 1
        j = i + 1
        while j < n and depth > 0:
            if masked[j] == "{":
                depth += 1
            elif masked[j] == "}":
                depth -= 1
            if depth > 0 and out[j] != "\n":
                out[j] = " "
            j += 1
        i = j
    return "".join(out)


def _enum_block(cleaned_src: str, enum_name: str) -> str | None:
    """Extract the brace-delimited body of top-level active `pub enum <enum_name>`."""
    active = _mask_inactive_blocks(cleaned_src, allow_cfg_test=False)
    depths = _brace_depths(active)
    for m in re.finditer(rf"\bpub\s+enum\s+{re.escape(enum_name)}\b[^{{]*\{{", active):
        if depths[m.start()] != 0:
            continue
        attrs = _extract_preceding_attrs(active, m.start())
        if any(_attr_disables_item(a, allow_cfg_test=False) for a in attrs):
            continue
        depth = 1
        i = m.end()
        n = len(active)
        while i < n and depth > 0:
            if active[i] == "{":
                depth += 1
            elif active[i] == "}":
                depth -= 1
                if depth == 0:
                    return active[m.end() : i]
            i += 1
    return None


def _enum_active_variants(body: str) -> set[str]:
    """Return active variant identifiers declared directly in `body`, ignoring discriminants and disabled cfg."""
    variants: set[str] = set()
    chunks: list[str] = []
    start = 0
    depth = 0
    for i, ch in enumerate(body):
        if ch in "{([":
            depth += 1
        elif ch in "})]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            chunks.append(body[start:i])
            start = i + 1
    chunks.append(body[start:])
    for chunk in chunks:
        s = chunk.strip()
        if not s:
            continue
        attrs: list[str] = []
        p = 0
        while p < len(s) and s[p : p + 2] == "#[":
            d = 0
            q = p + 1
            while q < len(s):
                if s[q] == "[":
                    d += 1
                elif s[q] == "]":
                    d -= 1
                    if d == 0:
                        q += 1
                        break
                q += 1
            if d != 0:
                break
            attrs.append(s[p:q])
            p = q
            while p < len(s) and s[p].isspace():
                p += 1
        if any(_attr_disables_item(a, allow_cfg_test=False) for a in attrs):
            continue
        rest = s[p:]
        m_id = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\b", rest)
        if m_id:
            variants.add(m_id.group(1))
    return variants


def checker_symbol_exists(root: Path, meta: dict) -> bool:
    """Verify the declared Rust checker symbol exists as an active top-level item in the source file."""
    path = Path(root).resolve() / meta["source_file"]
    if not spec_tpl.local_file(Path(root).resolve(), path):
        return False
    cleaned = spec_tpl.strip_rust_comments_and_strings(path.read_text("utf-8"))
    if meta["symbol_kind"] == "fn":
        active = _mask_inactive_blocks(cleaned, allow_cfg_test=False)
        depths = _brace_depths(active)
        pat = rf"\bpub\s+(?:const\s+|async\s+|unsafe\s+)?fn\s+{re.escape(meta['symbol_name'])}\s*(?:<|\()"
        for m in re.finditer(pat, active):
            if depths[m.start()] != 0:
                continue
            attrs = _extract_preceding_attrs(active, m.start())
            if any(_attr_disables_item(a, allow_cfg_test=False) for a in attrs):
                continue
            return True
        return False
    if meta["symbol_kind"] == "enum_variant":
        body = _enum_block(cleaned, meta["enum_name"])
        if body is None:
            return False
        return meta["symbol_name"] in _enum_active_variants(body)
    return False


def _has_active_rust_test_attr(cleaned_src: str, fn_start: int) -> bool:
    """Verify immediately preceding outer attributes mark an active, unignored #[test]."""
    attrs = _extract_preceding_attrs(cleaned_src, fn_start)
    has_test = any(_RUST_TEST_ATTR_RE.match(a) for a in attrs)
    is_disabled = any(
        _RUST_IGNORE_ATTR_RE.match(a)
        or _RUST_CFG_IGNORE_RE.match(a)
        or _attr_disables_item(a, allow_cfg_test=True)
        for a in attrs
    )
    return has_test and not is_disabled


def count_live_checks(root: Path, checks: tuple[tuple[str, str], ...]) -> int:
    """Count how many active, unignored #[test] Rust functions exist in the candidate tree."""
    root = Path(root).resolve()
    count = 0
    cache: dict[str, str] = {}
    for rel_file, fn_name in checks:
        path = root / rel_file
        if not spec_tpl.local_file(root, path):
            continue
        if rel_file not in cache:
            stripped = spec_tpl.strip_rust_comments_and_strings(path.read_text("utf-8"))
            cache[rel_file] = _mask_inactive_blocks(stripped, allow_cfg_test=True)
        cleaned = cache[rel_file]
        pat = rf"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{re.escape(fn_name)}\s*\("
        if any(_has_active_rust_test_attr(cleaned, m.start()) for m in re.finditer(pat, cleaned)):
            count += 1
    return count


def evaluate_invariants(
    root: Path,
    *,
    executed_override: dict[str, int] | None = None,
) -> dict:
    """Evaluate all Appendix C G0 invariants in `root`.

    Returns:
      {
        "verdict": "passed" | "failed" | "withheld",
        "exit": 0 | 1 | 2,
        "defects": [...],
        "withheld_invariants": [...],
        "rows": {inv_id: {"status": ..., "executed_checks": int, "diagnostic": str, "reason": str | None}},
      }
    """
    root = Path(root).resolve()
    defects: list[str] = []
    withheld: list[str] = []
    rows_out: dict[str, dict] = {}

    plan_path = root / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md"
    inv_path = root / "registries/invariants.toml"
    if not spec_tpl.local_file(root, plan_path):
        return dict(verdict="failed", exit=1, defects=["missing COMPREHENSIVE_PLAN_FOR_FRANKENOS.md"],
                    withheld_invariants=[], rows={})
    if not spec_tpl.local_file(root, inv_path):
        return dict(verdict="failed", exit=1, defects=["missing registries/invariants.toml"],
                    withheld_invariants=[], rows={})

    appendix_rows, app_defects = spec_tpl.registry(plan_path.read_text("utf-8"))
    defects.extend(app_defects)
    appendix_g0 = {ident for ident, (_, gate) in appendix_rows.items() if gate == "G0"}
    if appendix_g0 != set(G0_INVARIANTS):
        defects.append(
            f"Appendix C G0 set mismatch: expected {sorted(G0_INVARIANTS)}, observed {sorted(appendix_g0)}"
        )

    try:
        reg_data = tomllib.loads(inv_path.read_text("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeError, OSError):
        return dict(verdict="failed", exit=1, defects=["malformed registries/invariants.toml"],
                    withheld_invariants=[], rows={})
    if type(reg_data.get("schema")) is not int or reg_data.get("schema") != 1 or not isinstance(reg_data.get("invariants"), list):
        return dict(verdict="failed", exit=1, defects=["malformed registries/invariants.toml"],
                    withheld_invariants=[], rows={})

    reg_by_id: dict[str, dict] = {}
    for entry in reg_data["invariants"]:
        if not isinstance(entry, dict):
            defects.append("invariant=<non-dict> reason=MalformedEntry")
            continue
        ident = entry.get("id")
        if not isinstance(ident, str) or not ident:
            defects.append(f"invariant={ident!r} reason=MalformedId")
        elif ident in reg_by_id:
            defects.append(f"invariant={ident} reason=DuplicateId")
        else:
            reg_by_id[ident] = entry

    extra = sorted(
        iid for iid, entry in reg_by_id.items()
        if entry.get("required_from") == "G0" and iid not in G0_INVARIANTS
    )
    if extra:
        defects.append(f"invariant={extra[0]} reason=UnexpectedInvariant")

    for inv_id, meta in G0_INVARIANTS.items():
        entry = reg_by_id.get(inv_id)
        if entry is None:
            reason = "MissingRegisteredInvariant"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=0, diagnostic=msg, reason=reason)
            continue

        if entry.get("required_from") != "G0":
            reason = "InvalidStage"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=0, diagnostic=msg, reason=reason)
            continue

        if entry.get("owner") != meta["owner"] or meta["owner"] not in appendix_rows.get(inv_id, (set(), None))[0]:
            reason = "WrongOwner"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=0, diagnostic=msg, reason=reason)
            continue

        if entry.get("embedding") != meta["embedding"]:
            reason = "EmbeddingMismatch"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=0, diagnostic=msg, reason=reason)
            continue

        if entry.get("checker") != meta["checker"]:
            reason = "WrongChecker"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=0, diagnostic=msg, reason=reason)
            continue

        if entry.get("checker_source") != meta["source_file"]:
            reason = "WrongCheckerSource"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=0, diagnostic=msg, reason=reason)
            continue

        if entry.get("seeded_violation_pass") is not False:
            reason = "SeededViolationPassed"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=0, diagnostic=msg, reason=reason)
            continue

        sv = entry.get("seeded_violation")
        sv_path, sv_sep, sv_sym = sv.partition("#") if isinstance(sv, str) else ("", "", "")
        sv_path = sv_path.strip()
        sv_sym = sv_sym.strip()
        if not sv_sep or not sv_path or not sv_sym:
            reason = "MissingSeededViolation"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=0, diagnostic=msg, reason=reason)
            continue

        if not checker_symbol_exists(root, meta):
            reason = "MissingCheckerSymbol"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=0, diagnostic=msg, reason=reason)
            continue

        if executed_override is not None and inv_id in executed_override:
            checks_count = executed_override[inv_id]
        else:
            checks_count = count_live_checks(root, meta["checks"])

        if checks_count <= 0:
            withheld.append(inv_id)
            msg = f"withheld invariant={inv_id} reason=ZeroExecutedChecks"
            rows_out[inv_id] = dict(status="withheld", executed_checks=0, diagnostic=msg, reason="ZeroExecutedChecks")
            continue

        if executed_override is None and checks_count < len(meta["checks"]):
            reason = "MissingBoundCheck"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=checks_count, diagnostic=msg, reason=reason)
            continue

        sv_file = root / sv_path
        sv_ok = False
        if spec_tpl.local_file(root, sv_file):
            if sv_path.endswith(".rs"):
                sv_ok = count_live_checks(root, ((sv_path, sv_sym),)) >= 1
            elif sv_path.endswith(".py"):
                sv_ok = _python_has_live_symbol(sv_file.read_text("utf-8"), sv_sym)
            else:
                sv_ok = sv_sym in sv_file.read_text("utf-8")
        if not sv_ok:
            reason = "MissingSeededViolation"
            msg = f"invariant={inv_id} reason={reason}"
            defects.append(msg)
            rows_out[inv_id] = dict(status="failed", executed_checks=checks_count, diagnostic=msg, reason=reason)
            continue

        rows_out[inv_id] = dict(
            status="passed",
            executed_checks=checks_count,
            diagnostic=(
                f"invariant={inv_id} owner={meta['owner']} embedding={meta['embedding']} "
                f"checker=present checks={checks_count}"
            ),
            reason=None,
        )

    if defects:
        return dict(verdict="failed", exit=1, defects=defects, withheld_invariants=withheld, rows=rows_out)
    if withheld:
        return dict(verdict="withheld", exit=2, defects=[], withheld_invariants=withheld, rows=rows_out)
    return dict(verdict="passed", exit=0, defects=[], withheld_invariants=[], rows=rows_out)


def evaluate_proof_manifest(root: Path) -> tuple[int, str, str | None]:
    """Verify registries/proof_manifest.toml models, owners, due_gate, files, and invariants."""
    root = Path(root).resolve()
    pm_path = root / "registries/proof_manifest.toml"
    inv_path = root / "registries/invariants.toml"
    if not spec_tpl.local_file(root, pm_path) or not spec_tpl.local_file(root, inv_path):
        return 1, "model=manifest reason=MissingFile", "missing proof_manifest.toml or invariants.toml"
    try:
        pm = tomllib.loads(pm_path.read_text("utf-8"))
        inv_raw = tomllib.loads(inv_path.read_text("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeError, OSError):
        return 1, "model=manifest reason=MalformedToml", "malformed proof_manifest.toml or invariants.toml"
    if (
        type(pm.get("schema")) is not int
        or pm.get("schema") != 1
        or not isinstance(pm.get("models"), list)
        or type(inv_raw.get("schema")) is not int
        or inv_raw.get("schema") != 1
        or not isinstance(inv_raw.get("invariants"), list)
    ):
        return 1, "model=manifest reason=MalformedManifest", "malformed proof_manifest.toml or invariants.toml schema"
    inv_ids = {
        row["id"]
        for row in inv_raw["invariants"]
        if isinstance(row, dict) and isinstance(row.get("id"), str)
    }
    seen_ids: set[str] = set()
    models: dict[str, dict] = {}
    for m in pm["models"]:
        if not isinstance(m, dict) or not isinstance(m.get("id"), str) or not m["id"]:
            return 1, "model=manifest reason=MalformedModelEntry", "malformed model entry in proof_manifest.toml"
        mid = m["id"]
        if mid in seen_ids:
            return 1, f"model={mid} reason=DuplicateModel", f"duplicate model {mid} in proof_manifest.toml"
        seen_ids.add(mid)
        if m.get("due_gate") != "G0":
            continue
        if mid not in G0_MODELS:
            return 1, f"model={mid} reason=UnexpectedModel", f"unexpected model {mid} in proof_manifest.toml"
        models[mid] = m
    for mid, want in G0_MODELS.items():
        row = models.get(mid)
        if row is None:
            return 1, f"model={mid} reason=MissingModel", f"missing model {mid}"
        if not row.get("owner") or row.get("owner") != want["owner"]:
            return 1, f"model={mid} reason=MissingModelOwner", f"model {mid} missing or wrong owner"
        if row.get("task") != want["task"] or row.get("due_gate") != want["due_gate"]:
            return 1, f"model={mid} reason=WrongModelScope", f"model {mid} task/due_gate mismatch"
        if row.get("tool") != want["tool"]:
            return 1, f"model={mid} reason=WrongModelTool", f"model {mid} tool mismatch"
        if row.get("receipt_gate") != want["due_gate"]:
            return 1, f"model={mid} reason=WrongModelScope", f"model {mid} receipt_gate mismatch"
        if row.get("receipt_status") not in ("pending", "passed"):
            return 1, f"model={mid} reason=InvalidReceiptStatus", f"model {mid} invalid receipt_status"
        if not spec_tpl.local_file(root, root / want["file"]):
            return 1, f"model={mid} reason=MissingModelFile", f"missing {want['file']}"
        raw_invs = row.get("invariants")
        if not isinstance(raw_invs, list):
            return 1, f"model={mid} reason=MissingInvariantRef", f"model {mid} invariants not a list"
        ref_invs = tuple(raw_invs)
        if ref_invs != want["invariants"] or any(inv not in inv_ids for inv in ref_invs):
            return 1, f"model={mid} reason=MissingInvariantRef", f"model {mid} invariants mismatch"
    return 0, "models=M1,M2 owners=ok files=present", None


def _copy_invariants_sandbox(src_root: Path, dst_root: Path) -> None:
    """Create a lightweight isolated sandbox for Appendix C invariant negative controls."""
    dst_root.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_root / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md", dst_root / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md")
    shutil.copytree(src_root / "registries", dst_root / "registries", symlinks=True)
    shutil.copytree(src_root / "models", dst_root / "models", symlinks=True)
    needed_files = {
        "crates/tools/registry-check/src/registries.rs",
        "crates/lab/fos-lab/src/oracle.rs",
        "crates/lab/fos-lab/src/lib.rs",
        "scripts/test_gov02_e2e.py",
    }
    for meta in G0_INVARIANTS.values():
        for test_file, _ in meta["checks"]:
            needed_files.add(test_file)
    for rel in sorted(needed_files):
        src_file = src_root / rel
        if src_file.is_file():
            dst_file = dst_root / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)


def run_case(
    root: Path,
    scratch: Path,
    live_eval: dict,
    case_id: str,
    expected_rc: int,
    expected_diag: str,
    first_inv_hash: list[str],
) -> tuple[int, str, str, int, str | None]:
    """Return (observed_rc, diagnostic, verdict_tag, executed_checks, divergence)."""
    if case_id in LIVE_INVARIANT_CASES:
        inv_id = case_id.removeprefix("inv-")
        row = live_eval["rows"].get(inv_id)
        if row is None:
            return 1, f"invariant={inv_id} reason=Unchecked", "failed", 0, f"{inv_id} not evaluated"
        checks = int(row["executed_checks"])
        if row["status"] == "failed":
            return 1, row["diagnostic"], "failed", checks, row["diagnostic"]
        if row["status"] == "withheld" or checks == 0:
            return 2, row["diagnostic"], "withheld", 0, f"{inv_id} has zero executed checks"
        if row["status"] != "passed":
            return 1, row["diagnostic"], "failed", checks, row["diagnostic"]
        return 0, row["diagnostic"], "passed", checks, None

    if case_id == "proof-manifest-g0-models":
        rc, diag, div = evaluate_proof_manifest(root)
        return rc, diag, ("passed" if rc == 0 else "failed"), len(G0_MODELS), div

    if case_id == "neg-zero-executed-checks-withheld":
        # Exact fos-ov2g6 Notes control: leave FOS-INV-05 registered with zero executed checks
        # while pinning non-FOS-INV-05 counts so unrelated live withheld invariants don't flip
        # this control into a false failure.
        override = {iid: len(meta["checks"]) for iid, meta in G0_INVARIANTS.items() if iid != "FOS-INV-05"}
        override["FOS-INV-05"] = 0
        res = evaluate_invariants(root, executed_override=override)
        if res["verdict"] == "withheld" and res["exit"] == 2 and res["withheld_invariants"] == ["FOS-INV-05"]:
            return 2, expected_diag, "withheld", 1, None
        return 0, f"missed_zero_checks verdict={res['verdict']}", "failed", 0, f"expected withheld FOS-INV-05, got {res}"

    if case_id == "neg-missing-rust-checker-symbol":
        box = scratch / case_id
        _copy_invariants_sandbox(root, box)
        oracle_rs = box / "crates/lab/fos-lab/src/oracle.rs"
        orig = oracle_rs.read_text("utf-8")
        mutated = re.sub(r"(?m)^\s*Budget,\s*\n", "", orig, count=1)
        if mutated == orig:
            return 0, "failed_to_seed_missing_symbol", "failed", 0, "could not drop Budget variant"
        oracle_rs.write_text(mutated, "utf-8")
        res = evaluate_invariants(box)
        row = res["rows"].get("FOS-INV-07", {})
        if res["exit"] == 1 and row.get("reason") == "MissingCheckerSymbol":
            return 1, expected_diag, "failed", 1, None
        return 0, f"missed_missing_symbol={row}", "failed", 0, f"expected MissingCheckerSymbol, got {res}"

    if case_id == "neg-missing-registered-invariant":
        box = scratch / case_id
        _copy_invariants_sandbox(root, box)
        inv_toml = box / "registries/invariants.toml"
        orig = inv_toml.read_text("utf-8")
        marker = '[[invariants]]\nid = "FOS-INV-09"'
        idx = orig.find(marker)
        if idx < 0:
            return 0, "failed_to_seed_missing_inv", "failed", 0, "FOS-INV-09 block not found"
        next_idx = orig.find("\n[[invariants]]", idx + len(marker))
        mutated = orig[:idx] + (orig[next_idx + 1:] if next_idx != -1 else "")
        inv_toml.write_text(mutated, "utf-8")
        res = evaluate_invariants(box)
        row = res["rows"].get("FOS-INV-09", {})
        if res["exit"] == 1 and row.get("reason") == "MissingRegisteredInvariant":
            return 1, expected_diag, "failed", 1, None
        return 0, f"missed_missing_inv={row}", "failed", 0, f"expected MissingRegisteredInvariant, got {res}"

    if case_id == "neg-embedding-promotion-rejected":
        box = scratch / case_id
        _copy_invariants_sandbox(root, box)
        inv_toml = box / "registries/invariants.toml"
        orig = inv_toml.read_text("utf-8")
        target_block = 'id = "FOS-INV-02"'
        idx = orig.find(target_block)
        if idx < 0:
            return 0, "failed_to_seed_promotion", "failed", 0, "FOS-INV-02 not found"
        mutated = orig[:idx] + orig[idx:].replace('embedding = "Simulated"', 'embedding = "Native"', 1)
        inv_toml.write_text(mutated, "utf-8")
        res = evaluate_invariants(box)
        row = res["rows"].get("FOS-INV-02", {})
        if res["exit"] == 1 and row.get("reason") == "EmbeddingMismatch":
            return 1, expected_diag, "failed", 1, None
        return 0, f"missed_embedding_promotion={row}", "failed", 0, f"expected EmbeddingMismatch, got {res}"

    if case_id == "neg-proof-manifest-missing-owner":
        box = scratch / case_id
        _copy_invariants_sandbox(root, box)
        pm = box / "registries/proof_manifest.toml"
        orig = pm.read_text("utf-8")
        mutated = re.sub(r'(?m)^owner\s*=\s*"NUC\.02"\s*\n', "", orig, count=1)
        if mutated == orig:
            return 0, "failed_to_seed_missing_owner", "failed", 0, "M1 owner line not found"
        pm.write_text(mutated, "utf-8")
        rc, diag, _ = evaluate_proof_manifest(box)
        if rc == 1 and diag == expected_diag:
            return 1, expected_diag, "failed", 1, None
        return 0, f"missed_missing_owner={diag}", "failed", 0, f"expected {expected_diag}, got {diag}"

    if case_id == "repeat-clean-g0-invariants":
        second_eval = evaluate_invariants(root)
        if second_eval["verdict"] != "passed":
            return second_eval["exit"], f"repeat_failed={second_eval['verdict']}", second_eval["verdict"], 0, str(second_eval["defects"] or second_eval["withheld_invariants"])
        try:
            second_hash = invariants_digest(root)
        except OSError as exc:
            return 1, "invariants_hash_unreadable", "failed", 0, str(exc)
        if first_inv_hash and second_hash != first_inv_hash[0]:
            return 1, "invariants_hash_drifted", "failed", 0, f"expected {first_inv_hash[0]}, observed {second_hash}"
        return 0, expected_diag, "passed", len(G0_INVARIANTS), None

    return 2, f"unknown_case={case_id}", "withheld", 0, f"unknown case {case_id}"


def _decode_unique(text: str) -> dict:
    def _unique(pairs):
        if len(pairs) != len(dict(pairs)):
            raise ValueError("duplicate JSON key")
        return dict(pairs)

    def _reject_constant(token: str):
        raise ValueError(f"non-finite JSON constant: {token!r}")

    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON: {exc}") from exc


def _contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def _expected_case_checks(case_id: str) -> int:
    if case_id in LIVE_INVARIANT_CASES:
        return len(G0_INVARIANTS[case_id.removeprefix("inv-")]["checks"])
    if case_id == "proof-manifest-g0-models":
        return len(G0_MODELS)
    if case_id == "repeat-clean-g0-invariants":
        return len(G0_INVARIANTS)
    return 1


CASE_IDS = frozenset(case_id for case_id, _, _ in CASES)


def complete(log: str, manifest: dict, decode=_decode_unique, interrupted: bool = False) -> str:
    """Independently verify captured `row=g0-invariants` evidence.

    Returns:
      - "passed" iff every frozen case executed in order with non-zero live executed_checks,
        zero withheld invariants, exact diagnostics, and matching summary.
      - "did not run" for honest incomplete/zero runs OR when any registered live G0 invariant
        has `executed_checks == 0` or `verdict == "withheld"` (exact fos-ov2g6 Notes control).
      - Raises ValueError on any contradiction, foreign receipt, forged summary, or leaked canary.
    """
    run = manifest["run"]
    tree = manifest["tree"]
    lane_row = manifest["subjects"][OBLIGATION]
    expected_fixture = lane_row["fixture"]
    canary = hashlib.sha256(run.encode("utf-8")).hexdigest()
    if canary in log:
        raise ValueError("unredacted g0-invariants canary in log")

    lines = [line for line in log.splitlines() if line.startswith("row=g0-invariants")]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()

    summary = None
    if lines and lines[-1].startswith(SUMMARY_PREFIX):
        summary = decode(lines.pop()[len(SUMMARY_PREFIX):])
        if _contains_canary(summary, canary):
            raise ValueError("unredacted g0-invariants canary in summary")

    count = len(CASES)
    if not lines:
        if summary is not None:
            if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
                raise ValueError("malformed g0-invariants summary")
            inv_hash = summary.get("invariants_sha256")
            if (
                not isinstance(summary["attempt"], str)
                or not re.fullmatch(r"fos-g0-inv-[\w-]+", summary["attempt"])
                or summary["run"] != run
                or summary["tree"] != tree
                or summary["embedding"] != EMBEDDING
                or summary["target"] != TARGET
                or summary["fixture"] != expected_fixture
                or summary["replay_cmd"] != REPLAY_CMD
                or type(summary["passed"]) is not int
                or summary["passed"] != 0
                or type(summary["expected"]) is not int
                or summary["expected"] != count
                or summary["failed"] != []
                or summary["duplicates"] != []
                or summary["foreign"] != []
                or not isinstance(summary["unrun"], list)
                or any(not isinstance(x, str) or x not in CASE_IDS for x in summary["unrun"])
                or len(set(summary["unrun"])) != len(summary["unrun"])
                or not isinstance(summary["withheld_invariants"], list)
                or any(not isinstance(x, str) or x not in G0_INVARIANTS for x in summary["withheld_invariants"])
                or len(set(summary["withheld_invariants"])) != len(summary["withheld_invariants"])
                or not isinstance(inv_hash, str)
                or not re.fullmatch(r"[0-9a-f]{64}", inv_hash)
            ):
                raise ValueError("forged g0-invariants summary for zero rows")
        return "did not run"

    seen: set[int] = set()
    attempt: str | None = None
    prev_step = 0
    withheld_live: list[str] = []

    for line in lines:
        if not line.startswith(ROW_PREFIX):
            raise ValueError("unexpected g0-invariants row prefix")
        row = decode(line[len(ROW_PREFIX):])
        if _contains_canary(row, canary):
            raise ValueError("unredacted g0-invariants canary in row")
        if not isinstance(row, dict) or set(row.keys()) != ROW_KEYS:
            raise ValueError("malformed g0-invariants row keys")
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step != prev_step + 1:
            raise ValueError("duplicate, unknown, or out-of-order g0-invariants step")
        prev_step = step
        seen.add(step)
        case_id, expected_rc, expected_diag = CASES[step - 1]
        if attempt is None:
            attempt = row["attempt"]
        if (
            not isinstance(attempt, str)
            or not re.fullmatch(r"fos-g0-inv-[\w-]+", attempt)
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
            or type(row["executed_checks"]) is not int
            or row["executed_checks"] < 0
            or row["leaked_canary"] is not False
        ):
            raise ValueError(f"invalid g0-invariants observation at step {step}")

        # Exact fos-ov2g6 Notes enforcement: ANY live registered invariant with zero executed
        # checks or a withheld status MUST withhold the gate verdict (even if child exited 0),
        # while a genuine live failure (verdict="failed" / observed=1) stays a hard failure.
        if (
            case_id in LIVE_INVARIANT_CASES
            and (row["executed_checks"] == 0 or row["verdict"] == "withheld")
        ):
            inv_id = case_id.removeprefix("inv-")
            honest_withheld = (
                row["executed_checks"] == 0
                and type(row["expected"]) is int
                and row["expected"] == expected_rc
                and type(row["observed"]) is int
                and row["observed"] == 2
                and row["verdict"] == "withheld"
                and row["matched"] is False
                and row["diagnostic"] == f"withheld invariant={inv_id} reason=ZeroExecutedChecks"
                and isinstance(row["first_divergence"], str)
            )
            zero_check_claim = (
                row["executed_checks"] == 0
                and type(row["expected"]) is int
                and row["expected"] == expected_rc
                and type(row["observed"]) is int
                and row["observed"] == 0
                and row["verdict"] == "passed"
                and row["matched"] is True
                and row["diagnostic"] == expected_diag
                and row["first_divergence"] is None
            )
            if not (honest_withheld or zero_check_claim):
                raise ValueError(f"invalid withheld g0-invariants row at step {step}")
            withheld_live.append(inv_id)
            continue

        if (
            case_id == "repeat-clean-g0-invariants"
            and withheld_live
            and type(row["expected"]) is int
            and row["expected"] == expected_rc
            and type(row["observed"]) is int
            and row["observed"] == 2
            and row["verdict"] == "withheld"
            and row["executed_checks"] == 0
            and row["matched"] is False
            and row["diagnostic"] == "repeat_failed=withheld"
            and row["first_divergence"] == str(withheld_live)
        ):
            continue

        expected_verdict = {0: "passed", 1: "failed", 2: "withheld"}[expected_rc]
        expected_checks = _expected_case_checks(case_id)
        if (
            type(row["expected"]) is not int
            or row["expected"] != expected_rc
            or type(row["observed"]) is not int
            or row["observed"] != expected_rc
            or row["verdict"] != expected_verdict
            or row["diagnostic"] != expected_diag
            or row["matched"] is not True
            or row["first_divergence"] is not None
            or row["executed_checks"] != expected_checks
        ):
            raise ValueError(f"invalid g0-invariants result at step {step}")

    if summary is not None:
        if len(seen) != count:
            raise ValueError("forged g0-invariants summary with omitted rows")
        if not isinstance(summary, dict) or set(summary.keys()) != SUMMARY_KEYS:
            raise ValueError("malformed g0-invariants summary")
        inv_hash = summary.get("invariants_sha256")
        if not isinstance(inv_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", inv_hash):
            raise ValueError("invalid g0-invariants digest")
        if (
            summary["run"] != run
            or summary["attempt"] != attempt
            or summary["tree"] != tree
            or summary["embedding"] != EMBEDDING
            or summary["target"] != TARGET
            or summary["fixture"] != expected_fixture
            or summary["replay_cmd"] != REPLAY_CMD
            or type(summary["expected"]) is not int
            or summary["expected"] != count
            or type(summary["passed"]) is not int
            or not 0 <= summary["passed"] <= count
            or summary["failed"] != []
            or summary["duplicates"] != []
            or summary["foreign"] != []
            or not isinstance(summary["unrun"], list)
            or any(not isinstance(x, str) or x not in CASE_IDS for x in summary["unrun"])
            or len(set(summary["unrun"])) != len(summary["unrun"])
            or not isinstance(summary["withheld_invariants"], list)
            or any(not isinstance(x, str) or x not in G0_INVARIANTS for x in summary["withheld_invariants"])
            or len(set(summary["withheld_invariants"])) != len(summary["withheld_invariants"])
        ):
            raise ValueError("invalid g0-invariants summary")
        if inv_hash == "0" * 64:
            raise ValueError("zero sentinel invariants digest on summary")
        if withheld_live or summary["withheld_invariants"]:
            return "did not run"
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
            withheld_invariants=[],
            replay_cmd=REPLAY_CMD,
            invariants_sha256=inv_hash,
        )
        if summary != want_summary:
            raise ValueError("invalid g0-invariants summary")

    if withheld_live:
        return "did not run"

    if len(seen) == count and summary is not None:
        return "passed"
    return "did not run"


def judge(log: str, rc: int | None, expected: dict, lane_row: dict) -> str:
    """Three-state landing-gate verifier callable for `Appendix C G0 checkers`."""
    if lane_row.get("embedding") != EMBEDDING or lane_row.get("target") != TARGET:
        return "failed"
    if rc is not None and type(rc) is not int:
        return "failed"
    allow_incomplete = rc is None or rc in (2, 102, 103, 120, 124) or rc < 0
    truncated = rc is None or rc in (102, 103, 120, 124) or rc < 0
    if rc != 0 and not allow_incomplete:
        return "failed"
    try:
        status = complete(log, expected, _decode_unique, truncated)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return "failed"
    if status == "passed" and rc == 0:
        return "passed"
    return "did not run"


def run_cli(root: Path, tree: str, run_id: str) -> int:
    """Execute all frozen Appendix C G0 invariant cases and emit canonical `row=g0-invariants` lines."""
    root = Path(root).resolve()
    fixture = fixture_digest(root)
    attempt = f"fos-g0-inv-{uuid.uuid4().hex[:12]}"
    canary = hashlib.sha256(run_id.encode("utf-8")).hexdigest()
    os.environ["FOS_G0_INV_CANARY"] = canary

    first_hash: list[str] = []
    try:
        first_hash.append(invariants_digest(root))
    except OSError:
        first_hash = []

    live_eval = evaluate_invariants(root)
    passed = 0
    failed: list[str] = []
    unrun: list[str] = []
    withheld_live = list(live_eval.get("withheld_invariants", []))

    scratch_base = os.environ.get("BIG_SCRATCH") or None
    with tempfile.TemporaryDirectory(prefix="fos-g0-inv-", dir=scratch_base) as tmp:
        scratch = Path(tmp).resolve()
        for step, (case_id, expected_rc, expected_diag) in enumerate(CASES, 1):
            t0 = time.monotonic()
            observed_rc, diag, verdict_tag, executed_checks, div = run_case(
                root, scratch, live_eval, case_id, expected_rc, expected_diag, first_hash
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = canary in diag or (div is not None and canary in div)
            if leaked:
                diag = "REDACTED_CANARY"
                div = "canary leaked in diagnostic"
            matched = (
                observed_rc == expected_rc
                and diag == expected_diag
                and div is None
                and not leaked
            )
            if leaked:
                failed.append(case_id)
            elif case_id in LIVE_INVARIANT_CASES and verdict_tag == "failed":
                failed.append(case_id)
            elif case_id in LIVE_INVARIANT_CASES and (verdict_tag == "withheld" or executed_checks == 0):
                unrun.append(case_id)
            elif matched:
                passed += 1
            elif observed_rc == 2 and expected_rc != 2:
                unrun.append(case_id)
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
                verdict=verdict_tag,
                executed_checks=executed_checks,
                diagnostic=diag,
                matched=matched,
                first_divergence=div,
                leaked_canary=leaked,
                elapsed_ms=elapsed_ms,
                replay_cmd=REPLAY_CMD,
            )
            print(ROW_PREFIX + json.dumps(row, sort_keys=True), flush=True)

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
        withheld_invariants=withheld_live,
        replay_cmd=REPLAY_CMD,
        invariants_sha256=first_hash[0] if first_hash else ("0" * 64),
    )
    print(SUMMARY_PREFIX + json.dumps(summary, sort_keys=True), flush=True)
    if failed:
        return 1
    if withheld_live or unrun or passed != len(CASES):
        return 2
    return 0


def verifier_descriptor(tree: str, run: str, root: Path = ROOT) -> dict:
    """Return the landing_gate.py QUALIFIED_G0_VERIFIERS entry for `Appendix C G0 checkers`."""
    return dict(
        obligation=OBLIGATION,
        gate="G0",
        increment="GOV.02",
        target=TARGET,
        embedding=EMBEDDING,
        kind=KIND,
        min_cases=1,
        checker=CHECKER,
        fixture=fixture_digest(root),
        cases=[case_id for case_id, _, _ in CASES],
        command=[
            "python3", "-IB", "scripts/g0_invariants_evidence.py",
            "--tree", tree, "--run", run,
        ],
        judge=judge,
        require_source_receipt=False,
        local_static=True,
    )


class G0InvariantsEvidenceTests(unittest.TestCase):
    """Self-contained controls for fos-ov2g6 (valid, zero-check withhold, omitted, foreign, canary)."""

    def _run_live(self, tree: str, run_id: str) -> tuple[int, str, dict]:
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--tree", tree, "--run", run_id],
            cwd=ROOT,
            capture_output=True,
            text=True,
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
        run_id = "00000000-0000-0000-0000-000000002901"
        tree = "a" * 40
        rc, log, manifest = self._run_live(tree, run_id)
        self.assertEqual(rc, 0, log)
        self.assertEqual(judge(log, rc, manifest, manifest["subjects"][OBLIGATION]), "passed")

    def test_notes_control_zero_executed_checks_names_invariant_and_withholds_verdict(self):
        res = evaluate_invariants(ROOT, executed_override={"FOS-INV-05": 0})
        self.assertEqual(res["verdict"], "withheld")
        self.assertEqual(res["exit"], 2)
        self.assertEqual(res["withheld_invariants"], ["FOS-INV-05"])
        self.assertEqual(res["rows"]["FOS-INV-05"]["diagnostic"],
                         "withheld invariant=FOS-INV-05 reason=ZeroExecutedChecks")

        # Also prove judge() withholds the gate verdict if a live invariant row claims executed_checks=0
        # even when the child exited 0 and claimed matched=True!
        run_id = "00000000-0000-0000-0000-000000002902"
        tree = "b" * 40
        rc, log, manifest = self._run_live(tree, run_id)
        self.assertEqual(rc, 0)
        lane_row = manifest["subjects"][OBLIGATION]
        mutated_lines = []
        for line in log.splitlines():
            if line.startswith(ROW_PREFIX):
                row = json.loads(line[len(ROW_PREFIX):])
                if row["case"] == "inv-FOS-INV-05":
                    row["executed_checks"] = 0
                mutated_lines.append(ROW_PREFIX + json.dumps(row, sort_keys=True))
            else:
                mutated_lines.append(line)
        self.assertEqual(judge("\n".join(mutated_lines), 0, manifest, lane_row), "did not run")

    def test_omitted_case_foreign_receipt_zero_cases_and_leaked_canary(self):
        run_id = "00000000-0000-0000-0000-000000002903"
        tree = "c" * 40
        rc, log, manifest = self._run_live(tree, run_id)
        self.assertEqual(rc, 0)
        lane_row = manifest["subjects"][OBLIGATION]
        lines = log.splitlines()

        # 1. Zero executed cases -> did not run.
        self.assertEqual(judge("", 0, manifest, lane_row), "did not run")

        # 2. Omitted row with forged summary -> failed.
        self.assertEqual(judge("\n".join(lines[:-2] + [lines[-1]]), 0, manifest, lane_row), "failed")

        # 3. Cleanly truncated without summary -> did not run.
        self.assertEqual(judge("\n".join(lines[:-2]), 0, manifest, lane_row), "did not run")

        # 4. Foreign run / tree / fixture -> failed.
        for field, bad_val in (("run", "00000000-0000-0000-0000-00000000ffff"), ("tree", "d" * 40)):
            other = dict(manifest, **{field: bad_val})
            self.assertEqual(judge(log, 0, other, lane_row), "failed")

        bad_fixture = dict(manifest, subjects={OBLIGATION: dict(lane_row, fixture="0" * 64)})
        self.assertEqual(judge(log, 0, bad_fixture, bad_fixture["subjects"][OBLIGATION]), "failed")

        # 5. Leaked canary -> failed.
        canary = hashlib.sha256(run_id.encode("utf-8")).hexdigest()
        self.assertEqual(judge(log + "\n" + canary, 0, manifest, lane_row), "failed")

        # 6. Bool-as-int zero-row summary (passed: false) -> failed.
        zero_sum = json.loads(lines[-1][len(SUMMARY_PREFIX):])
        zero_sum["passed"] = False
        self.assertEqual(
            judge(SUMMARY_PREFIX + json.dumps(zero_sum, sort_keys=True) + "\n", 0, manifest, lane_row),
            "failed",
        )

        # 7. Hard failure on a live invariant with executed_checks=0 must stay "failed"
        # (never downgraded to "did not run" by run_case / run_cli / complete).
        failed_live_lines = []
        for line in lines:
            if line.startswith(ROW_PREFIX):
                row = json.loads(line[len(ROW_PREFIX):])
                if row["case"] == "inv-FOS-INV-09":
                    row["observed"] = 1
                    row["verdict"] = "failed"
                    row["executed_checks"] = 0
                    row["matched"] = False
                    row["diagnostic"] = "invariant=FOS-INV-09 reason=MissingRegisteredInvariant"
                    row["first_divergence"] = row["diagnostic"]
                failed_live_lines.append(ROW_PREFIX + json.dumps(row, sort_keys=True))
            else:
                failed_live_lines.append(line)
        self.assertEqual(judge("\n".join(failed_live_lines), 2, manifest, lane_row), "failed")

        # 8. Running the CLI against a live sandbox missing FOS-INV-09 or Fault::Budget
        # must record the broken live invariant in `failed` (not `unrun`) and exit 1.
        scratch_base = os.environ.get("BIG_SCRATCH") or None
        with tempfile.TemporaryDirectory(prefix="fos-g0-inv-test-", dir=scratch_base) as tmp:
            box = Path(tmp) / "broken"
            _copy_invariants_sandbox(ROOT, box)
            inv_toml = box / "registries/invariants.toml"
            orig = inv_toml.read_text("utf-8")
            inv_toml.write_text(orig[:orig.find('[[invariants]]\nid = "FOS-INV-09"')], "utf-8")
            proc = subprocess.run(
                [sys.executable, "-IB", str(Path(__file__).resolve()),
                 "--root", str(box), "--tree", tree, "--run", run_id],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout)
            box_rows = [
                json.loads(line[len(ROW_PREFIX):])
                for line in proc.stdout.splitlines()
                if line.startswith(ROW_PREFIX)
            ]
            inv09_row = next(r for r in box_rows if r["case"] == "inv-FOS-INV-09")
            self.assertEqual(inv09_row["observed"], 1)
            self.assertEqual(inv09_row["verdict"], "failed")
            box_summary = json.loads(
                next(line for line in proc.stdout.splitlines() if line.startswith(SUMMARY_PREFIX))[len(SUMMARY_PREFIX):]
            )
            self.assertIn("inv-FOS-INV-09", box_summary["failed"])
            self.assertNotIn("inv-FOS-INV-09", box_summary["unrun"])
            box_manifest = dict(
                run=run_id,
                tree=tree,
                subjects={
                    OBLIGATION: dict(
                        embedding=EMBEDDING,
                        target=TARGET,
                        fixture=fixture_digest(box),
                        cases=[c for c, _, _ in CASES],
                    )
                },
            )
            self.assertEqual(
                judge(proc.stdout, proc.returncode, box_manifest, box_manifest["subjects"][OBLIGATION]),
                "failed",
            )

        # 9. Forged/foreign/failed summary must stay "failed" even when a live row or summary
        # marks an invariant withheld (never downgraded to "did not run").
        withheld_rows = []
        for line in lines[:-1]:
            row = json.loads(line[len(ROW_PREFIX):])
            if row["case"] == "inv-FOS-INV-05":
                row["executed_checks"] = 0
            withheld_rows.append(ROW_PREFIX + json.dumps(row, sort_keys=True))
        base_sum = json.loads(lines[-1][len(SUMMARY_PREFIX):])
        for bad_sum in (
            dict(base_sum, run="00000000-0000-0000-0000-00000000ffff"),
            dict(base_sum, failed=["inv-FOS-INV-01"]),
            dict(base_sum, withheld_invariants=["FOS-INV-05"], run="00000000-0000-0000-0000-00000000ffff"),
            dict(base_sum, withheld_invariants=["FOS-INV-05"], failed=["inv-FOS-INV-01"]),
            dict(base_sum, withheld_invariants=True),
        ):
            bad_line = SUMMARY_PREFIX + json.dumps(bad_sum, sort_keys=True)
            self.assertEqual(judge("\n".join(withheld_rows + [bad_line]), 0, manifest, lane_row), "failed")
            self.assertEqual(judge("\n".join(lines[:-1] + [bad_line]), 0, manifest, lane_row), "failed")
        # Omitted row + summary alongside withheld live row must also fail closed.
        self.assertEqual(judge("\n".join(withheld_rows[:-1] + [lines[-1]]), 0, manifest, lane_row), "failed")
        # Honest clean-identity summary with withheld_invariants still withholds cleanly.
        honest_withheld = SUMMARY_PREFIX + json.dumps(
            dict(base_sum, withheld_invariants=["FOS-INV-05"]), sort_keys=True
        )
        self.assertEqual(judge("\n".join(lines[:-1] + [honest_withheld]), 0, manifest, lane_row), "did not run")

    def test_wave4_hardening_controls(self):
        # 1. Bool/float/str rc and JSON-escaped canary must fail closed (never treated as rc == 0).
        run_id = "00000000-0000-0000-0000-000000002904"
        tree = "e" * 40
        rc, log, manifest = self._run_live(tree, run_id)
        self.assertEqual(rc, 0, log)
        lane_row = manifest["subjects"][OBLIGATION]
        for bad_rc in (False, True, 0.0, "0"):
            self.assertEqual(judge(log, bad_rc, manifest, lane_row), "failed")  # type: ignore[arg-type]
        canary = hashlib.sha256(run_id.encode("utf-8")).hexdigest()
        esc_canary = canary[:32] + ("\\u%04x" % ord(canary[32])) + canary[33:]
        esc_lines = log.splitlines()
        first_row = json.loads(esc_lines[0][len(ROW_PREFIX):])
        esc_row = esc_lines[0].replace(first_row["attempt"], esc_canary, 1)
        self.assertNotIn(canary, esc_row)
        self.assertEqual(judge("\n".join([esc_row] + esc_lines[1:]), 0, manifest, lane_row), "failed")
        esc_sum = esc_lines[-1].replace(first_row["attempt"], esc_canary, 1)
        self.assertNotIn(canary, esc_sum)
        self.assertEqual(judge("\n".join(esc_lines[:-1] + [esc_sum]), 0, manifest, lane_row), "failed")

        # 2. Trailing corrupted row on orderly rc=2 must fail (never silently popped as truncated).
        self.assertEqual(judge(log + "\nrow=g0-invariants GARBAGE", 2, manifest, lane_row), "failed")

        # 3. Exact executed_checks mismatch and bogus withheld/unrun IDs or zero-hash summary fail closed.
        lines = log.splitlines()
        under_checked = []
        for line in lines:
            if line.startswith(ROW_PREFIX):
                row = json.loads(line[len(ROW_PREFIX):])
                if row["case"] == "inv-FOS-INV-02":
                    row["executed_checks"] = 1
                under_checked.append(ROW_PREFIX + json.dumps(row, sort_keys=True))
            else:
                under_checked.append(line)
        self.assertEqual(judge("\n".join(under_checked), 0, manifest, lane_row), "failed")

        base_sum = json.loads(lines[-1][len(SUMMARY_PREFIX):])
        for bad_sum in (
            dict(base_sum, withheld_invariants=["FOS-INV-99"]),
            dict(base_sum, unrun=["nonexistent-case"]),
            dict(base_sum, withheld_invariants=["FOS-INV-05"], invariants_sha256="0" * 64),
        ):
            bad_line = SUMMARY_PREFIX + json.dumps(bad_sum, sort_keys=True)
            self.assertEqual(judge("\n".join(lines[:-1] + [bad_line]), 0, manifest, lane_row), "failed")

        # 4. Sandbox controls: #[ignore], missing #[test], #[cfg(any())], tuple-nested enum type,
        #    seeded_violation_pass=true, wrong checker_source, and proof_manifest tool/status/dup checks.
        scratch_base = os.environ.get("BIG_SCRATCH") or None
        with tempfile.TemporaryDirectory(prefix="fos-g0-inv-w4-", dir=scratch_base) as tmp:
            # 4a. #[ignore] on a bound test drops live check count -> MissingBoundCheck.
            box_ign = Path(tmp) / "ign"
            _copy_invariants_sandbox(ROOT, box_ign)
            tfile = box_ign / "crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs"
            orig_t = tfile.read_text("utf-8")
            tfile.write_text(
                orig_t.replace(
                    "#[test]\nfn fos_vfw_live_census_and_foreign_reference_survival()",
                    "#[test]\n#[ignore]\nfn fos_vfw_live_census_and_foreign_reference_survival()",
                    1,
                ),
                "utf-8",
            )
            self.assertEqual(count_live_checks(box_ign, G0_INVARIANTS["FOS-INV-05"]["checks"]), 1)
            self.assertEqual(evaluate_invariants(box_ign)["rows"]["FOS-INV-05"]["reason"], "MissingBoundCheck")

            # 4b. Removing #[test] (plain helper fn) or adding #[cfg(any())] also drops check count.
            tfile.write_text(
                orig_t.replace(
                    "#[test]\nfn fos_vfw_live_census_and_foreign_reference_survival()",
                    "fn fos_vfw_live_census_and_foreign_reference_survival()",
                    1,
                ),
                "utf-8",
            )
            self.assertEqual(count_live_checks(box_ign, G0_INVARIANTS["FOS-INV-05"]["checks"]), 1)
            tfile.write_text(
                orig_t.replace(
                    "#[test]\nfn fos_vfw_live_census_and_foreign_reference_survival()",
                    "#[cfg(any())]\n#[test]\nfn fos_vfw_live_census_and_foreign_reference_survival()",
                    1,
                ),
                "utf-8",
            )
            self.assertEqual(count_live_checks(box_ign, G0_INVARIANTS["FOS-INV-05"]["checks"]), 1)

            # 4c. Tuple-nested enum type, discriminant expression, #[cfg(any())] variant,
            #     and nested impl/macro pub fn must NOT pass as active top-level checkers.
            box_enum = Path(tmp) / "enum"
            _copy_invariants_sandbox(ROOT, box_enum)
            oracle_rs = box_enum / "crates/lab/fos-lab/src/oracle.rs"
            orig_oracle = oracle_rs.read_text("utf-8")
            oracle_rs.write_text(
                re.sub(r"(?m)^(\s*)Budget,\s*$", r"\1Other(Budget),", orig_oracle, count=1),
                "utf-8",
            )
            self.assertFalse(checker_symbol_exists(box_enum, G0_INVARIANTS["FOS-INV-07"]))
            oracle_rs.write_text(
                re.sub(r"(?m)^(\s*)Budget,\s*$", r"\1Other = Budget,", orig_oracle, count=1),
                "utf-8",
            )
            self.assertFalse(checker_symbol_exists(box_enum, G0_INVARIANTS["FOS-INV-07"]))
            oracle_rs.write_text(
                re.sub(r"(?m)^(\s*)Budget,\s*$", r"\1#[cfg(any())] Budget,", orig_oracle, count=1),
                "utf-8",
            )
            self.assertFalse(checker_symbol_exists(box_enum, G0_INVARIANTS["FOS-INV-07"]))
            lab_lib = box_enum / "crates/lab/fos-lab/src/lib.rs"
            lab_lib.write_text("struct S; impl S { pub fn replay() {} }\n", "utf-8")
            self.assertFalse(checker_symbol_exists(box_enum, G0_INVARIANTS["FOS-INV-09"]))
            lab_lib.write_text("#[cfg(any())]\npub fn replay() {}\n", "utf-8")
            self.assertFalse(checker_symbol_exists(box_enum, G0_INVARIANTS["FOS-INV-09"]))
            # Inner `#![forbid(unsafe_code)]` before disabled `#[cfg(any())]` block, `macro_rules!`
            # with `(...)`/`[...]` delimiters, and `#[cfg_attr(..., cfg(...))]` must all be masked.
            oracle_rs.write_text(
                "#![forbid(unsafe_code)]\n#[cfg(any())]\npub enum Fault { Budget }\n",
                "utf-8",
            )
            self.assertFalse(checker_symbol_exists(box_enum, G0_INVARIANTS["FOS-INV-07"]))
            lab_lib.write_text("macro_rules! fake ( () => { pub fn replay() {} }; );\n", "utf-8")
            self.assertFalse(checker_symbol_exists(box_enum, G0_INVARIANTS["FOS-INV-09"]))
            lab_lib.write_text("#[cfg_attr(all(), cfg(any()))]\npub fn replay() {}\n", "utf-8")
            self.assertFalse(checker_symbol_exists(box_enum, G0_INVARIANTS["FOS-INV-09"]))
            tfile.write_text(
                "#![forbid(unsafe_code)]\n#[cfg(any())]\nmod dead {\n"
                "    #[test]\n    fn fos_vfw_live_census_and_foreign_reference_survival() {}\n}\n",
                "utf-8",
            )
            self.assertEqual(count_live_checks(box_ign, G0_INVARIANTS["FOS-INV-05"]["checks"]), 1)
            tfile.write_text(
                "macro_rules! fake [ () => { #[test] fn fos_vfw_live_census_and_foreign_reference_survival() {} }; ];\n",
                "utf-8",
            )
            self.assertEqual(count_live_checks(box_ign, G0_INVARIANTS["FOS-INV-05"]["checks"]), 1)
            # Comment-only or docstring-only Python seeded_violation must fail closed.
            box_py = Path(tmp) / "py_comment_sv"
            _copy_invariants_sandbox(ROOT, box_py)
            (box_py / "scripts/test_gov02_e2e.py").write_text(
                '"""fn3-missing-ledger-site"""\n# fn3-missing-ledger-site\nCASES = {}\n',
                "utf-8",
            )
            self.assertEqual(evaluate_invariants(box_py)["rows"]["FOS-INV-01"]["reason"], "MissingSeededViolation")

            # 4c2. Rust 2024 prelude #[core::prelude::rust_2024::ignore] & #[cfg(any())] mod block
            #      must drop live check counts.
            tfile.write_text(
                orig_t.replace(
                    "#[test]\nfn fos_vfw_live_census_and_foreign_reference_survival()",
                    "#[test]\n#[core::prelude::rust_2024::ignore]\nfn fos_vfw_live_census_and_foreign_reference_survival()",
                    1,
                ),
                "utf-8",
            )
            self.assertEqual(count_live_checks(box_ign, G0_INVARIANTS["FOS-INV-05"]["checks"]), 1)
            tfile.write_text(
                orig_t.replace(
                    "#[test]\nfn fos_vfw_live_census_and_foreign_reference_survival()",
                    "#[cfg(feature = \"never_enabled\")]\n#[test]\nfn fos_vfw_live_census_and_foreign_reference_survival()",
                    1,
                ),
                "utf-8",
            )
            self.assertEqual(count_live_checks(box_ign, G0_INVARIANTS["FOS-INV-05"]["checks"]), 1)

            # 4d. seeded_violation_pass = true, phantom seeded_violation, and wrong checker_source fail closed.
            box_inv = Path(tmp) / "inv"
            _copy_invariants_sandbox(ROOT, box_inv)
            inv_path = box_inv / "registries/invariants.toml"
            inv_orig = inv_path.read_text("utf-8")
            inv_path.write_text(inv_orig.replace("\nseeded_violation_pass = false\n", "\nseeded_violation_pass = true\n", 1), "utf-8")
            self.assertEqual(evaluate_invariants(box_inv)["rows"]["FOS-INV-01"]["reason"], "SeededViolationPassed")
            inv_path.write_text(
                inv_orig.replace(
                    'seeded_violation = "scripts/test_gov02_e2e.py#fn3-missing-ledger-site"',
                    'seeded_violation = "scripts/test_gov02_e2e.py#nonexistent-case"',
                    1,
                ),
                "utf-8",
            )
            self.assertEqual(evaluate_invariants(box_inv)["rows"]["FOS-INV-01"]["reason"], "MissingSeededViolation")
            inv_path.write_text(inv_orig.replace('checker_source = "crates/tools/registry-check/src/registries.rs"',
                                                 'checker_source = "crates/fake/missing.rs"', 1), "utf-8")
            self.assertEqual(evaluate_invariants(box_inv)["rows"]["FOS-INV-01"]["reason"], "WrongCheckerSource")

            # 4e. proof_manifest.toml tool, receipt_gate, receipt_status, and cross-gate duplicate M1 fail closed.
            box_pm = Path(tmp) / "pm"
            _copy_invariants_sandbox(ROOT, box_pm)
            pm_path = box_pm / "registries/proof_manifest.toml"
            pm_orig = pm_path.read_text("utf-8")
            for needle, repl, want_reason in (
                ('tool = "TLA+"', 'tool = "BOGUS"', "WrongModelTool"),
                ('receipt_gate = "G0"', 'receipt_gate = "G5"', "WrongModelScope"),
                ('receipt_status = "pending"', 'receipt_status = "failed"', "InvalidReceiptStatus"),
            ):
                pm_path.write_text(pm_orig.replace(needle, repl, 1), "utf-8")
                rc_pm, diag_pm, _ = evaluate_proof_manifest(box_pm)
                self.assertEqual(rc_pm, 1, diag_pm)
                self.assertIn(f"reason={want_reason}", diag_pm)
            dup_m1 = '[[models]]\nid = "M1"\ntask = "NUC.02"\ndue_gate = "G1"\nowner = "NUC.02"\ntool = "TLA+"\ninvariants = ["FOS-INV-04"]\nreceipt_gate = "G1"\nreceipt_status = "pending"\n\n'
            pm_path.write_text(pm_orig.replace('[[models]]\nid = "M1"', dup_m1 + '[[models]]\nid = "M1"', 1), "utf-8")
            rc_dup, diag_dup, _ = evaluate_proof_manifest(box_pm)
            self.assertEqual(rc_dup, 1)
            self.assertIn("reason=DuplicateModel", diag_dup)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Appendix C G0 checkers verifier (fos-ov2g6).")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--tree", default="local")
    parser.add_argument("--run", default=None)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(G0InvariantsEvidenceTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    run_id = args.run or str(uuid.uuid4())
    return run_cli(args.root, args.tree, run_id)


if __name__ == "__main__":
    sys.exit(main())
