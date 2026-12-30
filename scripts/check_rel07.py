#!/usr/bin/env python3
"""REL.07 G3 — v1.0 qualification table builder & verifier (`fos-0bh2o`: `fos-qxo`, `fos-9ae`, `fos-xal`, `fos-dwc`, `fos-pfy`).

Implements plan §§31.8, 29.10, 33.2, and Appendix C:
  - `fos-qxo`: Builds and validates the exact normative G3 qualification inventory:
      * 13 G3 exit criteria (§33.2 `G3-CRIT-01`..`G3-CRIT-13`)
      * 18 G3 terminal tasks (§33.2 terminal task table)
      * 53 cumulative Appendix C invariants due at or before G3 (`FOS-INV-01..41`, `43..44`, `48..57`;
        excluding G4-only `42, 45, 46` and G5-only `47`).
    Detects any missing named invariant, criterion, or terminal task directly against the normative
    inventory WITHOUT consulting any prior G3 verdict (`MISSING_G3_INVARIANT`, `MISSING_G3_CRITERION`,
    `MISSING_G3_TERMINAL_TASK`).
  - `fos-9ae`: Verifies cryptographic evidence signatures, strict target identity (rejecting a validly
    signed sibling-target fixture substitution by naming BOTH `missing_expected_targets` AND
    `unexpected_replacement_targets` -> `SIBLING_TARGET_SUBSTITUTION`), complete denominators
    (`passed + failed + unrun == denominator`, `denominator > 0`, `"passed"` requires `passed > 0`
    and zero failed/unrun per §29.10), and embedding honesty (Simulated/Emulated never earn hardware
    or performance credit).
  - `fos-xal`: Rejects circular verdict prerequisites (self-reference or multi-hop cycle naming the
    REL.07 report or `REL.07` verdict as a prerequisite -> `CIRCULAR_VERDICT_PREREQUISITE`)
    INDEPENDENTLY of substituted-tree detection (`SUBSTITUTED_SOURCE_TREE`).
  - `fos-dwc`: Produces a valid, complete qualification report preserving EVERY `failed` and
    `did-not-run` cell, their counts, reasons, and decisions, while strictly denying promotion
    (`promotion_eligible = False`). Directly consumes `fos.rel07.agt14_g3_handoff.v1` from
    `scripts/check_agt14.py` so honest losses, missing campaigns, and withheld intervals always
    surface in the qualification table.

Doctrine C5 strict three-state exit codes:
  0 = passed (every required G3 criterion, invariant, terminal task, target, signature, denominator
      verified on the exact candidate tree with zero failures and zero unrun cells)
  1 = failed (at least one structural/integrity/cycle/substitution/signature violation or failed cell)
  2 = did-not-run (zero failures/violations, at least one required cell or input is unrun/unavailable)
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_agt14 as agt14  # noqa: E402

# ---------------------------------------------------------------------------
# Normative G3 inventory (COMPREHENSIVE_PLAN_FOR_FRANKENOS.md §33.2 & Appendix C)
# ---------------------------------------------------------------------------

G3_EXIT_CRITERIA: tuple[dict[str, Any], ...] = (
    {
        "id": "G3-CRIT-01",
        "title": "WF-1..WF-8, WF-10, WF-12 pass on VMs and bare-metal reference machine",
        "required_targets": ("x86_64-unknown-uefi", "aarch64-unknown-uefi", "x86_64-reference-hw"),
        "requires_hardware": True,
    },
    {
        "id": "G3-CRIT-02",
        "title": "Every §30.3 G3-gated PL-* benchmark lane meets its threshold",
        "required_targets": ("x86_64-reference-hw", "aarch64-vm-host"),
        "requires_hardware": True,
    },
    {
        "id": "G3-CRIT-03",
        "title": "Conformance thresholds met including Graft and auto-launch panels on both ISAs",
        "required_targets": ("x86_64-unknown-uefi", "aarch64-unknown-uefi"),
        "requires_hardware": False,
    },
    {
        "id": "G3-CRIT-04",
        "title": "SEC.10 security campaign clean (no open critical/high) and SEC.11 audit proofs pass",
        "required_targets": ("x86_64-unknown-uefi", "aarch64-unknown-uefi"),
        "requires_hardware": False,
    },
    {
        "id": "G3-CRIT-05",
        "title": "Update drill passes: apply, trial, forced failure, automatic rollback",
        "required_targets": ("x86_64-unknown-uefi", "aarch64-unknown-uefi"),
        "requires_hardware": False,
    },
    {
        "id": "G3-CRIT-06",
        "title": "Vessel Rung 3 microVM container workload and automatic Graft-to-Vessel rescue pass",
        "required_targets": ("x86_64-reference-hw", "aarch64-vm-host"),
        "requires_hardware": True,
    },
    {
        "id": "G3-CRIT-07",
        "title": "Swarm scenario at persona scale on reference machine with FOS-INV-19 attribution",
        "required_targets": ("x86_64-reference-hw",),
        "requires_hardware": True,
    },
    {
        "id": "G3-CRIT-08",
        "title": "x86_64 and aarch64 parity with separate capable-host Vessel matrix",
        "required_targets": ("x86_64-unknown-uefi", "aarch64-unknown-uefi"),
        "requires_hardware": False,
    },
    {
        "id": "G3-CRIT-09",
        "title": "C-code census clean in TCB services or explicit expiring owner-approved waiver",
        "required_targets": ("workspace-tcb-census",),
        "requires_hardware": False,
    },
    {
        "id": "G3-CRIT-10",
        "title": "WF-16 G3 build and recovery stage with S21, M14, both site paths and PL-pool",
        "required_targets": ("x86_64-reference-hw", "hosted-linux-x86_64"),
        "requires_hardware": False,
    },
    {
        "id": "G3-CRIT-11",
        "title": "WF-17 decision recovery across harnesses with S22, M15, parity corpus and PL-memory",
        "required_targets": ("hosted-linux-x86_64", "x86_64-unknown-uefi"),
        "requires_hardware": False,
    },
    {
        "id": "G3-CRIT-12",
        "title": "WF-18 G3 swarm handoff on real network and hosted parity with S23 and PL-mux",
        "required_targets": ("hosted-linux-x86_64", "x86_64-unknown-uefi"),
        "requires_hardware": False,
    },
    {
        "id": "G3-CRIT-13",
        "title": "LAB.16 full S24 native cancellation, recovery and retained-image drill with M22",
        "required_targets": ("x86_64-unknown-uefi", "aarch64-unknown-uefi"),
        "requires_hardware": False,
    },
)

G3_TERMINAL_TASKS: tuple[str, ...] = (
    "AGT.15",
    "GFT.15",
    "GFT.18",
    "GFT.19",
    "LBC.06",
    "NUC.23",
    "REL.07",
    "REL.08",
    "REL.09",
    "RTM.06",
    "RTM.08",
    "RUN.01",
    "RUN.02",
    "RUN.06",
    "SEC.12",
    "STO.15",
    "STO.16",
    "VMM.07",
)

# Cumulative Appendix C invariants due at or before G3 (excluding G4-only 42, 45, 46 and G5-only 47).
G3_EXCLUDED_LATER_INVARIANTS: frozenset[str] = frozenset({
    "FOS-INV-42",  # G4 (UIX.14)
    "FOS-INV-45",  # G4 (SEC.15)
    "FOS-INV-46",  # G4/G5 (RUN.12 / AGT.19)
    "FOS-INV-47",  # G5 (NET.14 / AGT.20)
})

G3_REQUIRED_INVARIANTS: tuple[str, ...] = tuple(
    f"FOS-INV-{idx:02d}"
    for idx in range(1, 58)
    if f"FOS-INV-{idx:02d}" not in G3_EXCLUDED_LATER_INVARIANTS
)

ALLOWED_VERDICTS: frozenset[str] = frozenset({"passed", "failed", "did-not-run"})
ALLOWED_EMBEDDINGS: frozenset[str] = frozenset({"Static", "Simulated", "Hosted", "Native", "Hardware", "ObservedLive"})
HARDWARE_ELIGIBLE_EMBEDDINGS: frozenset[str] = frozenset({"Native", "Hardware", "ObservedLive"})
HOSTED_ELIGIBLE_EMBEDDINGS: frozenset[str] = frozenset({"Hosted", "Native", "Hardware", "ObservedLive"})
UEFI_GUEST_TARGETS: frozenset[str] = frozenset({"x86_64-unknown-uefi", "aarch64-unknown-uefi"})
HARDWARE_TARGETS: frozenset[str] = frozenset({"x86_64-reference-hw", "aarch64-vm-host"})
HOSTED_TARGETS: frozenset[str] = frozenset({"hosted-linux-x86_64"})
DEFAULT_FIXTURE_HMAC_KEY_ID = "rel07-public-inventory-hmac-v2"


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_hex40(val: Any) -> bool:
    return type(val) is str and len(val) == 40 and all(c in "0123456789abcdef" for c in val)


def is_hex64(val: Any) -> bool:
    return type(val) is str and len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def is_nonneg_int(val: Any) -> bool:
    return type(val) is int and val >= 0


def build_inventory() -> dict[str, Any]:
    """Build the normative G3 qualification inventory independently of any prior verdict (`fos-qxo`)."""
    inv = {
        "schema": "fos.rel07.g3_inventory.v1",
        "gate": "G3",
        "exit_criteria": [dict(c, required_targets=list(c["required_targets"])) for c in G3_EXIT_CRITERIA],
        "exit_criteria_count": len(G3_EXIT_CRITERIA),
        "terminal_tasks": list(G3_TERMINAL_TASKS),
        "terminal_tasks_count": len(G3_TERMINAL_TASKS),
        "required_invariants": list(G3_REQUIRED_INVARIANTS),
        "required_invariants_count": len(G3_REQUIRED_INVARIANTS),
        "excluded_later_gate_invariants": sorted(G3_EXCLUDED_LATER_INVARIANTS),
    }
    inv["inventory_digest"] = sha256_text(canonical(inv))
    return inv


# A reproducible, public input for offline conformance tests. A stale inventory
# invalidates these signatures. No name in an operator keyring makes this key trusted.
PUBLIC_FIXTURE_KEY = build_inventory()["inventory_digest"]


def fixture_signer(key_id: Any, keys: dict[str, str]) -> bool:
    if not isinstance(key_id, str):
        return False
    material = keys.get(key_id)
    return (hmac.compare_digest(key_id.encode(), DEFAULT_FIXTURE_HMAC_KEY_ID.encode())
            or isinstance(material, str) and hmac.compare_digest(material.encode(), PUBLIC_FIXTURE_KEY.encode()))


def _valid_prereq_list(raw: Any) -> list[str] | None:
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(type(item) is str and bool(item) and item == item.strip() for item in raw):
        return None
    return list(raw)


def sign_evidence_row(row: dict[str, Any], *, secret: str, key_id: str = DEFAULT_FIXTURE_HMAC_KEY_ID) -> str:
    """Compute a deterministic HMAC-SHA256 attestation over the evidence row's bound identity fields."""
    prereqs = _valid_prereq_list(row.get("prerequisites"))
    payload = {
        "row_id": row.get("row_id"),
        "row_kind": row.get("row_kind"),
        "subject_id": row.get("subject_id"),
        "target": row.get("target"),
        "platform": row.get("platform"),
        "embedding": row.get("embedding"),
        "source_tree": row.get("source_tree"),
        "artifact_sha256": row.get("artifact_sha256"),
        "verification_stage": row.get("verification_stage"),
        "verdict": row.get("verdict"),
        "passed_count": row.get("passed_count"),
        "failed_count": row.get("failed_count"),
        "unrun_count": row.get("unrun_count"),
        "denominator": row.get("denominator"),
        "prerequisites": sorted(prereqs) if prereqs is not None else None,
        "signer_key_id": key_id,
    }
    msg = canonical(payload).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_evidence_signature(row: dict[str, Any], *, keyring: dict[str, str]) -> bool:
    if not isinstance(row, dict) or not isinstance(keyring, dict):
        return False
    key_id = row.get("signer_key_id")
    sig = row.get("signature_hex")
    if type(key_id) is not str or key_id not in keyring or not is_hex64(sig):
        return False
    secret = keyring[key_id]
    if type(secret) is not str or not secret:
        return False
    if _valid_prereq_list(row.get("prerequisites")) is None:
        return False
    try:
        expected = sign_evidence_row(row, secret=secret, key_id=key_id)
    except (TypeError, ValueError, RecursionError):
        return False
    return hmac.compare_digest(expected, sig)


def _detect_prerequisite_cycles(
    report_id: str,
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Detect direct self-references and multi-hop prerequisite cycles naming this report (`fos-xal`)."""
    self_tokens = {report_id, "REL.07", "REL.07:verdict", f"report:{report_id}"}
    graph: dict[str, list[str]] = {}
    alias_to_canon: dict[str, str] = {}
    raw_edges: list[tuple[str, list[str]]] = []
    findings: list[dict[str, Any]] = []

    all_canons: set[str] = set()
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        rkind = row.get("row_kind")
        subj = row.get("subject_id")
        target = row.get("target")
        canon = (
            f"{rkind}:{subj}:{target}"
            if isinstance(rkind, str) and isinstance(subj, str) and isinstance(target, str)
            else f"row[{idx}]"
        )
        all_canons.add(canon)

    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        rkind = row.get("row_kind")
        subj = row.get("subject_id")
        target = row.get("target")
        canon = (
            f"{rkind}:{subj}:{target}"
            if isinstance(rkind, str) and isinstance(subj, str) and isinstance(target, str)
            else f"row[{idx}]"
        )
        raw_row_id = row.get("row_id")
        if raw_row_id is not None and (type(raw_row_id) is not str or not raw_row_id or raw_row_id != raw_row_id.strip()):
            findings.append({
                "code": "INVALID_ROW_ID",
                "subject": canon,
                "detail": "row_id must be a non-empty trimmed string when present",
            })
            continue
        node = canon
        if type(raw_row_id) is str:
            existing = alias_to_canon.get(raw_row_id)
            if (existing is not None and existing != canon) or (raw_row_id != canon and raw_row_id in all_canons):
                findings.append({
                    "code": "DUPLICATE_ROW_ID",
                    "subject": canon,
                    "detail": f"row_id {raw_row_id!r} collides with another evidence row",
                })
                continue
            alias_to_canon[raw_row_id] = canon
        alias_to_canon.setdefault(canon, canon)
        if node in self_tokens or (type(raw_row_id) is str and raw_row_id.strip() in self_tokens):
            bad_id = raw_row_id if type(raw_row_id) is str and raw_row_id.strip() in self_tokens else node
            findings.append({
                "code": "CIRCULAR_VERDICT_PREREQUISITE",
                "subject": node,
                "prerequisite": bad_id,
                "detail": f"evidence row masquerades as own report/verdict {bad_id!r}",
            })
            continue
        clean_p = _valid_prereq_list(row.get("prerequisites"))
        if clean_p is None:
            findings.append({
                "code": "INVALID_PREREQUISITE_LIST",
                "subject": node,
                "detail": "prerequisites must be a list of non-empty trimmed strings",
            })
            continue
        raw_edges.append((node, clean_p))

    for node, clean_p in raw_edges:
        resolved = [alias_to_canon.get(p, p) for p in clean_p]
        graph.setdefault(node, []).extend(resolved)
        # REL.07 report itself depends on every evidence row.
        graph.setdefault(report_id, []).append(node)
        for orig_p, res_p in zip(clean_p, resolved):
            if orig_p in self_tokens or orig_p.strip() in self_tokens or res_p in self_tokens or res_p == node:
                findings.append({
                    "code": "CIRCULAR_VERDICT_PREREQUISITE",
                    "subject": node,
                    "prerequisite": orig_p,
                    "detail": f"evidence row {node} cites own report/verdict {orig_p!r} as prerequisite",
                })

    if findings:
        return findings

    # Full DFS cycle detection across the prerequisite graph (catches multi-hop A -> B -> REL.07 -> A!).
    color: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []

    def dfs(u: str) -> None:
        color[u] = 1
        stack.append(u)
        for v in graph.get(u, ()):
            st = color.get(v, 0)
            if st == 1:
                cycle_start = stack.index(v)
                cycle_path = [*stack[cycle_start:], v]
                findings.append({
                    "code": "CIRCULAR_VERDICT_PREREQUISITE",
                    "subject": u,
                    "prerequisite": v,
                    "cycle": cycle_path,
                    "detail": "prerequisite cycle detected: " + " -> ".join(cycle_path),
                })
                return
            if st == 0 and v in graph:
                dfs(v)
                if findings:
                    return
        stack.pop()
        color[u] = 2

    for start_node in sorted(graph):
        if color.get(start_node, 0) == 0:
            dfs(start_node)
            if findings:
                break
    return findings


def _unreplayed_agt14(handoff: dict[str, Any]) -> dict[str, Any]:
    """A negative summary can block release. Only the judge can supply private-source diagnostics."""
    public = {"overall_verdict": handoff["overall_verdict"]}
    if agt14.public_id(handoff.get("run_id")):
        public["run_id"] = handoff["run_id"]
    code = handoff.get("code")
    if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", code):
        public["code"] = code
    profile = handoff.get("profile")
    if isinstance(profile, list) and all(isinstance(v, str) for v in profile) and tuple(profile) in agt14.G3_PROFILES:
        public["profile"] = profile
    for key in ("honest_loss_observed", "interval_withheld"):
        if type(handoff.get(key)) is bool:
            public[key] = handoff[key]
    for key in ("independent_abba_clusters", "nominal_abba_blocks", "retained_exposures",
                "retained_total_tokens", "retained_provider_cost_nanodollars"):
        if is_nonneg_int(handoff.get(key)):
            public[key] = handoff[key]
    cost = handoff.get("retained_provider_cost_usd")
    if is_nonneg_int(cost) or (type(cost) is float and math.isfinite(cost) and cost >= 0):
        public["retained_provider_cost_usd"] = cost
    return public


def evaluate_g3_qualification(
    bundle: dict[str, Any],
    *,
    keyring: dict[str, str] | None = None,
    require_production_release: bool = False,
) -> dict[str, Any]:
    """Evaluate a G3 v1.0 qualification evidence bundle and publish the three-state REL.07 table."""
    inventory = build_inventory()
    if not isinstance(bundle, dict):
        return {
            "schema": "fos.rel07.qualification_report.v1",
            "status": "failed",
            "code": "MALFORMED_QUALIFICATION_BUNDLE",
            "promotion_eligible": False,
            "qualifies_v1_0_release": False,
            "evidence_class": "Simulated",
        }

    if keyring is not None and not isinstance(keyring, dict):
        active_keys: dict[str, str] = {}
        invalid_keyring = True
    else:
        active_keys = dict(keyring) if keyring is not None else {DEFAULT_FIXTURE_HMAC_KEY_ID: PUBLIC_FIXTURE_KEY}
        invalid_keyring = False
    candidate_tree = bundle["candidate_tree"] if is_hex40(bundle.get("candidate_tree")) else ""
    report_id = bundle["report_id"] if agt14.public_id(bundle.get("report_id")) else ""
    evidence_class = bundle.get("evidence_class", "Simulated")
    rows_raw = bundle.get("evidence_rows") if isinstance(bundle.get("evidence_rows"), list) else []
    used_fixture_key = any(
        isinstance(r, dict) and fixture_signer(r.get("signer_key_id"), active_keys)
        for r in rows_raw
    )
    is_fixture_signer = all(fixture_signer(k, active_keys) for k in active_keys) or used_fixture_key
    synthetic = (bundle.get("synthetic") is not False or is_fixture_signer
                 or evidence_class in ("Simulated", "Hosted+Simulated", "Native+Simulated"))
    replay_cmd = f"python3 -IB scripts/check_rel07.py qualify --bundle <redacted:{report_id or 'rel07'}>"

    violations: list[dict[str, Any]] = []
    unrun_cells: list[dict[str, Any]] = []
    failed_cells: list[dict[str, Any]] = []
    table_rows: list[dict[str, Any]] = []

    def add_violation(code: str, subject: str, detail: str, **extra: Any) -> None:
        item = {"code": code, "subject": subject, "detail": detail}
        item.update(extra)
        violations.append(item)

    if invalid_keyring:
        add_violation("INVALID_KEYRING", "bundle", "keyring must be a dict")
    if not is_hex40(candidate_tree):
        add_violation("INVALID_CANDIDATE_TREE", "bundle", "expected a 40-hex candidate tree")
    if not report_id.strip():
        add_violation("MISSING_REPORT_ID", "bundle", "report_id is required")
    if not isinstance(evidence_class, str) or evidence_class not in ALLOWED_EMBEDDINGS.union(agt14.OBSERVATION_CLASSES):
        add_violation("INVALID_EVIDENCE_CLASS", "bundle", "unknown evidence class")
        evidence_class = None
    if type(bundle.get("synthetic")) is not bool:
        add_violation("INVALID_SYNTHETIC_FLAG", "bundle", "declare whether this is synthetic evidence")

    rows = bundle.get("evidence_rows")
    if not isinstance(rows, list):
        add_violation("MISSING_EVIDENCE_ROWS", "bundle", "evidence_rows must be a list")
        rows = []

    # 1. Check circular prerequisite loops FIRST and INDEPENDENTLY of tree checks (`fos-xal`).
    for cyc in _detect_prerequisite_cycles(report_id or "REL.07", rows):
        add_violation(cyc["code"], cyc["subject"], cyc["detail"], **{k: v for k, v in cyc.items() if k not in ("code", "subject", "detail")})

    crit_spec = {c["id"]: c for c in G3_EXIT_CRITERIA}
    task_set = set(G3_TERMINAL_TASKS)
    inv_set = set(G3_REQUIRED_INVARIANTS)

    # Track observed targets per criterion/task/invariant to catch sibling-target swaps (`fos-9ae`)
    # and missing/duplicate/foreign entries (`fos-qxo`).
    seen_row_keys: set[tuple[str, str, str]] = set()
    crit_targets_seen: dict[str, list[str]] = {c["id"]: [] for c in G3_EXIT_CRITERIA}
    task_seen: set[str] = set()
    inv_seen: set[str] = set()
    passed_rows = 0
    failed_rows = 0
    unrun_rows = 0

    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            add_violation("MALFORMED_EVIDENCE_ROW", f"row[{idx}]", "evidence row must be an object")
            continue
        def _req_str(val: Any) -> str:
            return val if type(val) is str else ""

        rkind = _req_str(row.get("row_kind"))
        subj = _req_str(row.get("subject_id"))
        target = _req_str(row.get("target"))
        platform = _req_str(row.get("platform"))
        embedding = _req_str(row.get("embedding"))
        row_tree = _req_str(row.get("source_tree"))
        art_sha = _req_str(row.get("artifact_sha256"))
        stage = _req_str(row.get("verification_stage"))
        verdict = _req_str(row.get("verdict"))
        p_cnt = row.get("passed_count")
        f_cnt = row.get("failed_count")
        u_cnt = row.get("unrun_count")
        denom = row.get("denominator")
        row_key = (rkind, subj, target)
        row_label = f"{rkind}:{subj}:{target}"

        if rkind not in ("criterion", "terminal_task", "invariant"):
            add_violation("FOREIGN_ROW_KIND", row_label, f"unknown row_kind {rkind!r}")
            continue
        if rkind == "criterion" and subj not in crit_spec:
            add_violation("FOREIGN_CRITERION", row_label, f"unknown G3 criterion {subj!r}")
            continue
        if rkind == "terminal_task" and subj not in task_set:
            add_violation("FOREIGN_TERMINAL_TASK", row_label, f"unknown G3 terminal task {subj!r}")
            continue
        if rkind == "invariant" and subj not in inv_set:
            add_violation("FOREIGN_INVARIANT", row_label, f"invariant {subj!r} is not in the G3 due inventory")
            continue

        if row_key in seen_row_keys:
            add_violation("DUPLICATE_EVIDENCE_ROW", row_label, f"duplicate evidence row for {row_key}")
            continue
        if rkind == "terminal_task" and subj in task_seen:
            add_violation("DUPLICATE_EVIDENCE_ROW", row_label, f"duplicate evidence row for terminal task {subj!r}")
            continue
        if rkind == "invariant" and subj in inv_seen:
            add_violation("DUPLICATE_EVIDENCE_ROW", row_label, f"duplicate evidence row for invariant {subj!r}")
            continue
        seen_row_keys.add(row_key)

        if rkind == "criterion":
            crit_targets_seen[subj].append(target)
        elif rkind == "terminal_task":
            task_seen.add(subj)
        elif rkind == "invariant":
            inv_seen.add(subj)

        # Verify cryptographic signature (`fos-9ae`).
        if not verify_evidence_signature(row, keyring=active_keys):
            add_violation("INVALID_EVIDENCE_SIGNATURE", row_label, "evidence row signature verification failed")

        # Verify exact candidate tree binding (`fos-xal`).
        if row_tree != candidate_tree:
            add_violation(
                "SUBSTITUTED_SOURCE_TREE",
                row_label,
                f"evidence source_tree {row_tree!r} != candidate_tree {candidate_tree!r}",
                expected_tree=candidate_tree,
                observed_tree=row_tree,
            )

        if not is_hex64(art_sha):
            add_violation("INVALID_ARTIFACT_DIGEST", row_label, f"invalid 64-hex artifact_sha256 {art_sha!r}")
        if not target.strip():
            add_violation("MISSING_TARGET", row_label, "target is required")
        if not platform.strip() or not stage.strip():
            add_violation("MISSING_PLATFORM_OR_STAGE", row_label, "platform and verification_stage are required")
        raw_reason = row.get("reason")
        if raw_reason is not None and type(raw_reason) is not str:
            add_violation("INVALID_ROW_REASON", row_label, "reason must be a string or null")
            clean_reason: str | None = None
        else:
            clean_reason = raw_reason
        if embedding not in ALLOWED_EMBEDDINGS:
            add_violation("INVALID_EMBEDDING", row_label, f"unknown embedding {embedding!r}")
        elif verdict == "passed":
            if rkind == "terminal_task" and embedding in ("Simulated", "Static"):
                add_violation(
                    "INVALID_EMBEDDING_FOR_CLAIM",
                    row_label,
                    f"{rkind} {subj} cannot pass with {embedding} embedding",
                )
            elif rkind == "criterion" and (
                embedding == "Simulated"
                or (embedding == "Static" and target != "workspace-tcb-census")
            ):
                add_violation(
                    "INVALID_EMBEDDING_FOR_CLAIM",
                    row_label,
                    f"{rkind} {subj} target {target} cannot pass with {embedding} embedding",
                )
            elif rkind == "criterion" and (
                crit_spec[subj]["requires_hardware"]
                or target in UEFI_GUEST_TARGETS
                or target in HARDWARE_TARGETS
            ) and embedding not in HARDWARE_ELIGIBLE_EMBEDDINGS:
                add_violation(
                    "INVALID_EMBEDDING_FOR_CLAIM",
                    row_label,
                    f"criterion {subj} target {target} requires Native/Hardware/ObservedLive embedding, got {embedding!r}",
                )
            elif rkind == "criterion" and target in HOSTED_TARGETS and embedding not in HOSTED_ELIGIBLE_EMBEDDINGS:
                add_violation(
                    "INVALID_EMBEDDING_FOR_CLAIM",
                    row_label,
                    f"criterion {subj} target {target} requires Hosted/Native/Hardware/ObservedLive embedding, got {embedding!r}",
                )

        # Verify denominator & §29.10 three-state arithmetic (`fos-9ae`, `fos-dwc`).
        if verdict not in ALLOWED_VERDICTS:
            add_violation("INVALID_VERDICT", row_label, f"verdict must be passed|failed|did-not-run, got {verdict!r}")
        elif not (is_nonneg_int(p_cnt) and is_nonneg_int(f_cnt) and is_nonneg_int(u_cnt) and is_nonneg_int(denom)):
            add_violation("INVALID_DENOMINATOR_COUNTS", row_label, "counts and denominator must be non-negative integers")
        elif denom <= 0:
            add_violation("ZERO_DENOMINATOR", row_label, "denominator must be > 0 (§29.10)")
        elif (p_cnt + f_cnt + u_cnt) != denom:
            add_violation(
                "INCOMPLETE_DENOMINATOR",
                row_label,
                f"passed({p_cnt})+failed({f_cnt})+unrun({u_cnt}) != denominator({denom})",
            )
        elif verdict == "passed" and (p_cnt <= 0 or f_cnt != 0 or u_cnt != 0):
            add_violation(
                "ZERO_OR_INCOMPLETE_PASS",
                row_label,
                f"passed verdict requires passed_count>0 and failed==unrun==0, got ({p_cnt},{f_cnt},{u_cnt})",
            )
        elif verdict == "failed" and f_cnt <= 0:
            add_violation("FAILED_VERDICT_WITHOUT_FAILED_COUNT", row_label, "failed verdict requires failed_count > 0")
        elif verdict == "did-not-run" and (f_cnt != 0 or u_cnt <= 0):
            add_violation(
                "UNRUN_VERDICT_COUNT_MISMATCH",
                row_label,
                f"did-not-run requires failed_count==0 and unrun_count>0, got ({p_cnt},{f_cnt},{u_cnt})",
            )

        decision = "accepted" if verdict == "passed" else ("blocked-failure" if verdict == "failed" else "blocked-unrun")
        entry = {
            "row_kind": rkind,
            "subject_id": subj,
            "target": target,
            "platform": platform,
            "embedding": embedding,
            "verification_stage": stage,
            "artifact_sha256": art_sha,
            "source_tree": row_tree,
            "verdict": verdict,
            "passed_count": p_cnt,
            "failed_count": f_cnt,
            "unrun_count": u_cnt,
            "denominator": denom,
            "decision": decision,
            "reason": clean_reason,
        }
        table_rows.append(entry)
        if verdict == "passed":
            passed_rows += 1
        elif verdict == "failed":
            failed_rows += 1
            failed_cells.append(entry)
        elif verdict == "did-not-run":
            unrun_rows += 1
            unrun_cells.append(entry)

    # 2. Check exact target identity per criterion (`fos-9ae`: catch sibling-target substitution!).
    for crit in G3_EXIT_CRITERIA:
        cid = crit["id"]
        expected_targets = set(crit["required_targets"])
        observed_targets = set(crit_targets_seen[cid])
        missing_targets = sorted(expected_targets - observed_targets)
        unexpected_targets = sorted(observed_targets - expected_targets)
        if missing_targets and unexpected_targets:
            add_violation(
                "SIBLING_TARGET_SUBSTITUTION",
                cid,
                f"{cid} missing expected targets {missing_targets} and received unexpected targets {unexpected_targets}",
                missing_expected_targets=missing_targets,
                unexpected_replacement_targets=unexpected_targets,
            )
        elif missing_targets:
            add_violation(
                "MISSING_G3_CRITERION" if not observed_targets else "MISSING_REQUIRED_TARGET",
                cid,
                f"{cid} missing required targets: {missing_targets}",
                missing_expected_targets=missing_targets,
            )
        elif unexpected_targets:
            add_violation(
                "UNEXPECTED_TARGET",
                cid,
                f"{cid} received unexpected targets: {unexpected_targets}",
                unexpected_replacement_targets=unexpected_targets,
            )

    # 3. Check exact terminal task & Appendix C G3 invariant completeness (`fos-qxo`).
    missing_tasks = sorted(task_set - task_seen)
    for t in missing_tasks:
        add_violation("MISSING_G3_TERMINAL_TASK", t, f"missing G3 terminal task {t} from qualification evidence")

    missing_invs = sorted(inv_set - inv_seen)
    for inv_id in missing_invs:
        add_violation("MISSING_G3_INVARIANT", inv_id, f"missing required G3 Appendix C invariant {inv_id}")

    # Recompute each AGT.14 observation. A bare negative report can block promotion.
    # Only a replayed source on this tree can support an affirmative report.
    need_matrix = require_production_release or not synthetic
    campaigns = bundle.get("agt14_g3_campaigns", [])
    if not isinstance(campaigns, list):
        add_violation("INVALID_AGT14_G3_HANDOFF", "AGT.14", "expected a profile list")
        campaigns = []
    if "agt14_g3_handoff" in bundle or "agt14_g3_bundle" in bundle:
        campaigns = [*campaigns, {"handoff": bundle.get("agt14_g3_handoff"),
                                  "source": bundle.get("agt14_g3_bundle")}]
    seen_profiles: dict[tuple[str, ...], str] = {}
    seen_run_ids: set[str] = set()
    seen_observations: set[str] = set()
    matched: str | None = None
    agt14_cells = []
    for campaign in campaigns:
        if not isinstance(campaign, dict) or set(campaign) != {"source", "handoff"}:
            add_violation("INVALID_AGT14_G3_HANDOFF", "AGT.14", "expected a source and a handoff")
            continue
        source = campaign["source"]
        handoff = campaign["handoff"]
        before = len(violations)
        replay = agt14.adjudicate_observed_g3_bundle(source).get("rel07_handoff") if source is not None else None
        if (not isinstance(handoff, dict) or handoff.get("schema") != "fos.rel07.agt14_g3_handoff.v1"
                or not isinstance(handoff.get("overall_verdict"), str)
                or handoff.get("overall_verdict") not in ALLOWED_VERDICTS):
            add_violation("INVALID_AGT14_G3_HANDOFF", "AGT.14", "invalid handoff schema or verdict")
            if not replay:
                continue
            handoff = replay
        if handoff.get("source_tree") != candidate_tree:
            add_violation("SUBSTITUTED_SOURCE_TREE", "AGT.14", "campaign belongs to another candidate")
        if handoff["overall_verdict"] == "passed":
            count, minimum = handoff.get("independent_abba_clusters"), handoff.get("min_independent_clusters")
            if (handoff.get("honest_loss_observed") is not False or handoff.get("interval_withheld") is not False
                    or not is_nonneg_int(count) or not is_nonneg_int(minimum) or not count >= minimum >= 6
                    or handoff.get("qualifies_live_model_g3") is not True):
                add_violation("INCONSISTENT_AGT14_G3_HANDOFF", "AGT.14", "positive handoff lacks live eligibility")
            if source is None:
                add_violation("MISSING_AGT14_G3_SOURCE", "AGT.14", "positive handoff requires original observations")
        elif (handoff.get("qualifies_live_model_g3") is not False
              or (handoff["overall_verdict"] == "did-not-run"
                  and (handoff.get("honest_loss_observed") is not False
                       or handoff.get("retained_failures") != []))):
            add_violation("INCONSISTENT_AGT14_G3_HANDOFF", "AGT.14",
                          "negative handoff contradicts its eligibility, loss or recorded failures")
        if source is not None:
            try:
                handoff_canon = canonical(handoff)
            except (TypeError, ValueError, RecursionError):
                handoff_canon = None
            if not replay or handoff_canon is None or canonical(replay) != handoff_canon:
                add_violation("AGT14_G3_REPLAY_MISMATCH", "AGT.14", "recomputed handoff differs from reported result")
            if replay:
                # Preserve a failed rerun and its actual counts even if the export claimed a win.
                handoff = replay
            profile = handoff.get("profile")
            if replay and isinstance(profile, list) and all(type(p) is str for p in profile) and tuple(profile) in agt14.G3_PROFILES:
                key = tuple(profile)
                rid = handoff.get("run_id")
                rid_valid = type(rid) is str and bool(rid)
                if key in seen_profiles or (rid_valid and rid in seen_run_ids):
                    add_violation("DUPLICATE_AGT14_PROFILE", "AGT.14", "repeated profile or shared run identity")
                seen_profiles[key] = agt14.fixture_digest(handoff)
                if rid_valid:
                    seen_run_ids.add(rid)
                elif handoff["overall_verdict"] == "passed":
                    add_violation("INVALID_AGT14_G3_HANDOFF", "AGT.14", "passed replay missing valid run_id")
                if handoff["overall_verdict"] == "passed":
                    plan = source["registration_receipt"]
                    common = agt14.fixture_digest([plan[k] for k in (
                        "model", "model_revision", "g1_baseline_digest", "g3_schedule_sha256", "thresholds_sha256",
                        "analysis_version", "g2_baselines",
                    )])
                    if matched is not None and matched != common:
                        add_violation("MIXED_AGT14_CAMPAIGNS", "AGT.14", "incompatible baseline or model revisions")
                    matched = common
                    fingerprints = {a["observation_fingerprint"] for p in source["panels"].values()
                                    for arm in p["arms"].values() for row in arm["records"] for a in row["attempts"]}
                    fingerprints.update(e["observation_fingerprint"] for b in source["abba_blocks"] for e in b["exposures"])
                    if seen_observations.intersection(fingerprints):
                        add_violation("REUSED_AGT14_CAMPAIGN", "AGT.14", "observation under more than one profile")
                    seen_observations.update(fingerprints)
        if not replay:
            handoff = _unreplayed_agt14(handoff)
        verdict = "failed" if len(violations) > before else handoff["overall_verdict"]
        cell = {
            "row_kind": "agt14_g3_handoff", "subject_id": "AGT.14", "target": "agent-eval-g3",
            "verdict": verdict, "replayed": source is not None and len(violations) == before,
            **{k: handoff.get(k) for k in (
                "profile", "run_id", "code", "honest_loss_observed", "interval_withheld",
                "independent_abba_clusters", "nominal_abba_blocks", "retained_exposures",
                "retained_total_tokens", "retained_provider_cost_usd", "retained_provider_cost_nanodollars",
                "workflow_verdicts", "cells", "input_digests", "first_mismatch",
            )},
        }
        agt14_cells.append(cell)

    matrix_sha = agt14.fixture_digest(sorted(seen_profiles.items())) if seen_profiles else None
    if need_matrix:
        for key in sorted(set(agt14.G3_PROFILES) - set(seen_profiles)):
            agt14_cells.append({
                "row_kind": "agt14_g3_handoff", "subject_id": "AGT.14", "target": "agent-eval-g3",
                "profile": list(key), "code": "MISSING_AGT14_CAMPAIGN", "verdict": "did-not-run",
                "replayed": False, "retained_exposures": 0, "independent_abba_clusters": 0,
            })
        if len(seen_profiles) == len(agt14.G3_PROFILES) and all(c["verdict"] == "passed" for c in agt14_cells):
            # Existing signed prerequisites bind the exact, ordered set of observed handoffs.
            for row in rows:
                if (isinstance(row, dict) and row.get("row_kind") == "criterion"
                        and row.get("subject_id") in ("G3-CRIT-02", "G3-CRIT-11", "G3-CRIT-12")):
                    refs = row.get("prerequisites")
                    if not isinstance(refs, list) or f"agt14-g3:{matrix_sha}" not in refs:
                        add_violation("UNBOUND_AGT14_MATRIX", "AGT.14", "missing signed AGT.14 matrix reference")
    for cell in agt14_cells:
        table_rows.append(cell)
        if cell["verdict"] == "failed":
            cell["decision"] = "blocked-failure"
            failed_rows += 1
            failed_cells.append(cell)
        elif cell["verdict"] == "did-not-run":
            cell["decision"] = "blocked-unrun"
            unrun_rows += 1
            unrun_cells.append(cell)
        else:
            cell["decision"] = "accepted"
            passed_rows += 1

    # 5. Synthesize strict C5 three-state verdict (`fos-dwc`: preserve BOTH failed AND unrun cells!).
    if violations:
        overall_verdict = "failed"
        overall_code = violations[0]["code"]
        first_mismatch: Any = violations[0]
    elif failed_cells:
        overall_verdict = "failed"
        overall_code = "QUALIFICATION_CELLS_FAILED"
        first_mismatch = failed_cells[0]
    elif unrun_cells:
        overall_verdict = "did-not-run"
        overall_code = "QUALIFICATION_CELLS_UNRUN"
        first_mismatch = unrun_cells[0]
    elif require_production_release and synthetic:
        overall_verdict = "did-not-run"
        overall_code = "FIXTURE_EVIDENCE_CANNOT_QUALIFY_V1_0"
        first_mismatch = {"code": "FIXTURE_EVIDENCE_CANNOT_QUALIFY_V1_0", "subject": "bundle"}
    else:
        overall_verdict = "passed"
        overall_code = "REL07_G3_TABLE_VERIFIED"
        first_mismatch = None

    promotion_eligible = bool(overall_verdict == "passed" and not violations and not failed_cells and not unrun_cells)
    qualifies_v1_0 = bool(promotion_eligible and not synthetic)

    return {
        "schema": "fos.rel07.qualification_report.v1",
        "report_id": report_id,
        "candidate_tree": candidate_tree,
        "evidence_class": evidence_class,
        "status": overall_verdict,
        "code": overall_code,
        "promotion_eligible": promotion_eligible,
        "qualifies_v1_0_release": qualifies_v1_0,
        "inventory_digest": inventory["inventory_digest"],
        "counts": {
            "rows_total": len(table_rows),
            "passed": passed_rows,
            "failed": failed_rows,
            "unrun": unrun_rows,
            "violations": len(violations),
            "expected_criteria": len(G3_EXIT_CRITERIA),
            "expected_terminal_tasks": len(G3_TERMINAL_TASKS),
            "expected_invariants": len(G3_REQUIRED_INVARIANTS),
        },
        "violations": violations,
        "failed_cells": failed_cells,
        "unrun_cells": unrun_cells,
        "agt14_g3_handoff_cell": agt14_cells[0] if len(agt14_cells) == 1 else None,
        "agt14_g3_cells": agt14_cells,
        "agt14_g3_matrix_sha256": matrix_sha,
        "first_mismatch": first_mismatch,
        "qualification_table": table_rows,
        "replay_cmd": replay_cmd,
    }


def build_clean_fixture_bundle(
    *,
    candidate_tree: str = "a" * 40,
    report_id: str = "rel07-fixture-001",
    secret: str = PUBLIC_FIXTURE_KEY,
    key_id: str = DEFAULT_FIXTURE_HMAC_KEY_ID,
) -> dict[str, Any]:
    """Build a complete, signed disposable fixture bundle covering every G3 criterion, task, and invariant."""
    rows: list[dict[str, Any]] = []

    def mk_row(kind: str, subj: str, target: str, *, embedding: str = "Native", stage: str = "g3-qualification") -> dict[str, Any]:
        row: dict[str, Any] = {
            "row_id": f"{kind}:{subj}:{target}",
            "row_kind": kind,
            "subject_id": subj,
            "target": target,
            "platform": target,
            "embedding": embedding,
            "source_tree": candidate_tree,
            "artifact_sha256": sha256_text(f"{candidate_tree}:{kind}:{subj}:{target}"),
            "verification_stage": stage,
            "verdict": "passed",
            "passed_count": 4,
            "failed_count": 0,
            "unrun_count": 0,
            "denominator": 4,
            "prerequisites": [],
            "signer_key_id": key_id,
        }
        row["signature_hex"] = sign_evidence_row(row, secret=secret, key_id=key_id)
        return row

    for crit in G3_EXIT_CRITERIA:
        emb = "Hardware" if crit["requires_hardware"] else "Native"
        for tgt in crit["required_targets"]:
            rows.append(mk_row("criterion", crit["id"], tgt, embedding=emb))

    for task_id in G3_TERMINAL_TASKS:
        rows.append(mk_row("terminal_task", task_id, f"task:{task_id}", embedding="Native"))

    for inv_id in G3_REQUIRED_INVARIANTS:
        rows.append(mk_row("invariant", inv_id, f"checker:{inv_id}", embedding="Simulated", stage="g3-invariant"))

    return {
        "report_id": report_id,
        "candidate_tree": candidate_tree,
        "evidence_class": "Simulated",
        "synthetic": True,
        "evidence_rows": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REL.07 G3 v1.0 qualification table builder & verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("inventory", help="Print the normative G3 criterion, task, and invariant inventory")

    p_qual = sub.add_parser("qualify", help="Evaluate a G3 qualification evidence bundle")
    p_qual.add_argument("--bundle", default=None, help="Path to qualification bundle JSON")
    p_qual.add_argument("--production", action="store_true", help="Require non-synthetic release evidence")
    p_qual.add_argument(
        "--mutate",
        default="none",
        choices=(
            "none",
            "drop-invariant",
            "sibling-target-swap",
            "circular-verdict",
            "substituted-tree",
            "failed-and-unrun",
            "tampered-signature",
            "incomplete-denominator",
        ),
        help="Built-in disposable fixture mutation for deterministic controls",
    )

    args = parser.parse_args(argv)
    if args.cmd == "inventory":
        print(json.dumps(build_inventory(), indent=2, sort_keys=True, allow_nan=False))
        return 0

    if args.bundle is not None:
        bpath = Path(args.bundle)
        if bpath.is_symlink():
            out = {
                "schema": "fos.rel07.qualification_report.v1",
                "status": "failed",
                "code": "SYMLINK_NOT_PERMITTED",
                "detail": "symlink qualification bundle not permitted",
                "promotion_eligible": False,
                "qualifies_v1_0_release": False,
                "evidence_class": "Simulated",
            }
            print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
            return 1
        if bpath.exists() and not bpath.is_file():
            out = {
                "schema": "fos.rel07.qualification_report.v1",
                "status": "failed",
                "code": "MALFORMED_QUALIFICATION_BUNDLE",
                "detail": "qualification bundle path is not a regular file",
                "promotion_eligible": False,
                "qualifies_v1_0_release": False,
                "evidence_class": "Simulated",
            }
            print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
            return 1
        if not bpath.is_file():
            out = {
                "schema": "fos.rel07.qualification_report.v1",
                "status": "did-not-run",
                "code": "MISSING_QUALIFICATION_BUNDLE",
                "promotion_eligible": False,
                "qualifies_v1_0_release": False,
                "evidence_class": "Simulated",
            }
            print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
            return 2
        try:
            bundle = agt14._strict_json(bpath.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            out = {
                "schema": "fos.rel07.qualification_report.v1",
                "status": "failed",
                "code": "MALFORMED_QUALIFICATION_BUNDLE",
                "detail": "unreadable or invalid JSON bundle",
                "promotion_eligible": False,
                "qualifies_v1_0_release": False,
                "evidence_class": "Simulated",
            }
            print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
            return 1
    else:
        bundle = build_clean_fixture_bundle()
        if args.mutate == "drop-invariant":
            bundle["evidence_rows"] = [
                r for r in bundle["evidence_rows"]
                if not (r["row_kind"] == "invariant" and r["subject_id"] == "FOS-INV-26")
            ]
        elif args.mutate == "sibling-target-swap":
            # Replace validly signed x86_64-unknown-uefi row on G3-CRIT-03 with validly signed riscv64 sibling target!
            for r in bundle["evidence_rows"]:
                if r["row_kind"] == "criterion" and r["subject_id"] == "G3-CRIT-03" and r["target"] == "x86_64-unknown-uefi":
                    r["target"] = "riscv64-unknown-uefi"
                    r["platform"] = "riscv64-unknown-uefi"
                    r["signature_hex"] = sign_evidence_row(r, secret=PUBLIC_FIXTURE_KEY)
                    break
        elif args.mutate == "circular-verdict":
            bundle["evidence_rows"][0]["prerequisites"] = [bundle["report_id"]]
            bundle["evidence_rows"][0]["signature_hex"] = sign_evidence_row(
                bundle["evidence_rows"][0], secret=PUBLIC_FIXTURE_KEY
            )
        elif args.mutate == "substituted-tree":
            bundle["evidence_rows"][0]["source_tree"] = "b" * 40
            bundle["evidence_rows"][0]["signature_hex"] = sign_evidence_row(
                bundle["evidence_rows"][0], secret=PUBLIC_FIXTURE_KEY
            )
        elif args.mutate == "failed-and-unrun":
            r_fail = bundle["evidence_rows"][0]
            r_fail["verdict"] = "failed"
            r_fail["passed_count"] = 3
            r_fail["failed_count"] = 1
            r_fail["unrun_count"] = 0
            r_fail["reason"] = "seeded_criterion_failure"
            r_fail["signature_hex"] = sign_evidence_row(r_fail, secret=PUBLIC_FIXTURE_KEY)
            r_unrun = bundle["evidence_rows"][1]
            r_unrun["verdict"] = "did-not-run"
            r_unrun["passed_count"] = 0
            r_unrun["failed_count"] = 0
            r_unrun["unrun_count"] = 4
            r_unrun["reason"] = "seeded_hardware_unavailable"
            r_unrun["signature_hex"] = sign_evidence_row(r_unrun, secret=PUBLIC_FIXTURE_KEY)
        elif args.mutate == "tampered-signature":
            bundle["evidence_rows"][0]["signature_hex"] = "0" * 64
        elif args.mutate == "incomplete-denominator":
            bundle["evidence_rows"][0]["denominator"] = 5
            bundle["evidence_rows"][0]["signature_hex"] = sign_evidence_row(
                bundle["evidence_rows"][0], secret=PUBLIC_FIXTURE_KEY
            )

    res = evaluate_g3_qualification(bundle, require_production_release=args.production)
    print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
    return 0 if res["status"] == "passed" else (2 if res["status"] == "did-not-run" else 1)


if __name__ == "__main__":
    sys.exit(main())
