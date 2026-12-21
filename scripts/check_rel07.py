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
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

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
DEFAULT_FIXTURE_HMAC_KEY_ID = "rel07-fixture-hmac-v1"
DEFAULT_FIXTURE_HMAC_SECRET = "fos-rel07-disposable-fixture-signing-key-never-production"


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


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


def sign_evidence_row(row: dict[str, Any], *, secret: str, key_id: str = DEFAULT_FIXTURE_HMAC_KEY_ID) -> str:
    """Compute a deterministic HMAC-SHA256 attestation over the evidence row's bound identity fields."""
    payload = {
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
        "prerequisites": sorted(row.get("prerequisites") or []) if isinstance(row.get("prerequisites"), list) else [],
        "signer_key_id": key_id,
    }
    msg = canonical(payload).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_evidence_signature(row: dict[str, Any], *, keyring: dict[str, str]) -> bool:
    key_id = row.get("signer_key_id")
    sig = row.get("signature_hex")
    if type(key_id) is not str or key_id not in keyring or not is_hex64(sig):
        return False
    expected = sign_evidence_row(row, secret=keyring[key_id], key_id=key_id)
    return hmac.compare_digest(expected, sig)


def _detect_prerequisite_cycles(
    report_id: str,
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Detect direct self-references and multi-hop prerequisite cycles naming this report (`fos-xal`)."""
    self_tokens = {report_id, "REL.07", "REL.07:verdict", f"report:{report_id}"}
    graph: dict[str, list[str]] = {}
    findings: list[dict[str, Any]] = []

    for row in rows:
        if not isinstance(row, dict):
            continue
        node = str(row.get("row_id") or f"{row.get('row_kind')}:{row.get('subject_id')}:{row.get('target')}")
        if node in self_tokens:
            findings.append({
                "code": "CIRCULAR_VERDICT_PREREQUISITE",
                "subject": node,
                "prerequisite": node,
                "detail": f"evidence row masquerades as own report/verdict {node!r}",
            })
            continue
        prereqs = row.get("prerequisites")
        if prereqs is None:
            prereqs = []
        if not isinstance(prereqs, list):
            findings.append({
                "code": "INVALID_PREREQUISITE_LIST",
                "subject": node,
                "detail": "prerequisites must be a list of IDs",
            })
            continue
        clean_p = [str(p) for p in prereqs]
        graph.setdefault(node, []).extend(clean_p)
        # REL.07 report itself depends on every evidence row.
        graph.setdefault(report_id, []).append(node)
        for p in clean_p:
            if p in self_tokens or p == node:
                findings.append({
                    "code": "CIRCULAR_VERDICT_PREREQUISITE",
                    "subject": node,
                    "prerequisite": p,
                    "detail": f"evidence row {node} cites own report/verdict {p!r} as prerequisite",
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

    active_keys = dict(keyring) if keyring is not None else {DEFAULT_FIXTURE_HMAC_KEY_ID: DEFAULT_FIXTURE_HMAC_SECRET}
    candidate_tree = str(bundle.get("candidate_tree") or "")
    report_id = str(bundle.get("report_id") or "")
    evidence_class = str(bundle.get("evidence_class") or "Simulated")
    rows_raw = bundle.get("evidence_rows") if isinstance(bundle.get("evidence_rows"), list) else []
    used_fixture_key = any(
        isinstance(r, dict) and r.get("signer_key_id") == DEFAULT_FIXTURE_HMAC_KEY_ID
        for r in rows_raw
    )
    is_fixture_signer = all(k == DEFAULT_FIXTURE_HMAC_KEY_ID for k in active_keys) or used_fixture_key
    synthetic = bundle.get("synthetic") is True or evidence_class == "Simulated" or is_fixture_signer
    replay_cmd = f"python3 -IB scripts/check_rel07.py qualify --bundle <redacted:{report_id or 'rel07'}>"

    violations: list[dict[str, Any]] = []
    unrun_cells: list[dict[str, Any]] = []
    failed_cells: list[dict[str, Any]] = []
    table_rows: list[dict[str, Any]] = []

    def add_violation(code: str, subject: str, detail: str, **extra: Any) -> None:
        item = {"code": code, "subject": subject, "detail": detail}
        item.update(extra)
        violations.append(item)

    if not is_hex40(candidate_tree):
        add_violation("INVALID_CANDIDATE_TREE", "bundle", f"invalid 40-hex candidate_tree {candidate_tree!r}")
    if not report_id.strip():
        add_violation("MISSING_REPORT_ID", "bundle", "report_id is required")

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
        rkind = str(row.get("row_kind") or "")
        subj = str(row.get("subject_id") or "")
        target = str(row.get("target") or "")
        platform = str(row.get("platform") or "")
        embedding = str(row.get("embedding") or "")
        row_tree = str(row.get("source_tree") or "")
        art_sha = str(row.get("artifact_sha256") or "")
        stage = str(row.get("verification_stage") or "")
        verdict = str(row.get("verdict") or "")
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
        if not platform.strip() or not stage.strip():
            add_violation("MISSING_PLATFORM_OR_STAGE", row_label, "platform and verification_stage are required")
        if embedding not in ALLOWED_EMBEDDINGS:
            add_violation("INVALID_EMBEDDING", row_label, f"unknown embedding {embedding!r}")
        elif rkind == "criterion" and crit_spec[subj]["requires_hardware"] and verdict == "passed" and embedding not in HARDWARE_ELIGIBLE_EMBEDDINGS:
            add_violation(
                "INVALID_EMBEDDING_FOR_CLAIM",
                row_label,
                f"criterion {subj} requires hardware-eligible embedding, got {embedding!r}",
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
            "reason": row.get("reason"),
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

    # 4. Consume optional/present `fos.rel07.agt14_g3_handoff.v1` from `scripts/check_agt14.py` (`fos-atm9s`, `fos-b1tfm`).
    agt14_handoff = bundle.get("agt14_g3_handoff")
    agt14_cell: dict[str, Any] | None = None
    if agt14_handoff is not None:
        if not isinstance(agt14_handoff, dict) or agt14_handoff.get("schema") != "fos.rel07.agt14_g3_handoff.v1":
            add_violation("INVALID_AGT14_G3_HANDOFF", "AGT.14", "agt14_g3_handoff must have schema fos.rel07.agt14_g3_handoff.v1")
        else:
            h_tree = str(agt14_handoff.get("source_tree") or "")
            h_verdict = str(agt14_handoff.get("overall_verdict") or "")
            if h_tree != candidate_tree:
                add_violation(
                    "SUBSTITUTED_SOURCE_TREE",
                    "AGT.14:handoff",
                    f"agt14_g3_handoff source_tree {h_tree!r} != candidate_tree {candidate_tree!r}",
                )
            if h_verdict not in ALLOWED_VERDICTS:
                add_violation("INVALID_AGT14_G3_HANDOFF", "AGT.14:handoff", f"invalid overall_verdict {h_verdict!r}")
            else:
                ind_clusters = agt14_handoff.get("independent_abba_clusters")
                min_clusters = agt14_handoff.get("min_independent_clusters", 6)
                if h_verdict == "passed" and (
                    agt14_handoff.get("honest_loss_observed") is True
                    or agt14_handoff.get("interval_withheld") is True
                    or (is_nonneg_int(ind_clusters) and is_nonneg_int(min_clusters) and ind_clusters < min_clusters)
                ):
                    add_violation(
                        "INCONSISTENT_AGT14_G3_HANDOFF",
                        "AGT.14:handoff",
                        "agt14_g3_handoff claims passed despite honest_loss, withheld interval, or insufficient clusters",
                    )
                if require_production_release and h_verdict == "passed" and agt14_handoff.get("qualifies_live_model_g3") is not True:
                    add_violation(
                        "AGT14_HANDOFF_NOT_LIVE_QUALIFIED",
                        "AGT.14:handoff",
                        "agt14_g3_handoff lacks qualifies_live_model_g3=true for v1.0 release",
                    )
            agt14_cell = {
                "row_kind": "agt14_g3_handoff",
                "subject_id": "AGT.14",
                "target": "agent-eval-g3",
                "verdict": h_verdict,
                "code": agt14_handoff.get("code"),
                "honest_loss_observed": bool(agt14_handoff.get("honest_loss_observed")),
                "interval_withheld": bool(agt14_handoff.get("interval_withheld")),
                "independent_abba_clusters": agt14_handoff.get("independent_abba_clusters"),
                "nominal_abba_blocks": agt14_handoff.get("nominal_abba_blocks"),
                "retained_exposures": agt14_handoff.get("retained_exposures"),
                "retained_total_tokens": agt14_handoff.get("retained_total_tokens"),
                "retained_provider_cost_usd": agt14_handoff.get("retained_provider_cost_usd"),
                "decision": "accepted" if h_verdict == "passed" else ("blocked-failure" if h_verdict == "failed" else "blocked-unrun"),
            }
            table_rows.append(agt14_cell)
            if h_verdict == "failed":
                failed_rows += 1
                failed_cells.append(agt14_cell)
            elif h_verdict == "did-not-run":
                unrun_rows += 1
                unrun_cells.append(agt14_cell)
            elif h_verdict == "passed":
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
        "agt14_g3_handoff_cell": agt14_cell,
        "first_mismatch": first_mismatch,
        "qualification_table": table_rows,
        "replay_cmd": replay_cmd,
    }


def build_clean_fixture_bundle(
    *,
    candidate_tree: str = "a" * 40,
    report_id: str = "rel07-fixture-001",
    secret: str = DEFAULT_FIXTURE_HMAC_SECRET,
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
        print(json.dumps(build_inventory(), indent=2, sort_keys=True))
        return 0

    if args.bundle is not None:
        bpath = Path(args.bundle)
        if not bpath.is_file():
            out = {
                "schema": "fos.rel07.qualification_report.v1",
                "status": "did-not-run",
                "code": "MISSING_QUALIFICATION_BUNDLE",
                "promotion_eligible": False,
                "qualifies_v1_0_release": False,
                "evidence_class": "Simulated",
            }
            print(json.dumps(out, indent=2, sort_keys=True))
            return 2
        try:
            bundle = json.loads(bpath.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            out = {
                "schema": "fos.rel07.qualification_report.v1",
                "status": "failed",
                "code": "MALFORMED_QUALIFICATION_BUNDLE",
                "detail": f"unreadable or invalid JSON bundle: {exc}",
                "promotion_eligible": False,
                "qualifies_v1_0_release": False,
                "evidence_class": "Simulated",
            }
            print(json.dumps(out, indent=2, sort_keys=True))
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
                    r["signature_hex"] = sign_evidence_row(r, secret=DEFAULT_FIXTURE_HMAC_SECRET)
                    break
        elif args.mutate == "circular-verdict":
            bundle["evidence_rows"][0]["prerequisites"] = [bundle["report_id"]]
            bundle["evidence_rows"][0]["signature_hex"] = sign_evidence_row(
                bundle["evidence_rows"][0], secret=DEFAULT_FIXTURE_HMAC_SECRET
            )
        elif args.mutate == "substituted-tree":
            bundle["evidence_rows"][0]["source_tree"] = "b" * 40
            bundle["evidence_rows"][0]["signature_hex"] = sign_evidence_row(
                bundle["evidence_rows"][0], secret=DEFAULT_FIXTURE_HMAC_SECRET
            )
        elif args.mutate == "failed-and-unrun":
            r_fail = bundle["evidence_rows"][0]
            r_fail["verdict"] = "failed"
            r_fail["passed_count"] = 3
            r_fail["failed_count"] = 1
            r_fail["unrun_count"] = 0
            r_fail["reason"] = "seeded_criterion_failure"
            r_fail["signature_hex"] = sign_evidence_row(r_fail, secret=DEFAULT_FIXTURE_HMAC_SECRET)
            r_unrun = bundle["evidence_rows"][1]
            r_unrun["verdict"] = "did-not-run"
            r_unrun["passed_count"] = 0
            r_unrun["failed_count"] = 0
            r_unrun["unrun_count"] = 4
            r_unrun["reason"] = "seeded_hardware_unavailable"
            r_unrun["signature_hex"] = sign_evidence_row(r_unrun, secret=DEFAULT_FIXTURE_HMAC_SECRET)
        elif args.mutate == "tampered-signature":
            bundle["evidence_rows"][0]["signature_hex"] = "0" * 64
        elif args.mutate == "incomplete-denominator":
            bundle["evidence_rows"][0]["denominator"] = 5
            bundle["evidence_rows"][0]["signature_hex"] = sign_evidence_row(
                bundle["evidence_rows"][0], secret=DEFAULT_FIXTURE_HMAC_SECRET
            )

    res = evaluate_g3_qualification(bundle, require_production_release=args.production)
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["status"] == "passed" else (2 if res["status"] == "did-not-run" else 1)


if __name__ == "__main__":
    sys.exit(main())
