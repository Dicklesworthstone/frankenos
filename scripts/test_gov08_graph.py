#!/usr/bin/env python3
"""GOV.08 exact work-graph validator and unit tests (`fos-7zi`, `fos-m7arl`).

Mechanically validates `COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§33.1, 33.2, and 33.4 against
`.beads/issues.jsonl` WITHOUT ever conflating `parent-child` or `related` links with `blocks`,
WITHOUT accepting title-prefix spoofs or wrong-phase/wrong-gate producers, and WITHOUT
inferring evidence from a bead's `status` field:
  - Dynamically parses all 266 §33.4 tasks, 315 due gate increments, 33 §33.1 readiness/integration
    splits, 6 cumulative §33.2 gate exits, 42 terminal attachments, 61 consumer-to-UCR relations,
    and explicit split/staging exceptions (`GOV.01` staging at `fos-z4qz1`, `NUC.18` consuming
    full `LAB.09 G2`, `REL.07` non-blocking G3 inputs + G2 blocker, `LBC.07`/`REL.05` G3 additions,
    and §33.1 upstream alternatives).
  - Derives expected and observed canonical node and edge sets independently, reporting the first
    missing, duplicate, swapped, wrong-phase, or unexpected required edge with its exact
    `(gate, role, consumer, producer)` identity.
  - Preserves additional legitimate work and reviewed historical/legacy rows without ever counting
    either as a canonical task or allowing either to satisfy a canonical acceptance edge.
  - Verifies integrated-contract e2e test ownership (single matching canonical `(task, gate)` parent
    + sibling `work-unit` `blocks` link under that same parent) and work-unit parent integrity.
  - Compares the legacy prefix+joined-graph acceptance set against the exact due-producer judge
    on identical exports and live in-memory negative controls.
  - Keeps the owner's §36.2 / §36.7 steady-state transition decision strictly separate from
    mechanical graph validation.

Invocation:
  python3 -IB scripts/test_gov08_graph.py --unit [-v]
  python3 -IB scripts/test_gov08_graph.py [--plan PATH] [--beads PATH] [--projects-dir PATH]

Strict Doctrine C5 three-state verdict contract:
  0 = passed (exact graph validation + UCR reciprocal links + all negative controls passed)
  1 = failed (any missing/duplicate/swapped/wrong-phase/unexpected node or edge, cycle, or failed control)
  2 = did-not-run (missing plan file or beads JSONL export, or zero coverage)
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PLAN = ROOT / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md"
DEFAULT_BEADS = ROOT / ".beads" / "issues.jsonl"
DEFAULT_AGENTS = ROOT / "AGENTS.md"
DEFAULT_PROJECTS = Path("/dp")

TASK_ID_RE = re.compile(r"^[A-Z]{3}\.\d{2}$")
TASK_TOKEN_RE = re.compile(r"\b([A-Z]{3}\.\d{2})\b")
UCR_ID_RE = re.compile(r"^UCR-\d{2}$")
GATE_RANGE_RE = re.compile(r"^G([0-5])(?:→G([0-5]))?$")
GATE_LABEL_RE = re.compile(r"^G([0-5])$")
ROW_RE = re.compile(
    r"^\|\s*([A-Z]{3}\.\d{2})\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*([SMLX]+)\s*\|$"
)
TITLE_TASK_RE = re.compile(r"^([A-Z]{3}\.\d{2})\b")
TITLE_UCR_RE = re.compile(r"^(UCR-\d{2})\b")
UPSTREAM_RE = re.compile(r"•\s+([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
WAITS_ON_RE = re.compile(
    r"(?<![A-Za-z0-9_-])waits-on:[ \t]*([A-Za-z0-9._-]+)(?:[ \t]+(G[0-5])(?![A-Za-z0-9_-]))?",
    re.IGNORECASE,
)
WAITS_ON_TASK_RE = re.compile(r"^([A-Z]{3}\.\d{2})$")

ALLOWED_PROSE_DEPS = frozenset({
    ("GOV.08", "review rounds (§36)"),
    ("REL.07", "all underlying G3 evidence before qualification roll-up (§33.1)"),
})
VALID_DEP_TYPES = frozenset({"blocks", "parent-child", "related", "discovered-from"})

# Reviewed legacy G0 readiness bead that serves as the sole canonical `GOV.01 G0 readiness` node
# (no newer `readiness`-labeled replacement exists for `(GOV.01, 0)`).
REVIEWED_LEGACY_SOLE_READINESS = frozenset({"fos-4m5"})

# Reviewed historical G0 rows preserved in the export for audit history; never counted as canonical
# tasks and never permitted to fulfill canonical acceptance edges.
REVIEWED_HISTORICAL_LEGACY_IDS = frozenset({
    "fos-ga2",   # legacy LAB.01-ready superseded by fos-orevf
    "fos-8yw",   # legacy LAB.11-ready superseded by fos-t6oo6
    "fos-mvo",   # legacy LAB.02 pre-expansion row
    "fos-sau",   # legacy GOV.04 pre-expansion row
    "fos-9h0",   # legacy LAB.01 pre-expansion row
    "fos-pm1",   # legacy LAB.04 pre-expansion row
})


class GraphParseError(ValueError):
    """Raised on malformed plan task rows, malformed §33.1 tables, or malformed JSONL rows."""


def _reject_json_constant(token: str) -> object:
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


def _strict_json_loads(raw: str) -> object:
    _enforce_json_depth(raw)

    def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _git_source_identity(repo_root: Path) -> tuple[str, str]:
    rev = "unknown"
    tree = "unknown"
    for cmd, is_tree in ((["git", "rev-parse", "HEAD"], False), (["git", "rev-parse", "HEAD^{tree}"], True)):
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(repo_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                if is_tree:
                    tree = proc.stdout.strip()
                else:
                    rev = proc.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
    return rev, tree


def _fmt_node(key: tuple[str, int, str]) -> str:
    return f"{key[0]}@G{key[1]}:{key[2]}"


def parse_plan_tasks(plan_text: str) -> dict[str, dict[str, Any]]:
    """Extract §33.4 tasks and their declared direct dependencies and gate ranges from the plan."""
    match = re.search(r"^### 33\.4 Tasks\n(.*?)(?=^### 33\.5|^## 34\.|\Z)", plan_text, re.M | re.S)
    if match is None:
        raise GraphParseError("missing '### 33.4 Tasks' section")
    section = match.group(1)
    tasks: dict[str, dict[str, Any]] = {}
    for line_no, raw in enumerate(section.splitlines(), start=1):
        line = raw.strip()
        if not line.startswith("|") or line.startswith("| ID ") or line.startswith("|---"):
            continue
        rm = ROW_RE.match(line)
        if rm is None:
            raise GraphParseError(f"malformed §33.4 task row at section line {line_no}: {line}")
        tid, summary, dep_str, gate, size = rm.groups()
        if tid in tasks:
            raise GraphParseError(f"duplicate plan task {tid}")
        gm = GATE_RANGE_RE.match(gate.strip())
        if gm is None:
            raise GraphParseError(f"malformed gate range {gate!r} on {tid}")
        g_start = int(gm.group(1))
        g_end = int(gm.group(2)) if gm.group(2) is not None else g_start
        if g_end < g_start:
            raise GraphParseError(f"inverted gate range {gate!r} on {tid}")
        deps: list[str] = []
        ucr_deps: list[str] = []
        prose_deps: list[str] = []
        if dep_str not in ("—", "-", "none"):
            for token in (tok.strip() for tok in dep_str.split(",") if tok.strip()):
                if TASK_ID_RE.match(token):
                    if token == tid:
                        raise GraphParseError(f"self-dependency on {tid}")
                    if token in deps:
                        raise GraphParseError(f"duplicate dependency {token!r} on {tid}")
                    deps.append(token)
                elif UCR_ID_RE.match(token):
                    if token in ucr_deps:
                        raise GraphParseError(f"duplicate UCR dependency {token!r} on {tid}")
                    ucr_deps.append(token)
                elif (tid, token) in ALLOWED_PROSE_DEPS:
                    prose_deps.append(token)
                else:
                    raise GraphParseError(f"malformed dependency token {token!r} on {tid}")
        tasks[tid] = dict(
            id=tid,
            workstream=tid.split(".")[0],
            summary=summary,
            deps=deps,
            ucr_deps=ucr_deps,
            prose_deps=prose_deps,
            gate=gate,
            gate_start=g_start,
            gate_end=g_end,
            size=size,
        )
    if not tasks:
        raise GraphParseError("no tasks extracted from §33.4")
    for tid, row in tasks.items():
        for dep in row["deps"]:
            if dep not in tasks:
                raise GraphParseError(f"unknown dependency {dep!r} referenced by {tid}")
            if tasks[dep]["gate_start"] > row["gate_start"]:
                raise GraphParseError(
                    f"later-gate inversion: {tid} starts at G{row['gate_start']} "
                    f"but depends on {dep} starting at G{tasks[dep]['gate_start']}"
                )
    return tasks


def parse_plan_s331(plan_text: str, plan_tasks: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Dynamically parse §33.1 split tables, readiness/exception rules, and §33.2 gate/terminal tables."""
    m331 = re.search(r"^### 33\.1 .*?\n(.*?)(?=^### 33\.2 |\Z)", plan_text, re.M | re.S)
    if m331 is None:
        raise GraphParseError("missing '### 33.1' section in plan_text")
    s331 = m331.group(1)

    def _require_known_tasks(text: str, context: str, *, exclude: str | None = None) -> list[str]:
        tokens = TASK_TOKEN_RE.findall(text)
        unknown = [t for t in tokens if t not in plan_tasks]
        if unknown:
            raise GraphParseError(f"unknown task ID(s) {unknown} in {context}")
        return [t for t in tokens if t != exclude]

    def _extract_table(section_text: str, header_prefix: str, min_cols: int, label: str) -> list[list[str]]:
        start = section_text.find(header_prefix)
        if start == -1:
            raise GraphParseError(f"missing {label} table starting with {header_prefix!r}")
        end = section_text.find("\n\n", start)
        block = section_text[start : (end if end != -1 else len(section_text))]
        rows_out: list[list[str]] = []
        for ln in block.splitlines()[2:]:
            if not ln.strip().startswith("|"):
                continue
            cols = [c.strip() for c in ln.strip().strip("|").split("|")]
            if len(cols) < min_cols:
                raise GraphParseError(
                    f"malformed {label} table row (expected >= {min_cols} cols): {ln.strip()}"
                )
            rows_out.append(cols)
        if not rows_out:
            raise GraphParseError(f"empty {label} table starting with {header_prefix!r}")
        return rows_out

    # Table 1: arrow splits (first 4 rows at G0, remaining 5 rows at G1 per §33.1 prose).
    arrow_splits: list[dict[str, Any]] = []
    for idx, cols in enumerate(
        _extract_table(s331, "| Prerequisite | Evidence that unlocks consumers", 3, "§33.1")
    ):
        gate = 0 if idx < 4 else 1
        steps = [_require_known_tasks(part, f"§33.1 table 1 row {idx + 1}") for part in cols[0].split("→")]
        extra_col = _require_known_tasks(cols[2], f"§33.1 table 1 extra col row {idx + 1}")
        arrow_splits.append(dict(gate=gate, steps=steps, extra_col=extra_col, raw_arrow=cols[0]))

    # Table 2: additional acceptance rules.
    extra_rules: list[dict[str, Any]] = []
    for cols in _extract_table(s331, "| Gate and producer | Readiness consumed", 3, "§33.1"):
        gm = re.search(r"G([0-5])", cols[0])
        tm = TASK_TOKEN_RE.search(cols[0])
        if gm is None or tm is None:
            raise GraphParseError(f"malformed §33.1 table 2 row: {cols}")
        gate = int(gm.group(1))
        prod = tm.group(1)
        if prod not in plan_tasks:
            raise GraphParseError(f"unknown producer task {prod!r} in §33.1 table 2")
        is_split = "No early" not in cols[1]
        all_consumers_ready = (
            "All direct" in cols[1] or "every direct" in cols[1].lower()
        )
        ready_extra_consumers = _require_known_tasks(
            cols[1], f"§33.1 table 2 readiness col ({prod})", exclude=prod
        )
        extra_subjects = _require_known_tasks(
            cols[2], f"§33.1 table 2 subjects col ({prod})", exclude=prod
        )
        include_all_same_gate_consumers = "every G1 consumer" in cols[2]
        extra_rules.append(
            dict(
                gate=gate,
                producer=prod,
                is_split=is_split,
                all_consumers_ready=all_consumers_ready,
                ready_extra_consumers=ready_extra_consumers,
                extra_subjects=extra_subjects,
                include_all_same_gate_consumers=include_all_same_gate_consumers,
            )
        )

    # Table 3: checks that consume subjects they qualify.
    split_table3: list[dict[str, Any]] = []
    for cols in _extract_table(s331, "| Gate | Split producer | Extra integration subjects |", 3, "§33.1"):
        gm = re.search(r"G([0-5])", cols[0])
        tm = TASK_TOKEN_RE.search(cols[1])
        if gm is None or tm is None:
            raise GraphParseError(f"malformed §33.1 table 3 row: {cols}")
        prod = tm.group(1)
        if prod not in plan_tasks:
            raise GraphParseError(f"unknown producer task {prod!r} in §33.1 table 3")
        split_table3.append(
            dict(
                gate=int(gm.group(1)),
                producer=prod,
                extra_subjects=_require_known_tasks(cols[2], f"§33.1 table 3 ({prod})"),
            )
        )

    # Explicit prose exceptions parsed directly from §33.1 text.
    gov01_owner_readiness = (
        "every G0 consumer of `GOV.01` also takes its readiness evidence" in s331
    )
    nuc18_exception = (
        "`NUC.18` takes full `LAB.09` and is excluded from its subject list" in s331
    )
    rel07_exception = (
        "`REL.07` consumes the individual G3 results" in s331
        and "never takes its own verdict or the G3 verdict as an input" in s331
    )
    rel07_row = plan_tasks.get("REL.07")
    if rel07_row is not None and rel07_row.get("prose_deps") and not rel07_exception:
        raise GraphParseError(
            "REL.07 declares §33.1 prose dependency but §33.1 REL.07 exception prose was not found"
        )
    upstream_alternatives_rule = "**Upstream alternatives.**" in s331
    three_lab_gft03_rtm01 = (
        "Each of the three final lab checks feeding `GFT.03` consumes both full `GFT.03` and `RTM.01`"
        in s331
    )

    # Parse `LBC.07` G3 and `REL.05` G3 prose additions directly from §33.1!
    prose_g3_additions: list[tuple[str, int, list[str]]] = []
    m_lbc07 = re.search(r"`LBC\.07`[^\n]+G3 increment additionally consumes ([^\n]+?)\.\s", s331)
    if m_lbc07:
        prose_g3_additions.append(
            ("LBC.07", 3, _require_known_tasks(m_lbc07.group(1), "§33.1 LBC.07 G3 addition"))
        )
    m_rel05 = re.search(r"`REL\.05`[^\n]+then consumes ([^\n]+?)\s+at G3", s331)
    if m_rel05:
        prose_g3_additions.append(
            ("REL.05", 3, _require_known_tasks(m_rel05.group(1), "§33.1 REL.05 G3 addition"))
        )

    # Parse §33.2 gate headers and normative terminal-task table dynamically.
    m332 = re.search(r"^### 33\.2 Gates\n(.*?)(?=^### 33\.3 |\Z)", plan_text, re.M | re.S)
    if m332 is None:
        raise GraphParseError("missing '### 33.2 Gates' section in plan_text")
    s332 = m332.group(1)
    gates_found = sorted({int(g) for g in re.findall(r"^\*\*G([0-5])\s*—", s332, re.M)})
    required_gates = sorted(
        {gi for row in plan_tasks.values() for gi in range(row["gate_start"], row["gate_end"] + 1)}
    )
    missing_gates = sorted(set(required_gates) - set(gates_found))
    if missing_gates:
        raise GraphParseError(
            f"missing §33.2 gate header(s) for gates used in §33.4: {[f'G{g}' for g in missing_gates]}"
        )

    s332_terminals: list[tuple[str, int, str]] = []
    seen_s332_terminals: set[str] = set()
    for cols in _extract_table(s332, "| Final gate | Terminal tasks |", 2, "§33.2"):
        gm = GATE_LABEL_RE.match(cols[0])
        if gm is None:
            raise GraphParseError(f"malformed §33.2 terminal table gate cell: {cols[0]!r}")
        gi = int(gm.group(1))
        for tok in cols[1].split():
            if not TASK_ID_RE.match(tok):
                raise GraphParseError(f"malformed §33.2 terminal table task token: {tok!r}")
            if tok not in plan_tasks:
                raise GraphParseError(f"unknown §33.2 terminal table task: {tok!r}")
            if tok in seen_s332_terminals:
                raise GraphParseError(f"duplicate §33.2 terminal table task: {tok!r}")
            seen_s332_terminals.add(tok)
            s332_terminals.append((tok, gi, "full"))
    s332_terminals.sort()

    return dict(
        present=True,
        arrow_splits=arrow_splits,
        extra_rules=extra_rules,
        split_table3=split_table3,
        gov01_owner_readiness=gov01_owner_readiness,
        nuc18_exception=nuc18_exception,
        rel07_exception=rel07_exception,
        upstream_alternatives_rule=upstream_alternatives_rule,
        three_lab_gft03_rtm01=three_lab_gft03_rtm01,
        prose_g3_additions=prose_g3_additions,
        gates=gates_found,
        s332_terminals=s332_terminals,
    )


def derive_expected_canonical_graph(
    plan_tasks: dict[str, dict[str, Any]],
    s331: dict[str, Any],
) -> dict[str, Any]:
    """Independently derive all expected canonical nodes, internal edges, UCR edges, gates, and terminals."""
    # 1. Expected due increments: (tid, gate, "full")
    expected_full_nodes: set[tuple[str, int, str]] = set()
    for tid, row in plan_tasks.items():
        for gi in range(row["gate_start"], row["gate_end"] + 1):
            expected_full_nodes.add((tid, gi, "full"))

    # 2. Expected split (tid, gate) pairs from §33.1 tables.
    split_pairs: set[tuple[str, int]] = set()
    rdy_all_same_gate: set[tuple[str, int]] = set()
    rdy_specific: dict[tuple[str, int], set[str]] = defaultdict(set)

    if s331.get("present"):
        for row in s331["arrow_splits"]:
            gate = row["gate"]
            steps = row["steps"]
            for step in steps[:-1]:
                for prod in step:
                    split_pairs.add((prod, gate))
            for i in range(len(steps)):
                for j in range(i + 1, len(steps)):
                    for prod in steps[i]:
                        for cons in steps[j]:
                            rdy_specific[(prod, gate)].add(cons)
        if s331["gov01_owner_readiness"]:
            rdy_all_same_gate.add(("GOV.01", 0))
        for rule in s331["extra_rules"]:
            if rule["is_split"]:
                pair = (rule["producer"], rule["gate"])
                split_pairs.add(pair)
                if rule["all_consumers_ready"]:
                    rdy_all_same_gate.add(pair)
                for cons in rule["ready_extra_consumers"]:
                    rdy_specific[pair].add(cons)
        for row in s331["split_table3"]:
            pair = (row["producer"], row["gate"])
            split_pairs.add(pair)
            rdy_all_same_gate.add(pair)

    expected_rdy_nodes: set[tuple[str, int, str]] = {
        (tid, gi, "readiness") for (tid, gi) in split_pairs
    }
    expected_nodes = expected_full_nodes | expected_rdy_nodes

    # 3. Expected internal canonical edges with exact `(consumer, producer) -> role`.
    #    Keep GOV.01's 6 G0 Table-1 subjects separately tracked so both staged-at-G0 (1,260)
    #    and literal-arrow (1,266) are surfaced explicitly without ambiguity!
    edge_roles: dict[tuple[tuple[str, int, str], tuple[str, int, str]], str] = {}
    gov01_staged_at_g0_subjects: list[str] = []

    def _add_edge(
        consumer: tuple[str, int, str],
        producer: tuple[str, int, str],
        role: str,
    ) -> None:
        edge_roles.setdefault((consumer, producer), role)

    for tid, row in plan_tasks.items():
        g0, g1 = row["gate_start"], row["gate_end"]
        for gi in range(g0, g1 + 1):
            src = (tid, gi, "readiness") if (tid, gi) in split_pairs else (tid, gi, "full")
            if (tid, gi) in split_pairs:
                _add_edge((tid, gi, "full"), (tid, gi, "readiness"), "readiness_to_full")
            if gi > g0:
                _add_edge(src, (tid, gi - 1, "full"), "previous_increment")
            for dep in row["deps"]:
                dep_g = min(gi, plan_tasks[dep]["gate_end"])
                use_rdy = False
                if (dep, dep_g) in split_pairs and dep_g == gi:
                    if (dep, dep_g) in rdy_all_same_gate or tid in rdy_specific[(dep, dep_g)]:
                        use_rdy = True
                    if s331.get("nuc18_exception") and tid == "NUC.18" and dep == "LAB.09" and dep_g == 2:
                        use_rdy = False
                dep_node = (dep, dep_g, "readiness" if use_rdy else "full")
                role = (
                    "nuc18_full_lab09_exception"
                    if (tid == "NUC.18" and dep == "LAB.09" and dep_g == 2)
                    else ("direct_plan_dep_readiness" if use_rdy else "direct_plan_dep_full")
                )
                _add_edge(src, dep_node, role)

    if s331.get("present"):
        # Table 1 integration subjects onto full nodes of split pairs.
        for row in s331["arrow_splits"]:
            gate = row["gate"]
            steps = row["steps"]
            for i in range(len(steps) - 1):
                for prod in steps[i]:
                    full_node = (prod, gate, "full")
                    for j in range(i + 1, len(steps)):
                        for subj in steps[j]:
                            if prod == "GOV.01" and gate == 0 and subj != "GOV.05":
                                gov01_staged_at_g0_subjects.append(subj)
                                continue
                            _add_edge(full_node, (subj, gate, "full"), "arrow_integration_subject")
                    for subj in row["extra_col"]:
                        if plan_tasks[subj]["gate_start"] <= gate:
                            sg = min(gate, plan_tasks[subj]["gate_end"])
                            _add_edge(full_node, (subj, sg, "full"), "arrow_extra_subject")

        if s331["three_lab_gft03_rtm01"]:
            for lab_t in ("LAB.07", "LAB.09", "LAB.13"):
                _add_edge((lab_t, 1, "full"), ("GFT.03", 1, "full"), "lab_gft03_integration_subject")
                _add_edge((lab_t, 1, "full"), ("RTM.01", 1, "full"), "lab_rtm01_integration_subject")

        for rule in s331["extra_rules"]:
            gate = rule["gate"]
            prod = rule["producer"]
            for subj in rule["extra_subjects"]:
                sg = min(gate, plan_tasks[subj]["gate_end"])
                _add_edge((prod, gate, "full"), (subj, sg, "full"), "table2_integration_subject")
            if rule["include_all_same_gate_consumers"]:
                for tid, trow in plan_tasks.items():
                    if trow["gate_start"] <= gate <= trow["gate_end"] and prod in trow["deps"]:
                        _add_edge((prod, gate, "full"), (tid, gate, "full"), "table2_consumer_subject")

        for row in s331["split_table3"]:
            gate = row["gate"]
            prod = row["producer"]
            for tid, trow in plan_tasks.items():
                if trow["gate_start"] <= gate <= trow["gate_end"] and prod in trow["deps"]:
                    if s331.get("nuc18_exception") and tid == "NUC.18" and prod == "LAB.09" and gate == 2:
                        continue
                    _add_edge((prod, gate, "full"), (tid, gate, "full"), "table3_consumer_subject")
            for subj in row["extra_subjects"]:
                sg = min(gate, plan_tasks[subj]["gate_end"])
                _add_edge((prod, gate, "full"), (subj, sg, "full"), "table3_extra_subject")

        for prod, gate, subjs in s331["prose_g3_additions"]:
            for subj in subjs:
                sg = min(gate, plan_tasks[subj]["gate_end"])
                _add_edge((prod, gate, "full"), (subj, sg, "full"), "prose_g3_addition")

    # 4. Expected consumer -> UCR edges (at task's first gate, readiness side if split else full).
    expected_ucr_edges: set[tuple[tuple[str, int, str], str]] = set()
    for tid, row in plan_tasks.items():
        g0 = row["gate_start"]
        ph = "readiness" if (tid, g0) in split_pairs else "full"
        for ucr in row["ucr_deps"]:
            expected_ucr_edges.add(((tid, g0, ph), ucr))

    # 5. Expected terminal sets:
    #    (a) 42 §33.4 terminal tasks (zero direct §33.4 consumers) at their final gate — match `"terminal"` label 1-to-1!
    #    (b) 42 expanded canonical terminal nodes (zero expanded canonical consumers across all 1,260 edges).
    direct_dep_targets = {dep for row in plan_tasks.values() for dep in row["deps"]}
    expected_plan_terminals = sorted(
        (tid, row["gate_end"], "full")
        for tid, row in plan_tasks.items()
        if tid not in direct_dep_targets
    )
    if s331.get("present"):
        s332_terminals = s331.get("s332_terminals", [])
        if s332_terminals != expected_plan_terminals:
            missing_t = sorted(set(expected_plan_terminals) - set(s332_terminals))
            extra_t = sorted(set(s332_terminals) - set(expected_plan_terminals))
            raise GraphParseError(
                "§33.2 terminal table diverges from §33.4 leaves: "
                f"missing={[_fmt_node(k) for k in missing_t[:5]]} "
                f"unexpected={[_fmt_node(k) for k in extra_t[:5]]}"
            )
    has_consumer = {prod for (_cons, prod) in edge_roles}
    expected_expanded_terminals = sorted(n for n in expected_nodes if n not in has_consumer)

    # 6. Expected cumulative gate-exit attachments: every full due increment at G{k} + G{k-1}.
    expected_gate_increments: dict[int, set[tuple[str, int, str]]] = defaultdict(set)
    for node in expected_full_nodes:
        expected_gate_increments[node[1]].add(node)

    # 7. Expected REL.07 G3 non-blocking related inputs (all other G3 full increments).
    expected_rel07_g3_related = (
        sorted(n for n in expected_gate_increments.get(3, set()) if n[0] != "REL.07")
        if s331.get("rel07_exception") and ("REL.07", 3, "full") in expected_full_nodes
        else []
    )

    return dict(
        expected_nodes=expected_nodes,
        expected_full_nodes=expected_full_nodes,
        expected_rdy_nodes=expected_rdy_nodes,
        split_pairs=split_pairs,
        edge_roles=edge_roles,
        gov01_staged_at_g0_subjects=sorted(set(gov01_staged_at_g0_subjects)),
        expected_ucr_edges=expected_ucr_edges,
        expected_plan_terminals=expected_plan_terminals,
        expected_terminals=expected_expanded_terminals,
        expected_gate_increments=expected_gate_increments,
        expected_rel07_g3_related=expected_rel07_g3_related,
    )


def find_cycle(adj: dict[str, list[str]]) -> list[str] | None:
    """Return the first deterministic directed cycle path [a, ..., a] or None if acyclic."""
    color: dict[str, int] = {}
    stack: list[str] = []
    pos: dict[str, int] = {}

    for start in sorted(adj):
        if color.get(start, 0) != 0:
            continue
        iter_stack: list[tuple[str, int]] = [(start, 0)]
        color[start] = 1
        pos[start] = len(stack)
        stack.append(start)
        while iter_stack:
            node, idx = iter_stack[-1]
            neighbors = adj.get(node, ())
            if idx < len(neighbors):
                iter_stack[-1] = (node, idx + 1)
                nxt = neighbors[idx]
                state = color.get(nxt, 0)
                if state == 1:
                    return stack[pos[nxt] :] + [nxt]
                if state == 0:
                    color[nxt] = 1
                    pos[nxt] = len(stack)
                    stack.append(nxt)
                    iter_stack.append((nxt, 0))
            else:
                iter_stack.pop()
                color[node] = 2
                stack.pop()
                del pos[node]
    return None


def reachable(adj: dict[str, list[str]], start: str, target: str) -> bool:
    """Return True if `target` is reachable from `start` following directed edges."""
    seen = {start}
    queue = [start]
    while queue:
        cur = queue.pop()
        if cur == target:
            return True
        for nxt in adj.get(cur, ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return False


ASSIGN_SCRIPT_RE = re.compile(
    r"\bScript\s+(fos-[a-z0-9.-]+)\s+(?:joins\s+the\s+rows\s+for\s+([a-z0-9.-]+)\.|exercises\s+the\s+rows\s+together\b)"
)
ASSIGN_IN_RE = re.compile(r"\bIn\s+(fos-[a-z0-9.-]+)\s+account\s+for\s+every\s+listed\s+case\b")


def extract_declared_unit_assignments(
    beads: list[dict[str, Any]],
) -> tuple[dict[str, tuple[str, str | None]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Derive each work-unit's declared `(test_id, owner_parent_id)` independently of `dependencies` edges (`fos-m7arl`)."""
    by_id = {
        r["id"]: r
        for r in beads
        if isinstance(r, dict) and isinstance(r.get("id"), str)
    }
    test_ids = {
        bid
        for bid, r in by_id.items()
        if isinstance(r.get("title"), str)
        and (
            "Exercise the integrated contract" in r["title"]
            or "Run the independent readiness controls" in r["title"]
        )
    }
    assignments: dict[str, tuple[str, str | None]] = {}
    conflicts: list[dict[str, Any]] = []
    non_canonical_refs: list[dict[str, Any]] = []
    for row in sorted(beads, key=lambda x: str(x.get("id", ""))):
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            continue
        bid = row["id"]
        if bid in test_ids:
            continue
        notes = row.get("notes") if isinstance(row.get("notes"), str) else ""
        ac = row.get("acceptance_criteria") if isinstance(row.get("acceptance_criteria"), str) else ""
        ms = ASSIGN_SCRIPT_RE.findall(notes)
        mi = ASSIGN_IN_RE.findall(ac)
        tests_found = sorted({m[0] for m in ms} | set(mi))
        owners_found = sorted({m[1] for m in ms if m[1]})
        if len(tests_found) > 1 or len(owners_found) > 1:
            conflicts.append(
                dict(
                    unit=bid,
                    declared_tests=tests_found,
                    declared_owners=owners_found,
                    reason="conflicting_declared_assignment",
                )
            )
        elif len(tests_found) == 1:
            tid = tests_found[0]
            owner_id = owners_found[0] if owners_found else None
            if tid in test_ids or tid not in by_id:
                assignments[bid] = (tid, owner_id)
            else:
                non_canonical_refs.append(dict(unit=bid, target=tid, owner=owner_id))
    return assignments, conflicts, non_canonical_refs


def build_typed_bead_graph(
    beads: list[dict[str, Any]],
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, list[str]],
    dict[str, list[str]],
    dict[str, list[str]],
    list[tuple[str, str]],
]:
    """Build strictly separated `(by_id, blocks_adj, parent_adj, related_adj, dangling_edges)`."""
    by_id: dict[str, dict[str, Any]] = {}
    for row in beads:
        if not isinstance(row, dict):
            raise GraphParseError(f"bead entry must be a JSON object, got {type(row).__name__}")
        bid = row.get("id")
        if not isinstance(bid, str) or not bid or bid in by_id:
            raise GraphParseError(f"missing or duplicate bead id: {bid!r}")
        raw_deps = row.get("dependencies")
        if raw_deps is not None and not isinstance(raw_deps, list):
            raise GraphParseError(f"bead {bid!r} dependencies must be a list")
        raw_labels = row.get("labels")
        if raw_labels is not None and (
            not isinstance(raw_labels, list) or any(not isinstance(lbl, str) for lbl in raw_labels)
        ):
            raise GraphParseError(f"bead {bid!r} labels must be a list of strings")
        raw_title = row.get("title")
        if raw_title is not None and not isinstance(raw_title, str):
            raise GraphParseError(f"bead {bid!r} title must be a string")
        for text_field in ("status", "notes", "acceptance_criteria", "description"):
            raw_val = row.get(text_field)
            if raw_val is not None and not isinstance(raw_val, str):
                raise GraphParseError(f"bead {bid!r} {text_field} must be a string")
        raw_comments = row.get("comments")
        if raw_comments is not None and not isinstance(raw_comments, list):
            raise GraphParseError(f"bead {bid!r} comments must be a list")
        by_id[bid] = row

    blocks_adj: dict[str, list[str]] = {bid: [] for bid in by_id}
    parent_adj: dict[str, list[str]] = {bid: [] for bid in by_id}
    related_adj: dict[str, list[str]] = {bid: [] for bid in by_id}
    dangling: list[tuple[str, str]] = []

    for bid, row in by_id.items():
        b_set: set[str] = set()
        p_set: set[str] = set()
        r_set: set[str] = set()
        for dep in row.get("dependencies") or []:
            if not isinstance(dep, dict):
                raise GraphParseError(f"bead {bid!r} dependency entry must be a JSON object")
            dtype = dep.get("type")
            if not isinstance(dtype, str) or dtype not in VALID_DEP_TYPES:
                raise GraphParseError(f"bead {bid!r} has unknown or malformed dependency type: {dtype!r}")
            target = dep.get("depends_on_id")
            if not isinstance(target, str) or target not in by_id:
                dangling.append((bid, str(target)))
                continue
            if dtype == "blocks":
                b_set.add(target)
            elif dtype == "parent-child":
                p_set.add(target)
            elif dtype == "related":
                r_set.add(target)
        blocks_adj[bid] = sorted(b_set)
        parent_adj[bid] = sorted(p_set)
        related_adj[bid] = sorted(r_set)
    return by_id, blocks_adj, parent_adj, related_adj, dangling


def build_bead_graph(
    beads: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]], list[tuple[str, str]]]:
    """Legacy-compatible helper returning strictly `blocks`-only adjacency (`fos-m7arl`)."""
    by_id, blocks_adj, _parent_adj, _related_adj, dangling = build_typed_bead_graph(beads)
    return by_id, blocks_adj, dangling


def _legacy_joined_adj(
    blocks_adj: dict[str, list[str]], parent_adj: dict[str, list[str]]
) -> dict[str, list[str]]:
    return {bid: sorted(set(blocks_adj[bid]) | set(parent_adj[bid])) for bid in blocks_adj}


def extract_readiness_splits(
    beads: list[dict[str, Any]], adj: dict[str, list[str]]
) -> dict[str, Any]:
    """Verify every integration bead depends strictly via `blocks` on its exact same-gate readiness peer."""
    readiness_by_key: dict[tuple[str, int | None], list[str]] = defaultdict(list)
    integrations: list[tuple[tuple[str, int | None], str]] = []

    def _single_gate(row: dict[str, Any]) -> int | None:
        gates = [
            int(m.group(1))
            for lbl in (row.get("labels") or [])
            if isinstance(lbl, str) and (m := GATE_LABEL_RE.match(lbl))
        ]
        return gates[0] if len(gates) == 1 else None

    for row in beads:
        raw_labels = row.get("labels")
        labels = set(raw_labels) if isinstance(raw_labels, list) else set()
        title = row.get("title") if isinstance(row.get("title"), str) else ""
        tm = TITLE_TASK_RE.match(title)
        tid = tm.group(1) if tm else title
        gi = _single_gate(row)
        if "readiness" in labels or row["id"] in REVIEWED_LEGACY_SOLE_READINESS:
            readiness_by_key[(tid, gi)].append(row["id"])
        if "integration" in labels:
            integrations.append(((tid, gi), row["id"]))

    missing_peer: list[tuple[str, str]] = []
    disconnected: list[tuple[str, str, list[str]]] = []
    for (tid, gi), int_id in sorted(
        integrations, key=lambda item: (item[0][0], -1 if item[0][1] is None else item[0][1], item[1])
    ):
        peers = readiness_by_key.get((tid, gi), [])
        label_k = f"{tid}@G{gi}" if gi is not None else tid
        if not peers:
            missing_peer.append((label_k, int_id))
        elif not any(peer in adj.get(int_id, ()) for peer in peers):
            disconnected.append((label_k, int_id, peers))
    return dict(
        readiness_count=sum(len(v) for v in readiness_by_key.values()),
        integration_count=len(integrations),
        missing_peer=missing_peer,
        disconnected=disconnected,
        ok=not missing_peer and not disconnected and len(integrations) > 0,
    )


def verify_plan_vs_beads_legacy(
    plan_tasks: dict[str, dict[str, Any]],
    beads: list[dict[str, Any]],
) -> dict[str, Any]:
    """Pre-fos-m7arl prefix+joined-graph checker preserved strictly for old-vs-new delta comparison."""
    by_id, blocks_adj, parent_adj, _related_adj, dangling = build_typed_bead_graph(beads)
    joined_adj = _legacy_joined_adj(blocks_adj, parent_adj)
    cycle = find_cycle(joined_adj)

    task_to_beads: dict[str, list[str]] = defaultdict(list)
    for bid, row in by_id.items():
        raw_title = row.get("title")
        m = TITLE_TASK_RE.match(raw_title) if isinstance(raw_title, str) else None
        if m:
            task_to_beads[m.group(1)].append(bid)

    missing_subjects = sorted(tid for tid in plan_tasks if tid not in task_to_beads)
    reach_cache: dict[str, set[str]] = {}

    def _reach_set(start: str) -> set[str]:
        cached = reach_cache.get(start)
        if cached is not None:
            return cached
        seen = {start}
        stack = [start]
        while stack:
            cur = stack.pop()
            for nxt in joined_adj.get(cur, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        reach_cache[start] = seen
        return seen

    edge_failures: list[str] = []
    for tid, row in sorted(plan_tasks.items()):
        a_ids = task_to_beads.get(tid, [])
        for dep in row["deps"]:
            b_ids = task_to_beads.get(dep, [])
            if not a_ids or not b_ids:
                edge_failures.append(f"missing_endpoint:{tid}->{dep}")
                continue
            b_set = set(b_ids)
            if not any(_reach_set(a) & b_set for a in a_ids):
                edge_failures.append(f"missing_direction:{tid}->{dep}")

    e2e_beads = [
        row
        for row in beads
        if isinstance(row.get("title"), str) and "Exercise the integrated contract" in row["title"]
    ]
    e2e_orphans = sorted(
        row["id"]
        for row in e2e_beads
        if not any(d.get("type") == "blocks" for d in (row.get("dependencies") or []))
        or not any(d.get("type") == "parent-child" for d in (row.get("dependencies") or []))
    )
    ok = not cycle and not dangling and not missing_subjects and not edge_failures and not e2e_orphans
    return dict(
        judge="legacy_prefix_joined_graph",
        ok=ok,
        missing_subjects=missing_subjects,
        edge_failures=edge_failures[:10],
        e2e_orphans=e2e_orphans,
    )


def verify_plan_vs_beads(
    plan_tasks: dict[str, dict[str, Any]],
    beads: list[dict[str, Any]],
    plan_text: str | None = None,
    *,
    _precomputed_s331: dict[str, Any] | None = None,
    _precomputed_expected: dict[str, Any] | None = None,
    _precomputed_assignments: tuple[dict[str, tuple[str, str | None]], list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    reference_assignments: dict[str, tuple[str, str | None]] | None = None,
) -> dict[str, Any]:
    """Exact due-producer, split, gate, UCR, unit, and test-ownership graph verifier (`fos-m7arl`, `fos-zg4rt`).

    Never infers evidence from any bead's `status` field. Never lets `parent-child`, `related`,
    a title-prefix match on a non-canonical bead, or a wrong-phase/wrong-gate node fulfill an
    acceptance edge.
    """
    by_id, blocks_adj, parent_adj, related_adj, dangling = build_typed_bead_graph(beads)
    blocks_cycle = find_cycle(blocks_adj)
    joined_cycle = find_cycle(_legacy_joined_adj(blocks_adj, parent_adj))
    cycle = blocks_cycle or joined_cycle

    s331 = (
        _precomputed_s331
        if _precomputed_s331 is not None
        else (parse_plan_s331(plan_text, plan_tasks) if plan_text is not None else dict(present=False))
    )
    full_plan_mode = bool(s331.get("present"))

    def _single_gate_label(row: dict[str, Any]) -> int | None:
        gates = [
            int(m.group(1))
            for lbl in (row.get("labels") or [])
            if isinstance(lbl, str) and (m := GATE_LABEL_RE.match(lbl))
        ]
        return gates[0] if len(gates) == 1 else None

    # 1. Independently classify EVERY bead in the export by role and phase (ignoring `status`!).
    obs_nodes: dict[tuple[str, int, str], str] = {}
    duplicate_canonical_nodes: list[dict[str, Any]] = []
    malformed_canonical_nodes: list[dict[str, Any]] = []
    gate_exit_nodes: dict[int, str] = {}
    duplicate_gate_exits: list[dict[str, Any]] = []
    ucr_nodes: dict[str, str] = {}
    duplicate_ucr_nodes: list[dict[str, Any]] = []
    historical_legacy_ids: list[str] = []
    additional_work_ids: list[str] = []
    work_unit_ids: list[str] = []
    e2e_beads: list[dict[str, Any]] = []

    for bid, row in sorted(by_id.items()):
        lbls = set(row.get("labels") or []) if isinstance(row.get("labels"), list) else set()
        title = row.get("title") if isinstance(row.get("title"), str) else ""
        gi = _single_gate_label(row)

        if (
            ("gate-exit" in lbls and bool(lbls & {"plan-task", "gate-increment", "readiness", "work-unit"}))
            or (bool(lbls & {"plan-task", "gate-increment"}) and "readiness" in lbls)
            or ("readiness" in lbls and "integration" in lbls)
        ):
            malformed_canonical_nodes.append(
                dict(id=bid, labels=sorted(lbls), reason="conflicting_canonical_role_labels")
            )
            continue

        if "gate-exit" in lbls:
            if gi is None:
                malformed_canonical_nodes.append(dict(id=bid, reason="gate_exit_missing_single_gate_label"))
            elif gi in gate_exit_nodes:
                duplicate_gate_exits.append(dict(gate=f"G{gi}", existing=gate_exit_nodes[gi], duplicate=bid))
            else:
                gate_exit_nodes[gi] = bid
            continue

        um = TITLE_UCR_RE.match(title)
        if um is not None:
            uid = um.group(1)
            if uid in ucr_nodes:
                duplicate_ucr_nodes.append(dict(ucr=uid, existing=ucr_nodes[uid], duplicate=bid))
            else:
                ucr_nodes[uid] = bid
            continue

        if "Exercise the integrated contract" in title:
            e2e_beads.append(row)
            continue

        tm = TITLE_TASK_RE.match(title)
        if lbls & {"plan-task", "gate-increment"}:
            if tm is None or gi is None:
                malformed_canonical_nodes.append(dict(id=bid, title=title, reason="canonical_increment_missing_task_or_gate"))
            else:
                key = (tm.group(1), gi, "full")
                if key in obs_nodes:
                    duplicate_canonical_nodes.append(
                        dict(key=_fmt_node(key), existing=obs_nodes[key], duplicate=bid)
                    )
                else:
                    obs_nodes[key] = bid
            continue

        if "readiness" in lbls or bid in REVIEWED_LEGACY_SOLE_READINESS:
            if tm is None or gi is None:
                malformed_canonical_nodes.append(dict(id=bid, title=title, reason="canonical_readiness_missing_task_or_gate"))
            else:
                key = (tm.group(1), gi, "readiness")
                if key in obs_nodes:
                    duplicate_canonical_nodes.append(
                        dict(key=_fmt_node(key), existing=obs_nodes[key], duplicate=bid)
                    )
                else:
                    obs_nodes[key] = bid
            continue

        if bid in REVIEWED_HISTORICAL_LEGACY_IDS:
            historical_legacy_ids.append(bid)
        elif "work-unit" in lbls:
            work_unit_ids.append(bid)
        else:
            additional_work_ids.append(bid)

    canon_id_to_key = {bid: key for key, bid in obs_nodes.items()}

    # 2. Check node identity & completeness against §33.4 + §33.1.
    expected = (
        _precomputed_expected
        if _precomputed_expected is not None
        else derive_expected_canonical_graph(plan_tasks, s331)
    )
    if full_plan_mode:
        missing_nodes = sorted(expected["expected_nodes"] - set(obs_nodes))
        unexpected_nodes = sorted(set(obs_nodes) - expected["expected_nodes"])
    else:
        # Minimal synthetic unit-test plan without §33.1 tables: check every plan task's due
        # full increment exists uniquely, and preserve any explicit readiness peers.
        missing_nodes = sorted(expected["expected_full_nodes"] - set(obs_nodes))
        unexpected_nodes = sorted(
            k for k in obs_nodes if k[2] == "full" and k not in expected["expected_full_nodes"]
        )

    missing_subjects = sorted({tid for (tid, _g, _ph) in missing_nodes})

    # 3. Independently extract observed internal canonical `blocks` edges (NEVER parent-child / related!).
    obs_internal_edges: set[tuple[tuple[str, int, str], tuple[str, int, str]]] = set()
    for cons_key, cons_id in obs_nodes.items():
        for prod_id in blocks_adj.get(cons_id, ()):
            if prod_id in canon_id_to_key:
                obs_internal_edges.add((cons_key, canon_id_to_key[prod_id]))

    # 4. Compare expected vs observed internal canonical edges with exact (gate, role, consumer, producer)!
    edge_failures: list[str] = []
    structured_edge_mismatches: list[dict[str, Any]] = []

    if full_plan_mode:
        exp_edge_roles = expected["edge_roles"]
        exp_edge_set = set(exp_edge_roles)
        for cons_k, prod_k in sorted(exp_edge_set - obs_internal_edges):
            role = exp_edge_roles[(cons_k, prod_k)]
            # Diagnose wrong-phase (`readiness` vs `full`) or reversed edge explicitly!
            alt_phase = "readiness" if prod_k[2] == "full" else "full"
            alt_prod = (prod_k[0], prod_k[1], alt_phase)
            if (cons_k, alt_prod) in obs_internal_edges:
                kind = "wrong_phase_producer"
            elif (prod_k, cons_k) in obs_internal_edges:
                kind = "swapped_or_reversed_edge"
            elif (
                cons_k in obs_nodes
                and prod_k in obs_nodes
                and obs_nodes[prod_k] in parent_adj.get(obs_nodes[cons_k], ())
            ):
                kind = "parent_child_cannot_fulfill_blocks"
            elif (
                cons_k in obs_nodes
                and prod_k in obs_nodes
                and obs_nodes[prod_k] in related_adj.get(obs_nodes[cons_k], ())
            ):
                kind = "related_cannot_fulfill_blocks"
            else:
                kind = "missing_required_edge"
            rec = dict(
                kind=kind,
                gate=f"G{cons_k[1]}",
                role=role,
                consumer=_fmt_node(cons_k),
                producer=_fmt_node(prod_k),
            )
            structured_edge_mismatches.append(rec)
            edge_failures.append(
                f"{kind}:G{cons_k[1]}:{role}:{_fmt_node(cons_k)}->{_fmt_node(prod_k)}"
            )
        for cons_k, prod_k in sorted(obs_internal_edges - exp_edge_set):
            rec = dict(
                kind="unexpected_canonical_edge",
                gate=f"G{cons_k[1]}",
                role="unexpected",
                consumer=_fmt_node(cons_k),
                producer=_fmt_node(prod_k),
            )
            structured_edge_mismatches.append(rec)
            edge_failures.append(
                f"unexpected_canonical_edge:G{cons_k[1]}:{_fmt_node(cons_k)}->{_fmt_node(prod_k)}"
            )
    else:
        # Synthetic unit-test plan without §33.1 tables: verify direct `blocks` edge from each
        # exact `(tid, g)` canonical node to exact `(dep, min(g, dep_end))` (full or readiness)!
        for tid, row in sorted(plan_tasks.items()):
            for gi in range(row["gate_start"], row["gate_end"] + 1):
                src_k = (tid, gi, "readiness") if (tid, gi, "readiness") in obs_nodes else (tid, gi, "full")
                if src_k not in obs_nodes:
                    edge_failures.append(f"missing_endpoint:{tid}@G{gi}")
                    continue
                for dep in row["deps"]:
                    dg = min(gi, plan_tasks[dep]["gate_end"])
                    valid_targets = [
                        k for k in ((dep, dg, "full"), (dep, dg, "readiness")) if k in obs_nodes
                    ]
                    if not valid_targets:
                        edge_failures.append(f"missing_endpoint:{tid}->{dep}")
                        continue
                    src_id = obs_nodes[src_k]
                    if not any(obs_nodes[tk] in blocks_adj.get(src_id, ()) for tk in valid_targets):
                        edge_failures.append(f"missing_direction:{tid}->{dep}")
                        structured_edge_mismatches.append(
                            dict(
                                kind="missing_required_edge",
                                gate=f"G{gi}",
                                role="direct_plan_dep",
                                consumer=_fmt_node(src_k),
                                producer=f"{dep}@G{dg}",
                            )
                        )

    # 5. Readiness split validation strictly over `blocks_adj`.
    splits = extract_readiness_splits(beads, blocks_adj)

    # 6. Cumulative gate-exit validation (all 6 gates G0..G5, 315 due increments, 42 terminals),
    #    forward/backward traversal summaries, non-canonical gate blockers surfaced for owner
    #    reconciliation, explicit `GOV.01` staging at `fos-z4qz1`, `NUC.18` & `REL.07` exceptions!
    gate_failures: list[str] = []
    gov01_staging: dict[str, Any] = {}
    nuc18_check: dict[str, Any] = {}
    rel07_check: dict[str, Any] = {}
    ucr_edge_failures: list[str] = []
    observed_ucr_edges: set[tuple[tuple[str, int, str], str]] = set()
    observed_terminals: list[tuple[str, int, str]] = []
    terminal_label_mismatches: list[str] = []
    backward_gate_summary: dict[str, Any] = {}
    forward_canonical_orphans: list[str] = []
    non_canonical_gate_blockers: dict[str, list[str]] = {}

    for cons_k, cons_id in obs_nodes.items():
        for prod_id in blocks_adj.get(cons_id, ()):
            if prod_id in by_id:
                um = TITLE_UCR_RE.match(by_id[prod_id].get("title") or "")
                if um:
                    observed_ucr_edges.add((cons_k, um.group(1)))

    if full_plan_mode:
        # 6a. All 6 cumulative gate exits (`G0..G5`) — backward trace from each gate!
        gate_exit_id_set = set(gate_exit_nodes.values())
        for gi in s331["gates"]:
            if gi not in gate_exit_nodes:
                gate_failures.append(f"missing_gate_exit:G{gi}")
                continue
            g_id = gate_exit_nodes[gi]
            g_blocks = set(blocks_adj.get(g_id, ()))
            if gi > 0:
                prev_id = gate_exit_nodes.get(gi - 1)
                if prev_id is None or prev_id not in g_blocks:
                    gate_failures.append(f"missing_cumulative_gate_edge:G{gi}->G{gi - 1}")
            exp_incs = sorted(expected["expected_gate_increments"].get(gi, set()))
            present_incs = 0
            for inc_k in exp_incs:
                inc_id = obs_nodes.get(inc_k)
                if inc_id is None or inc_id not in g_blocks:
                    gate_failures.append(f"missing_gate_increment:G{gi}->{_fmt_node(inc_k)}")
                else:
                    present_incs += 1
            extra_blockers = sorted(
                b for b in g_blocks if b not in canon_id_to_key and b not in gate_exit_id_set
            )
            if extra_blockers:
                non_canonical_gate_blockers[f"G{gi}"] = extra_blockers
            backward_gate_summary[f"G{gi}"] = dict(
                gate_bead=g_id,
                expected_increments=len(exp_incs),
                observed_increments=present_incs,
                prior_gate_linked=(gi == 0 or gate_exit_nodes.get(gi - 1) in g_blocks),
                non_canonical_active_blockers=len(extra_blockers),
            )

        # Forward trace from every canonical node: every node feeds either another canonical node
        # or its due gate exit (zero unmapped canonical leaves!).
        obs_has_consumer = {prod for (_cons, prod) in obs_internal_edges}
        for ck, cid in sorted(obs_nodes.items()):
            fed_canon = ck in obs_has_consumer
            g_id = gate_exit_nodes.get(ck[1])
            fed_gate = g_id is not None and cid in blocks_adj.get(g_id, ())
            if not fed_canon and not fed_gate:
                forward_canonical_orphans.append(_fmt_node(ck))
                gate_failures.append(f"forward_unconsumed_canonical:{_fmt_node(ck)}")

        # 6b. 42 terminal attachments (both §33.4 direct-dep leaves & expanded-graph terminals)
        #     plus exact 1-to-1 `"terminal"` label verification on the 42 §33.4 final-gate leaves!
        observed_terminals = sorted(k for k in obs_nodes if k not in obs_has_consumer)
        for tk in sorted(set(observed_terminals) | set(expected["expected_plan_terminals"])):
            tid_bid = obs_nodes.get(tk)
            g_id = gate_exit_nodes.get(tk[1])
            if tid_bid is None or g_id is None or tid_bid not in blocks_adj.get(g_id, ()):
                gate_failures.append(f"unattached_terminal:{_fmt_node(tk)}->G{tk[1]}")
        labeled_terminals = sorted(
            k for k, bid in obs_nodes.items() if "terminal" in (by_id[bid].get("labels") or [])
        )
        expected_labeled_terminals = expected["expected_plan_terminals"]
        if labeled_terminals != expected_labeled_terminals:
            for k in sorted(set(expected_labeled_terminals) - set(labeled_terminals)):
                terminal_label_mismatches.append(f"missing_terminal_label:{_fmt_node(k)}")
            for k in sorted(set(labeled_terminals) - set(expected_labeled_terminals)):
                terminal_label_mismatches.append(f"unexpected_terminal_label:{_fmt_node(k)}")

        # 6c. `GOV.01` G0 staging resolution at `fos-z4qz1`.
        g0_gate_id = gate_exit_nodes.get(0)
        g0_gate_blocks = set(blocks_adj.get(g0_gate_id, ())) if g0_gate_id else set()
        staged_subjs = expected["gov01_staged_at_g0_subjects"]
        staged_present_on_g0 = sorted(
            t for t in staged_subjs if obs_nodes.get((t, 0, "full")) in g0_gate_blocks
        )
        staged_missing_on_g0 = sorted(set(staged_subjs) - set(staged_present_on_g0))
        gov01_consumers_use_readiness = all(
            ((tid, 0, "readiness" if (tid, 0) in expected["split_pairs"] else "full"), ("GOV.01", 0, "readiness"))
            in obs_internal_edges
            for tid, trow in plan_tasks.items()
            if trow["gate_start"] == 0 and "GOV.01" in trow["deps"]
        )
        gov01_full_on_g0 = obs_nodes.get(("GOV.01", 0, "full")) in g0_gate_blocks
        gov01_staging = dict(
            g0_gate_bead=g0_gate_id,
            gov01_full_required_at_g0=gov01_full_on_g0,
            owner_decision_g0_consumers_use_readiness=gov01_consumers_use_readiness,
            staged_table1_subjects=staged_subjs,
            staged_subjects_required_at_g0=staged_present_on_g0,
            staged_subjects_missing_at_g0=staged_missing_on_g0,
            canonical_internal_edges_staged=len(expected["edge_roles"]),
            canonical_internal_edges_literal_table1=len(expected["edge_roles"]) + len(staged_subjs),
            ambiguity_resolved_explicitly=True,
            ok=gov01_full_on_g0 and gov01_consumers_use_readiness and not staged_missing_on_g0,
        )
        if not gov01_staging["ok"]:
            gate_failures.append(f"gov01_staging_broken:{staged_missing_on_g0}")

        # 6d. `NUC.18` G2 split exception check.
        nuc18_takes_full_lab09 = (
            (("NUC.18", 2, "full"), ("LAB.09", 2, "full")) in obs_internal_edges
        )
        nuc18_not_readiness_lab09 = (
            (("NUC.18", 2, "full"), ("LAB.09", 2, "readiness")) not in obs_internal_edges
        )
        lab09_excludes_nuc18 = (
            (("LAB.09", 2, "full"), ("NUC.18", 2, "full")) not in obs_internal_edges
        )
        nuc18_check = dict(
            nuc18_takes_full_lab09_g2=nuc18_takes_full_lab09,
            nuc18_avoids_readiness_lab09_g2=nuc18_not_readiness_lab09,
            lab09_g2_full_excludes_nuc18=lab09_excludes_nuc18,
            ok=nuc18_takes_full_lab09 and nuc18_not_readiness_lab09 and lab09_excludes_nuc18,
        )
        if not nuc18_check["ok"]:
            gate_failures.append("nuc18_lab09_g2_exception_violated")

        # 6e. `REL.07` G3 special exception check.
        rel07_id = obs_nodes.get(("REL.07", 3, "full"))
        g2_id = gate_exit_nodes.get(2)
        g3_id = gate_exit_nodes.get(3)
        rel07_blocks = set(blocks_adj.get(rel07_id, ())) if rel07_id else set()
        rel07_related = {
            canon_id_to_key[x]
            for x in (related_adj.get(rel07_id, ()) if rel07_id else ())
            if x in canon_id_to_key
        }
        exp_rel07_rel = set(expected["expected_rel07_g3_related"])
        rel07_missing_rel = sorted(_fmt_node(k) for k in (exp_rel07_rel - rel07_related))
        rel07_ok = (
            rel07_id is not None
            and g2_id in rel07_blocks
            and g3_id not in rel07_blocks
            and rel07_id not in rel07_blocks
            and not rel07_missing_rel
        )
        rel07_check = dict(
            rel07_bead=rel07_id,
            blocks_g2_exit=g2_id in rel07_blocks,
            excludes_self_and_g3_exit=(rel07_id not in rel07_blocks and g3_id not in rel07_blocks),
            related_g3_inputs_expected=len(exp_rel07_rel),
            related_g3_inputs_observed=len(rel07_related & exp_rel07_rel),
            missing_related_g3_inputs=rel07_missing_rel[:10],
            ok=rel07_ok,
        )
        if not rel07_ok:
            gate_failures.append(
                f"rel07_g3_exception_violated:missing_related={rel07_missing_rel[:3]}"
            )

        # 6f. Consumer -> UCR edges (all 61 exact matches!).
        exp_ucr = expected["expected_ucr_edges"]
        for cons_k, uid in sorted(exp_ucr - observed_ucr_edges):
            ucr_edge_failures.append(f"missing_ucr_edge:{_fmt_node(cons_k)}->{uid}")
        for cons_k, uid in sorted(observed_ucr_edges - exp_ucr):
            ucr_edge_failures.append(f"unexpected_ucr_edge:{_fmt_node(cons_k)}->{uid}")
    else:
        # Minimal synthetic plan: still verify any declared UCR edges exist strictly via `blocks`.
        exp_ucr = expected["expected_ucr_edges"]
        for cons_k, uid in sorted(exp_ucr - observed_ucr_edges):
            ucr_edge_failures.append(f"missing_ucr_edge:{_fmt_node(cons_k)}->{uid}")

    # 7. Integrated-contract e2e test ownership, full declared unit coverage, and work-unit parent integrity.
    children_by_parent: dict[str, set[str]] = defaultdict(set)
    for bid, parents in parent_adj.items():
        for p in parents:
            children_by_parent[p].add(bid)

    rev_blocks_adj: dict[str, list[str]] = defaultdict(list)
    for src_id, dsts in blocks_adj.items():
        for dst_id in dsts:
            rev_blocks_adj[dst_id].append(src_id)

    all_test_ids = {r["id"] for r in e2e_beads} | {
        bid
        for bid, row in by_id.items()
        if isinstance(row.get("title"), str) and "Run the independent readiness controls" in row["title"]
    }

    e2e_failures: list[str] = []
    structured_e2e_mismatches: list[dict[str, Any]] = []
    e2e_parents_seen: dict[str, str] = {}
    for row in sorted(e2e_beads, key=lambda r: r["id"]):
        bid = row["id"]
        parents = parent_adj.get(bid, [])
        if len(parents) != 1 or parents[0] not in canon_id_to_key:
            e2e_failures.append(f"e2e_invalid_parent:{bid}:parents={parents}")
            continue
        pid = parents[0]
        p_key = canon_id_to_key[pid]
        title = row.get("title") or ""
        tm = TITLE_TASK_RE.match(title)
        r_gi = _single_gate_label(row)
        if tm is None or tm.group(1) != p_key[0]:
            e2e_failures.append(
                f"e2e_wrong_parent_task:{bid}:self={tm.group(1) if tm else None}:parent={_fmt_node(p_key)}"
            )
            continue
        if r_gi != p_key[1]:
            e2e_failures.append(
                f"e2e_wrong_parent_gate:{bid}:self=G{r_gi}:parent={_fmt_node(p_key)}"
            )
            continue
        if pid in e2e_parents_seen:
            e2e_failures.append(f"e2e_duplicate_owner:{bid}:parent={pid}:existing={e2e_parents_seen[pid]}")
            continue
        e2e_parents_seen[pid] = bid

        # Must `blocks`-depend on at least one sibling under the SAME parent (or, if parent has
        # no sibling work-units in synthetic unit fixtures, at least directly `blocks` its parent).
        b_targets = set(blocks_adj.get(bid, ()))
        sib_wu = {
            k
            for k in children_by_parent.get(pid, set())
            if k != bid and "work-unit" in (by_id[k].get("labels") or [])
        }
        if sib_wu:
            if not (b_targets & sib_wu):
                e2e_failures.append(f"e2e_missing_sibling_work_unit_block:{bid}:parent={pid}")
        elif not b_targets:
            e2e_failures.append(f"e2e_missing_blocks:{bid}:parent={pid}")

    # 7b. Full declared unit coverage (`fos-m7arl`, `fos-zg4rt`):
    # Derive each work-unit's assigned test independently from notes/acceptance_criteria and verify
    # BOTH forward `blocks` reachability (test -> unit) and reverse `blocks` reachability (unit -> test),
    # plus owner consistency and optional reference assignment parity.
    declared_assignments, assignment_conflicts, non_canonical_script_refs = (
        _precomputed_assignments
        if _precomputed_assignments is not None
        else extract_declared_unit_assignments(beads)
    )
    for conf in assignment_conflicts:
        msg = f"e2e_assignment_conflict:{conf['unit']}:tests={conf['declared_tests']}:owners={conf['declared_owners']}"
        e2e_failures.append(msg)
        structured_e2e_mismatches.append(dict(conf, code="e2e_assignment_conflict"))

    assigned_direct = 0
    assigned_transitive = 0
    assigned_verified = 0
    e2e_id_set = {r["id"] for r in e2e_beads}
    e2e_assigned_direct = 0
    e2e_assigned_transitive = 0
    e2e_assigned_verified = 0
    fwd_reach_cache: dict[str, set[str]] = {}

    def _fwd_reachable_set(start: str) -> set[str]:
        cached = fwd_reach_cache.get(start)
        if cached is not None:
            return cached
        seen = {start}
        stack = [start]
        while stack:
            cur = stack.pop()
            for nxt in blocks_adj.get(cur, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        fwd_reach_cache[start] = seen
        return seen

    for unit_id, (test_id, decl_owner) in sorted(declared_assignments.items()):
        if test_id not in all_test_ids:
            msg = f"e2e_assigned_test_invalid:{test_id}:owner={decl_owner}:unit={unit_id}"
            e2e_failures.append(msg)
            structured_e2e_mismatches.append(dict(code="e2e_assigned_test_invalid", test=test_id, owner=decl_owner, unit=unit_id))
            continue
        test_parents = parent_adj.get(test_id, [])
        actual_owner = test_parents[0] if len(test_parents) == 1 else None
        if decl_owner is not None and actual_owner != decl_owner:
            actual_disp = actual_owner if actual_owner is not None else test_parents
            msg = f"e2e_assignment_owner_mismatch:{test_id}:declared={decl_owner}:actual={actual_disp}:unit={unit_id}"
            e2e_failures.append(msg)
            structured_e2e_mismatches.append(
                dict(code="e2e_assignment_owner_mismatch", test=test_id, declared_owner=decl_owner, actual_owner=actual_disp, unit=unit_id)
            )
            continue
        unit_parents = parent_adj.get(unit_id, [])
        if decl_owner is not None and (len(unit_parents) != 1 or unit_parents[0] != decl_owner):
            unit_parent_disp = unit_parents[0] if len(unit_parents) == 1 else unit_parents
            msg = f"e2e_unit_owner_mismatch:{test_id}:declared={decl_owner}:unit_parent={unit_parent_disp}:unit={unit_id}"
            e2e_failures.append(msg)
            structured_e2e_mismatches.append(
                dict(code="e2e_unit_owner_mismatch", test=test_id, declared_owner=decl_owner, unit_parent=unit_parent_disp, unit=unit_id)
            )
            continue

        fwd_ok = unit_id in _fwd_reachable_set(test_id)
        rev_ok = reachable(rev_blocks_adj, unit_id, test_id)
        if not (fwd_ok and rev_ok):
            owner_lbl = decl_owner or actual_owner or "unknown"
            msg = f"e2e_unreachable_assigned_unit:{test_id}:owner={owner_lbl}:unit={unit_id}"
            e2e_failures.append(msg)
            structured_e2e_mismatches.append(
                dict(
                    code="e2e_unreachable_assigned_unit",
                    test=test_id,
                    owner=owner_lbl,
                    unit=unit_id,
                    forward_reachable=fwd_ok,
                    reverse_reachable=rev_ok,
                )
            )
            continue
        assigned_verified += 1
        is_direct = unit_id in set(blocks_adj.get(test_id, ()))
        if is_direct:
            assigned_direct += 1
        else:
            assigned_transitive += 1
        if test_id in e2e_id_set:
            e2e_assigned_verified += 1
            if is_direct:
                e2e_assigned_direct += 1
            else:
                e2e_assigned_transitive += 1

    if reference_assignments is not None:
        for unit_id, ref_val in sorted(reference_assignments.items()):
            obs_val = declared_assignments.get(unit_id)
            if obs_val != ref_val:
                msg = f"e2e_assignment_drifted_from_reference:{unit_id}:expected={ref_val}:observed={obs_val}"
                e2e_failures.append(msg)
                structured_e2e_mismatches.append(
                    dict(code="e2e_assignment_drifted_from_reference", unit=unit_id, expected=list(ref_val), observed=list(obs_val) if obs_val else None)
                )

    # 7c. Dynamically reconcile unassigned siblings under canonical parents that own an integrated test
    # (`fos-m7arl` AC #5: e.g. closed GFT.01 siblings `fos-58ky4` and `fos-zfp6a` — never force synthetic links
    # and never grandfather by ID; recomputed dynamically from the current queue!).
    unassigned_siblings_reconciliation: list[dict[str, Any]] = []
    for pid, e2e_id in sorted(e2e_parents_seen.items()):
        p_key = canon_id_to_key[pid]
        for sib_id in sorted(children_by_parent.get(pid, set())):
            if sib_id == e2e_id or sib_id in declared_assignments:
                continue
            sib_row = by_id[sib_id]
            sib_lbls = set(sib_row.get("labels") or [])
            if "work-unit" not in sib_lbls:
                continue
            on_path = reachable(blocks_adj, e2e_id, sib_id)
            if not on_path:
                consumers: list[str] = []
                if p_key[0] == "GFT.01":
                    consumers = [
                        "scripts/test_graft_spec.py (GraftSpec.test_fos_boot_consumes_only_generated_tables, test_layout_probe_blocks_compiler_buffer_and_cross_libc_divergence)",
                        "registry-check --test graft",
                        "FRM.02 / FRM.03 QEMU boot matrices",
                    ]
                else:
                    consumers = [f"{p_key[0]} G{p_key[1]} gate checks"]
                unassigned_siblings_reconciliation.append(
                    dict(
                        unit=sib_id,
                        parent=pid,
                        task=p_key[0],
                        gate=f"G{p_key[1]}",
                        status=sib_row.get("status"),
                        integrated_test=e2e_id,
                        declared_assignment=None,
                        on_e2e_blocks_path=False,
                        synthetic_link_forced=False,
                        consuming_gate_and_tests=consumers,
                    )
                )

    work_unit_failures: list[str] = []
    for wuid in work_unit_ids:
        parents = parent_adj.get(wuid, [])
        if len(parents) > 1:
            work_unit_failures.append(f"work_unit_multiple_parents:{wuid}:{parents}")
        elif len(parents) == 1:
            pid = parents[0]
            tm_w = TITLE_TASK_RE.match(by_id[wuid].get("title") or "")
            tm_p = TITLE_TASK_RE.match(by_id[pid].get("title") or "")
            if tm_w and tm_p and tm_w.group(1) != tm_p.group(1):
                work_unit_failures.append(
                    f"work_unit_task_parent_mismatch:{wuid}:{tm_w.group(1)}!=parent:{pid}:{tm_p.group(1)}"
                )

    waits_on_failures = check_waits_on_prerequisites(beads, by_id, blocks_adj, obs_nodes)

    # 8. Determine exact `first_failing_path` in deterministic priority order!
    first_failing_path: str | None = None
    if cycle is not None:
        first_failing_path = "cycle:" + " -> ".join(cycle)
    elif dangling:
        first_failing_path = f"dangling:{dangling[0][0]} -> {dangling[0][1]}"
    elif malformed_canonical_nodes:
        first_failing_path = f"malformed_canonical:{malformed_canonical_nodes[0]}"
    elif duplicate_canonical_nodes:
        first_failing_path = f"duplicate_canonical:{duplicate_canonical_nodes[0]['key']}"
    elif duplicate_gate_exits:
        first_failing_path = f"duplicate_gate_exit:{duplicate_gate_exits[0]['gate']}"
    elif duplicate_ucr_nodes:
        first_failing_path = f"duplicate_ucr:{duplicate_ucr_nodes[0]['ucr']}"
    elif missing_nodes:
        first_failing_path = f"missing_canonical_node:{_fmt_node(missing_nodes[0])}"
    elif unexpected_nodes:
        first_failing_path = f"unexpected_canonical_node:{_fmt_node(unexpected_nodes[0])}"
    elif edge_failures:
        first_failing_path = edge_failures[0]
    elif not splits["ok"] and (full_plan_mode or splits["integration_count"] > 0):
        first_failing_path = f"readiness_split:{splits['missing_peer'] or splits['disconnected']}"
    elif gate_failures:
        first_failing_path = gate_failures[0]
    elif terminal_label_mismatches:
        first_failing_path = terminal_label_mismatches[0]
    elif ucr_edge_failures:
        first_failing_path = ucr_edge_failures[0]
    elif e2e_failures:
        first_failing_path = e2e_failures[0]
    elif work_unit_failures:
        first_failing_path = work_unit_failures[0]
    elif waits_on_failures:
        first_failing_path = waits_on_failures[0]

    direct_edges = sum(len(r["deps"]) for r in plan_tasks.values())
    return dict(
        ok=first_failing_path is None,
        exact_mode=full_plan_mode,
        plan_tasks=len(plan_tasks),
        workstreams=len({r["workstream"] for r in plan_tasks.values()}),
        due_increments_expected=len(expected["expected_full_nodes"]),
        due_increments_observed=len([k for k in obs_nodes if k[2] == "full"]),
        readiness_splits_expected=len(expected["expected_rdy_nodes"]),
        readiness_splits_observed=len([k for k in obs_nodes if k[2] == "readiness"]),
        beads_total=len(beads),
        canonical_nodes_total=len(obs_nodes),
        historical_legacy_preserved=len(historical_legacy_ids),
        additional_work_preserved=len(additional_work_ids),
        work_units_total=len(work_unit_ids),
        blocks_edges_total=sum(len(v) for v in blocks_adj.values()),
        parent_child_edges_total=sum(len(v) for v in parent_adj.values()),
        related_edges_total=sum(len(v) for v in related_adj.values()),
        direct_plan_edges=direct_edges,
        canonical_internal_edges_expected=len(expected["edge_roles"]),
        canonical_internal_edges_observed=len(obs_internal_edges),
        ucr_nodes_observed=len(ucr_nodes),
        ucr_edges_expected=len(expected["expected_ucr_edges"]),
        ucr_edges_observed=len(observed_ucr_edges),
        gate_exits_observed=len(gate_exit_nodes),
        terminal_attachments_expected=len(expected["expected_terminals"]) if full_plan_mode else 0,
        terminal_attachments_observed=len(observed_terminals),
        dangling_edges=dangling,
        cycle=cycle,
        missing_subjects=missing_subjects,
        missing_canonical_nodes=[_fmt_node(k) for k in missing_nodes[:10]],
        unexpected_canonical_nodes=[_fmt_node(k) for k in unexpected_nodes[:10]],
        duplicate_canonical_nodes=duplicate_canonical_nodes[:10],
        edge_failures=edge_failures[:15],
        edge_failures_total=len(edge_failures),
        structured_edge_mismatches=structured_edge_mismatches[:15],
        readiness_splits=splits,
        gate_failures=gate_failures[:15],
        terminal_label_mismatches=terminal_label_mismatches[:10],
        ucr_edge_failures=ucr_edge_failures[:15],
        gov01_staging=gov01_staging,
        nuc18_exception=nuc18_check,
        rel07_exception=rel07_check,
        backward_gate_summary=backward_gate_summary,
        forward_canonical_orphans=forward_canonical_orphans[:15],
        non_canonical_gate_blockers=non_canonical_gate_blockers,
        e2e_script_beads=len(e2e_beads),
        e2e_orphans=e2e_failures[:15],
        e2e_failures=e2e_failures[:15],
        structured_e2e_mismatches=structured_e2e_mismatches[:15],
        assigned_units_total=len(declared_assignments),
        assigned_units_direct=assigned_direct,
        assigned_units_transitive=assigned_transitive,
        assigned_units_verified=assigned_verified,
        integrated_assigned_units=e2e_assigned_verified,
        integrated_assigned_direct=e2e_assigned_direct,
        integrated_assigned_transitive=e2e_assigned_transitive,
        assignment_conflicts=assignment_conflicts,
        unassigned_siblings_reconciliation=unassigned_siblings_reconciliation,
        work_unit_failures=work_unit_failures[:15],
        waits_on_failures=waits_on_failures[:15],
        first_failing_path=first_failing_path,
        first_mismatch=first_failing_path,
    )


def check_waits_on_prerequisites(
    beads: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    blocks_adj: dict[str, list[str]],
    obs_nodes: dict[tuple[str, int, str], str],
) -> list[str]:
    """Fail when an open bead's notes or comments declare `waits-on: <id>` for a
    prerequisite that the `blocks` graph places at or after that bead (`fos-dst8j`).

    Requires the explicit structured `waits-on:` marker (never plain prose mentions).
    Closed beads are skipped so historical comments remain auditable without false hits.
    """
    failures: list[str] = []
    for row in sorted(beads, key=lambda r: str(r.get("id") or "")):
        if (row.get("status") or "open") == "closed":
            continue
        bid = str(row.get("id") or "")
        if not bid:
            continue
        sources: list[str] = []
        notes = row.get("notes")
        if isinstance(notes, str) and notes:
            sources.append(notes)
        comments = row.get("comments")
        if isinstance(comments, list):
            for entry in comments:
                if isinstance(entry, str) and entry:
                    sources.append(entry)
                elif isinstance(entry, dict):
                    for key in ("text", "body"):
                        txt = entry.get(key)
                        if isinstance(txt, str) and txt:
                            sources.append(txt)
        if not sources:
            continue
        gate_nums = [
            int(m.group(1))
            for lbl in (row.get("labels") or [])
            if isinstance(lbl, str) and (m := GATE_LABEL_RE.match(lbl))
        ]
        seen_targets: set[str] = set()
        for text in sources:
            for match in WAITS_ON_RE.finditer(text):
                raw_tok = match.group(1).strip().rstrip(".,;:")
                gate_tok = match.group(2)
                targets: list[str] = []
                if raw_tok in by_id:
                    targets.append(raw_tok)
                elif tm := WAITS_ON_TASK_RE.match(raw_tok.upper()):
                    t_code = tm.group(1)
                    t_gate = int(gate_tok[1]) if gate_tok is not None else None
                    for (ntask, ngate, _nrole), nid in sorted(obs_nodes.items()):
                        if ntask != t_code:
                            continue
                        if t_gate is not None and ngate != t_gate:
                            continue
                        if t_gate is None and gate_nums and ngate not in gate_nums:
                            continue
                        targets.append(nid)
                for target_id in targets:
                    if target_id in seen_targets:
                        continue
                    seen_targets.add(target_id)
                    if target_id == bid:
                        failures.append(f"waits_on_self:{bid}:waits-on:{target_id}")
                    elif reachable(blocks_adj, target_id, bid):
                        failures.append(f"waits_on_inversion:{bid}:waits-on:{target_id}")
    return failures


def verify_ucr_reciprocal_links(
    beads: list[dict[str, Any]],
    projects_dir: Path,
    override_producers: dict[tuple[str, str], str] | None = None,
) -> dict[str, Any]:
    """Verify every UCR handoff bead's upstream producer beads exist and reciprocally cite it."""
    ucrs = [
        row
        for row in beads
        if isinstance(row, dict)
        and isinstance(row.get("title"), str)
        and TITLE_UCR_RE.match(row["title"])
    ]
    links_checked = 0
    verified = 0
    failures: list[str] = []
    cache: dict[Path, dict[str, str] | str] = {}
    projects_root = projects_dir.resolve()

    def _safe_beads_path(repo_name: str) -> Path | None:
        if not repo_name or repo_name in (".", "..") or "/" in repo_name or "\\" in repo_name:
            return None
        repo_dir = projects_root / repo_name
        beads_dir = repo_dir / ".beads"
        jp = beads_dir / "issues.jsonl"
        try:
            if repo_dir.is_symlink() or beads_dir.is_symlink() or jp.is_symlink():
                return None
            resolved_jp = jp.resolve()
            if not resolved_jp.is_relative_to(projects_root):
                return None
        except OSError:
            return None
        return jp

    def _has_exact_token(text: str, tok: str) -> bool:
        return bool(re.search(rf"(?<![A-Za-z0-9_-]){re.escape(tok)}(?![A-Za-z0-9_-])", text))

    def lookup(repo: str, pid: str) -> tuple[str | None, str | None]:
        if override_producers is not None:
            return override_producers.get((repo, pid)), None
        repo_names = [repo]
        if repo == "fastmcp_rust":
            repo_names.append("fastmcp_rust-relwave")
        saw_unsafe = False
        for rname in repo_names:
            jp = _safe_beads_path(rname)
            if jp is None:
                saw_unsafe = True
                continue
            if not jp.is_file():
                continue
            if jp not in cache:
                idx: dict[str, str] = {}
                try:
                    with jp.open(encoding="utf-8") as fh:
                        for line_no, line in enumerate(fh, start=1):
                            if not line.strip():
                                continue
                            obj = _strict_json_loads(line)
                            if not isinstance(obj, dict):
                                raise ValueError(f"line {line_no} is not a JSON object")
                            oid = obj.get("id")
                            if isinstance(oid, str) and oid:
                                if oid in idx:
                                    raise ValueError(f"duplicate producer bead id {oid!r} at line {line_no}")
                                idx[oid] = line
                    cache[jp] = idx
                except (OSError, UnicodeError, ValueError) as exc:
                    cache[jp] = f"corrupt_or_unreadable_producer:{rname}:{exc}"
            cached = cache[jp]
            if isinstance(cached, str):
                return None, cached
            if pid in cached:
                return cached[pid], None
        if saw_unsafe:
            return None, f"unsafe_producer_path:{repo}/{pid}"
        return None, None

    for row in sorted(ucrs, key=lambda r: r["title"]):
        ucr_id = TITLE_UCR_RE.match(row["title"]).group(1)
        bid = row.get("id")
        if not isinstance(bid, str) or not bid:
            failures.append(f"malformed_ucr_row:{ucr_id}")
            continue
        desc = row.get("description")
        matches = UPSTREAM_RE.findall(desc) if isinstance(desc, str) else []
        if not matches:
            failures.append(f"no_upstream_links:{bid}:{ucr_id}")
            continue
        seen_links: set[tuple[str, str]] = set()
        for repo, pid in matches:
            if (repo, pid) in seen_links:
                failures.append(f"duplicate_upstream_link:{bid}:{ucr_id}:{repo}/{pid}")
                continue
            seen_links.add((repo, pid))
            links_checked += 1
            raw, err = lookup(repo, pid)
            if err is not None:
                failures.append(f"{err}:{bid}:{ucr_id}")
            elif raw is None:
                failures.append(f"missing_producer:{bid}:{ucr_id}:{repo}/{pid}")
            elif _has_exact_token(raw, bid) or _has_exact_token(raw, ucr_id):
                verified += 1
            else:
                failures.append(f"missing_reciprocal_ref:{bid}:{ucr_id}:{repo}/{pid}")

    return dict(
        ok=not failures and len(ucrs) > 0 and verified == links_checked,
        ucr_handoffs=len(ucrs),
        links_checked=links_checked,
        verified=verified,
        failures=failures[:10],
        first_failing_path=failures[0] if failures else None,
    )


def inspect_owner_decision(agents_path: Path) -> dict[str, Any]:
    """Read the owner's §36.7 steady-state transition decision distinctly from graph validation."""
    if not agents_path.is_file():
        return dict(
            recorded=False,
            source=str(agents_path),
            excerpt=None,
            distinct_from_graph_validation=True,
        )
    try:
        text = agents_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return dict(
            recorded=False,
            source=str(agents_path),
            excerpt=None,
            error=str(exc),
            distinct_from_graph_validation=True,
        )
    m = re.search(
        r"The owner approved moving from plan review to OS implementation on [^\n*]+", text
    )
    return dict(
        recorded=m is not None,
        source=str(agents_path.relative_to(ROOT)) if ROOT in agents_path.parents else str(agents_path),
        excerpt=m.group(0).strip() if m else None,
        distinct_from_graph_validation=True,
    )


def _clone_beads(beads: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        dict(
            b,
            labels=list(b.get("labels") or []),
            dependencies=[dict(d) for d in (b.get("dependencies") or [])],
        )
        for b in beads
    ]


def run_negative_controls(
    plan_tasks: dict[str, dict[str, Any]],
    beads: list[dict[str, Any]],
    projects_dir: Path,
    plan_text: str | None = None,
) -> dict[str, Any]:
    """Run comprehensive in-memory negative controls & old-vs-new judge comparisons."""
    controls: dict[str, dict[str, Any]] = {}
    judge_deltas: list[dict[str, Any]] = []

    def _record_delta(name: str, mut_beads: list[dict[str, Any]], exact_res: dict[str, Any]) -> None:
        leg = verify_plan_vs_beads_legacy(plan_tasks, mut_beads)
        if leg["ok"] != exact_res["ok"]:
            judge_deltas.append(
                dict(
                    case=name,
                    legacy_ok=leg["ok"],
                    exact_ok=exact_res["ok"],
                    exact_first_mismatch=exact_res["first_failing_path"],
                )
            )

    # 1. Inject a 2-node cycle on the full export.
    cyc_beads = _clone_beads(beads)
    for row in cyc_beads:
        if row["id"] == "fos-jyq":
            row["dependencies"].append(dict(issue_id="fos-jyq", depends_on_id="fos-u12", type="blocks"))
            break
    res_cyc = verify_plan_vs_beads(plan_tasks, cyc_beads, plan_text=plan_text)
    controls["injected_cycle"] = dict(
        caught=not res_cyc["ok"] and res_cyc["cycle"] is not None,
        first_failing_path=res_cyc["first_failing_path"],
    )

    # 2. Seed "hosted suite already passed" in LAB.01 readiness -> HST.01 (§33.1 explicit control!).
    hst_cyc = _clone_beads(beads)
    for row in hst_cyc:
        if row["id"] == "fos-orevf":  # LAB.01 G0 readiness -> HST.01 (`fos-ch2`)
            row["dependencies"].append(dict(issue_id="fos-orevf", depends_on_id="fos-ch2", type="blocks"))
            break
    res_hst = verify_plan_vs_beads(plan_tasks, hst_cyc, plan_text=plan_text)
    controls["seeded_hst01_seam_cycle"] = dict(
        caught=(
            not res_hst["ok"]
            and res_hst["cycle"] is not None
            and "fos-ch2" in res_hst["cycle"]
        ),
        first_failing_path=res_hst["first_failing_path"],
    )

    # 3. Remove a required plan subject (GOV.01).
    drop_beads = [b for b in beads if not (b.get("title") or "").startswith("GOV.01")]
    res_drop = verify_plan_vs_beads(plan_tasks, drop_beads, plan_text=plan_text)
    controls["missing_subject"] = dict(
        caught=not res_drop["ok"] and "GOV.01" in (res_drop["missing_subjects"] or []),
        first_failing_path=res_drop["first_failing_path"],
    )

    # 4. Sever a direct dependency edge (`GOV.02 -> GOV.01`).
    rev_beads = [
        dict(b, dependencies=[]) if b["id"] == "fos-ehbbr" else b for b in _clone_beads(beads)
    ]
    res_rev = verify_plan_vs_beads(plan_tasks, rev_beads, plan_text=plan_text)
    controls["broken_edge_direction"] = dict(
        caught=(
            not res_rev["ok"]
            and any("GOV.02@G0:full->GOV.01@G0:readiness" in e for e in (res_rev["edge_failures"] or []))
        ),
        first_failing_path=res_rev["first_failing_path"],
    )

    # 5. Wrong-phase producer swap without changing edge totals: swap NUC.18's `LAB.09 G2 full`
    #    edge (`fos-rkbog`) to `LAB.09 G2 readiness` (`fos-odkmq`) — legacy checker MISSED this!
    wrong_phase = _clone_beads(beads)
    for row in wrong_phase:
        if (row.get("title") or "").startswith("NUC.18 G2 —"):
            for d in row["dependencies"]:
                if d.get("depends_on_id") == "fos-rkbog" and d.get("type") == "blocks":
                    d["depends_on_id"] = "fos-odkmq"
                    break
            break
    res_wp = verify_plan_vs_beads(plan_tasks, wrong_phase, plan_text=plan_text)
    controls["wrong_phase_nuc18_lab09"] = dict(
        caught=(
            not res_wp["ok"]
            and any("wrong_phase_producer" in e for e in (res_wp["edge_failures"] or []))
        ),
        first_failing_path=res_wp["first_failing_path"],
    )
    _record_delta("wrong_phase_nuc18_lab09", wrong_phase, res_wp)

    # 6. Downgrade a required `blocks` edge (`GOV.02 -> GOV.01-ready`) to `parent-child` — legacy
    #    checker joined `parent-child` with `blocks` and MISSED this!
    pc_spoof = _clone_beads(beads)
    for row in pc_spoof:
        if row["id"] == "fos-ehbbr":
            for d in row["dependencies"]:
                if d.get("depends_on_id") == "fos-4m5" and d.get("type") == "blocks":
                    d["type"] = "parent-child"
                    break
            break
    res_pc = verify_plan_vs_beads(plan_tasks, pc_spoof, plan_text=plan_text)
    controls["parent_child_cannot_fulfill_blocks"] = dict(
        caught=(
            not res_pc["ok"]
            and any("parent_child_cannot_fulfill_blocks" in e for e in (res_pc["edge_failures"] or []))
        ),
        first_failing_path=res_pc["first_failing_path"],
    )
    _record_delta("parent_child_cannot_fulfill_blocks", pc_spoof, res_pc)

    # 7. Downgrade a required `blocks` edge (`GOV.02 -> GOV.01-ready`) to `related`!
    rel_spoof = _clone_beads(beads)
    for row in rel_spoof:
        if row["id"] == "fos-ehbbr":
            for d in row["dependencies"]:
                if d.get("depends_on_id") == "fos-4m5" and d.get("type") == "blocks":
                    d["type"] = "related"
                    break
            break
    res_rel = verify_plan_vs_beads(plan_tasks, rel_spoof, plan_text=plan_text)
    controls["related_cannot_fulfill_blocks"] = dict(
        caught=(
            not res_rel["ok"]
            and any("related_cannot_fulfill_blocks" in e for e in (res_rel["edge_failures"] or []))
        ),
        first_failing_path=res_rel["first_failing_path"],
    )

    # 8. Move an integrated-contract e2e test bead under an UNRELATED canonical parent — legacy
    #    checker only checked `any(type == "parent-child")` and MISSED this!
    wrong_parent = _clone_beads(beads)
    for row in wrong_parent:
        if "Exercise the integrated contract" in (row.get("title") or "") and (row.get("title") or "").startswith("GOV.02"):
            for d in row["dependencies"]:
                if d.get("type") == "parent-child":
                    d["depends_on_id"] = "fos-u12"  # GOV.01 instead of GOV.02!
                    break
            break
    res_e2e_p = verify_plan_vs_beads(plan_tasks, wrong_parent, plan_text=plan_text)
    controls["e2e_test_under_unrelated_parent"] = dict(
        caught=(
            not res_e2e_p["ok"]
            and any("e2e_wrong_parent_task" in e for e in (res_e2e_p["e2e_failures"] or []))
        ),
        first_failing_path=res_e2e_p["first_failing_path"],
    )
    _record_delta("e2e_test_under_unrelated_parent", wrong_parent, res_e2e_p)

    # 9. Title-prefix spoof via a non-canonical work-unit: strip `GOV.02`'s canonical edge to
    #    `fos-4m5` while `fos-wct` (a GOV.02 work-unit with prefix `GOV.02`) still points to `fos-4m5`!
    #    Legacy checker accepted ANY bead with title prefix `GOV.02` and MISSED this!
    prefix_spoof = _clone_beads(beads)
    for row in prefix_spoof:
        if row["id"] == "fos-ehbbr":
            row["dependencies"] = [
                d for d in row["dependencies"] if d.get("depends_on_id") != "fos-4m5"
            ]
            break
    res_pref = verify_plan_vs_beads(plan_tasks, prefix_spoof, plan_text=plan_text)
    controls["prefix_spoof_via_work_unit"] = dict(
        caught=(
            not res_pref["ok"]
            and any("GOV.02@G0:full->GOV.01@G0:readiness" in e for e in (res_pref["edge_failures"] or []))
        ),
        first_failing_path=res_pref["first_failing_path"],
    )
    _record_delta("prefix_spoof_via_work_unit", prefix_spoof, res_pref)

    # 10. Drop concrete gate/service attachments named in `fos-zg4rt`:
    #     (a) `fos-z4qz1 -> fos-7zi` (G0 missing GOV.08),
    #     (b) `fos-gmu0o -> fos-23osp` (G1 missing terminal STO.02),
    #     (c) `fos-cstvr -> fos-23osp` (RTM.07 integration missing service subject STO.02).
    for cname, src_id, dst_id, expect_substr in (
        ("remove_fos_z4qz1_to_fos_7zi", "fos-z4qz1", "fos-7zi", "GOV.08@G0:full"),
        ("remove_fos_gmu0o_to_fos_23osp", "fos-gmu0o", "fos-23osp", "STO.02@G1:full"),
        ("remove_fos_cstvr_to_fos_23osp", "fos-cstvr", "fos-23osp", "RTM.07@G1:full->STO.02@G1:full"),
    ):
        mut = _clone_beads(beads)
        for row in mut:
            if row["id"] == src_id:
                row["dependencies"] = [
                    d for d in row["dependencies"] if d.get("depends_on_id") != dst_id
                ]
                break
        res_m = verify_plan_vs_beads(plan_tasks, mut, plan_text=plan_text)
        controls[cname] = dict(
            caught=not res_m["ok"] and expect_substr in str(res_m["first_failing_path"]),
            first_failing_path=res_m["first_failing_path"],
        )
        _record_delta(cname, mut, res_m)

    # 10d. Named `fos-zg4rt` equal-size reparenting: move `fos-igxbf` (`AGT.23 G3` e2e) from
    #      `fos-im5v6` (`AGT.23 G3`) to `fos-11obr` (`AGT.26 G3`) keeping exact edge & script counts!
    mut_igx = _clone_beads(beads)
    for row in mut_igx:
        if row["id"] == "fos-igxbf":
            for d in row["dependencies"]:
                if d.get("type") == "parent-child" and d.get("depends_on_id") == "fos-im5v6":
                    d["depends_on_id"] = "fos-11obr"
                    break
            break
    res_igx = verify_plan_vs_beads(plan_tasks, mut_igx, plan_text=plan_text)
    controls["reparent_fos_igxbf_to_fos_11obr"] = dict(
        caught=(
            not res_igx["ok"]
            and any("e2e_wrong_parent_task:fos-igxbf" in e for e in (res_igx["e2e_failures"] or []))
        ),
        first_failing_path=res_igx["first_failing_path"],
    )
    _record_delta("reparent_fos_igxbf_to_fos_11obr", mut_igx, res_igx)

    # 10e. Delete an entire gate exit (`fos-z4qz1`) AND all incoming references — legacy MISSED!
    mut_del_g0 = [
        dict(
            b,
            dependencies=[d for d in b["dependencies"] if d.get("depends_on_id") != "fos-z4qz1"],
        )
        for b in _clone_beads(beads)
        if b["id"] != "fos-z4qz1"
    ]
    res_del_g0 = verify_plan_vs_beads(plan_tasks, mut_del_g0, plan_text=plan_text)
    controls["delete_entire_gate_exit_G0"] = dict(
        caught=not res_del_g0["ok"] and "missing_gate_exit:G0" in (res_del_g0["gate_failures"] or []),
        first_failing_path=res_del_g0["first_failing_path"],
    )
    _record_delta("delete_entire_gate_exit_G0", mut_del_g0, res_del_g0)

    # 10f. Same-task wrong-gate readiness swap without changing totals: point a G1 `LAB.04`
    #      consumer (`fos-7tr81` STO.05 G1 -> `fos-qpdoa` LAB.04 G1 readiness) to `fos-3iml4`
    #      (`LAB.04 G0 readiness`)!
    mut_wg_rdy = _clone_beads(beads)
    swapped_wg = False
    for row in mut_wg_rdy:
        if "G1" in (row.get("labels") or []) and (set(row.get("labels") or []) & {"plan-task", "gate-increment", "readiness"}):
            for d in row["dependencies"]:
                if d.get("type") == "blocks" and d.get("depends_on_id") == "fos-qpdoa":
                    d["depends_on_id"] = "fos-3iml4"
                    swapped_wg = True
                    break
            if swapped_wg:
                break
    res_wg = verify_plan_vs_beads(plan_tasks, mut_wg_rdy, plan_text=plan_text)
    controls["same_task_wrong_gate_readiness"] = dict(
        caught=swapped_wg and not res_wg["ok"] and bool(res_wg["edge_failures"]),
        first_failing_path=res_wg["first_failing_path"],
    )
    _record_delta("same_task_wrong_gate_readiness", mut_wg_rdy, res_wg)

    # 10g. Duplicate canonical identity (add a second `GOV.02 G0` canonical bead)!
    mut_dup_id = _clone_beads(beads)
    mut_dup_id.append(
        dict(
            id="fos-dup-gov02",
            title="GOV.02 G0 — duplicate canonical decoy",
            labels=["G0", "GOV", "plan-task"],
            dependencies=[],
        )
    )
    res_dup_id = verify_plan_vs_beads(plan_tasks, mut_dup_id, plan_text=plan_text)
    controls["duplicate_canonical_identity"] = dict(
        caught=not res_dup_id["ok"] and "duplicate_canonical:GOV.02@G0:full" == res_dup_id["first_failing_path"],
        first_failing_path=res_dup_id["first_failing_path"],
    )
    _record_delta("duplicate_canonical_identity", mut_dup_id, res_dup_id)

    # 10h. Conformance cycle & hardware bootstrap cycle (§33.1 explicit controls)!
    mut_conf_cyc = _clone_beads(beads)
    for row in mut_conf_cyc:
        if row["id"] == "fos-lu7j1":  # GFT.03 G1 readiness -> LAB.07 G1 full (`fos-v8v7j`)
            row["dependencies"].append(dict(issue_id="fos-lu7j1", depends_on_id="fos-v8v7j", type="blocks"))
            break
    res_conf_cyc = verify_plan_vs_beads(plan_tasks, mut_conf_cyc, plan_text=plan_text)
    controls["seeded_conformance_cycle"] = dict(
        caught=not res_conf_cyc["ok"] and res_conf_cyc["cycle"] is not None,
        first_failing_path=res_conf_cyc["first_failing_path"],
    )

    mut_hw_cyc = _clone_beads(beads)
    # Find DRV.05 G3 and DRV.06 G3 (IOMMU / NVMe hardware bootstrap chain feeding LAB.12)
    drv05_id = next((r["id"] for r in beads if (r.get("title") or "").startswith("DRV.05 G3 —")), None)
    lab12_id = next((r["id"] for r in beads if (r.get("title") or "").startswith("LAB.12 G3 —")), None)
    if drv05_id and lab12_id:
        for row in mut_hw_cyc:
            if row["id"] == drv05_id:
                row["dependencies"].append(dict(issue_id=drv05_id, depends_on_id=lab12_id, type="blocks"))
                break
    res_hw_cyc = verify_plan_vs_beads(plan_tasks, mut_hw_cyc, plan_text=plan_text)
    controls["seeded_hardware_bootstrap_cycle"] = dict(
        caught=not res_hw_cyc["ok"] and res_hw_cyc["cycle"] is not None,
        first_failing_path=res_hw_cyc["first_failing_path"],
    )

    # 10i. Benign controls (MUST NOT fail!): extra valid follow-up bead & role-preserving title edit!
    mut_benign = _clone_beads(beads)
    mut_benign.append(
        dict(
            id="fos-benign-followup",
            title="GOV.08 G0 · Benign follow-up documentation note",
            labels=["G0", "GOV"],
            status="open",
            dependencies=[],
        )
    )
    for row in mut_benign:
        if row["id"] == "fos-ehbbr":
            row["title"] = "GOV.02 G0 — Registries (role-preserving clarified subtitle)"
            break
    res_benign = verify_plan_vs_beads(plan_tasks, mut_benign, plan_text=plan_text)
    controls["benign_followup_and_subtitle_edit_preserved"] = dict(
        caught=res_benign["ok"] is True,
        first_failing_path=res_benign["first_failing_path"],
    )

    # 11. Swap two UCR producers on canonical consumers without changing total UCR edge count (61)!
    swap_ucr = _clone_beads(beads)
    ucr_ids = {r["id"] for r in beads if TITLE_UCR_RE.match(r.get("title") or "")}
    u_rows = [
        row
        for row in swap_ucr
        if (set(row.get("labels") or []) & {"plan-task", "gate-increment", "readiness"})
        and any(d.get("type") == "blocks" and d.get("depends_on_id") in ucr_ids for d in row["dependencies"])
    ]
    if len(u_rows) >= 2:
        d1 = next(d for d in u_rows[0]["dependencies"] if d.get("type") == "blocks" and d.get("depends_on_id") in ucr_ids)
        d2 = next(
            (
                d
                for r in u_rows[1:]
                for d in r["dependencies"]
                if d.get("type") == "blocks" and d.get("depends_on_id") in ucr_ids and d["depends_on_id"] != d1["depends_on_id"]
            ),
            None,
        )
        if d2 is not None:
            d1["depends_on_id"], d2["depends_on_id"] = d2["depends_on_id"], d1["depends_on_id"]
    res_su = verify_plan_vs_beads(plan_tasks, swap_ucr, plan_text=plan_text)
    controls["swapped_ucr_producers"] = dict(
        caught=not res_su["ok"] and bool(res_su["ucr_edge_failures"]),
        first_failing_path=res_su["first_failing_path"],
    )
    _record_delta("swapped_ucr_producers", swap_ucr, res_su)

    # 12. Corrupt a reciprocal UCR producer link.
    bad_ucr_beads = []
    corrupted = False
    for b in beads:
        if not corrupted and TITLE_UCR_RE.match(b.get("title") or ""):
            bad_ucr_beads.append(dict(b, description="• nonexistent_repo/missing-producer-999"))
            corrupted = True
        else:
            bad_ucr_beads.append(b)
    res_ucr = verify_ucr_reciprocal_links(bad_ucr_beads, projects_dir)
    controls["broken_reciprocal_producer"] = dict(
        caught=not res_ucr["ok"] and "missing_producer" in str(res_ucr["first_failing_path"]),
        first_failing_path=res_ucr["first_failing_path"],
    )

    # 13. Open bead with structured `waits-on:` naming a downstream bead placed after it (fos-dst8j).
    mut_wait = _clone_beads(beads)
    for row in mut_wait:
        if row["id"] == "fos-5530c":
            row["status"] = "open"
            row["notes"] = (row.get("notes") or "") + "\nwaits-on: fos-902ae"
            break
    res_wait = verify_plan_vs_beads(plan_tasks, mut_wait, plan_text=plan_text)
    controls["waits_on_inverted_prerequisite"] = dict(
        caught=(
            not res_wait["ok"]
            and "waits_on_inversion:fos-5530c:waits-on:fos-902ae" in res_wait["waits_on_failures"]
        ),
        first_failing_path=res_wait["first_failing_path"],
    )

    return dict(
        ok=all(c["caught"] for c in controls.values()),
        count=len(controls),
        cases=controls,
        legacy_vs_exact_deltas=judge_deltas,
    )


def run_exhaustive_single_defect_audit(
    plan_tasks: dict[str, dict[str, Any]],
    beads: list[dict[str, Any]],
    plan_text: str,
) -> dict[str, Any]:
    """Run all 1,913 single-defect mutations on isolated in-memory copies (`fos-zg4rt`).

    Classes covered:
      - 315 missing gate-exit attachments,
      - 5 omitted prior-gate cumulative links,
      - 61 removed canonical-to-UCR links,
      - 266 count-preserving wrong same-gate test parents,
      - 1,260 missing canonical internal prerequisite links,
      - 6 deleted gate exits (with all incoming references removed).
    """
    s331 = parse_plan_s331(plan_text, plan_tasks)
    expected = derive_expected_canonical_graph(plan_tasks, s331)
    pre_assignments = extract_declared_unit_assignments(beads)
    by_id, blocks_adj, parent_adj, _rel_adj, _dang = build_typed_bead_graph(beads)
    idx_by_id = {b["id"]: i for i, b in enumerate(beads)}

    def _single_gate(r: dict[str, Any]) -> int | None:
        gs = [int(m.group(1)) for l in (r.get("labels") or []) if isinstance(l, str) and (m := GATE_LABEL_RE.match(l))]
        return gs[0] if len(gs) == 1 else None

    gate_exits: dict[int, str] = {}
    canon_ids: set[str] = set()
    canon_by_gate: dict[int, list[str]] = defaultdict(list)
    ucr_ids: set[str] = set()
    e2e_rows: list[dict[str, Any]] = []

    for r in beads:
        lbls = set(r.get("labels") or [])
        title = r.get("title") or ""
        gi = _single_gate(r)
        if "gate-exit" in lbls and gi is not None:
            gate_exits[gi] = r["id"]
        elif TITLE_UCR_RE.match(title):
            ucr_ids.add(r["id"])
        elif "Exercise the integrated contract" in title:
            e2e_rows.append(r)
        elif (lbls & {"plan-task", "gate-increment", "readiness"}) or r["id"] in REVIEWED_LEGACY_SOLE_READINESS:
            canon_ids.add(r["id"])
            if gi is not None and (lbls & {"plan-task", "gate-increment"}):
                canon_by_gate[gi].append(r["id"])

    def _mutate_row(target_id: str, new_deps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = list(beads)
        pos = idx_by_id[target_id]
        out[pos] = dict(beads[pos], dependencies=new_deps)
        return out

    classes: dict[str, dict[str, Any]] = {}
    first_missed: str | None = None

    def _eval_class(name: str, mutants: list[tuple[str, list[dict[str, Any]]]]) -> None:
        nonlocal first_missed
        exact_caught = 0
        legacy_caught = 0
        sample_first: str | None = None
        for label, mut in mutants:
            r_exact = verify_plan_vs_beads(
                plan_tasks,
                mut,
                _precomputed_s331=s331,
                _precomputed_expected=expected,
                _precomputed_assignments=pre_assignments,
            )
            r_leg = verify_plan_vs_beads_legacy(plan_tasks, mut)
            if not r_exact["ok"]:
                exact_caught += 1
                if sample_first is None:
                    sample_first = r_exact["first_failing_path"]
            elif first_missed is None:
                first_missed = f"{name}:{label}"
            if not r_leg["ok"]:
                legacy_caught += 1
        classes[name] = dict(
            total=len(mutants),
            exact_caught=exact_caught,
            legacy_caught=legacy_caught,
            all_caught=(exact_caught == len(mutants) and len(mutants) > 0),
            sample_first_failing_path=sample_first,
        )

    # Class 1: 315 missing gate-exit attachments.
    m_exit_att: list[tuple[str, list[dict[str, Any]]]] = []
    for gi, gid in sorted(gate_exits.items()):
        deps = by_id[gid].get("dependencies") or []
        for d in deps:
            if d.get("type") == "blocks" and d.get("depends_on_id") in canon_ids:
                tgt = d["depends_on_id"]
                m_exit_att.append(
                    (
                        f"G{gi}->{tgt}",
                        _mutate_row(gid, [x for x in deps if not (x.get("type") == "blocks" and x.get("depends_on_id") == tgt)]),
                    )
                )
    _eval_class("missing_exit_attachments", m_exit_att)

    # Class 2: 5 omitted prior-gate cumulative links.
    m_prior_gate: list[tuple[str, list[dict[str, Any]]]] = []
    for gi in range(1, 6):
        gid = gate_exits[gi]
        prev = gate_exits[gi - 1]
        deps = by_id[gid].get("dependencies") or []
        m_prior_gate.append(
            (
                f"G{gi}->G{gi - 1}",
                _mutate_row(gid, [x for x in deps if not (x.get("type") == "blocks" and x.get("depends_on_id") == prev)]),
            )
        )
    _eval_class("prior_gate_omissions", m_prior_gate)

    # Class 3: 61 removed canonical-to-UCR links.
    m_ucr: list[tuple[str, list[dict[str, Any]]]] = []
    for cid in sorted(canon_ids):
        deps = by_id[cid].get("dependencies") or []
        for d in deps:
            if d.get("type") == "blocks" and d.get("depends_on_id") in ucr_ids:
                tgt = d["depends_on_id"]
                m_ucr.append(
                    (
                        f"{cid}->{tgt}",
                        _mutate_row(cid, [x for x in deps if not (x.get("type") == "blocks" and x.get("depends_on_id") == tgt)]),
                    )
                )
    _eval_class("removed_ucr_links", m_ucr)

    # Class 4: 266 wrong same-gate e2e test parents (count-preserving!).
    m_e2e_parent: list[tuple[str, list[dict[str, Any]]]] = []
    for r in sorted(e2e_rows, key=lambda x: x["id"]):
        bid = r["id"]
        gi = _single_gate(r)
        deps = r.get("dependencies") or []
        cur_p = parent_adj[bid][0]
        alt_p = next(cand for cand in sorted(canon_by_gate[gi]) if cand != cur_p)
        new_deps = [
            (dict(x, depends_on_id=alt_p) if x.get("type") == "parent-child" else x) for x in deps
        ]
        m_e2e_parent.append((f"{bid}:{cur_p}->{alt_p}", _mutate_row(bid, new_deps)))
    _eval_class("wrong_same_gate_test_parents", m_e2e_parent)

    # Class 5: 1,260 missing canonical internal prerequisite links.
    m_canon_edges: list[tuple[str, list[dict[str, Any]]]] = []
    for cid in sorted(canon_ids):
        deps = by_id[cid].get("dependencies") or []
        for d in deps:
            if d.get("type") == "blocks" and d.get("depends_on_id") in canon_ids:
                tgt = d["depends_on_id"]
                m_canon_edges.append(
                    (
                        f"{cid}->{tgt}",
                        _mutate_row(cid, [x for x in deps if not (x.get("type") == "blocks" and x.get("depends_on_id") == tgt)]),
                    )
                )
    _eval_class("missing_canonical_prerequisites", m_canon_edges)

    # Class 6: 6 removed gate exits (along with incoming references).
    m_del_gates: list[tuple[str, list[dict[str, Any]]]] = []
    for gi, gid in sorted(gate_exits.items()):
        mut = []
        for r in beads:
            if r["id"] == gid:
                continue
            deps = r.get("dependencies") or []
            if any(x.get("depends_on_id") == gid for x in deps):
                mut.append(dict(r, dependencies=[x for x in deps if x.get("depends_on_id") != gid]))
            else:
                mut.append(r)
        m_del_gates.append((f"delete_G{gi}", mut))
    _eval_class("removed_gate_exits", m_del_gates)

    total_mut = sum(c["total"] for c in classes.values())
    total_exact = sum(c["exact_caught"] for c in classes.values())
    total_legacy = sum(c["legacy_caught"] for c in classes.values())
    empty_class = next((name for name, c in classes.items() if not c["all_caught"]), None)
    if first_missed is None and empty_class is not None:
        first_missed = f"empty_or_failed_mutation_class:{empty_class}"
    return dict(
        ok=(
            first_missed is None
            and total_exact == total_mut
            and total_mut > 0
            and all(c["all_caught"] for c in classes.values())
        ),
        total_mutations=total_mut,
        exact_caught=total_exact,
        legacy_caught=total_legacy,
        first_missed_by_exact=first_missed,
        classes=classes,
    )


def run_integrated_coverage_mutation_audit(
    plan_tasks: dict[str, dict[str, Any]],
    beads: list[dict[str, Any]],
    plan_text: str,
) -> dict[str, Any]:
    """Exhaustive integrated-test declared-coverage mutation suite (`fos-m7arl`, `fos-zg4rt` AC #4-#5).

    Operates strictly on isolated in-memory copies (zero mutation of shared tracker):
      1. Single direct sibling-link omissions for every integrated test, separating lost-path
         omissions (MUST fail) from alternate-transitive-path omissions (MUST stay accepted),
         explicitly verifying `fos-3j8` losing `fos-2d8` while still linked to `fos-xql`.
      2. Adjacent integrated-test parent swaps within gate (sorted by ID, wraparound, degree-preserving).
      3. Adjacent integrated-test first-sorted-distinct-hard-sibling swaps within gate (preserving
         degree at BOTH ends) plus the explicit `fos-808v -> fos-fz7l` x `fos-8e0x -> fos-4mir` swap.
      4. Benign `related` link additions across all integrated tests (MUST stay accepted).
      5. Simultaneous swap of a declared owner and its `blocks` edge checked against a separately
         reviewed reference assignment map (MUST fail).
    """
    s331 = parse_plan_s331(plan_text, plan_tasks)
    expected = derive_expected_canonical_graph(plan_tasks, s331)
    by_id, blocks_adj, parent_adj, _rel_adj, _dang = build_typed_bead_graph(beads)
    idx_by_id = {b["id"]: i for i, b in enumerate(beads)}
    pre_assignments = extract_declared_unit_assignments(beads)
    ref_assignments = pre_assignments[0]

    def _single_gate(r: dict[str, Any]) -> int | None:
        gs = [int(m.group(1)) for l in (r.get("labels") or []) if isinstance(l, str) and (m := GATE_LABEL_RE.match(l))]
        return gs[0] if len(gs) == 1 else None

    e2e_rows = sorted(
        (r for r in beads if isinstance(r.get("title"), str) and "Exercise the integrated contract" in r["title"]),
        key=lambda x: x["id"],
    )
    e2e_by_gate: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for r in e2e_rows:
        gi = _single_gate(r)
        if gi is not None:
            e2e_by_gate[gi].append(r)

    def _mutate_rows(changes: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        out = list(beads)
        for bid, new_row in changes.items():
            out[idx_by_id[bid]] = new_row
        return out

    # 1. Single direct sibling-link omissions for every integrated test!
    omission_total = 0
    sole_direct_total = 0
    sole_direct_rejected = 0
    multi_direct_total = 0
    omission_lost_path = 0
    omission_lost_rejected = 0
    omission_alt_transitive = 0
    omission_alt_accepted = 0
    fos_3j8_loses_2d8_caught = False
    first_bad_omission: str | None = None

    for r in e2e_rows:
        eid = r["id"]
        deps = r.get("dependencies") or []
        direct_assigned = sorted({
            d["depends_on_id"]
            for d in deps
            if d.get("type") == "blocks"
            and ref_assignments.get(d.get("depends_on_id", ""), (None, None))[0] == eid
        })
        is_sole = len(direct_assigned) == 1
        for uid in direct_assigned:
            omission_total += 1
            if is_sole:
                sole_direct_total += 1
            else:
                multi_direct_total += 1
            new_deps = [d for d in deps if not (d.get("type") == "blocks" and d.get("depends_on_id") == uid)]
            mut = _mutate_rows({eid: dict(r, dependencies=new_deps)})
            mut_blocks = {k: list(v) for k, v in blocks_adj.items()}
            mut_blocks[eid] = [x for x in mut_blocks.get(eid, ()) if x != uid]
            still_has_path = reachable(mut_blocks, eid, uid)
            res = verify_plan_vs_beads(
                plan_tasks, mut, _precomputed_s331=s331, _precomputed_expected=expected, _precomputed_assignments=pre_assignments
            )
            if still_has_path:
                omission_alt_transitive += 1
                if res["ok"]:
                    omission_alt_accepted += 1
                elif first_bad_omission is None:
                    first_bad_omission = f"false_positive_transitive:{eid}->{uid}:{res['first_failing_path']}"
            else:
                omission_lost_path += 1
                if not res["ok"]:
                    omission_lost_rejected += 1
                    if is_sole:
                        sole_direct_rejected += 1
                    if eid == "fos-3j8" and uid == "fos-2d8":
                        fos_3j8_loses_2d8_caught = True
                elif first_bad_omission is None:
                    first_bad_omission = f"missed_lost_obligation:{eid}->{uid}"

    # 2. Adjacent within-gate parent swaps (sorted by ID, wraparound) & 3. first-sorted distinct hard-sibling swaps!
    parent_swaps_total = 0
    parent_swaps_rejected = 0
    sibling_swaps_total = 0
    sibling_swaps_rejected = 0
    benign_related_total = 0
    benign_related_accepted = 0
    first_bad_swap: str | None = None

    for gi, grp in sorted(e2e_by_gate.items()):
        n = len(grp)
        if n < 2:
            continue
        for i in range(n):
            a = grp[i]
            b = grp[(i + 1) % n]
            aid, bid = a["id"], b["id"]
            pa = parent_adj[aid][0]
            pb = parent_adj[bid][0]

            parent_swaps_total += 1
            deps_a = [dict(d, depends_on_id=pb) if d.get("type") == "parent-child" else d for d in (a.get("dependencies") or [])]
            deps_b = [dict(d, depends_on_id=pa) if d.get("type") == "parent-child" else d for d in (b.get("dependencies") or [])]
            res_p = verify_plan_vs_beads(
                plan_tasks,
                _mutate_rows({aid: dict(a, dependencies=deps_a), bid: dict(b, dependencies=deps_b)}),
                _precomputed_s331=s331,
                _precomputed_expected=expected,
                _precomputed_assignments=pre_assignments,
            )
            if not res_p["ok"]:
                parent_swaps_rejected += 1
            elif first_bad_swap is None:
                first_bad_swap = f"missed_parent_swap:{aid}<->{bid}"

            sa_list = sorted({
                d["depends_on_id"] for d in (a.get("dependencies") or [])
                if d.get("type") == "blocks" and ref_assignments.get(d.get("depends_on_id", ""), (None, None))[0] == aid
            })
            sb_list = sorted({
                d["depends_on_id"] for d in (b.get("dependencies") or [])
                if d.get("type") == "blocks" and ref_assignments.get(d.get("depends_on_id", ""), (None, None))[0] == bid
            })
            if sa_list and sb_list:
                ua, ub = sa_list[0], sb_list[0]
                if ua != ub and ub not in blocks_adj.get(aid, ()) and ua not in blocks_adj.get(bid, ()):
                    sibling_swaps_total += 1
                    sdeps_a = [
                        (dict(d, depends_on_id=ub) if d.get("type") == "blocks" and d.get("depends_on_id") == ua else d)
                        for d in (a.get("dependencies") or [])
                    ]
                    sdeps_b = [
                        (dict(d, depends_on_id=ua) if d.get("type") == "blocks" and d.get("depends_on_id") == ub else d)
                        for d in (b.get("dependencies") or [])
                    ]
                    res_s = verify_plan_vs_beads(
                        plan_tasks,
                        _mutate_rows({aid: dict(a, dependencies=sdeps_a), bid: dict(b, dependencies=sdeps_b)}),
                        _precomputed_s331=s331,
                        _precomputed_expected=expected,
                        _precomputed_assignments=pre_assignments,
                    )
                    if not res_s["ok"]:
                        sibling_swaps_rejected += 1
                    elif first_bad_swap is None:
                        first_bad_swap = f"missed_sibling_swap:{aid}({ua})<->{bid}({ub})"

            benign_related_total += 1
            rel_deps = list(a.get("dependencies") or []) + [dict(issue_id=aid, depends_on_id=bid, type="related")]
            res_rel = verify_plan_vs_beads(
                plan_tasks,
                _mutate_rows({aid: dict(a, dependencies=rel_deps)}),
                _precomputed_s331=s331,
                _precomputed_expected=expected,
                _precomputed_assignments=pre_assignments,
            )
            if res_rel["ok"]:
                benign_related_accepted += 1
            elif first_bad_swap is None:
                first_bad_swap = f"false_positive_benign_related:{aid}->{bid}:{res_rel['first_failing_path']}"

    # 3b. Explicit concrete swap: fos-808v -> fos-fz7l x fos-8e0x -> fos-4mir!
    concrete_swap_caught = False
    if all(x in by_id for x in ("fos-808v", "fos-fz7l", "fos-8e0x", "fos-4mir")):
        a8, b8 = by_id["fos-808v"], by_id["fos-8e0x"]
        da = [dict(d, depends_on_id="fos-4mir") if d.get("type") == "blocks" and d.get("depends_on_id") == "fos-fz7l" else d for d in (a8.get("dependencies") or [])]
        db = [dict(d, depends_on_id="fos-fz7l") if d.get("type") == "blocks" and d.get("depends_on_id") == "fos-4mir" else d for d in (b8.get("dependencies") or [])]
        res_c = verify_plan_vs_beads(
            plan_tasks,
            _mutate_rows({"fos-808v": dict(a8, dependencies=da), "fos-8e0x": dict(b8, dependencies=db)}),
            _precomputed_s331=s331,
            _precomputed_expected=expected,
            _precomputed_assignments=pre_assignments,
        )
        concrete_swap_caught = (
            not res_c["ok"]
            and any("fos-808v" in e and "fos-fz7l" in e for e in res_c["e2e_failures"])
            and any("fos-8e0x" in e and "fos-4mir" in e for e in res_c["e2e_failures"])
        )

    # 5. Simultaneous swap of declared owner prose AND edge checked against separately reviewed reference!
    co_swap_caught = False
    if all(x in by_id for x in ("fos-808v", "fos-fz7l", "fos-8e0x", "fos-4mir")):
        a8, b8 = by_id["fos-808v"], by_id["fos-8e0x"]
        u_fz, u_4m = by_id["fos-fz7l"], by_id["fos-4mir"]
        pa8, pb8 = parent_adj["fos-808v"][0], parent_adj["fos-8e0x"][0]
        da = [dict(d, depends_on_id="fos-4mir") if d.get("type") == "blocks" and d.get("depends_on_id") == "fos-fz7l" else d for d in (a8.get("dependencies") or [])]
        db = [dict(d, depends_on_id="fos-fz7l") if d.get("type") == "blocks" and d.get("depends_on_id") == "fos-4mir" else d for d in (b8.get("dependencies") or [])]
        u_fz_mut = dict(
            u_fz,
            notes=(u_fz.get("notes") or "").replace(f"Script fos-808v joins the rows for {pa8}.", f"Script fos-8e0x joins the rows for {pb8}."),
            acceptance_criteria=(u_fz.get("acceptance_criteria") or "").replace("In fos-808v account", "In fos-8e0x account"),
            dependencies=[dict(d, depends_on_id=pb8) if d.get("type") == "parent-child" else d for d in (u_fz.get("dependencies") or [])],
        )
        u_4m_mut = dict(
            u_4m,
            notes=(u_4m.get("notes") or "").replace(f"Script fos-8e0x joins the rows for {pb8}.", f"Script fos-808v joins the rows for {pa8}."),
            acceptance_criteria=(u_4m.get("acceptance_criteria") or "").replace("In fos-8e0x account", "In fos-808v account"),
            dependencies=[dict(d, depends_on_id=pa8) if d.get("type") == "parent-child" else d for d in (u_4m.get("dependencies") or [])],
        )
        res_co = verify_plan_vs_beads(
            plan_tasks,
            _mutate_rows({
                "fos-808v": dict(a8, dependencies=da),
                "fos-8e0x": dict(b8, dependencies=db),
                "fos-fz7l": u_fz_mut,
                "fos-4mir": u_4m_mut,
            }),
            _precomputed_s331=s331,
            _precomputed_expected=expected,
            reference_assignments=ref_assignments,
        )
        co_swap_caught = not res_co["ok"] and any("e2e_assignment_drifted_from_reference" in e for e in res_co["e2e_failures"])

    all_ok = (
        first_bad_omission is None
        and first_bad_swap is None
        and omission_lost_rejected == omission_lost_path
        and omission_alt_accepted == omission_alt_transitive
        and sole_direct_rejected == sole_direct_total
        and parent_swaps_total == len(e2e_rows)
        and parent_swaps_rejected == parent_swaps_total
        and sibling_swaps_total == len(e2e_rows)
        and sibling_swaps_rejected == sibling_swaps_total
        and benign_related_total == len(e2e_rows)
        and benign_related_accepted == benign_related_total
        and fos_3j8_loses_2d8_caught
        and concrete_swap_caught
        and co_swap_caught
    )
    return dict(
        ok=all_ok,
        single_direct_omissions=dict(
            total=omission_total,
            sole_direct_total=sole_direct_total,
            sole_direct_rejected=sole_direct_rejected,
            multi_direct_total=multi_direct_total,
            lost_path=omission_lost_path,
            lost_path_rejected=omission_lost_rejected,
            alt_transitive_retained=omission_alt_transitive,
            alt_transitive_accepted=omission_alt_accepted,
            fos_3j8_loses_2d8_caught=fos_3j8_loses_2d8_caught,
        ),
        paired_parent_swaps=dict(total=parent_swaps_total, rejected=parent_swaps_rejected),
        paired_sibling_swaps=dict(
            total=sibling_swaps_total,
            rejected=sibling_swaps_rejected,
            concrete_fos_808v_8e0x_caught=concrete_swap_caught,
        ),
        benign_related_additions=dict(total=benign_related_total, accepted=benign_related_accepted),
        coordinated_owner_and_edge_swap_caught=co_swap_caught,
        first_missed=first_bad_omission or first_bad_swap,
    )


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="GOV.08 exact due-producer work-graph validator and unit tests (fos-7zi, fos-m7arl)"
    )
    parser.add_argument("--unit", action="store_true", help="run unit tests for graph extraction and controls")
    parser.add_argument(
        "--full-mutation-audit",
        action="store_true",
        help="run all 1,913 isolated single-defect mutations comparing legacy vs exact judges (fos-zg4rt)",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--plan", type=Path, default=DEFAULT_PLAN)
    parser.add_argument("--beads", type=Path, default=DEFAULT_BEADS)
    parser.add_argument("--agents", type=Path, default=DEFAULT_AGENTS)
    parser.add_argument("--projects-dir", type=Path, default=DEFAULT_PROJECTS)
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gov08GraphUnitTests)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    run_id = f"gov08-{uuid.uuid4().hex[:8]}"
    source_rev, source_tree = _git_source_identity(ROOT)
    missing = [str(p) for p in (args.plan, args.beads) if not p.is_file()]
    if missing:
        print(
            json.dumps(
                dict(
                    status="did-not-run",
                    run=run_id,
                    source_revision=source_rev,
                    source_tree=source_tree,
                    embedding="Static",
                    missing_prerequisites=missing,
                    cleanup="no_temp_files_created",
                    replay_command="python3 -IB scripts/test_gov08_graph.py",
                ),
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    try:
        plan_bytes = args.plan.read_bytes()
        plan_sha = hashlib.sha256(plan_bytes).hexdigest()
        plan_text = plan_bytes.decode("utf-8")
        plan_tasks = parse_plan_tasks(plan_text)
    except (GraphParseError, UnicodeError, OSError) as exc:
        print(json.dumps(dict(status="failed", run=run_id, error=f"invalid plan: {exc}"), indent=2))
        return 1

    beads: list[dict[str, Any]] = []
    try:
        beads_bytes = args.beads.read_bytes()
        beads_sha = hashlib.sha256(beads_bytes).hexdigest()
        beads_text = beads_bytes.decode("utf-8")
        for line_no, line in enumerate(io.StringIO(beads_text), start=1):
            if not line.strip():
                continue
            try:
                row = _strict_json_loads(line)
            except ValueError as exc:
                print(
                    json.dumps(
                        dict(status="failed", run=run_id, error=f"invalid JSONL line {line_no}: {exc}"),
                        indent=2,
                    )
                )
                return 1
            if not isinstance(row, dict):
                print(
                    json.dumps(
                        dict(status="failed", run=run_id, error=f"invalid JSONL line {line_no}: expected JSON object"),
                        indent=2,
                    )
                )
                return 1
            beads.append(row)
        graph = verify_plan_vs_beads(plan_tasks, beads, plan_text=plan_text)
        legacy = verify_plan_vs_beads_legacy(plan_tasks, beads)
    except (GraphParseError, UnicodeError, OSError) as exc:
        print(json.dumps(dict(status="failed", run=run_id, error=f"invalid beads graph: {exc}"), indent=2))
        return 1

    if graph["beads_total"] == 0 or graph["plan_tasks"] == 0:
        print(
            json.dumps(
                dict(
                    status="did-not-run",
                    run=run_id,
                    reason="zero_coverage",
                    cleanup="no_temp_files_created",
                ),
                indent=2,
            )
        )
        return 2

    ucr = verify_ucr_reciprocal_links(beads, args.projects_dir)
    controls = run_negative_controls(plan_tasks, beads, args.projects_dir, plan_text=plan_text)
    owner = inspect_owner_decision(args.agents)
    mutation_audit = (
        run_exhaustive_single_defect_audit(plan_tasks, beads, plan_text)
        if args.full_mutation_audit and graph["ok"]
        else (
            dict(ok=False, first_missed_by_exact="skipped_due_to_base_graph_failure", classes={})
            if args.full_mutation_audit
            else None
        )
    )
    integrated_coverage_audit = (
        run_integrated_coverage_mutation_audit(plan_tasks, beads, plan_text)
        if args.full_mutation_audit and graph["ok"]
        else (
            dict(ok=False, first_missed="skipped_due_to_base_graph_failure")
            if args.full_mutation_audit
            else None
        )
    )

    graph_ok = bool(
        graph["ok"]
        and graph["exact_mode"]
        and ucr["ok"]
        and controls["ok"]
        and (mutation_audit is None or mutation_audit["ok"])
        and (integrated_coverage_audit is None or integrated_coverage_audit["ok"])
    )
    status = "passed" if graph_ok else "failed"
    first_mismatch = (
        graph["first_failing_path"]
        or (None if graph["exact_mode"] else "exact_mode_disabled")
        or ucr["first_failing_path"]
        or next(
            (f"negative_control_missed:{k}" for k, v in controls["cases"].items() if not v["caught"]),
            None,
        )
        or (mutation_audit["first_missed_by_exact"] if mutation_audit else None)
        or (integrated_coverage_audit["first_missed"] if integrated_coverage_audit else None)
    )
    summary = dict(
        status=status,
        run=run_id,
        source_revision=source_rev,
        source_tree=source_tree,
        embedding="Static",
        evidence_class="Static",
        selected_inputs=dict(
            plan=str(args.plan.relative_to(ROOT)) if ROOT in args.plan.parents else str(args.plan),
            beads=str(args.beads.relative_to(ROOT)) if ROOT in args.beads.parents else str(args.beads),
            agents=str(args.agents.relative_to(ROOT)) if ROOT in args.agents.parents else str(args.agents),
            plan_sha256=plan_sha,
            beads_jsonl_sha256=beads_sha,
        ),
        plan_sha256=plan_sha,
        beads_jsonl_sha256=beads_sha,
        nonzero_counts=dict(
            plan_tasks=graph["plan_tasks"],
            due_increments=graph["due_increments_observed"],
            readiness_splits=graph["readiness_splits_observed"],
            canonical_internal_edges=graph["canonical_internal_edges_observed"],
            gate_exits=graph["gate_exits_observed"],
            terminal_attachments=graph["terminal_attachments_observed"],
            ucr_handoffs=ucr["ucr_handoffs"],
            ucr_consumer_edges=graph["ucr_edges_observed"],
            ucr_reciprocal_verified=ucr["verified"],
            e2e_script_beads=graph["e2e_script_beads"],
            negative_controls_caught=sum(1 for c in controls["cases"].values() if c["caught"]),
        ),
        graph_validation=graph,
        legacy_vs_exact_comparison=dict(
            live_export_legacy_ok=legacy["ok"],
            live_export_exact_ok=graph["ok"],
            negative_control_deltas=controls["legacy_vs_exact_deltas"],
        ),
        reciprocal_ucr_links=ucr,
        negative_controls=controls,
        mutation_audit=mutation_audit,
        integrated_coverage_audit=integrated_coverage_audit,
        owner_decision=owner,
        first_mismatch=first_mismatch,
        cleanup="no_temp_files_created",
        replay_command=(
            "python3 -IB scripts/test_gov08_graph.py --full-mutation-audit"
            if args.full_mutation_audit
            else "python3 -IB scripts/test_gov08_graph.py"
        ),
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if graph_ok else 1


class Gov08GraphUnitTests(unittest.TestCase):
    SAMPLE_PLAN = """
### 33.4 Tasks

#### GOV — Governance
| ID | Task | Depends on | Gate | Size |
|---|---|---|---|---|
| GOV.01 | Bootstrap workspace | — | G0 | S |
| GOV.02 | Registries | GOV.01 | G0 | M |
| GOV.03 | Suite ledger | GOV.01, UCR-19 | G0→G3 | M |
"""

    def _valid_beads(self) -> list[dict[str, Any]]:
        return [
            dict(id="b-g1-rdy", title="GOV.01 G0 readiness — scaffold", labels=["G0", "readiness"], dependencies=[]),
            dict(
                id="b-g1-int",
                title="GOV.01 G0 integration — scaffold",
                labels=["G0", "integration", "plan-task"],
                dependencies=[dict(issue_id="b-g1-int", depends_on_id="b-g1-rdy", type="blocks")],
            ),
            dict(
                id="b-g2",
                title="GOV.02 G0 — registries",
                labels=["G0", "plan-task"],
                dependencies=[dict(issue_id="b-g2", depends_on_id="b-g1-int", type="blocks")],
            ),
            dict(
                id="b-g3-0",
                title="GOV.03 G0 — suite ledger",
                labels=["G0", "gate-increment"],
                dependencies=[
                    dict(issue_id="b-g3-0", depends_on_id="b-g1-int", type="blocks"),
                    dict(issue_id="b-g3-0", depends_on_id="b-ucr19", type="blocks"),
                ],
            ),
            dict(
                id="b-g3-1",
                title="GOV.03 G1 — suite ledger",
                labels=["G1", "gate-increment"],
                dependencies=[
                    dict(issue_id="b-g3-1", depends_on_id="b-g3-0", type="blocks"),
                    dict(issue_id="b-g3-1", depends_on_id="b-g1-int", type="blocks"),
                ],
            ),
            dict(
                id="b-g3-2",
                title="GOV.03 G2 — suite ledger",
                labels=["G2", "gate-increment"],
                dependencies=[
                    dict(issue_id="b-g3-2", depends_on_id="b-g3-1", type="blocks"),
                    dict(issue_id="b-g3-2", depends_on_id="b-g1-int", type="blocks"),
                ],
            ),
            dict(
                id="b-g3-3",
                title="GOV.03 G3 — suite ledger",
                labels=["G3", "plan-task"],
                dependencies=[
                    dict(issue_id="b-g3-3", depends_on_id="b-g3-2", type="blocks"),
                    dict(issue_id="b-g3-3", depends_on_id="b-g1-int", type="blocks"),
                ],
            ),
            dict(
                id="b-wu",
                title="GOV.02 G0 · work unit 1",
                labels=["G0", "work-unit"],
                dependencies=[dict(issue_id="b-wu", depends_on_id="b-g2", type="parent-child")],
            ),
            dict(
                id="b-e2e",
                title="GOV.02 G0 · Exercise the integrated contract — registries",
                labels=["G0", "end-to-end"],
                dependencies=[
                    dict(issue_id="b-e2e", depends_on_id="b-wu", type="blocks"),
                    dict(issue_id="b-e2e", depends_on_id="b-g2", type="parent-child"),
                ],
            ),
            dict(
                id="b-ucr19",
                title="UCR-19 · suite-wide — Inventory convergence",
                labels=["UCR", "upstream"],
                description="Upstream Beads\n• asupersync/asupersync-ucr19",
                dependencies=[],
            ),
        ]

    def test_extracts_valid_plan_and_readiness_split(self) -> None:
        tasks = parse_plan_tasks(self.SAMPLE_PLAN)
        self.assertEqual(sorted(tasks), ["GOV.01", "GOV.02", "GOV.03"])
        self.assertEqual(tasks["GOV.03"]["ucr_deps"], ["UCR-19"])
        res = verify_plan_vs_beads(tasks, self._valid_beads())
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["readiness_splits"]["ok"])
        ucr = verify_ucr_reciprocal_links(
            self._valid_beads(),
            Path("/nonexistent"),
            override_producers={
                ("asupersync", "asupersync-ucr19"): '{"id":"asupersync-ucr19","notes":"tracks b-ucr19 UCR-19"}'
            },
        )
        self.assertTrue(ucr["ok"], ucr)

    def test_rejects_malformed_dependency_and_unknown_or_self_ref(self) -> None:
        bad_token = self.SAMPLE_PLAN.replace("GOV.01, UCR-19", "GOV.01, NOT_A_TASK")
        with self.assertRaises(GraphParseError):
            parse_plan_tasks(bad_token)

        self_dep = self.SAMPLE_PLAN.replace("| GOV.02 | Registries | GOV.01 |", "| GOV.02 | Registries | GOV.02 |")
        with self.assertRaises(GraphParseError):
            parse_plan_tasks(self_dep)

        unknown_dep = self.SAMPLE_PLAN.replace("| GOV.02 | Registries | GOV.01 |", "| GOV.02 | Registries | GOV.99 |")
        with self.assertRaises(GraphParseError):
            parse_plan_tasks(unknown_dep)

        later_gate = self.SAMPLE_PLAN.replace("| GOV.01 | Bootstrap workspace | — | G0 | S |", "| GOV.01 | Bootstrap workspace | — | G1 | S |")
        with self.assertRaises(GraphParseError):
            parse_plan_tasks(later_gate)

        with self.assertRaises(GraphParseError):
            build_bead_graph(["not-a-dict"])  # type: ignore[list-item]
        with self.assertRaises(GraphParseError):
            build_bead_graph([dict(id="b1", dependencies="not-a-list")])
        with self.assertRaises(GraphParseError):
            build_bead_graph([dict(id="b1", dependencies=["not-a-dict"])])
        with self.assertRaises(ValueError):
            _strict_json_loads('{"id":"b1","id":"b2"}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"id":"b1","x":NaN}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"a":' * 200 + '1' + '}' * 200)
        # Positive controls: wide shallow list (>128 objects) and braces inside strings pass cleanly.
        self.assertEqual(len(_strict_json_loads("[" + ",".join("{}" for _ in range(150)) + "]")), 150)  # type: ignore[arg-type]
        self.assertEqual(_strict_json_loads('{"s":"' + "{" * 200 + '"}'), {"s": "{" * 200})

        dup_dep = self.SAMPLE_PLAN.replace("| GOV.02 | Registries | GOV.01 |", "| GOV.02 | Registries | GOV.01, GOV.01 |")
        with self.assertRaises(GraphParseError):
            parse_plan_tasks(dup_dep)
        dup_ucr = self.SAMPLE_PLAN.replace("GOV.01, UCR-19", "GOV.01, UCR-19, UCR-19")
        with self.assertRaises(GraphParseError):
            parse_plan_tasks(dup_ucr)

        for bad_dep_type in ("block", "", None, 123, True):
            with self.assertRaises(GraphParseError):
                build_typed_bead_graph([
                    dict(id="b1", dependencies=[]),
                    dict(id="b2", dependencies=[dict(depends_on_id="b1", type=bad_dep_type)]),
                ])
        # Legitimate discovered-from edge is accepted without failing.
        _, blk_ok, _, _, dang_ok = build_typed_bead_graph([
            dict(id="b1", dependencies=[]),
            dict(id="b2", dependencies=[dict(depends_on_id="b1", type="discovered-from")]),
        ])
        self.assertEqual((blk_ok["b2"], dang_ok), ([], []))
        for bad_field_row in (
            dict(id="b1", status=True, dependencies=[]),
            dict(id="b1", notes=["waits-on: b2"], dependencies=[]),
            dict(id="b1", acceptance_criteria=123, dependencies=[]),
            dict(id="b1", description=456, dependencies=[]),
            dict(id="b1", comments="not-a-list", dependencies=[]),
        ):
            with self.assertRaises(GraphParseError):
                build_typed_bead_graph([bad_field_row])

    def test_rejects_disconnected_readiness_split(self) -> None:
        tasks = parse_plan_tasks(self.SAMPLE_PLAN)
        beads = self._valid_beads()
        beads[1]["dependencies"] = []
        res = verify_plan_vs_beads(tasks, beads)
        self.assertFalse(res["ok"])
        self.assertFalse(res["readiness_splits"]["ok"])
        self.assertIn("readiness_split", str(res["first_failing_path"]))

    def test_rejects_cycle_and_reports_exact_failing_path(self) -> None:
        tasks = parse_plan_tasks(self.SAMPLE_PLAN)
        beads = self._valid_beads()
        beads[0]["dependencies"].append(dict(issue_id="b-g1-rdy", depends_on_id="b-g2", type="blocks"))
        res = verify_plan_vs_beads(tasks, beads)
        self.assertFalse(res["ok"])
        self.assertIsNotNone(res["cycle"])
        self.assertTrue(str(res["first_failing_path"]).startswith("cycle:"))

    def test_rejects_missing_subject_and_reversed_edge(self) -> None:
        tasks = parse_plan_tasks(self.SAMPLE_PLAN)
        missing = [b for b in self._valid_beads() if not b["id"].startswith("b-g3")]
        res_missing = verify_plan_vs_beads(tasks, missing)
        self.assertFalse(res_missing["ok"])
        self.assertEqual(res_missing["missing_subjects"], ["GOV.03"])

        reversed_edge = self._valid_beads()
        reversed_edge[2]["dependencies"] = []
        res_rev = verify_plan_vs_beads(tasks, reversed_edge)
        self.assertFalse(res_rev["ok"])
        self.assertIn("missing_direction:GOV.02->GOV.01", res_rev["edge_failures"])

    def test_rejects_parent_child_related_prefix_spoof_and_wrong_e2e_parent(self) -> None:
        tasks = parse_plan_tasks(self.SAMPLE_PLAN)

        # 1. `parent-child` cannot fulfill a required `blocks` edge.
        pc = self._valid_beads()
        pc[2]["dependencies"] = [dict(issue_id="b-g2", depends_on_id="b-g1-int", type="parent-child")]
        res_pc = verify_plan_vs_beads(tasks, pc)
        self.assertFalse(res_pc["ok"])
        self.assertTrue(verify_plan_vs_beads_legacy(tasks, pc)["ok"])  # demonstrates exact fix over legacy!

        # 2. `related` cannot fulfill a required `blocks` edge.
        rel = self._valid_beads()
        rel[2]["dependencies"] = [dict(issue_id="b-g2", depends_on_id="b-g1-int", type="related")]
        self.assertFalse(verify_plan_vs_beads(tasks, rel)["ok"])

        # 3. Title-prefix spoof via a non-canonical work-unit cannot fulfill a canonical edge.
        pref = self._valid_beads()
        pref[2]["dependencies"] = []
        pref[7]["dependencies"].append(dict(issue_id="b-wu", depends_on_id="b-g1-int", type="blocks"))
        self.assertFalse(verify_plan_vs_beads(tasks, pref)["ok"])
        self.assertTrue(verify_plan_vs_beads_legacy(tasks, pref)["ok"])  # demonstrates exact fix over legacy!

        # 4. E2E test bead under unrelated parent fails!
        bad_p = self._valid_beads()
        bad_p[8]["dependencies"] = [
            dict(issue_id="b-e2e", depends_on_id="b-wu", type="blocks"),
            dict(issue_id="b-e2e", depends_on_id="b-g1-int", type="parent-child"),
        ]
        res_bp = verify_plan_vs_beads(tasks, bad_p)
        self.assertFalse(res_bp["ok"])
        self.assertTrue(any("e2e_wrong_parent_task" in e for e in res_bp["e2e_failures"]))

        # 5. Additional legitimate work & reviewed historical rows are preserved without counting as canonical!
        extra = self._valid_beads()
        extra.append(
            dict(
                id="fos-ga2",
                title="LAB.01-ready — historical",
                labels=["G0", "LAB"],
                status="closed",
                dependencies=[],
            )
        )
        extra.append(
            dict(
                id="fos-extra-bug",
                title="GOV.02 G0 · Additional bug fix",
                labels=["G0", "GOV"],
                status="open",
                dependencies=[],
            )
        )
        res_extra = verify_plan_vs_beads(tasks, extra)
        self.assertTrue(res_extra["ok"], res_extra)
        self.assertEqual(res_extra["historical_legacy_preserved"], 1)
        self.assertEqual(res_extra["additional_work_preserved"], 1)

    def test_rejects_broken_reciprocal_producer_link(self) -> None:
        ucr = verify_ucr_reciprocal_links(
            self._valid_beads(),
            Path("/nonexistent"),
            override_producers={
                ("asupersync", "asupersync-ucr19"): '{"id":"asupersync-ucr19","notes":"unrelated"}'
            },
        )
        self.assertFalse(ucr["ok"])
        self.assertIn("missing_reciprocal_ref", str(ucr["first_failing_path"]))

    def test_owner_decision_stays_distinct_from_graph_validation(self) -> None:
        absent = inspect_owner_decision(Path("/nonexistent/AGENTS.md"))
        self.assertFalse(absent["recorded"])
        self.assertTrue(absent["distinct_from_graph_validation"])

    def test_full_declared_unit_coverage_sibling_swap_transitive_path_and_unassigned_reconciliation(self) -> None:
        tasks = parse_plan_tasks(self.SAMPLE_PLAN)
        beads = self._valid_beads()
        beads = [b for b in beads if b["id"] not in ("b-wu", "b-e2e")]
        beads.extend([
            dict(
                id="fos-u1",
                title="GOV.02 G0 · work unit 1",
                labels=["G0", "work-unit"],
                notes="Script fos-e2e1 joins the rows for b-g2.",
                acceptance_criteria="In fos-e2e1 account for every listed case.",
                dependencies=[dict(issue_id="fos-u1", depends_on_id="b-g2", type="parent-child")],
            ),
            dict(
                id="fos-u2",
                title="GOV.02 G0 · work unit 2",
                labels=["G0", "work-unit"],
                notes="Script fos-e2e1 joins the rows for b-g2.",
                acceptance_criteria="In fos-e2e1 account for every listed case.",
                dependencies=[
                    dict(issue_id="fos-u2", depends_on_id="b-g2", type="parent-child"),
                    dict(issue_id="fos-u2", depends_on_id="fos-u3", type="blocks"),
                ],
            ),
            dict(
                id="fos-u3",
                title="GOV.02 G0 · work unit 3 (transitive)",
                labels=["G0", "work-unit"],
                notes="Script fos-e2e1 joins the rows for b-g2.",
                acceptance_criteria="In fos-e2e1 account for every listed case.",
                dependencies=[dict(issue_id="fos-u3", depends_on_id="b-g2", type="parent-child")],
            ),
            dict(
                id="fos-u-unassigned",
                title="GOV.02 G0 · closed unassigned sibling",
                labels=["G0", "work-unit"],
                status="closed",
                dependencies=[dict(issue_id="fos-u-unassigned", depends_on_id="b-g2", type="parent-child")],
            ),
            dict(
                id="fos-e2e1",
                title="GOV.02 G0 · Exercise the integrated contract — registries",
                labels=["G0", "end-to-end"],
                dependencies=[
                    dict(issue_id="fos-e2e1", depends_on_id="fos-u1", type="blocks"),
                    dict(issue_id="fos-e2e1", depends_on_id="fos-u2", type="blocks"),
                    dict(issue_id="fos-e2e1", depends_on_id="fos-u3", type="blocks"),
                    dict(issue_id="fos-e2e1", depends_on_id="b-g2", type="parent-child"),
                ],
            ),
        ])
        ref_asgn, ref_conf, _ = extract_declared_unit_assignments(beads)
        self.assertEqual(ref_conf, [])
        ok = verify_plan_vs_beads(tasks, beads, reference_assignments=ref_asgn)
        self.assertTrue(ok["ok"], ok)
        self.assertEqual(ok["assigned_units_verified"], 3)
        self.assertEqual([r["unit"] for r in ok["unassigned_siblings_reconciliation"]], ["fos-u-unassigned"])
        self.assertFalse(ok["unassigned_siblings_reconciliation"][0]["synthetic_link_forced"])

        # Removing redundant direct link fos-e2e1 -> fos-u3 keeps valid transitive path fos-e2e1 -> fos-u2 -> fos-u3!
        m_trans = _clone_beads(beads)
        m_trans[-1]["dependencies"] = [d for d in m_trans[-1]["dependencies"] if d["depends_on_id"] != "fos-u3"]
        r_trans = verify_plan_vs_beads(tasks, m_trans, reference_assignments=ref_asgn)
        self.assertTrue(r_trans["ok"], r_trans)
        self.assertEqual(r_trans["assigned_units_direct"], 2)
        self.assertEqual(r_trans["assigned_units_transitive"], 1)

        # Removing fos-e2e1 -> fos-u1 (while still linked to fos-u2!) loses assigned obligation -> MUST FAIL!
        m_lost = _clone_beads(beads)
        m_lost[-1]["dependencies"] = [d for d in m_lost[-1]["dependencies"] if d["depends_on_id"] != "fos-u1"]
        r_lost = verify_plan_vs_beads(tasks, m_lost, reference_assignments=ref_asgn)
        self.assertFalse(r_lost["ok"])
        self.assertTrue(any("e2e_unreachable_assigned_unit:fos-e2e1:owner=b-g2:unit=fos-u1" in e for e in r_lost["e2e_failures"]))

        # Conflicting assignment between notes and acceptance_criteria -> MUST FAIL!
        m_conf = _clone_beads(beads)
        m_conf[-5]["acceptance_criteria"] = "In fos-other account for every listed case."
        r_conf = verify_plan_vs_beads(tasks, m_conf)
        self.assertFalse(r_conf["ok"])
        self.assertTrue(any("e2e_assignment_conflict:fos-u1" in e for e in r_conf["e2e_failures"]))

        # Swapping declared owner prose together with edge detected by separately reviewed reference!
        m_drift = _clone_beads(beads)
        m_drift[-5]["notes"] = "Script fos-other joins the rows for b-g1-int."
        m_drift[-5]["acceptance_criteria"] = "In fos-other account for every listed case."
        r_drift = verify_plan_vs_beads(tasks, m_drift, reference_assignments=ref_asgn)
        self.assertFalse(r_drift["ok"])
        self.assertTrue(any("e2e_assignment_drifted_from_reference:fos-u1" in e for e in r_drift["e2e_failures"]))

    def test_waits_on_structured_marker_rejects_inverted_prerequisite_and_ignores_harmless_mentions(self) -> None:
        """Unit test for `fos-dst8j`: structured `waits-on: <id>` catches an open bead waiting
        on a prerequisite placed after it (the FRM.06/FRM.07 inversion) while harmless mentions
        in comments/notes, valid upstream `waits-on:`, and closed historical notes do not fire.
        """
        frm_plan = """
### 33.4 Tasks
| ID | Summary | Dependencies | Gate | Size |
|---|---|---|---|---|
| FRM.06 | Interrupts and timers | — | G1 | M |
| FRM.07 | SMP bring-up | FRM.06 | G1 | M |
"""
        tasks = parse_plan_tasks(frm_plan)
        base_beads = [
            dict(
                id="b-frm06",
                title="FRM.06 G1 — Interrupts and timers",
                labels=["G1", "FRM", "plan-task"],
                status="open",
                notes="",
                comments=[],
                dependencies=[],
            ),
            dict(
                id="b-frm07",
                title="FRM.07 G1 — SMP bring-up",
                labels=["G1", "FRM", "plan-task"],
                status="open",
                notes="",
                comments=[],
                dependencies=[dict(issue_id="b-frm07", depends_on_id="b-frm06", type="blocks")],
            ),
        ]
        self.assertTrue(verify_plan_vs_beads(tasks, base_beads)["ok"])

        # 1. Open FRM.06 comment naming downstream FRM.07 via structured `waits-on: b-frm07` MUST FAIL.
        inv_comment = _clone_beads(base_beads)
        inv_comment[0]["comments"] = [dict(author="agent", text="Cross-CPU check waits-on: b-frm07")]
        r_inv = verify_plan_vs_beads(tasks, inv_comment)
        self.assertFalse(r_inv["ok"])
        self.assertEqual(r_inv["first_failing_path"], "waits_on_inversion:b-frm06:waits-on:b-frm07")

        # 2. Structured task-ID form `waits-on: FRM.07` in notes also fails on the same inversion.
        inv_notes = _clone_beads(base_beads)
        inv_notes[0]["notes"] = "waits-on: FRM.07"
        r_inv_task = verify_plan_vs_beads(tasks, inv_notes)
        self.assertFalse(r_inv_task["ok"])
        self.assertEqual(r_inv_task["first_failing_path"], "waits_on_inversion:b-frm06:waits-on:b-frm07")

        # 3. Harmless prose mention without `waits-on:`, valid upstream `waits-on: b-frm06` on FRM.07,
        #    and a closed bead with a historical `waits-on:` MUST NOT fire.
        harmless = _clone_beads(base_beads)
        harmless[0]["notes"] = "Downstream consumer FRM.07 (b-frm07) starts secondary CPUs later."
        harmless[0]["comments"] = [dict(author="agent", text="See b-frm07 and FRM.07 after boot.")]
        harmless[1]["notes"] = "waits-on: b-frm06"
        r_ok = verify_plan_vs_beads(tasks, harmless)
        self.assertTrue(r_ok["ok"], r_ok)

        closed_hist = _clone_beads(inv_comment)
        closed_hist[0]["status"] = "closed"
        self.assertTrue(verify_plan_vs_beads(tasks, closed_hist)["ok"])

    def test_judged_tree_plan_and_tracker_validate_and_reject_27ad70a2_missing_frm06_readiness(self) -> None:
        """Landing-gate control (`fos-dst8j`): validate the actual plan and exported tracker of
        the judged tree, confirm `fos-i1e28` is a child of `fos-qoppz`, and confirm dropping the
        FRM.06 readiness->full edge (the 2026-12-21 `27ad70a2` defect) fails with
        `missing_required_edge:G1:readiness_to_full:FRM.06`.
        """
        self.assertTrue(DEFAULT_PLAN.is_file(), f"missing plan: {DEFAULT_PLAN}")
        self.assertTrue(DEFAULT_BEADS.is_file(), f"missing tracker export: {DEFAULT_BEADS}")
        plan_text = DEFAULT_PLAN.read_text(encoding="utf-8")
        plan_tasks = parse_plan_tasks(plan_text)
        beads: list[dict[str, Any]] = []
        with DEFAULT_BEADS.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    row = _strict_json_loads(line)
                    self.assertIsInstance(row, dict)
                    beads.append(row)  # type: ignore[arg-type]

        res = verify_plan_vs_beads(plan_tasks, beads, plan_text=plan_text)
        self.assertTrue(res["ok"], f"judged tree GOV.08 graph failed: {res['first_failing_path']}")
        self.assertIsNone(res["cycle"])
        self.assertEqual(res["waits_on_failures"], [])

        # Confirm fos-i1e28 is a parent-child of the FRM.06 integration bead fos-qoppz.
        by_id = {b["id"]: b for b in beads}
        i1e28 = by_id["fos-i1e28"]
        self.assertTrue(
            any(
                d.get("type") == "parent-child" and d.get("depends_on_id") == "fos-qoppz"
                for d in i1e28.get("dependencies", [])
            ),
            "fos-i1e28 must be a child of fos-qoppz",
        )

        # Control from staged tree 27ad70a2 (2026-12-21): drop fos-qoppz -> fos-5530c blocks edge.
        mut_27ad70a2 = _clone_beads(beads)
        for row in mut_27ad70a2:
            if row["id"] == "fos-qoppz":
                row["dependencies"] = [
                    d
                    for d in row.get("dependencies", [])
                    if not (d.get("type") == "blocks" and d.get("depends_on_id") == "fos-5530c")
                ]
                break
        res_bad = verify_plan_vs_beads(plan_tasks, mut_27ad70a2, plan_text=plan_text)
        self.assertFalse(res_bad["ok"])
        self.assertTrue(
            any("missing_required_edge:G1:readiness_to_full:FRM.06" in e for e in res_bad["edge_failures"]),
            f"expected missing_required_edge:G1:readiness_to_full:FRM.06, got {res_bad['edge_failures']}",
        )

    def test_planted_negatives_detached_owner_waits_on_variants_ucr_hardening_and_s332_table(self) -> None:
        """Planted-negative regressions for Wave 5 GOV.08 graph audit findings."""
        import os
        import tempfile

        plan_text = DEFAULT_PLAN.read_text(encoding="utf-8")
        plan_tasks = parse_plan_tasks(plan_text)
        beads: list[dict[str, Any]] = []
        with DEFAULT_BEADS.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    beads.append(_strict_json_loads(line))  # type: ignore[arg-type]

        # 1. Detached parent-child on a declared-owner work-unit MUST fail closed.
        mut_detached_unit = _clone_beads(beads)
        target_unit = next(
            b for b in mut_detached_unit
            if b["id"] == "fos-01nn"
        )
        target_unit["dependencies"] = [
            d for d in target_unit.get("dependencies", []) if d.get("type") != "parent-child"
        ]
        r_du = verify_plan_vs_beads(plan_tasks, mut_detached_unit, plan_text=plan_text)
        self.assertFalse(r_du["ok"])
        self.assertTrue(any("e2e_unit_owner_mismatch" in e for e in r_du["e2e_failures"]), r_du["e2e_failures"])

        # 2. Detached parent-child on a readiness-control test bead MUST fail closed.
        mut_detached_test = _clone_beads(beads)
        target_test = next(b for b in mut_detached_test if b["id"] == "fos-5jsv")
        target_test["dependencies"] = [
            d for d in target_test.get("dependencies", []) if d.get("type") != "parent-child"
        ]
        r_dt = verify_plan_vs_beads(plan_tasks, mut_detached_test, plan_text=plan_text)
        self.assertFalse(r_dt["ok"])
        self.assertTrue(
            any("e2e_assignment_owner_mismatch" in e for e in r_dt["e2e_failures"]),
            r_dt["e2e_failures"],
        )

        # 3. WAITS_ON_RE variants: bead-ID + gate suffix, newline + gate, and lowercase task/gate.
        for variant in (
            "waits-on: fos-902ae G1",
            "waits-on: fos-902ae\nG1 follow-up",
            "waits-on: FRM.07 g1",
            "waits-on: frm.07",
        ):
            mut_w = _clone_beads(beads)
            frm06_rdy = next(b for b in mut_w if b["id"] == "fos-5530c")
            frm06_rdy["status"] = "open"
            frm06_rdy["notes"] = variant
            r_w = verify_plan_vs_beads(plan_tasks, mut_w, plan_text=plan_text)
            self.assertFalse(r_w["ok"], f"variant {variant!r} failed open")
            self.assertTrue(r_w["waits_on_failures"], f"variant {variant!r} had no waits_on_failures")

        # 4. Normative §33.2 terminal table mismatch MUST raise GraphParseError.
        mut_plan_s332 = plan_text.replace("GOV.05 GOV.08 REL.02", "GOV.05 GOV.08 GOV.01", 1)
        self.assertNotEqual(mut_plan_s332, plan_text)
        with self.assertRaises(GraphParseError):
            verify_plan_vs_beads(plan_tasks, beads, plan_text=mut_plan_s332)

        # 5. Missing ### 33.1 header or missing §33.2 gate header MUST raise GraphParseError (no silent fallback).
        with self.assertRaises(GraphParseError):
            parse_plan_s331(plan_text.replace("### 33.1 ", "### 33.X ", 1), plan_tasks)
        with self.assertRaises(GraphParseError):
            parse_plan_s331(plan_text.replace("**G1 —", "**Gate1 —", 1), plan_tasks)

        # 6. Malformed labels / title types MUST raise GraphParseError instead of uncaught TypeError or spoof.
        for bad_row in (
            dict(id="b1", title="GOV.01 G0", labels=123, dependencies=[]),
            dict(id="b1", title="GOV.01 G0", labels="not-terminal", dependencies=[]),
            dict(id="b1", title=123, labels=["G0"], dependencies=[]),
        ):
            with self.assertRaises(GraphParseError):
                build_typed_bead_graph([bad_row])

        # 7. extract_readiness_splits handles mixed None and int gates without TypeError.
        mixed_beads = [
            dict(id="b-r", title="GOV.01 G0", labels=["G0", "readiness"], dependencies=[]),
            dict(id="b-i1", title="GOV.01 G0", labels=["G0", "integration"], dependencies=[]),
            dict(id="b-i2", title="GOV.01", labels=["integration"], dependencies=[]),
        ]
        split_res = extract_readiness_splits(mixed_beads, {"b-r": [], "b-i1": ["b-r"], "b-i2": []})
        self.assertFalse(split_res["ok"])
        self.assertTrue(split_res["missing_peer"])

        # 8. UCR reciprocal link hardening: reject prefix spoof (fos-12 inside fos-123), path traversal, and corrupt JSONL.
        spoof_ucr = [dict(id="fos-12", title="UCR-01 upstream", description="• demo/p-1")]
        r_spoof = verify_ucr_reciprocal_links(
            spoof_ucr, Path("/tmp"), override_producers={("demo", "p-1"): '{"id":"p-1","notes":"refs fos-123 and UCR-010"}'}
        )
        self.assertFalse(r_spoof["ok"])
        r_exact = verify_ucr_reciprocal_links(
            spoof_ucr, Path("/tmp"), override_producers={("demo", "p-1"): '{"id":"p-1","notes":"refs fos-12"}'}
        )
        self.assertTrue(r_exact["ok"])

        scratch_parent = os.getenv("BIG_SCRATCH") or None
        with tempfile.TemporaryDirectory(dir=scratch_parent) as td:
            root = Path(td)
            trav_ucr = [dict(id="fos-12", title="UCR-01 upstream", description="• ../escape/p-1")]
            r_trav = verify_ucr_reciprocal_links(trav_ucr, root)
            self.assertFalse(r_trav["ok"])
            corrupt_dir = root / "badrepo" / ".beads"
            corrupt_dir.mkdir(parents=True)
            (corrupt_dir / "issues.jsonl").write_text('{"id":"p-1","a":1,"a":2}\n', encoding="utf-8")
            corrupt_ucr = [dict(id="fos-12", title="UCR-01 upstream", description="• badrepo/p-1")]
            r_corrupt = verify_ucr_reciprocal_links(corrupt_ucr, root)
            self.assertFalse(r_corrupt["ok"])
            self.assertTrue(
                any("corrupt_or_unreadable_producer" in f for f in r_corrupt["failures"]),
                r_corrupt["failures"],
            )

            # 9. Duplicate producer bead ID and primary fastmcp_rust corruption cannot be masked!
            dup_dir = root / "duprepo" / ".beads"
            dup_dir.mkdir(parents=True)
            (dup_dir / "issues.jsonl").write_text(
                '{"id":"p-1","notes":"unrelated"}\n{"id":"p-1","notes":"refs fos-12"}\n',
                encoding="utf-8",
            )
            r_dup_prod = verify_ucr_reciprocal_links(
                [dict(id="fos-12", title="UCR-01 upstream", description="• duprepo/p-1")], root
            )
            self.assertFalse(r_dup_prod["ok"])
            self.assertTrue(
                any("corrupt_or_unreadable_producer" in f for f in r_dup_prod["failures"]),
                r_dup_prod["failures"],
            )

            fm_primary = root / "fastmcp_rust" / ".beads"
            fm_fallback = root / "fastmcp_rust-relwave" / ".beads"
            fm_primary.mkdir(parents=True)
            fm_fallback.mkdir(parents=True)
            (fm_primary / "issues.jsonl").write_text('{"id":"p-1","k":1,"k":2}\n', encoding="utf-8")
            (fm_fallback / "issues.jsonl").write_text('{"id":"p-1","notes":"refs fos-12"}\n', encoding="utf-8")
            r_fm_mask = verify_ucr_reciprocal_links(
                [dict(id="fos-12", title="UCR-16 upstream", description="• fastmcp_rust/p-1")], root
            )
            self.assertFalse(r_fm_mask["ok"])
            self.assertTrue(
                any("corrupt_or_unreadable_producer:fastmcp_rust" in f for f in r_fm_mask["failures"]),
                r_fm_mask["failures"],
            )

            # 10. Duplicate upstream links in one UCR bead and missing UCR id fail closed.
            r_dup_link = verify_ucr_reciprocal_links(
                [dict(id="fos-12", title="UCR-01 upstream", description="• demo/p-1\n• demo/p-1")],
                root,
                override_producers={("demo", "p-1"): '{"id":"p-1","notes":"refs fos-12"}'},
            )
            self.assertFalse(r_dup_link["ok"])
            self.assertTrue(any("duplicate_upstream_link" in f for f in r_dup_link["failures"]))
            r_missing_id = verify_ucr_reciprocal_links(
                [dict(title="UCR-01 upstream", description="• demo/p-1")],
                root,
                override_producers={("demo", "p-1"): '{"id":"p-1","notes":"refs UCR-01"}'},
            )
            self.assertFalse(r_missing_id["ok"])
            self.assertTrue(any("malformed_ucr_row" in f for f in r_missing_id["failures"]))

            # 11. Comment dict with both text and body (or non-str text + body) must inspect body for waits-on!
            for comment_entry in (
                dict(text="harmless note", body="waits-on: fos-902ae"),
                dict(text=123, body="waits-on: fos-902ae"),
            ):
                mut_cb = _clone_beads(beads)
                frm06_rdy = next(b for b in mut_cb if b["id"] == "fos-5530c")
                frm06_rdy["status"] = "open"
                frm06_rdy["comments"] = [comment_entry]
                r_cb = verify_plan_vs_beads(plan_tasks, mut_cb, plan_text=plan_text)
                self.assertFalse(r_cb["ok"])
                self.assertTrue(r_cb["waits_on_failures"], r_cb)

            # 12. Conflicting canonical role labels fail closed instead of silent misclassification.
            for conflict_labels in (
                ["G0", "plan-task", "readiness"],
                ["G0", "gate-exit", "plan-task"],
                ["G0", "readiness", "integration"],
            ):
                mut_role = _clone_beads(beads)
                mut_role.append(
                    dict(id="fos-conflict-role", title="GOV.01 G0 conflict", labels=conflict_labels, dependencies=[])
                )
                r_role = verify_plan_vs_beads(plan_tasks, mut_role, plan_text=plan_text)
                self.assertFalse(r_role["ok"])
                self.assertIn("conflicting_canonical_role_labels", str(r_role["first_failing_path"]))

            # 13. Valid JSONL containing Unicode line separator U+2028 inside a string must not split the record.
            u2028_plan = root / "plan.md"
            u2028_plan.write_text(self.SAMPLE_PLAN, encoding="utf-8")
            u2028_beads = root / "issues.jsonl"
            sample_rows = self._valid_beads()
            sample_rows[0]["notes"] = "line-a\u2028line-b"
            u2028_beads.write_text(
                "\n".join(json.dumps(r, ensure_ascii=False) for r in sample_rows) + "\n",
                encoding="utf-8",
            )
            parsed_u2028 = [
                _strict_json_loads(ln)
                for ln in io.StringIO(u2028_beads.read_text(encoding="utf-8"))
                if ln.strip()
            ]
            self.assertEqual(len(parsed_u2028), len(sample_rows))
            self.assertEqual(parsed_u2028[0]["notes"], "line-a\u2028line-b")


if __name__ == "__main__":
    sys.exit(main())
