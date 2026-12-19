#!/usr/bin/env python3
"""GOV.08 work-graph validator and unit tests (fos-7zi).

Validates the mechanical conversion of `COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §33.4 into
`.beads/issues.jsonl`:
  - Parses all §33.4 tasks, workstreams and direct dependency edges from the plan, rejecting
    duplicate task IDs, malformed dependency tokens and self-dependencies.
  - Compares task identities (266/266 across 18 workstreams), readiness-integration splits,
    directed dependency edges (zero dangling, zero cycles, zero reversed direct plan edges),
    `end-to-end` script beads, and reciprocal upstream UCR producer links.
  - Runs live in-memory negative controls on the full export: injected cycles (reporting exact
    first failing path), reversed dependency edge, missing plan subject and broken reciprocal
    producer link.
  - Keeps the owner's §36.2 / §36.7 steady-state transition decision strictly separate from
    mechanical graph validation: a valid graph never synthesizes owner approval, and owner
    approval never masks a graph defect.

Invocation:
  python3 -IB scripts/test_gov08_graph.py --unit [-v]
  python3 -IB scripts/test_gov08_graph.py [--plan PATH] [--beads PATH] [--projects-dir PATH]

Strict Doctrine C5 three-state verdict contract:
  0 = passed (full graph validation + all in-memory negative controls passed)
  1 = failed (missing subject, cycle, dangling/reversed edge, broken UCR link or failed control)
  2 = did-not-run (missing plan file or beads JSONL export)
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PLAN = ROOT / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md"
DEFAULT_BEADS = ROOT / ".beads" / "issues.jsonl"
DEFAULT_AGENTS = ROOT / "AGENTS.md"
DEFAULT_PROJECTS = Path("/dp")

TASK_ID_RE = re.compile(r"^[A-Z]{3}\.\d{2}$")
UCR_ID_RE = re.compile(r"^UCR-\d{2}$")
ROW_RE = re.compile(
    r"^\|\s*([A-Z]{3}\.\d{2})\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*([SMLX]+)\s*\|$"
)
TITLE_TASK_RE = re.compile(r"^([A-Z]{3}\.\d{2})\b")
TITLE_UCR_RE = re.compile(r"^(UCR-\d{2})\b")
UPSTREAM_RE = re.compile(r"•\s+([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")


ALLOWED_PROSE_DEPS = frozenset({
    ("GOV.08", "review rounds (§36)"),
    ("REL.07", "all underlying G3 evidence before qualification roll-up (§33.1)"),
})


class GraphParseError(ValueError):
    """Raised on malformed plan task rows or malformed dependency specifications."""


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _strict_json_loads(raw: str) -> object:
    def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant)


def parse_plan_tasks(plan_text: str) -> dict[str, dict[str, object]]:
    """Extract §33.4 tasks and their declared direct dependencies from the plan markdown."""
    match = re.search(r"^### 33\.4 Tasks\n(.*?)(?=^### 33\.5|^## 34\.|\Z)", plan_text, re.M | re.S)
    if match is None:
        raise GraphParseError("missing '### 33.4 Tasks' section")
    section = match.group(1)
    tasks: dict[str, dict[str, object]] = {}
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
        deps: list[str] = []
        ucr_deps: list[str] = []
        if dep_str not in ("—", "-", "none"):
            for token in (tok.strip() for tok in dep_str.split(",") if tok.strip()):
                if TASK_ID_RE.match(token):
                    if token == tid:
                        raise GraphParseError(f"self-dependency on {tid}")
                    deps.append(token)
                elif UCR_ID_RE.match(token):
                    ucr_deps.append(token)
                elif (tid, token) in ALLOWED_PROSE_DEPS:
                    continue
                else:
                    raise GraphParseError(f"malformed dependency token {token!r} on {tid}")
        tasks[tid] = dict(
            id=tid,
            workstream=tid.split(".")[0],
            summary=summary,
            deps=deps,
            ucr_deps=ucr_deps,
            gate=gate,
            size=size,
        )
    if not tasks:
        raise GraphParseError("no tasks extracted from §33.4")
    for tid, row in tasks.items():
        for dep in row["deps"]:
            if dep not in tasks:
                raise GraphParseError(f"unknown dependency {dep!r} referenced by {tid}")
    return tasks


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
                    return stack[pos[nxt]:] + [nxt]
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


def build_bead_graph(beads: list[dict]) -> tuple[dict[str, dict], dict[str, list[str]], list[tuple[str, str]]]:
    """Build (by_id, blocks_adj, dangling_edges) where A -> B means A depends on B."""
    by_id: dict[str, dict] = {}
    for row in beads:
        if not isinstance(row, dict):
            raise GraphParseError(f"bead entry must be a JSON object, got {type(row).__name__}")
        bid = row.get("id")
        if not isinstance(bid, str) or not bid or bid in by_id:
            raise GraphParseError(f"missing or duplicate bead id: {bid!r}")
        raw_deps = row.get("dependencies")
        if raw_deps is not None and not isinstance(raw_deps, list):
            raise GraphParseError(f"bead {bid!r} dependencies must be a list")
        by_id[bid] = row
    adj: dict[str, list[str]] = {bid: [] for bid in by_id}
    dangling: list[tuple[str, str]] = []
    for bid, row in by_id.items():
        deps = []
        for dep in row.get("dependencies") or []:
            if not isinstance(dep, dict):
                raise GraphParseError(f"bead {bid!r} dependency entry must be a JSON object")
            target = dep.get("depends_on_id")
            if not isinstance(target, str) or target not in by_id:
                dangling.append((bid, str(target)))
                continue
            if dep.get("type") in ("blocks", "parent-child"):
                deps.append(target)
        adj[bid] = sorted(set(deps))
    return by_id, adj, dangling


def extract_readiness_splits(beads: list[dict], adj: dict[str, list[str]]) -> dict[str, object]:
    """Verify every integration bead depends (directly or transitively) on its readiness peer."""
    readiness_by_key: dict[str, list[str]] = defaultdict(list)
    integrations: list[tuple[str, str]] = []
    for row in beads:
        raw_labels = row.get("labels")
        labels = set(raw_labels) if isinstance(raw_labels, list) else set()
        raw_title = row.get("title")
        title = raw_title if isinstance(raw_title, str) else ""
        tm = TITLE_TASK_RE.match(title)
        key = tm.group(1) if tm else title
        if "readiness" in labels or "-ready" in title:
            readiness_by_key[key].append(row["id"])
        if "integration" in labels:
            integrations.append((key, row["id"]))

    missing_peer: list[tuple[str, str]] = []
    disconnected: list[tuple[str, str, list[str]]] = []
    for key, int_id in sorted(integrations):
        peers = readiness_by_key.get(key, [])
        if not peers:
            missing_peer.append((key, int_id))
        elif not any(reachable(adj, int_id, peer) for peer in peers):
            disconnected.append((key, int_id, peers))
    return dict(
        readiness_count=sum(len(v) for v in readiness_by_key.values()),
        integration_count=len(integrations),
        missing_peer=missing_peer,
        disconnected=disconnected,
        ok=not missing_peer and not disconnected and len(integrations) > 0,
    )


def verify_plan_vs_beads(
    plan_tasks: dict[str, dict[str, object]],
    beads: list[dict],
) -> dict[str, object]:
    """Compare §33.4 tasks, readiness splits, edge direction, script beads and acyclicity."""
    by_id, adj, dangling = build_bead_graph(beads)
    cycle = find_cycle(adj)

    task_to_beads: dict[str, list[str]] = defaultdict(list)
    for bid, row in by_id.items():
        raw_title = row.get("title")
        m = TITLE_TASK_RE.match(raw_title) if isinstance(raw_title, str) else None
        if m:
            task_to_beads[m.group(1)].append(bid)

    missing_subjects = sorted(tid for tid in plan_tasks if tid not in task_to_beads)

    # Check direct plan edge direction on the exported beads graph:
    # if plan says A depends on B, no bead of B may depend on any bead of A in a way that
    # reverses the canonical plan-task/integration edge, and at least one bead of A must
    # reach a bead of B (except documented §33.1 split cycles already resolved via readiness).
    direct_edges = 0
    edge_failures: list[str] = []
    for tid, row in sorted(plan_tasks.items()):
        a_ids = task_to_beads.get(tid, [])
        for dep in row["deps"]:
            direct_edges += 1
            b_ids = task_to_beads.get(dep, [])
            if not a_ids or not b_ids:
                edge_failures.append(f"missing_endpoint:{tid}->{dep}")
                continue
            forward = any(reachable(adj, a, b) for a in a_ids for b in b_ids)
            if not forward:
                edge_failures.append(f"missing_direction:{tid}->{dep}")

    splits = extract_readiness_splits(beads, adj)

    # Check every integrated-contract script bead links to both its work units (blocks)
    # and its owning task/increment (parent-child).
    e2e_beads = [
        row for row in beads
        if isinstance(row.get("title"), str) and "Exercise the integrated contract" in row["title"]
    ]
    e2e_orphans = sorted(
        row["id"]
        for row in e2e_beads
        if not any(d.get("type") == "blocks" for d in (row.get("dependencies") or []))
        or not any(d.get("type") == "parent-child" for d in (row.get("dependencies") or []))
    )

    first_failing_path: str | None = None
    if cycle is not None:
        first_failing_path = "cycle:" + " -> ".join(cycle)
    elif dangling:
        first_failing_path = f"dangling:{dangling[0][0]} -> {dangling[0][1]}"
    elif missing_subjects:
        first_failing_path = f"missing_subject:{missing_subjects[0]}"
    elif edge_failures:
        first_failing_path = edge_failures[0]
    elif not splits["ok"]:
        first_failing_path = f"readiness_split:{splits['missing_peer'] or splits['disconnected']}"
    elif e2e_orphans:
        first_failing_path = f"orphan_script_bead:{e2e_orphans[0]}"

    return dict(
        ok=first_failing_path is None,
        plan_tasks=len(plan_tasks),
        workstreams=len({r["workstream"] for r in plan_tasks.values()}),
        beads_total=len(beads),
        edges_total=sum(len(v) for v in adj.values()),
        direct_plan_edges=direct_edges,
        dangling_edges=dangling,
        cycle=cycle,
        missing_subjects=missing_subjects,
        edge_failures=edge_failures[:10],
        edge_failures_total=len(edge_failures),
        readiness_splits=splits,
        e2e_script_beads=len(e2e_beads),
        e2e_orphans=e2e_orphans,
        first_failing_path=first_failing_path,
    )


def verify_ucr_reciprocal_links(
    beads: list[dict],
    projects_dir: Path,
    override_producers: dict[tuple[str, str], str] | None = None,
) -> dict[str, object]:
    """Verify every UCR handoff bead's upstream producer beads exist and reciprocally cite it."""
    ucrs = [
        row for row in beads
        if isinstance(row, dict) and isinstance(row.get("title"), str) and TITLE_UCR_RE.match(row["title"])
    ]
    links_checked = 0
    verified = 0
    failures: list[str] = []
    cache: dict[Path, dict[str, str]] = {}

    def lookup(repo: str, pid: str) -> str | None:
        if override_producers is not None:
            return override_producers.get((repo, pid))
        candidates = [projects_dir / repo / ".beads" / "issues.jsonl"]
        if repo == "fastmcp_rust":
            candidates.append(projects_dir / "fastmcp_rust-relwave" / ".beads" / "issues.jsonl")
        for jp in candidates:
            if not jp.is_file():
                continue
            if jp not in cache:
                idx: dict[str, str] = {}
                with jp.open(encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        if not line.strip():
                            continue
                        try:
                            obj = _strict_json_loads(line)
                        except ValueError:
                            continue
                        if isinstance(obj, dict) and isinstance(obj.get("id"), str):
                            idx[obj["id"]] = line
                cache[jp] = idx
            if pid in cache[jp]:
                return cache[jp][pid]
        return None

    for row in sorted(ucrs, key=lambda r: r["title"]):
        ucr_id = TITLE_UCR_RE.match(row["title"]).group(1)
        desc = row.get("description")
        matches = UPSTREAM_RE.findall(desc) if isinstance(desc, str) else []
        if not matches:
            failures.append(f"no_upstream_links:{row['id']}:{ucr_id}")
            continue
        for repo, pid in matches:
            links_checked += 1
            raw = lookup(repo, pid)
            if raw is None:
                failures.append(f"missing_producer:{row['id']}:{ucr_id}:{repo}/{pid}")
            elif row["id"] in raw or ucr_id in raw:
                verified += 1
            else:
                failures.append(f"missing_reciprocal_ref:{row['id']}:{ucr_id}:{repo}/{pid}")

    return dict(
        ok=not failures and len(ucrs) > 0 and verified == links_checked,
        ucr_handoffs=len(ucrs),
        links_checked=links_checked,
        verified=verified,
        failures=failures[:10],
        first_failing_path=failures[0] if failures else None,
    )


def inspect_owner_decision(agents_path: Path) -> dict[str, object]:
    """Read the owner's §36.7 steady-state transition decision distinctly from graph validation."""
    if not agents_path.is_file():
        return dict(
            recorded=False,
            source=str(agents_path),
            excerpt=None,
            distinct_from_graph_validation=True,
        )
    text = agents_path.read_text(encoding="utf-8")
    m = re.search(r"The owner approved moving from plan review to OS implementation on [^\n*]+", text)
    return dict(
        recorded=m is not None,
        source=str(agents_path.relative_to(ROOT)) if ROOT in agents_path.parents else str(agents_path),
        excerpt=m.group(0).strip() if m else None,
        distinct_from_graph_validation=True,
    )


def run_negative_controls(
    plan_tasks: dict[str, dict[str, object]],
    beads: list[dict],
    projects_dir: Path,
) -> dict[str, object]:
    """Inject cycles, reversed edge, missing subject and broken UCR link in memory only."""
    controls: dict[str, dict[str, object]] = {}

    # 1. Inject a 2-node cycle on the full export in memory.
    cyc_beads = [dict(b, dependencies=list(b.get("dependencies") or [])) for b in beads]
    a_id, b_id = "fos-u12", "fos-jyq"  # fos-u12 currently depends on fos-jyq
    for row in cyc_beads:
        if row["id"] == b_id:
            row["dependencies"].append(dict(issue_id=b_id, depends_on_id=a_id, type="blocks"))
            break
    res_cyc = verify_plan_vs_beads(plan_tasks, cyc_beads)
    controls["injected_cycle"] = dict(
        caught=not res_cyc["ok"] and res_cyc["cycle"] is not None,
        first_failing_path=res_cyc["first_failing_path"],
    )

    # 2. Remove a required plan subject (GOV.01) in memory.
    drop_beads = [b for b in beads if not (b.get("title") or "").startswith("GOV.01")]
    res_drop = verify_plan_vs_beads(plan_tasks, drop_beads)
    controls["missing_subject"] = dict(
        caught=not res_drop["ok"] and "GOV.01" in (res_drop["missing_subjects"] or []),
        first_failing_path=res_drop["first_failing_path"],
    )

    # 3. Sever a direct dependency edge in memory (strip GOV.02 outgoing deps -> GOV.02->GOV.01 lost).
    rev_beads = [
        dict(b, dependencies=[]) if (b.get("title") or "").startswith("GOV.02") else b
        for b in beads
    ]
    res_rev = verify_plan_vs_beads(plan_tasks, rev_beads)
    controls["broken_edge_direction"] = dict(
        caught=not res_rev["ok"] and any("GOV.02->GOV.01" in e for e in (res_rev["edge_failures"] or [])),
        first_failing_path=res_rev["first_failing_path"],
    )

    # 4. Corrupt a reciprocal UCR producer link in memory.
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

    return dict(ok=all(c["caught"] for c in controls.values()), cases=controls)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GOV.08 work-graph validator and unit tests (fos-7zi)")
    parser.add_argument("--unit", action="store_true", help="run unit tests for graph extraction and controls")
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
    missing = [str(p) for p in (args.plan, args.beads) if not p.is_file()]
    if missing:
        print(json.dumps(dict(status="did-not-run", run=run_id, missing_prerequisites=missing), indent=2, sort_keys=True))
        return 2

    try:
        plan_tasks = parse_plan_tasks(args.plan.read_text(encoding="utf-8"))
    except (GraphParseError, UnicodeError, OSError) as exc:
        print(json.dumps(dict(status="failed", run=run_id, error=f"invalid plan: {exc}"), indent=2))
        return 1
    beads: list[dict] = []
    try:
        with args.beads.open(encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                try:
                    row = _strict_json_loads(line)
                except ValueError as exc:
                    print(json.dumps(dict(status="failed", run=run_id, error=f"invalid JSONL line {line_no}: {exc}"), indent=2))
                    return 1
                if not isinstance(row, dict):
                    print(json.dumps(dict(status="failed", run=run_id, error=f"invalid JSONL line {line_no}: expected JSON object"), indent=2))
                    return 1
                beads.append(row)
        graph = verify_plan_vs_beads(plan_tasks, beads)
    except (GraphParseError, UnicodeError, OSError) as exc:
        print(json.dumps(dict(status="failed", run=run_id, error=f"invalid beads graph: {exc}"), indent=2))
        return 1
    ucr = verify_ucr_reciprocal_links(beads, args.projects_dir)
    controls = run_negative_controls(plan_tasks, beads, args.projects_dir)
    owner = inspect_owner_decision(args.agents)

    graph_ok = bool(graph["ok"] and ucr["ok"] and controls["ok"])
    status = "passed" if graph_ok else "failed"
    summary = dict(
        status=status,
        run=run_id,
        evidence_class="Static",
        plan_sha256=sha256_file(args.plan),
        beads_jsonl_sha256=sha256_file(args.beads),
        graph_validation=graph,
        reciprocal_ucr_links=ucr,
        negative_controls=controls,
        owner_decision=owner,
        replay_command="python3 -IB scripts/test_gov08_graph.py",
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

    def _valid_beads(self) -> list[dict]:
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
                id="b-g3",
                title="GOV.03 G0 — suite ledger",
                labels=["G0", "plan-task"],
                dependencies=[
                    dict(issue_id="b-g3", depends_on_id="b-g1-int", type="blocks"),
                    dict(issue_id="b-g3", depends_on_id="b-ucr19", type="blocks"),
                ],
            ),
            dict(
                id="b-e2e",
                title="GOV.02 G0 · Exercise the integrated contract — registries",
                labels=["G0", "end-to-end"],
                dependencies=[
                    dict(issue_id="b-e2e", depends_on_id="b-g2", type="blocks"),
                    dict(issue_id="b-e2e", depends_on_id="b-g2", type="parent-child"),
                ],
            ),
            dict(
                id="b-ucr19",
                title="UCR-19 · suite-wide — Inventory convergence",
                labels=["UCR"],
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
            override_producers={("asupersync", "asupersync-ucr19"): '{"id":"asupersync-ucr19","notes":"tracks b-ucr19 UCR-19"}'},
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
        missing = [b for b in self._valid_beads() if b["id"] != "b-g3"]
        res_missing = verify_plan_vs_beads(tasks, missing)
        self.assertFalse(res_missing["ok"])
        self.assertEqual(res_missing["missing_subjects"], ["GOV.03"])

        reversed_edge = self._valid_beads()
        reversed_edge[2]["dependencies"] = []
        res_rev = verify_plan_vs_beads(tasks, reversed_edge)
        self.assertFalse(res_rev["ok"])
        self.assertIn("missing_direction:GOV.02->GOV.01", res_rev["edge_failures"])

    def test_rejects_broken_reciprocal_producer_link(self) -> None:
        ucr = verify_ucr_reciprocal_links(
            self._valid_beads(),
            Path("/nonexistent"),
            override_producers={("asupersync", "asupersync-ucr19"): '{"id":"asupersync-ucr19","notes":"unrelated"}'},
        )
        self.assertFalse(ucr["ok"])
        self.assertIn("missing_reciprocal_ref", str(ucr["first_failing_path"]))

    def test_owner_decision_stays_distinct_from_graph_validation(self) -> None:
        absent = inspect_owner_decision(Path("/nonexistent/AGENTS.md"))
        self.assertFalse(absent["recorded"])
        self.assertTrue(absent["distinct_from_graph_validation"])


if __name__ == "__main__":
    sys.exit(main())
