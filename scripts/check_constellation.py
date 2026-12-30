#!/usr/bin/env python3
"""GOV.03 (`fos-wapqj`) suite convergence and inventory verifier.

Reconciles `constellation.lock` against `COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`
(§§3.6, 28, 32.3, 32.4), scans workspace `Cargo.toml` manifests for forbidden
sibling-checkout `path` dependencies and unadmitted suite links, reports
UCR-19 runtime/RaptorQ convergence gaps, and evaluates negative-control probes
for unclassified projects, removed nested crates, alias source drift, mixed
images, and unclassified C/C++ boundaries.

Exit codes (three-state C5 contract):
  0  all requested checks passed
  1  one or more verification checks failed
  2  unavailable (missing required input file or malformed fixture)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_INDEX_SNAPSHOT = "Dicklesworthstone@982860414797"
EXPECTED_PLAN_SECTIONS = ["3.6", "28", "32.3", "32.4"]
EXPECTED_TARGET_ASUPERSYNC = "0.7.0"
EXPECTED_TARGET_RAPTORQ = "asupersync-builtin"
EXPECTED_PLAN_ROW_COUNT = 76
EXPECTED_UNPUBLISHED_COUNT = 13
EXPECTED_UCR_COUNT = 42
EXPECTED_UCR_URL_COUNT = 53
EXPECTED_C_CENSUS_COUNT = 21
# What a build script needs only to compile C or to find a compiled C library.
C_BUILD_TOOLS = frozenset(
    {"autotools", "bindgen", "cc", "cmake", "cxx-build", "nasm-rs", "pkg-config", "vcpkg"}
)


def _is_tokio_crate(name: str) -> bool:
    """Doctrine C2: nothing from the Tokio ecosystem, anywhere, ever."""
    lower = name.lower().replace("_", "-")
    return (
        lower == "tokio"
        or lower.startswith("tokio-")
        or lower == "hyper"
        or lower.startswith("hyper-")
        or lower == "tower"
        or lower.startswith("tower-")
        or lower == "tonic"
        or lower.startswith("tonic-")
        or lower == "axum"
        or lower.startswith("axum-")
        or lower in ("mio", "reqwest", "warp")
    )

VALID_UCR_STATES = frozenset({"open", "verified", "closed-with-consumer-evidence"})
VALID_C_POLICIES = frozenset(
    {"temporary-with-exit", "confined-zone", "excluded-native", "out-of-scope"}
)
HEX_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_ID_CHARS = frozenset("(),; \t`\u2020")


def sha256_file(path: Path) -> str:
    """Return hex SHA-256 digest of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def split_outside_parens(text: str) -> list[str]:
    """Split on commas and semicolons that occur outside parentheses."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch in ",;" and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def parse_sec28_items(cell: str, row_idx: int) -> list[dict[str, Any]]:
    """Unpack a single §28 Project table cell into canonical project entries."""
    raw_cell = cell.strip()
    out: list[dict[str, Any]] = []

    m_only = re.fullmatch(
        r"(One|Eight|Three)\s+unpublished\s+repositor(?:y|ies)\s*\u2020?",
        raw_cell,
        re.IGNORECASE,
    )
    if m_only:
        words = {"one": 1, "eight": 8, "three": 3}
        return [
            {
                "id": f"unpublished_group_row_{row_idx:02d}",
                "audited": False,
                "unpublished_count": words[m_only.group(1).lower()],
                "inline_aliases": [],
            }
        ]

    trailing_unpub = 0
    trailing_unpub_dagger = False
    working = raw_cell
    m_trail = re.search(
        r",?\s+and\s+(one|three)\s+unpublished\s+(?:utility|repositories)\s*(\u2020?)\s*$",
        working,
        re.IGNORECASE,
    )
    if m_trail:
        trailing_unpub = 1 if m_trail.group(1).lower() == "one" else 3
        trailing_unpub_dagger = bool(m_trail.group(2))
        working = working[: m_trail.start()].strip()

    raw_parts = split_outside_parens(working)
    dagger_positions = [i for i, p in enumerate(raw_parts) if "\u2020" in p]
    if trailing_unpub_dagger and not dagger_positions:
        whole_row_unaudited = True
        per_item_dagger = False
    elif (
        len(dagger_positions) == 1
        and dagger_positions[0] == len(raw_parts) - 1
        and ";" not in working
    ):
        whole_row_unaudited = True
        per_item_dagger = False
    elif dagger_positions:
        whole_row_unaudited = False
        per_item_dagger = True
    else:
        whole_row_unaudited = False
        per_item_dagger = False

    for raw_part in raw_parts:
        item_audited = (
            False
            if whole_row_unaudited
            else ("\u2020" not in raw_part if per_item_dagger else True)
        )
        cleaned = raw_part.replace("\u2020", "").strip()
        if not cleaned:
            continue
        aliases: list[str] = []
        m_paren = re.search(r"\(([^)]+)\)", cleaned)
        if m_paren:
            inside = m_paren.group(1)
            base = cleaned[: m_paren.start()].strip()
            backticks = re.findall(r"`([^`]+)`", inside)
            if backticks:
                aliases.extend(backticks)
            elif inside == "RCH, RABS":
                aliases.extend(["RCH", "RABS"])
        else:
            base = cleaned
        out.append(
            {
                "id": base,
                "audited": item_audited,
                "unpublished_count": 0,
                "inline_aliases": aliases,
            }
        )

    if trailing_unpub:
        out.append(
            {
                "id": f"unpublished_group_row_{row_idx:02d}",
                "audited": False,
                "unpublished_count": trailing_unpub,
                "inline_aliases": [],
            }
        )
    return out


def parse_plan_sec28(plan_text: str) -> tuple[int, dict[str, dict[str, Any]]]:
    """Parse §28 Suite Amalgamation Map from the comprehensive plan."""
    if "## 28. Suite Amalgamation Map" not in plan_text:
        raise ValueError("Missing '## 28. Suite Amalgamation Map' section in plan")
    sec28 = plan_text.split("## 28. Suite Amalgamation Map", 1)[1].split(
        "**What this map does not claim.**", 1
    )[0]
    rows: list[list[str]] = []
    for line in sec28.splitlines():
        if (
            line.startswith("|")
            and not line.startswith("|---")
            and not line.startswith("| Project ")
        ):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) == 6 and not (cells[0].startswith("**") and not cells[1]):
                rows.append(cells)

    expected: dict[str, dict[str, Any]] = {}
    for row_idx, (proj_cell, _what, role, cls_str, gate, _notes) in enumerate(rows, 1):
        first_gate = "none" if gate == "\u2014" else gate
        for item in parse_sec28_items(proj_cell, row_idx):
            pid = item["id"]
            if pid in expected:
                raise ValueError(f"Duplicate §28 project id parsed from plan: {pid}")
            expected[pid] = {
                "id": pid,
                "plan_row": row_idx,
                "class": cls_str,
                "role": role,
                "first_gate": first_gate,
                "audited": item["audited"],
                "unpublished_count": item["unpublished_count"],
                "inline_aliases": item["inline_aliases"],
            }
    return len(rows), expected


def parse_plan_sec36(plan_text: str) -> dict[str, dict[str, Any]]:
    """Parse §3.6 Upstream Change Requests (UCR-01..UCR-42) and GitHub issue URLs."""
    if "### 3.6 Upstream change requests" not in plan_text:
        raise ValueError("Missing '### 3.6 Upstream change requests' section in plan")
    sec36 = plan_text.split("### 3.6 Upstream change requests", 1)[1].split(
        "\nA late request requires", 1
    )[0]
    expected: dict[str, dict[str, Any]] = {}
    for line in sec36.splitlines():
        if not line.startswith("| UCR-"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != 4:
            continue
        ucr_id, repo_cell, change_desc, unblocks_cell = cells
        urls = re.findall(r"https://github\.com/Dicklesworthstone/[^)]+", repo_cell)
        producers: list[str] = []
        for url in urls:
            repo_name = url.split("github.com/Dicklesworthstone/", 1)[1].split(
                "/issues/", 1
            )[0]
            if repo_name not in producers:
                producers.append(repo_name)
        consumers = re.findall(r"\b[A-Z]{3}\.\d{2}\b", unblocks_cell)
        expected[ucr_id] = {
            "id": ucr_id,
            "producers": producers,
            "consumers": consumers,
            "issue_urls": urls,
            "summary": change_desc,
        }
    return expected


def parse_plan_sec324(plan_text: str) -> dict[str, dict[str, Any]]:
    """Parse §32.4 Census of C and C++ boundaries (C-01..C-21)."""
    if "### 32.4 The census of C and C++" not in plan_text:
        raise ValueError("Missing '### 32.4 The census of C and C++' section in plan")
    sec324 = plan_text.split("### 32.4 The census of C and C++", 1)[1].split(
        "\nClassify each preceding row", 1
    )[0]
    rows: list[list[str]] = []
    for line in sec324.splitlines():
        if (
            line.startswith("|")
            and not line.startswith("|---")
            and not line.startswith("| Instance ")
        ):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) == 4:
                rows.append(cells)

    expected: dict[str, dict[str, Any]] = {}
    for idx, (instance, where_runs, why_exists, exit_plan) in enumerate(rows, 1):
        cid = f"C-{idx:02d}"
        expected[cid] = {
            "id": cid,
            "instance": instance,
            "where_it_runs": where_runs,
            "why": why_exists,
            "exit_plan": exit_plan,
        }
    return expected


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _exact_scalar_eq(left: Any, right: Any) -> bool:
    if isinstance(right, bool):
        return isinstance(left, bool) and left is right
    if isinstance(right, int):
        return _is_strict_int(left) and left == right
    if isinstance(right, str):
        return isinstance(left, str) and left == right
    return left == right


def make_error(code: str, message: str, **details: Any) -> dict[str, Any]:
    """Construct a structured, deterministic error record."""
    rec: dict[str, Any] = {"code": code, "message": message}
    for key in sorted(details.keys()):
        rec[key] = details[key]
    return rec


def validate_lock_and_plan(
    lock_data: dict[str, Any],
    plan_text: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Validate constellation.lock schema and reconcile it against plan §§3.6, 28, 32.4."""
    errors: list[dict[str, Any]] = []

    meta = lock_data.get("meta")
    if not isinstance(meta, dict):
        errors.append(make_error("MalformedMeta", "Missing [meta] table in lock"))
        meta = {}
    else:
        if not _is_strict_int(meta.get("schema")) or meta["schema"] != 1:
            errors.append(
                make_error(
                    "SchemaMismatch",
                    f"Expected meta.schema = 1, got {meta.get('schema')!r}",
                )
            )
        if meta.get("index_snapshot") != EXPECTED_INDEX_SNAPSHOT:
            errors.append(
                make_error(
                    "IndexSnapshotMismatch",
                    f"Expected index_snapshot {EXPECTED_INDEX_SNAPSHOT!r}, got {meta.get('index_snapshot')!r}",
                )
            )
        if meta.get("plan_sections") != EXPECTED_PLAN_SECTIONS:
            errors.append(
                make_error(
                    "PlanSectionsMismatch",
                    f"Expected plan_sections {EXPECTED_PLAN_SECTIONS!r}, got {meta.get('plan_sections')!r}",
                )
            )

    conv = lock_data.get("convergence")
    if not isinstance(conv, dict):
        errors.append(
            make_error("MalformedConvergence", "Missing [convergence] table in lock")
        )
        conv = {}
    else:
        if conv.get("target_asupersync_line") != EXPECTED_TARGET_ASUPERSYNC:
            errors.append(
                make_error(
                    "TargetAsupersyncMismatch",
                    f"Expected target_asupersync_line {EXPECTED_TARGET_ASUPERSYNC!r}, got {conv.get('target_asupersync_line')!r}",
                )
            )
        if conv.get("target_raptorq_source") != EXPECTED_TARGET_RAPTORQ:
            errors.append(
                make_error(
                    "TargetRaptorqMismatch",
                    f"Expected target_raptorq_source {EXPECTED_TARGET_RAPTORQ!r}, got {conv.get('target_raptorq_source')!r}",
                )
            )
        if (
            not _is_strict_int(conv.get("unpublished_repository_count"))
            or conv.get("unpublished_repository_count") != EXPECTED_UNPUBLISHED_COUNT
        ):
            errors.append(
                make_error(
                    "UnpublishedCountHeaderMismatch",
                    f"Expected convergence.unpublished_repository_count = {EXPECTED_UNPUBLISHED_COUNT}, got {conv.get('unpublished_repository_count')!r}",
                )
            )
        if not isinstance(conv.get("ucr19_open"), bool):
            errors.append(
                make_error(
                    "MalformedConvergence",
                    f"Expected boolean convergence.ucr19_open, got {conv.get('ucr19_open')!r}",
                )
            )

    raw_linked = conv.get("workspace_linked_suite_crates", [])
    if not isinstance(raw_linked, list) or not all(isinstance(x, str) for x in raw_linked):
        errors.append(
            make_error(
                "MalformedLinkedCrates",
                "convergence.workspace_linked_suite_crates must be a list of strings",
            )
        )
        linked_suite_crates = set()
    else:
        linked_suite_crates = set(raw_linked)

    plan_row_count, expected_projects = parse_plan_sec28(plan_text)
    if plan_row_count != EXPECTED_PLAN_ROW_COUNT:
        errors.append(
            make_error(
                "PlanRowCountDrift",
                f"Expected {EXPECTED_PLAN_ROW_COUNT} rows in plan §28, parsed {plan_row_count}",
            )
        )

    raw_projects = lock_data.get("project")
    if not isinstance(raw_projects, list):
        errors.append(
            make_error("MalformedProjects", "Missing [[project]] array in lock")
        )
        raw_projects = []

    projects_by_id: dict[str, dict[str, Any]] = {}
    unpublished_sum = 0
    total_aliases = 0
    total_nested = 0
    rows_covered: set[int] = set()

    for idx, proj in enumerate(raw_projects):
        if not isinstance(proj, dict):
            errors.append(
                make_error("MalformedProjectEntry", f"project[{idx}] is not a table")
            )
            continue
        pid = proj.get("id")
        if not isinstance(pid, str) or not pid.strip():
            errors.append(
                make_error(
                    "MissingProjectId", f"project[{idx}] is missing a non-empty id"
                )
            )
            continue
        if any(ch in FORBIDDEN_ID_CHARS for ch in pid):
            errors.append(
                make_error(
                    "MalformedProjectId",
                    f"project id {pid!r} contains forbidden syntax characters",
                    project=pid,
                )
            )
        if pid in projects_by_id:
            errors.append(
                make_error(
                    "DuplicateProjectId",
                    f"Duplicate [[project]] entry for {pid!r}",
                    project=pid,
                )
            )
            continue
        projects_by_id[pid] = proj

        # Required classification fields (role, owner, class, first_gate).
        for req_field in ("class", "owner", "role", "first_gate"):
            val = proj.get(req_field)
            if not isinstance(val, str) or not val.strip():
                errors.append(
                    make_error(
                        "MissingOwnerOrRole",
                        f"project {pid!r} is missing required field {req_field!r}",
                        project=pid,
                        field=req_field,
                    )
                )

        # Required convergence & census fields.
        for req_field in (
            "asupersync_line",
            "raptorq_source",
            "distance_from_target",
            "unsafe_census_sha256",
            "c_census_sha256",
        ):
            val = proj.get(req_field)
            if not isinstance(val, str) or not val.strip():
                errors.append(
                    make_error(
                        "MissingProjectMetadata",
                        f"project {pid!r} is missing required metadata {req_field!r}",
                        project=pid,
                        field=req_field,
                    )
                )

        admitted = proj.get("admitted_commit", "")
        if not isinstance(admitted, str):
            errors.append(
                make_error(
                    "InvalidAdmittedCommit",
                    f"project {pid!r} admitted_commit must be a string",
                    project=pid,
                )
            )
        elif admitted:
            # The list names crates, and `frankensqlite` for one has none of its own name.
            crates = {pid}
            crates.update(n.get("crate") for n in proj.get("nested_crates", []) if isinstance(n, dict))
            crates.update(a.get("target_crate") for a in proj.get("aliases", []) if isinstance(a, dict))
            if not crates & linked_suite_crates:
                errors.append(
                    make_error(
                        "UnlinkedAdmittedCommit",
                        f"project {pid!r} claims admitted_commit {admitted!r} while not in workspace_linked_suite_crates",
                        project=pid,
                        admitted_commit=admitted,
                    )
                )
            elif not HEX_COMMIT_RE.fullmatch(admitted):
                errors.append(
                    make_error(
                        "MalformedAdmittedCommit",
                        f"project {pid!r} admitted_commit {admitted!r} is not a 7-40 char lowercase hex SHA",
                        project=pid,
                        admitted_commit=admitted,
                    )
                )

        plan_row = proj.get("plan_row")
        if isinstance(plan_row, int) and not isinstance(plan_row, bool) and 1 <= plan_row <= plan_row_count:
            rows_covered.add(plan_row)
        else:
            errors.append(
                make_error(
                    "InvalidPlanRow",
                    f"project {pid!r} has invalid plan_row {plan_row!r}",
                    project=pid,
                )
            )

        unpub_count = proj.get("unpublished_count", 0)
        if isinstance(unpub_count, int) and not isinstance(unpub_count, bool) and unpub_count > 0:
            unpublished_sum += unpub_count
            if not pid.startswith("unpublished_group_row_"):
                errors.append(
                    make_error(
                        "UnpublishedRepoNamed",
                        f"OQ-06 violation: unpublished entry {pid!r} must use anonymous unpublished_group_row_NN id",
                        project=pid,
                    )
                )

        aliases = proj.get("aliases", [])
        if not isinstance(aliases, list):
            errors.append(
                make_error(
                    "MalformedAliases",
                    f"project {pid!r} aliases must be a list",
                    project=pid,
                )
            )
        else:
            seen_aliases: set[str] = set()
            for a_idx, alias_obj in enumerate(aliases):
                if not isinstance(alias_obj, dict):
                    errors.append(
                        make_error(
                            "MalformedAliasEntry",
                            f"project {pid!r} aliases[{a_idx}] must be an inline table",
                            project=pid,
                        )
                    )
                    continue
                for a_key in ("alias", "target_crate", "pinned_source", "pinned_version"):
                    a_val = alias_obj.get(a_key)
                    if not isinstance(a_val, str) or not a_val.strip():
                        errors.append(
                            make_error(
                                "IncompleteAliasPin",
                                f"project {pid!r} aliases[{a_idx}] missing {a_key!r}",
                                project=pid,
                                field=a_key,
                            )
                        )
                a_name = str(alias_obj.get("alias", ""))
                if a_name in seen_aliases:
                    errors.append(
                        make_error(
                            "DuplicateAlias",
                            f"project {pid!r} defines duplicate alias {a_name!r}",
                            project=pid,
                            alias=a_name,
                        )
                    )
                seen_aliases.add(a_name)
                total_aliases += 1

        nested = proj.get("nested_crates", [])
        if not isinstance(nested, list):
            errors.append(
                make_error(
                    "MalformedNestedCrates",
                    f"project {pid!r} nested_crates must be a list",
                    project=pid,
                )
            )
        else:
            seen_nested: set[str] = set()
            for n_idx, n_obj in enumerate(nested):
                if not isinstance(n_obj, dict):
                    errors.append(
                        make_error(
                            "MalformedNestedCrateEntry",
                            f"project {pid!r} nested_crates[{n_idx}] must be an inline table",
                            project=pid,
                        )
                    )
                    continue
                for n_key in ("crate", "role", "first_gate"):
                    n_val = n_obj.get(n_key)
                    if not isinstance(n_val, str) or not n_val.strip():
                        errors.append(
                            make_error(
                                "IncompleteNestedCratePin",
                                f"project {pid!r} nested_crates[{n_idx}] missing {n_key!r}",
                                project=pid,
                                field=n_key,
                            )
                        )
                c_name = str(n_obj.get("crate", ""))
                if c_name in seen_nested:
                    errors.append(
                        make_error(
                            "DuplicateNestedCrate",
                            f"project {pid!r} lists duplicate nested crate {c_name!r}",
                            project=pid,
                            crate=c_name,
                        )
                    )
                seen_nested.add(c_name)
                total_nested += 1

    # Cross-check parent_project links.
    for pid, proj in sorted(projects_by_id.items()):
        parent = proj.get("parent_project", "")
        if parent:
            parent_proj = projects_by_id.get(parent)
            if parent_proj is None:
                errors.append(
                    make_error(
                        "UnknownParentProject",
                        f"project {pid!r} references missing parent_project {parent!r}",
                        project=pid,
                        parent_project=parent,
                    )
                )
            else:
                parent_nested = {
                    n.get("crate")
                    for n in parent_proj.get("nested_crates", [])
                    if isinstance(n, dict)
                }
                if pid not in parent_nested:
                    errors.append(
                        make_error(
                            "ParentNestedLinkMismatch",
                            f"project {pid!r} claims parent_project {parent!r}, but {parent!r}.nested_crates does not list {pid!r}",
                            project=pid,
                            parent_project=parent,
                        )
                    )

    # Reconcile §28 plan entries <-> constellation.lock projects.
    for pid, exp in sorted(expected_projects.items()):
        got = projects_by_id.get(pid)
        if got is None:
            errors.append(
                make_error(
                    "MissingPlanProject",
                    f"§28 row {exp['plan_row']} project {pid!r} is missing from constellation.lock",
                    project=pid,
                    plan_row=exp["plan_row"],
                )
            )
            continue
        for cmp_key in ("plan_row", "class", "role", "first_gate", "audited"):
            if not _exact_scalar_eq(got.get(cmp_key), exp[cmp_key]):
                errors.append(
                    make_error(
                        "PlanDrift",
                        f"project {pid!r} field {cmp_key!r} diverges from §28: expected {exp[cmp_key]!r}, got {got.get(cmp_key)!r}",
                        project=pid,
                        field=cmp_key,
                        expected=exp[cmp_key],
                        observed=got.get(cmp_key),
                    )
                )
        got_unpub = got.get("unpublished_count", 0)
        if not _is_strict_int(got_unpub) or exp["unpublished_count"] != got_unpub:
            errors.append(
                make_error(
                    "UnpublishedGroupCountDrift",
                    f"project {pid!r} unpublished_count expected {exp['unpublished_count']}, got {got_unpub!r}",
                    project=pid,
                )
            )
        got_alias_names = {
            a.get("alias")
            for a in got.get("aliases", [])
            if isinstance(a, dict) and isinstance(a.get("alias"), str)
        }
        for inline_alias in exp["inline_aliases"]:
            if inline_alias not in got_alias_names:
                errors.append(
                    make_error(
                        "MissingPlanAlias",
                        f"project {pid!r} is missing §28 inline alias {inline_alias!r}",
                        project=pid,
                        alias=inline_alias,
                    )
                )

    for pid in sorted(set(projects_by_id.keys()) - set(expected_projects.keys())):
        errors.append(
            make_error(
                "UnclassifiedProject",
                f"project {pid!r} in constellation.lock is not reconciled in plan §28",
                project=pid,
                source="constellation.lock",
            )
        )

    if len(rows_covered) != plan_row_count:
        missing_rows = sorted(set(range(1, plan_row_count + 1)) - rows_covered)
        errors.append(
            make_error(
                "MissingPlanRows",
                f"§28 rows uncovered in constellation.lock: {missing_rows}",
                missing_rows=missing_rows,
            )
        )

    if unpublished_sum != EXPECTED_UNPUBLISHED_COUNT:
        errors.append(
            make_error(
                "UnpublishedCountMismatch",
                f"Expected sum of unpublished_count = {EXPECTED_UNPUBLISHED_COUNT}, got {unpublished_sum}",
                expected=EXPECTED_UNPUBLISHED_COUNT,
                observed=unpublished_sum,
            )
        )

    # Reconcile §3.6 UCRs (42 UCRs, 53 upstream GitHub issue URLs).
    expected_ucrs = parse_plan_sec36(plan_text)
    raw_ucrs = lock_data.get("ucr")
    if not isinstance(raw_ucrs, list):
        errors.append(make_error("MalformedUcrs", "Missing [[ucr]] array in lock"))
        raw_ucrs = []
    ucrs_by_id: dict[str, dict[str, Any]] = {}
    total_ucr_urls = 0
    for idx, ucr in enumerate(raw_ucrs):
        if not isinstance(ucr, dict):
            errors.append(make_error("MalformedUcrEntry", f"ucr[{idx}] is not a table"))
            continue
        uid = ucr.get("id")
        if not isinstance(uid, str) or not uid:
            errors.append(make_error("MissingUcrId", f"ucr[{idx}] missing id"))
            continue
        if uid in ucrs_by_id:
            errors.append(make_error("DuplicateUcrId", f"Duplicate [[ucr]] {uid!r}", ucr=uid))
            continue
        ucrs_by_id[uid] = ucr
        state = ucr.get("state")
        if state not in VALID_UCR_STATES:
            errors.append(
                make_error(
                    "InvalidUcrState",
                    f"{uid} has invalid state {state!r}",
                    ucr=uid,
                    state=state,
                )
            )
        elif state == "verified":
            prod_ev = ucr.get("producer_evidence")
            prod_commit = ucr.get("producer_commit")
            prod_lock = ucr.get("producer_lock_sha256")
            if (
                not isinstance(prod_ev, str)
                or not prod_ev.strip()
                or not isinstance(prod_commit, str)
                or not HEX_COMMIT_RE.fullmatch(prod_commit)
                or not isinstance(prod_lock, str)
                or not HEX_SHA256_RE.fullmatch(prod_lock)
            ):
                errors.append(
                    make_error(
                        "UnprovenUcrVerification",
                        f"{uid} claims state='verified' without valid producer_evidence, producer_commit, and producer_lock_sha256",
                        ucr=uid,
                    )
                )
        elif state == "closed-with-consumer-evidence" and (
            not isinstance(ucr.get("consumer_evidence"), str)
            or not ucr["consumer_evidence"].strip()
        ):
            errors.append(
                make_error(
                    "UnprovenUcrClosure",
                    f"{uid} claims closed-with-consumer-evidence without consumer_evidence",
                    ucr=uid,
                )
            )
        urls = ucr.get("issue_urls", [])
        if isinstance(urls, list):
            total_ucr_urls += len(urls)

    if "UCR-19" in ucrs_by_id and isinstance(conv.get("ucr19_open"), bool):
        expected_ucr19_open = ucrs_by_id["UCR-19"].get("state") != "closed-with-consumer-evidence"
        if conv["ucr19_open"] is not expected_ucr19_open:
            errors.append(
                make_error(
                    "Ucr19OpenMismatch",
                    f"convergence.ucr19_open={conv['ucr19_open']!r} disagrees with UCR-19 state {ucrs_by_id['UCR-19'].get('state')!r}",
                    ucr="UCR-19",
                )
            )

    for uid, exp_u in sorted(expected_ucrs.items()):
        got_u = ucrs_by_id.get(uid)
        if got_u is None:
            errors.append(
                make_error(
                    "MissingUcr",
                    f"§3.6 {uid} is missing from constellation.lock",
                    ucr=uid,
                )
            )
            continue
        if got_u.get("issue_urls") != exp_u["issue_urls"]:
            errors.append(
                make_error(
                    "UcrIssueUrlDrift",
                    f"{uid} issue_urls diverge from §3.6",
                    ucr=uid,
                    expected=exp_u["issue_urls"],
                    observed=got_u.get("issue_urls"),
                )
            )
        if got_u.get("producers") != exp_u["producers"]:
            errors.append(
                make_error(
                    "UcrProducerDrift",
                    f"{uid} producers diverge from §3.6",
                    ucr=uid,
                    expected=exp_u["producers"],
                    observed=got_u.get("producers"),
                )
            )

    for uid in sorted(set(ucrs_by_id.keys()) - set(expected_ucrs.keys())):
        errors.append(
            make_error(
                "UnknownUcr",
                f"constellation.lock contains {uid!r} not present in plan §3.6",
                ucr=uid,
            )
        )

    if len(expected_ucrs) != EXPECTED_UCR_COUNT:
        errors.append(
            make_error(
                "PlanUcrCountDrift",
                f"Expected {EXPECTED_UCR_COUNT} UCRs in plan §3.6, parsed {len(expected_ucrs)}",
            )
        )
    if total_ucr_urls != EXPECTED_UCR_URL_COUNT:
        errors.append(
            make_error(
                "UcrUrlCountMismatch",
                f"Expected {EXPECTED_UCR_URL_COUNT} verified upstream issue URLs, found {total_ucr_urls}",
                expected=EXPECTED_UCR_URL_COUNT,
                observed=total_ucr_urls,
            )
        )

    # Cross-check project.open_ucrs references against reconciled §3.6 UCRs.
    for pid, proj in sorted(projects_by_id.items()):
        open_ucrs = proj.get("open_ucrs", [])
        if not isinstance(open_ucrs, list):
            errors.append(
                make_error(
                    "MalformedOpenUcrs",
                    f"project {pid!r} open_ucrs must be a list",
                    project=pid,
                )
            )
            continue
        for uid in open_ucrs:
            if not isinstance(uid, str) or uid not in expected_ucrs:
                errors.append(
                    make_error(
                        "UnknownProjectUcr",
                        f"project {pid!r} references unknown open_ucrs entry {uid!r}",
                        project=pid,
                        ucr=uid,
                    )
                )

    # Reconcile §32.4 C/C++ census (21 rows).
    expected_c = parse_plan_sec324(plan_text)
    raw_c = lock_data.get("c_census")
    if not isinstance(raw_c, list):
        errors.append(
            make_error("MalformedCCensus", "Missing [[c_census]] array in lock")
        )
        raw_c = []
    c_by_id: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(raw_c):
        if not isinstance(entry, dict):
            errors.append(
                make_error("MalformedCCensusEntry", f"c_census[{idx}] is not a table")
            )
            continue
        cid = entry.get("id")
        if not isinstance(cid, str) or not cid:
            errors.append(make_error("MissingCCensusId", f"c_census[{idx}] missing id"))
            continue
        if cid in c_by_id:
            errors.append(
                make_error("DuplicateCCensusId", f"Duplicate [[c_census]] {cid!r}", id=cid)
            )
            continue
        c_by_id[cid] = entry
        policy = entry.get("policy")
        if policy not in VALID_C_POLICIES:
            errors.append(
                make_error(
                    "InvalidCCensusPolicy",
                    f"{cid} has invalid policy {policy!r}",
                    id=cid,
                    policy=policy,
                )
            )

    for cid, exp_c in sorted(expected_c.items()):
        got_c = c_by_id.get(cid)
        if got_c is None:
            errors.append(
                make_error(
                    "MissingCCensusRow",
                    f"§32.4 row {cid} ({exp_c['instance']}) is missing from constellation.lock",
                    id=cid,
                )
            )
            continue
        for c_field in ("instance", "where_it_runs", "why", "exit_plan"):
            if got_c.get(c_field) != exp_c[c_field]:
                errors.append(
                    make_error(
                        "CCensusDrift",
                        f"{cid} field {c_field!r} diverges from §32.4",
                        id=cid,
                        field=c_field,
                        expected=exp_c[c_field],
                        observed=got_c.get(c_field),
                    )
                )

    for cid in sorted(set(c_by_id.keys()) - set(expected_c.keys())):
        errors.append(
            make_error(
                "UnknownCCensusRow",
                f"constellation.lock contains C/C++ census row {cid!r} not in §32.4",
                id=cid,
            )
        )

    if len(expected_c) != EXPECTED_C_CENSUS_COUNT:
        errors.append(
            make_error(
                "PlanCCensusCountDrift",
                f"Expected {EXPECTED_C_CENSUS_COUNT} rows in §32.4, parsed {len(expected_c)}",
            )
        )

    stats = {
        "plan_rows": plan_row_count,
        "projects": len(projects_by_id),
        "audited_projects": sum(1 for p in projects_by_id.values() if p.get("audited") is True),
        "unaudited_projects": sum(1 for p in projects_by_id.values() if p.get("audited") is False),
        "unpublished_repositories": unpublished_sum,
        "aliases": total_aliases,
        "nested_crates": total_nested,
        "ucrs": len(ucrs_by_id),
        "ucr_issue_urls": total_ucr_urls,
        "c_census_rows": len(c_by_id),
        "workspace_linked_suite_crates": sorted(linked_suite_crates),
    }
    return errors, stats


def _iter_manifest_dep_tables(parsed: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Collect every dependency, patch, and replace table from a Cargo.toml manifest."""
    tables: list[tuple[str, dict[str, Any]]] = []
    ws = parsed.get("workspace")
    if isinstance(ws, dict) and isinstance(ws.get("dependencies"), dict):
        tables.append(("workspace.dependencies", ws["dependencies"]))
    for key in ("dependencies", "dev-dependencies", "build-dependencies", "replace"):
        tbl = parsed.get(key)
        if isinstance(tbl, dict):
            tables.append((key, tbl))
    patch_tbl = parsed.get("patch")
    if isinstance(patch_tbl, dict):
        for source_key, deps in patch_tbl.items():
            if isinstance(deps, dict):
                tables.append((f"patch.{source_key}", deps))
    target_tbl = parsed.get("target")
    if isinstance(target_tbl, dict):
        for cfg_name, cfg_val in target_tbl.items():
            if not isinstance(cfg_val, dict):
                continue
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                tbl = cfg_val.get(key)
                if isinstance(tbl, dict):
                    tables.append((f"target.{cfg_name}.{key}", tbl))
    return tables


def _norm_crate_name(name: str) -> str:
    return name.strip().lower().replace("-", "_")


def _extract_replace_crate_name(dep_key: str) -> str:
    tail = dep_key.rsplit("#", 1)[-1]
    return tail.split(":", 1)[0].strip()


def _workspace_member_prefix(member: str) -> str:
    for idx, ch in enumerate(member):
        if ch in "*?[":
            return member[:idx].rstrip("/") or "."
    return member


def check_linked_closure(
    manifest: Path,
    workspace_root: Path,
    lock_data: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Judge what Cargo resolved for a crate that links the suite (§32.3, UCR-19).

    The rules for an image profile, applied to the real `Cargo.lock`. Every crate from git must
    also be at the revision that `constellation.lock` admits for its project, and none may bring a
    C compiler into the build.
    """
    rel_manifest = str(manifest.relative_to(workspace_root))
    try:
        own = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return [
            make_error(
                "UnresolvedLinkedClosure",
                f"Failed to parse linked manifest {rel_manifest}: {exc}",
                manifest=rel_manifest,
            )
        ], {}
    name = own.get("package", {}).get("name")
    blake3 = own.get("dependencies", {}).get("blake3")
    # With `pure` on an unconditional normal dependency, its build script links nothing that it compiled.
    blake3_features = (
        blake3.get("features", [])
        if isinstance(blake3, dict) and not blake3.get("optional") and isinstance(blake3.get("features"), list)
        else []
    )
    resolved_root = workspace_root.resolve()
    folder = manifest.parent.resolve()
    while not (folder / "Cargo.lock").exists() and folder != resolved_root and folder != folder.parent:
        folder = folder.parent
    cargo_lock = folder / "Cargo.lock"
    if cargo_lock.is_symlink():
        return [
            make_error(
                "ForbiddenSymlink",
                f"Symlinked Cargo.lock refused for linked closure {rel_manifest}: {cargo_lock}",
                manifest=rel_manifest,
                path=str(cargo_lock),
            )
        ], {}
    try:
        content = cargo_lock.read_bytes()
        packages = tomllib.loads(content.decode("utf-8"))["package"]
        # Without a lock file of its own, a crate outside the workspace would find that of the root.
        if name is not None and all(package["name"] != name for package in packages):
            raise ValueError(f"it does not list {name}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [
            make_error(
                "UnresolvedLinkedClosure",
                f"{rel_manifest} links a suite crate, but no Cargo.lock says what it resolved to: {exc}",
                manifest=rel_manifest,
            )
        ], {}

    def consumers(package: dict[str, Any]) -> list[str]:
        """Who depends on it. A lock file names the version only where there are several."""
        names = (package["name"], f"{package['name']} {package['version']}")
        return [
            user["name"]
            for user in packages
            if any(dep in names or dep.startswith(names[1] + " (") for dep in user.get("dependencies", []))
        ]

    errors: list[dict[str, Any]] = []
    asupersync: list[dict[str, str]] = []
    raptorq: list[dict[str, str]] = []
    revisions: dict[str, set[str]] = {}
    for package in packages:
        source = package.get("source", "path")
        for user in consumers(package) if package["name"] in ("asupersync", "raptorq") else []:
            if package["name"] == "raptorq":
                raptorq.append({"consumer": user, "crate": "raptorq", "source": f"{source} {package['version']}"})
            else:
                asupersync.append({"consumer": user, "version": package["version"], "source": source})
                raptorq.append({"consumer": user, "crate": "asupersync", "source": "asupersync-builtin"})
        if source.startswith("git+"):
            url, _, revision = source.partition("#")
            clean_url = url.removeprefix("git+").partition("?")[0].rstrip("/").removesuffix(".git")
            project = clean_url.rpartition("/")[2]
            revisions.setdefault(project, set()).add(revision)
            if not project or clean_url.lower() != f"https://github.com/dicklesworthstone/{project.lower()}":
                errors.append(
                    make_error(
                        "UntrustedGitSource",
                        f"{rel_manifest} resolves {package['name']!r} from untrusted git repository {clean_url!r}",
                        manifest=rel_manifest,
                        project=project,
                        source=clean_url,
                    )
                )

    admitted = {
        proj.get("id"): proj.get("admitted_commit") for proj in lock_data.get("project", []) if isinstance(proj, dict)
    }
    for project, found in sorted(revisions.items()):
        expected_rev = admitted.get(project)
        if (
            not isinstance(expected_rev, str)
            or not HEX_COMMIT_RE.fullmatch(expected_rev)
            or found != {expected_rev}
        ):
            errors.append(
                make_error(
                    "LinkedRevisionMismatch",
                    f"{rel_manifest} resolves {project} to {sorted(found)}, constellation.lock admits {expected_rev!r}",
                    manifest=rel_manifest,
                    project=project,
                )
            )
    # The trusted build has no C compiler (§32.4, UCR-42). A lock file lists what any target or feature
    # could need, so the crates that need one only elsewhere are named here.
    needs: dict[str, set[str]] = {}
    for package in packages:
        needs.setdefault(package["name"], set()).update(dep.split(" ")[0] for dep in package.get("dependencies", []))
    excused = {"iana-time-zone-haiku"}
    blake3_count = sum(1 for package in packages if package.get("name") == "blake3")
    if "pure" in blake3_features and blake3_count == 1:
        excused.add("blake3")
    # The shortest way from the crate to each of the others, to show how the compiler got in.
    ways = {str(name): [str(name)]}
    latest = [str(name)]
    while latest:
        steps = {dep: user for user in reversed(latest) for dep in needs.get(user, ()) if dep not in ways}
        latest = sorted(steps)
        ways.update({dep: [*ways[steps[dep]], dep] for dep in latest})
    for user in sorted(needs.keys() - excused):
        for tool in sorted(needs[user] & C_BUILD_TOOLS):
            chain = [*ways.get(user, [user]), tool]
            errors.append(
                make_error(
                    "CBuildPath",
                    f"{rel_manifest} would need a C compiler: {' -> '.join(chain)}",
                    manifest=rel_manifest,
                    chain=chain,
                )
            )
    # Doctrine C2: nothing from the Tokio ecosystem, anywhere, ever.
    for pkg_name in sorted({p["name"] for p in packages if _is_tokio_crate(p["name"])}):
        chain = ways.get(pkg_name, [pkg_name])
        errors.append(
            make_error(
                "ForbiddenTokioDependency",
                f"{rel_manifest} resolves forbidden Tokio-ecosystem crate {pkg_name!r}: {' -> '.join(chain)}",
                manifest=rel_manifest,
                crate=pkg_name,
                chain=chain,
            )
        )
    # A closure without either has nothing to converge. For an image that would be suspicious.
    if raptorq:
        profile = {"image": rel_manifest, "asupersync_entries": asupersync, "raptorq_entries": raptorq}
        errors.extend(check_image_convergence(profile, lock_data))
    return errors, {
        "manifest": rel_manifest,
        "cargo_lock": str(cargo_lock.resolve().relative_to(resolved_root))
        if cargo_lock.resolve().is_relative_to(resolved_root)
        else str(cargo_lock),
        "cargo_lock_sha256": hashlib.sha256(content).hexdigest(),
        "packages": len(packages),
        "asupersync": sorted({f"{entry['version']} {entry['source']}" for entry in asupersync}),
        "raptorq": sorted({entry["source"] for entry in raptorq}),
        "git_revisions": {project: sorted(found) for project, found in sorted(revisions.items())},
    }


def scan_workspace_manifests(
    workspace_root: Path,
    lock_data: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Enforce §32.3: zero sibling-checkout path deps and no unadmitted suite links."""
    errors: list[dict[str, Any]] = []
    resolved_root = workspace_root.resolve()

    known_suite_names: set[str] = set()
    admitted_ids: set[str] = set()
    for proj in lock_data.get("project", []):
        if not isinstance(proj, dict):
            continue
        is_admitted = bool(proj.get("admitted_commit"))
        pid = proj.get("id")
        if isinstance(pid, str) and pid and not pid.startswith("unpublished_group_"):
            norm = _norm_crate_name(pid)
            known_suite_names.add(norm)
            if is_admitted:
                admitted_ids.add(norm)
        for n in proj.get("nested_crates", []):
            if isinstance(n, dict) and isinstance(n.get("crate"), str) and n["crate"].strip():
                norm = _norm_crate_name(n["crate"])
                known_suite_names.add(norm)
                if is_admitted:
                    admitted_ids.add(norm)
        for a in proj.get("aliases", []):
            if not isinstance(a, dict):
                continue
            for field in ("alias", "target_crate"):
                val = a.get(field)
                if isinstance(val, str) and val.strip():
                    norm = _norm_crate_name(val)
                    known_suite_names.add(norm)
                    if is_admitted:
                        admitted_ids.add(norm)

    conv_tbl = lock_data.get("convergence")
    raw_declared = conv_tbl.get("workspace_linked_suite_crates", []) if isinstance(conv_tbl, dict) else []
    declared_linked = (
        {x for x in raw_declared if isinstance(x, str)} if isinstance(raw_declared, list) else set()
    )
    declared_linked_norm = {_norm_crate_name(x) for x in declared_linked}

    manifests: list[Path] = []
    all_locks: list[Path] = []
    skip_dirs = {".git", "target", ".beads", ".venv", "node_modules"}
    for dirpath, dirnames, filenames in os.walk(workspace_root, followlinks=False):
        dir_p = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in skip_dirs:
                continue
            sub = dir_p / dname
            if sub.is_symlink():
                errors.append(
                    make_error(
                        "ForbiddenSymlink",
                        f"Symlinked directory refused under workspace root: {sub.relative_to(workspace_root)}",
                        path=str(sub.relative_to(workspace_root)),
                    )
                )
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            if fname == "Cargo.toml":
                cand = dir_p / fname
                if cand.is_symlink():
                    errors.append(
                        make_error(
                            "ForbiddenSymlink",
                            f"Symlinked Cargo.toml refused: {cand.relative_to(workspace_root)}",
                            path=str(cand.relative_to(workspace_root)),
                        )
                    )
                elif cand.is_file():
                    manifests.append(cand)
            elif fname == "Cargo.lock":
                cand_lock = dir_p / fname
                if cand_lock.is_symlink():
                    errors.append(
                        make_error(
                            "ForbiddenSymlink",
                            f"Symlinked Cargo.lock refused: {cand_lock.relative_to(workspace_root)}",
                            path=str(cand_lock.relative_to(workspace_root)),
                        )
                    )
                elif cand_lock.is_file():
                    all_locks.append(cand_lock)
    manifests.sort()
    all_locks.sort()

    if not manifests:
        errors.append(
            make_error(
                "NoWorkspaceManifests",
                f"No Cargo.toml manifests found under workspace root {workspace_root}",
            )
        )

    observed_suite_links: set[str] = set()
    observed_suite_links_norm: set[str] = set()
    linking_manifests: list[Path] = []
    sibling_path_escapes = 0
    for manifest in manifests:
        rel_manifest = str(manifest.relative_to(workspace_root))
        try:
            parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(
                make_error(
                    "MalformedCargoManifest",
                    f"Failed to parse {rel_manifest}: {exc}",
                    manifest=rel_manifest,
                )
            )
            continue

        ws_tbl = parsed.get("workspace")
        if isinstance(ws_tbl, dict):
            for field in ("members", "default-members"):
                raw_members = ws_tbl.get(field)
                if isinstance(raw_members, list):
                    for member in raw_members:
                        if not isinstance(member, str) or not member.strip():
                            continue
                        prefix = _workspace_member_prefix(member)
                        resolved_member = (manifest.parent / prefix).resolve()
                        try:
                            resolved_member.relative_to(resolved_root)
                        except ValueError:
                            sibling_path_escapes += 1
                            errors.append(
                                make_error(
                                    "SiblingPathEscape",
                                    f"{rel_manifest} [workspace.{field}] entry {member!r} points outside workspace",
                                    manifest=rel_manifest,
                                    section=f"workspace.{field}",
                                    path=member,
                                )
                            )

        # Check [package].build, [lib].path, and [[bin]]/[[test]]/[[bench]]/[[example]].path escapes.
        source_path_specs: list[tuple[str, str]] = []
        pkg_tbl = parsed.get("package")
        if isinstance(pkg_tbl, dict) and isinstance(pkg_tbl.get("build"), str) and pkg_tbl["build"].strip():
            source_path_specs.append(("package.build", pkg_tbl["build"].strip()))
        lib_tbl = parsed.get("lib")
        if isinstance(lib_tbl, dict) and isinstance(lib_tbl.get("path"), str) and lib_tbl["path"].strip():
            source_path_specs.append(("lib.path", lib_tbl["path"].strip()))
        for arr_key in ("bin", "test", "bench", "example"):
            arr = parsed.get(arr_key)
            if isinstance(arr, list):
                for entry in arr:
                    if isinstance(entry, dict) and isinstance(entry.get("path"), str) and entry["path"].strip():
                        source_path_specs.append((f"{arr_key}.path", entry["path"].strip()))
        for sec_label, raw_src_path in source_path_specs:
            resolved_src = (manifest.parent / raw_src_path).resolve()
            try:
                resolved_src.relative_to(resolved_root)
            except ValueError:
                sibling_path_escapes += 1
                errors.append(
                    make_error(
                        "SiblingPathEscape",
                        f"{rel_manifest} [{sec_label}] points outside workspace via {raw_src_path!r}",
                        manifest=rel_manifest,
                        section=sec_label,
                        path=raw_src_path,
                    )
                )

        for section, dep_tbl in _iter_manifest_dep_tables(parsed):
            for dep_key, spec in sorted(dep_tbl.items()):
                pkg_name = (
                    _extract_replace_crate_name(dep_key)
                    if section == "replace"
                    else dep_key
                )
                dep_path: str | None = None
                if isinstance(spec, dict):
                    if isinstance(spec.get("package"), str):
                        pkg_name = spec["package"]
                    if isinstance(spec.get("path"), str):
                        dep_path = spec["path"]

                if dep_path is not None:
                    resolved_target = (manifest.parent / dep_path).resolve()
                    try:
                        resolved_target.relative_to(resolved_root)
                    except ValueError:
                        sibling_path_escapes += 1
                        errors.append(
                            make_error(
                                "SiblingPathEscape",
                                f"{rel_manifest} [{section}] dependency {dep_key!r} points outside workspace via path = {dep_path!r}",
                                manifest=rel_manifest,
                                section=section,
                                dependency=dep_key,
                                path=dep_path,
                            )
                        )

                if _is_tokio_crate(pkg_name):
                    errors.append(
                        make_error(
                            "ForbiddenTokioDependency",
                            f"{rel_manifest} [{section}] depends on forbidden Tokio-ecosystem crate {pkg_name!r} (Doctrine C2)",
                            manifest=rel_manifest,
                            section=section,
                            crate=pkg_name,
                        )
                    )

                norm_pkg = _norm_crate_name(pkg_name)
                if norm_pkg in known_suite_names:
                    if manifest not in linking_manifests:
                        linking_manifests.append(manifest)
                    observed_suite_links.add(pkg_name)
                    observed_suite_links_norm.add(norm_pkg)
                    if norm_pkg not in declared_linked_norm or norm_pkg not in admitted_ids:
                        errors.append(
                            make_error(
                                "UnadmittedSuiteDependency",
                                f"{rel_manifest} [{section}] links suite crate {pkg_name!r} without admission in constellation.lock",
                                manifest=rel_manifest,
                                section=section,
                                crate=pkg_name,
                            )
                        )

    for declared in sorted(declared_linked):
        if _norm_crate_name(declared) not in observed_suite_links_norm:
            errors.append(
                make_error(
                    "MissingDeclaredSuiteLink",
                    f"constellation.lock declares workspace_linked_suite_crates entry {declared!r} not linked in workspace Cargo.toml files",
                    crate=declared,
                )
            )

    closures = []
    cross_asupersync: dict[str, list[str]] = {}
    checked_locks: set[str] = set()
    for manifest in linking_manifests:
        closure_errors, closure = check_linked_closure(manifest, workspace_root, lock_data)
        errors.extend(closure_errors)
        closures.append(closure)
        if isinstance(closure.get("cargo_lock"), str):
            checked_locks.add(closure["cargo_lock"])
        for line in closure.get("asupersync", []):
            cross_asupersync.setdefault(line, []).append(str(closure.get("manifest", manifest)))

    # Doctrine C2 applies to EVERY Cargo.lock in the workspace, not only suite-linking manifests.
    for lock_path in all_locks:
        rel_lock = str(lock_path.relative_to(workspace_root))
        if rel_lock in checked_locks:
            continue
        try:
            lock_pkgs = tomllib.loads(lock_path.read_text(encoding="utf-8")).get("package", [])
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            errors.append(
                make_error(
                    "MalformedCargoLock",
                    f"Failed to parse {rel_lock}: {exc}",
                    path=rel_lock,
                )
            )
            continue
        if isinstance(lock_pkgs, list):
            for pkg_name in sorted(
                {
                    p["name"]
                    for p in lock_pkgs
                    if isinstance(p, dict) and isinstance(p.get("name"), str) and _is_tokio_crate(p["name"])
                }
            ):
                errors.append(
                    make_error(
                        "ForbiddenTokioDependency",
                        f"{rel_lock} resolves forbidden Tokio-ecosystem crate {pkg_name!r} (Doctrine C2)",
                        manifest=rel_lock,
                        crate=pkg_name,
                    )
                )

    if len(cross_asupersync) > 1:
        errors.append(
            make_error(
                "MultipleAsupersyncLines",
                f"Workspace manifests diverge across {len(cross_asupersync)} asupersync lines: "
                + ", ".join(f"{line} ({', '.join(ms)})" for line, ms in sorted(cross_asupersync.items())),
                lines={line: ms for line, ms in sorted(cross_asupersync.items())},
            )
        )

    summary = {
        "manifests_scanned": len(manifests),
        "linked_closures": closures,
        "sibling_path_escapes": sibling_path_escapes,
        "observed_suite_links": sorted(observed_suite_links),
    }
    return errors, summary


def check_baseline_lock_diff(
    baseline_data: dict[str, Any],
    candidate_data: dict[str, Any],
) -> list[dict[str, Any]]:
    """Compare a candidate constellation.lock against a baseline pin.

    Emits separate attribution errors (`MissingNestedCrate`, `AliasSourceMismatch`,
    `MissingPinnedAlias`) with the original baseline pin retained on every violation.
    """
    errors: list[dict[str, Any]] = []
    base_by_id = {
        p["id"]: p
        for p in baseline_data.get("project", [])
        if isinstance(p, dict) and isinstance(p.get("id"), str)
    }
    cand_by_id = {
        p["id"]: p
        for p in candidate_data.get("project", [])
        if isinstance(p, dict) and isinstance(p.get("id"), str)
    }

    for pid, base_proj in sorted(base_by_id.items()):
        cand_proj = cand_by_id.get(pid)
        if cand_proj is None:
            continue

        base_nested = {
            n["crate"]: n
            for n in base_proj.get("nested_crates", [])
            if isinstance(n, dict) and isinstance(n.get("crate"), str)
        }
        cand_nested = {
            n["crate"]: n
            for n in cand_proj.get("nested_crates", [])
            if isinstance(n, dict) and isinstance(n.get("crate"), str)
        }
        for crate_name in sorted(set(base_nested.keys()) - set(cand_nested.keys())):
            pin_row = base_nested[crate_name]
            errors.append(
                make_error(
                    "MissingNestedCrate",
                    f"Candidate lock removed pinned nested crate {crate_name!r} from project {pid!r}; baseline pin retained",
                    attribution="nested_crate",
                    project=pid,
                    missing_crate=crate_name,
                    observed_nested_crates=sorted(cand_nested.keys()),
                    retained_pin={
                        "project": pid,
                        "crate": crate_name,
                        "role": pin_row.get("role", ""),
                        "first_gate": pin_row.get("first_gate", ""),
                        "observed_commit": base_proj.get("observed_commit", ""),
                        "admitted_commit": base_proj.get("admitted_commit", ""),
                    },
                )
            )

        base_aliases = {
            a["alias"]: a
            for a in base_proj.get("aliases", [])
            if isinstance(a, dict) and isinstance(a.get("alias"), str)
        }
        cand_aliases = {
            a["alias"]: a
            for a in cand_proj.get("aliases", [])
            if isinstance(a, dict) and isinstance(a.get("alias"), str)
        }
        for alias_name, pin in sorted(base_aliases.items()):
            cand_alias = cand_aliases.get(alias_name)
            if cand_alias is None:
                errors.append(
                    make_error(
                        "MissingPinnedAlias",
                        f"Candidate lock removed pinned alias {alias_name!r} from project {pid!r}; baseline pin retained",
                        attribution="alias_source",
                        project=pid,
                        alias=alias_name,
                        retained_pin={
                            "project": pid,
                            "alias": alias_name,
                            "target_crate": pin.get("target_crate", ""),
                            "pinned_source": pin.get("pinned_source", ""),
                            "pinned_version": pin.get("pinned_version", ""),
                        },
                    )
                )
                continue
            mismatched_fields: list[str] = []
            for key in ("target_crate", "pinned_source", "pinned_version"):
                if cand_alias.get(key) != pin.get(key):
                    mismatched_fields.append(key)
            if mismatched_fields:
                errors.append(
                    make_error(
                        "AliasSourceMismatch",
                        f"Candidate lock drifted alias {alias_name!r} on project {pid!r} ({', '.join(mismatched_fields)}); baseline pin retained",
                        attribution="alias_source",
                        project=pid,
                        alias=alias_name,
                        mismatched_fields=mismatched_fields,
                        observed={
                            "target_crate": cand_alias.get("target_crate", ""),
                            "source": cand_alias.get("pinned_source", ""),
                            "version": cand_alias.get("pinned_version", ""),
                        },
                        retained_pin={
                            "project": pid,
                            "alias": alias_name,
                            "target_crate": pin.get("target_crate", ""),
                            "pinned_source": pin.get("pinned_source", ""),
                            "pinned_version": pin.get("pinned_version", ""),
                        },
                    )
                )
    return errors


def check_candidate_inventory(
    candidate: dict[str, Any],
    lock_data: dict[str, Any],
) -> list[dict[str, Any]]:
    """Reject newly discovered/unclassified projects or entries missing owner/role/class."""
    errors: list[dict[str, Any]] = []
    projects_by_id = {
        p["id"]: p
        for p in lock_data.get("project", [])
        if isinstance(p, dict) and isinstance(p.get("id"), str)
    }

    cand_list = candidate.get("projects")
    if not isinstance(cand_list, list):
        return [
            make_error(
                "MalformedCandidateInventory",
                "candidate inventory JSON must contain a 'projects' list",
            )
        ]
    if not cand_list:
        return [
            make_error(
                "EmptyCandidateInventory",
                "candidate inventory 'projects' list is empty (cannot pass vacuously)",
            )
        ]

    for idx, entry in enumerate(cand_list):
        if not isinstance(entry, dict):
            errors.append(
                make_error(
                    "MalformedCandidateProject",
                    f"candidate.projects[{idx}] must be an object",
                )
            )
            continue
        pid = entry.get("id")
        if not isinstance(pid, str) or not pid.strip():
            errors.append(
                make_error(
                    "MissingCandidateProjectId",
                    f"candidate.projects[{idx}] missing non-empty id",
                )
            )
            continue

        locked = projects_by_id.get(pid)
        if locked is None:
            errors.append(
                make_error(
                    "UnclassifiedProject",
                    f"Candidate inventory contains unclassified project {pid!r} absent from constellation.lock",
                    attribution="candidate_inventory",
                    project=pid,
                    observed_class=entry.get("class", ""),
                    observed_owner=entry.get("owner", ""),
                    observed_role=entry.get("role", ""),
                )
            )
            continue

        for req_field in ("class", "owner", "role"):
            if req_field in entry:
                val = entry[req_field]
                if not isinstance(val, str) or not val.strip():
                    errors.append(
                        make_error(
                            "MissingOwnerOrRole",
                            f"Candidate entry {pid!r} has empty {req_field!r}",
                            attribution="candidate_inventory",
                            project=pid,
                            field=req_field,
                            retained_pin={
                                "project": pid,
                                req_field: locked.get(req_field, ""),
                            },
                        )
                    )
                elif val != locked.get(req_field):
                    errors.append(
                        make_error(
                            "ClassificationMismatch",
                            f"Candidate entry {pid!r} changed {req_field!r} from {locked.get(req_field)!r} to {val!r}",
                            attribution="candidate_inventory",
                            project=pid,
                            field=req_field,
                            observed=val,
                            retained_pin={
                                "project": pid,
                                req_field: locked.get(req_field, ""),
                            },
                        )
                    )
    return errors


def check_nested_probe(
    probe: dict[str, Any],
    lock_data: dict[str, Any],
) -> list[dict[str, Any]]:
    """Detect removed or unclassified nested crates while retaining original pins."""
    errors: list[dict[str, Any]] = []
    projects_by_id = {
        p["id"]: p
        for p in lock_data.get("project", [])
        if isinstance(p, dict) and isinstance(p.get("id"), str)
    }

    entries: list[tuple[str, list[str]]] = []
    raw_projects = probe.get("projects")
    if isinstance(raw_projects, dict):
        for pid, spec in sorted(raw_projects.items()):
            if isinstance(spec, dict) and isinstance(spec.get("nested_crates"), list):
                entries.append((pid, [str(x) for x in spec["nested_crates"]]))
            elif isinstance(spec, list):
                entries.append((pid, [str(x) for x in spec]))
            else:
                errors.append(
                    make_error(
                        "MalformedNestedProbeEntry",
                        f"nested_probe.projects[{pid!r}] must map to a list or {{'nested_crates': [...]}}",
                        project=pid,
                    )
                )
    elif isinstance(raw_projects, list):
        for idx, item in enumerate(raw_projects):
            if (
                isinstance(item, dict)
                and isinstance(item.get("project"), str)
                and isinstance(item.get("observed_nested_crates"), list)
            ):
                entries.append(
                    (
                        item["project"],
                        [str(x) for x in item["observed_nested_crates"]],
                    )
                )
            else:
                errors.append(
                    make_error(
                        "MalformedNestedProbeEntry",
                        f"nested_probe.projects[{idx}] requires 'project' and 'observed_nested_crates'",
                    )
                )
    else:
        return [
            make_error(
                "MalformedNestedProbe",
                "nested probe JSON must contain a 'projects' object or list",
            )
        ]

    if not entries and not errors:
        return [
            make_error(
                "EmptyNestedProbe",
                "nested probe 'projects' collection is empty (cannot pass vacuously)",
            )
        ]

    for pid, observed_list in entries:
        locked = projects_by_id.get(pid)
        if locked is None:
            errors.append(
                make_error(
                    "UnclassifiedProject",
                    f"Nested crate probe references unclassified project {pid!r}",
                    attribution="nested_crate",
                    project=pid,
                )
            )
            continue

        pinned_nested = {
            n["crate"]: n
            for n in locked.get("nested_crates", [])
            if isinstance(n, dict) and isinstance(n.get("crate"), str)
        }
        observed_set = set(observed_list)

        for crate_name in sorted(set(pinned_nested.keys()) - observed_set):
            pin_row = pinned_nested[crate_name]
            errors.append(
                make_error(
                    "MissingNestedCrate",
                    f"Pinned nested crate {crate_name!r} of project {pid!r} was removed from inventory; original pin retained",
                    attribution="nested_crate",
                    project=pid,
                    missing_crate=crate_name,
                    observed_nested_crates=sorted(observed_set),
                    retained_pin={
                        "project": pid,
                        "crate": crate_name,
                        "role": pin_row.get("role", ""),
                        "first_gate": pin_row.get("first_gate", ""),
                        "observed_commit": locked.get("observed_commit", ""),
                        "admitted_commit": locked.get("admitted_commit", ""),
                    },
                )
            )

        for extra_crate in sorted(observed_set - set(pinned_nested.keys())):
            errors.append(
                make_error(
                    "UnclassifiedNestedCrate",
                    f"Observed nested crate {extra_crate!r} under project {pid!r} is not pinned in constellation.lock",
                    attribution="nested_crate",
                    project=pid,
                    unexpected_crate=extra_crate,
                    retained_pin={
                        "project": pid,
                        "pinned_nested_crates": sorted(pinned_nested.keys()),
                        "observed_commit": locked.get("observed_commit", ""),
                        "admitted_commit": locked.get("admitted_commit", ""),
                    },
                )
            )
    return errors


def check_alias_probe(
    probe: dict[str, Any],
    lock_data: dict[str, Any],
) -> list[dict[str, Any]]:
    """Detect source or version drift behind any pinned alias while retaining original pins."""
    errors: list[dict[str, Any]] = []
    projects_by_id = {
        p["id"]: p
        for p in lock_data.get("project", [])
        if isinstance(p, dict) and isinstance(p.get("id"), str)
    }

    alias_items = probe.get("aliases")
    if not isinstance(alias_items, list):
        return [
            make_error(
                "MalformedAliasProbe",
                "alias probe JSON must contain an 'aliases' list",
            )
        ]
    if not alias_items:
        return [
            make_error(
                "EmptyAliasProbe",
                "alias probe 'aliases' list is empty (cannot pass vacuously)",
            )
        ]

    for idx, item in enumerate(alias_items):
        if not isinstance(item, dict):
            errors.append(
                make_error(
                    "MalformedAliasProbeEntry",
                    f"alias_probe.aliases[{idx}] must be an object",
                )
            )
            continue
        pid = item.get("project")
        alias_name = item.get("alias")
        if not isinstance(pid, str) or not isinstance(alias_name, str):
            errors.append(
                make_error(
                    "MalformedAliasProbeEntry",
                    f"alias_probe.aliases[{idx}] requires string 'project' and 'alias'",
                )
            )
            continue

        locked = projects_by_id.get(pid)
        if locked is None:
            errors.append(
                make_error(
                    "UnclassifiedProject",
                    f"Alias probe references unclassified project {pid!r}",
                    attribution="alias_source",
                    project=pid,
                    alias=alias_name,
                )
            )
            continue

        pinned_aliases = {
            a["alias"]: a
            for a in locked.get("aliases", [])
            if isinstance(a, dict) and isinstance(a.get("alias"), str)
        }
        pin = pinned_aliases.get(alias_name)
        if pin is None:
            errors.append(
                make_error(
                    "UnregisteredAlias",
                    f"Observed alias {alias_name!r} on project {pid!r} is not pinned in constellation.lock",
                    attribution="alias_source",
                    project=pid,
                    alias=alias_name,
                    retained_pin={
                        "project": pid,
                        "pinned_aliases": sorted(pinned_aliases.keys()),
                    },
                )
            )
            continue

        raw_target = item.get("target_crate")
        raw_source = item.get("observed_source")
        raw_version = item.get("observed_version")
        if (
            not isinstance(raw_target, str)
            or not raw_target.strip()
            or not isinstance(raw_source, str)
            or not raw_source.strip()
            or not isinstance(raw_version, str)
            or not raw_version.strip()
        ):
            errors.append(
                make_error(
                    "MalformedAliasProbeEntry",
                    f"alias_probe.aliases[{idx}] requires non-empty 'target_crate', 'observed_source', and 'observed_version'",
                    attribution="alias_source",
                    project=pid,
                    alias=alias_name,
                )
            )
            continue
        obs_target = raw_target
        obs_source = raw_source
        obs_version = raw_version

        mismatched_fields: list[str] = []
        if obs_target != pin["target_crate"]:
            mismatched_fields.append("target_crate")
        if obs_source != pin["pinned_source"]:
            mismatched_fields.append("pinned_source")
        if obs_version != pin["pinned_version"]:
            mismatched_fields.append("pinned_version")

        if mismatched_fields:
            errors.append(
                make_error(
                    "AliasSourceMismatch",
                    f"Alias {alias_name!r} on project {pid!r} drifted on {', '.join(mismatched_fields)}; original pin retained",
                    attribution="alias_source",
                    project=pid,
                    alias=alias_name,
                    mismatched_fields=mismatched_fields,
                    observed={
                        "target_crate": obs_target,
                        "source": obs_source,
                        "version": obs_version,
                    },
                    retained_pin={
                        "project": pid,
                        "alias": alias_name,
                        "target_crate": pin["target_crate"],
                        "pinned_source": pin["pinned_source"],
                        "pinned_version": pin["pinned_version"],
                    },
                )
            )
    return errors


def check_image_convergence(
    profile: dict[str, Any],
    lock_data: dict[str, Any],
) -> list[dict[str, Any]]:
    """Independently enforce single asupersync line and single RaptorQ source (§32.3, UCR-19)."""
    errors: list[dict[str, Any]] = []
    conv = lock_data.get("convergence", {})
    target_asup = str(conv.get("target_asupersync_line", EXPECTED_TARGET_ASUPERSYNC))
    target_rq = str(conv.get("target_raptorq_source", EXPECTED_TARGET_RAPTORQ))
    image_name = str(profile.get("image", "unnamed-image"))

    asup_entries = profile.get("asupersync_entries", [])
    if not isinstance(asup_entries, list):
        errors.append(
            make_error(
                "MalformedImageProfile",
                "image_profile.asupersync_entries must be a list",
                image=image_name,
            )
        )
        asup_entries = []

    rq_entries = profile.get("raptorq_entries", [])
    if not isinstance(rq_entries, list):
        errors.append(
            make_error(
                "MalformedImageProfile",
                "image_profile.raptorq_entries must be a list",
                image=image_name,
            )
        )
        rq_entries = []

    asup_identities: dict[tuple[str, str], list[str]] = {}
    if not asup_entries:
        errors.append(
            make_error(
                "EmptyAsupersyncEntries",
                f"Image {image_name!r} has empty asupersync_entries (cannot pass vacuously)",
                attribution="asupersync_runtime",
                image=image_name,
            )
        )
    for idx, entry in enumerate(asup_entries):
        if not isinstance(entry, dict):
            errors.append(
                make_error(
                    "MalformedImageProfile",
                    f"image_profile.asupersync_entries[{idx}] must be an object",
                    image=image_name,
                )
            )
            continue
        ver = entry.get("version")
        src = entry.get("source")
        consumer = entry.get("consumer")
        if (
            not isinstance(ver, str)
            or not ver.strip()
            or not isinstance(src, str)
            or not src.strip()
            or not isinstance(consumer, str)
            or not consumer.strip()
        ):
            errors.append(
                make_error(
                    "MalformedImageProfile",
                    f"image_profile.asupersync_entries[{idx}] requires non-empty 'version', 'source', and 'consumer'",
                    attribution="asupersync_runtime",
                    image=image_name,
                )
            )
            continue
        asup_identities.setdefault((ver, src), []).append(consumer)

    if len(asup_identities) > 1:
        errors.append(
            make_error(
                "MultipleAsupersyncLines",
                f"Image {image_name!r} links {len(asup_identities)} distinct asupersync identities (UCR-19 requires exactly one)",
                attribution="asupersync_runtime",
                image=image_name,
                target_asupersync_line=target_asup,
                observed_identities=[
                    {"version": ver, "source": src, "consumers": sorted(consumers)}
                    for (ver, src), consumers in sorted(asup_identities.items())
                ],
            )
        )

    for (ver, src), consumers in sorted(asup_identities.items()):
        if ver != target_asup:
            errors.append(
                make_error(
                    "AsupersyncVersionMismatch",
                    f"Image {image_name!r} selects asupersync {ver!r} ({src}) instead of target {target_asup!r}",
                    attribution="asupersync_runtime",
                    image=image_name,
                    target_asupersync_line=target_asup,
                    observed_version=ver,
                    observed_source=src,
                    consumers=sorted(consumers),
                )
            )

    rq_identities: dict[tuple[str, str], list[str]] = {}
    if not rq_entries:
        errors.append(
            make_error(
                "EmptyRaptorqEntries",
                f"Image {image_name!r} has empty raptorq_entries (cannot pass vacuously)",
                attribution="raptorq_codec",
                image=image_name,
            )
        )
    for idx, entry in enumerate(rq_entries):
        if not isinstance(entry, dict):
            errors.append(
                make_error(
                    "MalformedImageProfile",
                    f"image_profile.raptorq_entries[{idx}] must be an object",
                    image=image_name,
                )
            )
            continue
        crate = entry.get("crate")
        src = entry.get("source")
        consumer = entry.get("consumer")
        if (
            not isinstance(crate, str)
            or not crate.strip()
            or not isinstance(src, str)
            or not src.strip()
            or not isinstance(consumer, str)
            or not consumer.strip()
        ):
            errors.append(
                make_error(
                    "MalformedImageProfile",
                    f"image_profile.raptorq_entries[{idx}] requires non-empty 'crate', 'source', and 'consumer'",
                    attribution="raptorq_codec",
                    image=image_name,
                )
            )
            continue
        rq_identities.setdefault((crate, src), []).append(consumer)

    if len(rq_identities) > 1:
        errors.append(
            make_error(
                "MultipleRaptorqSources",
                f"Image {image_name!r} links {len(rq_identities)} distinct RaptorQ sources (UCR-19 requires exactly one)",
                attribution="raptorq_codec",
                image=image_name,
                target_raptorq_source=target_rq,
                observed_identities=[
                    {"crate": crate, "source": src, "consumers": sorted(consumers)}
                    for (crate, src), consumers in sorted(rq_identities.items())
                ],
            )
        )

    for (crate, src), consumers in sorted(rq_identities.items()):
        if src != target_rq:
            errors.append(
                make_error(
                    "NonTargetRaptorqSource",
                    f"Image {image_name!r} uses RaptorQ source {src!r} (crate {crate!r}) instead of target {target_rq!r}",
                    attribution="raptorq_codec",
                    image=image_name,
                    target_raptorq_source=target_rq,
                    observed_crate=crate,
                    observed_source=src,
                    consumers=sorted(consumers),
                )
            )
    return errors


def check_c_census_probe(
    probe: dict[str, Any],
    lock_data: dict[str, Any],
) -> list[dict[str, Any]]:
    """Reject any observed C/C++ boundary lacking a §32.4 census row or violating native policy."""
    errors: list[dict[str, Any]] = []
    census_by_instance = {
        c["instance"]: c
        for c in lock_data.get("c_census", [])
        if isinstance(c, dict) and isinstance(c.get("instance"), str)
    }
    census_by_id = {
        c["id"]: c
        for c in lock_data.get("c_census", [])
        if isinstance(c, dict) and isinstance(c.get("id"), str)
    }

    instances = probe.get("instances")
    if not isinstance(instances, list):
        return [
            make_error(
                "MalformedCCensusProbe",
                "c_census probe JSON must contain an 'instances' list",
            )
        ]
    if not instances:
        return [
            make_error(
                "EmptyCCensusProbe",
                "c_census probe 'instances' list is empty (cannot pass vacuously)",
            )
        ]

    allowed_surfaces = {
        "trusted-native",
        "confined-zone",
        "hosted",
        "out-of-scope",
        "dev-tool",
        "build-host",
    }
    for idx, item in enumerate(instances):
        if not isinstance(item, dict):
            errors.append(
                make_error(
                    "MalformedCCensusProbeEntry",
                    f"c_census_probe.instances[{idx}] must be an object",
                )
            )
            continue
        cid = item.get("id")
        inst_name = str(item.get("instance", ""))
        surface = item.get("surface")
        if not isinstance(surface, str) or surface not in allowed_surfaces:
            errors.append(
                make_error(
                    "InvalidCCensusSurface",
                    f"c_census_probe.instances[{idx}] has invalid surface {surface!r} (allowed: {sorted(allowed_surfaces)})",
                    attribution="c_census",
                    instance=inst_name,
                    surface=surface,
                )
            )
            continue

        row = None
        if cid is not None:
            if isinstance(cid, str) and cid in census_by_id:
                row = census_by_id[cid]
                if inst_name and inst_name != row.get("instance"):
                    errors.append(
                        make_error(
                            "CCensusInstanceMismatch",
                            f"C/C++ probe id {cid!r} refers to {row.get('instance')!r}, not {inst_name!r}",
                            attribution="c_census",
                            id=cid,
                            expected_instance=row.get("instance"),
                            observed_instance=inst_name,
                        )
                    )
                    continue
        elif inst_name in census_by_instance:
            row = census_by_instance[inst_name]

        if row is None:
            errors.append(
                make_error(
                    "UnclassifiedCInstance",
                    f"Observed C/C++ instance {inst_name or cid!r} has no row in constellation.lock [[c_census]]",
                    attribution="c_census",
                    instance=inst_name,
                    surface=surface,
                )
            )
            continue

        if surface == "trusted-native" and row.get("policy") in (
            "excluded-native",
            "out-of-scope",
            "confined-zone",
        ):
            errors.append(
                make_error(
                    "ForbiddenNativeCInstance",
                    f"C/C++ census row {row['id']} ({row['instance']}) with policy {row['policy']!r} cannot appear on trusted-native surface",
                    attribution="c_census",
                    id=row["id"],
                    instance=row["instance"],
                    policy=row["policy"],
                    surface=surface,
                )
            )
    return errors


def build_ucr19_report(lock_data: dict[str, Any], stats: dict[str, Any]) -> dict[str, Any]:
    """Emit deterministic UCR-19 convergence ledger (explicit gaps, honest G0 status)."""
    conv = lock_data.get("convergence", {})
    meta = lock_data.get("meta", {})
    consumers: list[dict[str, Any]] = []
    line_counts: dict[str, int] = {}

    raw_projs = lock_data.get("project", [])
    dict_projs = [p for p in raw_projs if isinstance(p, dict)] if isinstance(raw_projs, list) else []
    for proj in sorted(
        dict_projs,
        key=lambda p: (
            p["plan_row"] if _is_strict_int(p.get("plan_row")) else 999,
            str(p.get("id", "")),
        ),
    ):
        cls_str = str(proj.get("class", ""))
        line = str(proj.get("asupersync_line", "unverified"))
        line_counts[line] = line_counts.get(line, 0) + 1
        if any(tag in cls_str for tag in ("ADAPT", "REUSE", "NEW-ON-TOP")):
            consumers.append(
                {
                    "id": proj.get("id", ""),
                    "plan_row": proj.get("plan_row", 0),
                    "class": cls_str,
                    "owner": proj.get("owner", ""),
                    "first_gate": proj.get("first_gate", ""),
                    "audited": proj.get("audited", False),
                    "admitted_commit": proj.get("admitted_commit", ""),
                    "observed_commit": proj.get("observed_commit", ""),
                    "observed_lock_sha256": proj.get("observed_lock_sha256", ""),
                    "asupersync_line": line,
                    "raptorq_source": proj.get("raptorq_source", "none"),
                    "distance_from_target": proj.get("distance_from_target", ""),
                    "open_ucrs": proj.get("open_ucrs", []),
                    "aliases": [
                        a["alias"]
                        for a in proj.get("aliases", [])
                        if isinstance(a, dict) and isinstance(a.get("alias"), str)
                    ],
                    "nested_crates": [
                        n["crate"]
                        for n in proj.get("nested_crates", [])
                        if isinstance(n, dict) and isinstance(n.get("crate"), str)
                    ],
                }
            )

    ucr19_row = next(
        (u for u in lock_data.get("ucr", []) if u.get("id") == "UCR-19"),
        {},
    )
    return {
        "schema": 1,
        "gate": meta.get("gate", "G0"),
        "evidence_class": meta.get("evidence_class", "Static"),
        "target_asupersync_line": conv.get(
            "target_asupersync_line", EXPECTED_TARGET_ASUPERSYNC
        ),
        "target_raptorq_source": conv.get(
            "target_raptorq_source", EXPECTED_TARGET_RAPTORQ
        ),
        "ucr19_open": bool(conv.get("ucr19_open", True)),
        "converged": not bool(conv.get("ucr19_open", True)),
        "observed_asupersync_lines": conv.get("observed_asupersync_lines", []),
        "observed_asupersync_source_identities": conv.get(
            "observed_asupersync_source_identities", 0
        ),
        "workspace_linked_suite_crates": conv.get("workspace_linked_suite_crates", []),
        "asupersync_line_histogram": dict(sorted(line_counts.items())),
        "inventory_summary": stats,
        "ucr19_upstream_trackers": {
            "id": "UCR-19",
            "state": ucr19_row.get("state", "open"),
            "producers": ucr19_row.get("producers", []),
            "issue_urls": ucr19_row.get("issue_urls", []),
            "producer_only_not_integration_evidence": True,
        },
        "consumers": consumers,
    }


def _load_json_probe(path: Path, label: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Load a JSON probe file; return (data, unavailable_error)."""
    if path.is_symlink():
        return None, make_error(
            "ForbiddenSymlink",
            f"Symlinked {label} file refused: {path}",
            path=str(path),
            probe=label,
        )
    if not path.is_file():
        return None, make_error(
            "MissingProbeFile",
            f"Required {label} file does not exist: {path}",
            path=str(path),
            probe=label,
        )
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    try:
        data = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_reject_constant,
        )
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return None, make_error(
            "InvalidProbeJson",
            f"Failed to parse {label} JSON {path}: {exc}",
            path=str(path),
            probe=label,
        )
    if not isinstance(data, dict):
        return None, make_error(
            "InvalidProbeJson",
            f"{label} JSON root must be an object: {path}",
            path=str(path),
            probe=label,
        )
    return data, None


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify GOV.03 constellation.lock, plan §§3.6/28/32.3/32.4, and convergence probes."
    )
    parser.add_argument(
        "--lock",
        type=Path,
        default=DEFAULT_REPO_ROOT / "constellation.lock",
        help="Path to constellation.lock",
    )
    parser.add_argument(
        "--plan",
        type=Path,
        default=DEFAULT_REPO_ROOT / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md",
        help="Path to COMPREHENSIVE_PLAN_FOR_FRANKENOS.md",
    )
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="Workspace root for Cargo.toml sibling-path and link scans",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run full schema, plan reconciliation, and workspace manifest checks",
    )
    parser.add_argument(
        "--report-ucr19",
        action="store_true",
        help="Emit UCR-19 convergence ledger JSON (after validating lock and plan)",
    )
    parser.add_argument(
        "--baseline-lock",
        type=Path,
        default=None,
        help="Optional baseline constellation.lock to verify no nested crate was removed or alias source mutated",
    )
    parser.add_argument(
        "--candidate-inventory",
        type=Path,
        default=None,
        help="Optional candidate suite inventory JSON to check for unclassified projects",
    )
    parser.add_argument(
        "--nested-probe",
        type=Path,
        default=None,
        help="Optional nested-crate probe JSON to detect removed or extra nested crates",
    )
    parser.add_argument(
        "--alias-probe",
        type=Path,
        default=None,
        help="Optional alias-source probe JSON to detect drifted alias resolutions",
    )
    parser.add_argument(
        "--image-profile",
        type=Path,
        default=None,
        help="Optional image dependency profile JSON to check UCR-19 convergence",
    )
    parser.add_argument(
        "--enforce-image-convergence",
        action="store_true",
        help="Fail on multiple asupersync lines or non-target/multiple RaptorQ sources in --image-profile",
    )
    parser.add_argument(
        "--c-census-probe",
        type=Path,
        default=None,
        help="Optional C/C++ boundary probe JSON to check §32.4 classification",
    )
    args = parser.parse_args(argv)

    # Check required inputs exist and are non-symlinks (exit 2 = did-not-run / unavailable).
    unavailable_errors: list[dict[str, Any]] = []
    if args.lock.is_symlink() or not args.lock.is_file():
        unavailable_errors.append(
            make_error("MissingLockFile", f"Lock file not found or symlinked: {args.lock}", path=str(args.lock))
        )
    if args.plan.is_symlink() or not args.plan.is_file():
        unavailable_errors.append(
            make_error("MissingPlanFile", f"Plan file not found or symlinked: {args.plan}", path=str(args.plan))
        )
    if args.workspace_root.is_symlink() or not args.workspace_root.is_dir():
        unavailable_errors.append(
            make_error(
                "MissingWorkspaceRoot",
                f"Workspace root directory not found or symlinked: {args.workspace_root}",
                path=str(args.workspace_root),
            )
        )

    if args.baseline_lock is not None and (args.baseline_lock.is_symlink() or not args.baseline_lock.is_file()):
        unavailable_errors.append(
            make_error(
                "MissingBaselineLockFile",
                f"Baseline lock file not found or symlinked: {args.baseline_lock}",
                path=str(args.baseline_lock),
            )
        )

    probes: dict[str, dict[str, Any]] = {}
    probe_specs = [
        ("candidate_inventory", args.candidate_inventory),
        ("nested_probe", args.nested_probe),
        ("alias_probe", args.alias_probe),
        ("image_profile", args.image_profile),
        ("c_census_probe", args.c_census_probe),
    ]
    for label, ppath in probe_specs:
        if ppath is not None:
            pdata, perr = _load_json_probe(ppath, label)
            if perr is not None:
                unavailable_errors.append(perr)
            elif pdata is not None:
                probes[label] = pdata

    if args.enforce_image_convergence and args.image_profile is None:
        unavailable_errors.append(
            make_error(
                "MissingImageProfile",
                "--enforce-image-convergence requires --image-profile PATH",
            )
        )

    if unavailable_errors:
        payload = {
            "schema": 1,
            "status": "did-not-run",
            "errors": unavailable_errors,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 2

    try:
        lock_sha256 = sha256_file(args.lock)
        lock_text = args.lock.read_text(encoding="utf-8")
    except OSError as exc:
        payload = {
            "schema": 1,
            "status": "did-not-run",
            "errors": [
                make_error(
                    "UnreadableLockFile",
                    f"Failed to read {args.lock}: {exc}",
                    path=str(args.lock),
                )
            ],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 2

    try:
        lock_data = tomllib.loads(lock_text)
    except tomllib.TOMLDecodeError as exc:
        payload = {
            "schema": 1,
            "status": "fail",
            "errors": [
                make_error(
                    "InvalidLockToml",
                    f"Failed to parse {args.lock}: {exc}",
                    path=str(args.lock),
                )
            ],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 1

    try:
        plan_text = args.plan.read_text(encoding="utf-8")
        lock_errors, stats = validate_lock_and_plan(lock_data, plan_text)
    except (OSError, ValueError) as exc:
        payload = {
            "schema": 1,
            "status": "did-not-run",
            "errors": [
                make_error(
                    "InvalidPlanSource",
                    f"Failed to parse plan sections from {args.plan}: {exc}",
                    path=str(args.plan),
                )
            ],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 2

    manifest_errors, manifest_summary = scan_workspace_manifests(
        args.workspace_root, lock_data
    )

    baseline_data: dict[str, Any] | None = None
    if args.baseline_lock is not None:
        try:
            baseline_text = args.baseline_lock.read_text(encoding="utf-8")
        except OSError as exc:
            prior_errors = lock_errors + manifest_errors
            base_err = make_error(
                "UnreadableBaselineLock",
                f"Failed to read {args.baseline_lock}: {exc}",
                path=str(args.baseline_lock),
            )
            payload = {
                "schema": 1,
                "status": "fail" if prior_errors else "did-not-run",
                "errors": prior_errors + [base_err],
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 1 if prior_errors else 2
        try:
            baseline_data = tomllib.loads(baseline_text)
        except tomllib.TOMLDecodeError as exc:
            prior_errors = lock_errors + manifest_errors
            payload = {
                "schema": 1,
                "status": "fail",
                "errors": prior_errors
                + [
                    make_error(
                        "InvalidBaselineLockToml",
                        f"Failed to parse {args.baseline_lock}: {exc}",
                        path=str(args.baseline_lock),
                    )
                ],
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 1

    all_errors: list[dict[str, Any]] = []
    all_errors.extend(lock_errors)
    all_errors.extend(manifest_errors)

    # Evaluate every requested probe independently (never short-circuit so
    # simultaneous defects emit separate attribution errors!).
    if baseline_data is not None:
        all_errors.extend(check_baseline_lock_diff(baseline_data, lock_data))
    if "candidate_inventory" in probes:
        all_errors.extend(check_candidate_inventory(probes["candidate_inventory"], lock_data))
    if "nested_probe" in probes:
        all_errors.extend(check_nested_probe(probes["nested_probe"], lock_data))
    if "alias_probe" in probes:
        all_errors.extend(check_alias_probe(probes["alias_probe"], lock_data))
    if "image_profile" in probes:
        all_errors.extend(check_image_convergence(probes["image_profile"], lock_data))
    if "c_census_probe" in probes:
        all_errors.extend(check_c_census_probe(probes["c_census_probe"], lock_data))

    if args.report_ucr19 and not all_errors:
        report = build_ucr19_report(lock_data, stats)
        report["lock_sha256"] = lock_sha256
        report["workspace_manifests"] = manifest_summary
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    status = "pass" if not all_errors else "fail"
    result = {
        "schema": 1,
        "status": status,
        "lock_path": str(args.lock),
        "lock_sha256": lock_sha256,
        "inventory": stats,
        "workspace_manifests": manifest_summary,
        "error_count": len(all_errors),
        "errors": all_errors,
    }
    if args.report_ucr19:
        result["ucr19_report"] = build_ucr19_report(lock_data, stats)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if not all_errors else 1


if __name__ == "__main__":
    sys.exit(run_cli())
