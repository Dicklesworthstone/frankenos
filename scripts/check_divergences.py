#!/usr/bin/env python3
"""LAB.11 G0 divergence registry verifier (`fos-c9pv9`, plan §7.11, §29.3, DEC-03).

Validates `registries/divergences.toml` against `crates/lab/fos-reference`:
  1. Every one of the 8 plan §7.11 asupersync-to-Nucleus divergences (`DIV-ASY-01`..`DIV-ASY-08`)
     is registered once with required fields and a permitted plan reference.
  2. Every row names a `fos-reference` integration test (`<target>::<fn>`) that exists in source
     and is not `#[ignore]`; any test in `crates/lab/fos-reference/tests/divergences.rs` named
     by no row is reported and rejected.
  3. When given a `cargo test` log (`--test-log`), every named test must have executed and passed
     with nonzero pass count and zero failures/ignores.
  4. `crates/lab/fos-reference` independence (plan §29.3): zero Cargo dependencies and zero
     `fos_nucleus` / `fos-nucleus` references.
  5. When given differential campaign outputs (`--refine-4k-json`, `--refine-16k-json`),
     verifies the 1,048,576-op `objects-v1` campaign (`16384 seeds x 64 steps`) at BOTH 4 KiB
     and 16 KiB shows zero unregistered differences and zero oracle faults.

Strict Doctrine C5 exit codes:
  0 = passed
  1 = failed (missing/renamed/duplicate row, unregistered test, or injected divergence)
  2 = did-not-run (missing required input file)
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import sys
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = ROOT / "registries" / "divergences.toml"
REF_CRATE = ROOT / "crates" / "lab" / "fos-reference"
DIVERGENCE_TEST_FILE = REF_CRATE / "tests" / "divergences.rs"

EXPECTED_IDS: tuple[str, ...] = (
    "DIV-ASY-01",
    "DIV-ASY-02",
    "DIV-ASY-03",
    "DIV-ASY-04",
    "DIV-ASY-05",
    "DIV-ASY-06",
    "DIV-ASY-07",
    "DIV-ASY-08",
)

REQUIRED_ROW_FIELDS: tuple[str, ...] = (
    "id",
    "plan_ref",
    "asupersync",
    "nucleus",
    "reason",
    "fos_reference_op",
    "test",
    "subject_gate",
)

PERMITTED_PLAN_REF_PREFIX = "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md §7.11"
DEFAULT_CAMPAIGN_SEEDS = 16384
STEPS_PER_SEED = 64
REQUIRED_PAGE_SIZES = (4096, 16384)


def strip_rust_comments_and_strings(source: str) -> str:
    """Replace Rust comments and string literals with spaces while preserving line structure."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            depth = 1
            out.extend("  ")
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    out.extend("  ")
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    out.extend("  ")
                    i += 2
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
        elif ch == "r" and (nxt == '"' or nxt == "#") and (
            i == 0
            or not (source[i - 1].isalnum() or source[i - 1] == "_")
            or (
                source[i - 1] in ("b", "c")
                and (i == 1 or not (source[i - 2].isalnum() or source[i - 2] == "_"))
            )
        ):
            j = i + 1
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                out.extend(" " * (j - i + 1))
                i = j + 1
                closer = '"' + "#" * hashes
                end = source.find(closer, i)
                if end == -1:
                    out.extend("\n" if c == "\n" else " " for c in source[i:])
                    i = n
                else:
                    out.extend("\n" if c == "\n" else " " for c in source[i : end + len(closer)])
                    i = end + len(closer)
            else:
                out.append(ch)
                i += 1
        elif ch == "'":
            if i + 1 < n and source[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1
                while j < n and source[j] != "'" and source[j] != "\n":
                    j += 1
                if j < n and source[j] == "'":
                    out.extend(" " * (j - i + 1))
                    i = j + 1
                else:
                    out.append(ch)
                    i += 1
            elif i + 2 < n and source[i + 1] != "'" and source[i + 1] != "\n" and source[i + 2] == "'":
                out.extend("   ")
                i += 3
            else:
                out.append(ch)
                i += 1
        elif ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    out.extend("  ")
                    i += 2
                elif source[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def strip_rust_comments_preserving_strings(source: str) -> str:
    """Replace Rust comments (including nested block comments) with spaces while keeping strings intact.

    Keeping string and char literals intact prevents comment tokens like `//` or `/*` inside
    strings from hiding subsequent `#[path = "..."]` or `include!("...")` directives.
    """
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            depth = 1
            out.extend("  ")
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    out.extend("  ")
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    out.extend("  ")
                    i += 2
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
        elif ch == "r" and (nxt == '"' or nxt == "#") and (
            i == 0
            or not (source[i - 1].isalnum() or source[i - 1] == "_")
            or (
                source[i - 1] in ("b", "c")
                and (i == 1 or not (source[i - 2].isalnum() or source[i - 2] == "_"))
            )
        ):
            j = i + 1
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                closer = '"' + "#" * hashes
                end = source.find(closer, j + 1)
                if end == -1:
                    out.append(source[i:])
                    i = n
                else:
                    out.append(source[i : end + len(closer)])
                    i = end + len(closer)
            else:
                out.append(ch)
                i += 1
        elif ch == "'":
            if i + 1 < n and source[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1
                while j < n and source[j] != "'" and source[j] != "\n":
                    j += 1
                if j < n and source[j] == "'":
                    out.append(source[i : j + 1])
                    i = j + 1
                else:
                    out.append(ch)
                    i += 1
            elif i + 2 < n and source[i + 1] != "'" and source[i + 1] != "\n" and source[i + 2] == "'":
                out.append(source[i : i + 3])
                i += 3
            else:
                out.append(ch)
                i += 1
        elif ch == '"':
            start = i
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    i += 2
                elif source[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append(source[start:i])
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def discover_rust_tests(source: str) -> dict[str, bool]:
    """Return `{fn_name: is_ignored}` for active top-level `#[test]` functions in a Rust test file.

    Tracks brace nesting so functions inside nested `mod inner { ... }` blocks are NOT
    misreported as top-level tests, and excludes compile-disabled `#[cfg(any())]` / `#[cfg(false)]`
    functions.
    """
    cleaned = strip_rust_comments_and_strings(source)
    # Build brace depth at each character offset so only depth-0 items match.
    depths: list[int] = [0] * (len(cleaned) + 1)
    depth = 0
    for idx, ch in enumerate(cleaned):
        depths[idx] = depth
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
    depths[len(cleaned)] = depth

    pattern = re.compile(
        r"((?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
    )
    found: dict[str, bool] = {}
    for match in pattern.finditer(cleaned):
        if depths[match.start()] != 0:
            continue
        attrs, fn_name = match.group(1), match.group(2)
        if re.search(r"#\[\s*cfg\s*\(\s*(?:any\s*\(\s*\)|false|not\s*\(\s*all\s*\(\s*\)\s*\))\s*\)\s*\]", attrs):
            continue
        if re.search(r"#\[\s*(?:(?:core|std)::prelude::v1::)?test\s*\]", attrs):
            ignored = bool(
                re.search(r"#\[\s*ignore(?:\s*=|\s*\])", attrs)
                or re.search(r"#\[\s*cfg_attr\s*\([^]]*,\s*ignore(?:\s*=|\s*\))", attrs)
            )
            found[fn_name] = ignored
    return found


def check_fos_reference_independence(crate_dir: Path = REF_CRATE) -> list[dict[str, str]]:
    """Enforce plan §29.3: `fos-reference` has zero dependencies and zero Nucleus imports."""
    findings: list[dict[str, str]] = []
    cargo_toml = crate_dir / "Cargo.toml"
    if cargo_toml.is_symlink():
        return [dict(code="ForbiddenSymlink", detail=f"symlink Cargo.toml forbidden: {cargo_toml}")]
    if not cargo_toml.is_file():
        return [dict(code="MissingCargoToml", detail=str(cargo_toml))]
    try:
        manifest = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [dict(code="MalformedCargoToml", detail=f"{cargo_toml}: {exc}")]
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps = manifest.get(section)
        if deps:
            findings.append(
                dict(
                    code="ForbiddenReferenceDependency",
                    detail=f"{section} must be empty in fos-reference, found {sorted(deps)}",
                )
            )
    target_tbl = manifest.get("target")
    if isinstance(target_tbl, dict):
        for cfg_name, cfg_val in sorted(target_tbl.items()):
            if not isinstance(cfg_val, dict):
                continue
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps = cfg_val.get(section)
                if deps:
                    findings.append(
                        dict(
                            code="ForbiddenReferenceDependency",
                            detail=f"target.{cfg_name}.{section} must be empty in fos-reference, found {sorted(deps)}",
                        )
                    )
    # Reject manifest path smuggling (e.g. [lib] path = "../../nucleus/...", build = "...").
    pkg = manifest.get("package")
    if isinstance(pkg, dict) and isinstance(pkg.get("build"), str):
        build_path = pkg["build"]
        if ".." in Path(build_path).parts or "nucleus" in build_path.lower():
            findings.append(
                dict(
                    code="ForbiddenNucleusImport",
                    detail=f"Cargo.toml package.build escapes crate or names nucleus: {build_path!r}",
                )
            )
    for sec_name in ("lib", "bin", "test", "bench", "example"):
        sec = manifest.get(sec_name)
        entries = sec if isinstance(sec, list) else ([sec] if isinstance(sec, dict) else [])
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                p_str = entry["path"]
                if ".." in Path(p_str).parts or "nucleus" in p_str.lower():
                    findings.append(
                        dict(
                            code="ForbiddenNucleusImport",
                            detail=f"Cargo.toml {sec_name}.path escapes crate or names nucleus: {p_str!r}",
                        )
                    )

    attr_re = re.compile(r"#!?\s*\[([^\]]+)\]")
    attr_path_re = re.compile(r"""\bpath\s*=\s*(?:r#*)?"([^"]+)""")
    include_macro_re = re.compile(r"\binclude(?:_str|_bytes)?!\s*([\(\[\{])")
    lit_string_re = re.compile(r"""^\s*(?:r#*)?"([^"]+)"#*\s*,?\s*$""")

    def _scan_balanced_body(text: str, open_idx: int, open_ch: str) -> str:
        close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
        depth = 1
        pos = open_idx + 1
        limit = len(text)
        while pos < limit and depth > 0:
            c = text[pos]
            if c == '"':
                pos += 1
                while pos < limit:
                    if text[pos] == "\\" and pos + 1 < limit:
                        pos += 2
                    elif text[pos] == '"':
                        pos += 1
                        break
                    else:
                        pos += 1
                continue
            if c == open_ch:
                depth += 1
            elif c == close_ch:
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : pos]
            pos += 1
        return text[open_idx + 1 :]

    rs_paths: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(crate_dir, followlinks=False):
        cur_dir = Path(dirpath)
        rel_dir = cur_dir.relative_to(crate_dir)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if rel_dir == Path(".") and dname == "target":
                continue
            sub = cur_dir / dname
            if sub.is_symlink():
                findings.append(
                    dict(
                        code="ForbiddenSymlink",
                        detail=f"fos-reference contains symlinked directory: {sub}",
                    )
                )
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            if fpath.is_symlink():
                if fname.endswith(".rs") or fname == "Cargo.toml":
                    findings.append(
                        dict(
                            code="ForbiddenSymlink",
                            detail=f"fos-reference contains symlinked Rust source: {fpath}",
                        )
                    )
                continue
            if fname.endswith(".rs"):
                rs_paths.append(fpath)

    for rs_path in sorted(rs_paths):
        try:
            raw_rs = rs_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(dict(code="UnreadableSource", detail=f"{rs_path}: {exc}"))
            continue
        cleaned = strip_rust_comments_and_strings(raw_rs)
        if re.search(r"\bfos_nucleus\w*\b", cleaned):
            findings.append(
                dict(
                    code="ForbiddenNucleusImport",
                    detail=f"fos-reference file references Nucleus code: {rs_path}",
                )
            )
        # Strip only comments (preserving string literals and handling nested `/* /* */ */`)
        # so `#[path = "..."]`, `#[cfg_attr(..., path = "...")]`, and `include*!` cannot hide
        # behind `//` or `/*` inside strings, alternate delimiters, or dynamic concat! paths.
        no_comments = strip_rust_comments_preserving_strings(raw_rs)
        for am in attr_re.finditer(no_comments):
            for pm in attr_path_re.finditer(am.group(1)):
                target_path = pm.group(1)
                if ".." in Path(target_path).parts or "nucleus" in target_path.lower():
                    findings.append(
                        dict(
                            code="ForbiddenNucleusImport",
                            detail=f"fos-reference file smuggles external path {target_path!r}: {rs_path}",
                        )
                    )
        for im in include_macro_re.finditer(no_comments):
            body = _scan_balanced_body(no_comments, im.end() - 1, im.group(1))
            lm = lit_string_re.match(body)
            if lm is not None:
                target_path = lm.group(1)
                if ".." in Path(target_path).parts or "nucleus" in target_path.lower():
                    findings.append(
                        dict(
                            code="ForbiddenNucleusImport",
                            detail=f"fos-reference file smuggles external path {target_path!r}: {rs_path}",
                        )
                    )
            else:
                findings.append(
                    dict(
                        code="ForbiddenNucleusImport",
                        detail=f"fos-reference file uses non-literal include macro path {body.strip()!r}: {rs_path}",
                    )
                )
    return findings


def parse_cargo_test_log(log_text: str, target_stem: str = "divergences") -> dict[str, object]:
    """Parse cargo test output for `tests/<target_stem>.rs`, pairing banners and blocks by ordinal.

    Cargo runs test harnesses serially, while RCH may emit stdout result blocks separately from
    stderr `Running ...` / `Doc-tests ...` banners. Pairing banners with `running N tests` blocks
    by ordinal handles both interleaved local logs and split-stream RCH logs cleanly and fails
    closed on malformed, missing, failed, filtered, or ignored runs.
    """
    banner_re = re.compile(r"^\s*Running (.+) \(.*/([\w-]+)-[0-9a-f]+\)\s*$")
    doctest_re = re.compile(r"^\s*Doc-tests\s+\S+")
    start_re = re.compile(r"^running (\d+) tests?$")
    case_re = re.compile(r"^test ([A-Za-z0-9_:]+) \.\.\. (ok|FAILED|ignored.*)$")
    result_re = re.compile(
        r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;"
        r"(?:\s*\d+ measured;\s*(\d+) filtered out;)?"
    )

    banners: list[str] = []
    blocks: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    malformed = False

    for raw in log_text.splitlines():
        line = raw.strip()
        if m := banner_re.match(raw):
            banners.append(f"{m.group(1)} {m.group(2)}")
        elif doctest_re.match(raw):
            banners.append(line)
        elif m := start_re.match(line):
            if current is not None:
                malformed = True
            current = dict(
                declared_tests=int(m.group(1)),
                passed_tests=[],
                failed_or_ignored=[],
                summary_status=None,
                summary_passed=None,
                summary_failed=0,
                summary_ignored=0,
                summary_filtered=0,
            )
        elif m := case_re.match(line):
            if current is None:
                malformed = True
            elif m.group(2) == "ok":
                current["passed_tests"].append(m.group(1))
            else:
                current["failed_or_ignored"].append(f"{m.group(1)}:{m.group(2)}")
        elif m := result_re.match(line):
            if current is None:
                malformed = True
            else:
                current["summary_status"] = m.group(1)
                current["summary_passed"] = int(m.group(2))
                current["summary_failed"] = int(m.group(3))
                current["summary_ignored"] = int(m.group(4))
                current["summary_filtered"] = int(m.group(5)) if m.group(5) is not None else 0
                if (
                    current["declared_tests"]
                    != current["summary_passed"] + current["summary_failed"] + current["summary_ignored"]
                    or len(current["passed_tests"]) != current["summary_passed"]
                    or len(current["failed_or_ignored"])
                    != current["summary_failed"] + current["summary_ignored"]
                    or current["summary_filtered"] != 0
                ):
                    malformed = True
                blocks.append(current)
                current = None

    if current is not None or len(banners) != len(blocks):
        malformed = True

    want_banner = f"tests/{target_stem}.rs {target_stem.replace('-', '_')}"
    matched_indices = [i for i, b in enumerate(banners) if b == want_banner]
    sibling_failed = any(
        b["summary_status"] != "ok" or b["summary_failed"] != 0
        for idx, b in enumerate(blocks)
        if idx not in matched_indices
    )
    if malformed or len(matched_indices) != 1 or sibling_failed:
        return dict(
            banner_count=len(matched_indices),
            malformed=True if sibling_failed else malformed,
            passed_tests=[],
            failed_or_ignored=[],
            summary_status=None,
            summary_passed=None,
            summary_failed=0,
            summary_ignored=0,
        )

    block = blocks[matched_indices[0]]
    return dict(
        banner_count=1,
        malformed=False,
        passed_tests=block["passed_tests"],
        failed_or_ignored=block["failed_or_ignored"],
        summary_status=block["summary_status"],
        summary_passed=block["summary_passed"],
        summary_failed=block["summary_failed"],
        summary_ignored=block["summary_ignored"],
    )


def validate_registry(
    registry_toml: str,
    tests_by_target: dict[str, dict[str, bool]],
    *,
    cargo_test_log: str | None = None,
) -> dict[str, object]:
    """Validate `registries/divergences.toml` rows against discovered Rust tests and optional log."""
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    try:
        doc = tomllib.loads(registry_toml)
    except tomllib.TOMLDecodeError as exc:
        return dict(
            status="failed",
            row_count=0,
            errors=[dict(code="MalformedToml", detail=str(exc))],
            warnings=[],
        )

    if type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
        errors.append(
            dict(
                code="UnsupportedSchemaVersion",
                detail=f"expected schema_version=1, got {doc.get('schema_version')!r}",
            )
        )

    rows = doc.get("divergence")
    if not isinstance(rows, list) or not rows:
        errors.append(dict(code="EmptyRegistry", detail="expected nonempty [[divergence]] array"))
        return dict(status="failed", row_count=0, errors=errors, warnings=warnings)

    seen_ids: Counter[str] = Counter()
    seen_tests: Counter[str] = Counter()
    named_by_target: dict[str, set[str]] = {}
    row_tests: list[tuple[str, str, str]] = []

    for idx, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            errors.append(dict(code="InvalidRow", detail=f"row #{idx} is not a table"))
            continue
        row_id = str(row.get("id", f"<row#{idx}>"))
        for field in REQUIRED_ROW_FIELDS:
            val = row.get(field)
            if not isinstance(val, str) or not val.strip():
                errors.append(
                    dict(code="MissingField", detail=f"{row_id}: missing or empty '{field}'")
                )
        seen_ids[row_id] += 1
        plan_ref = str(row.get("plan_ref", ""))
        if not plan_ref.startswith(PERMITTED_PLAN_REF_PREFIX) or "DEC-03" not in plan_ref:
            errors.append(
                dict(
                    code="InvalidPlanRef",
                    detail=(
                        f"{row_id}: plan_ref must start with {PERMITTED_PLAN_REF_PREFIX!r} "
                        f"and cite DEC-03, got {plan_ref!r}"
                    ),
                )
            )
        test_spec = str(row.get("test", ""))
        seen_tests[test_spec] += 1
        if "::" not in test_spec:
            errors.append(
                dict(
                    code="MalformedTestPath",
                    detail=f"{row_id}: test must be '<target>::<fn_name>', got {test_spec!r}",
                )
            )
            continue
        target, fn_name = test_spec.split("::", 1)
        named_by_target.setdefault(target, set()).add(fn_name)
        row_tests.append((row_id, target, fn_name))
        target_tests = tests_by_target.get(target)
        if target_tests is None or fn_name not in target_tests:
            errors.append(
                dict(
                    code="MissingTest",
                    detail=f"{row_id}: named test {test_spec!r} not found in tests/{target}.rs",
                )
            )
        elif target_tests[fn_name]:
            errors.append(
                dict(
                    code="IgnoredTest",
                    detail=f"{row_id}: named test {test_spec!r} must not be #[ignore]",
                )
            )

    for row_id, count in sorted(seen_ids.items()):
        if count > 1:
            errors.append(
                dict(code="DuplicateRowId", detail=f"row id {row_id!r} appears {count} times")
            )
    for test_spec, count in sorted(seen_tests.items()):
        if test_spec and count > 1:
            errors.append(
                dict(
                    code="DuplicateTestReference",
                    detail=f"test {test_spec!r} is claimed by {count} rows",
                )
            )

    for expected_id in EXPECTED_IDS:
        if expected_id not in seen_ids:
            errors.append(
                dict(
                    code="MissingRequiredDivergence",
                    detail=f"required §7.11 row {expected_id} is missing from registries/divergences.toml",
                )
            )
    for extra_id in sorted(set(seen_ids) - set(EXPECTED_IDS)):
        errors.append(
            dict(
                code="UnknownDivergenceId",
                detail=f"unexpected divergence id {extra_id!r} outside §7.11 set",
            )
        )

    # Every test in `tests/divergences.rs` MUST be named by a row; orphan tests are reported!
    div_tests = tests_by_target.get("divergences", {})
    named_div = named_by_target.get("divergences", set())
    for orphan in sorted(set(div_tests) - named_div):
        errors.append(
            dict(
                code="UnregisteredDivergenceTest",
                detail=f"test divergences::{orphan} exists in tests/divergences.rs but is named by no row",
            )
        )

    # Optional cargo test log verification: every row's test must run with nonzero pass!
    log_summary: dict[str, object] | None = None
    if cargo_test_log is not None:
        parsed = parse_cargo_test_log(cargo_test_log, "divergences")
        log_summary = parsed
        if parsed["banner_count"] != 1:
            errors.append(
                dict(
                    code="MissingTestBanner",
                    detail=f"expected exactly 1 tests/divergences.rs banner, observed {parsed['banner_count']}",
                )
            )
        if parsed["failed_or_ignored"]:
            errors.append(
                dict(
                    code="TestExecutionFailed",
                    detail=f"failed or ignored tests in log: {parsed['failed_or_ignored']}",
                )
            )
        if (
            parsed["summary_status"] != "ok"
            or parsed["summary_passed"] is None
            or parsed["summary_passed"] < len(EXPECTED_IDS)
            or parsed["summary_failed"] != 0
            or parsed["summary_ignored"] != 0
        ):
            errors.append(
                dict(
                    code="ZeroOrFailedTestSummary",
                    detail=(
                        f"expected ok with >= {len(EXPECTED_IDS)} passed, 0 failed, 0 ignored; "
                        f"got status={parsed['summary_status']!r} passed={parsed['summary_passed']} "
                        f"failed={parsed['summary_failed']} ignored={parsed['summary_ignored']}"
                    ),
                )
            )
        ran_counts = Counter(parsed["passed_tests"])
        parsed_by_target: dict[str, Counter[str]] = {"divergences": ran_counts}
        for row_id, target, fn_name in row_tests:
            if target not in parsed_by_target:
                other = parse_cargo_test_log(cargo_test_log, target)
                if (
                    other["banner_count"] != 1
                    or other["malformed"]
                    or other["failed_or_ignored"]
                    or other["summary_status"] != "ok"
                    or other["summary_failed"] != 0
                    or other["summary_ignored"] != 0
                ):
                    parsed_by_target[target] = Counter()
                else:
                    parsed_by_target[target] = Counter(other["passed_tests"])
            target_counts = parsed_by_target[target]
            if target_counts[fn_name] != 1:
                errors.append(
                    dict(
                        code="UnrunTest",
                        detail=f"{row_id}: test {target}::{fn_name} passed {target_counts[fn_name]} times (expected 1)",
                    )
                )
        for extra_ran in sorted(set(ran_counts) - named_div):
            errors.append(
                dict(
                    code="UnregisteredDivergenceTest",
                    detail=f"ran divergences::{extra_ran} which is named by no row",
                )
            )

    return dict(
        status="passed" if not errors else "failed",
        row_count=len(rows),
        ids=sorted(seen_ids),
        errors=errors,
        warnings=warnings,
        log_summary=log_summary,
    )


def validate_differential_campaign(
    payloads: list[dict[str, object]],
    *,
    expected_seeds: int = DEFAULT_CAMPAIGN_SEEDS,
    required_page_sizes: tuple[int, ...] = REQUIRED_PAGE_SIZES,
) -> dict[str, object]:
    """Validate million-op `fos-refine objects-v1` payloads; fail closed on ANY divergence.

    Plan §29.3: A registered divergence from asupersync changes BOTH `fos-reference` and Nucleus
    equally and can NEVER excuse a mismatch between them in differential testing.
    """
    errors: list[dict[str, str]] = []
    seen_pages: set[int] = set()
    seen_coverages: dict[int, str] = {}
    granule_verdicts: dict[int, str] = {p: "did_not_run" for p in required_page_sizes}
    if type(expected_seeds) is not int or expected_seeds <= 0:
        return dict(
            status="failed",
            page_sizes=[],
            granule_verdicts=granule_verdicts,
            expected_seeds=expected_seeds,
            expected_steps_per_granule=0,
            errors=[
                dict(
                    code="UnexpectedSeedCount",
                    detail=f"expected_seeds must be a positive integer, got {expected_seeds!r}",
                )
            ],
        )
    expected_steps = expected_seeds * STEPS_PER_SEED

    for idx, payload in enumerate(payloads, 1):
        if not isinstance(payload, dict):
            errors.append(dict(code="MalformedPayload", detail=f"payload #{idx} is not an object"))
            continue
        raw_page = payload.get("page_size")
        page_slot = raw_page if type(raw_page) is int and raw_page in required_page_sizes else None
        status = payload.get("status")
        divergences = payload.get("divergences")
        oracle_faults = payload.get("oracle_faults")
        # Any reported divergence, failure status, error message, or first_divergence fails!
        if (
            status != "passed"
            or type(divergences) is not int
            or divergences != 0
            or payload.get("first_divergence") is not None
            or "error" in payload
        ):
            if page_slot is not None:
                granule_verdicts[page_slot] = "failed"
            errors.append(
                dict(
                    code="UnregisteredDifferentialDivergence",
                    detail=(
                        f"payload #{idx} reported differential divergence: "
                        f"status={status!r} divergences={divergences!r} "
                        f"first_divergence={payload.get('first_divergence')!r} "
                        f"error={payload.get('error')!r}"
                    ),
                )
            )
            continue
        if payload.get("check") != "objects-v1-diff":
            if page_slot is not None:
                granule_verdicts[page_slot] = "failed"
            errors.append(
                dict(code="UnexpectedCheck", detail=f"payload #{idx}: check={payload.get('check')!r}")
            )
            continue
        if type(oracle_faults) is not int or oracle_faults != 0:
            if page_slot is not None:
                granule_verdicts[page_slot] = "failed"
            errors.append(
                dict(code="OracleFault", detail=f"payload #{idx}: oracle_faults={oracle_faults!r}")
            )
            continue
        page = payload.get("page_size")
        seeds = payload.get("seeds")
        steps = payload.get("total_steps")
        if type(page) is not int or page not in required_page_sizes:
            errors.append(
                dict(code="UnexpectedPageSize", detail=f"payload #{idx}: page_size={page!r}")
            )
            continue
        if page in seen_pages:
            granule_verdicts[page] = "failed"
            errors.append(
                dict(code="DuplicatePageSize", detail=f"payload #{idx}: duplicate page_size={page}")
            )
            continue
        if type(seeds) is not int or seeds != expected_seeds:
            granule_verdicts[page] = "failed"
            errors.append(
                dict(
                    code="UnexpectedSeedCount",
                    detail=f"page={page}: expected seeds={expected_seeds}, observed {seeds!r}",
                )
            )
            continue
        if type(steps) is not int or steps != expected_steps:
            granule_verdicts[page] = "failed"
            errors.append(
                dict(
                    code="ShortOperationCount",
                    detail=f"page={page}: expected total_steps={expected_steps}, observed {steps!r}",
                )
            )
            continue
        commits = payload.get("commits")
        aborts = payload.get("aborts")
        revoked = payload.get("home_first_revoked")
        stale = payload.get("receiver_first_stale")
        if (
            any(type(v) is not int or v <= 0 for v in (commits, aborts, revoked, stale))
            or commits + aborts != expected_seeds
            or revoked + stale != expected_seeds
        ):
            granule_verdicts[page] = "failed"
            errors.append(
                dict(
                    code="IncompleteOutcomeCoverage",
                    detail=f"page={page}: outcome counters do not cover all {expected_seeds} seeds",
                )
            )
            continue
        if "seed_start" in payload and (type(payload["seed_start"]) is not int or payload["seed_start"] != 0):
            granule_verdicts[page] = "failed"
            errors.append(dict(code="InvalidSeedStart", detail=f"page={page}: seed_start={payload['seed_start']!r}"))
            continue
        if "steps_per_seed" in payload and (
            type(payload["steps_per_seed"]) is not int or payload["steps_per_seed"] != STEPS_PER_SEED
        ):
            granule_verdicts[page] = "failed"
            errors.append(
                dict(code="InvalidStepsPerSeed", detail=f"page={page}: steps_per_seed={payload['steps_per_seed']!r}")
            )
            continue
        if "target" in payload and payload["target"] != "fos-nucleus-object+fos-nucleus-region":
            granule_verdicts[page] = "failed"
            errors.append(
                dict(
                    code="UnexpectedTarget",
                    detail=f"page={page}: unexpected target={payload['target']!r}",
                )
            )
            continue
        if "permitted_divergences" in payload and payload["permitted_divergences"] != []:
            granule_verdicts[page] = "failed"
            errors.append(
                dict(
                    code="UnexpectedPermittedDivergence",
                    detail=f"page={page}: permitted_divergences must be [], got {payload['permitted_divergences']!r}",
                )
            )
            continue
        if "coverage_sha256" in payload:
            cov = payload["coverage_sha256"]
            if not isinstance(cov, str) or not re.fullmatch(r"[0-9a-f]{64}", cov) or cov == "0" * 64:
                granule_verdicts[page] = "failed"
                errors.append(dict(code="InvalidCoverageDigest", detail=f"page={page}: invalid coverage_sha256"))
                continue
            if cov in seen_coverages.values():
                granule_verdicts[page] = "failed"
                errors.append(
                    dict(
                        code="DuplicateGranuleCoverage",
                        detail=f"page={page}: coverage_sha256 duplicates another page size",
                    )
                )
                continue
            seen_coverages[page] = cov
        seen_pages.add(page)
        granule_verdicts[page] = "passed"

    missing_pages = sorted(set(required_page_sizes) - seen_pages)
    for mp in missing_pages:
        if granule_verdicts.get(mp) == "did_not_run":
            errors.append(
                dict(
                    code="MissingGranuleCoverage",
                    detail=f"missing differential campaign coverage for page sizes {missing_pages}",
                )
            )
            break

    return dict(
        status="passed" if not errors else "failed",
        page_sizes=sorted(seen_pages),
        granule_verdicts=granule_verdicts,
        expected_seeds=expected_seeds,
        expected_steps_per_granule=expected_steps,
        errors=errors,
    )


def _synthetic_pass_log(test_names: list[str]) -> str:
    lines = [
        "     Running tests/divergences.rs (target/debug/deps/divergences-deadbeef)",
        "",
        f"running {len(test_names)} tests",
    ]
    for name in test_names:
        lines.append(f"test {name} ... ok")
    lines.append("")
    lines.append(
        f"test result: ok. {len(test_names)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s"
    )
    return "\n".join(lines) + "\n"


def _sample_campaign_payload(page_size: int, seeds: int = DEFAULT_CAMPAIGN_SEEDS) -> dict[str, object]:
    half = seeds // 2
    return dict(
        check="objects-v1-diff",
        status="passed",
        page_size=page_size,
        seeds=seeds,
        total_steps=seeds * STEPS_PER_SEED,
        commits=half,
        aborts=seeds - half,
        home_first_revoked=half,
        receiver_first_stale=seeds - half,
        divergences=0,
        oracle_faults=0,
    )


def run_seeded_controls(
    registry_toml: str,
    div_source: str,
    campaign_payloads: list[dict[str, object]] | None = None,
) -> list[dict[str, object]]:
    """Run all 4 required `fos-c9pv9` seeded failure controls purely in memory."""
    base_tests = discover_rust_tests(div_source)
    base_names = sorted(base_tests)
    results: list[dict[str, object]] = []

    # Control 1: row whose test is removed from source & log -> must fail MissingTest + UnrunTest.
    removed_fn = "div_asy_02_user_fault_panics_region_and_kernel_panic_component_boundary"
    reduced_tests = {k: v for k, v in base_tests.items() if k != removed_fn}
    reduced_log = _synthetic_pass_log([n for n in base_names if n != removed_fn])
    r1 = validate_registry(
        registry_toml, {"divergences": reduced_tests}, cargo_test_log=reduced_log
    )
    r1_codes = {e["code"] for e in r1["errors"]}
    results.append(
        dict(
            control="seeded-removed-test",
            caught=r1["status"] == "failed" and {"MissingTest", "UnrunTest"}.issubset(r1_codes),
            codes=sorted(r1_codes),
        )
    )

    # Control 2: row with renamed test -> fails MissingTest AND reports orphan UnregisteredDivergenceTest.
    orig_fn = "div_asy_03_budget_meet_carve_escrow_and_priority_donation"
    renamed_toml = registry_toml.replace(
        f'test = "divergences::{orig_fn}"',
        'test = "divergences::div_asy_03_renamed_nonexistent"',
    )
    r2 = validate_registry(
        renamed_toml,
        {"divergences": base_tests},
        cargo_test_log=_synthetic_pass_log(base_names),
    )
    r2_codes = {e["code"] for e in r2["errors"]}
    results.append(
        dict(
            control="seeded-renamed-test",
            caught=r2["status"] == "failed"
            and {"MissingTest", "UnregisteredDivergenceTest"}.issubset(r2_codes),
            codes=sorted(r2_codes),
        )
    )

    # Control 3: duplicate row -> fails DuplicateRowId.
    dup_block = """
[[divergence]]
id = "DIV-ASY-01"
plan_ref = "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md §7.11; DEC-03"
asupersync = "duplicate"
nucleus = "duplicate"
reason = "seeded duplicate control"
fos_reference_op = "dup"
test = "divergences::div_asy_01_forced_finalization_at_trap_boundaries"
subject_gate = "G1 (NUC.20)"
"""
    r3 = validate_registry(
        registry_toml + dup_block,
        {"divergences": base_tests},
        cargo_test_log=_synthetic_pass_log(base_names),
    )
    r3_codes = {e["code"] for e in r3["errors"]}
    results.append(
        dict(
            control="seeded-duplicate-row",
            caught=r3["status"] == "failed" and "DuplicateRowId" in r3_codes,
            codes=sorted(r3_codes),
        )
    )

    # Control 4: unregistered divergence injected into the differential campaign -> fails!
    base_4k = (
        dict(campaign_payloads[0])
        if campaign_payloads
        else _sample_campaign_payload(4096)
    )
    base_16k = (
        dict(campaign_payloads[1])
        if campaign_payloads and len(campaign_payloads) > 1
        else _sample_campaign_payload(16384)
    )
    injected_4k = dict(
        base_4k,
        divergences=1,
        first_divergence="seed=42 step=17 op=CarveBudget: ceiling max!=min (unregistered)",
        registered_divergence="DIV-ASY-03",  # Must NOT excuse a Nucleus-vs-reference mismatch!
    )
    r4 = validate_differential_campaign([injected_4k, base_16k])
    r4_codes = {e["code"] for e in r4["errors"]}
    results.append(
        dict(
            control="seeded-unregistered-differential-divergence",
            caught=r4["status"] == "failed" and "UnregisteredDifferentialDivergence" in r4_codes,
            codes=sorted(r4_codes),
        )
    )

    return results


class DivergencesUnitTests(unittest.TestCase):
    """Offline static controls for `registries/divergences.toml` (`fos-c9pv9`, `LAB.11`)."""

    def setUp(self) -> None:
        self.registry_toml = REGISTRY_PATH.read_text(encoding="utf-8")
        self.div_source = DIVERGENCE_TEST_FILE.read_text(encoding="utf-8")
        self.div_tests = discover_rust_tests(self.div_source)
        self.full_log = _synthetic_pass_log(sorted(self.div_tests))

    def test_real_registry_matches_divergences_rs_and_independence(self) -> None:
        res = validate_registry(
            self.registry_toml,
            {"divergences": self.div_tests},
            cargo_test_log=self.full_log,
        )
        self.assertEqual(res["status"], "passed", res["errors"])
        self.assertEqual(res["row_count"], 8)
        self.assertEqual(res["ids"], list(EXPECTED_IDS))
        self.assertEqual(check_fos_reference_independence(REF_CRATE), [])
        # Also verify split-stream RCH stdout-then-stderr ordinal pairing.
        split_log = "\n".join(
            [
                "running 1 test",
                "test tests::unit_one ... ok",
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
                f"running {len(self.div_tests)} tests",
                *(f"test {name} ... ok" for name in sorted(self.div_tests)),
                f"test result: ok. {len(self.div_tests)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
                "     Running unittests src/lib.rs (target/debug/deps/fos_reference-11111111)",
                "     Running tests/divergences.rs (target/debug/deps/divergences-22222222)",
            ]
        )
        split_res = validate_registry(
            self.registry_toml,
            {"divergences": self.div_tests},
            cargo_test_log=split_log,
        )
        self.assertEqual(split_res["status"], "passed", split_res["errors"])
        # Char literals containing `"` must not swallow subsequent Rust code or tests.
        char_src = "fn helper<'a>(s: &'a str) -> char { let _ = b'\"'; let _ = '\\''; '\"' }\n#[test]\nfn hidden_after_quote() { let _ = fos_nucleus_region::leak(); }\n"
        cleaned_char = strip_rust_comments_and_strings(char_src)
        self.assertIn("fos_nucleus_region", cleaned_char)
        self.assertEqual(discover_rust_tests(char_src), {"hidden_after_quote": False})

    def test_seeded_control_removed_test_fails(self) -> None:
        removed = "div_asy_01_forced_finalization_at_trap_boundaries"
        smaller = {k: v for k, v in self.div_tests.items() if k != removed}
        res = validate_registry(
            self.registry_toml,
            {"divergences": smaller},
            cargo_test_log=_synthetic_pass_log(sorted(smaller)),
        )
        self.assertEqual(res["status"], "failed")
        codes = {e["code"] for e in res["errors"]}
        self.assertIn("MissingTest", codes)
        self.assertIn("UnrunTest", codes)

    def test_seeded_control_renamed_test_fails_and_reports_unregistered_test(self) -> None:
        orig = "div_asy_06_coarse_cx_effect_mask_and_per_object_handles"
        renamed = self.registry_toml.replace(
            f'test = "divergences::{orig}"',
            'test = "divergences::div_asy_06_wrong_name"',
        )
        res = validate_registry(
            renamed, {"divergences": self.div_tests}, cargo_test_log=self.full_log
        )
        self.assertEqual(res["status"], "failed")
        codes = {e["code"] for e in res["errors"]}
        self.assertIn("MissingTest", codes)
        self.assertIn("UnregisteredDivergenceTest", codes)

    def test_seeded_control_duplicate_row_fails(self) -> None:
        dup = self.registry_toml + """
[[divergence]]
id = "DIV-ASY-07"
plan_ref = "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md §7.11; DEC-03"
asupersync = "No interrupt context"
nucleus = "IrqCx duplicate"
reason = "duplicate control"
fos_reference_op = "irq_enqueue"
test = "divergences::div_asy_07_irq_cx_owns_no_obligations_and_only_enqueues"
subject_gate = "G1 (FRM.06)"
"""
        res = validate_registry(
            dup, {"divergences": self.div_tests}, cargo_test_log=self.full_log
        )
        self.assertEqual(res["status"], "failed")
        codes = {e["code"] for e in res["errors"]}
        self.assertIn("DuplicateRowId", codes)

    def test_seeded_control_unpermitted_plan_ref_and_missing_row_fail(self) -> None:
        bad_ref = self.registry_toml.replace(
            'plan_ref = "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md §7.11; §8.1; §6 FRM.06; DEC-03"',
            'plan_ref = "informal_note.txt"',
        )
        res = validate_registry(
            bad_ref, {"divergences": self.div_tests}, cargo_test_log=self.full_log
        )
        self.assertEqual(res["status"], "failed")
        self.assertIn("InvalidPlanRef", {e["code"] for e in res["errors"]})

        # Dropping the last row must fail MissingRequiredDivergence and report the orphan test.
        truncated = self.registry_toml.rsplit("[[divergence]]", 1)[0]
        res2 = validate_registry(
            truncated, {"divergences": self.div_tests}, cargo_test_log=self.full_log
        )
        self.assertEqual(res2["status"], "failed")
        codes2 = {e["code"] for e in res2["errors"]}
        self.assertIn("MissingRequiredDivergence", codes2)
        self.assertIn("UnregisteredDivergenceTest", codes2)

    def test_seeded_control_zero_pass_and_failed_test_log_rejected(self) -> None:
        zero_log = (
            "     Running tests/divergences.rs (target/debug/deps/divergences-deadbeef)\n"
            "running 0 tests\n"
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        )
        r_zero = validate_registry(
            self.registry_toml, {"divergences": self.div_tests}, cargo_test_log=zero_log
        )
        self.assertEqual(r_zero["status"], "failed")
        self.assertIn("ZeroOrFailedTestSummary", {e["code"] for e in r_zero["errors"]})

        fail_log = self.full_log.replace(" ... ok", " ... FAILED", 1).replace(
            "8 passed; 0 failed", "7 passed; 1 failed"
        )
        r_fail = validate_registry(
            self.registry_toml, {"divergences": self.div_tests}, cargo_test_log=fail_log
        )
        self.assertEqual(r_fail["status"], "failed")
        self.assertIn("TestExecutionFailed", {e["code"] for e in r_fail["errors"]})

        # Mismatched `running N tests` vs summary count (truncated/forged log) must fail closed.
        mismatch_log = self.full_log.replace("running 8 tests", "running 9 tests", 1)
        r_mismatch = validate_registry(
            self.registry_toml, {"divergences": self.div_tests}, cargo_test_log=mismatch_log
        )
        self.assertEqual(r_mismatch["status"], "failed")
        self.assertTrue(r_mismatch["log_summary"]["malformed"])
        self.assertIn("ZeroOrFailedTestSummary", {e["code"] for e in r_mismatch["errors"]})

        # Filtered test runs (`1 filtered out`) must fail closed as malformed!
        filtered_log = self.full_log.replace("0 filtered out", "1 filtered out", 1)
        r_filt = validate_registry(
            self.registry_toml, {"divergences": self.div_tests}, cargo_test_log=filtered_log
        )
        self.assertEqual(r_filt["status"], "failed")
        self.assertTrue(r_filt["log_summary"]["malformed"])
        self.assertIn("ZeroOrFailedTestSummary", {e["code"] for e in r_filt["errors"]})

    def test_seeded_control_unregistered_differential_divergence_fails(self) -> None:
        p4k = _sample_campaign_payload(4096)
        p16k = _sample_campaign_payload(16384)
        for bad in (
            dict(p4k, divergences=1),
            dict(p4k, divergences=False),
            dict(p4k, status="failed", error="divergence at seed=1 step=9"),
            dict(p4k, divergences=1, registered_divergence="DIV-ASY-03"),
        ):
            res = validate_differential_campaign([bad, p16k])
            self.assertEqual(res["status"], "failed")
            self.assertIn(
                "UnregisteredDifferentialDivergence", {e["code"] for e in res["errors"]}
            )
        bool_fault = validate_differential_campaign([dict(p4k, oracle_faults=False), p16k])
        self.assertEqual(bool_fault["status"], "failed")
        self.assertIn("OracleFault", {e["code"] for e in bool_fault["errors"]})
        bool_schema = validate_registry(
            self.registry_toml.replace("schema_version = 1", "schema_version = true", 1),
            {"divergences": self.div_tests},
        )
        self.assertEqual(bool_schema["status"], "failed")
        self.assertIn("UnsupportedSchemaVersion", {e["code"] for e in bool_schema["errors"]})
        short = dict(p4k, total_steps=DEFAULT_CAMPAIGN_SEEDS * STEPS_PER_SEED - 1)
        res_short = validate_differential_campaign([short, p16k])
        self.assertEqual(res_short["status"], "failed")
        self.assertIn("ShortOperationCount", {e["code"] for e in res_short["errors"]})

    def test_valid_million_op_campaign_both_granules_and_all_four_controls(self) -> None:
        p4k = dict(_sample_campaign_payload(4096), coverage_sha256="a" * 64)
        p16k = dict(_sample_campaign_payload(16384), coverage_sha256="b" * 64)
        ok = validate_differential_campaign([p4k, p16k])
        self.assertEqual(ok["status"], "passed", ok["errors"])
        self.assertEqual(ok["page_sizes"], [4096, 16384])
        self.assertEqual(ok["granule_verdicts"], {4096: "passed", 16384: "passed"})
        self.assertEqual(ok["expected_steps_per_granule"], 1_048_576)

        # Replacing only 16 KiB with a shorter genuine run preserves the 4 KiB pass independently.
        short_16k = dict(_sample_campaign_payload(16384, seeds=256), coverage_sha256="c" * 64)
        mixed = validate_differential_campaign([p4k, short_16k])
        self.assertEqual(mixed["status"], "failed")
        self.assertEqual(mixed["granule_verdicts"], {4096: "passed", 16384: "failed"})
        self.assertIn("UnexpectedSeedCount", {e["code"] for e in mixed["errors"]})

        # Identical coverage_sha256 across 4 KiB and 16 KiB, or all-zero digest, must fail closed.
        dup_cov = validate_differential_campaign([p4k, dict(p16k, coverage_sha256="a" * 64)])
        self.assertEqual(dup_cov["status"], "failed")
        self.assertIn("DuplicateGranuleCoverage", {e["code"] for e in dup_cov["errors"]})
        zero_cov = validate_differential_campaign([dict(p4k, coverage_sha256="0" * 64), p16k])
        self.assertEqual(zero_cov["status"], "failed")
        self.assertIn("InvalidCoverageDigest", {e["code"] for e in zero_cov["errors"]})

        missing_16k = validate_differential_campaign([p4k])
        self.assertEqual(missing_16k["status"], "failed")
        self.assertEqual(missing_16k["granule_verdicts"], {4096: "passed", 16384: "did_not_run"})
        self.assertIn("MissingGranuleCoverage", {e["code"] for e in missing_16k["errors"]})

        controls = run_seeded_controls(self.registry_toml, self.div_source, [p4k, p16k])
        self.assertEqual(len(controls), 4)
        self.assertTrue(all(c["caught"] for c in controls), controls)

    def test_discover_rust_tests_ignores_nested_mod_and_disabled_cfg_tests(self) -> None:
        src = (
            "#[test]\nfn top_live() {}\n"
            "#[cfg(any())]\n#[test]\nfn cfg_any_disabled() {}\n"
            "#[cfg(false)]\n#[test]\nfn cfg_false_disabled() {}\n"
            "#[cfg(not(all()))]\n#[test]\nfn cfg_not_all_disabled() {}\n"
            "#[test]\n#[cfg_attr(all(), ignore)]\nfn cfg_attr_ignored() {}\n"
            "mod nested {\n"
            "    #[test]\n"
            "    fn hidden_inside_mod() {}\n"
            "}\n"
            "#[std::prelude::v1::test]\nunsafe fn top_std_unsafe() {}\n"
        )
        found = discover_rust_tests(src)
        self.assertEqual(found, {"top_live": False, "cfg_attr_ignored": True, "top_std_unsafe": False})

    def test_partial_campaign_hard_defects_zero_seeds_and_other_target_log_fail_closed(self) -> None:
        import contextlib
        import io
        import tempfile

        # Non-positive expected_seeds must never pass a 0-step campaign.
        p4k = _sample_campaign_payload(4096)
        p16k = _sample_campaign_payload(16384)
        for bad_seeds in (0, -1, True):
            r_seed = validate_differential_campaign([p4k, p16k], expected_seeds=bad_seeds)  # type: ignore[arg-type]
            self.assertEqual(r_seed["status"], "failed")
            self.assertIn("UnexpectedSeedCount", {e["code"] for e in r_seed["errors"]})

        # Non-divergences target in a row must STILL be verified against --test-log!
        other_toml = self.registry_toml.replace(
            'test = "divergences::div_asy_01_forced_finalization_at_trap_boundaries"',
            'test = "lifetime::div_asy_01_forced_finalization_at_trap_boundaries"',
        )
        r_other = validate_registry(
            other_toml,
            {
                "divergences": {
                    k: v
                    for k, v in self.div_tests.items()
                    if k != "div_asy_01_forced_finalization_at_trap_boundaries"
                },
                "lifetime": {"div_asy_01_forced_finalization_at_trap_boundaries": False},
            },
            cargo_test_log=_synthetic_pass_log(
                [k for k in sorted(self.div_tests) if k != "div_asy_01_forced_finalization_at_trap_boundaries"]
            ),
        )
        self.assertEqual(r_other["status"], "failed")
        self.assertIn("UnrunTest", {e["code"] for e in r_other["errors"]})

        # Partial CLI run with missing 16k MUST still exit 1 (not exit 2!) when 4k has oracle_faults=1 or bool divergences!
        with tempfile.TemporaryDirectory(prefix="fos-div-partial-") as td:
            for bad_payload in (
                dict(p4k, oracle_faults=1),
                dict(p4k, divergences=False),
                dict(p4k, total_steps=10),
            ):
                p4_path = Path(td) / "r4k.json"
                p4_path.write_text(json.dumps(bad_payload), encoding="utf-8")
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = main([
                        "--registry", str(REGISTRY_PATH),
                        "--test-file", str(DIVERGENCE_TEST_FILE),
                        "--refine-4k-json", str(p4_path),
                        "--refine-16k-json", str(Path(td) / "missing_16k.json"),
                    ])
                self.assertEqual(rc, 1, bad_payload)
            # Clean 4k with missing 16k still honestly exits 2 (did-not-run).
            p4_clean = Path(td) / "r4k_clean.json"
            p4_clean.write_text(json.dumps(p4k), encoding="utf-8")
            buf_clean = io.StringIO()
            with contextlib.redirect_stdout(buf_clean):
                rc_clean = main([
                    "--registry", str(REGISTRY_PATH),
                    "--test-file", str(DIVERGENCE_TEST_FILE),
                    "--refine-4k-json", str(p4_clean),
                    "--refine-16k-json", str(Path(td) / "missing_16k.json"),
                ])
            self.assertEqual(rc_clean, 2)

            # Swapped --refine-4k-json (16384) and --refine-16k-json (4096) must fail with exit 1!
            p16_clean = Path(td) / "r16k_clean.json"
            p16_clean.write_text(json.dumps(p16k), encoding="utf-8")
            buf_swap = io.StringIO()
            with contextlib.redirect_stdout(buf_swap):
                rc_swap = main([
                    "--registry", str(REGISTRY_PATH),
                    "--test-file", str(DIVERGENCE_TEST_FILE),
                    "--refine-4k-json", str(p16_clean),
                    "--refine-16k-json", str(p4_clean),
                ])
            self.assertEqual(rc_swap, 1)

            # Deeply nested JSON (RecursionError) must fail cleanly with exit 1 (no crash).
            deep_path = Path(td) / "deep.json"
            deep_path.write_text("[" * 1500 + "]" * 1500, encoding="utf-8")
            buf_deep = io.StringIO()
            with contextlib.redirect_stdout(buf_deep):
                rc_deep = main([
                    "--registry", str(REGISTRY_PATH),
                    "--test-file", str(DIVERGENCE_TEST_FILE),
                    "--refine-4k-json", str(deep_path),
                    "--refine-16k-json", str(p16_clean),
                ])
            self.assertEqual(rc_deep, 1)

            # Smuggled #[path = "../../nucleus/..."] and symlinked .rs files fail independence check!
            fake_crate = Path(td) / "fake-ref"
            (fake_crate / "src").mkdir(parents=True)
            (fake_crate / "Cargo.toml").write_text('[package]\nname = "fos-reference"\nversion = "0.1.0"\n', encoding="utf-8")
            (fake_crate / "src" / "lib.rs").write_text('#[path = "../../nucleus/fos-nucleus-object/src/lib.rs"] mod stolen;\n', encoding="utf-8")
            smuggle_codes = {f["code"] for f in check_fos_reference_independence(fake_crate)}
            self.assertIn("ForbiddenNucleusImport", smuggle_codes)

            # `src/target/*.rs` submodules MUST be scanned while crate-root `target/*.rs` is skipped.
            target_mod_crate = Path(td) / "target-mod-ref"
            (target_mod_crate / "src" / "target").mkdir(parents=True)
            (target_mod_crate / "target").mkdir(parents=True)
            (target_mod_crate / "Cargo.toml").write_text('[package]\nname = "fos-reference"\nversion = "0.1.0"\n', encoding="utf-8")
            (target_mod_crate / "target" / "generated.rs").write_text("use fos_nucleus_object::ObjectId;\n", encoding="utf-8")
            (target_mod_crate / "src" / "lib.rs").write_text("pub fn clean() {}\n", encoding="utf-8")
            self.assertEqual(check_fos_reference_independence(target_mod_crate), [])
            (target_mod_crate / "src" / "target" / "smuggle.rs").write_text("use fos_nucleus_object::ObjectId;\n", encoding="utf-8")
            target_mod_codes = {f["code"] for f in check_fos_reference_independence(target_mod_crate)}
            self.assertIn("ForbiddenNucleusImport", target_mod_codes)

            # `//` or `/* ... */` inside string literals and nested block comments must NOT hide #[path]/include!.
            tricky_crate = Path(td) / "tricky-comment-ref"
            (tricky_crate / "src").mkdir(parents=True)
            (tricky_crate / "Cargo.toml").write_text('[package]\nname = "fos-reference"\nversion = "0.1.0"\n', encoding="utf-8")
            (tricky_crate / "src" / "lib.rs").write_text(
                'const URL: &str = "https://example.invalid"; #[path = "../../nucleus/a.rs"] mod a;\n'
                'const OPEN: &str = "/*"; include!("../../nucleus/b.rs"); const CLOSE: &str = "*/";\n'
                '#[cfg_attr(all(), path = "../../nucleus/c.rs")] mod c;\n'
                'include! { "../../nucleus/d.rs" }\n'
                'include!(concat!("../", "../nucleus/e.rs"));\n'
                '/* outer /* inner */ still commented include!("../../nucleus/commented.rs"); */\n',
                encoding="utf-8",
            )
            tricky_findings = check_fos_reference_independence(tricky_crate)
            tricky_details = [f["detail"] for f in tricky_findings if f["code"] == "ForbiddenNucleusImport"]
            self.assertEqual(len(tricky_details), 5, tricky_findings)
            self.assertTrue(any("nucleus/a.rs" in d for d in tricky_details), tricky_details)
            self.assertTrue(any("nucleus/b.rs" in d for d in tricky_details), tricky_details)
            self.assertTrue(any("nucleus/c.rs" in d for d in tricky_details), tricky_details)
            self.assertTrue(any("nucleus/d.rs" in d for d in tricky_details), tricky_details)
            self.assertTrue(any("non-literal include macro path" in d for d in tricky_details), tricky_details)

            sym_crate = Path(td) / "sym-ref"
            (sym_crate / "src").mkdir(parents=True)
            (sym_crate / "Cargo.toml").write_text('[package]\nname = "fos-reference"\nversion = "0.1.0"\n', encoding="utf-8")
            (sym_crate / "src" / "link.rs").symlink_to(fake_crate / "src" / "lib.rs")
            sym_codes = {f["code"] for f in check_fos_reference_independence(sym_crate)}
            self.assertIn("ForbiddenSymlink", sym_codes)

            symdir_crate = Path(td) / "symdir-ref"
            (symdir_crate / "src").mkdir(parents=True)
            (symdir_crate / "Cargo.toml").write_text('[package]\nname = "fos-reference"\nversion = "0.1.0"\n', encoding="utf-8")
            (symdir_crate / "src" / "lib.rs").write_text("mod stolen;\n", encoding="utf-8")
            (symdir_crate / "src" / "stolen").symlink_to(fake_crate / "src")
            symdir_codes = {f["code"] for f in check_fos_reference_independence(symdir_crate)}
            self.assertIn("ForbiddenSymlink", symdir_codes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unit", action="store_true", help="Run offline unit tests and controls.")
    parser.add_argument("--registry", type=Path, default=REGISTRY_PATH)
    parser.add_argument("--test-file", type=Path, default=DIVERGENCE_TEST_FILE)
    parser.add_argument(
        "--test-log",
        type=Path,
        default=None,
        help="Path to captured `cargo test --test divergences` stdout proving nonzero passes.",
    )
    parser.add_argument(
        "--refine-4k-json",
        type=Path,
        default=None,
        help="Path to `fos-refine objects-v1 16384 4096` JSON output.",
    )
    parser.add_argument(
        "--refine-16k-json",
        type=Path,
        default=None,
        help="Path to `fos-refine objects-v1 16384 16384` JSON output.",
    )
    parser.add_argument("--seeds", type=int, default=DEFAULT_CAMPAIGN_SEEDS)
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose unittest output (matches scripts/landing_gate.py PYTHON_SUITES).",
    )
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(DivergencesUnitTests)
        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1

    if not args.registry.is_file() or not args.test_file.is_file():
        print(
            json.dumps(
                dict(
                    status="did_not_run",
                    error=f"missing registry ({args.registry}) or test file ({args.test_file})",
                ),
                indent=2,
            )
        )
        return 2

    try:
        registry_toml = args.registry.read_text(encoding="utf-8")
        div_source = args.test_file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(json.dumps(dict(status="failed", error=f"failed to read registry or test file: {exc}"), indent=2))
        return 1
    div_tests = discover_rust_tests(div_source)

    missing_inputs: list[str] = []
    test_log_text: str | None = None
    if args.test_log is not None:
        if not args.test_log.is_file():
            missing_inputs.append(f"missing test log {args.test_log}")
        else:
            try:
                test_log_text = args.test_log.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                print(json.dumps(dict(status="failed", error=f"failed to read test log: {exc}"), indent=2))
                return 1

    reg_report = validate_registry(
        registry_toml, {"divergences": div_tests}, cargo_test_log=test_log_text
    )
    indep_errors = check_fos_reference_independence(REF_CRATE)

    campaign_payloads: list[dict[str, object]] | None = None
    campaign_report: dict[str, object] | None = None
    campaign_invalid_error: str | None = None
    if args.refine_4k_json is not None or args.refine_16k_json is not None:
        def _load_strict(path: Path) -> object:
            def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
                out: dict[str, object] = {}
                for k, v in pairs:
                    if k in out:
                        raise ValueError(f"duplicate JSON key {k!r}")
                    out[k] = v
                return out

            def _reject_const(token: str) -> object:
                raise ValueError(f"non-finite JSON constant {token!r}")

            try:
                parsed = json.loads(
                    path.read_text(encoding="utf-8"),
                    object_pairs_hook=_unique,
                    parse_constant=_reject_const,
                )
            except (json.JSONDecodeError, RecursionError) as exc:
                raise ValueError(f"malformed JSON: {exc}") from exc
            stack: list[tuple[object, int]] = [(parsed, 0)]
            while stack:
                node, depth = stack.pop()
                if depth > 128:
                    raise ValueError("JSON nesting depth exceeds 128")
                if isinstance(node, dict):
                    for val in node.values():
                        if isinstance(val, (dict, list)):
                            stack.append((val, depth + 1))
                elif isinstance(node, list):
                    for item in node:
                        if isinstance(item, (dict, list)):
                            stack.append((item, depth + 1))
            return parsed

        loaded_partials: list[tuple[int, dict[str, object]]] = []
        for label, expected_page, p in (
            ("4k", 4096, args.refine_4k_json),
            ("16k", 16384, args.refine_16k_json),
        ):
            if p is None or not p.is_file():
                missing_inputs.append(f"missing --refine-{label}-json")
            else:
                try:
                    loaded = _load_strict(p)
                    if not isinstance(loaded, dict):
                        raise ValueError("campaign payload must be a JSON object")
                    if type(loaded.get("page_size")) is not int or loaded["page_size"] != expected_page:
                        raise ValueError(
                            f"--refine-{label}-json declared page_size={loaded.get('page_size')!r}, expected {expected_page}"
                        )
                    loaded_partials.append((expected_page, loaded))
                except (OSError, UnicodeDecodeError, ValueError) as exc:
                    if campaign_invalid_error is None:
                        campaign_invalid_error = f"invalid refine campaign JSON ({label}): {exc}"

        if campaign_invalid_error is None and len(loaded_partials) == 2:
            campaign_payloads = [payload for _, payload in loaded_partials]
            campaign_report = validate_differential_campaign(
                campaign_payloads, expected_seeds=args.seeds
            )
        elif campaign_invalid_error is None and loaded_partials:
            for expected_page, partial in loaded_partials:
                partial_report = validate_differential_campaign(
                    [partial],
                    expected_seeds=args.seeds,
                    required_page_sizes=(expected_page,),
                )
                if partial_report["status"] != "passed":
                    first_err = partial_report["errors"][0] if partial_report["errors"] else {}
                    campaign_invalid_error = (
                        f"hard failure in partial refine payload ({expected_page}B): "
                        f"{first_err.get('code', 'InvalidPayload')}: {first_err.get('detail', '')}"
                    )
                    break

    controls = run_seeded_controls(registry_toml, div_source, campaign_payloads)
    all_controls_caught = all(c["caught"] for c in controls)

    hard_failed = (
        reg_report["status"] != "passed"
        or bool(indep_errors)
        or not all_controls_caught
        or campaign_invalid_error is not None
        or (campaign_report is not None and campaign_report["status"] != "passed")
    )
    if hard_failed:
        summary = dict(
            status="failed",
            embedding="Static+Simulated" if (test_log_text is not None or campaign_report is not None) else "Static",
            registry=reg_report,
            independence_errors=indep_errors,
            campaign=campaign_report,
            campaign_error=campaign_invalid_error,
            seeded_controls=controls,
            missing_inputs=missing_inputs,
        )
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 1
    if missing_inputs:
        print(
            json.dumps(
                dict(
                    status="did_not_run",
                    error="; ".join(missing_inputs),
                    missing_inputs=missing_inputs,
                ),
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    embedding = (
        "Static+Simulated"
        if (test_log_text is not None or campaign_report is not None)
        else "Static"
    )
    summary = dict(
        status="passed",
        embedding=embedding,
        registry=reg_report,
        independence_errors=indep_errors,
        campaign=campaign_report,
        seeded_controls=controls,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
