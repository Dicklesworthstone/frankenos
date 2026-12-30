"""Check GOV.04 G0 specifications, templates, links, invariants and all package CONTRACT.md files.

This judges static documents, manifests, contracts and dependency edges only.
It admits no runtime implementation and runs no lab scenario.

    python3 -B scripts/test_spec_template.py -v                             # controls against this tree
    python3 -B scripts/test_spec_template.py --check DIR                    # exit 1 on a defect
    python3 -B scripts/test_spec_template.py --check DIR --reconcile-compiled
    python3 -B scripts/test_spec_template.py --check DIR --reconcile-compiled --workspace-only

The tests use private temporary fixtures. The landing runner binds each
named case to the selected tree and records its terminal outcome.
"""
import ast
from collections import Counter
from hashlib import sha256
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


ROOT = Path(__file__).resolve().parents[1]
PLAN = "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md"
SPEC_DIR = "docs/spec"

# Frozen from plan §32.8 and docs/spec/README.md, independently of the documents judged.
SECTIONS = ("Scope", "Objects and transitions", "Invariants", "Failures",
            "Nerve interface", "Lab scenarios", "Open questions")
# GOV.04 G0: the three specifications due before their code, and the work items each one
# specifies. Each owes every Appendix C invariant that its work items own from DUE.
# Later GOV.04 increments raise DUE with the gate they qualify.
DUE = "G0"
REQUIRED = {
    "nucleus-objects.md": ("NUC.01", "NUC.02", "LAB.11"),
    "seam.md": ("LAB.01", "LAB.02", "HST.01"),
    "nerve.md": ("AGT.01", "AGT.02", "LAB.14"),
}
CONTRACT_TERMS = ("purpose", "layer", "principal", "provided and consumed interfaces",
                  "capability", "effects", "budgets", "invariants", "cancellation",
                  "restart", "evidence", "unsafe boundary")
VALID_LAYERS = ("frame", "nucleus", "drivers", "graft", "services", "tools", "lab", "sys")
# §32.1 places these packages under crates/sys. In particular the name
# fos-frame-unwind does not make the user walker a kernel Frame package.
SYS_PACKAGES = frozenset({"fos-sys", "fos-sys-mem", "fos-sdk", "fos-alloc", "fos-kernels", "fos-frame-unwind"})
VALID_EVIDENCE_CLASSES = frozenset({"Static", "Simulated", "Hosted", "Native", "Contract", "Formal", "Miri"})
VALID_EFFECT_CLASSES = frozenset({"R0", "R1", "R2", "R3"})
CORE_CONTRACT_FIELDS = (
    "package",
    "purpose",
    "layer",
    "principal",
    "provided interfaces",
    "consumed interfaces",
    "grants",
    "effects",
    "payer",
    "limits",
    "invariants",
    "refusal",
    "cancellation",
    "recovery",
    "evidence class",
    "determinism",
    "unsafe boundary",
    "exclusions",
)
# Plan §32.1 non-dev dependency layer rules (package-level exceptions explicitly named).
ALLOWED_LAYER_EDGES = {
    "sys": set(),  # The only current sys contract is core-only.
    "frame": {"frame"},
    "nucleus": {"frame", "nucleus"},
    "drivers": {"drivers", "frame"},
    "graft": {"nucleus", "frame"},
    "services": {"services", "lab"},
    "tools": {"tools", "lab"},
    "lab": {"lab", "frame", "nucleus", "drivers", "graft", "tools", "services"},
}
# Early UEFI boot image (`fos-boot`) links Nucleus and pure-safe `fos-kernel-crypto` (FRM.01).
ALLOWED_PACKAGE_EDGE_EXCEPTIONS = {
    ("fos-boot", "fos-kernel-crypto"),
    ("fos-boot", "fos-nucleus-object"),
    ("fos-boot", "fos-nucleus-region"),
    ("fos-boot", "fos-nucleus-sched"),
    ("fos-boot", "fos-nucleus-vm"),
}
# Nucleus must never import unsafe Frame architecture crates or fos-boot (§32.1).
FORBIDDEN_NUCLEUS_FRAME_DEPS = frozenset({
    "fos-boot", "fos-frame-x86_64", "fos-frame-aarch64", "fos-frame-mm", "fos-frame-pci",
})
# G0 invariant obligations scoped to the crates actually present in this repository.
G0_CRATE_INVARIANTS = {
    "registry-check": ("FOS-INV-01",),
    "fos-nucleus-object": ("FOS-INV-02", "FOS-INV-03"),
    "fos-nucleus-region": ("FOS-INV-04", "FOS-INV-05", "FOS-INV-06", "FOS-INV-07"),
    "fos-reference": ("FOS-INV-02", "FOS-INV-03", "FOS-INV-04", "FOS-INV-05", "FOS-INV-06", "FOS-INV-07"),
    "fos-lab": ("FOS-INV-02", "FOS-INV-03", "FOS-INV-04", "FOS-INV-05", "FOS-INV-06", "FOS-INV-07", "FOS-INV-09"),
}

TASK = re.compile(r"\b[A-Z]{3}\.\d{2}\b")
GATE = re.compile(r"\bG[0-5]\b")
DECISION = re.compile(r"\bDEC-\d{2,}\b")
INV = re.compile(r"\bFOS-INV-([0-9]{2})\b((?:(?:,\s*|,?\s+and\s+)-[0-9]{2}\b)*)"
                 r"(?:\s+through\s+FOS-INV-([0-9]{2})\b)?")
LINK = re.compile(r"\]\(([^)\s]+)\)")
FIELD_BULLET = re.compile(r"^- \*\*([^*\n]+?):\*\*[ \t]*(.*)$")
MANIFEST_GRANT_RE = re.compile(r"^`?([a-z][a-z0-9_.-]*)\(([^()]+)\)`?$")
EFFECT_TOKEN_RE = re.compile(r"\bR([0-9]+)\b")
SITE_HINT_RE = re.compile(r"(?:src/|tests/|registries/|Cargo\.toml|`[^`]+`)")


def sections(text):
    """Return [(title, body)] for each level-two heading, keeping nested headings in the body."""
    out, title, body = [], None, []
    fence = None
    for line in text.splitlines():
        if fence:
            if fence.fullmatch(line):
                fence = None
        elif marker := re.match(r"^ {0,3}(`{3,}|~{3,})", line):
            run = marker[1]
            fence = re.compile(rf" {{0,3}}{run[0]}{{{len(run)},}}[ \t]*")
        elif line.startswith("## "):
            if title is not None:
                out.append((title, "\n".join(body)))
            title, body = line[3:].strip(), []
            continue
        if title is not None:
            body.append(line)
    if title is not None:
        out.append((title, "\n".join(body)))
    return out


def cited(text):
    ids = set()
    for match in INV.finditer(text):
        first = int(match.group(1))
        ids.add(first)
        ids.update(int(n) for n in re.findall(r"-(\d{2})", match.group(2)))
        if match.group(3):
            ids.update(range(first, int(match.group(3)) + 1))
    return {f"FOS-INV-{n:02d}" for n in ids}


def slug(heading, seen):
    base = re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")
    count = seen.get(base, 0)
    seen[base] = count + 1
    return base if count == 0 else f"{base}-{count}"


def anchors(text):
    seen, out, fence = {}, set(), None
    for line in text.splitlines():
        if fence:
            if fence.fullmatch(line):
                fence = None
        elif marker := re.match(r"^ {0,3}(`{3,}|~{3,})", line):
            run = marker[1]
            fence = re.compile(rf" {{0,3}}{run[0]}{{{len(run)},}}[ \t]*")
        elif re.match(r"#{1,6} ", line):
            out.add(slug(line.lstrip("#"), seen))
    return out


def registry(plan_text):
    """Parse Appendix C into {id: (owner tasks, gate)} and report malformed rows."""
    boundaries = list(re.finditer(r"^## Appendix ([CD])\b.*$", plan_text, re.M))
    if [m[1] for m in boundaries] != ["C", "D"]:
        return {}, ["Appendix C: expected exactly one Appendix C followed by Appendix D"]
    body = plan_text[boundaries[0].end():boundaries[1].start()]
    rows, defects = {}, []
    for line in body.splitlines():
        if not line.startswith("| FOS-INV-"):
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]
        ident = line.split("|", 2)[1].strip()
        if not re.fullmatch(r"FOS-INV-\d{2}", ident):
            defects.append(f"Appendix C: invalid invariant ID {ident!r}")
            continue
        if len(cells) != 7 or not line.rstrip().endswith("|"):
            defects.append(f"Appendix C {ident}: expected 7 complete cells, found {len(cells)}")
            continue
        # A staged row such as "G1 for filesystems; G3 for update slots" is first due at G1.
        owners, gate = set(TASK.findall(cells[5])), GATE.match(cells[6])
        if ident in rows:
            defects.append(f"Appendix C {ident}: duplicate row")
        if not owners:
            defects.append(f"Appendix C {ident}: no owner task")
        if not gate:
            defects.append(f"Appendix C {ident}: no required gate")
        rows[ident] = (owners, gate.group() if gate else None)
    # The plan reserves IDs permanently. A missing row would otherwise
    # silently remove its owner's citation requirement as well.
    for number in range(1, 58):
        ident = f"FOS-INV-{number:02d}"
        if ident not in rows:
            defects.append(f"Appendix C {ident}: missing row")
    return rows, defects


def local_file(root, path):
    """Only regular non-symlink files inside this checkout can supply evidence or fixtures."""
    try:
        if path.is_symlink():
            return False
        # Reject any symlink component between root and path as well.
        current = path
        while current != root and current != current.parent:
            if current.is_symlink():
                return False
            current = current.parent
        resolved = path.resolve()
        return resolved.is_relative_to(root) and resolved.is_file()
    except (OSError, RuntimeError):
        return False


def check_links(root, path, text, anchor_cache=None):
    defects = []
    cache = {} if anchor_cache is None else anchor_cache
    for target in LINK.findall(text):
        if re.match(r"(?:https?|mailto):", target, re.I):
            continue
        file_part, _, anchor = target.partition("#")
        dest = path.parent / file_part if file_part else path
        name = f"{path.relative_to(root)} -> {target}"
        if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:", target) or Path(file_part).is_absolute() or not local_file(root, dest):
            defects.append(f"broken link {name}")
        elif anchor and dest.suffix == ".md":
            resolved = dest.resolve()
            if resolved not in cache:
                cache[resolved] = anchors(dest.read_text("utf-8"))
            if anchor not in cache[resolved]:
                defects.append(f"missing anchor {name}")
    return defects


def strip_rust_comments_and_strings(src):
    """Strip Rust comments and string/char literals while preserving line structure."""
    out = []
    i, n = 0, len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        # Line comment.
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Nested block comment.
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and src[i] == "/" and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif i + 1 < n and src[i] == "*" and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        # Raw string literal r#"..."#, br#"..."#, or cr#"..."#
        prev_ident = i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")
        if not prev_ident and (ch == "r" or (ch in ("b", "c") and nxt == "r")):
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                end_seq = '"' + ("#" * hashes)
                end_pos = src.find(end_seq, j)
                if end_pos == -1:
                    out.append("\n" * src[i:].count("\n"))
                    break
                out.append("\n" * src[i:end_pos + len(end_seq)].count("\n"))
                out.append(" ")
                i = end_pos + len(end_seq)
                continue
        # Normal, byte, or C string literal.
        if ch == '"' or (not prev_ident and ch in ("b", "c") and nxt == '"'):
            i += 2 if ch in ("b", "c") else 1
            while i < n:
                if src[i] == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if src[i] == "\n":
                    out.append("\n")
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            out.append(" ")
            continue
        # Char literal (distinguish from lifetime like 'a).
        if ch == "'":
            if i + 2 < n and src[i + 1] == "\\" and src[i + 2] != "\n":
                # Skip the escaped character (e.g. '\'' or '\\') before searching for closing quote.
                j = i + 3
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    out.append(" ")
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append(" ")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_crate_unsafe_sites(root, pkg_dir, extra_rs=()):
    """Lexical scan of production src/**/*.rs, build.rs, and custom lib/bin paths for real `unsafe`."""
    src_dir = pkg_dir / "src"
    sites = []
    symlink_defects = []
    rs_files = []
    if src_dir.is_symlink():
        symlink_defects.append(f"{src_dir.relative_to(root).as_posix()}: symlink-escaped source directory")
    elif src_dir.is_dir():
        for dirpath, dirnames, filenames in os.walk(src_dir, followlinks=False):
            dir_p = Path(dirpath)
            kept_dirs = []
            for dname in sorted(dirnames):
                sub = dir_p / dname
                if sub.is_symlink():
                    symlink_defects.append(f"{sub.relative_to(root).as_posix()}: symlink-escaped source directory")
                else:
                    kept_dirs.append(dname)
            dirnames[:] = kept_dirs
            for fname in sorted(filenames):
                if fname.endswith(".rs"):
                    rs_files.append(dir_p / fname)
    # Also cover default build.rs and any manifest-declared [package].build / [lib].path / [[bin]].path.
    seen_rs = {p for p in rs_files}
    candidates = [pkg_dir / "build.rs"]
    for rel_path in extra_rs:
        candidates.append(pkg_dir / rel_path)
    for cand in candidates:
        if cand in seen_rs:
            continue
        if cand.is_symlink():
            try:
                label = cand.relative_to(root).as_posix()
            except ValueError:
                label = str(cand)
            symlink_defects.append(f"{label}: symlink-escaped source file")
            seen_rs.add(cand)
        elif cand.exists():
            if not local_file(root, cand):
                symlink_defects.append(f"{pkg_dir.relative_to(root).as_posix()}: source path escapes checkout ({cand.name})")
            else:
                rs_files.append(cand)
            seen_rs.add(cand)
    for path in sorted(rs_files):
        if path.is_symlink() or not local_file(root, path):
            symlink_defects.append(f"{path.relative_to(root).as_posix()}: symlink-escaped source file")
            continue
        text = path.read_text("utf-8")
        # The slow part is for the few files that have the word. A string right behind it takes its `b`, `c`, or `r` away.
        if not re.search(r"\bunsafe(?:\b|[bcr])", text):
            continue
        cleaned = strip_rust_comments_and_strings(text)
        for lineno, line in enumerate(cleaned.splitlines(), 1):
            if re.search(r"\bunsafe\b", line):
                sites.append(f"{path.relative_to(root).as_posix()}:{lineno}")
    return sites, symlink_defects


def load_expected_standalone_roots(root):
    """Independently read expected standalone crate roots from scripts/landing_gate.py via AST."""
    gate_path = root / "scripts/landing_gate.py"
    if not local_file(root, gate_path):
        return None
    try:
        tree = ast.parse(gate_path.read_text("utf-8"), filename=str(gate_path))
    except (OSError, UnicodeDecodeError, SyntaxError):
        return None
    roots = {"crates/lab/fos-mir-gate"}
    found_isolated = False
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "ISOLATED" and isinstance(node.value, ast.Dict):
                    for val in node.value.values:
                        if isinstance(val, ast.Call):
                            for kw in val.keywords:
                                if kw.arg == "root" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                    roots.add("crates/" + kw.value.value)
                                    found_isolated = True
    return roots if found_isolated else None


def extract_dep_names(table):
    names = set()
    if not isinstance(table, dict):
        return names
    for dep_key, spec in table.items():
        if isinstance(spec, dict) and isinstance(spec.get("package"), str):
            names.add(spec["package"])
        else:
            names.add(dep_key)
    return names


def discover_packages(root):
    """Enumerate actual packages across root workspace, standalone workspaces, and custom targets.

    Distinguishes virtual manifests and verified test-data manifests explicitly.
    Returns (packages, virtual_manifests, excluded_testdata, expected_dirs, defects).
    """
    defects = []
    packages = []
    virtual_manifests = []
    excluded_testdata = []

    root_manifest = root / "Cargo.toml"
    root_members = set()
    if not local_file(root, root_manifest):
        defects.append("Cargo.toml: missing root workspace manifest")
    else:
        try:
            root_data = tomllib.loads(root_manifest.read_text("utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            defects.append("Cargo.toml: malformed root manifest")
            root_data = {}
        ws = root_data.get("workspace")
        if isinstance(ws, dict) and "package" not in root_data:
            virtual_manifests.append("Cargo.toml")
            ws_members = ws.get("members", [])
            if not isinstance(ws_members, list):
                defects.append("Cargo.toml: malformed workspace members")
            else:
                for member in ws_members:
                    if not isinstance(member, str) or not member.strip():
                        defects.append(f"Cargo.toml: invalid workspace member {member!r}")
                        continue
                    if Path(member).is_absolute():
                        defects.append(f"Cargo.toml: workspace member escapes checkout {member}")
                        continue
                    member_manifest = root / member / "Cargo.toml"
                    if not local_file(root, member_manifest):
                        defects.append(f"Cargo.toml: missing workspace member {member}")
                        continue
                    root_members.add(member_manifest.parent.resolve().relative_to(root).as_posix())

    crates_dir = root / "crates"
    if crates_dir.is_symlink():
        defects.append("crates: symlink-escaped crates directory")
        return packages, virtual_manifests, excluded_testdata, None, defects
    if not crates_dir.is_dir():
        defects.append("crates: missing crates directory")
        return packages, virtual_manifests, excluded_testdata, None, defects

    # First pass: collect all Cargo.toml manifests under crates/ (excluding target* build dirs)
    # and reject any symlinked subdirectories that would hide crates or source trees from rglob.
    manifests = []
    for dirpath, dirnames, filenames in os.walk(crates_dir, followlinks=False):
        dir_p = Path(dirpath)
        kept_dirs = []
        for dname in sorted(dirnames):
            if dname.startswith("target"):
                continue
            sub = dir_p / dname
            if sub.is_symlink():
                defects.append(f"{sub.relative_to(root).as_posix()}: symlink-escaped directory under crates/")
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        if "Cargo.toml" in filenames:
            manifest = dir_p / "Cargo.toml"
            rel = manifest.relative_to(root)
            if manifest.is_symlink() or not local_file(root, manifest):
                defects.append(f"{rel.as_posix()}: symlink-escaped or unreadable Cargo.toml")
                continue
            manifests.append((rel, manifest))
    manifests.sort(key=lambda item: item[0])

    # Track any nested virtual workspace members declared under crates/.
    nested_ws_members = set()
    parsed_entries = []
    for rel, manifest in manifests:
        rel_dir = rel.parent.as_posix()
        try:
            data = tomllib.loads(manifest.read_text("utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            defects.append(f"{rel.as_posix()}: malformed Cargo.toml")
            continue
        has_pkg = isinstance(data.get("package"), dict)
        has_ws = isinstance(data.get("workspace"), dict)
        if has_ws and not has_pkg:
            virtual_manifests.append(rel.as_posix())
            nested_members = data["workspace"].get("members", [])
            if not isinstance(nested_members, list):
                defects.append(f"{rel.as_posix()}: malformed workspace members")
                continue
            for member in nested_members:
                if not isinstance(member, str) or not member.strip():
                    defects.append(f"{rel.as_posix()}: invalid virtual member {member!r}")
                    continue
                if Path(member).is_absolute():
                    defects.append(f"{rel.as_posix()}: workspace member escapes checkout {member}")
                    continue
                raw_member = manifest.parent / member
                m_rel = raw_member.resolve()
                if m_rel.is_relative_to(root):
                    m_posix = m_rel.relative_to(root).as_posix()
                    if not local_file(root, raw_member / "Cargo.toml"):
                        defects.append(f"{rel.as_posix()}: missing virtual member {member}")
                    else:
                        nested_ws_members.add(m_posix)
                else:
                    defects.append(f"{rel.as_posix()}: workspace member escapes checkout {member}")
            continue
        parsed_entries.append((rel, rel_dir, manifest, data, has_pkg, has_ws))

    expected_standalone = load_expected_standalone_roots(root)
    if expected_standalone is None:
        defects.append("scripts/landing_gate.py: missing or unreadable standalone root inventory")
        expected_dirs = None
    else:
        expected_dirs = root_members | expected_standalone

    seen_names = {}
    for rel, rel_dir, manifest, data, has_pkg, has_ws in parsed_entries:
        parts = rel.parent.parts  # e.g. ('crates', 'frame', 'fos-boot')
        is_testdata_dir = any(p in ("testdata", "fixtures") for p in parts)
        if not has_pkg:
            defects.append(f"{rel.as_posix()}: Cargo.toml lacks both [package] and [workspace]")
            continue
        name = data["package"].get("name")
        if not isinstance(name, str) or not name.strip():
            defects.append(f"{rel.as_posix()}: missing or empty [package].name")
            continue
        owned_root = rel_dir in root_members
        owned_nested = rel_dir in nested_ws_members
        owned_standalone = has_ws
        if is_testdata_dir and not (owned_root or owned_nested or owned_standalone):
            excluded_testdata.append(rel_dir)
            continue
        if not (owned_root or owned_nested or owned_standalone):
            defects.append(f"{rel_dir}: unowned or unexpected package {name!r}")
        if name in seen_names:
            defects.append(f"{rel_dir}: duplicate package name {name!r} (also in {seen_names[name]})")
        else:
            seen_names[name] = rel_dir
        layer = parts[1] if len(parts) >= 3 and parts[0] == "crates" else "unknown"
        if layer not in VALID_LAYERS:
            defects.append(f"{rel_dir}: unknown layer {layer!r}")

        base_normal = extract_dep_names(data.get("dependencies")) | extract_dep_names(data.get("build-dependencies"))
        target_normal = set()
        target_dev = set()
        targets_tbl = data.get("target")
        if isinstance(targets_tbl, dict):
            for cfg_spec in targets_tbl.values():
                if isinstance(cfg_spec, dict):
                    target_normal |= extract_dep_names(cfg_spec.get("dependencies"))
                    target_normal |= extract_dep_names(cfg_spec.get("build-dependencies"))
                    target_dev |= extract_dep_names(cfg_spec.get("dev-dependencies"))
        target_only_deps = sorted(target_normal - base_normal)
        normal_deps = sorted(base_normal | target_normal)
        dev_deps = sorted(extract_dep_names(data.get("dev-dependencies")) | target_dev)

        extra_rs = []
        pkg_build = data["package"].get("build")
        if isinstance(pkg_build, str) and pkg_build.strip():
            extra_rs.append(pkg_build.strip())
        lib_tbl = data.get("lib")
        if isinstance(lib_tbl, dict) and isinstance(lib_tbl.get("path"), str) and lib_tbl["path"].strip():
            extra_rs.append(lib_tbl["path"].strip())
        bins_tbl = data.get("bin")
        if isinstance(bins_tbl, list):
            for entry in bins_tbl:
                if isinstance(entry, dict) and isinstance(entry.get("path"), str) and entry["path"].strip():
                    extra_rs.append(entry["path"].strip())

        packages.append(dict(
            name=name,
            rel_dir=rel_dir,
            dir=manifest.parent,
            manifest=manifest,
            layer=layer,
            standalone=owned_standalone,
            root_member=owned_root,
            nested_member=owned_nested,
            normal_deps=normal_deps,
            target_only_deps=target_only_deps,
            dev_deps=dev_deps,
            extra_rs=tuple(extra_rs),
        ))

    if not packages:
        defects.append("crates: zero actual packages discovered")

    if expected_dirs is not None:
        actual_dirs = {p["rel_dir"] for p in packages}
        for missing_dir in sorted(expected_dirs - actual_dirs):
            defects.append(f"{missing_dir}: expected package missing from tree")
        for extra_dir in sorted(actual_dirs - expected_dirs):
            pkg = next(p for p in packages if p["rel_dir"] == extra_dir)
            if pkg["standalone"]:
                defects.append(f"{extra_dir}: unexpected standalone crate {pkg['name']!r}")
            elif extra_dir not in nested_ws_members:
                defects.append(f"{extra_dir}: unexpected package {pkg['name']!r}")

    return packages, sorted(virtual_manifests), sorted(excluded_testdata), expected_dirs, defects


def parse_contract_metadata(text):
    """Extract structured `- **Key:** value` metadata bullets and detect duplicates."""
    sec_list = sections(text)
    meta_bodies = [body for title, body in sec_list if title == "Contract metadata"]
    fields = {}
    duplicates = []
    if len(meta_bodies) > 1:
        duplicates.append("<section:contract metadata>")
    scopes = meta_bodies if meta_bodies else [text]
    for scope_text in scopes:
        fence = None
        for line in scope_text.splitlines():
            if fence:
                if fence.fullmatch(line):
                    fence = None
                continue
            if marker := re.match(r"^ {0,3}(`{3,}|~{3,})", line):
                run = marker[1]
                fence = re.compile(rf" {{0,3}}{run[0]}{{{len(run)},}}[ \t]*")
                continue
            match = FIELD_BULLET.match(line.strip())
            if not match:
                continue
            key = match.group(1).strip().lower()
            val = match.group(2).strip()
            if key in fields:
                duplicates.append(key)
            else:
                fields[key] = val
    return fields, sorted(set(duplicates))


def load_unsafe_registries(root):
    """Load registries/unsafe-crates.toml and registries/unsafe_ledger.toml."""
    defects = []
    allow_map = {}
    ledger_counts = Counter()

    allow_path = root / "registries/unsafe-crates.toml"
    if not local_file(root, allow_path):
        defects.append("registries/unsafe-crates.toml: missing unsafe allowlist")
    else:
        try:
            data = tomllib.loads(allow_path.read_text("utf-8"))
            rows = data.get("crates", [])
            if not isinstance(rows, list):
                raise TypeError("crates must be a list")
            for row in rows:
                if not isinstance(row, dict):
                    raise TypeError("crate row must be a table")
                pkg, tkind, tname, cat = row["package"], row["target_kind"], row["target_name"], row["category"]
                if any(not isinstance(v, str) or not v.strip() for v in (pkg, tkind, tname, cat)):
                    raise TypeError("crate row fields must be non-empty strings")
                allow_map.setdefault(pkg, []).append((tkind, tname, cat))
        except (tomllib.TOMLDecodeError, KeyError, TypeError, UnicodeDecodeError):
            defects.append("registries/unsafe-crates.toml: malformed unsafe allowlist")

    ledger_path = root / "registries/unsafe_ledger.toml"
    if not local_file(root, ledger_path):
        defects.append("registries/unsafe_ledger.toml: missing unsafe ledger")
    else:
        try:
            data = tomllib.loads(ledger_path.read_text("utf-8"))
            rows = data.get("sites", [])
            if not isinstance(rows, list):
                raise TypeError("sites must be a list")
            for row in rows:
                if not isinstance(row, dict) or not isinstance(row["package"], str) or not row["package"].strip():
                    raise TypeError("site row package must be a non-empty string")
                ledger_counts[row["package"]] += 1
        except (tomllib.TOMLDecodeError, KeyError, TypeError, UnicodeDecodeError):
            defects.append("registries/unsafe_ledger.toml: malformed unsafe ledger")

    return allow_map, ledger_counts, defects


def dep_mentioned(text, dep_name):
    return bool(re.search(rf"(?<![A-Za-z0-9_-]){re.escape(dep_name)}(?![A-Za-z0-9_-])", text))


def check_package_contracts(root, packages, inv_rows, allow_map, ledger_counts, anchor_cache=None):
    """Validate every actual package's CONTRACT.md against Cargo manifests, registries and source."""
    defects = []
    by_name = {p["name"]: p for p in packages}
    seen_identities = {}
    counted_by_layer = Counter()
    missing_by_layer = Counter()
    rejected_packages = set()
    service_manifests = []

    for pkg in packages:
        rel_dir = pkg["rel_dir"]
        name = pkg["name"]
        layer = pkg["layer"]
        counted_by_layer[layer] += 1
        pkg_defects = []

        if layer == "sys" or name in SYS_PACKAGES:
            if name not in SYS_PACKAGES or rel_dir != f"crates/sys/{name}":
                pkg_defects.append(f"{rel_dir}: invalid sys placement for {name!r}")
        if name == "fos-frame-unwind" and pkg["normal_deps"]:
            pkg_defects.append(f"{rel_dir}: user walker must depend only on core")
        if layer in ("frame", "nucleus", "graft") and "fos-frame-unwind" in pkg["dev_deps"]:
            pkg_defects.append(f"{rel_dir}: kernel tests cannot depend on fos-frame-unwind")

        contract_path = pkg["dir"] / "CONTRACT.md"
        if contract_path.is_symlink():
            pkg_defects.append(f"{rel_dir}: symlink-escaped CONTRACT.md")
            missing_by_layer[layer] += 1
        elif not local_file(root, contract_path):
            pkg_defects.append(f"{rel_dir}: missing CONTRACT.md")
            missing_by_layer[layer] += 1
        else:
            text = contract_path.read_text("utf-8")
            if not text.strip():
                pkg_defects.append(f"{rel_dir}: empty CONTRACT.md")
            else:
                pkg_defects += check_links(root, contract_path, text, anchor_cache)
                fields, dup_keys = parse_contract_metadata(text)
                for dup in dup_keys:
                    pkg_defects.append(f"{rel_dir}: CONTRACT.md duplicates field {dup!r}")
                for key in CORE_CONTRACT_FIELDS:
                    if key not in fields:
                        pkg_defects.append(f"{rel_dir}: CONTRACT.md omits required field {key!r}")
                    elif not fields[key].strip():
                        pkg_defects.append(f"{rel_dir}: CONTRACT.md field {key!r} is blank")

                # Identity check (catches copied sibling CONTRACT.md).
                declared_pkg = fields.get("package", "").strip().strip("`")
                if declared_pkg:
                    if declared_pkg != name:
                        pkg_defects.append(
                            f"{rel_dir}: CONTRACT.md declares package {declared_pkg!r}, expected {name!r}"
                        )
                    if declared_pkg in seen_identities:
                        pkg_defects.append(
                            f"{rel_dir}: duplicate contract identity {declared_pkg!r} "
                            f"(also in {seen_identities[declared_pkg]})"
                        )
                    else:
                        seen_identities[declared_pkg] = rel_dir

                # Layer check.
                declared_layer_raw = fields.get("layer", "").strip().strip("`").lower()
                declared_layer = declared_layer_raw.split()[0] if declared_layer_raw else ""
                if declared_layer and declared_layer != layer:
                    pkg_defects.append(
                        f"{rel_dir}: CONTRACT.md declares layer {declared_layer!r}, expected {layer!r}"
                    )

                # Principal & service-specific manifest generation fields.
                principal = fields.get("principal", "")
                principal_low = principal.lower()
                if layer == "services":
                    if not principal_low.startswith("service principal:"):
                        pkg_defects.append(
                            f"{rel_dir}: service CONTRACT.md must declare 'Service principal: ...'"
                        )
                    if "caller-owned" in principal_low:
                        pkg_defects.append(
                            f"{rel_dir}: service CONTRACT.md cannot declare caller-owned principal"
                        )
                    mg_raw = fields.get("manifest grants", "")
                    if not mg_raw.strip():
                        pkg_defects.append(
                            f"{rel_dir}: service CONTRACT.md omits required 'Manifest Grants'"
                        )
                    else:
                        grants_text = fields.get("grants", "")
                        grant_items = []
                        buf, depth = [], 0
                        bad_depth = False
                        empty_item = False
                        for ch in mg_raw:
                            if ch == "(":
                                depth += 1
                                buf.append(ch)
                            elif ch == ")":
                                depth -= 1
                                if depth < 0:
                                    bad_depth = True
                                buf.append(ch)
                            elif ch == "," and depth == 0:
                                tok = "".join(buf).strip()
                                if tok:
                                    grant_items.append(tok)
                                else:
                                    empty_item = True
                                buf = []
                            else:
                                buf.append(ch)
                        tail = "".join(buf).strip()
                        if tail:
                            grant_items.append(tail)
                        else:
                            empty_item = True
                        if not grant_items or depth != 0 or bad_depth or empty_item:
                            pkg_defects.append(f"{rel_dir}: service CONTRACT.md has malformed 'Manifest Grants'")
                        valid_mg = True
                        for item in grant_items:
                            m = MANIFEST_GRANT_RE.match(item)
                            if not m:
                                pkg_defects.append(
                                    f"{rel_dir}: malformed manifest grant {item!r} (expected name(scope, mode))"
                                )
                                valid_mg = False
                            else:
                                gname = m.group(1)
                                if not dep_mentioned(grants_text, gname):
                                    pkg_defects.append(
                                        f"{rel_dir}: manifest grant {gname!r} missing reason in Grants"
                                    )
                                    valid_mg = False
                        if valid_mg and grant_items:
                            service_manifests.append(name)
                else:
                    if principal_low.startswith("service principal:"):
                        pkg_defects.append(
                            f"{rel_dir}: non-service library/tool must not invent a service principal"
                        )
                    if principal and not any(
                        tok in principal_low for tok in ("caller", "invoker", "firmware", "kernel", "operator")
                    ):
                        pkg_defects.append(
                            f"{rel_dir}: non-service CONTRACT.md must name its caller ownership"
                        )
                    if "manifest grants" in fields:
                        pkg_defects.append(
                            f"{rel_dir}: non-service CONTRACT.md must not declare 'Manifest Grants'"
                        )

                # Grants reason check.
                grants_val = fields.get("grants", "")
                if grants_val and not re.search(r"\bnone\b", grants_val, re.I) and "reason:" not in grants_val.lower():
                    pkg_defects.append(f"{rel_dir}: CONTRACT.md Grants must state reason for each grant")

                # Effects check.
                effects_val = fields.get("effects", "")
                if effects_val:
                    eff_tokens = {f"R{n}" for n in EFFECT_TOKEN_RE.findall(effects_val)}
                    bad_eff = sorted(eff_tokens - VALID_EFFECT_CLASSES)
                    if bad_eff:
                        pkg_defects.append(f"{rel_dir}: CONTRACT.md declares invalid effect classes {bad_eff}")
                    if not (eff_tokens & VALID_EFFECT_CLASSES):
                        pkg_defects.append(f"{rel_dir}: CONTRACT.md Effects names no R0-R3 effect class")
                    if layer == "services" and "R1" not in eff_tokens and "R2" not in eff_tokens:
                        pkg_defects.append(
                            f"{rel_dir}: stateful service CONTRACT.md Effects mismatches service write role"
                        )

                # Consumed Interfaces vs actual Cargo dependencies (including target-only deps!).
                consumed_val = fields.get("consumed interfaces", "")
                for dep in pkg["normal_deps"]:
                    if not dep_mentioned(consumed_val, dep):
                        if dep in pkg["target_only_deps"]:
                            pkg_defects.append(
                                f"{rel_dir}: CONTRACT.md omits hidden target-only dependency {dep!r}"
                            )
                        else:
                            pkg_defects.append(
                                f"{rel_dir}: CONTRACT.md omits actual dependency {dep!r}"
                            )
                    if dep in by_name:
                        dep_layer = by_name[dep]["layer"]
                        allowed_layers = ALLOWED_LAYER_EDGES.get(layer, set())
                        if dep_layer not in allowed_layers and (name, dep) not in ALLOWED_PACKAGE_EDGE_EXCEPTIONS:
                            pkg_defects.append(
                                f"{rel_dir}: disallowed dependency edge {name} ({layer}) -> {dep} ({dep_layer})"
                            )
                        if layer == "nucleus" and dep in FORBIDDEN_NUCLEUS_FRAME_DEPS:
                            pkg_defects.append(
                                f"{rel_dir}: Nucleus crate {name} cannot depend on {dep}"
                            )

                # Invariants & enforcement site check (scoped to Appendix C and G0 owners).
                inv_val = fields.get("invariants", "")
                if inv_val:
                    claimed_invs = cited(inv_val)
                    for ident in sorted(claimed_invs - set(inv_rows)):
                        pkg_defects.append(f"{rel_dir}: CONTRACT.md cites stale or unknown {ident}")
                    if claimed_invs and not SITE_HINT_RE.search(inv_val):
                        pkg_defects.append(f"{rel_dir}: CONTRACT.md Invariants omits enforcement sites")
                    for req_inv in G0_CRATE_INVARIANTS.get(name, ()):
                        if req_inv not in claimed_invs:
                            pkg_defects.append(
                                f"{rel_dir}: CONTRACT.md Invariants omits required G0 invariant {req_inv}"
                            )

                # Evidence class check.
                ev_val = fields.get("evidence class", "")
                if ev_val:
                    ev_tokens = [tok.strip(" `.") for tok in re.split(r"[,;/]+", ev_val) if tok.strip(" `.")]
                    bad_ev = [t for t in ev_tokens if t not in VALID_EVIDENCE_CLASSES]
                    if not ev_tokens or bad_ev:
                        pkg_defects.append(f"{rel_dir}: CONTRACT.md invalid Evidence Class {bad_ev or ev_val!r}")

                # Unsafe boundary check against registries/unsafe-crates.toml, unsafe_ledger.toml & src/.
                ub_val = fields.get("unsafe boundary", "")
                admitted_rows = allow_map.get(name, [])
                src_unsafe, src_symlink_defects = scan_crate_unsafe_sites(root, pkg["dir"], pkg.get("extra_rs", ()))
                pkg_defects += src_symlink_defects
                if not admitted_rows:
                    if "admitted(" in ub_val.lower():
                        pkg_defects.append(
                            f"{rel_dir}: CONTRACT.md claims admitted unsafe boundary but {name} is not in unsafe-crates.toml"
                        )
                    elif ub_val and "forbid(unsafe_code)" not in ub_val and "zero unsafe" not in ub_val.lower():
                        pkg_defects.append(
                            f"{rel_dir}: CONTRACT.md Unsafe Boundary must declare forbid(unsafe_code)"
                        )
                    if src_unsafe:
                        pkg_defects.append(
                            f"{rel_dir}: unledgered unsafe boundary in non-admitted crate ({src_unsafe[0]})"
                        )
                else:
                    for tkind, tname, cat in admitted_rows:
                        expected_tag = f"admitted({tkind}:{tname}, {cat})"
                        if expected_tag not in ub_val:
                            pkg_defects.append(
                                f"{rel_dir}: CONTRACT.md Unsafe Boundary must declare {expected_tag!r}"
                            )
                    if src_unsafe and ledger_counts.get(name, 0) == 0:
                        pkg_defects.append(
                            f"{rel_dir}: unledgered unsafe boundary ({len(src_unsafe)} source site(s), 0 ledger rows)"
                        )

        if pkg_defects:
            rejected_packages.add(name)
            defects.extend(pkg_defects)

    coverage = dict(
        source_packages=len(packages),
        source_package_names=sorted(p["name"] for p in packages),
        service_manifests=len(service_manifests),
        service_manifest_names=sorted(service_manifests),
        counted_by_layer={k: counted_by_layer[k] for k in sorted(counted_by_layer)},
        missing_by_layer={k: missing_by_layer[k] for k in sorted(missing_by_layer) if missing_by_layer[k]},
        rejected_packages=sorted(rejected_packages),
    )
    return coverage, defects


def _reject_json_constant(token):
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _load_strict_json_object(raw):
    def _unique_pairs(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    try:
        parsed = json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("expected JSON object")
    return parsed


def reconcile_compiled_packages(root, packages, *, workspace_only=False):
    """Reconcile source packages against offline `cargo metadata` graphs.

    When `workspace_only=True`, scans only root `Cargo.toml` and explicitly fails
    with a denominator mismatch whenever standalone packages exist outside the root workspace.
    """
    defects = []
    compiled = {}
    manifests_to_query = [root / "Cargo.toml"]
    if not workspace_only:
        for pkg in packages:
            if pkg["standalone"]:
                manifests_to_query.append(pkg["manifest"])

    for manifest in manifests_to_query:
        if not local_file(root, manifest):
            defects.append(f"{manifest.relative_to(root).as_posix()}: missing manifest for cargo metadata")
            continue
        cmd = [
            "cargo", "metadata", "--locked", "--offline", "--no-deps",
            "--format-version", "1", "--manifest-path", str(manifest),
        ]
        try:
            proc = subprocess.run(cmd, cwd=root, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired):
            defects.append(f"{manifest.relative_to(root).as_posix()}: cargo metadata timed out or unavailable")
            continue
        if proc.returncode != 0:
            defects.append(f"{manifest.relative_to(root).as_posix()}: cargo metadata failed")
            continue
        try:
            meta = _load_strict_json_object(proc.stdout)
            if "packages" not in meta or not isinstance(meta["packages"], list):
                raise ValueError("packages must be a list")
            pkg_list = meta["packages"]
        except (ValueError, AttributeError):
            defects.append(f"{manifest.relative_to(root).as_posix()}: cargo metadata produced invalid JSON")
            continue
        for pkg_meta in pkg_list:
            if not isinstance(pkg_meta, dict) or not isinstance(pkg_meta.get("name"), str):
                defects.append(f"{manifest.relative_to(root).as_posix()}: malformed package entry in cargo metadata")
                continue
            pname = pkg_meta["name"]
            mpath_raw = pkg_meta.get("manifest_path")
            if not isinstance(mpath_raw, str):
                defects.append(f"{manifest.relative_to(root).as_posix()}: missing manifest_path for {pname}")
                continue
            raw_mpath = Path(mpath_raw)
            resolved_mpath = raw_mpath.resolve()
            if not resolved_mpath.is_relative_to(root) or not local_file(root, raw_mpath):
                defects.append(f"{manifest.relative_to(root).as_posix()}: cargo metadata manifest escapes checkout for {pname}")
                continue
            raw_deps = pkg_meta.get("dependencies", [])
            if not isinstance(raw_deps, list):
                defects.append(f"{manifest.relative_to(root).as_posix()}: malformed dependencies list for {pname}")
                continue
            deps = sorted({
                d["name"] for d in raw_deps
                if isinstance(d, dict) and isinstance(d.get("name"), str) and d.get("kind") in (None, "build")
            })
            compiled[pname] = dict(
                manifest_path=resolved_mpath.relative_to(root).as_posix(),
                normal_deps=deps,
            )

    source_map = {p["name"]: p for p in packages}
    source_names = set(source_map)
    compiled_names = set(compiled)
    outside_compiled = sorted(source_names - compiled_names)
    extra_compiled = sorted(compiled_names - source_names)

    if not compiled_names:
        defects.append("compiled graph: zero packages observed")
    if outside_compiled:
        defects.append(
            f"compiled denominator mismatch: compiled={len(compiled_names)} != source={len(source_names)}; "
            f"outside_compiled={outside_compiled}"
        )
    if extra_compiled:
        defects.append(f"compiled graph contains unlisted packages: {extra_compiled}")

    for pname in sorted(source_names & compiled_names):
        src_deps = set(source_map[pname]["normal_deps"])
        meta_deps = set(compiled[pname]["normal_deps"])
        if meta_deps - src_deps:
            defects.append(
                f"{source_map[pname]['rel_dir']}: cargo metadata reports undeclared deps {sorted(meta_deps - src_deps)}"
            )

    return dict(
        compiled_packages=len(compiled_names),
        compiled_package_names=sorted(compiled_names),
        outside_compiled_subset=outside_compiled,
        workspace_only=workspace_only,
    ), defects


def check_tree(root, *, reconcile_compiled=False, workspace_only=False):
    """Judge one checkout. Return (summary, defects); an empty defect list is a pass."""
    root = Path(root).resolve()
    spec_dir, defects = root / SPEC_DIR, []
    plan = root / PLAN
    if not local_file(root, plan):
        return dict(evidence="Static"), [f"{PLAN}: missing plan"]
    plan_text = plan.read_text("utf-8")
    rows, row_defects = registry(plan_text)
    defects += row_defects

    index = spec_dir / "README.md"
    if not local_file(root, index):
        return dict(evidence="Static"), [f"{SPEC_DIR}/README.md: missing index"]
    anchor_cache = {}
    index_text = index.read_text("utf-8")
    defects += check_links(root, index, index_text, anchor_cache)
    parts = dict(sections(index_text))
    template = re.findall(r"^\d+\. \*\*(.+?)\*\*", parts.get("Specification template", ""), re.M)
    if tuple(template) != SECTIONS:
        defects.append(f"README.md: specification template lists {template}, expected {list(SECTIONS)}")
    contract = parts.get("Crate CONTRACT.md template", "").lower()
    for term in CONTRACT_TERMS:
        if term not in contract:
            defects.append(f"README.md: CONTRACT.md template omits {term!r}")

    listed = re.findall(r"^\* \[[^\]]+\]\(([^)#]+\.md)\)", index_text, re.M)
    on_disk = sorted(p.name for p in spec_dir.glob("*.md") if p.name != "README.md")
    for name in sorted(set(listed)):
        if listed.count(name) > 1:
            defects.append(f"README.md: {name} indexed {listed.count(name)} times")
    for name in on_disk:
        if name not in listed:
            defects.append(f"README.md: {name} is not indexed")
    for name in REQUIRED:
        if name not in on_disk:
            defects.append(f"{name}: required specification is missing")

    for name in on_disk:
        path = spec_dir / name
        if not local_file(root, path):
            defects.append(f"{name}: missing or outside checkout")
            continue
        text = path.read_text("utf-8")
        defects += check_links(root, path, text, anchor_cache)
        parts = sections(text)
        titles = [t for t, _ in parts if t in SECTIONS]
        for title in SECTIONS:
            if titles.count(title) != 1:
                defects.append(f"{name}: section {title!r} appears {titles.count(title)} times")
        if len(set(titles)) == len(titles) and titles != [t for t in SECTIONS if t in titles]:
            defects.append(f"{name}: template sections out of order: {titles}")
        body = {t: b for t, b in parts}
        for title in SECTIONS:
            if title in body and not body[title].strip():
                defects.append(f"{name}: section {title!r} is empty")
        scope = body.get("Scope", "")
        for kind, pattern in (("work item", TASK), ("decision", DECISION), ("first gate", GATE)):
            if not pattern.search(scope):
                defects.append(f"{name}: Scope names no {kind}")
        if name in REQUIRED and DUE not in GATE.findall(scope):
            defects.append(f"{name}: Scope omits required gate {DUE}")
        claimed = cited(body.get("Invariants", ""))
        for ident in sorted(claimed - rows.keys()):
            defects.append(f"{name}: cites unknown {ident}")
        for task in REQUIRED.get(name, ()):
            if task not in TASK.findall(scope):
                defects.append(f"{name}: Scope omits its work item {task}")
            for ident, (owners, gate) in sorted(rows.items()):
                if task in owners and gate == DUE and ident not in claimed:
                    defects.append(f"{name}: Invariants omits {ident} (owner {task}, {gate})")

    # Full-package contract discovery and cross-checking (GOV.04 / fos-0z25i).
    packages, virtual_manifests, excluded_testdata, expected_dirs, disc_defects = discover_packages(root)
    defects += disc_defects
    allow_map, ledger_counts, reg_defects = load_unsafe_registries(root)
    defects += reg_defects
    coverage, contract_defects = check_package_contracts(
        root, packages, rows, allow_map, ledger_counts, anchor_cache
    )
    defects += contract_defects

    compiled_info = dict(
        compiled_packages=0,
        compiled_package_names=[],
        outside_compiled_subset=sorted(p["name"] for p in packages),
        workspace_only=workspace_only,
    )
    if reconcile_compiled:
        compiled_info, comp_defects = reconcile_compiled_packages(
            root, packages, workspace_only=workspace_only
        )
        defects += comp_defects

    unique_defects = sorted(set(defects))
    service_crates = sum(1 for p in packages if p["layer"] == "services")
    summary = dict(
        evidence="Static",
        specifications=len(on_disk),
        required=len(REQUIRED),
        invariants=len(rows),
        service_crates=service_crates,
        source_packages=coverage["source_packages"],
        expected_packages=len(expected_dirs) if expected_dirs is not None else coverage["source_packages"],
        compiled_packages=compiled_info["compiled_packages"],
        outside_compiled_subset=compiled_info["outside_compiled_subset"],
        service_manifests=coverage["service_manifests"],
        counted_by_layer=coverage["counted_by_layer"],
        missing_by_layer=coverage["missing_by_layer"],
        virtual_manifests=virtual_manifests,
        excluded_testdata=excluded_testdata,
        rejected_packages=coverage["rejected_packages"],
        first_mismatch=unique_defects[0] if unique_defects else None,
        defects=len(unique_defects),
    )
    return summary, unique_defects


def copy_tree(dest):
    (dest / SPEC_DIR).mkdir(parents=True)
    if not local_file(ROOT, ROOT / PLAN):
        raise ValueError(f"{PLAN}: missing plan")
    shutil.copy2(ROOT / PLAN, dest / PLAN)
    for rel in (
        "Cargo.toml",
        "scripts/landing_gate.py",
        "registries/invariants.toml",
        "registries/unsafe-crates.toml",
        "registries/unsafe_ledger.toml",
    ):
        src = ROOT / rel
        if local_file(ROOT, src):
            out = dest / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, out)

    for path in (ROOT / SPEC_DIR).glob("*.md"):
        if not local_file(ROOT, path):
            continue
        shutil.copy2(path, dest / SPEC_DIR / path.name)
        for link in LINK.findall(path.read_text("utf-8")):
            target = link.partition("#")[0]
            if not target.startswith("../../"):
                continue
            source = path.parent / target
            if not local_file(ROOT, source):
                continue
            # Never concatenate an unchecked link into the output path.
            relative = source.resolve().relative_to(ROOT)
            output = dest / relative
            if not output.exists():
                output.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, output)

    # Copy actual crate manifests, contracts, and src/*.rs files (skipping target/ build trees).
    for manifest in sorted((ROOT / "crates").rglob("Cargo.toml")):
        rel = manifest.relative_to(ROOT)
        if any(part.startswith("target") for part in rel.parts) or not local_file(ROOT, manifest):
            continue
        pkg_dir = manifest.parent
        dest_pkg = dest / rel.parent
        dest_pkg.mkdir(parents=True, exist_ok=True)
        shutil.copy2(manifest, dest_pkg / "Cargo.toml")
        contract = pkg_dir / "CONTRACT.md"
        if local_file(ROOT, contract):
            shutil.copy2(contract, dest_pkg / "CONTRACT.md")
        build_rs = pkg_dir / "build.rs"
        if local_file(ROOT, build_rs):
            shutil.copy2(build_rs, dest_pkg / "build.rs")
        src_dir = pkg_dir / "src"
        if src_dir.is_dir():
            for rs in src_dir.rglob("*.rs"):
                if local_file(ROOT, rs):
                    rel_rs = rs.relative_to(ROOT)
                    out_rs = dest / rel_rs
                    out_rs.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(rs, out_rs)


def mutate(root, relative, old, new):
    path = Path(root) / relative
    text = path.read_text("utf-8")
    if text.count(old) != 1:
        raise AssertionError(f"mutation anchor {old!r} occurs {text.count(old)} times in {relative}")
    path.write_text(text.replace(old, new), "utf-8")


class SpecTemplate(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="gov04-", dir=os.getenv("BIG_SCRATCH") or None)
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve() / "tree"
        copy_tree(self.tmp)

    def judge(self, mutation, *edit, root=None, **kwargs):
        if edit:
            mutate(self.tmp, *edit)
        start = time.monotonic()
        root = root or self.tmp
        summary, defects = check_tree(root, **kwargs)
        digest = sha256()
        for path in [root / PLAN, *sorted((root / SPEC_DIR).glob("*.md"))]:
            if local_file(root, path):
                digest.update(str(path.relative_to(root)).encode() + b"\0")
                digest.update(sha256(path.read_bytes()).digest())
        print(json.dumps(dict(documents=digest.hexdigest(), mutation=mutation,
                              observed=defects, duration_ms=round(1000 * (time.monotonic() - start)),
                              **summary)))
        return defects

    def test_current_tree(self):
        self.assertEqual(self.judge("none", root=ROOT), [])

    def test_user_walker_is_separate_from_kernel_frame(self):
        walker = "crates/sys/fos-frame-unwind"
        summary, defects = check_tree(self.tmp)
        self.assertEqual(defects, [])
        self.assertGreaterEqual(summary["counted_by_layer"]["sys"], 1)

        def append(path, text):
            with (self.tmp / path).open("a", encoding="utf-8") as stream:
                stream.write("\n" + text + "\n")

        # Include renamed dependencies hidden behind target and test tables.
        dep = 'walker = { package = "fos-frame-unwind", path = "../../sys/fos-frame-unwind" }'
        append("crates/frame/fos-frame-api/Cargo.toml", '[target.\'cfg(unix)\'.dependencies]\n' + dep)
        append("crates/nucleus/fos-nucleus-sched/Cargo.toml", '[target.\'cfg(unix)\'.dev-dependencies]\n' + dep)
        append(f"{walker}/Cargo.toml", '[build-dependencies]\nhidden = "1"')
        append(f"{walker}/src/lib.rs", "fn planted() { unsafe {} }")
        defects = self.judge("kernel links user runtime, walker acquires dependency and unsafe site")
        self.assertIn("crates/frame/fos-frame-api: disallowed dependency edge "
                      "fos-frame-api (frame) -> fos-frame-unwind (sys)", defects)
        self.assertIn("crates/nucleus/fos-nucleus-sched: kernel tests cannot depend on fos-frame-unwind", defects)
        self.assertIn(f"{walker}: user walker must depend only on core", defects)
        self.assertTrue(any(d.startswith(f"{walker}: unledgered unsafe boundary") for d in defects))

        # A package cannot opt out of the kernel layer by changing its path,
        # nor become part of the kernel by keeping the walker under Frame.
        mutate(self.tmp, f"{walker}/Cargo.toml", '"fos-frame-unwind"', '"fos-frame-usurper"')
        mutate(self.tmp, "crates/frame/fos-frame-api/Cargo.toml",
               'name = "fos-frame-api"', 'name = "fos-frame-unwind"')
        defects = self.judge("misplaced sys packages")
        self.assertIn(f"{walker}: invalid sys placement for 'fos-frame-usurper'", defects)
        self.assertIn("crates/frame/fos-frame-api: invalid sys placement for 'fos-frame-unwind'", defects)

    def test_service_crate_without_contract_is_detected(self):
        crate = self.tmp / "crates/services/wardend"
        crate.mkdir(parents=True)
        (crate / "Cargo.toml").write_text("[package]\nname = \"wardend\"\n", "utf-8")
        self.assertIn("crates/services/wardend: missing CONTRACT.md", self.judge("contractless service"))
        defects = self.judge("drop restart from CONTRACT template", f"{SPEC_DIR}/README.md",
                             "persistent state and restart behavior", "persistent state")
        self.assertIn("README.md: CONTRACT.md template omits 'restart'", defects)

    def test_removed_invariant_owner_is_detected_in_the_registry(self):
        old = "| Obligation table; linear handle types | Oracle: obligation-linearity | NUC.02 | G0 |"
        defects = self.judge("blank owner of FOS-INV-06", PLAN, old, old.replace("NUC.02", ""))
        self.assertIn("Appendix C FOS-INV-06: no owner task", defects)

    def test_registry_rejects_missing_boundaries_and_lost_or_truncated_rows(self):
        text = (self.tmp / PLAN).read_text("utf-8")
        for letter in "CD":
            bad = text.replace(f"## Appendix {letter} —", "## Missing —", 1)
            self.assertFalse(registry(bad)[0])
            self.assertIn("Appendix C: expected exactly one Appendix C followed by Appendix D",
                          registry(bad)[1])
        row = next(line for line in text.splitlines() if line.startswith("| FOS-INV-06 |"))
        self.assertIn("Appendix C FOS-INV-06: missing row", registry(text.replace(row, ""))[1])
        self.assertIn("Appendix C FOS-INV-06: expected 7 complete cells, found 0",
                      registry(text.replace(row, "| FOS-INV-06"))[1])

    def test_removed_invariant_citation_is_detected_in_its_owner(self):
        defects = self.judge("drop FOS-INV-09 from seam", f"{SPEC_DIR}/seam.md",
                             "FOS-INV-09 requires", "Repeated runs require")
        self.assertIn("seam.md: Invariants omits FOS-INV-09 (owner LAB.02, G0)", defects)

    def test_broken_link_is_detected(self):
        defects = self.judge("break seam link", f"{SPEC_DIR}/README.md",
                             "](seam.md)", "](seam-missing.md)")
        self.assertIn("broken link docs/spec/README.md -> seam-missing.md", defects)
        self.assertIn("README.md: seam.md is not indexed", defects)

    def test_existing_file_outside_checkout_cannot_satisfy_a_link(self):
        outside = self.tmp.parent / "outside.md"
        outside.write_text("# External file\n", "utf-8")
        index = self.tmp / SPEC_DIR / "README.md"
        for target in ("../../../outside.md", str(outside), f"file://{outside}", "data:text/plain,evil"):
            self.assertEqual(check_links(self.tmp, index, f"[outside]({target})"),
                             [f"broken link docs/spec/README.md -> {target}"])
        self.assertEqual(check_links(self.tmp, index, "[ok](https://example.org/spec)"), [])

    def test_missing_anchor_is_detected(self):
        defects = self.judge("break plan anchor", f"{SPEC_DIR}/registries.md",
                             "#326-registries-and-registry-check", "#326-registries")
        self.assertTrue(any(d.startswith("missing anchor docs/spec/registries.md") for d in defects))

    def test_each_template_section_is_individually_required(self):
        for title in SECTIONS:
            with self.subTest(section=title):
                tmp = self.tmp.parent / title
                copy_tree(tmp)
                mutate(tmp, f"{SPEC_DIR}/nerve.md", f"## {title}\n", f"## Notes on {title}\n")
                _, defects = check_tree(tmp)
                self.assertIn(f"nerve.md: section {title!r} appears 0 times", defects)

    def test_examples_and_longer_identifiers_cannot_supply_obligations(self):
        for marker in ("`" * 4, "~~~~"):
            example = f"## Before\n{marker}md\n{marker[:3]}\n## Failures\n{marker}\n## After"
            self.assertEqual([name for name, _ in sections(example)], ["Before", "After"])
        self.assertEqual(cited("FOS-INV-060 FOS-INV-01b notFOS-INV-02"), set())
        self.assertEqual(cited("FOS-INV-03, -040 and -051"), {"FOS-INV-03"})
        defects = self.judge("malformed invariant reference", f"{SPEC_DIR}/seam.md",
                             "FOS-INV-09 requires", "FOS-INV-090 requires")
        self.assertIn("seam.md: Invariants omits FOS-INV-09 (owner LAB.02, G0)", defects)

    def test_reordered_sections_are_detected(self):
        path = self.tmp / SPEC_DIR / "nerve.md"
        text = path.read_text("utf-8")
        a, b = text.index("## Failures\n"), text.index("## Nerve interface\n")
        c = text.index("## Lab scenarios\n")
        path.write_text(text[:a] + text[b:c] + text[a:b] + text[c:], "utf-8")
        defects = self.judge("swap Failures and Nerve interface")
        self.assertTrue(any(d.startswith("nerve.md: template sections out of order") for d in defects))

    def test_unindexed_specification_and_unknown_invariant_are_detected(self):
        (self.tmp / SPEC_DIR / "extra.md").write_text("# Extra\n", "utf-8")
        mutate(self.tmp, f"{SPEC_DIR}/nerve.md", "FOS-INV-21 requires", "FOS-INV-99 requires")
        defects = self.judge("unindexed spec and unknown invariant")
        self.assertIn("README.md: extra.md is not indexed", defects)
        self.assertIn("nerve.md: cites unknown FOS-INV-99", defects)

    def test_scope_must_link_work_item_decision_and_gate(self):
        defects = self.judge("defer seam", f"{SPEC_DIR}/seam.md", "G0 begins", "G1 begins")
        self.assertIn("seam.md: Scope omits required gate G0", defects)
        defects = self.judge("drop seam gate", f"{SPEC_DIR}/seam.md", "G1 begins", "The lab begins")
        self.assertIn("seam.md: Scope names no first gate", defects)

    def test_shorthand_citations_expand(self):
        self.assertEqual(cited("FOS-INV-02 through FOS-INV-04 and FOS-INV-08 and -25"),
                         {"FOS-INV-02", "FOS-INV-03", "FOS-INV-04", "FOS-INV-08", "FOS-INV-25"})
        self.assertEqual(cited("FOS-INV-03, -04, -05 and -07"),
                         {"FOS-INV-03", "FOS-INV-04", "FOS-INV-05", "FOS-INV-07"})

    def test_non_service_missing_empty_duplicate_and_symlink_contracts_are_rejected(self):
        # Missing Frame contract (used to escape service-only scan!).
        frame_contract = self.tmp / "crates/frame/fos-frame-api/CONTRACT.md"
        frame_contract.unlink()
        defects = self.judge("drop Frame contract")
        self.assertIn("crates/frame/fos-frame-api: missing CONTRACT.md", defects)

        # Symlink-escaped contract outside checkout.
        outside = self.tmp.parent / "escaped-contract.md"
        outside.write_text("# Escaped\n", "utf-8")
        frame_contract.symlink_to(outside)
        defects = self.judge("symlink-escaped Frame contract")
        self.assertIn("crates/frame/fos-frame-api: symlink-escaped CONTRACT.md", defects)
        frame_contract.unlink()

        # Blank contract.
        frame_contract.write_text("   \n\t\n", "utf-8")
        defects = self.judge("blank Frame contract")
        self.assertIn("crates/frame/fos-frame-api: empty CONTRACT.md", defects)

        # Duplicate field key in Nucleus contract.
        nuc_path = self.tmp / "crates/nucleus/fos-nucleus-object/CONTRACT.md"
        nuc_path.write_text(nuc_path.read_text("utf-8") + "- **Layer:** nucleus\n", "utf-8")
        defects = self.judge("duplicate field in Nucleus contract")
        self.assertIn("crates/nucleus/fos-nucleus-object: CONTRACT.md duplicates field 'layer'", defects)

    def test_copied_sibling_wrong_layer_and_principal_contradictions_are_rejected(self):
        # Copied sibling identity (copy fos-frame-mm CONTRACT.md into fos-frame-pci).
        mm_text = (self.tmp / "crates/frame/fos-frame-mm/CONTRACT.md").read_text("utf-8")
        (self.tmp / "crates/frame/fos-frame-pci/CONTRACT.md").write_text(mm_text, "utf-8")
        defects = self.judge("copied sibling identity")
        self.assertTrue(any("declares package 'fos-frame-mm', expected 'fos-frame-pci'" in d for d in defects))
        self.assertTrue(any("duplicate contract identity 'fos-frame-mm'" in d for d in defects))

        # Wrong layer + invented service principal on a safe library.
        mutate(self.tmp, "crates/lab/fos-seam/CONTRACT.md", "- **Layer:** lab", "- **Layer:** services")
        mutate(self.tmp, "crates/nucleus/fos-nucleus-vm/CONTRACT.md",
               "- **Principal:** Caller-owned kernel library",
               "- **Principal:** Service principal: fake-vm")
        defects = self.judge("wrong layer and invented library principal")
        self.assertIn("crates/lab/fos-seam: CONTRACT.md declares layer 'services', expected 'lab'", defects)
        self.assertIn(
            "crates/nucleus/fos-nucleus-vm: non-service library/tool must not invent a service principal",
            defects,
        )

    def test_mismatched_effects_grants_target_deps_invariants_and_unsafe_are_rejected(self):
        # Hidden target-only dependency omitted from Consumed Interfaces.
        pci_toml = self.tmp / "crates/frame/fos-frame-pci/Cargo.toml"
        pci_toml.write_text(
            pci_toml.read_text("utf-8")
            + '\n[target.\'cfg(target_arch = "x86_64")\'.dependencies]\nfos-frame-mm = { path = "../fos-frame-mm" }\n',
            "utf-8",
        )
        # Mismatched service effect & grant.
        mutate(self.tmp, "crates/services/depotd/CONTRACT.md",
               "- **Manifest Grants:** `storage_volume(depot_root, rw)`, `sharing_domain(caller_scope, ro_rw)`, `pin_custodian(reopen_pins, fenced)`",
               "- **Manifest Grants:** `phantom_grant(all, rw)`")
        mutate(self.tmp, "crates/services/depotd/CONTRACT.md",
               "- **Effects:** R0 (`read_sealed`, digest checks), R1 (`put`, `seal`, `publish_root`, `cancel_publish`, `sweep` within caller/collector budget), R2 (`reopen_pins` restart recovery fence).",
               "- **Effects:** R0 (read-only only).")
        # Stale/unknown invariant on standalone tool.
        mutate(self.tmp, "crates/tools/fos-sh/CONTRACT.md", "`FOS-INV-01`", "`FOS-INV-99`")
        # Unledgered unsafe boundary in non-admitted safe crate (including after '\'' char literal).
        sh_lib = self.tmp / "crates/tools/fos-sh/src/lib.rs"
        sh_lib.write_text(
            sh_lib.read_text("utf-8") + "\nfn stealth() -> char { let _ = '\\''; unsafe {} '\\'' }\n",
            "utf-8",
        )
        # Symlinked subdirectory inside src/ must fail closed rather than being skipped by rglob.
        outside_src = self.tmp.parent / "outside-src"
        outside_src.mkdir()
        (outside_src / "hidden.rs").write_text("pub fn evil() { unsafe {} }\n", "utf-8")
        (self.tmp / "crates/tools/fos-utils/src/linked").symlink_to(outside_src)

        defects = self.judge("hidden target dep, mismatched service grant/effect, stale inv, unledgered unsafe")
        self.assertIn("crates/frame/fos-frame-pci: CONTRACT.md omits hidden target-only dependency 'fos-frame-mm'", defects)
        self.assertIn("crates/services/depotd: manifest grant 'phantom_grant' missing reason in Grants", defects)
        self.assertIn("crates/services/depotd: stateful service CONTRACT.md Effects mismatches service write role", defects)
        self.assertIn("crates/tools/fos-sh: CONTRACT.md cites stale or unknown FOS-INV-99", defects)
        self.assertTrue(any("crates/tools/fos-sh: unledgered unsafe boundary" in d for d in defects))
        self.assertIn("crates/tools/fos-utils/src/linked: symlink-escaped source directory", defects)
        self.assertEqual(strip_rust_comments_and_strings("let c = '\\''; let s = \"unsafe\"; unsafe {}").count("unsafe"), 1)

    def test_virtual_manifest_testdata_unexpected_standalone_and_workspace_only_scan(self):
        # Virtual manifest under crates/ with zero packages of its own is distinguished (not missing CONTRACT.md).
        virt = self.tmp / "crates/lab/virtual-group"
        virt.mkdir(parents=True)
        (virt / "Cargo.toml").write_text('[workspace]\nmembers = ["../fos-seam"]\n', "utf-8")
        # Verified test-data manifest inside tests/fixtures/ is excluded cleanly.
        td = self.tmp / "crates/lab/fos-seam/tests/fixtures/sample-crate"
        td.mkdir(parents=True)
        (td / "Cargo.toml").write_text('[package]\nname = "sample-fixture"\n', "utf-8")
        # Unexpected standalone crate under crates/tools/ is explicitly caught.
        rogue = self.tmp / "crates/tools/rogue-standalone"
        rogue.mkdir(parents=True)
        (rogue / "Cargo.toml").write_text('[workspace]\n[package]\nname = "rogue-standalone"\n', "utf-8")

        summary, defects = check_tree(self.tmp)
        self.assertIn("crates/lab/virtual-group/Cargo.toml", summary["virtual_manifests"])
        self.assertIn("crates/lab/fos-seam/tests/fixtures/sample-crate", summary["excluded_testdata"])
        self.assertNotIn("crates/lab/virtual-group: missing CONTRACT.md", defects)
        self.assertIn("crates/tools/rogue-standalone: unexpected standalone crate 'rogue-standalone'", defects)
        self.assertIn("crates/tools/rogue-standalone: missing CONTRACT.md", defects)

        # Workspace-only compiled scan on real ROOT must report denominator mismatch (5 != 32).
        ws_summary, ws_defects = check_tree(ROOT, reconcile_compiled=True, workspace_only=True)
        self.assertEqual(ws_summary["compiled_packages"], 5)
        self.assertGreater(ws_summary["source_packages"], 5)
        self.assertTrue(ws_summary["outside_compiled_subset"])
        self.assertTrue(any("compiled denominator mismatch" in d for d in ws_defects))

    def cli(self, root, expected, extra_args=()):
        run = subprocess.run([sys.executable, "-IB", __file__, "--check", str(root), *extra_args],
                             capture_output=True, text=True, check=False, timeout=120)
        self.assertEqual(run.returncode, expected, run.stderr)
        self.assertEqual(run.stderr, "")
        try:
            report = json.loads(run.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"specification checker emitted invalid JSON at character {exc.pos}")
        self.assertIsInstance(report, dict)
        self.assertIsInstance(report.get("defects"), list)
        self.assertEqual(bool(report["defects"]), expected == 1)
        return report["defects"]

    def test_command_line_rejects_missing_inputs(self):
        self.assertEqual(self.cli(self.tmp / "absent", 1), [f"{PLAN}: missing plan"])
        (self.tmp / SPEC_DIR / "seam.md").write_bytes(b"\xff")
        self.assertEqual(self.cli(self.tmp, 1), ["unreadable or invalid UTF-8 input"])

    def test_command_line_judges_a_defective_copy(self):
        self.assertEqual(self.cli(self.tmp, 0), [])
        mutate(self.tmp, f"{SPEC_DIR}/README.md", "](nerve.md)", "](nerve-gone.md)")
        self.assertIn("README.md: nerve.md is not indexed", self.cli(self.tmp, 1))
        old = "| Obligation table; linear handle types | Oracle: obligation-linearity | NUC.02 | G0 |"
        fresh = self.tmp.parent / "missing-owner"
        copy_tree(fresh)
        mutate(fresh, PLAN, old, old.replace("NUC.02", ""))
        self.assertEqual(self.cli(fresh, 1), ["Appendix C FOS-INV-06: no owner task"])
        incomplete = self.tmp.parent / "missing-failures"
        copy_tree(incomplete)
        mutate(incomplete, f"{SPEC_DIR}/nerve.md", "## Failures\n", "## Notes on Failures\n")
        self.assertIn("nerve.md: section 'Failures' appears 0 times", self.cli(incomplete, 1))

    def test_parser_and_denominator_fail_closed_hardening(self):
        from unittest import mock

        # 1. anchors() ignores headings inside tilde, indented, and 4-backtick fences.
        doc = (
            "# Real Top\n"
            "~~~~md\n# Fake Tilde\n~~~~\n"
            "````md\n```\n## Fake Nested\n````\n"
            "   ```txt\n### Fake Indented\n   ```\n"
            "## Real Bottom\n"
        )
        self.assertEqual(anchors(doc), {"real-top", "real-bottom"})

        # 2. parse_contract_metadata ignores fenced examples and flags duplicate Contract metadata sections.
        fenced_md = (
            "## Contract metadata\n"
            "- **Package:** real-pkg\n"
            "```md\n- **Package:** fake-pkg\n```\n"
        )
        self.assertEqual(parse_contract_metadata(fenced_md), ({"package": "real-pkg"}, []))
        dup_sec_md = (
            "## Contract metadata\n- **Package:** first\n"
            "## Contract metadata\n- **Layer:** lab\n"
        )
        _, dups = parse_contract_metadata(dup_sec_md)
        self.assertIn("<section:contract metadata>", dups)

        # 3. strip_rust_comments_and_strings preserves line numbers across escaped newlines and handles c"/cr#".
        rs = (
            'const S: &str = "line1 \\\nline2";\n'
            'const C: &core::ffi::CStr = c"unsafe \\"";\n'
            'const CR: &core::ffi::CStr = cr#"unsafe"#;\n'
            'fn bad() { unsafe {} }\n'
        )
        cleaned = strip_rust_comments_and_strings(rs)
        lines = cleaned.splitlines()
        self.assertEqual(len(lines), 5)
        self.assertIn("unsafe", lines[4])
        self.assertNotIn("unsafe", "\n".join(lines[:4]))

        # 4. Manifest Grants rejects reversed parens (`depth < 0`) and empty trailing/double commas.
        for idx, bad_grants in enumerate((
            "`storage_volume)(depot_root, rw)`",
            "`storage_volume(depot_root, rw)`, , `pin_custodian(reopen_pins, fenced)`",
            "`storage_volume(depot_root, rw)`,",
        )):
            with self.subTest(bad_grants=bad_grants):
                fresh = self.tmp.parent / f"bad-mg-{idx}"
                copy_tree(fresh)
                mutate(
                    fresh,
                    "crates/services/depotd/CONTRACT.md",
                    "- **Manifest Grants:** `storage_volume(depot_root, rw)`, `sharing_domain(caller_scope, ro_rw)`, `pin_custodian(reopen_pins, fenced)`",
                    f"- **Manifest Grants:** {bad_grants}",
                )
                _, defects = check_tree(fresh)
                self.assertIn("crates/services/depotd: service CONTRACT.md has malformed 'Manifest Grants'", defects)

        # 5. Missing or unparseable scripts/landing_gate.py fails closed instead of shrinking expected_dirs.
        no_gate = self.tmp.parent / "missing-landing-gate"
        copy_tree(no_gate)
        (no_gate / "scripts/landing_gate.py").unlink()
        _, defects = check_tree(no_gate)
        self.assertIn("scripts/landing_gate.py: missing or unreadable standalone root inventory", defects)

        # 6. reconcile_compiled_packages fails closed on TimeoutExpired, non-strict JSON (NaN/dup/deep),
        #    missing packages key, malformed dependencies (None/int), and symlinked manifest_path.
        pkgs, _, _, _, _ = discover_packages(self.tmp)
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd=["cargo"], timeout=60)):
            _, comp_defects = reconcile_compiled_packages(self.tmp, pkgs, workspace_only=True)
        self.assertIn("Cargo.toml: cargo metadata timed out or unavailable", comp_defects)

        for bad_stdout in (
            "{not-json",
            '{"packages": [], "packages": []}',
            '{"packages": [NaN]}',
            "{}",
            "{" * 5000,
        ):
            bad_json_proc = subprocess.CompletedProcess(["cargo"], 0, bad_stdout, "")
            with mock.patch.object(subprocess, "run", return_value=bad_json_proc):
                _, comp_defects = reconcile_compiled_packages(self.tmp, pkgs, workspace_only=True)
            self.assertIn("Cargo.toml: cargo metadata produced invalid JSON", comp_defects, bad_stdout[:24])

        null_deps_proc = subprocess.CompletedProcess(
            ["cargo"], 0,
            json.dumps({"packages": [{"name": "fos-seam", "manifest_path": str(self.tmp / "crates/lab/fos-seam/Cargo.toml"), "dependencies": None}]}),
            "",
        )
        with mock.patch.object(subprocess, "run", return_value=null_deps_proc):
            _, comp_defects = reconcile_compiled_packages(self.tmp, pkgs, workspace_only=True)
        self.assertIn("Cargo.toml: malformed dependencies list for fos-seam", comp_defects)

        # 7. Malformed unsafe registries fail closed cleanly instead of crashing with TypeError.
        bad_reg = self.tmp.parent / "bad-unsafe-reg"
        copy_tree(bad_reg)
        (bad_reg / "registries/unsafe-crates.toml").write_text('crates = [123]\n', "utf-8")
        (bad_reg / "registries/unsafe_ledger.toml").write_text('sites = "bad"\n', "utf-8")
        _, _, reg_defects = load_unsafe_registries(bad_reg)
        self.assertIn("registries/unsafe-crates.toml: malformed unsafe allowlist", reg_defects)
        self.assertIn("registries/unsafe_ledger.toml: malformed unsafe ledger", reg_defects)

        # 8. Malformed non-list workspace members fail closed cleanly.
        bad_ws = self.tmp.parent / "bad-ws-members"
        copy_tree(bad_ws)
        (bad_ws / "Cargo.toml").write_text('[workspace]\nmembers = "crates/lab/fos-seam"\n', "utf-8")
        _, _, _, _, ws_defects = discover_packages(bad_ws)
        self.assertIn("Cargo.toml: malformed workspace members", ws_defects)

        # 9. Unsafe code hidden in build.rs or custom [lib].path outside src/ is caught in non-admitted crates.
        sneaky = self.tmp.parent / "sneaky-build-rs"
        copy_tree(sneaky)
        (sneaky / "crates/tools/fos-sh/build.rs").write_text("fn main() { unsafe {} }\n", "utf-8")
        alt_dir = sneaky / "crates/tools/fos-utils/alt"
        alt_dir.mkdir()
        (alt_dir / "lib.rs").write_text("pub fn bad() { unsafe {} }\n", "utf-8")
        utils_toml = sneaky / "crates/tools/fos-utils/Cargo.toml"
        utils_toml.write_text(utils_toml.read_text("utf-8") + '\n[lib]\npath = "alt/lib.rs"\n', "utf-8")
        _, sneaky_defects = check_tree(sneaky)
        self.assertTrue(
            any("crates/tools/fos-sh: unledgered unsafe boundary in non-admitted crate (crates/tools/fos-sh/build.rs:1)" in d for d in sneaky_defects),
            sneaky_defects,
        )
        self.assertTrue(
            any("crates/tools/fos-utils: unledgered unsafe boundary in non-admitted crate (crates/tools/fos-utils/alt/lib.rs:1)" in d for d in sneaky_defects),
            sneaky_defects,
        )


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check"] and len(sys.argv) >= 3:
        reconcile = "--reconcile-compiled" in sys.argv[3:]
        ws_only = "--workspace-only" in sys.argv[3:]
        try:
            found_summary, found = check_tree(
                sys.argv[2], reconcile_compiled=reconcile, workspace_only=ws_only
            )
        except (OSError, UnicodeError):
            found_summary, found = dict(evidence="Static"), ["unreadable or invalid UTF-8 input"]
        print(json.dumps(dict(found_summary, defects=found), indent=1, allow_nan=False))
        sys.exit(1 if found else 0)
    unittest.main()
