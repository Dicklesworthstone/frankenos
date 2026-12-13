"""Check the GOV.04 G0 specification template, index, links and invariant owners.

This judges documents only. It admits no implementation and runs no lab scenario.

    python3 -B scripts/test_spec_template.py -v          # controls against this tree
    python3 -B scripts/test_spec_template.py --check DIR # exit 1 on a defect

The tests use private temporary fixtures. The landing runner binds each
named case to the selected tree and records its terminal outcome.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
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
TASK = re.compile(r"\b[A-Z]{3}\.\d{2}\b")
GATE = re.compile(r"\bG[0-5]\b")
DECISION = re.compile(r"\bDEC-\d{2,}\b")
INV = re.compile(r"\bFOS-INV-([0-9]{2})\b((?:(?:,\s*|,?\s+and\s+)-[0-9]{2}\b)*)"
                 r"(?:\s+through\s+FOS-INV-([0-9]{2})\b)?")
LINK = re.compile(r"\]\(([^)\s]+)\)")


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
    seen, out, fenced = {}, set(), False
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and re.match(r"#{1,6} ", line):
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
    """Only regular files inside this checkout can supply evidence or fixtures."""
    try:
        resolved = path.resolve()
        return resolved.is_relative_to(root) and resolved.is_file()
    except (OSError, RuntimeError):
        return False


def check_links(root, path, text):
    defects = []
    for target in LINK.findall(text):
        if re.match(r"[a-z]+:", target):
            continue
        file_part, _, anchor = target.partition("#")
        dest = path.parent / file_part if file_part else path
        name = f"{path.relative_to(root)} -> {target}"
        if Path(file_part).is_absolute() or not local_file(root, dest):
            defects.append(f"broken link {name}")
        elif anchor and dest.suffix == ".md" and anchor not in anchors(dest.read_text("utf-8")):
            defects.append(f"missing anchor {name}")
    return defects


def check_tree(root):
    """Judge one checkout. Return (summary, defects); an empty defect list is a pass."""
    root = Path(root).resolve()
    spec_dir, defects = root / SPEC_DIR, []
    plan = root / PLAN
    if not local_file(root, plan):
        return {}, [f"{PLAN}: missing plan"]
    plan_text = plan.read_text("utf-8")
    rows, row_defects = registry(plan_text)
    defects += row_defects

    index = spec_dir / "README.md"
    if not local_file(root, index):
        return {}, [f"{SPEC_DIR}/README.md: missing index"]
    index_text = index.read_text("utf-8")
    defects += check_links(root, index, index_text)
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
        defects += check_links(root, path, text)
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

    service_crates = sorted(p.parent.name for p in (root / "crates/services").glob("*/Cargo.toml"))
    for crate in service_crates:
        if not local_file(root, root / "crates/services" / crate / "CONTRACT.md"):
            defects.append(f"crates/services/{crate}: missing CONTRACT.md")
    summary = dict(specifications=len(on_disk), required=len(REQUIRED), invariants=len(rows),
                   service_crates=len(service_crates), defects=len(set(defects)))
    return summary, sorted(set(defects))


def copy_tree(dest):
    (dest / SPEC_DIR).mkdir(parents=True)
    if not local_file(ROOT, ROOT / PLAN):
        raise ValueError(f"{PLAN}: missing plan")
    shutil.copy2(ROOT / PLAN, dest / PLAN)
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


def mutate(root, relative, old, new):
    path = Path(root) / relative
    text = path.read_text("utf-8")
    if text.count(old) != 1:
        raise AssertionError(f"mutation anchor {old!r} occurs {text.count(old)} times in {relative}")
    path.write_text(text.replace(old, new), "utf-8")


class SpecTemplate(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="gov04-")
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve() / "tree"
        copy_tree(self.tmp)

    def judge(self, mutation, *edit, root=None):
        if edit:
            mutate(self.tmp, *edit)
        start = time.monotonic()
        root = root or self.tmp
        summary, defects = check_tree(root)
        digest = sha256()
        for path in [root / PLAN, *sorted((root / SPEC_DIR).glob("*.md"))]:
            if local_file(root, path):
                digest.update(str(path.relative_to(root)).encode() + b"\0")
                digest.update(sha256(path.read_bytes()).digest())
        print(json.dumps(dict(evidence="Static", documents=digest.hexdigest(), mutation=mutation,
                              observed=defects, duration_ms=round(1000 * (time.monotonic() - start)),
                              **summary)))
        return defects

    def test_current_tree(self):
        self.assertEqual(self.judge("none", root=ROOT), [])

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
        for target in ("../../../outside.md", str(outside)):
            self.assertEqual(check_links(self.tmp, index, f"[outside]({target})"),
                             [f"broken link docs/spec/README.md -> {target}"])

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

    def cli(self, root, expected):
        run = subprocess.run([sys.executable, "-IB", __file__, "--check", str(root)],
                             capture_output=True, text=True, check=False, timeout=60)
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


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check"] and len(sys.argv) == 3:
        try:
            found_summary, found = check_tree(sys.argv[2])
        except (OSError, UnicodeError):
            found_summary, found = {}, ["unreadable or invalid UTF-8 input"]
        print(json.dumps(dict(found_summary, defects=found), indent=1))
        sys.exit(1 if found else 0)
    unittest.main()
