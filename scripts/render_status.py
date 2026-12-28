"""REL.02 status document renderer, claims/README validator, preflight checker, and release-notes differ.

  render_status.py --render --gate-report REPORT   write IMPLEMENTATION_STATUS.md and README.md's Status section
  render_status.py --check --gate-report REPORT    compare both with what the report says

Implements plan §31.7 and §29.10 honesty rules (C5):
  - Judges a committed gate report again, offline, with the gate of the commit that it names. The page names that
    commit. It is part of the history of the checkout, and usually older than it, because the page is committed after
    the run. Every input of the page comes from that commit.
  - Takes the verdict and the commit of each claim from the report. `registries/claims.toml` says what is claimed,
    which lane has to show it and what that lane does not show. A claim whose lane did not pass is withdrawn.
  - Rejects embedding promotions (e.g. Hosted as Native), unledgered measurements in `README.md`, and malformed
    `[TARGET]` rows.
  - Lists every lane that failed or did not run.
  - Checks `docs/NEGATIVE_EVIDENCE.md` do-not-retry predicates for campaign preflight (§30.5).
  - Generates Markdown release notes from the difference between two registry states.

Exit codes:
  0  validated / rendered cleanly
  1  validation failure, preflight refusal, or a lane that failed in the judged run
  2  unavailable / missing required input file or incomplete committed run
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import uuid


VALID_STATES = ("designed", "in the lab", "hosted", "native", "gated")
# What the page shows for a claim whose lane did not pass. The registry cannot say it.
WITHDRAWN = "withdrawn"
VALID_EMBEDDINGS = ("Static", "Simulated", "Hosted", "Hosted+Simulated", "Native", "Contract", "Formal")
VALID_RUNGS = ("V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7")
VALID_STATUSES = ("passed", "failed", "did not run")
VALID_GATES = ("G0", "G1", "G2", "G3", "G4", "G5")
ROOT = Path(__file__).resolve().parents[1]
BOOT_LANES = {"FRM.02 QEMU x86_64": "x86_64", "FRM.03 QEMU aarch64": "aarch64"}
# The page is made of these files of the judged commit, never of the checkout around it.
INPUTS = (
    "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md",
    "constellation.lock",
    "registries/claims.toml",
    "registries/invariants.toml",
    "registries/proof_manifest.toml",
)
# All that the registry may say about a claim. Its verdict and its commit are not for it to say.
CLAIM_FIELDS = {"id", "kind", "capability", "state", "embedding", "rung", "gate_lane", "ledger_row", "limits"}

DNR_RE = re.compile(r"^<!--\s*DO-NOT-RETRY:\s*([A-Z0-9-]+)\s*\|\s*([^|]+?)\s*\|\s*([^>]+?)\s*-->$", re.M)
# Scan the entire README. Only registered thresholds outside Status can be targets.
MEASURED_PERF_RE = re.compile(
    r"\b\d+(?:\.\d+)?\s*(?:ms|us|µs|ns|ops/s|GB/s|MB/s|IOPS|x(?:\s+faster)?)\b",
    re.IGNORECASE,
)


class StatusError(Exception):
    def __init__(self, group: str, key: str, reason: str) -> None:
        super().__init__(f"group={group} key={key} reason={reason}")
        self.group = group
        self.key = key
        self.reason = reason


def load_toml(path: Path, group: str) -> dict:
    if not path.is_file():
        raise FileNotFoundError(f"{group}:{path.name}")
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise StatusError(group, path.name, "ParseError") from exc
    if type(data.get("schema")) is not int or data["schema"] != 1:
        raise StatusError(group, "schema", "UnsupportedSchema")
    return data


def load_gate_report(path: Path | None) -> dict:
    if path is None:
        raise FileNotFoundError("GateReport:required")
    if not path.is_file():
        raise FileNotFoundError(f"GateReport:{path.name}")

    def unique(pairs):
        if len(pairs) != len(dict(pairs)):
            raise StatusError("GateReport", "lanes", "DuplicateKey")
        return dict(pairs)

    def reject_constant(token):
        raise StatusError("GateReport", "lanes", f"NonFiniteConstant:{token}")

    try:
        raw = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=unique,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StatusError("GateReport", path.name, "ParseError") from exc
    if not isinstance(raw, dict):
        raise StatusError("GateReport", path.name, "InvalidGateReport")
    return raw


def verified_lanes(manifest: dict, output: str, code: int) -> dict:
    """Consume only the offline judge's own verdicts, never receipt log lines."""
    tree, commit = manifest["tree"], manifest["base"]
    header = f"tree={tree} mode=committed run={manifest.get('run')}"
    lines = output.splitlines()
    if len(lines) < 3 or lines[0] != header or manifest["mode"] != "committed" or not manifest.get("run"):
        raise StatusError("GateReport", "verifier", "VerificationFailed")

    # check.sh reconstructs these inventories from the committed export before
    # emitting any verdict. Aggregate build commands cannot support a claim.
    subjects: dict = {}
    for bucket_name in ("fixtures", "mir_fixtures", "subjects"):
        bucket = manifest.get(bucket_name)
        if not isinstance(bucket, dict):
            raise StatusError("GateReport", "lanes", "InvalidInventory")
        for key, value in bucket.items():
            if not isinstance(value, dict) or key in subjects:
                raise StatusError("GateReport", "lanes", "InvalidInventory")
            subjects[key] = value
    isolated = manifest.get("isolated")
    if not isinstance(isolated, dict):
        raise StatusError("GateReport", "lanes", "InvalidInventory")
    for package in isolated.values():
        if not isinstance(package, dict) or not isinstance(package.get("fixtures"), dict):
            raise StatusError("GateReport", "lanes", "InvalidInventory")
        for key, value in package["fixtures"].items():
            if not isinstance(value, dict) or key in subjects:
                raise StatusError("GateReport", "lanes", "InvalidInventory")
            subjects[key] = value
    commands = manifest.get("commands")
    if not isinstance(commands, dict):
        raise StatusError("GateReport", "lanes", "InvalidInventory")
    if ((set(subjects) & set(commands))
            or "fos-mir-gate-test" in subjects
            or "fos-mir-gate-test" in commands):
        raise StatusError("GateReport", "lanes", "InvalidInventory")
    due = set(subjects) | set(commands) | {"fos-mir-gate-test"}
    lanes = {}
    for line in lines[1:-1]:
        verdict, _, name = line.partition("  ")
        if verdict not in VALID_STATUSES:
            continue
        if name not in due or name in lanes:
            raise StatusError("GateReport", "lanes", "InvalidInventory")
        subject = subjects.get(name, {})
        raw_cases = subject.get("cases", [])
        if (not isinstance(raw_cases, list)
                or any(not isinstance(c, str) or not c.strip() for c in raw_cases)
                or len(set(raw_cases)) != len(raw_cases)):
            reason = "InvalidBootTarget" if name in BOOT_LANES else "InvalidInventory"
            raise StatusError("GateReport", name, reason)
        lanes[name] = dict(verdict=verdict, embedding=subject.get("embedding"),
                           commit=commit, tree=tree, cases=len(raw_cases))
    counts = Counter(row["verdict"] for row in lanes.values())
    trailer = "  ".join(f"{state}={counts[state]}" for state in VALID_STATUSES)
    expected = 1 if counts["failed"] else 2 if counts["did not run"] else 0
    if lanes.keys() != due or lines[-1] != trailer or code != expected:
        raise StatusError("GateReport", "verifier", "IncompleteVerdicts")
    boot_case_sets: dict[str, set[str]] = {}
    for name, arch in BOOT_LANES.items():
        row = manifest["subjects"].get(name, {})
        cases = row.get("cases")
        expected_inc = "FRM.02" if arch == "x86_64" else "FRM.03"
        expected_script = "scripts/test_frm02_e2e.py" if arch == "x86_64" else "scripts/test_frm03_e2e.py"
        if (row.get("kind") != f"qemu-{arch}" or row.get("checker") != "frame"
                or row.get("embedding") != "Native"
                or not isinstance(cases, list) or not cases
                or any(not isinstance(c, str) or not c.strip() for c in cases)
                or len(set(cases)) != len(cases)
                or ("increment" in row and row.get("increment") != expected_inc)
                or ("target" in row and row.get("target") != expected_script)):
            raise StatusError("GateReport", name, "InvalidBootTarget")
        boot_case_sets[arch] = set(cases)
        size = len(cases)
        markers = [line for line in lines if line.startswith(f"{name} native guests=")]
        wanted = [f"{name} native guests={size} passed={size}"] if lanes[name]["verdict"] == "passed" else []
        if markers != wanted:
            raise StatusError("GateReport", name, "InvalidBootCount")
    if not boot_case_sets["x86_64"].isdisjoint(boot_case_sets["aarch64"]):
        raise StatusError("GateReport", "FRM.02 QEMU x86_64", "InvalidBootTarget")
    return dict(commit=commit, tree=tree, lanes=lanes, gate_exit=code, run=manifest["run"])


def verify_current(path: Path, commit: str | None, root: Path, inputs: Path, *,
                   controlled_fixture: bool = False) -> dict:
    """Judge the report again, offline, with the gate of the commit it is about. Put that commit's INPUTS below `inputs`."""
    report = load_gate_report(path)
    if (set(report) != {"manifest", "receipts"} or not isinstance(report["manifest"], dict)
            or not isinstance(report["receipts"], list)):
        raise StatusError("GateReport", "manifest", "UnverifiedReport")
    manifest = report["manifest"]
    if manifest.get("mode") != "committed":
        raise StatusError("GateReport", "mode", "CommittedReportRequired")
    repo = root.resolve()
    if controlled_fixture == (repo == ROOT or repo.is_relative_to(ROOT)):
        raise StatusError("GateReport", "root", "ForeignRoot")
    base, files = manifest.get("base"), manifest.get("files")
    if not isinstance(base, str) or not re.fullmatch("[a-f0-9]{40}", base) or commit not in (None, base):
        raise StatusError("GateReport", "commit", "StaleCommit")
    if not isinstance(files, dict):
        raise StatusError("GateReport", "files", "InvalidInventory")
    renderer = hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest()
    if (files.get("scripts/render_status.py") or [None])[0] != renderer:
        raise StatusError("GateReport", "scripts/render_status.py", "ForeignInput")

    def committed(name: str, where: Path = repo, revision: str = base) -> bytes:
        return subprocess.check_output(["git", "show", f"{revision}:{name}"], cwd=where, timeout=15)

    try:
        known = subprocess.run(["git", "merge-base", "--is-ancestor", base, "HEAD"], cwd=repo, capture_output=True,
                               timeout=15)
        if known.returncode:
            raise StatusError("GateReport", "commit", "ForeignCommit")
        tree = subprocess.check_output(["git", "rev-parse", f"{base}^{{tree}}"], cwd=repo, text=True,
                                       timeout=15).strip()
        if manifest.get("tree") != tree:
            raise StatusError("GateReport", "tree", "StaleTree")
        if controlled_fixture:
            # The fixture is a repository of its own. Its verdict has to come from the same judge.
            for name in ("scripts/check.sh", "scripts/landing_gate.py"):
                if committed(name) != committed(name, ROOT, "HEAD"):
                    raise StatusError("GateReport", name, "ForeignVerifier")
        for name in INPUTS:
            if name not in files:
                raise FileNotFoundError(name)
            (inputs / name).parent.mkdir(parents=True, exist_ok=True)
            (inputs / name).write_bytes(committed(name))
        # The gate finds the run in the name of the file. A report that somebody kept may have another name.
        run_id = manifest.get("run")
        if not isinstance(run_id, str) or str(uuid.UUID(run_id)) != run_id:
            raise StatusError("GateReport", "verifier", "VerificationFailed")
        copy = inputs / f"{run_id}.json"
        copy.write_text(json.dumps(report), encoding="utf-8")
        # The committed wrapper, never one of a dirty checkout. Its export goes away with `inputs`.
        result = subprocess.run(["bash", "-s", "--", "--commit", base, "--verify", str(copy)],
                                input=committed("scripts/check.sh").decode("utf-8"), cwd=repo,
                                env={**os.environ, "BIG_SCRATCH": str(inputs)},
                                capture_output=True, text=True, timeout=600)
    except (subprocess.SubprocessError, UnicodeDecodeError, TypeError, AttributeError, ValueError) as exc:
        raise StatusError("GateReport", "verifier", "VerificationUnavailable") from exc
    checked = verified_lanes(manifest, result.stdout, result.returncode)
    checked["report_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    checked["renderer_sha256"] = renderer
    return checked


def claim_verdict(lanes: list[dict]) -> str:
    """One word for all the lanes of a claim. A lane without cases showed nothing."""
    states = [each["verdict"] if each["cases"] or each["verdict"] != "passed" else "did not run" for each in lanes]
    return next((state for state in ("failed", "did not run", "passed") if state in states), "did not run")


def validate_claims(claims_data: dict, gate: dict) -> tuple[list[dict], list[dict], list[str]]:
    """The claims as the report leaves them, the targets, and every lane that did not run.

    A claim gets its verdict and its commit from the lanes that it names. If they did not pass, it is withdrawn."""
    claims, lanes = claims_data.get("claims"), gate["lanes"]
    if not isinstance(claims, list) or not claims:
        raise StatusError("Claims", "claims", "EmptyClaims")
    for name in BOOT_LANES:
        if name not in lanes:
            raise StatusError("GateReport", name, "MissingGateResult")
        if lanes[name]["embedding"] != "Native":
            raise StatusError("GateReport", name, "EmbeddingMismatch")

    seen_ids: set[str] = set()
    validated_claims: list[dict] = []
    for idx, row in enumerate(claims, 1):
        if not isinstance(row, dict):
            raise StatusError("Claims", f"row-{idx}", "InvalidRow")
        cid = row.get("id")
        if not isinstance(cid, str) or not cid.strip():
            raise StatusError("Claims", f"row-{idx}", "MissingId")
        if cid in seen_ids:
            raise StatusError("Claims", cid, "DuplicateId")
        seen_ids.add(cid)
        if set(row) != CLAIM_FIELDS:
            raise StatusError("Claims", cid, "InvalidFields")
        kind, state, embedding, rung, lane = (row[name] for name in ("kind", "state", "embedding", "rung", "gate_lane"))
        if kind not in ("capability", "performance"):
            raise StatusError("Claims", cid, "InvalidKind")
        if state not in VALID_STATES:
            raise StatusError("Claims", cid, "InvalidState")
        if embedding not in VALID_EMBEDDINGS:
            raise StatusError("Claims", cid, "InvalidEmbedding")
        if rung not in VALID_RUNGS:
            raise StatusError("Claims", cid, "InvalidRung")
        for name, reason in (("gate_lane", "MissingGateLane"), ("capability", "MissingCapability"),
                             ("limits", "MissingLimits")):
            if not isinstance(row[name], str) or not row[name].strip():
                raise StatusError("Claims", cid, reason)
        if not isinstance(row["ledger_row"], str):
            raise StatusError("Claims", cid, "InvalidLedgerFields")
        if kind == "performance" and not row["ledger_row"].strip():
            raise StatusError("Claims", cid, "UnledgeredMeasurement")
        if (cid == "CLM-07" or lane in BOOT_LANES) and (
                lane != "FRM.02 QEMU x86_64" or embedding != "Native" or rung != "V6"
                or state not in ("designed", "native", "gated")):
            raise StatusError("Claims", cid, "InvalidBootTarget")

        # Both architectures have to boot.
        names = list(BOOT_LANES) if lane in BOOT_LANES else [lane]
        due = [lanes[name] for name in names if name in lanes]
        verdict = claim_verdict(due)
        if state != "designed":
            if not due:
                raise StatusError("Claims", cid, "MissingGateResult")
            if (any(each["embedding"] != embedding for each in due)
                    or state == "native" and embedding != "Native"
                    or state == "hosted" and embedding not in ("Hosted", "Hosted+Simulated")
                    or state == "in the lab" and embedding not in ("Static", "Simulated")):
                raise StatusError("Claims", cid, "EmbeddingMismatch")
            if verdict != "passed":
                state = WITHDRAWN
        validated_claims.append(dict(row, state=state, verdict=verdict, lanes=names,
                                     commit="" if verdict == "did not run" else gate["commit"]))

    # Validate [TARGET] design thresholds separately (C5).
    targets = claims_data.get("targets", [])
    if not isinstance(targets, list):
        raise StatusError("Targets", "targets", "InvalidTargetClaim")
    seen_targets: set[str] = set()
    validated_targets: list[dict] = []
    for idx, row in enumerate(targets, 1):
        if not isinstance(row, dict):
            raise StatusError("Targets", f"row-{idx}", "InvalidTargetClaim")
        tid = row.get("id")
        label = row.get("label")
        due_gate = row.get("gate")
        cell = row.get("comparison_cell")
        measured = row.get("measured")
        if (
            not isinstance(tid, str)
            or not tid.strip()
            or tid in seen_targets
            or not isinstance(label, str)
            or "[TARGET]" not in label
            or due_gate not in VALID_GATES
            or not isinstance(cell, str)
            or not cell.strip()
            or measured is not False
        ):
            raise StatusError("Targets", str(tid or f"row-{idx}"), "InvalidTargetClaim")
        seen_targets.add(tid)
        validated_targets.append(row)

    # A lane that only a claim knows did not run either.
    unrun = {name for name, lane in lanes.items() if lane["verdict"] == "did not run"}
    unrun |= {name for row in validated_claims for name in row["lanes"] if name not in lanes}
    return validated_claims, validated_targets, sorted(unrun)


def summarize(inputs: Path, gate: dict, claims: list[dict]) -> str:
    """README.md's Status section, and the summary on the page."""
    plan = (inputs / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md").read_text(encoding="utf-8")
    tasks = plan.partition("### 33.4 Tasks\n")[2].partition("### 33.5 ")[0]
    rows = re.findall(r"^\| ([A-Z]{3}\.\d\d) \| [^|]+ \| ([^|]+) \|", tasks, re.M)
    ids = {name for name, _ in rows}
    edges = [(name, dep) for name, deps in rows for dep in re.findall(r"[A-Z]{3}\.\d\d", deps)]
    if not rows or len(ids) != len(rows) or any(dep not in ids for _, dep in edges):
        raise StatusError("Plan", "33.4", "InvalidTaskGraph")
    inventory, linked = load_inventory(inputs)
    counts = Counter(lane["verdict"] for lane in gate["lanes"].values())
    lines = [
        f"The landing gate judged commit `{gate['commit'][:12]}`: {counts['passed']} lanes passed, "
        f"{counts['failed']} failed and {counts['did not run']} did not run. "
        "The [status page](IMPLEMENTATION_STATUS.md) names each lane that did not pass. "
        "Nothing here speaks for a later commit.",
        "",
    ]
    for row in claims:
        lanes = " and ".join(f"`{name}`" for name in row["lanes"])
        if row["verdict"] == "passed" and row["state"] != "designed":
            lines.append(f"- **{row['capability']}** ({row['embedding']}, {lanes}). Not covered: {row['limits']}")
        elif row["state"] == WITHDRAWN:
            lines.append(f"- **{row['capability']}** is withdrawn. {lanes}: {row['verdict']}.")
        else:
            lines.append(f"- **{row['capability']}** is only designed.")
    lines += [
        "",
        "Simulated and Hosted results say nothing about Native execution. All performance thresholds are targets.",
        "",
        f"The plan lists {len(ids)} tasks and {len(edges)} direct task dependencies in §33.4. "
        f"The suite inventory is `{inventory}`. {linked}",
    ]
    return "\n".join(lines)


# What the status says about the suite crates that are linked. Another list needs another sentence.
LINKED_SUITE_CRATES = [
    ([], "No suite crate is linked into the trusted workspace."),
    (
        ["fsqlite", "fsqlite-ast", "fsqlite-parser", "fsqlite-types"],
        "The hosted service `atlasd` links `fsqlite` with its parser, syntax tree and types. "
        "No suite crate is linked into the trusted workspace.",
    ),
    (
        ["asupersync", "ffs-block", "ffs-core", "ffs-error", "ffs-types",
         "fsqlite", "fsqlite-ast", "fsqlite-parser", "fsqlite-types"],
        "In the hosted services, `atlasd` links `fsqlite` with its parser, syntax tree and types. "
        "`ffsd` links four FrankenFS crates and `asupersync`. "
        "No suite crate is linked into the trusted workspace.",
    ),
]


def load_inventory(root: Path) -> tuple[str, str]:
    try:
        lock = tomllib.loads((root / "constellation.lock").read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise StatusError("Inventory", "constellation.lock", "InvalidInventory") from exc
    return review_inventory(lock)


def review_inventory(lock: dict) -> tuple[str, str]:
    try:
        crates = lock["convergence"]["workspace_linked_suite_crates"]
        linked = next((text for listed, text in LINKED_SUITE_CRATES if listed == crates), None)
        if (lock["meta"]["status"] == "g0-inventory-unconverged"
                and linked is not None
                and lock["convergence"]["ucr19_open"] is True):
            return lock["meta"]["status"], linked
    except (KeyError, TypeError) as exc:
        raise StatusError("Inventory", "constellation.lock", "InvalidInventory") from exc
    raise StatusError("Inventory", "constellation.lock", "ReviewConvergence")


def claim_line(row: dict) -> str:
    lanes = ", ".join(f"`{name}`" for name in row["lanes"])
    commit = f"`{row['commit'][:12]}`" if row["commit"] else "—"
    return (f"| `{row['id']}` | {row['capability']} | `{row['state']}` | `{row['embedding']}` | `{row['rung']}` | "
            f"{lanes} | `{row['verdict']}` | {commit} | {row['limits']} |")


def render_page(inputs: Path, gate: dict, claims: list[dict], targets: list[dict], unrun: list[str],
                summary: str) -> str:
    """IMPLEMENTATION_STATUS.md."""
    def due_at_g0(name: str, group: str, table: str, field: str) -> int:
        rows = load_toml(inputs / "registries" / name, group).get(table, [])
        return sum(1 for row in rows if isinstance(row, dict) and row.get(field) == "G0")

    lanes = gate["lanes"]
    failed = sorted(name for name, lane in lanes.items() if lane["verdict"] == "failed")
    lines = [
        "# Implementation Status",
        "",
        "> GENERATED FILE — DO NOT HAND-EDIT (`REL.02` / plan §31.7, C5).",
        f"> Evidence snapshot at `{gate['commit']}`, tree `{gate['tree']}`. "
        f"Its registries list {due_at_g0('invariants.toml', 'Invariants', 'invariants', 'required_from')} G0 invariants "
        f"and {due_at_g0('proof_manifest.toml', 'ProofManifest', 'models', 'due_gate')} model subjects.",
        "",
        "## Summary",
        "",
        summary,
        "",
        "## Capability Matrix",
        "",
        "| ID | Capability | State | Embedding | Rung | Gate lanes | Verdict | Commit | Not covered |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        *map(claim_line, claims),
        "",
        "## QEMU results by architecture",
        "",
        *(f"- `{name}` — `{lanes[name]['verdict']}`" for name in BOOT_LANES),
        "",
        "## Failed lanes",
        "",
        *([f"- `{name}` — `failed`" for name in failed] or ["- None"]),
        "",
        "## Unrun Lanes (`did not run`)",
        "",
        *([f"- `{name}` — `did not run`" for name in unrun] or ["- None"]),
        "",
        "## Registered Design Targets (`[TARGET]` — Unmeasured)",
        "",
        "| ID | Target | Gate | Comparison Cell | Measured |",
        "| --- | --- | --- | --- | --- |",
        *(f"| `{row['id']}` | {row['label']} | `{row['gate']}` | {row['comparison_cell']} | `false` |"
          for row in targets),
        "",
    ]
    return "\n".join(lines)


def check_page(existing: str, rendered: str, claims: list[dict], gate: dict, unrun: list[str]) -> None:
    """The page in the checkout is the one that the report gives. A claim without its evidence is named first."""
    lines = set(existing.splitlines())
    for row in claims:
        if row["state"] == WITHDRAWN and claim_line(row) not in lines:
            raise StatusError("Claims", row["id"], "MissingGateResult")
    for name in unrun:
        if f"- `{name}` — `did not run`" not in lines:
            raise StatusError("StatusDoc", name, "MissingUnrunLane")
    for name, lane in sorted(gate["lanes"].items()):
        if lane["verdict"] == "failed" and f"- `{name}` — `failed`" not in lines:
            raise StatusError("StatusDoc", name, "MissingFailedLane")
    if existing != rendered:
        raise StatusError("StatusDoc", "IMPLEMENTATION_STATUS.md", "StatusDrift")


def split_readme(text: str) -> tuple[str, str, str]:
    """README.md before its Status section, that section, and what follows."""
    if text.count("\n## Status\n") != 1:
        raise StatusError("Readme", "Status", "ReadmeStatusMismatch")
    before, mark, rest = text.partition("\n## Status\n")
    status, following, after = rest.partition("\n## ")
    return before + mark, status, following + after


def check_readme_status(text: str, claims: list[dict], targets: list[dict], summary: str) -> None:
    before, status_section, after = split_readme(text)
    measurements = [c for c in claims if c["kind"] == "performance" and c["ledger_row"].strip()
                    and c["verdict"] == "passed"]
    registered = {row["id"]: row for row in targets}

    def cited(line, token):
        return re.search(r"(?<![\w-])" + re.escape(token) + r"(?![\w-])", line)

    def quantities(line):
        # A bare measurement or a reversed inequality cannot borrow a target's ID.
        values = []
        for amount in MEASURED_PERF_RE.finditer(line):
            match = re.search(r"(?<![<>=])([<>]=?|\bbelow|\babove|≤|≥)\s*$",
                              line[:amount.start()], re.IGNORECASE)
            op = match[1].lower() if match else None
            op = {"below": "<", "above": ">", "≤": "<=", "≥": ">="}.get(op, op)
            values.append((op, re.sub(r"\s+", "", amount[0])))
        return values

    for in_status, block in ((False, before), (True, status_section), (False, after)):
        for line in block.splitlines():
            amounts = quantities(line)
            if not amounts:
                continue
            if "[TARGET]" in line and not in_status:
                ids = re.findall(r"(?<![\w-])TGT-[\w-]+", line)
                if (ids and len(ids) == len(set(ids)) and all(op for op, _ in amounts)
                        and all(t in registered and cited(line, registered[t]["gate"]) for t in ids)
                        and amounts == [q for t in ids for q in quantities(registered[t]["label"])]):
                    continue
            if not any(cited(line, c["id"]) and cited(line, c["ledger_row"]) for c in measurements):
                raise StatusError("Readme", "Status", "UnledgeredMeasurement")
    if status_section.strip() != summary:
        raise StatusError("Readme", "Status", "ReadmeStatusMismatch")
    # Reconcile key scope and convergence callouts outside ## Status (fos-yc53m lines 16, 492, 692).
    for key, required_clause in (
        ("LeadScope", "See [status](#status) for the scope of the kernel and QEMU tests"),
        (
            "InventoryNote",
            "[`constellation.lock`](./constellation.lock) distinguishes observed revisions from admitted ones. "
            "See [status](#status) for the current inventory.",
        ),
        ("VerificationNote", "scripts/render_status.py --check"),
    ):
        if required_clause not in before and required_clause not in after:
            raise StatusError("Readme", key, "ReadmeStatusMismatch")


def parse_negative_evidence(path: Path) -> list[tuple[str, str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"NegativeEvidence:{path.name}")
    text = path.read_text(encoding="utf-8")
    entries = [(m.group(1), m.group(2).strip(), m.group(3).strip()) for m in DNR_RE.finditer(text)]
    if not entries:
        raise StatusError("NegativeEvidence", path.name, "MissingDoNotRetryPredicates")
    return entries


def check_preflight(path: Path, candidate: str) -> None:
    entries = parse_negative_evidence(path)
    norm = candidate.strip().lower()
    if not norm:
        raise StatusError("Preflight", "candidate", "EmptyCandidate")
    norm_canon = re.sub(r"[\s_-]+", "-", norm)
    for dnr_id, predicate, _ in entries:
        pred_low = predicate.lower()
        pred_canon = re.sub(r"[\s_-]+", "-", pred_low)
        id_low = dnr_id.lower()
        if (pred_low in norm
                or pred_canon in norm_canon
                or id_low == norm
                or re.search(r"(?<![\w-])" + re.escape(id_low) + r"(?![\w-])", norm)):
            raise StatusError("Preflight", dnr_id, "DoNotRetryMatched")


def generate_release_notes(old_dir: Path, new_dir: Path) -> str:
    def id_set(root: Path, filename: str, table_key: str, id_field: str = "id") -> set[str]:
        data = load_toml(root / "registries" / filename, filename)
        rows = data.get(table_key, [])
        if not isinstance(rows, list):
            raise StatusError(filename, table_key, "InvalidInventory")
        seen: set[str] = set()
        for idx, row in enumerate(rows, 1):
            if not isinstance(row, dict):
                raise StatusError(filename, f"{table_key}[{idx}]", "InvalidRow")
            raw_id = row.get(id_field)
            if not isinstance(raw_id, str) or not raw_id.strip():
                raise StatusError(filename, f"{table_key}[{idx}]", "MissingId")
            if raw_id in seen:
                raise StatusError(filename, raw_id, "DuplicateId")
            seen.add(raw_id)
        return seen

    sections = [
        ("Claims", "claims.toml", "claims", "id"),
        ("Invariants", "invariants.toml", "invariants", "id"),
        ("Models", "proof_manifest.toml", "models", "id"),
        ("Unsafe Ledger Sites", "unsafe_ledger.toml", "sites", "id"),
    ]
    lines = ["# Release Notes (Generated from Registry Diff)", ""]
    for title, fname, tkey, idf in sections:
        before = id_set(old_dir, fname, tkey, idf)
        after = id_set(new_dir, fname, tkey, idf)
        added = sorted(after - before)
        removed = sorted(before - after)
        lines.append(f"## {title}")
        lines.append(f"- Added ({len(added)}): {', '.join(added) if added else 'none'}")
        lines.append(f"- Removed ({len(removed)}): {', '.join(removed) if removed else 'none'}")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.02 status documents, claims validator, and preflight tool")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--render", action="store_true",
                      help="Write IMPLEMENTATION_STATUS.md and README.md's Status section from a gate report")
    mode.add_argument("--check", action="store_true",
                      help="Compare both with the gate report, and check negative evidence and the README")
    mode.add_argument("--preflight", metavar="CANDIDATE", help="Check optimization candidate against NEGATIVE_EVIDENCE.md")
    mode.add_argument("--release-notes", nargs=2, metavar=("OLD_DIR", "NEW_DIR"), help="Generate release notes from two trees")

    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--gate-report", type=Path, help="the report of a committed run of scripts/check.sh")
    parser.add_argument("--commit", help="refuse a report about any other commit")
    parser.add_argument("--out", type=Path, help="with --render: write the status page here and leave README.md alone")
    parser.add_argument(
        "--controlled-verifier-fixture",
        action="store_true",
        help="Exercise the real offline check.sh/landing_gate verifier against an isolated scratch Git fixture outside ROOT",
    )
    parser.add_argument("--negative-evidence", type=Path)
    args = parser.parse_args()

    try:
        if args.preflight is not None:
            ne_path = args.negative_evidence or (args.root / "docs/NEGATIVE_EVIDENCE.md")
            check_preflight(ne_path, args.preflight)
            print("rel02-preflight status=admitted")
            return 0

        if args.release_notes is not None:
            notes = generate_release_notes(Path(args.release_notes[0]), Path(args.release_notes[1]))
            print(notes)
            return 0

        with tempfile.TemporaryDirectory(prefix="fos-rel02-", dir=os.getenv("BIG_SCRATCH")) as scratch:
            inputs = Path(scratch)
            gate = verify_current(args.gate_report, args.commit, args.root, inputs,
                                  controlled_fixture=args.controlled_verifier_fixture)
            claims, targets, unrun = validate_claims(load_toml(inputs / "registries/claims.toml", "Claims"), gate)
            summary = summarize(inputs, gate, claims)
            rendered = render_page(inputs, gate, claims, targets, unrun, summary)
        failed = sum(lane["verdict"] == "failed" for lane in gate["lanes"].values())
        details = (
            f"evidence={'controlled-fixture' if args.controlled_verifier_fixture else 'committed'} "
            f"claims={len(claims)} withdrawn={sum(row['state'] == WITHDRAWN for row in claims)} "
            f"targets={len(targets)} unrun={len(unrun)} failed={failed} commit={gate['commit']} tree={gate['tree']} "
            f"report_sha256={gate['report_sha256'][:16]} renderer_sha256={gate['renderer_sha256'][:16]}"
        )
        page, readme = args.root / "IMPLEMENTATION_STATUS.md", args.root / "README.md"
        for path in () if args.render and args.out else (page, readme):
            if not path.is_file():
                raise FileNotFoundError(f"StatusDoc:{path.name}")
        if args.render and args.out:
            write(args.out, rendered)
        elif args.render:
            before, _, after = split_readme(readme.read_text(encoding="utf-8"))
            text = f"{before}\n{summary}\n{after}"
            check_readme_status(text, claims, targets, summary)
            write(page, rendered)
            write(readme, text)
        else:
            parse_negative_evidence(args.root / "docs/NEGATIVE_EVIDENCE.md")
            check_page(page.read_text(encoding="utf-8"), rendered, claims, gate, unrun)
            check_readme_status(readme.read_text(encoding="utf-8"), claims, targets, summary)
        verdict = "rendered" if args.render else ("passed", "failed", "incomplete")[gate["gate_exit"]]
        print(f"rel02-status status={verdict} {details}")
        return gate["gate_exit"]
    except FileNotFoundError as exc:
        print(f"rel02-status status=unavailable key={exc} reason=MissingFile", file=sys.stderr)
        return 2
    except StatusError as exc:
        print(f"rel02-status status=failed {exc}", file=sys.stderr)
        return 1


def write(path: Path, text: str) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


if __name__ == "__main__":
    sys.exit(main())
