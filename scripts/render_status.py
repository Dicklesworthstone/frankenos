"""REL.02 status document renderer, claims/README validator, preflight checker, and release-notes differ.

Implements plan §31.7 and §29.10 honesty rules (C5):
  - Validates `registries/claims.toml` against a gate verdict report and expected commit/tree.
  - Rejects claims without supporting gate results, embedding promotions (e.g. Hosted as Native),
    stale commit/tree citations, unledgered measurements in `README.md`, and malformed `[TARGET]` rows.
  - Renders `IMPLEMENTATION_STATUS.md` deterministically, propagating every `did not run` lane.
  - Checks `docs/NEGATIVE_EVIDENCE.md` do-not-retry predicates for campaign preflight (§30.5).
  - Generates Markdown release notes from the difference between two registry states.

Exit codes:
  0  validated / rendered cleanly
  1  validation failure or preflight refusal
  2  unavailable / missing required input file or incomplete committed run
"""
import argparse
from collections import Counter
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib


VALID_STATES = ("designed", "in the lab", "hosted", "native", "gated")
VALID_EMBEDDINGS = ("Static", "Simulated", "Hosted", "Hosted+Simulated", "Native", "Contract", "Formal")
VALID_RUNGS = ("V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7")
VALID_STATUSES = ("passed", "failed", "did not run")
VALID_GATES = ("G0", "G1", "G2", "G3", "G4", "G5")
ROOT = Path(__file__).resolve().parents[1]
HISTORICAL_COMMIT = "7a3e27252ee1f84fab9a87cf101aef8a632351e8"
HISTORICAL_TREE = "5fea176f661271469553052a915c3d4834409934"
BOOT_LANES = {"FRM.02 QEMU x86_64": "x86_64", "FRM.03 QEMU aarch64": "aarch64"}
HISTORICAL_PASSED = {"controls", "services", "registry-check"}
HISTORICAL_UNRUN = {
    *BOOT_LANES, "hosted-macos", "LAB.02 fresh seeds", "LAB.04 kernel oracles",
    "LAB.09 fuzz replay", "GOV.09 MIR verification", "GOV.04 G0 specifications",
    "AGT.01 Nerve surfaces", "Appendix C G0 checkers",
}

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
    import json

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
    subjects = {**manifest["fixtures"], **manifest["mir_fixtures"], **manifest["subjects"]}
    for package in manifest["isolated"].values():
        subjects.update(package["fixtures"])
    due = set(subjects) | set(manifest["commands"]) | {"fos-mir-gate-test"}
    lanes = {}
    for line in lines[1:-1]:
        verdict, _, name = line.partition("  ")
        if verdict not in VALID_STATUSES:
            continue
        if name not in due or name in lanes:
            raise StatusError("GateReport", "lanes", "InvalidInventory")
        subject = subjects.get(name, {})
        lanes[name] = dict(verdict=verdict, embedding=subject.get("embedding"),
                           commit=commit, tree=tree, cases=len(subject.get("cases", [])))
    counts = Counter(row["verdict"] for row in lanes.values())
    trailer = "  ".join(f"{state}={counts[state]}" for state in VALID_STATUSES)
    expected = 1 if counts["failed"] else 2 if counts["did not run"] else 0
    if lanes.keys() != due or lines[-1] != trailer or code != expected:
        raise StatusError("GateReport", "verifier", "IncompleteVerdicts")
    boot_case_sets: dict[str, set[str]] = {}
    for name, arch in BOOT_LANES.items():
        row = subjects.get(name, {})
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


def verify_current(
    path: Path,
    report: dict,
    commit: str | None,
    root: Path,
    *,
    check_mode: bool = False,
    controlled_fixture: bool = False,
) -> dict:
    if (set(report) != {"manifest", "receipts"} or not isinstance(report["manifest"], dict)
            or not isinstance(report["receipts"], list)):
        raise StatusError("GateReport", "manifest", "UnverifiedReport")
    manifest = report["manifest"]
    if manifest.get("mode") != "committed":
        raise StatusError("GateReport", "mode", "CommittedReportRequired")
    resolved_root = root.resolve()
    if controlled_fixture:
        if resolved_root == ROOT or resolved_root.is_relative_to(ROOT):
            raise StatusError("GateReport", "root", "ForeignRoot")
        repo = resolved_root
    else:
        if resolved_root != ROOT:
            raise StatusError("GateReport", "root", "ForeignRoot")
        repo = ROOT
    try:
        head, tree = subprocess.check_output(
            ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=repo, text=True, timeout=15,
        ).splitlines()
        if head != commit or manifest.get("base") != head:
            raise StatusError("GateReport", "commit", "StaleCommit")
        if manifest.get("tree") != tree:
            raise StatusError("GateReport", "tree", "StaleTree")
        # Invoke the committed wrapper from Git, never a script supplied by a dirty working tree.
        wrapper_bytes = subprocess.check_output(["git", "show", f"{head}:scripts/check.sh"],
                                                cwd=repo, timeout=15)
        if controlled_fixture:
            # Cryptographically bind the controlled fixture to ROOT's committed offline verifier.
            for verifier_file in ("scripts/check.sh", "scripts/landing_gate.py"):
                root_bytes = subprocess.check_output(
                    ["git", "show", f"HEAD:{verifier_file}"], cwd=ROOT, timeout=15
                )
                repo_bytes = subprocess.check_output(
                    ["git", "show", f"{head}:{verifier_file}"], cwd=repo, timeout=15
                )
                if hashlib.sha256(root_bytes).hexdigest() != hashlib.sha256(repo_bytes).hexdigest():
                    raise StatusError("GateReport", verifier_file, "ForeignVerifier")
        report_bytes = path.resolve().read_bytes()
        report_sha256 = hashlib.sha256(report_bytes).hexdigest()
        result = subprocess.run(["bash", "-s", "--", "--verify", str(path.resolve())],
                                input=wrapper_bytes.decode("utf-8"), cwd=repo,
                                capture_output=True, text=True, timeout=180)
        if (report != load_gate_report(path)
                or subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo,
                                           text=True, timeout=15).strip() != head):
            raise StatusError("GateReport", "verifier", "ChangedDuringVerification")
    except StatusError:
        raise
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise StatusError("GateReport", "verifier", "VerificationUnavailable") from exc
    checked = verified_lanes(manifest, result.stdout, result.returncode)
    required_files = [
        "scripts/render_status.py",
        "scripts/check.sh",
        "scripts/landing_gate.py",
        "registries/claims.toml",
        "registries/invariants.toml",
        "registries/proof_manifest.toml",
        "constellation.lock",
        "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md",
        "docs/NEGATIVE_EVIDENCE.md",
    ]
    if check_mode:
        required_files.extend(["README.md", "IMPLEMENTATION_STATUS.md"])
    manifest_files = manifest.get("files")
    if not isinstance(manifest_files, dict):
        raise StatusError("GateReport", "files", "InvalidInventory")
    for name in required_files:
        entry = manifest_files.get(name)
        file_path = repo / name
        if (not isinstance(entry, list) or not entry or not file_path.is_file()
                or hashlib.sha256(file_path.read_bytes()).hexdigest() != entry[0]):
            raise StatusError("GateReport", name, "ForeignInput")
    checked["verifier_commit"] = head
    checked["report_sha256"] = report_sha256
    checked["renderer_sha256"] = hashlib.sha256((repo / "scripts/render_status.py").read_bytes()).hexdigest()
    return checked


def validate_claims(
    claims_data: dict,
    gate_report: dict | None,
    expected_commit: str | None,
    expected_tree: str,
    *,
    verified_subject: bool = False,
) -> tuple[list[dict], list[dict], list[str]]:
    claims = claims_data.get("claims")
    if not isinstance(claims, list) or not claims:
        raise StatusError("Claims", "claims", "EmptyClaims")

    seen_ids: set[str] = set()
    validated_claims: list[dict] = []
    if gate_report is None:
        raise FileNotFoundError("GateReport:required")
    target_commit = gate_report.get("commit")
    if (not isinstance(target_commit, str) or not re.fullmatch("[a-f0-9]{40}", target_commit)
            or expected_commit != target_commit):
        raise StatusError("GateReport", "commit", "StaleCommit")
    if (not isinstance(expected_tree, str) or not re.fullmatch("[a-f0-9]{40}", expected_tree)
            or gate_report.get("tree") != expected_tree):
        raise StatusError("GateReport", "tree", "StaleTree")
    lanes = gate_report.get("lanes")
    if not isinstance(lanes, dict):
        raise StatusError("GateReport", "lanes", "InvalidGateReport")
    for lane_name, info in lanes.items():
        if (not isinstance(info, dict) or info.get("verdict") not in VALID_STATUSES
                or "embedding" not in info
                or info["embedding"] not in (*VALID_EMBEDDINGS, "Hosted+Contract",
                                              "Simulated+Static", "CompileFail", None)):
            raise StatusError("GateReport", "lanes", "InvalidGateReport")
        if info.get("commit") != target_commit:
            raise StatusError("GateReport", "lanes", "StaleCommit")
        if info.get("tree", expected_tree) != expected_tree:
            raise StatusError("GateReport", lane_name, "StaleTree")
    for name in BOOT_LANES:
        if name not in lanes:
            raise StatusError("GateReport", name, "MissingGateResult")
        if lanes[name]["embedding"] != "Native":
            raise StatusError("GateReport", name, "EmbeddingMismatch")

    for idx, row in enumerate(claims, 1):
        if not isinstance(row, dict):
            raise StatusError("Claims", f"row-{idx}", "InvalidRow")
        cid = row.get("id")
        if not isinstance(cid, str) or not cid.strip():
            raise StatusError("Claims", f"row-{idx}", "MissingId")
        if cid in seen_ids:
            raise StatusError("Claims", cid, "DuplicateId")
        seen_ids.add(cid)

        kind = row.get("kind")
        state = row.get("state")
        embedding = row.get("embedding")
        rung = row.get("rung")
        lane = row.get("gate_lane")
        commit = row.get("ledger_commit")
        ledger_row = row.get("ledger_row")
        status = row.get("evidence_status")
        capability = row.get("capability")

        if kind not in ("capability", "performance"):
            raise StatusError("Claims", cid, "InvalidKind")
        if state not in VALID_STATES:
            raise StatusError("Claims", cid, "InvalidState")
        if embedding not in VALID_EMBEDDINGS:
            raise StatusError("Claims", cid, "InvalidEmbedding")
        if rung not in VALID_RUNGS:
            raise StatusError("Claims", cid, "InvalidRung")
        if not isinstance(lane, str) or not lane.strip():
            raise StatusError("Claims", cid, "MissingGateLane")
        if not isinstance(capability, str) or not capability.strip():
            raise StatusError("Claims", cid, "MissingCapability")
        if status not in VALID_STATUSES:
            raise StatusError("Claims", cid, "InvalidEvidenceStatus")
        if not isinstance(commit, str) or not isinstance(ledger_row, str):
            raise StatusError("Claims", cid, "InvalidLedgerFields")

        if kind == "performance" and not ledger_row.strip():
            raise StatusError("Claims", cid, "UnledgeredMeasurement")
        if cid == "CLM-07" or lane in BOOT_LANES:
            if (lane != "FRM.02 QEMU x86_64" or embedding != "Native" or rung != "V6"
                    or state not in ("designed", "native", "gated")):
                raise StatusError("Claims", cid, "InvalidBootTarget")
            if state != "designed" and any(lanes[n]["verdict"] != "passed" or lanes[n].get("cases") == 0
                                            for n in BOOT_LANES):
                raise StatusError("Claims", cid, "MissingGateResult")

        # Non-designed claims require passing evidence and a fresh commit.
        if state != "designed":
            if status != "passed":
                raise StatusError("Claims", cid, "UnprovenClaimState")
            if not commit.strip():
                raise StatusError("Claims", cid, "MissingCommit")
            # A registry in the subject cannot contain its own Git hash. A
            # report-relative citation resolves only after offline verification.
            if commit == "@report" and verified_subject:
                row = dict(row, ledger_commit=target_commit)
            elif commit != target_commit:
                raise StatusError("Claims", cid, "StaleCommit")
            lane_info = lanes.get(lane)
            if not lane_info or lane_info["verdict"] != "passed" or lane_info.get("cases") == 0:
                raise StatusError("Claims", cid, "MissingGateResult")
            if lane_info["embedding"] != embedding:
                raise StatusError("Claims", cid, "EmbeddingMismatch")
            if state == "native" and embedding != "Native":
                raise StatusError("Claims", cid, "EmbeddingMismatch")
            if state == "hosted" and embedding not in ("Hosted", "Hosted+Simulated"):
                raise StatusError("Claims", cid, "EmbeddingMismatch")
            if state == "in the lab" and embedding not in ("Static", "Simulated"):
                raise StatusError("Claims", cid, "EmbeddingMismatch")
        elif status == "passed":
            raise StatusError("Claims", cid, "UnprovenClaimState")

        validated_claims.append(row)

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
        gate = row.get("gate")
        cell = row.get("comparison_cell")
        measured = row.get("measured")
        if (
            not isinstance(tid, str)
            or not tid.strip()
            or tid in seen_targets
            or not isinstance(label, str)
            or "[TARGET]" not in label
            or gate not in VALID_GATES
            or not isinstance(cell, str)
            or not cell.strip()
            or measured is not False
        ):
            raise StatusError("Targets", str(tid or f"row-{idx}"), "InvalidTargetClaim")
        seen_targets.add(tid)
        validated_targets.append(row)

    # Collect every unrun lane from both claims and the gate report.
    unrun: list[str] = []
    for row in validated_claims:
        if row["evidence_status"] == "did not run" and row["gate_lane"] not in lanes:
            unrun.append(row["gate_lane"])
    for lane_name, info in sorted(lanes.items()):
        if info["verdict"] == "did not run" and lane_name not in unrun:
            unrun.append(lane_name)

    return validated_claims, validated_targets, sorted(unrun)


def status_summary(
    root: Path,
    commit: str,
    claims: list[dict],
    historical: bool,
    *,
    embed_subject_hash: bool | None = None,
) -> str:
    plan = (root / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md").read_text(encoding="utf-8")
    tasks = plan.partition("### 33.4 Tasks\n")[2].partition("### 33.5 ")[0]
    rows = re.findall(r"^\| ([A-Z]{3}\.\d\d) \| [^|]+ \| ([^|]+) \|", tasks, re.M)
    ids = {name for name, _ in rows}
    edges = [(name, dep) for name, deps in rows for dep in re.findall(r"[A-Z]{3}\.\d\d", deps)]
    if not rows or len(ids) != len(rows) or any(dep not in ids for _, dep in edges):
        raise StatusError("Plan", "33.4", "InvalidTaskGraph")
    inventory, linked = load_inventory(root)
    passed = ", ".join(f"`{row['id']}` ({row['embedding']})"
                       for row in claims if row["evidence_status"] == "passed") or "none"
    if embed_subject_hash is None:
        embed_subject_hash = historical
    if historical:
        lead = (
            f"**Historical fixture from 2026-12-13.** The [capability matrix](IMPLEMENTATION_STATUS.md) "
            f"for `{commit[:12]}` lists these passing claims — {passed}. "
            "This fixture gives no current gate credit. "
        )
    elif embed_subject_hash:
        lead = (
            f"**Committed evidence.** The [capability matrix](IMPLEMENTATION_STATUS.md) "
            f"for `{commit[:12]}` lists these passing claims — {passed}. "
        )
    else:
        # Tracked README.md inside the subject tree never embeds its own Git commit hash.
        lead = (
            "**Committed evidence.** The [capability matrix](IMPLEMENTATION_STATUS.md) "
            f"lists these passing claims for the offline-verified gate report — {passed}. "
        )
    return (
        f"{lead}All performance thresholds are targets.\n\n"
        "The x86_64 and aarch64 QEMU tests exercise a fixed linked program on the boot CPU. "
        "The fixture key permits validation only. Running an external OS image needs separate authorization. "
        "Hosted and Simulated checks cannot establish Native execution.\n\n"
        f"The plan lists {len(ids)} tasks and {len(edges)} direct task dependencies in §33.4. "
        f"The suite inventory is `{inventory}`. {linked}"
    )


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


def render_implementation_status(
    claims: list[dict],
    targets: list[dict],
    unrun_lanes: list[str],
    *,
    commit: str,
    invariant_count: int,
    model_count: int,
    summary: str,
    lanes: dict,
    tree: str,
    embed_subject_hash: bool = True,
) -> str:
    header_line = (
        f"> Evidence snapshot at `{commit}`, tree `{tree}`. The current registry lists {invariant_count} G0 invariants and {model_count} model subjects."
        if embed_subject_hash
        else f"> Evidence bound to the offline-verified committed gate report (`@report`; subject commit/tree checked externally by `scripts/render_status.py`). The current registry lists {invariant_count} G0 invariants and {model_count} model subjects."
    )
    lines = [
        "# Implementation Status",
        "",
        "> GENERATED FILE — DO NOT HAND-EDIT (`REL.02` / plan §31.7, C5).",
        header_line,
        "",
        "## Summary",
        "",
        summary,
        "",
        "## Capability Matrix",
        "",
        "| ID | Capability | State | Embedding | Rung | Gate Lane | Verdict | Commit |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in claims:
        if not row["ledger_commit"]:
            short_commit = "—"
        elif embed_subject_hash:
            short_commit = row["ledger_commit"][:12]
        else:
            short_commit = "@report"
        lines.append(
            f"| `{row['id']}` | {row['capability']} | `{row['state']}` | `{row['embedding']}` | "
            f"`{row['rung']}` | `{row['gate_lane']}` | `{row['evidence_status']}` | `{short_commit}` |"
        )

    lines.extend(["", "## QEMU results by architecture", ""])
    for name in BOOT_LANES:
        lines.append(f"- `{name}` — `{lanes[name]['verdict']}`")
    failed = sorted(
        {name for name, info in lanes.items() if info["verdict"] == "failed"}
        | {
            row["gate_lane"]
            for row in claims
            if row["evidence_status"] == "failed" and row["gate_lane"] not in lanes
        }
    )
    if failed:
        lines.extend(["", "## Failed lanes", ""])
        lines.extend(f"- `{name}` — `failed`" for name in failed)
    lines.extend(
        [
            "",
            "## Unrun Lanes (`did not run`)",
            "",
        ]
    )
    if unrun_lanes:
        for lane in unrun_lanes:
            lines.append(f"- `{lane}` — `did not run`")
    else:
        lines.append("- None")

    lines.extend(
        [
            "",
            "## Registered Design Targets (`[TARGET]` — Unmeasured)",
            "",
            "| ID | Target | Gate | Comparison Cell | Measured |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for row in targets:
        lines.append(
            f"| `{row['id']}` | {row['label']} | `{row['gate']}` | {row['comparison_cell']} | `false` |"
        )
    lines.append("")
    return "\n".join(lines)


def check_readme_status(readme_path: Path, claims: list[dict], targets: list[dict], summary: str) -> None:
    if not readme_path.is_file():
        raise FileNotFoundError(f"Readme:{readme_path.name}")
    text = readme_path.read_text(encoding="utf-8")
    if "## Status\n" not in text:
        raise StatusError("Readme", "Status", "ReadmeStatusMismatch")
    status_section = text.split("## Status\n", 1)[1].split("\n## ", 1)[0]
    measurements = [c for c in claims if c["kind"] == "performance" and c["ledger_row"].strip()
                    and c["evidence_status"] == "passed"]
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

    for line in text.splitlines():
        amounts = quantities(line)
        if not amounts:
            continue
        if "[TARGET]" in line and line not in status_section:
            ids = re.findall(r"(?<![\w-])TGT-[\w-]+", line)
            if (ids and len(ids) == len(set(ids)) and all(op for op, _ in amounts)
                    and all(t in registered and cited(line, registered[t]["gate"]) for t in ids)
                    and amounts == [q for t in ids for q in quantities(registered[t]["label"])]):
                continue
        if not any(cited(line, c["id"]) and cited(line, c["ledger_row"]) for c in measurements):
            raise StatusError("Readme", "Status", "UnledgeredMeasurement")
    if text.count("## Status\n") != 1 or status_section.strip() != summary:
        raise StatusError("Readme", "Status", "ReadmeStatusMismatch")
    # Reconcile key scope and convergence callouts outside ## Status (fos-yc53m lines 16, 492, 692).
    outside_status = text.replace(status_section, "", 1)
    for key, required_clause in (
        ("LeadScope", "See [status](#status) for the scope of the kernel and QEMU tests"),
        (
            "InventoryNote",
            "[`constellation.lock`](./constellation.lock) distinguishes observed revisions from admitted ones. "
            "See [status](#status) for the current inventory.",
        ),
        ("VerificationNote", "scripts/render_status.py --check"),
    ):
        if required_clause not in outside_status:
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
    for dnr_id, predicate, _ in entries:
        if predicate.lower() == norm or predicate.lower() in norm:
            raise StatusError("Preflight", dnr_id, "DoNotRetryMatched")


def generate_release_notes(old_dir: Path, new_dir: Path) -> str:
    def id_set(root: Path, filename: str, table_key: str, id_field: str = "id") -> set[str]:
        data = load_toml(root / "registries" / filename, filename)
        return {str(r[id_field]) for r in data.get(table_key, []) if id_field in r}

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
    mode.add_argument("--render", action="store_true", help="Render IMPLEMENTATION_STATUS.md")
    mode.add_argument("--check", action="store_true", help="Validate claims, status doc, negative evidence, and README")
    mode.add_argument("--preflight", metavar="CANDIDATE", help="Check optimization candidate against NEGATIVE_EVIDENCE.md")
    mode.add_argument("--release-notes", nargs=2, metavar=("OLD_DIR", "NEW_DIR"), help="Generate release notes from two trees")

    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--gate-report", type=Path)
    fixture_mode = parser.add_mutually_exclusive_group()
    fixture_mode.add_argument(
        "--historical-fixture",
        action="store_true",
        help="Reproduce the dated 7a3e272 test fixture only, without current evidence credit",
    )
    fixture_mode.add_argument(
        "--controlled-verifier-fixture",
        action="store_true",
        help="Exercise the real offline check.sh/landing_gate verifier against an isolated scratch Git fixture outside ROOT",
    )
    parser.add_argument(
        "--embed-report-identity",
        action="store_true",
        help="Stamp exact commit/tree into an external --out artifact outside --root (never inside the subject tree)",
    )
    parser.add_argument("--commit", type=str)
    parser.add_argument("--out", type=Path)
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

        if args.embed_report_identity and (not args.render or args.out is None):
            raise StatusError("StatusDoc", "out", "SelfHashForbidden")

        claims_data = load_toml(args.root / "registries/claims.toml", "Claims")
        inv_data = load_toml(args.root / "registries/invariants.toml", "Invariants")
        proof_data = load_toml(args.root / "registries/proof_manifest.toml", "ProofManifest")
        gate_report = load_gate_report(args.gate_report)
        if args.historical_fixture:
            if args.commit != HISTORICAL_COMMIT or set(gate_report) != {"commit", "tree", "lanes"}:
                raise StatusError("GateReport", "fixture", "InvalidHistoricalSubject")
            tree = HISTORICAL_TREE
            evidence = "historical-fixture"
            verifier_commit = HISTORICAL_COMMIT
            report_sha256 = hashlib.sha256(args.gate_report.resolve().read_bytes()).hexdigest()
            renderer_sha256 = hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest()
        else:
            gate_report = verify_current(
                args.gate_report,
                gate_report,
                args.commit,
                args.root,
                check_mode=args.check,
                controlled_fixture=args.controlled_verifier_fixture,
            )
            tree = gate_report["tree"]
            evidence = "controlled-fixture" if args.controlled_verifier_fixture else "committed"
            verifier_commit = gate_report["verifier_commit"]
            report_sha256 = gate_report["report_sha256"]
            renderer_sha256 = gate_report["renderer_sha256"]
        claims, targets, unrun = validate_claims(claims_data, gate_report, args.commit, tree,
                                                verified_subject=not args.historical_fixture)
        lanes = gate_report["lanes"]
        if args.historical_fixture:
            passing = {name for name, info in lanes.items() if info["verdict"] == "passed"}
            missing = {name for name, info in lanes.items() if info["verdict"] == "did not run"}
            if (passing != HISTORICAL_PASSED or missing != HISTORICAL_UNRUN
                    or set(lanes) != passing | missing):
                raise StatusError("GateReport", "fixture", "InvalidHistoricalResults")
        embed_hash = args.historical_fixture or args.embed_report_identity
        summary = status_summary(
            args.root,
            args.commit,
            claims,
            args.historical_fixture,
            embed_subject_hash=embed_hash,
        )
        rendered = render_implementation_status(
            claims,
            targets,
            unrun,
            commit=args.commit,
            invariant_count=sum(
                1
                for row in inv_data.get("invariants", [])
                if isinstance(row, dict) and row.get("required_from") == "G0"
            ),
            model_count=sum(
                1
                for row in proof_data.get("models", [])
                if isinstance(row, dict) and row.get("due_gate") == "G0"
            ),
            summary=summary,
            lanes=lanes,
            tree=tree,
            embed_subject_hash=embed_hash,
        )
        failed_lanes = sorted(
            {name for name, info in lanes.items() if info["verdict"] == "failed"}
            | {
                row["gate_lane"]
                for row in claims
                if row["evidence_status"] == "failed" and row["gate_lane"] not in lanes
            }
        )
        if args.historical_fixture:
            gate_exit = 0
        elif gate_report["gate_exit"] == 1 or failed_lanes:
            gate_exit = 1
        elif gate_report["gate_exit"] == 2 or unrun:
            gate_exit = 2
        else:
            gate_exit = 0
        details = (
            f"evidence={evidence} claims={len(claims)} targets={len(targets)} unrun={len(unrun)} "
            f"failed={len(failed_lanes)} "
            f"commit={args.commit} tree={tree} verifier={verifier_commit} "
            f"report_sha256={report_sha256[:16]} renderer_sha256={renderer_sha256[:16]}"
        )

        if args.render:
            dest = args.out or (args.root / "IMPLEMENTATION_STATUS.md")
            resolved_dest = dest.resolve()
            if (args.historical_fixture or args.controlled_verifier_fixture) and resolved_dest.is_relative_to(ROOT):
                raise StatusError("StatusDoc", "fixture", "ScratchOutputRequired")
            if args.embed_report_identity and resolved_dest.is_relative_to(args.root.resolve()):
                raise StatusError("StatusDoc", "out", "SelfHashForbidden")
            tmp = dest.parent / f".{dest.name}.{os.getpid()}.tmp"
            tmp.write_text(rendered, encoding="utf-8")
            os.replace(tmp, dest)
            print(f"rel02-status status=rendered {details}")
            return gate_exit

        # --check mode
        parse_negative_evidence(args.root / "docs/NEGATIVE_EVIDENCE.md")
        check_readme_status(args.root / "README.md", claims, targets, summary)
        status_path = args.root / "IMPLEMENTATION_STATUS.md"
        if not status_path.is_file():
            raise FileNotFoundError("StatusDoc:IMPLEMENTATION_STATUS.md")
        existing = status_path.read_text(encoding="utf-8")
        for lane in unrun:
            if f"- `{lane}` — `did not run`" not in existing:
                raise StatusError("StatusDoc", lane, "MissingUnrunLane")
        if existing != rendered:
            raise StatusError("StatusDoc", "IMPLEMENTATION_STATUS.md", "StatusDrift")
        verdict = ("passed", "failed", "incomplete")[gate_exit]
        print(f"rel02-status status={verdict} {details}")
        return gate_exit
    except FileNotFoundError as exc:
        print(f"rel02-status status=unavailable key={exc} reason=MissingFile", file=sys.stderr)
        return 2
    except StatusError as exc:
        print(f"rel02-status status=failed {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
