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
  2  unavailable / missing required input file
"""
import argparse
import os
from pathlib import Path
import re
import sys
import tomllib


VALID_STATES = ("designed", "in the lab", "hosted", "native", "gated")
VALID_EMBEDDINGS = ("Static", "Simulated", "Hosted", "Hosted+Simulated", "Native", "Contract", "Formal")
VALID_RUNGS = ("V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7")
VALID_STATUSES = ("passed", "failed", "did not run")
VALID_GATES = ("G0", "G1", "G2", "G3", "G4", "G5")
STATUS_SUMMARY = (
    "**G0 work has started.** The workspace contains the typed service seam, a standalone reference model, "
    "the deterministic lab and a Unix host backend. No kernel, native service, or bootable OS image exists yet. "
    "All performance thresholds are targets."
)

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


def load_gate_report(path: Path | None) -> dict[str, dict] | None:
    if path is None:
        return None
    if not path.is_file():
        raise FileNotFoundError(f"GateReport:{path.name}")
    import json

    def unique(pairs):
        if len(pairs) != len(dict(pairs)):
            raise StatusError("GateReport", "lanes", "DuplicateKey")
        return dict(pairs)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StatusError("GateReport", path.name, "ParseError") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("lanes"), dict):
        raise StatusError("GateReport", path.name, "InvalidGateReport")
    return raw


def validate_claims(
    claims_data: dict,
    gate_report: dict | None,
    expected_commit: str | None,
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
    lanes = gate_report.get("lanes")
    if not isinstance(lanes, dict):
        raise StatusError("GateReport", "lanes", "InvalidGateReport")
    for lane_name, info in lanes.items():
        if not isinstance(info, dict) or info.get("verdict") not in VALID_STATUSES or info.get("embedding") not in VALID_EMBEDDINGS:
            raise StatusError("GateReport", "lanes", "InvalidGateReport")
        if info.get("commit") != target_commit:
            raise StatusError("GateReport", "lanes", "StaleCommit")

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

        # Non-designed claims require passing evidence and a fresh commit.
        if state != "designed":
            if status != "passed":
                raise StatusError("Claims", cid, "UnprovenClaimState")
            if not commit.strip():
                raise StatusError("Claims", cid, "MissingCommit")
            if commit != target_commit:
                raise StatusError("Claims", cid, "StaleCommit")
            lane_info = lanes.get(lane)
            if not lane_info or lane_info["verdict"] != "passed":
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
        if row["evidence_status"] == "did not run" and row["gate_lane"] not in unrun:
            unrun.append(row["gate_lane"])
    for lane_name, info in sorted(lanes.items()):
        if info["verdict"] == "did not run" and lane_name not in unrun:
            unrun.append(lane_name)

    return validated_claims, validated_targets, sorted(unrun)


def render_implementation_status(
    claims: list[dict],
    targets: list[dict],
    unrun_lanes: list[str],
    *,
    commit: str,
    invariant_count: int,
    model_count: int,
) -> str:
    lines = [
        "# Implementation Status",
        "",
        "> GENERATED FILE — DO NOT HAND-EDIT (`REL.02` / plan §31.7, C5).",
        f"> Evidence snapshot at `{commit}`. The current registry lists {invariant_count} G0 invariants and {model_count} model subjects.",
        "",
        "## Summary",
        "",
        STATUS_SUMMARY,
        "",
        "## Capability Matrix",
        "",
        "| ID | Capability | State | Embedding | Rung | Gate Lane | Verdict | Commit |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in claims:
        short_commit = row["ledger_commit"][:12] if row["ledger_commit"] else "—"
        lines.append(
            f"| `{row['id']}` | {row['capability']} | `{row['state']}` | `{row['embedding']}` | "
            f"`{row['rung']}` | `{row['gate_lane']}` | `{row['evidence_status']}` | `{short_commit}` |"
        )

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


def check_readme_status(readme_path: Path, claims: list[dict], targets: list[dict]) -> None:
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
    if text.count("## Status\n") != 1 or status_section.strip().split("\n\n", 1)[0] != STATUS_SUMMARY:
        raise StatusError("Readme", "Status", "ReadmeStatusMismatch")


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

        claims_data = load_toml(args.root / "registries/claims.toml", "Claims")
        inv_data = load_toml(args.root / "registries/invariants.toml", "Invariants")
        proof_data = load_toml(args.root / "registries/proof_manifest.toml", "ProofManifest")
        gate_report = load_gate_report(args.gate_report)
        claims, targets, unrun = validate_claims(claims_data, gate_report, args.commit)
        rendered = render_implementation_status(
            claims,
            targets,
            unrun,
            commit=args.commit,
            invariant_count=len(inv_data.get("invariants", [])),
            model_count=len(proof_data.get("models", [])),
        )

        if args.render:
            dest = args.out or (args.root / "IMPLEMENTATION_STATUS.md")
            tmp = dest.parent / f".{dest.name}.{os.getpid()}.tmp"
            tmp.write_text(rendered, encoding="utf-8")
            os.replace(tmp, dest)
            print(
                f"rel02-status status=rendered claims={len(claims)} targets={len(targets)} unrun={len(unrun)}"
            )
            return 0

        # --check mode
        parse_negative_evidence(args.root / "docs/NEGATIVE_EVIDENCE.md")
        check_readme_status(args.root / "README.md", claims, targets)
        status_path = args.root / "IMPLEMENTATION_STATUS.md"
        if not status_path.is_file():
            raise FileNotFoundError("StatusDoc:IMPLEMENTATION_STATUS.md")
        existing = status_path.read_text(encoding="utf-8")
        for lane in unrun:
            if f"- `{lane}` — `did not run`" not in existing:
                raise StatusError("StatusDoc", lane, "MissingUnrunLane")
        if existing != rendered:
            raise StatusError("StatusDoc", "IMPLEMENTATION_STATUS.md", "StatusDrift")
        print(
            f"rel02-status status=passed claims={len(claims)} targets={len(targets)} unrun={len(unrun)}"
        )
        return 0
    except FileNotFoundError as exc:
        print(f"rel02-status status=unavailable key={exc} reason=MissingFile", file=sys.stderr)
        return 2
    except StatusError as exc:
        print(f"rel02-status status=failed {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
