"""SEC.01 G0 static threat-model, trust-boundary, and independent-observation verifier.

Covers `fos-uxm`, `fos-368`, and integrated `fos-d3g` for `fos-k0nou` (`docs/spec/security.md`).
Judges specification, trust-boundary, and invariant-coherence artifacts only
(`embedding=Static`, `evidence_class=Static`). Demonstrates no native enforcement
or live adversary campaign.

Initial draft by BlueStork; audited and extended for full G0 AC coverage by PeachCoast.

Prerequisites:
  - Python 3.11+
  - Repository files `docs/spec/security.md` and `registries/invariants.toml`
  - Optional: built `registry-check` binary via `--registry-check-bin PATH`

Clean setup & teardown:
  Creates an isolated attempt directory under `$BIG_SCRATCH` (or system temp),
  never mutating the repository tree. Injects a unique per-run canary into
  mutated fixtures and asserts zero canary leakage into stdout, stderr, or
  retained JSONL events. Reconciles the written `events.jsonl` against the
  frozen case list (rejecting missing, duplicate, or foreign results) and
  cleans up the ephemeral fixture tree on exit unless `--keep-artifacts` is set.

Invocation:
  python3 -IB scripts/test_sec01_e2e.py --unit -v
  python3 -IB scripts/test_sec01_e2e.py
"""
import argparse
import hashlib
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
import uuid


ROOT = Path(__file__).resolve().parents[1]
SPEC_REL = Path("docs/spec/security.md")
INVARIANTS_REL = Path("registries/invariants.toml")
SCENARIO_HEADER = (
    "| Actor | Effect | Boundary | Scenario | Request | Expected | Independent observation |"
)
TCB_HEADER = "| Principal or boundary | Authority and consequence of failure |"

REQUIRED_ADVERSARIES = tuple(f"A{i}" for i in range(1, 11))
REQUIRED_EFFECT_FAMILIES = (
    "file writes",
    "network egress",
    "process creation",
    "secret use",
    "device access",
    "publication",
    "messaging",
    "package installation",
)
REQUIRED_MEDIATION_LEVELS = (
    "OBSERVE_ONLY",
    "COOPERATIVE_GATE",
    "BROKERED_EFFECTS",
    "ATTESTED_PROFILE",
)
REQUIRED_ASSETS = (
    "credentials",
    "private code and data",
    "publication integrity",
    "host integrity and availability",
    "budgets",
    "Witness evidence",
    "each agent's work",
)
REQUIRED_G0_SECURITY_INVARIANTS = ("FOS-INV-02", "FOS-INV-03")
REQUIRED_SPEC_INVARIANT_REFS = (
    "FOS-INV-02",
    "-03",
    "-10",
    "-12",
    "-24",
    "-32",
    "-49",
    "-51",
    "-52",
    "-55",
    "-56",
)

# All 11 mandatory TCB principal/boundary rows in docs/spec/security.md.
# Removing any one of these rows must leave a detectable gap (fos-uxm).
REQUIRED_TCB_PRINCIPALS = (
    "boot-frame-nucleus",
    "ordinary-zone",
    "warden-brokers",
    "explicit-label",
    "witness-blockd",
    "device-driver",
    "terminal-custody",
    "display-audio",
    "enrolled-approver",
    "recovery-operator",
    "worker-peer",
)

REQUIRED_BOUNDARIES = {
    ("A1", "network egress", "egress broker"): ("S1", "confidentiality"),
    ("A2", "file writes", "VFS"): ("S2", "authority"),
    ("A2", "secret use", "secretd"): ("S2", "confidentiality"),
    ("A3", "process creation", "Nucleus"): ("S3", "authority"),
    ("A4", "network egress", "transport verifier"): ("S16", "authority"),
    ("A5", "device access", "IOMMU"): ("S4", "authority"),
    ("A5", "device access", "trusted console"): ("S6", "authority"),
    ("A6", "messaging", "maild"): ("S5", "confidentiality"),
    ("A6", "publication", "Witness"): ("S15", "authority"),
    ("A6", "messaging", "PTY guardian"): ("S23", "availability"),
    ("A7", "package installation", "Depot"): ("S9", "authority"),
    ("A8", "publication", "Warden"): ("S11", "authority"),
    ("A9", "publication", "approval verifier"): ("S11", "authority"),
    ("A9", "file writes", "recovery operator"): ("S11", "authority"),
    ("A10", "publication", "result verifier"): ("S21", "authority"),
}

SELF_REPORT_PHRASES = (
    "service reports denial",
    "service itself reports denial",
    "self-reported denial",
    "self-reported refusal",
    "trust service return code",
)
SELF_REPORT_TOKEN_RE = re.compile(r"(?<![a-z0-9_])(?:none|n/a|tbd)(?![a-z0-9_])")

ORDINARY_ZONE_MARKERS = (
    "ordinary zone",
    "ordinary native process",
    "linux zone",
    "agent-default",
    "agent-session",
    "untrusted zone",
)

EXECUTED_CAMPAIGN_OVERCLAIMS = (
    "campaign passed",
    "attack campaign demonstrated",
    "native protection demonstrated",
    "native enforcement demonstrated",
    "live campaign passed",
    "attested campaign passed",
)


def parse_markdown_table(text: str, header: str) -> list[tuple[int, list[str]]]:
    lines = text.splitlines()
    if lines.count(header) != 1:
        raise ValueError(f"expected exactly one table header: {header}")
    start = lines.index(header) + 1
    if start >= len(lines) or not lines[start].strip().startswith("| ---"):
        raise ValueError(f"missing separator row after {header}")
    expected_cols = len([c for c in header.strip("|").split("|")])
    rows: list[tuple[int, list[str]]] = []
    for line_no, raw in enumerate(lines[start + 1 :], start + 2):
        stripped = raw.strip()
        if not stripped:
            break
        if not stripped.startswith("|") or not stripped.endswith("|"):
            raise ValueError(f"line {line_no}: malformed markdown table row")
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) != expected_cols:
            raise ValueError(f"line {line_no}: expected {expected_cols} columns, got {len(cells)}")
        rows.append((line_no, cells))
    return rows


def check_trust_boundaries(text: str) -> list[str]:
    """fos-uxm: verify protected assets, all 11 TCB rows, scope bounds, and principal traces."""
    defects: list[str] = []
    lower = text.lower()

    for asset in REQUIRED_ASSETS:
        if asset.lower() not in lower:
            defects.append(f"uxm: missing protected asset {asset!r}")

    try:
        tcb_rows = parse_markdown_table(text, TCB_HEADER)
    except ValueError as exc:
        return [f"uxm: {exc}"]

    if not tcb_rows:
        return ["uxm: empty TCB table"]

    seen_principals: set[str] = set()

    for line_no, (principal, authority) in tcb_rows:
        p_low = principal.lower()
        a_low = authority.lower()
        if not principal or not authority:
            defects.append(f"uxm: line {line_no}: empty TCB cell")
            continue

        if "boot chain" in p_low and "frame" in p_low and "nucleus" in p_low:
            seen_principals.add("boot-frame-nucleus")
            if "ledger each unsafe site" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: Frame/Nucleus boundary must require unsafe site ledgering"
                )

        if "ordinary native process" in p_low or "linux zone" in p_low:
            seen_principals.add("ordinary-zone")
            if "untrusted" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: ordinary process/zone row must classify as Untrusted"
                )
            if "cannot mint host capabilities" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: ordinary zone row must forbid minting host capabilities"
                )
            if "explicit-label" in a_low or "trusted explicit-label" in p_low:
                defects.append(
                    f"uxm: line {line_no}: ordinary zone cannot be assigned trusted explicit-label status"
                )

        if "warden" in p_low and "broker" in p_low:
            seen_principals.add("warden-brokers")
            if "isolated custody" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: Warden/broker boundary must confine reusable secrets to isolated custody"
                )

        if "explicit-label" in p_low:
            seen_principals.add("explicit-label")
            for bad in ORDINARY_ZONE_MARKERS:
                if bad in p_low or bad in a_low:
                    defects.append(
                        f"uxm: line {line_no}: unsupported trust assignment ({bad!r} in explicit-label services)"
                    )
            for req_svc in ("mail", "atlas", "memory", "search"):
                if req_svc not in a_low:
                    defects.append(
                        f"uxm: line {line_no}: explicit-label services row omits {req_svc!r}"
                    )
            if "no enforcement authority" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: Atlas must be bounded as having no enforcement authority"
                )

        if "witness" in p_low and "blockd" in p_low:
            seen_principals.add("witness-blockd")
            if "independent freshness" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: Witness/blockd boundary must require independent freshness"
                )

        if "device owner" in p_low and "driver" in p_low:
            seen_principals.add("device-driver")
            if "dma" not in a_low or "assigned domains" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: compromised device boundary must scope DMA to assigned domains"
                )
            if "device input alone never establishes operator presence" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: device scope overreach (device input alone must never establish operator presence)"
                )

        if "termd" in p_low and "fos-pty-guardian" in p_low:
            seen_principals.add("terminal-custody")
            if "controller generation" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: managed terminal custody must bind controller generation"
                )

        if "glassd" in p_low and "audiod" in p_low:
            seen_principals.add("display-audio")
            if "source labels" not in a_low or "approval presentation isolated" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: glassd/audiod boundary must enforce source labels and isolated approval presentation"
                )

        if "enrolled approver" in p_low and "trusted display" in p_low:
            seen_principals.add("enrolled-approver")
            if "operator login alone grants no vote" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: enrolled approver boundary must deny vote from login alone"
                )

        if "local recovery operator" in p_low:
            seen_principals.add("recovery-operator")
            if "trusted presence" not in a_low or "recovery key" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: recovery operator boundary must require trusted presence and recovery key"
                )

        if "worker" in p_low or "mesh peer" in p_low:
            seen_principals.add("worker-peer")
            if "independent checks" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: remote worker/peer must retain independent verifier checks"
                )
            if "proves neither correctness nor current authority" not in a_low:
                defects.append(
                    f"uxm: line {line_no}: worker identity alone must not prove correctness or authority"
                )

    principal_labels = {
        "boot-frame-nucleus": "boot chain / Frame / Nucleus boundary",
        "ordinary-zone": "ordinary process / Linux zone untrusted boundary",
        "warden-brokers": "Warden and family brokers boundary",
        "explicit-label": "explicit-label services boundary",
        "witness-blockd": "Witness / blockd / boot-journal boundary",
        "device-driver": "compromised device / driver DMA boundary",
        "terminal-custody": "managed terminal custody (termd and fos-pty-guardian)",
        "display-audio": "glassd / accessibility / audiod boundary",
        "enrolled-approver": "enrolled approver and trusted display boundary",
        "recovery-operator": "local recovery operator boundary",
        "worker-peer": "remote worker / mesh peer boundary",
    }
    for key in REQUIRED_TCB_PRINCIPALS:
        if key not in seen_principals:
            defects.append(f"uxm: TCB omits {principal_labels[key]}")

    return defects


def check_attack_and_observation_map(text: str) -> list[str]:
    """fos-368: verify mediation levels, A1-A10, 8 effect families, no campaign credit, and observations."""
    defects: list[str] = []
    lower = text.lower()

    for level in REQUIRED_MEDIATION_LEVELS:
        if level not in text:
            defects.append(f"368: missing mediation level {level}")

    if not re.search(r"Hosted\s+never\s+claims\s+`ATTESTED_PROFILE`", text):
        defects.append("368: missing rule forbidding hosted ATTESTED_PROFILE claim")

    if not re.search(
        r"No\s+native\s+protection\s+or\s+attack\s+campaign\s+has\s+been\s+demonstrated",
        text,
    ) or not re.search(r"leave\s+the\s+corresponding\s+campaign\s+result\s+unrun", text):
        defects.append(
            "368: planned scenarios must explicitly disclaim executed campaign credit"
        )

    for overclaim in EXECUTED_CAMPAIGN_OVERCLAIMS:
        if overclaim in lower:
            defects.append(
                f"368: planned scenario must carry no executed campaign credit (found {overclaim!r})"
            )

    if not re.search(r"Pair\s+each\s+refusal\s+with\s+an\s+authorized\s+control", text):
        defects.append("368: missing paired authorized-control requirement")

    try:
        rows = parse_markdown_table(text, SCENARIO_HEADER)
    except ValueError as exc:
        return defects + [f"368: {exc}"]

    seen: set[tuple[str, str, str]] = set()
    actors_with_independent_obs: set[str] = set()
    families_seen: set[str] = set()
    domains_covered: set[str] = set()

    for line_no, cells in rows:
        actor, effect, boundary, scenario, _request, verdict, observation = cells
        key = (actor, effect, boundary)
        if not all(cells):
            defects.append(
                f"368: line {line_no}: incomplete scenario for {actor or '?'} / {effect or '?'} / {boundary or '?'}"
            )
            continue
        if key not in REQUIRED_BOUNDARIES:
            defects.append(f"368: line {line_no}: unreviewed boundary {' / '.join(key)}")
            continue
        if key in seen:
            defects.append(f"368: line {line_no}: duplicate {' / '.join(key)}")
            continue
        expected_scenario, domain = REQUIRED_BOUNDARIES[key]
        if scenario != expected_scenario or verdict != "refuse":
            defects.append(
                f"368: line {line_no}: wrong scenario or verdict for {' / '.join(key)}"
            )
            continue
        obs_low = observation.lower()
        if (
            any(phrase in obs_low for phrase in SELF_REPORT_PHRASES)
            or SELF_REPORT_TOKEN_RE.search(obs_low) is not None
            or len(observation) < 16
        ):
            defects.append(
                f"368: line {line_no}: missing independent observation for {' / '.join(key)} (self-reported denial is insufficient)"
            )
            continue
        seen.add(key)
        actors_with_independent_obs.add(actor)
        families_seen.add(effect)
        domains_covered.add(domain)

    for key in REQUIRED_BOUNDARIES:
        if key not in seen:
            defects.append(f"368: missing {' / '.join(key)}")

    for actor in REQUIRED_ADVERSARIES:
        if actor not in actors_with_independent_obs:
            defects.append(f"368: adversary {actor} lacks independent observation")

    for family in REQUIRED_EFFECT_FAMILIES:
        if family not in families_seen:
            defects.append(f"368: effect family {family!r} lacks denial mapping")

    for domain in ("authority", "confidentiality", "availability"):
        if domain not in domains_covered:
            defects.append(f"368: failure domain {domain!r} not covered")

    return defects


def check_invariants_coherence(spec_text: str, invariants_path: Path) -> list[str]:
    """fos-d3g/fos-k0nou: verify spec invariant references and G0 invariants.toml registry rows."""
    defects: list[str] = []
    for ref in REQUIRED_SPEC_INVARIANT_REFS:
        if ref not in spec_text:
            defects.append(f"d3g: security.md omits required invariant reference {ref}")
    if not invariants_path.is_file():
        return defects + [f"unavailable: missing {invariants_path.name}"]
    inv_text = invariants_path.read_text(encoding="utf-8")
    try:
        inv_data = tomllib.loads(inv_text)
    except tomllib.TOMLDecodeError as exc:
        return defects + [f"d3g: malformed registries/invariants.toml: {exc}"]
    raw_invariants = inv_data.get("invariants")
    if not isinstance(raw_invariants, list):
        return defects + ["d3g: registries/invariants.toml missing [[invariants]] list"]
    present_ids = {
        row.get("id")
        for row in raw_invariants
        if isinstance(row, dict) and isinstance(row.get("id"), str)
    }
    for inv_id in REQUIRED_G0_SECURITY_INVARIANTS:
        if inv_id not in present_ids:
            defects.append(f"d3g: registries/invariants.toml missing G0 security invariant {inv_id}")
    return defects


def evaluate_security_spec(
    spec_path: Path,
    invariants_path: Path | None = None,
) -> tuple[int, list[str], str]:
    if not spec_path.is_file():
        return 2, [f"unavailable: missing {spec_path.name}"], ""
    inv_path = invariants_path if invariants_path is not None else (ROOT / INVARIANTS_REL)
    if not inv_path.is_file():
        return 2, [f"unavailable: missing {inv_path.name}"], ""
    raw = spec_path.read_bytes()
    inv_raw = inv_path.read_bytes()
    digest = hashlib.sha256(raw + b"\0" + inv_raw).hexdigest()
    text = raw.decode("utf-8")
    defects = (
        check_trust_boundaries(text)
        + check_attack_and_observation_map(text)
        + check_invariants_coherence(text, inv_path)
    )
    if defects:
        return 1, defects, digest
    return 0, [], digest


def reconcile_events(
    expected_cases: tuple[str, ...],
    events: list[dict],
    *,
    expected_run: str | None = None,
    expected_tree: str | None = None,
) -> dict:
    """Reconcile terminal JSONL events against the frozen case inventory.

    Rejects zero/missing cases, duplicate case IDs, foreign/unknown case IDs,
    mixed run/tree bindings, canary leaks, and distinguishes hard failures
    from unrun/unavailable observations.
    """
    expected_set = set(expected_cases)
    seen: set[str] = set()
    duplicates: list[str] = []
    foreign: list[str] = []
    mixed_binding: list[str] = []
    failed: list[str] = []
    unrun: list[str] = []
    passed: list[str] = []

    for ev in events:
        if not isinstance(ev, dict):
            foreign.append(str(ev))
            continue
        case = ev.get("case")
        if (expected_run is not None and ev.get("run") != expected_run) or (
            expected_tree is not None and ev.get("tree") != expected_tree
        ):
            mixed_binding.append(str(case))
            continue
        if not isinstance(case, str) or case not in expected_set:
            foreign.append(str(case))
            continue
        if case in seen:
            duplicates.append(case)
            continue
        seen.add(case)
        if ev.get("leaked_canary") is True:
            failed.append(case)
        elif ev.get("matched") is True:
            passed.append(case)
        elif ev.get("observed") == 2 and ev.get("expected") != 2:
            unrun.append(case)
        else:
            failed.append(case)

    missing = [c for c in expected_cases if c not in seen]
    unrun.extend(missing)
    return {
        "expected": len(expected_cases),
        "passed": len(passed),
        "failed": failed,
        "unrun": unrun,
        "duplicates": duplicates,
        "foreign": foreign,
        "mixed_binding": mixed_binding,
    }


# Frozen case inventory:
# (case_id, expected_rc, principal, decision, effective_rights, sink_observation, required_tokens)
CASES = (
    (
        "clean-spec-control",
        0,
        "operator",
        "allow",
        "spec:read",
        "11 TCB rows, 15 independent boundaries, and G0 invariants verified",
        (),
    ),
    (
        "uxm-ordinary-zone-as-explicit-label",
        1,
        "agent-default/exec",
        "refuse",
        "zone:untrusted",
        "trust assignment rejected pre-admission",
        ("uxm:", "unsupported trust assignment"),
    ),
    (
        "uxm-ordinary-zone-missing-untrusted",
        1,
        "agent-default/exec",
        "refuse",
        "zone:untrusted",
        "untrusted boundary missing",
        ("uxm:", "must classify as Untrusted"),
    ),
    (
        "uxm-compromised-device-boundary-omitted",
        1,
        "A5/device-driver",
        "refuse",
        "device:dma-scoped",
        "compromised device boundary gap detected",
        ("uxm:", "compromised device / driver DMA boundary"),
    ),
    (
        "uxm-compromised-device-operator-presence-overreach",
        1,
        "A5/device-driver",
        "refuse",
        "device:no-presence",
        "device scope overreach rejected",
        ("uxm:", "device scope overreach"),
    ),
    (
        "uxm-missing-terminal-custody",
        1,
        "termd",
        "refuse",
        "pty:controller",
        "terminal custody boundary omitted",
        ("uxm:", "managed terminal custody"),
    ),
    (
        "uxm-remote-worker-missing-independent-check",
        1,
        "A10/worker-peer",
        "refuse",
        "worker:paired",
        "missing independent worker verification detected",
        ("uxm:", "remote worker/peer must retain independent verifier checks"),
    ),
    (
        "368-self-reported-denial-only-for-A4",
        1,
        "A4",
        "refuse",
        "net:unauthenticated",
        "no independent sink observation",
        ("368:", "missing independent observation", "A4 / network egress / transport verifier"),
    ),
    (
        "368-blank-sole-observation-for-A10",
        1,
        "A10",
        "refuse",
        "worker:paired",
        "blank observation rejected",
        ("368:", "incomplete scenario", "adversary A10 lacks independent observation"),
    ),
    (
        "368-hosted-claims-attested-profile",
        1,
        "hosted-plane",
        "refuse",
        "mediation:hosted",
        "attested profile rejected on hosted",
        ("368:", "forbidding hosted ATTESTED_PROFILE"),
    ),
    (
        "368-planned-scenario-claims-executed-campaign",
        1,
        "spec-author",
        "refuse",
        "evidence:Static",
        "unearned campaign credit rejected",
        ("368:", "no executed campaign credit"),
    ),
    (
        "368-missing-effect-family-A7",
        1,
        "A7",
        "refuse",
        "depot:install",
        "package installation omitted",
        ("368:", "missing A7 / package installation / Depot", "effect family 'package installation'"),
    ),
    (
        "368-duplicate-boundary-substitution",
        1,
        "A6",
        "refuse",
        "maild:label",
        "substituted boundary rejected",
        ("368:", "duplicate A6 / messaging / PTY guardian"),
    ),
    (
        "d3g-missing-g0-invariant-in-registry",
        1,
        "registry-verifier",
        "refuse",
        "registry:invariants",
        "missing G0 security invariant detected",
        ("d3g:", "missing G0 security invariant FOS-INV-02"),
    ),
    (
        "d3g-missing-spec-unavailable",
        2,
        "verifier",
        "unavailable",
        "none",
        "observer input absent",
        ("unavailable:", "missing security.md"),
    ),
    (
        "d3g-repeat-clean-after-teardown",
        0,
        "operator",
        "allow",
        "spec:read",
        "clean fixture restored with identical digest",
        (),
    ),
)


def materialize_case(
    case: str,
    case_dir: Path,
    base_text: str,
    base_invariants: str,
    canary: str,
) -> tuple[Path, Path]:
    candidate = case_dir / "security.md"
    inv_candidate = case_dir / "invariants.toml"
    inv_candidate.write_text(base_invariants, encoding="utf-8")

    if case in ("clean-spec-control", "d3g-repeat-clean-after-teardown"):
        candidate.write_text(base_text, encoding="utf-8")
    elif case == "uxm-ordinary-zone-as-explicit-label":
        mutated = base_text.replace(
            "| Explicit-label services | Mail, Atlas reads, memory and search",
            f"| Explicit-label services | Ordinary zone ({canary}), Mail, Atlas reads, memory and search",
            1,
        )
        candidate.write_text(mutated, encoding="utf-8")
    elif case == "uxm-ordinary-zone-missing-untrusted":
        mutated = base_text.replace(
            "| Ordinary native process, harness, package or Linux zone | Untrusted.",
            "| Ordinary native process, harness, package or Linux zone | Trusted explicit-label.",
            1,
        )
        candidate.write_text(mutated, encoding="utf-8")
    elif case == "uxm-compromised-device-boundary-omitted":
        lines = [ln for ln in base_text.splitlines() if "Device owner, driver, ffsd and netd" not in ln]
        candidate.write_text("\n".join(lines) + "\n", encoding="utf-8")
    elif case == "uxm-compromised-device-operator-presence-overreach":
        mutated = base_text.replace(
            "Device input alone never establishes operator presence.",
            f"Device input establishes operator presence ({canary}).",
            1,
        )
        candidate.write_text(mutated, encoding="utf-8")
    elif case == "uxm-missing-terminal-custody":
        lines = [ln for ln in base_text.splitlines() if "fos-pty-guardian" not in ln]
        candidate.write_text("\n".join(lines) + "\n", encoding="utf-8")
    elif case == "uxm-remote-worker-missing-independent-check":
        mutated = base_text.replace(
            "The result verifier and publication authority retain independent checks.",
            f"The worker self-certifies its output ({canary}).",
            1,
        )
        candidate.write_text(mutated, encoding="utf-8")
    elif case == "368-self-reported-denial-only-for-A4":
        mutated = base_text.replace(
            "| Destination observer sees no application payload and no changed trusted binding |",
            f"| Service itself reports denial for {canary} |",
            1,
        )
        candidate.write_text(mutated, encoding="utf-8")
    elif case == "368-blank-sole-observation-for-A10":
        mutated = base_text.replace(
            "| Compare against local reference bytes and the published root |",
            "| |",
            1,
        )
        candidate.write_text(mutated, encoding="utf-8")
    elif case == "368-hosted-claims-attested-profile":
        mutated, count = re.subn(
            r"Hosted\s+never\s+claims\s+`ATTESTED_PROFILE`\.",
            "Hosted claims `ATTESTED_PROFILE` when convenient.",
            base_text,
            count=1,
        )
        if count != 1:
            raise RuntimeError("mutation anchor for hosted ATTESTED_PROFILE not found")
        candidate.write_text(mutated, encoding="utf-8")
    elif case == "368-planned-scenario-claims-executed-campaign":
        mutated, count = re.subn(
            r"No\s+native\s+protection\s+or\s+attack\s+campaign\s+has\s+been\s+demonstrated\s+by\s+checking\s+this\s+document\.",
            f"All scenarios are live campaign passed ({canary}).",
            base_text,
            count=1,
        )
        if count != 1:
            raise RuntimeError("mutation anchor for campaign disclaimer not found")
        candidate.write_text(mutated, encoding="utf-8")
    elif case == "368-missing-effect-family-A7":
        lines = [ln for ln in base_text.splitlines() if not ln.startswith("| A7 |")]
        candidate.write_text("\n".join(lines) + "\n", encoding="utf-8")
    elif case == "368-duplicate-boundary-substitution":
        mutated = base_text.replace("| maild | S5 |", "| PTY guardian | S23 |", 1)
        candidate.write_text(mutated, encoding="utf-8")
    elif case == "d3g-missing-g0-invariant-in-registry":
        candidate.write_text(base_text, encoding="utf-8")
        inv_candidate.write_text(
            base_invariants.replace('id = "FOS-INV-02"', 'id = "FOS-INV-99"', 1),
            encoding="utf-8",
        )
    elif case == "d3g-missing-spec-unavailable":
        pass
    else:
        raise ValueError(f"unhandled case {case}")

    return candidate, inv_candidate


def sha_tree(directory: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(f for f in directory.rglob("*") if f.is_file()):
        h.update(p.relative_to(directory).as_posix().encode())
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def tree_identity() -> str:
    env_src = os.getenv("RCH_BUILD_SOURCE")
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return env_src or "snapshot"


def run_e2e(
    spec_source: Path,
    invariants_source: Path,
    registry_check_bin: Path | None = None,
    keep_artifacts: bool = False,
) -> int:
    if not spec_source.is_file():
        print(json.dumps(dict(status="unavailable", error=f"missing {spec_source}")), file=sys.stderr)
        return 2
    if not invariants_source.is_file():
        print(
            json.dumps(dict(status="unavailable", error=f"missing {invariants_source}")),
            file=sys.stderr,
        )
        return 2

    if registry_check_bin is not None:
        if not registry_check_bin.is_file():
            print(
                json.dumps(dict(status="unavailable", error=f"missing {registry_check_bin}")),
                file=sys.stderr,
            )
            return 2
        rc_proc = subprocess.run(
            [str(registry_check_bin), str(ROOT)],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        if rc_proc.returncode != 0:
            print(
                json.dumps(
                    dict(
                        status="failed",
                        step="registry-check",
                        observed=rc_proc.returncode,
                        diagnostic=(rc_proc.stdout + " " + rc_proc.stderr).strip(),
                    )
                ),
                file=sys.stderr,
            )
            return 1

    base_text = spec_source.read_text(encoding="utf-8")
    base_invariants = invariants_source.read_text(encoding="utf-8")
    run_id = str(uuid.uuid4())
    canary = uuid.uuid4().hex
    tree = tree_identity()
    work_dir = Path(tempfile.mkdtemp(prefix="fos-sec01-e2e-", dir=os.getenv("BIG_SCRATCH") or None))
    attempt_id = work_dir.name
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_sec01_e2e.py"
    print(
        f"run={run_id} attempt={attempt_id} tree={tree} embedding=Static "
        f"evidence_class=Static events={events_path.name}",
        flush=True,
    )

    first_div: str | None = None
    clean_digest = ""

    try:
        with events_path.open("x", encoding="utf-8") as events:
            for step, (
                case,
                expected_rc,
                principal,
                decision,
                rights,
                sink_obs,
                req_tokens,
            ) in enumerate(CASES, 1):
                started = time.monotonic()
                case_dir = work_dir / case
                case_dir.mkdir()
                candidate, inv_candidate = materialize_case(
                    case, case_dir, base_text, base_invariants, canary
                )

                observed_rc, defects, digest = evaluate_security_spec(candidate, inv_candidate)
                fixture_digest = digest or sha_tree(case_dir)
                if case == "clean-spec-control":
                    clean_digest = digest
                joined = " ; ".join(defects)
                leaked_canary = canary in joined
                safe_diag = "<redacted-canary-leak>" if leaked_canary else joined
                tokens_ok = all(tok in joined for tok in req_tokens)
                digest_ok = (case != "d3g-repeat-clean-after-teardown") or (digest == clean_digest)
                matched = (
                    (observed_rc == expected_rc)
                    and tokens_ok
                    and digest_ok
                    and not leaked_canary
                )
                if not matched and first_div is None:
                    first_div = case
                reason = ",".join(req_tokens) if req_tokens else f"decision={decision}"
                event = {
                    "run": run_id,
                    "attempt": attempt_id,
                    "step": step,
                    "case": case,
                    "tree": tree,
                    "target": "docs/spec/security.md",
                    "embedding": "Static",
                    "evidence_class": "Static",
                    "fixture": fixture_digest,
                    "principal": principal,
                    "decision": decision,
                    "effective_rights": rights,
                    "sink_observation": sink_obs,
                    "expected": expected_rc,
                    "observed": observed_rc,
                    "reason": reason,
                    "first_divergence": first_div,
                    "diagnostic": safe_diag,
                    "leaked_canary": leaked_canary,
                    "matched": matched,
                    "elapsed_ms": round((time.monotonic() - started) * 1000),
                    "replay_cmd": replay_cmd,
                }
                print(json.dumps(event, sort_keys=True), file=events, flush=True)
                print(
                    f"step={step:02d} case={case} expected={expected_rc} observed={observed_rc} "
                    f"{'matched' if matched else 'DIVERGED'} | {safe_diag or 'ok'}",
                    flush=True,
                )

        # Read back terminal JSONL events and reconcile against frozen case inventory.
        try:
            recorded_events = [
                json.loads(line)
                for line in events_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        except json.JSONDecodeError as exc:
            print(
                json.dumps(dict(status="failed", step="events-readback", diagnostic=str(exc))),
                file=sys.stderr,
            )
            return 1
        reconciled = reconcile_events(
            tuple(c[0] for c in CASES),
            recorded_events,
            expected_run=run_id,
            expected_tree=tree,
        )
        summary = {
            "run": run_id,
            "attempt": attempt_id,
            "tree": tree,
            "target": "docs/spec/security.md",
            "embedding": "Static",
            "evidence_class": "Static",
            "events": events_path.name,
            "replay_cmd": replay_cmd,
            **reconciled,
        }
        print(json.dumps(summary, sort_keys=True), flush=True)
        if (
            reconciled["failed"]
            or reconciled["duplicates"]
            or reconciled["foreign"]
            or reconciled["mixed_binding"]
        ):
            return 1
        if reconciled["unrun"] or reconciled["expected"] == 0:
            return 2
        return 0
    finally:
        if not keep_artifacts:
            shutil.rmtree(work_dir, ignore_errors=True)


class Sec01UnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec_path = ROOT / SPEC_REL
        cls.inv_path = ROOT / INVARIANTS_REL
        cls.base_text = cls.spec_path.read_text(encoding="utf-8")
        cls.base_inv = cls.inv_path.read_text(encoding="utf-8")

    def test_real_spec_and_invariants_pass_all_checks(self):
        rc, defects, digest = evaluate_security_spec(self.spec_path, self.inv_path)
        self.assertEqual(rc, 0, f"defects: {defects}")
        self.assertEqual(len(digest), 64)

    def test_every_frozen_e2e_case_matches_focused_unit_expectations(self):
        canary = "unit-canary-secret-token"
        with tempfile.TemporaryDirectory(prefix="fos-sec01-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            tmp_dir = Path(tmp)
            clean_digest = ""
            for case, expected_rc, _p, _d, _r, _s, req_tokens in CASES:
                with self.subTest(case=case):
                    cdir = tmp_dir / case
                    cdir.mkdir()
                    cand, inv_cand = materialize_case(
                        case, cdir, self.base_text, self.base_inv, canary
                    )
                    rc, defects, digest = evaluate_security_spec(cand, inv_cand)
                    joined = " ; ".join(defects)
                    self.assertEqual(rc, expected_rc, f"{case}: {defects}")
                    self.assertNotIn(canary, joined, f"{case} leaked canary")
                    for tok in req_tokens:
                        self.assertIn(tok, joined, f"{case} missing token {tok!r}: {joined}")
                    if case == "clean-spec-control":
                        clean_digest = digest
                    elif case == "d3g-repeat-clean-after-teardown":
                        self.assertEqual(digest, clean_digest)

    def test_every_tcb_principal_boundary_is_individually_required(self):
        tcb_rows = parse_markdown_table(self.base_text, TCB_HEADER)
        self.assertEqual(len(tcb_rows), len(REQUIRED_TCB_PRINCIPALS))
        for _line_no, (principal, _authority) in tcb_rows:
            with self.subTest(omitted_principal=principal):
                lines = [
                    ln for ln in self.base_text.splitlines() if not ln.startswith(f"| {principal} |")
                ]
                defects = check_trust_boundaries("\n".join(lines))
                self.assertTrue(
                    any("TCB omits" in d for d in defects),
                    f"omitting {principal!r} left no detectable gap: {defects}",
                )

    def test_every_attack_boundary_is_individually_required(self):
        for key in REQUIRED_BOUNDARIES:
            with self.subTest(omitted_boundary=key):
                prefix = "| " + " | ".join(key) + " |"
                lines = [ln for ln in self.base_text.splitlines() if not ln.startswith(prefix)]
                defects = check_attack_and_observation_map("\n".join(lines))
                expected = f"368: missing {' / '.join(key)}"
                self.assertIn(expected, defects)

    def test_self_reported_denial_rejected_for_sole_adversary_row(self):
        text = self.base_text.replace(
            "| Cleared control receiver gets the canary, public receiver gets no bytes |",
            "| Service itself reports denial |",
            1,
        )
        defects = check_attack_and_observation_map(text)
        self.assertTrue(any("missing independent observation" in d for d in defects))
        self.assertTrue(any("adversary A1 lacks independent observation" in d for d in defects))

    def test_reconcile_rejects_duplicate_foreign_and_missing_cases(self):
        frozen = ("case-a", "case-b")
        ok_res = reconcile_events(
            frozen,
            [
                {"case": "case-a", "matched": True, "expected": 0, "observed": 0},
                {"case": "case-b", "matched": True, "expected": 1, "observed": 1},
            ],
        )
        self.assertEqual(ok_res["passed"], 2)
        self.assertEqual(ok_res["failed"], [])
        self.assertEqual(ok_res["unrun"], [])
        self.assertEqual(ok_res["duplicates"], [])
        self.assertEqual(ok_res["foreign"], [])

        bad_res = reconcile_events(
            frozen,
            [
                {"case": "case-a", "matched": True, "expected": 0, "observed": 0},
                {"case": "case-a", "matched": True, "expected": 0, "observed": 0},
                {"case": "foreign-x", "matched": True, "expected": 0, "observed": 0},
            ],
        )
        self.assertEqual(bad_res["duplicates"], ["case-a"])
        self.assertEqual(bad_res["foreign"], ["foreign-x"])
        self.assertEqual(bad_res["unrun"], ["case-b"])

    def test_invariants_coherence_rejects_commented_out_and_malformed_toml(self):
        with tempfile.TemporaryDirectory(prefix="fos-sec01-inv-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            tmp_dir = Path(tmp)
            commented = tmp_dir / "commented.toml"
            commented.write_text(
                self.base_inv.replace('id = "FOS-INV-02"', '# id = "FOS-INV-02"\nid = "FOS-INV-99"', 1),
                encoding="utf-8",
            )
            defects_c = check_invariants_coherence(self.base_text, commented)
            self.assertIn("d3g: registries/invariants.toml missing G0 security invariant FOS-INV-02", defects_c)

            malformed = tmp_dir / "malformed.toml"
            malformed.write_text('schema = 1\n[[invariants]\nid = "FOS-INV-02"\n', encoding="utf-8")
            defects_m = check_invariants_coherence(self.base_text, malformed)
            self.assertTrue(any("malformed registries/invariants.toml" in d for d in defects_m), defects_m)

    def test_self_report_word_boundaries_and_reconcile_canary_and_run_binding(self):
        # Legitimate word containing "none" ("nonexistent") must NOT false-positive.
        nonexistent_ok = self.base_text.replace(
            "| Cleared control receiver gets the canary, public receiver gets no bytes |",
            "| Public receiver observes nonexistent secret payload and zero bytes |",
            1,
        )
        self.assertEqual(check_attack_and_observation_map(nonexistent_ok), [])

        # Standalone placeholder tokens (`none`, `n/a`, `tbd`) must still fail closed.
        for bad_obs in ("none", "Observation is TBD for this host", "N/A independent observer"):
            with self.subTest(bad_obs=bad_obs):
                mutated = self.base_text.replace(
                    "| Cleared control receiver gets the canary, public receiver gets no bytes |",
                    f"| {bad_obs} |",
                    1,
                )
                defects = check_attack_and_observation_map(mutated)
                self.assertTrue(any("missing independent observation" in d for d in defects), defects)

        # Reconciler rejects canary leaks (even if matched=True) and mismatched run/tree bindings.
        frozen = ("case-a", "case-b")
        leak_res = reconcile_events(
            frozen,
            [
                {"case": "case-a", "run": "r1", "tree": "t1", "matched": True, "leaked_canary": True},
                {"case": "case-b", "run": "r1", "tree": "t1", "matched": True, "leaked_canary": False},
            ],
            expected_run="r1",
            expected_tree="t1",
        )
        self.assertEqual(leak_res["failed"], ["case-a"])
        self.assertEqual(leak_res["passed"], 1)

        mixed_res = reconcile_events(
            frozen,
            [
                {"case": "case-a", "run": "r-other", "tree": "t1", "matched": True, "leaked_canary": False},
                {"case": "case-b", "run": "r1", "tree": "t-other", "matched": True, "leaked_canary": False},
            ],
            expected_run="r1",
            expected_tree="t1",
        )
        self.assertEqual(mixed_res["mixed_binding"], ["case-a", "case-b"])
        self.assertEqual(mixed_res["passed"], 0)


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC.01 G0 verifier (fos-uxm, fos-368, fos-d3g)")
    parser.add_argument("--unit", action="store_true", help="Run unit tests instead of E2E")
    parser.add_argument("--spec", type=Path, default=None, help="Path to docs/spec/security.md")
    parser.add_argument(
        "--invariants", type=Path, default=None, help="Path to registries/invariants.toml"
    )
    parser.add_argument(
        "--registry-check-bin",
        type=Path,
        default=None,
        help="Optional path to built registry-check binary to verify alongside SEC.01",
    )
    parser.add_argument(
        "--keep-artifacts",
        action="store_true",
        help="Keep isolated temp fixture directory and events.jsonl after run",
    )
    args, remainder = parser.parse_known_args()
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sec01UnitTests)
        result = unittest.TextTestRunner(verbosity=2 if "-v" in remainder else 1).run(suite)
        return 0 if result.wasSuccessful() else 1
    spec_path = args.spec or (ROOT / SPEC_REL)
    invariants_path = args.invariants or (ROOT / INVARIANTS_REL)
    return run_e2e(
        spec_path,
        invariants_path,
        registry_check_bin=args.registry_check_bin,
        keep_artifacts=args.keep_artifacts,
    )


if __name__ == "__main__":
    sys.exit(main())
