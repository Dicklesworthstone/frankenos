#!/usr/bin/env python3
"""REL.08 G3 (fos-rke9l: fos-hv4, fos-v6r, fos-285) integrated unit + E2E harness.

Prerequisites:
  - Python 3.11+ (stdlib only)
  - Repository Nerve definitions under `nerve/lease.nerve`

Invocation:
  python3 -IB scripts/test_rel08_e2e.py --bin PATH_TO_NERVEC [--unit] [--e2e]

Each attempt creates private scratch directories and a new service. Closing
the lifetime pipe tears down the service. The scratch inputs remain for replay.
The reference unit covers fos-hv4. The command and alias unit covers fos-v6r.
The repeated subprocess matrix below joins both and includes missing inputs.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
import platform
from pathlib import Path
import subprocess
import sys
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_rel08 as rel08  # noqa: E402

CHECKER = ROOT / "scripts" / "check_rel08.py"
MANUAL = ROOT / "docs" / "spec" / "nerve.md"
README = ROOT / "README.md"
NERVE_DIR = ROOT / "nerve"
SOURCE = NERVE_DIR / "lease.nerve"

# Frozen fos-i8poc installed-reference & full-manual E2E matrix (separate from fos-rke9l 12-case matrix
# so existing agt01.rs `cases_passed == 24` contract stays 100% intact while --suite installed|all runs all).
INSTALLED_FROZEN_CASES: tuple[tuple[str, list[str], int, str], ...] = (
    ("fos-i8poc-installed-all-shipped-interfaces-clean", ["check-installed", "--mutate", "none"], 0, "InstalledReferenceVerified"),
    ("fos-i8poc-missing-whole-interface-rejected", ["check-installed", "--mutate", "missing-interface"], 1, "MissingInterface"),
    ("fos-i8poc-added-method-rejected", ["check-installed", "--mutate", "added-method"], 1, "AddedMethod"),
    ("fos-i8poc-changed-default-rejected", ["check-installed", "--mutate", "changed-default"], 1, "DefaultMismatch"),
    ("fos-i8poc-stale-error-code-rejected", ["check-installed", "--mutate", "stale-error-code"], 1, "StaleErrorCode"),
    ("fos-i8poc-renamed-alias-rejected", ["check-installed", "--mutate", "renamed-alias"], 1, "RenamedAlias"),
    ("fos-i8poc-hidden-command-leak-rejected", ["check-installed", "--mutate", "hidden-leak"], 1, "HiddenCommandLeaked"),
    ("fos-i8poc-stale-installed-bundle-after-source-change", ["check-installed", "--mutate", "source-changed-stale-install"], 1, "StaleInstalledBundle"),
    ("fos-i8poc-full-manual-and-refusal-controls-pass", ["check-full-manual", "--mutate", "none"], 0, "FullManualVerified"),
    ("fos-i8poc-hidden-manual-heading-denominator-protected", ["check-full-manual", "--mutate", "hide-heading"], 1, "DenominatorShrinkage"),
    ("fos-i8poc-deleted-manual-example-denominator-protected", ["check-full-manual", "--mutate", "delete-example"], 1, "DenominatorShrinkage"),
    ("fos-i8poc-noop-success-without-work-rejected", ["check-full-manual", "--mutate", "noop-success"], 1, "NoOpSuccessClaim"),
    ("fos-i8poc-silent-g1-sample-substitution-rejected", ["check-full-manual", "--mutate", "silent-g1-substitution"], 1, "SilentBackendSubstitution"),
    ("fos-i8poc-missing-nerve-dir-did-not-run", ["check-installed", "--nerve-dir", "/nonexistent/nerve"], 2, "MissingNerveInput"),
    ("fos-i8poc-missing-binary-did-not-run", ["check-installed"], 2, "MissingExternalCliBinary"),
)

FROZEN_CASES: tuple[tuple[str, list[str], int, str], ...] = (
    ("fos-hv4-nerve-reference-in-sync", ["check-ref", "--mutate", "none"], 0, "ReferenceInSync"),
    ("fos-hv4-renamed-nerve-arg-stale-doc-rejected", ["check-ref", "--mutate", "rename-arg-stale-doc"], 1, "ReferenceSyntaxDrift"),
    ("fos-v6r-alias-collision-rejected", ["check-ref", "--mutate", "alias-collision"], 1, "AliasCollision"),
    ("fos-v6r-non-r0-typo-alias-rejected", ["check-ref", "--mutate", "non-r0-alias"], 1, "NonR0IntentCorrectionForbidden"),
    ("fos-v6r-clean-manual-examples-pass", ["check-manual", "--mutate", "none"], 0, "ManualExamplesVerified"),
    ("fos-v6r-renamed-option-stale-manual-rejected", ["check-manual", "--mutate", "renamed-option"], 1, "StaleManualExample"),
    ("fos-v6r-write-command-typo-refused", ["check-manual", "--mutate", "write-typo-refused"], 1, "StaleManualExample"),
    ("fos-285-missing-nerve-did-not-run-exit-2", ["check-ref", "--nerve", "/nonexistent/missing.nerve"], 2, "MissingNerveInput"),
    ("fos-v6r-nondiscovery-read-typo-refused", ["check-manual", "--mutate", "read-typo"], 1, "StaleManualExample"),
    ("fos-v6r-live-revoke-refused", ["check-manual", "--mutate", "live-revoke"], 1, "StaleManualExample"),
    ("fos-285-missing-binary", ["check-manual"], 2, "MissingExternalCliBinary"),
    ("fos-285-missing-manual", ["check-manual", "--manual", "/nonexistent/missing.md"], 2, "MissingManual"),
)


class Rel08UnitTests(unittest.TestCase):
    binary: Path

    def test_fos_hv4_nerve_parse_and_drift_detection(self) -> None:
        nerve_text = (ROOT / "nerve" / "lease.nerve").read_text(encoding="utf-8")
        parsed = rel08.parse_nerve_text(nerve_text, "lease.nerve")
        self.assertEqual(parsed["interface"], "fos.lease")
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(len(parsed["methods"]), 4)

        ref1 = rel08.render_command_reference(parsed)
        ref2 = rel08.render_command_reference(parsed)
        self.assertEqual(ref1["reference_digest"], ref2["reference_digest"])

        ok = rel08.verify_reference_matches_nerve(nerve_text, ref1, "lease.nerve")
        self.assertEqual(ok["status"], "passed")

        # Change versioned Nerve argument while keeping old reference -> ReferenceSyntaxDrift!
        mutated = nerve_text.replace("expected_token: u64", "fence_epoch: u64", 1)
        drift = rel08.verify_reference_matches_nerve(mutated, ref1, "lease.nerve")
        self.assertEqual(drift["status"], "failed")
        self.assertEqual(drift["code"], "ReferenceSyntaxDrift")
        self.assertIn("--fence-epoch", drift["drifts"][0]["missing_documented_flags"])
        self.assertIn("--expected-token", drift["drifts"][0]["stale_documented_flags"])
        for source, reference in [
            (nerve_text.replace("Duration = 30m", "Duration = 5m"), ref1),
            (nerve_text, dict(ref1, interface="other.lease")),
            (nerve_text, dict(ref1, noun="other")),
        ]:
            self.assertEqual(rel08.verify_reference_matches_nerve(source, reference, "lease.nerve")["code"],
                             "ReferenceSyntaxDrift")
        changed = dict(ref1, markdown=ref1["markdown"].replace("--rel-path", "--obsolete"))
        self.assertEqual(rel08.verify_reference_matches_nerve(nerve_text, changed, "lease.nerve")["status"], "failed")
        self.assertEqual(
            rel08.verify_reference_matches_nerve(nerve_text, dict(ref1, version=True), "lease.nerve")["code"],
            "ReferenceSyntaxDrift",
        )
        self.assertEqual(
            rel08.verify_reference_matches_nerve(nerve_text, dict(ref1, methods=None), "lease.nerve")["code"],
            "ReferenceSyntaxDrift",
        )
        real = rel08.check_generated_reference(self.binary, SOURCE, None, False)
        self.assertEqual(real["methods_verified"], 4)
        renamed = rel08.check_generated_reference(self.binary, SOURCE, None, True)
        self.assertIn("reference.md", renamed["different"])
        self.assertIn("cli_surface.json", renamed["different"])
        self.assertEqual(renamed["drifts"][0]["missing_documented_flags"], ["--subtree-path"])

    def test_fos_v6r_intent_correction_and_stale_manual_rejection(self) -> None:
        nerve_path = ROOT / "nerve" / "lease.nerve"
        parsed = rel08.parse_nerve_text(nerve_path.read_text(encoding="utf-8"), "lease.nerve")
        ref = rel08.render_command_reference(parsed)

        public = {"methods": {"capabilities": {"effect": "R0", "local_r0_discovery": True}}}
        self.assertEqual(rel08.check_typo_alias_policy(public, {"capabilitie": "capabilities"})["status"], "passed")
        fake_public = {"methods": {"capabilities": {"effect": "R0", "local_r0_discovery": "false"}}}
        self.assertEqual(rel08.check_typo_alias_policy(fake_public, {"capabilitie": "capabilities"})["code"], "NotPublicDiscovery")
        self.assertEqual(rel08.check_typo_alias_policy(ref, {"lst": "list"})["code"], "NotPublicDiscovery")
        self.assertEqual(rel08.check_typo_alias_policy(ref, {"show": "list"})["code"], "AliasCollision")
        self.assertEqual(rel08.check_typo_alias_policy(ref, {"revok": "revoke"})["code"], "NonR0IntentCorrectionForbidden")

        # Manual example with renamed option fails with actual exit status & stale instruction!
        examples = rel08.manual_examples(MANUAL)
        self.assertEqual(len(examples), 5)
        for original, replacement in [
            ('"$KEY"', "'$KEY'"), ('"$KEY"', "private-literal"), ('"$KEY"', "$KEY"),
            ('"$SOCKET"', "'$SOCKET'"), ('"$SOCKET"', "$SOCKET"),
            ('--idempotency-key "$KEY"', "--idempotency-key=private-literal"),
        ]:
            broken = examples.copy()
            broken[2] = broken[2].replace(original, replacement)
            denied = rel08.run_manual_examples_in_isolated_profile(nerve_path, broken, binary=self.binary)
            self.assertEqual(denied["code"], "InvalidManualBinding")
            self.assertNotIn("private-literal", json.dumps(denied))
        self.assertEqual(rel08.run_manual_examples_in_isolated_profile(nerve_path, [], binary=self.binary)["status"], "failed")
        examples[1] = examples[1].replace("--rel-path", "--renamed-path")
        stale = rel08.run_manual_examples_in_isolated_profile(nerve_path, examples, binary=self.binary)
        self.assertEqual(stale["status"], "failed")
        self.assertEqual(stale["code"], "StaleManualExample")
        self.assertEqual(stale["stale_failures"][0]["actual_exit_status"], 2)
        self.assertIn("--renamed-path", stale["stale_failures"][0]["stale_instruction"])

    def test_fos_i8poc_full_shipped_inventory_and_negative_controls(self) -> None:
        # Discover and independently parse ALL shipped Nerve definitions (lease + workspace + plane = 104 methods).
        files = rel08.discover_shipped_nerve_files(NERVE_DIR)
        names = {p.name for p in files}
        self.assertTrue(rel08.SHIPPED_NERVE_MINIMUM.issubset(names))
        parsed = [rel08.parse_nerve_interface(p.read_text(encoding="utf-8"), p.name) for p in files]
        by_iface = {p["interface_version"]: p for p in parsed}
        self.assertEqual(len(by_iface["fos.lease@1"]["methods"]), 4)
        self.assertEqual(len(by_iface["fos.workspace@3"]["methods"]), 39)
        self.assertEqual(len(by_iface["fos.plane@1"]["methods"]), 61)
        self.assertGreaterEqual(sum(len(p["methods"]) for p in parsed), 104)

        # Clean full installed reference outside source checkout + broad/narrow toon/json/human discovery.
        clean = rel08.reconcile_installed_reference(self.binary, NERVE_DIR, mutate="none")
        self.assertEqual(clean["status"], "passed", json.dumps(clean, indent=2))
        self.assertEqual(clean["code"], "InstalledReferenceVerified")
        self.assertEqual(clean["offline_check"], "InstalledBundleOfflineClean")
        self.assertGreaterEqual(clean["interfaces_verified"], 3)
        self.assertGreaterEqual(clean["methods_verified"], 104)
        self.assertIs(clean["qualifies_g3_release"], False)

        # Planted negative controls required by fos-i8poc acceptance criteria.
        for mutation, expected_code in (
            ("missing-interface", "MissingInterface"),
            ("added-method", "AddedMethod"),
            ("changed-default", "DefaultMismatch"),
            ("stale-error-code", "StaleErrorCode"),
            ("renamed-alias", "RenamedAlias"),
            ("hidden-leak", "HiddenCommandLeaked"),
            ("source-changed-stale-install", "StaleInstalledBundle"),
        ):
            bad = rel08.reconcile_installed_reference(self.binary, NERVE_DIR, mutate=mutation)
            self.assertEqual(bad["status"], "failed", f"{mutation} unexpectedly passed: {bad}")
            self.assertEqual(bad["code"], expected_code, f"{mutation} returned wrong code: {bad}")

    def test_fos_i8poc_full_manual_and_denominator_protection(self) -> None:
        clean = rel08.check_full_manual(self.binary, SOURCE, MANUAL, README, mutate="none")
        self.assertEqual(clean["status"], "passed", json.dumps(clean, indent=2))
        self.assertEqual(clean["code"], "FullManualVerified")
        self.assertTrue(clean["refused_example_verified"])
        self.assertTrue(clean["independent_postcondition_verified"])
        self.assertTrue(clean["backend_binding_verified"])
        self.assertIs(clean["qualifies_g3_release"], False)

        for mutation, expected_code in (
            ("hide-heading", "DenominatorShrinkage"),
            ("delete-example", "DenominatorShrinkage"),
            ("noop-success", "NoOpSuccessClaim"),
            ("silent-g1-substitution", "SilentBackendSubstitution"),
        ):
            bad = rel08.check_full_manual(self.binary, SOURCE, MANUAL, README, mutate=mutation)
            self.assertEqual(bad["status"], "failed", f"{mutation} unexpectedly passed: {bad}")
            self.assertEqual(bad["code"], expected_code, f"{mutation} returned wrong code: {bad}")


def run_e2e(binary: Path, tree: str | None) -> int:
    run_id = f"rel08-{uuid.uuid4().hex[:10]}"
    canary = f"REL08_CANARY_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    attempt_digests: list[str] = []
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    fixture = hashlib.sha256(SOURCE.read_bytes() + b"\0" + MANUAL.read_bytes()).hexdigest()
    expected = Counter((f"attempt-{a}", name) for a in (1, 2) for name, *_ in FROZEN_CASES)
    if len(expected) != 24 or any(n != 1 for n in expected.values()):
        raise ValueError("incomplete or duplicated REL.08 case inventory")

    for attempt in (1, 2):
        step_digests: list[str] = []
        for step, (case_id, cli_args, exp_rc, exp_code) in enumerate(FROZEN_CASES, start=1):
            env = os.environ.copy()
            env["FOS_REL08_CANARY"] = canary
            t0 = time.monotonic()
            binary_args = [] if case_id == "fos-285-missing-binary" else ["--bin", str(binary)]
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), *cli_args, *binary_args],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
            divergence: str | None = None
            obs_code = None
            try:
                payload = json.loads(proc.stdout.decode("utf-8"))
                obs_code = payload.get("code")
            except (ValueError, UnicodeDecodeError):
                payload = None
            if leaked:
                divergence = "canary leaked"
            elif proc.returncode != exp_rc:
                divergence = f"expected exit {exp_rc}, observed {proc.returncode}"
            elif payload is None:
                divergence = "invalid JSON payload"
            elif obs_code != exp_code:
                divergence = f"expected code {exp_code}, observed {obs_code}"
            elif payload.get("qualifies_g3_release") is not False:
                divergence = "qualifies_g3_release must remain false"
            elif payload.get("status") != {0: "passed", 1: "failed", 2: "did-not-run"}[exp_rc]:
                divergence = "verdict disagrees with process status"
            elif exp_code == "ReferenceInSync" and payload.get("methods_verified") != 4:
                divergence = "incomplete reference inventory"
            elif exp_code == "ReferenceSyntaxDrift" and "reference.md" not in payload.get("different", []):
                divergence = "mutation did not change the generated reference"
            elif exp_code == "ManualExamplesVerified" and payload.get("examples_passed") != 5:
                divergence = "the full manual did not execute"
            elif exp_code == "StaleManualExample" and (len(payload.get("stale_failures", [])) != 1
                    or payload["stale_failures"][0]["actual_exit_status"] != (15 if case_id.endswith("live-revoke-refused") else 2)):
                divergence = "unexpected manual refusal count or exit"
            elif case_id == "fos-v6r-renamed-option-stale-manual-rejected":
                sf = payload.get("stale_failures") or []
                if not sf or sf[0].get("actual_exit_status") != 2 or "--old-subtree" not in sf[0].get("stale_instruction", ""):
                    divergence = "missing stale instruction or exit status details"

            step_digests.append(hashlib.sha256(proc.stdout).hexdigest())
            events.append({
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": step,
                "case": case_id,
                "fixture_sha256": fixture,
                "evidence_class": "Hosted",
                "expected": {"exit": exp_rc, "code": exp_code},
                "observed": {"exit": proc.returncode, "code": obs_code},
                "details": {k: payload[k] for k in ("reference_digest", "documented_digest", "expected_digest",
                            "different", "drifts", "examples_passed", "stale_failures") if payload and k in payload},
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": "python3 -IB scripts/check_rel08.py " + " ".join(cli_args)
                              + (" --bin PATH_TO_NERVEC" if binary_args else ""),
            })
        attempt_digests.append(hashlib.sha256(":".join(step_digests).encode()).hexdigest())

    det_ok = len(attempt_digests) == 2 and attempt_digests[0] == attempt_digests[1]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    seen = Counter((e["attempt"], e["case"]) for e in events)
    gaps = sorted((expected - seen).elements())
    unexpected = sorted((seen - expected).elements())
    passed = failed == 0 and det_ok and not gaps and not unexpected and len(events) == 24
    summary = {
        "run": run_id,
        "target": f"{platform.machine()}-{sys.platform}",
        "tree": tree,
        "binary_sha256": binary_hash,
        "fixture_sha256": fixture,
        "evidence_class": "Hosted",
        "qualifies_g3_release": False,
        "attempts": 2,
        "cases_expected": len(expected),
        "cases_unrun": len(gaps),
        "missing": gaps,
        "unexpected_or_duplicate": unexpected,
        "cases_total": len(events),
        "cases_passed": len(events) - failed,
        "cases_failed": failed,
        "deterministic_attempts_match": det_ok,
        "status": "passed" if passed else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if passed else 1


def run_installed_e2e(binary: Path, tree: str | None) -> int:
    """Run the frozen fos-i8poc installed-reference & full-manual E2E matrix (2 deterministic attempts)."""
    run_id = f"rel08-i8poc-{uuid.uuid4().hex[:10]}"
    canary = f"REL08_I8POC_CANARY_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    attempt_digests: list[str] = []
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    h = hashlib.sha256()
    for p in (*rel08.discover_shipped_nerve_files(NERVE_DIR), MANUAL, README):
        if p.is_file():
            h.update(p.name.encode("utf-8") + b"\0" + p.read_bytes() + b"\0")
    fixture = h.hexdigest()

    expected = Counter((f"attempt-{a}", name) for a in (1, 2) for name, *_ in INSTALLED_FROZEN_CASES)
    expected_total = len(INSTALLED_FROZEN_CASES) * 2
    if len(expected) != expected_total or any(n != 1 for n in expected.values()):
        raise ValueError("incomplete or duplicated fos-i8poc case inventory")

    for attempt in (1, 2):
        step_digests: list[str] = []
        for step, (case_id, cli_args, exp_rc, exp_code) in enumerate(INSTALLED_FROZEN_CASES, start=1):
            env = os.environ.copy()
            env["FOS_REL08_CANARY"] = canary
            t0 = time.monotonic()
            binary_args = [] if case_id == "fos-i8poc-missing-binary-did-not-run" else ["--bin", str(binary)]
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), *cli_args, *binary_args],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                timeout=60,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
            divergence: str | None = None
            obs_code = None
            try:
                payload = json.loads(proc.stdout.decode("utf-8"))
                obs_code = payload.get("code")
            except (ValueError, UnicodeDecodeError):
                payload = None
            if leaked:
                divergence = "canary leaked"
            elif proc.returncode != exp_rc:
                divergence = f"expected exit {exp_rc}, observed {proc.returncode}"
            elif payload is None:
                divergence = "invalid JSON payload"
            elif obs_code != exp_code:
                divergence = f"expected code {exp_code}, observed {obs_code}"
            elif payload.get("qualifies_g3_release") is not False:
                divergence = "qualifies_g3_release must remain false"
            elif payload.get("status") != {0: "passed", 1: "failed", 2: "did-not-run"}[exp_rc]:
                divergence = "verdict disagrees with process status"
            elif exp_code == "InstalledReferenceVerified" and (
                payload.get("interfaces_verified", 0) < 3 or payload.get("methods_verified", 0) < 104
            ):
                divergence = "incomplete installed interface or method coverage"
            elif exp_code == "FullManualVerified" and payload.get("examples_passed", 0) < 7:
                divergence = "incomplete full manual execution"

            # Canonicalize deterministic fields (strip temp path variations in offline check if any).
            det_basis = json.dumps(
                {
                    "rc": proc.returncode,
                    "status": payload.get("status") if payload else None,
                    "code": obs_code,
                    "interfaces_verified": payload.get("interfaces_verified") if payload else None,
                    "methods_verified": payload.get("methods_verified") if payload else None,
                    "per_interface_counts": payload.get("per_interface_counts") if payload else None,
                    "input_digests": payload.get("input_digests") if payload else None,
                    "examples_passed": payload.get("examples_passed") if payload else None,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            step_digests.append(hashlib.sha256(det_basis.encode("utf-8")).hexdigest())
            events.append({
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": step,
                "case": case_id,
                "fixture_sha256": fixture,
                "evidence_class": "Hosted",
                "expected": {"exit": exp_rc, "code": exp_code},
                "observed": {"exit": proc.returncode, "code": obs_code},
                "details": {
                    k: payload[k]
                    for k in (
                        "interfaces_verified",
                        "methods_verified",
                        "per_interface_counts",
                        "input_digests",
                        "installed_manifest_sha256",
                        "offline_check",
                        "examples_passed",
                        "first_divergence",
                    )
                    if payload and k in payload
                },
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": "python3 -IB scripts/check_rel08.py " + " ".join(cli_args)
                              + (" --bin PATH_TO_NERVEC" if binary_args else ""),
            })
        attempt_digests.append(hashlib.sha256(":".join(step_digests).encode()).hexdigest())

    det_ok = len(attempt_digests) == 2 and attempt_digests[0] == attempt_digests[1]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    seen = Counter((e["attempt"], e["case"]) for e in events)
    gaps = sorted((expected - seen).elements())
    unexpected = sorted((seen - expected).elements())
    passed = failed == 0 and det_ok and not gaps and not unexpected and len(events) == expected_total
    summary = {
        "run": run_id,
        "suite": "fos-i8poc-installed",
        "target": f"{platform.machine()}-{sys.platform}",
        "tree": tree,
        "binary_sha256": binary_hash,
        "fixture_sha256": fixture,
        "evidence_class": "Hosted",
        "qualifies_g3_release": False,
        "attempts": 2,
        "cases_expected": len(expected),
        "cases_unrun": len(gaps),
        "missing": gaps,
        "unexpected_or_duplicate": unexpected,
        "cases_total": len(events),
        "cases_passed": len(events) - failed,
        "cases_failed": failed,
        "deterministic_attempts_match": det_ok,
        "status": "passed" if passed else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.08 G3 unit and E2E harness")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--e2e", action="store_true")
    parser.add_argument(
        "--suite",
        choices=("rke9l", "installed", "all"),
        default="rke9l",
        help="E2E suite: rke9l (24-case agt01 contract), installed (30-case fos-i8poc matrix), or all",
    )
    parser.add_argument("--bin", type=Path)
    parser.add_argument("--tree", default=os.environ.get("FOS_REL08_TREE"))
    args = parser.parse_args()
    if not args.bin or not args.bin.is_file() or not os.access(args.bin, os.X_OK) or not SOURCE.is_file() or not MANUAL.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MissingPrerequisite", "cases_unrun": 24,
                          "cases_passed": 0, "qualifies_g3_release": False}))
        return 2
    Rel08UnitTests.binary = args.bin.resolve()
    if not args.unit and not args.e2e:
        args.unit = True
        args.e2e = True
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel08UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if args.e2e:
        if args.suite == "rke9l":
            return run_e2e(args.bin.resolve(), args.tree)
        if args.suite == "installed":
            return run_installed_e2e(args.bin.resolve(), args.tree)
        rc1 = run_e2e(args.bin.resolve(), args.tree)
        rc2 = run_installed_e2e(args.bin.resolve(), args.tree)
        return 0 if (rc1 == 0 and rc2 == 0) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
