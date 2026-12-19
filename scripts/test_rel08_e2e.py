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
SOURCE = ROOT / "nerve" / "lease.nerve"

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


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.08 G3 unit and E2E harness")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--e2e", action="store_true")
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
        return run_e2e(args.bin.resolve(), args.tree)
    return 0


if __name__ == "__main__":
    sys.exit(main())
