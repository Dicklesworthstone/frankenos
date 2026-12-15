#!/usr/bin/env python3
"""REL.08 G3 (fos-rke9l: fos-hv4, fos-v6r, fos-285) integrated unit + E2E harness.

Prerequisites:
  - Python 3.11+ (stdlib only)
  - Repository Nerve definitions under `nerve/lease.nerve`

Invocation:
  python3 -IB scripts/test_rel08_e2e.py [--unit] [--e2e]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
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

FROZEN_CASES: tuple[tuple[str, list[str], int, str], ...] = (
    ("fos-hv4-nerve-reference-in-sync", ["check-ref", "--mutate", "none"], 0, "ReferenceInSync"),
    ("fos-hv4-renamed-nerve-arg-stale-doc-rejected", ["check-ref", "--mutate", "rename-arg-stale-doc"], 1, "ReferenceSyntaxDrift"),
    ("fos-v6r-alias-collision-rejected", ["check-ref", "--mutate", "alias-collision"], 1, "AliasCollision"),
    ("fos-v6r-non-r0-typo-alias-rejected", ["check-ref", "--mutate", "non-r0-alias"], 1, "NonR0IntentCorrectionForbidden"),
    ("fos-v6r-clean-manual-examples-pass", ["check-manual", "--mutate", "none"], 0, "ManualExamplesVerified"),
    ("fos-v6r-renamed-option-stale-manual-rejected", ["check-manual", "--mutate", "renamed-option"], 1, "StaleManualExample"),
    ("fos-v6r-write-command-typo-refused", ["check-manual", "--mutate", "write-typo-refused"], 1, "StaleManualExample"),
    ("fos-285-missing-nerve-did-not-run-exit-2", ["check-ref", "--nerve", "/nonexistent/missing.nerve"], 2, "MissingNerveInput"),
)


class Rel08UnitTests(unittest.TestCase):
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

    def test_fos_v6r_intent_correction_and_stale_manual_rejection(self) -> None:
        nerve_path = ROOT / "nerve" / "lease.nerve"
        parsed = rel08.parse_nerve_text(nerve_path.read_text(encoding="utf-8"), "lease.nerve")
        ref = rel08.render_command_reference(parsed)

        # Unique edit-distance-1 R0 typo alias admitted; collision or R1/R2 rejected!
        self.assertEqual(rel08.check_typo_alias_policy(ref, {"lst": "list"})["status"], "passed")
        self.assertEqual(rel08.check_typo_alias_policy(ref, {"show": "list"})["code"], "AliasCollision")
        self.assertEqual(rel08.check_typo_alias_policy(ref, {"revok": "revoke"})["code"], "NonR0IntentCorrectionForbidden")

        # Manual example with renamed option fails with actual exit status & stale instruction!
        stale = rel08.run_manual_examples_in_isolated_profile(
            nerve_path,
            ["fos lease acquire --dir ws-1 --renamed-path src/net --reason x"],
        )
        self.assertEqual(stale["status"], "failed")
        self.assertEqual(stale["code"], "StaleManualExample")
        self.assertEqual(stale["stale_failures"][0]["actual_exit_status"], 2)
        self.assertIn("--renamed-path", stale["stale_failures"][0]["stale_instruction"])


def run_e2e() -> int:
    run_id = f"rel08-{uuid.uuid4().hex[:10]}"
    canary = f"REL08_CANARY_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    attempt_digests: list[str] = []

    for attempt in (1, 2):
        step_digests: list[str] = []
        for step, (case_id, cli_args, exp_rc, exp_code) in enumerate(FROZEN_CASES, start=1):
            env = os.environ.copy()
            env["FOS_REL08_CANARY"] = canary
            t0 = time.monotonic()
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), *cli_args],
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
            elif case_id == "fos-v6r-renamed-option-stale-manual-rejected":
                sf = payload.get("stale_failures") or []
                if not sf or sf[0].get("actual_exit_status") != 2 or "--old-subtree" not in sf[0].get("stale_instruction", ""):
                    divergence = "missing stale instruction or exit status details"

            step_digests.append(hashlib.sha256(f"{case_id}:{proc.returncode}:{obs_code}".encode()).hexdigest())
            events.append({
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": step,
                "case": case_id,
                "evidence_class": "Hosted",
                "expected": {"exit": exp_rc, "code": exp_code},
                "observed": {"exit": proc.returncode, "code": obs_code},
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": "python3 -IB scripts/check_rel08.py " + " ".join(cli_args),
            })
        attempt_digests.append(hashlib.sha256(":".join(step_digests).encode()).hexdigest())

    det_ok = len(attempt_digests) == 2 and attempt_digests[0] == attempt_digests[1]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    summary = {
        "run": run_id,
        "evidence_class": "Hosted",
        "qualifies_g3_release": False,
        "attempts": 2,
        "cases_total": len(events),
        "cases_passed": len(events) - failed,
        "cases_failed": failed,
        "deterministic_attempts_match": det_ok,
        "status": "passed" if (failed == 0 and det_ok) else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if (failed == 0 and det_ok) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.08 G3 unit and E2E harness")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--e2e", action="store_true")
    args = parser.parse_args()
    if not args.unit and not args.e2e:
        args.unit = True
        args.e2e = True
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel08UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if args.e2e:
        return run_e2e()
    return 0


if __name__ == "__main__":
    sys.exit(main())
