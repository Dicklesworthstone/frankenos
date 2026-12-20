#!/usr/bin/env python3
"""SEC.09 G2 readiness (fos-4chd2: fos-xzlj, fos-uvkq, fos-rlog) integrated unit + E2E harness.

Prerequisites:
  - Python 3.11+ (stdlib only)

Invocation:
  python3 -IB scripts/test_sec09_e2e.py [--unit] [--e2e]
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
import check_sec09 as sec09  # noqa: E402

CHECKER = ROOT / "scripts" / "check_sec09.py"

FROZEN_CASES: tuple[tuple[str, str, int, str, bool], ...] = (
    ("fos-4chd2-clean-two-phase-sealed-admission", "none", 0, "SealedExecutableAdmitted", True),
    ("fos-xzlj-changed-interpreter-digest-refused", "changed-interpreter-digest", 1, "InterpreterDigestMismatch", False),
    ("fos-xzlj-changed-artifact-digest-refused", "changed-artifact-digest", 1, "ArtifactDigestMismatch", False),
    ("fos-xzlj-revoked-release-key-refused", "revoked-release-key", 1, "RevokedSigningKey", False),
    ("fos-xzlj-rollback-floor-violation-refused", "rollback-floor-violation", 1, "RollbackFloorViolation", False),
    ("fos-uvkq-replaced-sealed-generation-refused", "replaced-sealed-generation", 1, "StaleSealedGeneration", False),
    ("fos-uvkq-writable-dma-alias-refused", "writable-dma-alias", 1, "WritableAliasAtMapping", False),
    ("fos-uvkq-wx-mapping-refused", "wx-mapping-requested", 1, "WXViolation", False),
    ("fos-rlog-missing-manifest-did-not-run-exit-2", "missing-manifest", 2, "MissingFixturePrerequisite", False),
)


class Sec09UnitTests(unittest.TestCase):
    def test_fos_xzlj_manifest_signature_interpreter_and_floor_controls(self) -> None:
        fx = sec09.build_clean_fixture()
        ok = sec09.evaluate_admission_fixture(fx)
        self.assertEqual(ok["status"], "passed")
        self.assertTrue(ok["execute_granted"])

        bad_interp = sec09.build_clean_fixture()
        bad_interp["observed_interpreter_digest"] = sec09.sha256_bytes(b"ROGUE-INTERP")
        res = sec09.evaluate_admission_fixture(bad_interp)
        self.assertEqual(res["code"], "InterpreterDigestMismatch")
        self.assertFalse(res["execute_granted"])

        bad_floor = sec09.build_clean_fixture()
        bad_floor["anti_rollback_floor"] = 99
        res_f = sec09.evaluate_admission_fixture(bad_floor)
        self.assertEqual(res_f["code"], "RollbackFloorViolation")
        self.assertFalse(res_f["execute_granted"])

    def test_fos_uvkq_sealed_generation_race_and_wx_controls(self) -> None:
        raced = sec09.build_clean_fixture()
        raced["source_object_at_map"]["sealed_generation"] += 1
        res = sec09.evaluate_admission_fixture(raced)
        self.assertEqual(res["code"], "StaleSealedGeneration")
        self.assertFalse(res["execute_granted"])

        unsealed = sec09.build_clean_fixture()
        unsealed["source_object_at_check"]["sealed"] = False
        self.assertEqual(sec09.evaluate_admission_fixture(unsealed)["code"], "UnsealedExecutableSource")

        dma = sec09.build_clean_fixture()
        dma["source_object_at_map"]["writable_dma_aliases"] = 1
        self.assertEqual(sec09.evaluate_admission_fixture(dma)["code"], "WritableAliasAtMapping")

        # Negative alias count cannot cancel out a positive alias count.
        canceling = sec09.build_clean_fixture()
        canceling["source_object_at_check"]["writable_cpu_aliases"] = -1
        canceling["source_object_at_check"]["writable_dma_aliases"] = 1
        self.assertEqual(sec09.evaluate_admission_fixture(canceling)["code"], "WritableAliasPresent")

        # Lowercase rwx and unknown executable mapping perms must fail closed.
        lower_rwx = sec09.build_clean_fixture()
        lower_rwx["requested_mapping_perms"] = "rwx"
        self.assertEqual(sec09.evaluate_admission_fixture(lower_rwx)["code"], "WXViolation")

        bad_perm = sec09.build_clean_fixture()
        bad_perm["requested_mapping_perms"] = "RW"
        self.assertEqual(sec09.evaluate_admission_fixture(bad_perm)["code"], "InvalidMappingPerms")

        # Omitted writable alias counter must fail closed instead of defaulting to 0.
        omitted_alias = sec09.build_clean_fixture()
        del omitted_alias["source_object_at_map"]["writable_dma_aliases"]
        self.assertEqual(sec09.evaluate_admission_fixture(omitted_alias)["code"], "WritableAliasAtMapping")

        # Bool-as-int generation spoofing and non-ASCII signature must fail closed without crashing.
        bool_gen = sec09.build_clean_fixture()
        bool_gen["source_object_at_map"]["sealed_generation"] = True
        self.assertEqual(sec09.evaluate_admission_fixture(bool_gen)["code"], "StaleSealedGeneration")

        uni_sig = sec09.build_clean_fixture()
        uni_sig["channel_cert"]["root_sig"] = "mac256:é"
        self.assertEqual(sec09.evaluate_admission_fixture(uni_sig)["code"], "InvalidChannelCertSignature")

        # Omitted revoked_key_ids / requested_mapping_perms and debug_authority_granted=True fail closed.
        no_rev = sec09.build_clean_fixture()
        del no_rev["revoked_key_ids"]
        self.assertEqual(sec09.evaluate_admission_fixture(no_rev)["code"], "MalformedFixture")

        no_perms = sec09.build_clean_fixture()
        del no_perms["requested_mapping_perms"]
        self.assertEqual(sec09.evaluate_admission_fixture(no_perms)["code"], "InvalidMappingPerms")

        dbg = sec09.build_clean_fixture()
        dbg["debug_authority_granted"] = True
        self.assertEqual(sec09.evaluate_admission_fixture(dbg)["code"], "DebugAuthorityRefused")


def run_e2e() -> int:
    run_id = f"sec09-{uuid.uuid4().hex[:10]}"
    canary = f"SEC09_CANARY_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    attempt_digests: list[str] = []

    for attempt in (1, 2):
        step_digests: list[str] = []
        for step, (case_id, mutate, exp_rc, exp_code, exp_exec) in enumerate(FROZEN_CASES, start=1):
            env = os.environ.copy()
            env["FOS_SEC09_CANARY"] = canary
            t0 = time.monotonic()
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), "--mutate", mutate],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                timeout=20,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
            divergence: str | None = None
            obs_code = None
            obs_exec = None
            try:
                payload = json.loads(proc.stdout.decode("utf-8"))
                obs_code = payload.get("code")
                obs_exec = payload.get("execute_granted")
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
            elif obs_exec is not exp_exec:
                divergence = f"expected execute_granted={exp_exec}, observed {obs_exec}"
            elif payload.get("evidence_class") != "FixtureReadiness" or payload.get("qualifies_g2_integration") is not False:
                divergence = "honest FixtureReadiness label violated"

            step_digests.append(hashlib.sha256(f"{case_id}:{proc.returncode}:{obs_code}:{obs_exec}".encode()).hexdigest())
            events.append({
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": step,
                "case": case_id,
                "evidence_class": "FixtureReadiness",
                "expected": {"exit": exp_rc, "code": exp_code, "execute_granted": exp_exec},
                "observed": {"exit": proc.returncode, "code": obs_code, "execute_granted": obs_exec},
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"python3 -IB scripts/check_sec09.py --mutate {mutate}",
            })
        attempt_digests.append(hashlib.sha256(":".join(step_digests).encode()).hexdigest())

    det_ok = len(attempt_digests) == 2 and attempt_digests[0] == attempt_digests[1]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    summary = {
        "run": run_id,
        "evidence_class": "FixtureReadiness",
        "qualifies_g2_integration": False,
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
    parser = argparse.ArgumentParser(description="SEC.09 G2 readiness unit and E2E harness")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--e2e", action="store_true")
    args = parser.parse_args()
    if not args.unit and not args.e2e:
        args.unit = True
        args.e2e = True
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sec09UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if args.e2e:
        return run_e2e()
    return 0


if __name__ == "__main__":
    sys.exit(main())
