#!/usr/bin/env python3
"""LAB.14 G1 (`fos-hkg98` / `fos-8e0x`) unit + integrated E2E harness.

Exercises all 5 LAB.14 G1 work units (`fos-ll5c`, `fos-5tkf`, `fos-4mir`,
`fos-n0cp`, `fos-qe8m`) across 14 frozen cases via fresh-process invocations of
`scripts/check_lab14.py`, checks deterministic replay equality, canary
non-leakage, honest exit-2 `did-not-run` on missing inputs, and zero missing /
unexpected / duplicate cases.

Prerequisites:
  - Python 3.11+
  - `nerve/lease.nerve` and `scripts/check_lab14.py`

Invocation:
  python3 -IB scripts/test_lab14_e2e.py --unit --e2e
"""

from __future__ import annotations

import argparse
from collections import Counter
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
CHECKER = ROOT / "scripts" / "check_lab14.py"
LEASE_NERVE = ROOT / "nerve" / "lease.nerve"

sys.path.insert(0, str(ROOT / "scripts"))
import check_lab14 as lab14  # noqa: E402

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-ll5c-clean-binding-verified", "fos-ll5c"),
    ("fos-ll5c-precondition-gap-rejected", "fos-ll5c"),
    ("fos-ll5c-unprojected-timeout-outcome-rejected", "fos-ll5c"),
    ("fos-ll5c-inconclusive-obligation-rejected", "fos-ll5c"),
    ("fos-5tkf-m22-causal-commit-and-refusal-histories-verified", "fos-5tkf"),
    ("fos-5tkf-m22-broken-op-id-isolated-runs-rejected", "fos-5tkf"),
    ("fos-4mir-missing-payer-rejected", "fos-4mir"),
    ("fos-4mir-authority-restoration-on-scope-retire-rejected", "fos-4mir"),
    ("fos-4mir-stale-token-and-lowered-floor-rejected", "fos-4mir"),
    ("fos-n0cp-volatile-as-durable-rejected", "fos-n0cp"),
    ("fos-n0cp-stale-binary-and-init-proof-rejected", "fos-n0cp"),
    ("fos-qe8m-comutated-capability-pair-caught", "fos-qe8m"),
    ("fos-qe8m-comutated-durability-pair-caught", "fos-qe8m"),
    ("fos-qe8m-comutated-obligation-pair-caught", "fos-qe8m"),
)


class Lab14UnitTests(unittest.TestCase):
    def test_independent_nerve_parser_extracts_lease_methods(self) -> None:
        contract = lab14.parse_nerve_contract_independently(LEASE_NERVE.read_text(encoding="utf-8"))
        self.assertEqual(contract["interface"], "fos.lease@1")
        for m in ("acquire", "list", "show", "revoke"):
            self.assertIn(m, contract["methods"], f"missing method {m}")
        acq = contract["methods"]["acquire"]
        self.assertEqual(acq["effect"], "R1")
        self.assertEqual(acq["requires"], ["dir: dir(lease)"])
        self.assertEqual(acq["idempotency"], "key")
        self.assertTrue(acq["dry_run"])
        self.assertEqual(
            acq["errors"],
            ["BudgetExhausted", "IdempotencyConflict", "LeaseHeld", "NotFound"],
        )
        rev = contract["methods"]["revoke"]
        self.assertEqual(rev["effect"], "R2")
        self.assertEqual(rev["requires"], ["lease: lease(revoke)"])

    def test_missing_nerve_source_returns_did_not_run_exit_2(self) -> None:
        rc, payload = lab14.run_named_case(
            "fos-ll5c-clean-binding-verified",
            ROOT / "nerve" / "nonexistent.nerve",
        )
        self.assertEqual(rc, 2)
        self.assertEqual(payload["status"], "did-not-run")

    def test_fresh_eyes_strict_types_undeclared_method_and_budget_minting(self) -> None:
        contract = lab14.parse_nerve_contract_independently(LEASE_NERVE.read_text(encoding="utf-8"))
        digests = lab14.make_clean_live_digests(contract)
        b = lab14.make_clean_binding(contract, digests)
        b["methods"]["secret_backdoor"] = dict(b["methods"]["list"])
        self.assertEqual(lab14.validate_binding(contract, b, digests)["code"], "UNDECLARED_METHOD")

        b2 = lab14.make_clean_binding(contract, digests)
        b2["methods"]["acquire"]["client_requires"] = "dir: dir(lease)"
        self.assertEqual(lab14.validate_binding(contract, b2, digests)["code"], "MALFORMED_BINDING")

        ref = lab14.reference_m22_commit_history()
        minted = [dict(ev) for ev in ref]
        minted[2]["budget_remaining"] = 999
        res = lab14.verify_m22_history(minted, ref, admitted_code_digest=digests["binary_sha256"])
        self.assertEqual(res["code"], "MISSING_PAYER")
        self.assertEqual(res["first_differing_step"], 3)

        bool_floor = [dict(ev) for ev in ref]
        bool_floor[2]["mem_floor_bytes"] = True
        res2 = lab14.verify_m22_history(bool_floor, ref, admitted_code_digest=digests["binary_sha256"])
        self.assertEqual(res2["code"], "LOWERED_ACCESSIBLE_FLOOR")
        self.assertEqual(res2["first_differing_step"], 3)

        # Omitting a required mandatory obligation key or downgrading spec effect class must fail closed!
        b_omit = lab14.make_clean_binding(contract, digests)
        b_omit["methods"]["acquire"]["mandatory_obligations"].pop("payer_preserved")
        self.assertEqual(lab14.validate_binding(contract, b_omit, digests)["code"], "INCONCLUSIVE_MANDATORY_OBLIGATION")

        b_eff = lab14.make_clean_binding(contract, digests)
        b_eff["methods"]["revoke"]["client_effect"] = "R0"
        b_eff["methods"]["revoke"]["server_effect"] = "R0"
        self.assertEqual(lab14.validate_binding(contract, b_eff, digests)["code"], "AUTHORITY_RESTORATION")

        b_iface = lab14.make_clean_binding(contract, digests)
        b_iface["interface"] = "fos.other@1"
        self.assertEqual(lab14.validate_binding(contract, b_iface, digests)["code"], "INTERFACE_MISMATCH")

        bool_step = [dict(ev) for ev in ref]
        bool_step[0]["step"] = True
        res3 = lab14.verify_m22_history(bool_step, ref, admitted_code_digest=digests["binary_sha256"])
        self.assertEqual(res3["code"], "M22_HISTORY_DIVERGENCE")
        self.assertEqual(res3["first_differing_step"], 1)

        # Non-string / whitespace-only publication_proof or non-bool claims_durable must fail VOLATILE_AS_DURABLE.
        ws_proof = [dict(ev) for ev in ref]
        ws_proof[4]["publication_proof"] = "   "
        self.assertEqual(
            lab14.verify_m22_history(ws_proof, ref, admitted_code_digest=digests["binary_sha256"])["code"],
            "VOLATILE_AS_DURABLE",
        )
        bool_proof = [dict(ev) for ev in ref]
        bool_proof[4]["publication_proof"] = True
        self.assertEqual(
            lab14.verify_m22_history(bool_proof, ref, admitted_code_digest=digests["binary_sha256"])["code"],
            "VOLATILE_AS_DURABLE",
        )


def invoke_checker(case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_LAB14_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-IB", str(CHECKER), "--case", case_id, "--nerve", str(LEASE_NERVE)],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=30,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def run_e2e() -> int:
    if not CHECKER.is_file() or not LEASE_NERVE.is_file():
        print(json.dumps({"status": "did-not-run", "reason": "missing checker or nerve source"}))
        return 2

    run_id = f"lab14-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_LAB14_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, _, ms1, lk1 = invoke_checker(case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke_checker(case_id, canary)
        leaked = lk1 or lk2
        replay = f"python3 -IB scripts/check_lab14.py --case {case_id} --nerve nerve/lease.nerve"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} payload={p1}"
            elif p1 != p2:
                detail = "non-deterministic fresh-process replay"
            elif p1.get("status") != "passed":
                detail = f"case failed: {p1}"
            else:
                ok = True
        except Exception as exc:
            detail = f"parse error: {exc}; stdout={out1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else (None if ok else detail),
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "replay_cmd": replay,
        })

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"])
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(FROZEN_CASES)
    )

    summary = {
        "run": run_id,
        "evidence_class": "Simulated",
        "validator_version": lab14.VALIDATOR_VERSION,
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.14 G1 unit + E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit tests")
    parser.add_argument("--e2e", action="store_true", help="Run frozen 14-case E2E suite")
    args = parser.parse_args()
    if not args.unit and not args.e2e:
        args.unit = True
        args.e2e = True

    rc = 0
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab14UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            rc = 1
    if args.e2e:
        e2e_rc = run_e2e()
        if e2e_rc == 1 or (e2e_rc != 0 and rc == 0):
            rc = e2e_rc
    return rc


if __name__ == "__main__":
    sys.exit(main())
