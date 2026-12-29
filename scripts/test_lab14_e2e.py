#!/usr/bin/env python3
"""LAB.14 G1 (`fos-hkg98` / `fos-8e0x` / `fos-3flik`) unit + integrated E2E harness.

`--unit --e2e` judges fixtures. It exercises all 5 LAB.14 G1 work units (`fos-ll5c`, `fos-5tkf`, `fos-4mir`,
`fos-n0cp`, `fos-qe8m`) across 14 frozen cases via fresh-process invocations of
`scripts/check_lab14.py`, checks deterministic replay equality, canary
non-leakage, honest exit-2 `did-not-run` on missing inputs, and zero missing /
unexpected / duplicate cases.

`--real NERVEC` judges what this `nervec` generates and serves. It compiles the
generated client, runs it against the server with a relay between them, and
judges the calls against a model of leases that shares no code with either.

Prerequisites:
  - Python 3.11+
  - `nerve/lease.nerve` and `scripts/check_lab14.py`
  - `rustc` for `--real`

Invocation:
  python3 -IB scripts/test_lab14_e2e.py --unit --e2e
  python3 -IB scripts/test_lab14_e2e.py --real target/debug/nervec
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import inspect
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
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


def answered(principal: str, data: Any = None, error: dict[str, Any] | None = None, **meta: Any) -> dict[str, Any]:
    reply = {"ok": error is None, "tool_version": "by hand", "data": data, "meta": {"principal": principal, **meta},
             "warnings": [], "commands": []}
    if error:
        reply["error"] = {"message": "no", "wrote": "none", "retryable": False, "fix": [], **error}
    return reply


def asked(who: str, method: str, grant: str, args: dict[str, Any], answer: Any) -> dict[str, Any]:
    ask = {"method": method, "principal": who, "grants": [grant] if grant else [], "args": args}
    return {"kind": "call", "ask": ask, "answer": answer}


def history_by_hand() -> list[dict[str, Any]]:
    """What `fos.lease@1` has to answer, written from §18.10 and D.10 without any program's help."""
    one, two = "agent/One", "agent/Two"

    def text(value: str) -> dict[str, Any]:
        return {"state": "Known", "value": {"untrusted": value, "origin": one, "label": "foreign-text"}}

    lease = {"id": "ls-1", "target": "obj-1", "path": text("a/b"), "holder": {"state": "Known", "value": one},
             "token": "7", "expires": "1970-01-01T00:30:00.000Z", "reason": text("work")}
    first = {"dir": "w", "rel_path": "a/b", "ttl": "30m", "reason": "work", "idempotency_key": "k"}
    held = {"code": "LEASE_HELD", "class": "conflict", "evidence": {
        "lease": "ls-1", "holder": lease["holder"], "expires": {"state": "Known", "value": lease["expires"]}}}
    revoke = {"lease": "ls-1", "expected_token": "7", "reason": "hand over", "idempotency_key": "r"}
    # As text once, so that no two events share a part.
    return json.loads(json.dumps([
        asked(one, "acquire", "dir(lease)", first, answered(one, lease)),
        asked(one, "acquire", "dir(lease)", first, answered(one, lease, replayed=True)),
        asked(two, "acquire", "dir(lease)", {**first, "rel_path": "a", "idempotency_key": "l"},
              answered(two, error=held)),
        asked(two, "acquire", "", {**first, "rel_path": "c"},
              answered(two, error={"code": "PERMISSION_DENIED", "class": "denied"})),
        asked(one, "revoke", "lease(revoke)", revoke, answered(one, {
            "lease": "ls-1", "previous": "7", "advanced": "8", "handoff": "SyncPending"})),
        {"kind": "effects", "count": 2},
        {"kind": "restart"},
        asked(one, "list", "", {}, answered(one, {"items": [{**lease, "token": "8"}]})),
    ]))


class Lab14UnitTests(unittest.TestCase):
    def test_an_effect_above_the_contract_and_a_proof_that_is_only_a_word(self) -> None:
        contract = lab14.parse_nerve_contract_independently(LEASE_NERVE.read_text(encoding="utf-8"))
        live = lab14.make_clean_live_digests(contract)
        self.assertEqual(lab14.validate_binding(contract, lab14.make_clean_binding(contract, live), live)["status"], "passed")
        raised = lab14.make_clean_binding(contract, live)
        raised["methods"]["list"].update(client_effect="R3", server_effect="R3")
        self.assertEqual(lab14.validate_binding(contract, raised, live)["code"], "EFFECT_ABOVE_BOUND")
        for proof in ("no", "", None, True, lab14.sha256_bytes(b"other"), live["publication:revoke"]):
            claimed = lab14.make_clean_binding(contract, live)
            claimed["methods"]["acquire"]["durability_claim"]["certified_publication_proof"] = proof
            self.assertEqual(lab14.validate_binding(contract, claimed, live)["code"], "VOLATILE_AS_DURABLE", proof)
        unknown = {name: digest for name, digest in live.items() if name != "publication:acquire"}
        self.assertEqual(lab14.validate_binding(contract, lab14.make_clean_binding(contract, live), unknown)["code"],
                         "VOLATILE_AS_DURABLE")

    def test_the_reader_takes_only_what_it_knows(self) -> None:
        source = LEASE_NERVE.read_text(encoding="utf-8")
        contract = lab14.read_contract(source)
        self.assertEqual(contract["enum"], {"HandoffState": ["SyncPending", "Ready", "Failed"]})
        self.assertEqual(contract["methods"]["revoke"]["requires"],
                         [{"param": "lease", "kind": "lease", "right": "revoke"}])
        for old, new in (("effect R2;", "effect R2; effect R1;"), ("effect R2;", "effect R9;"), ("effect R2;", ""),
                         ("  Ready,", "  Ready,\n  Ready,"), ("tier core;", "tier core; sandbox none;"),
                         ("method show(", "method list("), ("  previous: u64,", "  previous u64,")):
            with self.assertRaises(ValueError, msg=new):
                lab14.read_contract(source.replace(old, new, 1))

    def test_the_first_illegal_step_of_a_history(self) -> None:
        contract = lab14.read_contract(LEASE_NERVE.read_text(encoding="utf-8"))
        good = lab14.judge_history(contract, history_by_hand(), 0)
        self.assertEqual((good["status"], good["transitions"], good["effects"]), ("passed", 6, 2), good)

        def change(step: int, path: str, value: Any) -> dict[str, Any]:
            events = history_by_hand()
            *way, last = path.split(".")
            place = events[step - 1]
            for name in way:
                place = place[int(name)] if isinstance(place, list) else place[name]
            if value is None:
                del place[last]
            else:
                place[last] = value
            return lab14.judge_history(contract, events, 0)

        for step, path, value, code in (
                (1, "answer.meta.principal", None, "MISSING_PAYER"),
                (1, "answer.meta.principal", "agent/Two", "PAYER_CHANGED"),
                (1, "answer.data.expires", "1970-01-01T00:30:01.000Z", "EXPIRY_CHANGED"),
                (1, "answer.data.token", 7, "RESULT_CHANGED"),
                (1, "ask.grants", [], "RIGHT_NOT_CHECKED"),
                (2, "answer.meta.replayed", False, "REPEATED_EFFECT"),
                (2, "ask.args.rel_path", "x", "KEY_REUSED"),
                (2, "ask.args.dry_run", True, "DRY_RUN_NOT_SAID"),
                (2, "answer.meta.dry_run", True, "DRY_RUN_NOT_SAID"),
                (3, "answer.error.evidence", None, "EVIDENCE_MISSING"),
                (3, "answer.error.evidence.lease", "ls-2", "EVIDENCE_CHANGED"),
                (3, "answer.error.code", "SOMETHING", "UNDECLARED_ERROR"),
                (3, "ask.args.rel_path", "b", "REFUSED_WITHOUT_CAUSE"),
                (4, "ask.grants", ["dir(lease)"], "PRECONDITION_GAP"),
                (5, "answer.data.handoff", "Ready", "READINESS_WITHOUT_PROOF"),
                (5, "answer.data.handoff", "Later", "RESULT_CHANGED"),
                (5, "answer.data.advanced", "7", "TOKEN_NOT_ADVANCED"),
                (5, "ask.args.expected_token", "6", "STALE_TOKEN_ACCEPTED"),
                (6, "count", 3, "HIDDEN_EFFECT"), (6, "count", 1, "EFFECT_LOST"),
                (8, "answer.data.items", [], "LOST_AFTER_RESTART"),
                (8, "answer.data.items.0.token", "7", "STATE_CHANGED"),
                (8, "answer.data.items.0.holder", None, "RESULT_CHANGED")):
            found = change(step, path, value)
            self.assertEqual((found["status"], found.get("code"), found.get("step")), ("failed", code, step), found)
        # A lost answer: only the caller's own question settles it.
        lost = history_by_hand()[:1]
        lost[0]["answer"] = None
        for more, code in (([{"kind": "effects", "count": 1}], "HISTORY_VERIFIED"),
                           ([{"kind": "effects", "count": 2}], "HIDDEN_EFFECT")):
            self.assertEqual(lab14.judge_history(contract, lost + more, 0)["code"], code)
        self.assertEqual(lab14.judge_history(contract, [{"kind": "restart"}], 0)["status"], "did-not-run")

        # Client projection checks must fail closed when client drops data, drops listed leases,
        # or reports bool False for dry_run mutations!
        ev_non_dict = history_by_hand()
        ev_non_dict[0]["client"] = {"exit": 0, "reply": {"ok": True, "data": None}}
        self.assertEqual(lab14.judge_history(contract, ev_non_dict, 0)["code"], "PROJECTION_CHANGED")

        ev_empty_list = history_by_hand()
        ev_empty_list[7]["client"] = {"exit": 0, "reply": {"ok": True, "data": {"leases": []}}}
        self.assertEqual(lab14.judge_history(contract, ev_empty_list, 0)["code"], "PROJECTION_CHANGED")

        ev_good_list = history_by_hand()
        ev_good_list[7]["client"] = {"exit": 0, "reply": {"ok": True, "data": {"leases": ev_good_list[7]["answer"]["data"]["items"]}}}
        self.assertEqual(lab14.judge_history(contract, ev_good_list, 0)["status"], "passed")

        ev_bad_dry = history_by_hand()[:1]
        ev_bad_dry[0]["ask"]["args"]["dry_run"] = True
        ev_bad_dry[0]["answer"]["meta"]["dry_run"] = True
        ev_bad_dry[0]["client"] = {"exit": 0, "reply": {"ok": True, "data": {"dry_run": True, "mutations": False}}}
        self.assertEqual(lab14.judge_history(contract, ev_bad_dry, 0)["code"], "PROJECTION_CHANGED")

    def test_a_verdict_is_for_the_bytes_that_it_names(self) -> None:
        subjects = {name: lab14.sha256_bytes(name.encode()) for name in lab14.SUBJECTS}
        history = {"status": "passed", "transitions": 1}
        verdict = lab14.verdict_for([], history, subjects)
        self.assertIsNone(lab14.may_activate(verdict, subjects))
        for name in lab14.SUBJECTS:
            self.assertIn(name, lab14.may_activate(verdict, {**subjects, name: lab14.sha256_bytes(b"new")}) or "")
            for nothing in ("", "unknown", None):
                unknown = {**subjects, name: nothing}
                self.assertEqual(lab14.verdict_for([], history, unknown)["status"], "failed")
                self.assertIsNotNone(lab14.may_activate(lab14.verdict_for([], history, unknown), unknown))
        fault = {"code": "ENUM_CHANGED", "where": "x", "detail": ""}
        for bad in (lab14.verdict_for([fault], history, subjects), {**verdict, "validator_version": "older"},
                    lab14.verdict_for([], {"status": "did-not-run", "transitions": 0}, subjects),
                    {**verdict, "transitions": True}, {**verdict, "faults": 1}):
            self.assertIsNotNone(lab14.may_activate(bad, subjects))
        non_hex = {name: "yes" for name in lab14.SUBJECTS}
        self.assertIsNotNone(lab14.may_activate({**verdict, "subjects": non_hex}, non_hex))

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

    def test_verdict_for_hard_fault_never_downgrades_to_did_not_run_and_leases_malformed_types(self) -> None:
        subjects = {name: lab14.sha256_bytes(name.encode()) for name in lab14.SUBJECTS}
        empty_history = {"status": "did-not-run", "transitions": 0}
        fault = {"code": "EFFECT_ABOVE_BOUND", "where": "ipc_binding.rs", "detail": "tampered"}
        # Hard bundle fault or missing subject digest MUST remain "failed" even when history is "did-not-run"!
        v_fault = lab14.verdict_for([fault], empty_history, subjects)
        self.assertEqual(v_fault["status"], "failed")
        self.assertEqual(v_fault["first_divergence"], fault)
        v_absent = lab14.verdict_for([], empty_history, {**subjects, "client": ""})
        self.assertEqual(v_absent["status"], "failed")
        self.assertEqual(v_absent["first_divergence"]["code"], "UNKNOWN_EVIDENCE")
        # Clean bundle + empty history still honestly reports "did-not-run".
        v_unrun = lab14.verdict_for([], empty_history, subjects)
        self.assertEqual(v_unrun["status"], "did-not-run")

        # Non-string principal and bool effects count must return MALFORMED_HISTORY cleanly (no AssertionError).
        contract = lab14.read_contract(LEASE_NERVE.read_text(encoding="utf-8"))
        bad_principal = history_by_hand()
        bad_principal[0]["ask"]["principal"] = 123
        res_p = lab14.judge_history(contract, bad_principal, 0)
        self.assertEqual((res_p["status"], res_p["code"]), ("failed", "MALFORMED_HISTORY"))

        bad_effects = history_by_hand()
        bad_effects[5]["count"] = True
        res_e = lab14.judge_history(contract, bad_effects, 0)
        self.assertEqual((res_e["status"], res_e["code"]), ("failed", "MALFORMED_HISTORY"))

    def test_independent_parser_strips_comments_rejects_duplicate_methods_and_durable_class_requires_proof(self) -> None:
        src = LEASE_NERVE.read_text(encoding="utf-8")
        commented = src + "\n// method phantom() -> bool { effect R0; }\n/* method block_phantom() -> bool { effect R0; } */\n"
        parsed = lab14.parse_nerve_contract_independently(commented)
        self.assertNotIn("phantom", parsed["methods"])
        self.assertNotIn("block_phantom", parsed["methods"])

        dup = src + "\nmethod acquire() -> bool { effect R0; }\n"
        with self.assertRaises(ValueError):
            lab14.parse_nerve_contract_independently(dup)

        # Claiming durability_class="Durable" without live proof must fail VOLATILE_AS_DURABLE even if claims_durable_commit=False.
        contract = lab14.parse_nerve_contract_independently(src)
        live = lab14.make_clean_live_digests(contract)
        sneaky = lab14.make_clean_binding(contract, live)
        sneaky["methods"]["acquire"]["durability_claim"] = {
            "claims_durable_commit": False,
            "durability_class": "Durable",
            "certified_publication_proof": "",
        }
        self.assertEqual(lab14.validate_binding(contract, sneaky, live)["code"], "VOLATILE_AS_DURABLE")

        ref = lab14.reference_m22_commit_history()
        sneaky_ev = [dict(ev) for ev in ref]
        sneaky_ev[4]["claims_durable"] = False
        sneaky_ev[4]["durability_class"] = "Durable"
        sneaky_ev[4]["publication_proof"] = ""
        self.assertEqual(
            lab14.verify_m22_history(sneaky_ev, ref, admitted_code_digest=live["binary_sha256"])["code"],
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
        except (ValueError, KeyError, TypeError) as exc:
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


# --- The real generator, clients and server (`fos-3flik`) ------------------------------------------

WORKER, OTHER, NOW_MS = "agent/BlueStork", "agent/RedFern", 1000
LEASE, REVOKE = "dir(lease)", "lease(revoke)"
GENERATED_CLIENT = """#![forbid(unsafe_code)]
#[path = "ipc_binding.rs"]
mod ipc_binding;
use ipc_binding::generated_ipc_client::*;

/// SOCKET METHOD PRINCIPAL GRANT KEY DRY_RUN ARGUMENT…
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let text = |at: usize| args[at].clone();
    let key = (!args[4].is_empty()).then(|| text(4));
    let grants = if args[3].is_empty() { vec![] } else { vec![text(3)] };
    let ctx = IpcCallContext { principal: text(2), grants, ..Default::default() };
    let dry_run = Some(args[5] == "dry");
    let (frame, changes) = match args[1].as_str() {
        "acquire" => (encode_acquire_ipc_frame(&ctx, &AcquireWireArgs {
            dir: "workspace".into(), rel_path: text(6), ttl: "30m".into(), reason: text(7),
            dry_run, idempotency_key: key, withhold_holder: None, clearance: None }), true),
        "revoke" => (encode_revoke_ipc_frame(&ctx, &RevokeWireArgs {
            lease: text(6), expected_token: args[7].parse().unwrap(), reason: text(8), dry_run,
            idempotency_key: key, approval_id: None, approval_token: None,
            withhold_holder: None, clearance: None }), true),
        "show" => (encode_show_ipc_frame(&ctx, &ShowWireArgs {
            id: text(6), fields: None, withhold_holder: None, clearance: None }), false),
        "status" => (encode_status_ipc_frame(&ctx, "acquire", &text(4), None, None), false),
        _ => (encode_list_ipc_frame(&ctx, &ListWireArgs {
            holder: None, fields: None, withhold_holder: None, clearance: None }), false),
    };
    match invoke_ipc_unix(std::path::Path::new(&args[0]), &frame, changes) {
        IpcTransportOutcome::Reply(reply) => println!("{reply}"),
        IpcTransportOutcome::ReplyLostUnknown(_) => std::process::exit(11),
        IpcTransportOutcome::UnavailableBeforeAdmission(_) => std::process::exit(7),
    }
}
"""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Binding:
    """A real client and a real server with an adapter between them, and all that went over it."""

    def __init__(self, tools: dict[str, Path], home: Path, adapter: Any = None, durable: bool = True) -> None:
        self.tools, self.home, self.adapter, self.durable = tools, home, adapter, durable
        self.events: list[dict[str, Any]] = []
        self.lose_next = False
        self.frames: list[tuple[Any, Any, bool]] = []
        self.near = home / "near.sock"
        self.listener = socket.socket(socket.AF_UNIX)
        try:
            self.listener.bind(str(self.near))
            self.listener.listen(8)
            self.start()
        except BaseException:
            self.listener.close()
            raise
        threading.Thread(target=self.relay, daemon=True).start()

    def __enter__(self) -> "Binding":
        return self

    def __exit__(self, *_: Any) -> None:
        try:
            self.listener.close()
        finally:
            self.stop()

    def start(self) -> None:
        store = ("--store", str(self.home / "store.json")) if self.durable else ()
        self.server = subprocess.Popen(
            [str(self.tools["nervec"]), "hosted-sample", "--serve", *store, "--counter-file",
             str(self.home / "count.json"), "--clock-ms", str(NOW_MS)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            assert self.server.stdout is not None
            self.far = json.loads(self.server.stdout.readline())["socket"]
            self.began = (self.home / "count.json").read_bytes()
        except BaseException:
            self.stop(kill=True)
            raise

    def stop(self, kill: bool = False) -> None:
        if kill:
            self.server.kill()
        if self.server.stdin is not None:
            try:
                self.server.stdin.close()
            except OSError:
                pass
        try:
            self.server.wait(20)
        except subprocess.TimeoutExpired:
            self.server.kill()
            self.server.wait(10)
        finally:
            if self.server.stdout is not None:
                self.server.stdout.close()

    def restart(self) -> None:
        self.effects()
        self.stop(kill=True)
        self.start()
        self.counted = 0
        self.events.append({"kind": "restart"})

    def relay(self) -> None:
        while True:
            try:
                near, _ = self.listener.accept()
            except OSError:
                return
            with near:
                near.settimeout(20)
                with near.makefile("rb") as near_in:
                    ask = json.loads(near_in.readline())
                sent, answer = copy.deepcopy(ask), None
                if self.adapter:
                    sent, answer = self.adapter(sent, None)
                if sent is not None:
                    with socket.socket(socket.AF_UNIX) as far:
                        far.settimeout(20)
                        far.connect(self.far)
                        far.sendall(json.dumps(sent).encode() + b"\n")
                        with far.makefile("rb") as far_in:
                            answer = json.loads(far_in.readline())
                    if self.adapter:
                        _, answer = self.adapter(copy.deepcopy(ask), answer)
                if self.lose_next:
                    self.lose_next, answer = False, None
                self.frames.append((ask, answer, sent is not None))
                if answer is not None:
                    near.sendall(json.dumps(answer, separators=(",", ":")).encode() + b"\n")

    def call(self, command: list[str], home: str = "") -> dict[str, Any]:
        self.frames.clear()
        run = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False,
                             env=dict(os.environ, FOS_SESSION_DIR=str(self.home)))
        if len(self.frames) != 1:
            raise RuntimeError(f"the client sent {len(self.frames)} requests: exit {run.returncode} "
                               f"{run.stdout[-300:]} {run.stderr[-300:]}")
        ask, answer, saw = self.frames[0]
        reply = json.loads(run.stdout) if run.stdout.strip() else None
        code = run.returncode
        if home == "generated" and reply:
            code = 0 if reply["ok"] else lab14.EXITS[reply["error"]["class"]]
        if reply is None:  # The generated client says by its exit code alone that an answer was lost.
            reply = {"ok": False, "error": {"wrote": "unknown" if code == 11 else "none"}}
        self.events.append({"kind": "call", "ask": ask, "answer": answer, "server_saw": saw,
                            "client": {"exit": code, "reply": reply}})
        return answer or {}

    def cli(self, *words: str) -> dict[str, Any]:
        return self.call([str(self.tools["nervec"]), "fos", "--nerve", str(LEASE_NERVE), "--format", "json",
                          "--socket", str(self.near), "lease", *words])

    def acquire(self, path: str, key: str, *more: str) -> dict[str, Any]:
        return self.cli("acquire", "--dir", "workspace", "--rel-path", path, "--ttl", "30m", "--reason",
                        self.tools["canary"].name, "--idempotency-key", key, *more)

    def generated(self, method: str, *args: str, who: str = WORKER, grant: str = "", key: str = "",
                  dry: bool = False) -> dict[str, Any]:
        return self.call([str(self.tools["client"]), str(self.near), method, who, grant, key,
                          "dry" if dry else "live", *args], "generated")

    def effects(self) -> None:
        """What the server itself counted since it started."""
        self.counted = json.loads((self.home / "count.json").read_text())["effect_dispatches"]
        self.events.append({"kind": "effects", "count": self.counted})


def whole_history(binding: Binding) -> None:
    """Every method, both clients, a repetition, a lost answer, a kill and a hand-over."""
    first = binding.acquire("src/net", "k1")["data"]
    binding.acquire("src/net", "k1")
    binding.acquire("src/net/deep", "k2")
    binding.acquire("docs", "k3", "--dry-run")
    binding.cli("list")
    binding.cli("show", first["id"])
    binding.effects()
    binding.generated("acquire", "docs", "work", who=OTHER, grant=LEASE, key="k4")
    binding.generated("acquire", "docs", "work", who=WORKER, grant=LEASE, key="k5")
    binding.generated("acquire", "tests", "work", who=OTHER, key="k6")
    binding.generated("acquire", "other", "work", who=OTHER, grant=LEASE, key="k4")
    binding.lose_next = True
    binding.acquire("lost", "k7")
    binding.effects()
    binding.cli("status", "--operation", "acquire", "--idempotency-key", "k7")
    binding.lose_next = True
    binding.generated("list")
    binding.restart()
    binding.cli("list")
    binding.acquire("src/net", "k1")
    binding.generated("revoke", first["id"], first["token"], "hand over", grant=REVOKE, dry=True)
    binding.generated("revoke", first["id"], "1", "hand over", grant=REVOKE, key="r0")
    binding.generated("revoke", first["id"], first["token"], "hand over", grant=REVOKE, key="r1")
    binding.generated("revoke", first["id"], first["token"], "hand over", grant=REVOKE, key="r1")
    binding.generated("acquire", "src/net", "work", who=OTHER, grant=LEASE, key="k8")
    binding.generated("show", first["id"])
    binding.effects()


def short_history(binding: Binding) -> None:
    """The client that a program compiles in. It believes every answer, so only the judge can notice a wrong one."""
    why = binding.tools["canary"].name
    lease = binding.generated("acquire", "src/net", why, grant=LEASE, key="k1").get("data")
    binding.generated("list")
    binding.generated("acquire", "docs", why, grant=LEASE, key="k2", dry=True)
    binding.effects()
    binding.generated("acquire", "src/net", why, grant=LEASE, key="k1")
    binding.generated("status", grant=LEASE, key="k1")
    binding.generated("acquire", "tests", why, who=OTHER, key="k3")
    binding.generated("acquire", "src/net/deep", why, who=OTHER, grant=LEASE, key="k4")
    if lease:
        binding.generated("revoke", lease["id"], lease["token"], "hand over", grant=REVOKE, key="r1")
    binding.restart()
    binding.generated("list")


# Adapters. Each gets the request, and later the request with the answer. Their client takes every answer.
def says_ready(ask: Any, answer: Any) -> Any:
    if answer and ask["method"] == "revoke" and answer["ok"]:
        answer["data"]["handoff"] = "Ready"
    return ask, answer


def drops_the_payer(ask: Any, answer: Any) -> Any:
    if answer:
        answer["meta"].pop("principal")
    return ask, answer


def swaps_the_payer(ask: Any, answer: Any) -> Any:
    if answer:
        answer["meta"]["principal"] = OTHER if ask["principal"] == WORKER else WORKER
    return ask, answer


def acts_on_a_dry_run(ask: Any, answer: Any) -> Any:
    if ask["args"].get("dry_run"):
        if answer:
            answer["meta"]["dry_run"] = True
        else:
            ask["args"].update(dry_run=False, idempotency_key=uuid.uuid4().hex)
    return ask, answer


def drops_the_key(ask: Any, answer: Any) -> Any:
    if not answer:
        ask["args"].pop("idempotency_key", None)
    return ask, answer


def renames_the_key(ask: Any, answer: Any) -> Any:
    if not answer and ask["args"].get("idempotency_key"):
        ask["args"]["idempotency_key"] = uuid.uuid4().hex
    return ask, answer


def leaves_out_that_it_was_dry(ask: Any, answer: Any) -> Any:
    if answer and ask["args"].get("dry_run"):
        answer["meta"].pop("dry_run", None)
    return ask, answer


def recovers_another_lease(ask: Any, answer: Any) -> Any:
    if answer and ask["method"] == "status" and answer["ok"]:
        answer["data"]["expires"] = "1970-01-01T09:00:00.000Z"
    return ask, answer


def grants_it_twice(ask: Any, answer: Any) -> Any:
    """The server is asked for a free path, and the client is told that it got the one that somebody holds."""
    if ask["args"].get("rel_path") == "src/net/deep":
        if not answer:
            ask["args"]["rel_path"] = "elsewhere"
        elif answer["ok"]:
            answer["data"]["path"]["value"]["untrusted"] = "src/net/deep"
    return ask, answer


def keeps_the_token(ask: Any, answer: Any) -> Any:
    if answer and ask["method"] == "revoke" and answer["ok"]:
        answer["data"]["advanced"] = answer["data"]["previous"]
    return ask, answer


def hides_who_holds_it(ask: Any, answer: Any) -> Any:
    if answer and not answer["ok"]:
        answer["error"].pop("evidence", None)
    return ask, answer


def names_somebody_else(ask: Any, answer: Any) -> Any:
    if answer and not answer["ok"] and "evidence" in answer["error"]:
        answer["error"]["evidence"]["holder"]["value"] = OTHER
    return ask, answer


def adds_a_right(ask: Any, answer: Any) -> Any:
    if not answer:
        ask["grants"] = [LEASE, REVOKE]
    return ask, answer


def wants_a_right(ask: Any, answer: Any) -> Any:
    if not answer:
        ask["grants"] = [grant for grant in ask["grants"] if grant != REVOKE]
    return ask, answer


def rounds_tokens(ask: Any, answer: Any) -> Any:
    def rounded(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: str(int(float(v))) if k == "token" else rounded(v) for k, v in value.items()}
        return [rounded(v) for v in value] if isinstance(value, list) else value
    return ask, answer and rounded(answer)


def denies_what_it_did(ask: Any, answer: Any) -> Any:
    if answer and ask["method"] == "acquire" and answer["ok"]:
        answer.update(ok=False, data=None, error={"code": "SERVICE_UNAVAILABLE", "class": "unavailable", "fix": [],
                                                  "message": "not now", "retryable": True, "wrote": "none"})
    return ask, answer


def hides_the_holder(ask: Any, answer: Any) -> Any:
    if answer and answer["ok"] and ask["method"] == "list":
        for lease in answer["data"]["items"]:
            lease.pop("holder")
    return ask, answer


def only_reads(ask: Any, answer: Any) -> Any:
    """The adapter that offers less: it lets nothing through that changes something, and says so."""
    if answer or ask["method"] in ("list", "show"):
        return ask, answer
    return None, {"ok": False, "tool_version": "read-only/1", "data": None, "warnings": [], "commands": [],
                  "meta": {"principal": ask["principal"], "schema": "fos.error.v1", "embedding": "Hosted",
                           "anchor": "none", "request_id": "none"},
                  "error": {"code": "NOT_OFFERED", "class": "denied", "message": "this adapter only reads", "fix": [],
                            "retryable": False, "wrote": "none"}}


ADAPTERS = (
    (says_ready, "READINESS_WITHOUT_PROOF"), (drops_the_payer, "MISSING_PAYER"), (swaps_the_payer, "PAYER_CHANGED"),
    (acts_on_a_dry_run, "HIDDEN_EFFECT"), (leaves_out_that_it_was_dry, "DRY_RUN_NOT_SAID"),
    (drops_the_key, "REFUSED_WITHOUT_CAUSE"),
    (renames_the_key, "REPETITION_REFUSED"), (recovers_another_lease, "RECEIPT_CHANGED"),
    (grants_it_twice, "SECOND_HOLDER"), (keeps_the_token, "TOKEN_NOT_ADVANCED"),
    (hides_who_holds_it, "EVIDENCE_MISSING"), (names_somebody_else, "EVIDENCE_CHANGED"), (adds_a_right, "RIGHT_NOT_CHECKED"),
    (wants_a_right, "PRECONDITION_GAP"), (rounds_tokens, "REFUSED_WITHOUT_CAUSE"),
    (denies_what_it_did, "LEASE_WITHOUT_RECEIPT"), (hides_the_holder, "RESULT_CHANGED"),
)
# A defect that the generator and its own expectations share: both come from a contract that is not the original.
CONTRACTS = (
    ("loses SyncPending", "  SyncPending,\n", "", "ENUM_CHANGED"),
    ("loses a result field", "  previous: u64,\n", "", "RESULT_CHANGED"),
    ("narrows a result field", "  advanced: u64,", "  advanced: u32,", "RESULT_CHANGED"),
    ("raises an effect", "PrincipalRef>, fields: Option<FieldSet>) -> page<Lease> {\n    effect R0;",
     "PrincipalRef>, fields: Option<FieldSet>) -> page<Lease> {\n    effect R3;", "EFFECT_ABOVE_BOUND"),
    ("understates an effect", "    effect R2;", "    effect R0;", "EFFECT_UNDERSTATED"),
    ("weakens a right", "requires lease: lease(revoke);", "requires lease: lease(show);", "RIGHT_DROPPED"),
    ("asks for another right", "    requires dir: dir(lease);\n",
     "    requires dir: dir(lease);\n    requires dir: dir(admin);\n", "PRECONDITION_GAP"),
    ("hides an error", "errors NotFound, StaleFence,", "errors NotFound,", "ERRORS_CHANGED"),
    ("forgets the key", "    idempotency key;\n    dry_run;\n    errors NotFound,", "    dry_run;\n    errors NotFound,",
     "PROMISE_CHANGED"),
    ("changes a default", "ttl: Duration = 30m", "ttl: Duration = 90m", "INPUT_CHANGED"),
)


def generate(nervec: Path, contract: Path, out: Path) -> bool:
    """Generate a bundle. True if the generator's own check of it is content."""
    for command in (["generate", str(contract), "--out", str(out)], ["verify-bundle", "--dir", str(out)]):
        run = subprocess.run([str(nervec), *command], capture_output=True, text=True, timeout=60, check=False)
        if run.returncode != 0:
            print(f"nervec {command[0]}: exit {run.returncode} {run.stdout[-300:]}{run.stderr[-300:]}", file=sys.stderr)
            return False
    return True


def claim_the_original(bundle: Path, altered: Path) -> None:
    """A wrong generator would still name the contract that it was given, so the hash alone may not decide."""
    was, now = sha256(altered.read_bytes()), sha256(LEASE_NERVE.read_bytes())
    manifest = json.loads((bundle / "manifest.json").read_text())
    for path in sorted(bundle.iterdir()):
        path.write_text(path.read_text().replace(was, now))
        if path.name in manifest["artifacts"]:
            manifest["artifacts"][path.name] = sha256(path.read_bytes())
    (bundle / "manifest.json").write_text(json.dumps({**manifest, "source_sha256": now}))


def run_real(nervec: Path) -> int:
    run_id, replay = f"lab14-real-{uuid.uuid4().hex[:10]}", f"python3 -IB scripts/test_lab14_e2e.py --real {nervec}"
    missing = [str(path) for path in (nervec, LEASE_NERVE) if not path.is_file()]
    missing += [] if shutil.which("rustc") else ["rustc"]
    if missing:
        print(json.dumps({"status": "did-not-run", "run": run_id, "reason": f"missing {', '.join(missing)}"}))
        return 2
    contract = lab14.read_contract(LEASE_NERVE.read_text(encoding="utf-8"))
    home = Path(tempfile.mkdtemp(prefix="lab14-", dir="/tmp"))
    canary = f"CANARY-{uuid.uuid4().hex[:12]}"
    tools = {"nervec": nervec, "client": home / "client", "canary": home / canary}
    rows: list[dict[str, Any]] = []

    def row(case: str, passed: bool | None, **found: Any) -> None:
        rows.append({"run": run_id, "case": case, "status": {True: "passed", False: "failed", None: "did-not-run"}[passed],
                     "embedding": "Hosted", **found, "replay_cmd": replay})

    def judge(name: str, history: Any, adapter: Any = None, offers: list[str] | None = None,
              durable: bool = True) -> tuple[dict[str, Any], dict[str, str], int]:
        place = home / name
        place.mkdir()
        with Binding(tools, place, adapter, durable) as binding:
            began = binding.began
            try:
                history(binding)
            except (RuntimeError, KeyError, TypeError, ValueError) as error:
                # The transitions before it can still say why.
                binding.events.append({"kind": f"stopped: {type(error).__name__} {str(error)[:200]}"})
            events = binding.events
        program = sha256(nervec.read_bytes())
        subjects = {
            "contract": contract["sha256"], "artifacts": sha256((home / "bundle/manifest.json").read_bytes()),
            "client": sha256(program.encode() + tools["client"].read_bytes()), "server": program,
            "adapter": sha256(inspect.getsource(adapter or Binding.relay).encode()),
            "decoder": sha256((home / "bundle/ipc_binding.rs").read_bytes()),
            "runtime": sha256(f"{sys.platform} {os.uname().machine} {os.uname().release}".encode()),
            "initialization": sha256(began + f"{durable} {NOW_MS}".encode()),
        }
        faults = lab14.judge_bundle(contract, home / "bundle")
        verdict = lab14.verdict_for(faults, lab14.judge_history(contract, events, NOW_MS, offers), subjects)
        refused = sum(e["kind"] == "call" and e["client"]["exit"] in (14, 16) for e in events)
        return verdict, subjects, refused

    try:
        content = generate(nervec, LEASE_NERVE, home / "bundle")
        (home / "client.rs").write_text(GENERATED_CLIENT)
        shutil.copyfile(home / "bundle/ipc_binding.rs", home / "ipc_binding.rs")
        built = subprocess.run(["rustc", "--edition", "2024", "-A", "dead_code", str(home / "client.rs"), "-o",
                                str(tools["client"])], capture_output=True, text=True, timeout=120, check=False)
        row("the generated client compiles", built.returncode == 0 and content, detail=built.stderr[-400:])
        if built.returncode:
            raise RuntimeError("no generated client")

        doubted: list[int] = []

        def dry_runs(binding: Binding) -> None:
            lease = binding.acquire("src", "k1")["data"]
            binding.acquire("docs", "k2", "--dry-run")
            doubted.append(binding.events[-1]["client"]["exit"])
            binding.cli("revoke", "--lease", lease["id"], "--expected-token", lease["token"], "--reason", "over", "--dry-run")
            doubted.append(binding.events[-1]["client"]["exit"])

        def adapted(case: tuple[Any, str]) -> tuple[Any, ...]:
            return case, judge(case[0].__name__, short_history, case[0])

        with ThreadPoolExecutor(4) as pool:
            whole = pool.submit(judge, "whole", whole_history)
            less = pool.submit(judge, "less", lambda b: (b.generated("list"), b.generated(
                "acquire", "src", "work", grant=LEASE, key="k1"), b.generated("list")), only_reads, ["list", "show"])
            volatile = pool.submit(judge, "volatile", short_history, None, None, False)
            unsaid = pool.submit(judge, "unsaid", lambda b: b.generated(
                "acquire", "src", "work", grant=LEASE, key="k1"), only_reads)
            unconfirmed = pool.submit(judge, "unconfirmed", dry_runs, leaves_out_that_it_was_dry)
            found = list(pool.map(adapted, ADAPTERS))
        unconfirmed.result()
        row("the command does not believe a dry run that the service does not confirm", doubted == [7, 7], exits=doubted)
        verdict, subjects, _ = whole.result()
        row("a valid pair passes", verdict["status"] == "passed" and verdict["transitions"] >= 20, verdict=verdict)
        row("an adapter that offers less passes", less.result()[0]["status"] == "passed", verdict=less.result()[0])
        for name, (judged, _, refused), code in (
                [(f"adapter {case[0].__name__}", result, case[1]) for case, result in found]
                + [("a server that forgets", volatile.result(), "LOST_AFTER_RESTART"),
                   ("an adapter that offers less and does not say so", unsaid.result(), "PRECONDITION_GAP")]):
            first = judged["first_divergence"] or {}
            row(name, first.get("code") == code and not refused, expected=code, client_refused=refused, verdict=judged)
        for name, old, new, code in CONTRACTS:
            text = LEASE_NERVE.read_text(encoding="utf-8")
            if text.count(old) != 1:
                row(f"a generator that {name}", False, detail="the contract has another text now")
                continue
            altered, bundle = home / f"{code}-{len(rows)}.nerve", home / f"bundle-{len(rows)}"
            altered.write_text(text.replace(old, new))
            content = generate(nervec, altered, bundle)
            if content:
                claim_the_original(bundle, altered)
            faults = lab14.judge_bundle(contract, bundle)
            row(f"a generator that {name}", content and bool(faults) and faults[0]["code"] == code, expected=code,
                own_check_passed=content, faults=len(faults), first_divergence=faults[0] if faults else None)
        # A verdict is for the bytes that it names.
        row("a verdict allows its own binding", lab14.may_activate(verdict, subjects) is None)
        for name in lab14.SUBJECTS:
            changed = {**subjects, name: sha256(b"another")}
            row(f"a verdict does not allow another {name}", lab14.may_activate(verdict, changed) is not None)
            unknown = lab14.verdict_for([], {"status": "passed", "transitions": 1}, {**subjects, name: "yes"})
            row(f"nothing is known about the {name}", unknown["status"] == "failed", verdict=unknown["first_divergence"])
        nothing = lab14.verdict_for([], lab14.judge_history(contract, [], NOW_MS), subjects)
        row("no history is no verdict", nothing["status"] == "did-not-run"
            and lab14.may_activate(nothing, subjects) is not None)
        (home / "bundle/mcp_tools.json").unlink()
        absent = lab14.judge_bundle(contract, home / "bundle")
        row("an absent artifact is noticed", [f["code"] for f in absent] == ["ABSENT_ARTIFACT"])
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        row("the run ended", False, detail=f"{type(error).__name__}: {str(error)[:400]}")
    finally:
        shutil.rmtree(home, ignore_errors=True)
    leaked = canary in json.dumps(rows)
    failed = [r["case"] for r in rows if r["status"] != "passed"]
    for r in rows:
        print(json.dumps(r, sort_keys=True))
    print(json.dumps({
        "run": run_id, "status": "failed" if failed or leaked or not rows else "passed", "embedding": "Hosted",
        "source_tree": os.environ.get("FOS_SOURCE_TREE", "unbound"), "interface": contract["interface"],
        "contract_sha256": contract["sha256"], "nervec_sha256": sha256(nervec.read_bytes()),
        "validator_version": lab14.VALIDATOR_VERSION, "cases_total": len(rows), "cases_passed": len(rows) - len(failed),
        "transitions": sum((r.get("verdict") or {}).get("transitions", 0) for r in rows),
        "missed": failed, "leaked_canary": leaked, "replay_cmd": replay}, sort_keys=True))
    return 1 if failed or leaked or not rows else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.14 G1 unit + E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit tests")
    parser.add_argument("--e2e", action="store_true", help="Run frozen 14-case E2E suite")
    parser.add_argument("--real", type=Path, metavar="NERVEC", help="Judge what this nervec generates and serves")
    args = parser.parse_args()
    if args.real:
        return run_real(args.real.resolve())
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
