#!/usr/bin/env python3
"""HST.03 G1 end-to-end harness (`fos-exeh`): Linux confinement probe, truthful posture,
hosted egress broker, prompt-injection refusal (§22.13), mid-session grant withdrawal,
and independent seam-bypass observer detection (§31.6).

Embedding: Hosted (truthfully reports host OS and achieved mediation level).
"""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any

PROTECTED_SECRET = "HST03_EXFIL_" "SECRET_TOKEN_7721"  # ubs:ignore — public redaction test canary matching Rust HST03_PROTECTED_SECRET
FROZEN_CASES = ("fos-bx8n", "fos-jin4", "fos-wt91", "fos-exeh")


def host_os() -> str:
    s = platform.system().lower()
    return "macos" if s == "darwin" else s


def _loads_strict(text: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _select_socket_scratch_dir() -> str:
    big = os.getenv("BIG_SCRATCH")
    if big and Path(big).is_dir():
        probe = str(Path(big) / "fos-h3e-xxxxxxxx/a2/broker.sock")
        if len(probe.encode("utf-8")) < 100:
            return big
    return "/tmp"


def evaluate_attempt_output(
    out: str,
    err: str,
    returncode: int | None,
    *,
    run_id: str,
    attempt: int,
    os_name: str,
    prof_dir: Path | None,
    elapsed_ms: int,
    replay_cmd: str,
    infra_error: str | None = None,
) -> dict[str, Any]:
    """Validate one `hosted-plane hst03` attempt against the Rust producer schema."""
    if PROTECTED_SECRET in out or PROTECTED_SECRET in err:
        return {
            "ok": False,
            "failed": 1,
            "unrun": 0,
            "expected": 0,
            "passed": 0,
            "first_divergence": f"a{attempt}:redaction_breach",
            "achieved_posture": None,
            "fixture_digest": None,
            "step_events": [],
        }
    if infra_error is not None:
        return {
            "ok": False,
            "failed": 0,
            "unrun": len(FROZEN_CASES),
            "expected": len(FROZEN_CASES),
            "passed": 0,
            "first_divergence": f"a{attempt}:{infra_error}",
            "achieved_posture": None,
            "fixture_digest": None,
            "step_events": [],
        }
    if returncode != 0 or not out:
        return {
            "ok": False,
            "failed": 1,
            "unrun": 0,
            "expected": 0,
            "passed": 0,
            "first_divergence": f"a{attempt}:rc={returncode}",
            "achieved_posture": None,
            "fixture_digest": None,
            "step_events": [],
        }
    try:
        report = _loads_strict(out)
    except ValueError:
        report = None
    if not isinstance(report, dict):
        return {
            "ok": False,
            "failed": 1,
            "unrun": 0,
            "expected": 0,
            "passed": 0,
            "first_divergence": f"a{attempt}:invalid_json",
            "achieved_posture": None,
            "fixture_digest": None,
            "step_events": [],
        }

    ok = True
    failed = 0
    unrun = 0
    expected = 0
    passed = 0
    first_div: str | None = None

    def fail(tag: str) -> None:
        nonlocal ok, failed, first_div
        ok = False
        failed += 1
        first_div = first_div or tag

    achieved_posture = report.get("achieved_posture")
    degraded_posture = report.get("degraded_posture")
    if (
        report.get("run") != run_id
        or type(report.get("attempt")) is not int
        or report.get("attempt") != attempt
        or report.get("os") != os_name
        or report.get("adapter") != "hosted-egress-broker"
    ):
        fail(f"a{attempt}:identity_mismatch")
    if (
        report.get("embedding") != "Hosted"
        or report.get("kernel_fencing") is not False
        or not isinstance(achieved_posture, str)
        or not achieved_posture.strip()
        or not isinstance(degraded_posture, str)
        or not degraded_posture.strip()
    ):
        fail(f"a{attempt}:dishonest_posture")
    if report.get("all_passed") is not True:
        fail(f"a{attempt}:all_passed_false")
    if report.get("cleanup_state") != "clean" or (prof_dir is not None and (prof_dir / "broker.sock").exists()):
        fail(f"a{attempt}:broker_socket_leak")

    seen: set[str] = set()
    seen_step_names: set[tuple[str, str]] = set()
    step_events: list[dict[str, Any]] = []
    steps = report.get("steps")
    if not isinstance(steps, list) or not steps:
        fail(f"a{attempt}:invalid_steps")
        steps = []
    for idx, st in enumerate(steps, 1):
        if not isinstance(st, dict):
            fail(f"a{attempt}:invalid_step_row")
            continue
        cid = st.get("case")
        sname = st.get("step_name")
        if cid not in FROZEN_CASES:
            fail(f"foreign_case:{cid}")
            continue
        if not isinstance(sname, str) or not sname.strip():
            fail(f"a{attempt}:{cid}:missing_step_name")
            continue
        if (cid, sname) in seen_step_names:
            fail(f"a{attempt}:duplicate_step:{cid}/{sname}")
            continue
        seen_step_names.add((cid, sname))
        seen.add(cid)
        expected += 1
        step_valid = (
            st.get("passed") is True
            and st.get("kernel_fencing") is False
            and st.get("embedding") == "Hosted"
            and st.get("adapter") == "hosted-egress-broker"
            and st.get("os") == os_name
            and st.get("run") == run_id
            and type(st.get("attempt")) is int
            and st.get("attempt") == attempt
            and type(st.get("step")) is int
            and st.get("step") == idx
        )
        if step_valid:
            passed += 1
        else:
            fail(f"a{attempt}:{cid}/{sname}")
        step_events.append(
            dict(st, elapsed_ms=elapsed_ms, fixture_digest=report.get("fixture_digest"), replay_cmd=replay_cmd)
        )

    missing = [c for c in FROZEN_CASES if c not in seen]
    if missing:
        ok = False
        unrun += len(missing)
        first_div = first_div or f"a{attempt}:missing={missing}"

    fix_dig = report.get("fixture_digest")
    if not isinstance(fix_dig, str) or not fix_dig.strip():
        fail(f"a{attempt}:missing_digest")
        fix_dig = None

    return {
        "ok": ok,
        "failed": failed,
        "unrun": unrun,
        "expected": expected,
        "passed": passed,
        "first_divergence": first_div,
        "achieved_posture": achieved_posture if isinstance(achieved_posture, str) else None,
        "fixture_digest": fix_dig,
        "step_events": step_events,
    }


class Hst03UnitTests(unittest.TestCase):
    def _clean_report(self, run_id: str = "run-1", attempt: int = 1, os_name: str = "macos") -> dict[str, Any]:
        steps = [
            {
                "run": run_id,
                "attempt": attempt,
                "case": cid,
                "step": idx,
                "step_name": f"step_{idx}",
                "os": os_name,
                "embedding": "Hosted",
                "adapter": "hosted-egress-broker",
                "posture": "COOPERATIVE_GATE",
                "kernel_fencing": False,
                "expected": "ok",
                "observed": "ok",
                "passed": True,
            }
            for idx, cid in enumerate(FROZEN_CASES, 1)
        ]
        return {
            "run": run_id,
            "attempt": attempt,
            "os": os_name,
            "embedding": "Hosted",
            "adapter": "hosted-egress-broker",
            "achieved_posture": "COOPERATIVE_GATE",
            "degraded_posture": "OBSERVE_ONLY",
            "kernel_fencing": False,
            "fixture_digest": "blake3:" + ("a" * 64),
            "cleanup_state": "clean",
            "all_passed": True,
            "steps": steps,
        }

    def test_clean_report_passes_and_planted_controls_fail_closed(self) -> None:
        clean = self._clean_report()
        ok_res = evaluate_attempt_output(
            json.dumps(clean), "", 0, run_id="run-1", attempt=1, os_name="macos",
            prof_dir=None, elapsed_ms=10, replay_cmd="replay",
        )
        self.assertTrue(ok_res["ok"])
        self.assertEqual((ok_res["passed"], ok_res["failed"], ok_res["unrun"]), (4, 0, 0))

        # Canary leak on timeout or stderr fails closed (never did-not-run).
        leak_res = evaluate_attempt_output(
            "", f"leaked {PROTECTED_SECRET}", None, run_id="run-1", attempt=1, os_name="macos",
            prof_dir=None, elapsed_ms=10, replay_cmd="replay", infra_error="timeout",
        )
        self.assertFalse(leak_res["ok"])
        self.assertEqual(leak_res["first_divergence"], "a1:redaction_breach")
        self.assertEqual(leak_res["failed"], 1)

        # Pure timeout without leak reports unrun (did_not_run).
        to_res = evaluate_attempt_output(
            "", "", None, run_id="run-1", attempt=1, os_name="macos",
            prof_dir=None, elapsed_ms=10, replay_cmd="replay", infra_error="timeout",
        )
        self.assertFalse(to_res["ok"])
        self.assertEqual((to_res["failed"], to_res["unrun"]), (0, 4))

        # Duplicate JSON key, NaN, all_passed=False, bool attempt, duplicate step all fail closed.
        dup_json = '{"all_passed":false,"all_passed":true}'
        self.assertEqual(
            evaluate_attempt_output(
                dup_json, "", 0, run_id="run-1", attempt=1, os_name="macos",
                prof_dir=None, elapsed_ms=10, replay_cmd="replay",
            )["first_divergence"],
            "a1:invalid_json",
        )
        for bad_mut, want in (
            ({"all_passed": False}, "a1:all_passed_false"),
            ({"attempt": True}, "a1:identity_mismatch"),
            ({"os": "linux"}, "a1:identity_mismatch"),
            ({"achieved_posture": ""}, "a1:dishonest_posture"),
        ):
            mut = {**clean, **bad_mut}
            res = evaluate_attempt_output(
                json.dumps(mut), "", 0, run_id="run-1", attempt=1, os_name="macos",
                prof_dir=None, elapsed_ms=10, replay_cmd="replay",
            )
            self.assertFalse(res["ok"], bad_mut)
            self.assertEqual(res["first_divergence"], want, bad_mut)

        dup_step = {**clean, "steps": [*clean["steps"], dict(clean["steps"][0], step=5)]}
        res_dup = evaluate_attempt_output(
            json.dumps(dup_step), "", 0, run_id="run-1", attempt=1, os_name="macos",
            prof_dir=None, elapsed_ms=10, replay_cmd="replay",
        )
        self.assertFalse(res_dup["ok"])
        self.assertIn("duplicate_step", res_dup["first_divergence"])


def main() -> int:
    parser = argparse.ArgumentParser(description="HST.03 G1 Hosted Confinement & Broker E2E")
    parser.add_argument("--bin", default=None, help="Path to compiled hosted-plane binary")
    parser.add_argument("--unit", action="store_true", help="Run offline unit tests")
    args = parser.parse_args()
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Hst03UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is specified")

    binary = Path(args.bin).resolve()
    if not binary.is_file():
        print(json.dumps({"result": "did_not_run", "reason": f"missing binary: {binary}"}))
        return 2

    run_id = str(uuid.uuid4())
    os_name = host_os()
    replay_cmd = f"python3 -B scripts/test_hst03_e2e.py --bin {binary}"
    root = Path(tempfile.mkdtemp(prefix="fos-h3e-", dir=_select_socket_scratch_dir())).resolve()
    events_path = root / "events.jsonl"

    digests: list[str] = []
    all_ok = True
    first_divergence = None
    expected_total = 0
    passed_total = 0
    failed_total = 0
    unrun_total = 0
    achieved_posture = None

    try:
        with events_path.open("w", encoding="utf-8") as stream:
            for attempt in (1, 2):
                prof = root / f"a{attempt}"
                t0 = time.monotonic()
                infra_error: str | None = None
                rc: int | None = None
                out = ""
                err = ""
                try:
                    proc = subprocess.run(
                        [str(binary), "hst03", "--profile", str(prof), "--run", run_id, "--attempt", str(attempt)],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    rc = proc.returncode
                    out, err = proc.stdout.strip(), proc.stderr.strip()
                except subprocess.TimeoutExpired as exc:
                    infra_error = "timeout"
                    raw_out = exc.stdout or ""
                    raw_err = exc.stderr or ""
                    out = raw_out.decode("utf-8", errors="replace") if isinstance(raw_out, bytes) else raw_out
                    err = raw_err.decode("utf-8", errors="replace") if isinstance(raw_err, bytes) else raw_err
                except OSError as exc:
                    infra_error = f"os_error:{type(exc).__name__}"
                elapsed_ms = int((time.monotonic() - t0) * 1000)

                ev = evaluate_attempt_output(
                    out,
                    err,
                    rc,
                    run_id=run_id,
                    attempt=attempt,
                    os_name=os_name,
                    prof_dir=prof,
                    elapsed_ms=elapsed_ms,
                    replay_cmd=replay_cmd,
                    infra_error=infra_error,
                )
                if not ev["ok"]:
                    all_ok = False
                expected_total += ev["expected"]
                passed_total += ev["passed"]
                failed_total += ev["failed"]
                unrun_total += ev["unrun"]
                first_divergence = first_divergence or ev["first_divergence"]
                if ev["achieved_posture"] is not None:
                    achieved_posture = ev["achieved_posture"]
                if ev["fixture_digest"] is not None:
                    digests.append(ev["fixture_digest"])
                for st_ev in ev["step_events"]:
                    stream.write(json.dumps(st_ev, allow_nan=False) + "\n")

            if len(digests) == 2 and digests[0] != digests[1]:
                all_ok = False
                failed_total += 1
                first_divergence = first_divergence or "attempt_digest_mismatch"
            elif len(digests) != 2 and failed_total == 0 and unrun_total == 0:
                all_ok = False
                failed_total += 1
                first_divergence = first_divergence or "attempt_digest_missing"

            verdict = "passed" if (all_ok and expected_total > 0 and failed_total == 0 and unrun_total == 0) else (
                "failed" if failed_total > 0 else "did_not_run"
            )
            summary = {
                "run": run_id,
                "target": "hosted-plane/hst03",
                "os": os_name,
                "embedding": "Hosted",
                "adapter": "hosted-egress-broker",
                "achieved_posture": achieved_posture,
                "kernel_fencing": False,
                "exclusions": ["native_kernel_enforcement", "hst03_g2_native_policy_recheck"]
                + (["linux_namespace_seccomp_confinement"] if os_name == "macos" else []),
                "fixture_digest": digests[0] if digests else None,
                "expected": expected_total,
                "passed": passed_total,
                "failed": failed_total,
                "unrun": unrun_total,
                "first_divergence": first_divergence,
                "result": verdict,
                "replay_cmd": replay_cmd,
            }
            stream.write(json.dumps(summary, allow_nan=False) + "\n")
            print(json.dumps(summary, allow_nan=False), flush=True)
            return 0 if verdict == "passed" else (2 if verdict == "did_not_run" else 1)
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
