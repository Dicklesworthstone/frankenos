#!/usr/bin/env python3
"""Hosted end-to-end workflow scripts for WF-4 and WF-6 (`fos-efmqq.1`).

Drives ONLY public `fos` commands (via `fos-sh --nerve-sock ... -c "fos ..."`)
against fresh live `hosted-plane` processes, ending each workflow with checks
made outside the plane (OS processes, disk files, and raw `witness.log` chain).

Rules enforced:
- Evidence class is strictly `Hosted` (never Simulated, VM, or Native).
- Any step whose command does not exist is recorded as `did-not-run` with its
  owning bead from `.beads/issues.jsonl`, never counts as passed, and causes
  the script to exit non-zero (2), never 0.
- `--self-test` runs unit tests for the step runner and its verdict rules.

Invocation:
  python3 -IB scripts/test_wf_e2e.py --bin <fos-sh> --hosted-plane <hosted-plane>
  python3 -IB scripts/test_wf_e2e.py --self-test
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
import uuid
from typing import Any


BEAD_RE = re.compile(r"^fos-[a-z0-9]+(?:\.[0-9]+)?$")
TOKEN_RE = re.compile(r"svc:[a-z0-9_.:-]+|fos-service-[0-9a-f]{64}", re.IGNORECASE)
SESSION_RE = re.compile(r"fos-session-[0-9a-f]{64}", re.IGNORECASE)


def as_nonneg_int(val: Any) -> int | None:
    """Decode narrow JSON int or Appendix D wide-u64 decimal string."""
    if isinstance(val, bool):
        return None
    if isinstance(val, int) and val >= 0:
        return val
    if isinstance(val, str) and val.isdigit():
        return int(val)
    return None


def redact_cmd(cmd: str) -> str:
    cmd = TOKEN_RE.sub("<redacted-service-token>", cmd)
    return SESSION_RE.sub("<redacted-session-secret>", cmd)


def redact_value(val: Any) -> Any:
    """Recursively redact service tokens and session secrets in any report value."""
    if isinstance(val, str):
        return redact_cmd(val)
    if isinstance(val, list):
        return [redact_value(item) for item in val]
    if isinstance(val, tuple):
        return [redact_value(item) for item in val]
    if isinstance(val, dict):
        return {redact_value(k): redact_value(v) for k, v in val.items()}
    return val


def pid_exists(pid: int) -> bool:
    """True if PID still exists in the OS process table (including unreaped zombies)."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def pid_is_running(pid: int) -> bool:
    """True only if PID is alive and NOT a zombie awaiting parent waitpid()."""
    if not pid_exists(pid):
        return False
    proc_stat = Path(f"/proc/{pid}/stat")
    if proc_stat.is_file():
        try:
            raw = proc_stat.read_text(encoding="utf-8", errors="replace")
            rparen = raw.rfind(")")
            if rparen != -1:
                rest = raw[rparen + 1 :].lstrip()
                if rest and rest[0] in ("Z", "X"):
                    return False
        except OSError:
            return False
    return True


def wait_until_exited(pid: int, timeout_s: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not pid_is_running(pid):
            return True
        time.sleep(0.025)
    return not pid_is_running(pid)


def verify_witness_log_chain(witness_path: Path) -> tuple[bool, str | None, list[dict[str, Any]]]:
    if not witness_path.is_file():
        return False, f"missing witness.log at {witness_path}", []
    raw = witness_path.read_text(encoding="utf-8")
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    if not lines:
        return False, "witness.log is empty", []
    records: list[dict[str, Any]] = []
    prev_hash: str | None = None
    for idx, ln in enumerate(lines, start=1):
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError as exc:
            return False, f"witness.log line {idx} invalid JSON: {exc}", records
        seq = rec.get("seq")
        rec_hash = rec.get("record_hash", "")
        rec_prev = rec.get("prev_hash", "")
        if seq != idx:
            return False, f"witness.log line {idx} has seq={seq}, expected {idx}", records
        if not isinstance(rec_hash, str) or not rec_hash.startswith("blake3:") or len(rec_hash) != 71:
            return False, f"witness.log seq={idx} invalid record_hash={rec_hash!r}", records
        if prev_hash is not None and rec_prev != prev_hash:
            return (
                False,
                f"witness.log seq={idx} prev_hash={rec_prev!r} != prior record_hash={prev_hash!r}",
                records,
            )
        prev_hash = rec_hash
        records.append(rec)
    return True, None, records


class StepRunner:
    """Collects workflow steps and computes honest verdicts and exit codes."""

    def __init__(self, run_id: str, source_tree: str, target: str) -> None:
        self.run_id = redact_cmd(run_id)
        self.source_tree = redact_cmd(source_tree)
        self.target = redact_cmd(target)
        self.steps: list[dict[str, Any]] = []

    def record_passed(
        self,
        workflow: str,
        case: str,
        command: str,
        expected: Any,
        observed: Any,
        elapsed_ms: int,
    ) -> None:
        self.steps.append(
            {
                "step": len(self.steps) + 1,
                "workflow": redact_cmd(workflow),
                "case": redact_cmd(case),
                "status": "passed",
                "evidence_class": "Hosted",
                "command": redact_cmd(command),
                "expected": redact_value(expected),
                "observed": redact_value(observed),
                "first_divergence": None,
                "elapsed_ms": elapsed_ms,
            }
        )

    def record_failed(
        self,
        workflow: str,
        case: str,
        command: str,
        expected: Any,
        observed: Any,
        divergence: str,
        elapsed_ms: int,
    ) -> None:
        self.steps.append(
            {
                "step": len(self.steps) + 1,
                "workflow": redact_cmd(workflow),
                "case": redact_cmd(case),
                "status": "failed",
                "evidence_class": "Hosted",
                "command": redact_cmd(command),
                "expected": redact_value(expected),
                "observed": redact_value(observed),
                "first_divergence": redact_cmd(divergence),
                "elapsed_ms": elapsed_ms,
            }
        )

    def record_did_not_run(
        self,
        workflow: str,
        case: str,
        command: str,
        owner_bead: str,
        reason: str,
    ) -> None:
        if not BEAD_RE.match(owner_bead):
            raise ValueError(f"did-not-run step `{case}` must name a valid owner_bead, got {owner_bead!r}")
        if not reason.strip():
            raise ValueError(f"did-not-run step `{case}` must state a reason")
        safe_reason = redact_cmd(reason)
        self.steps.append(
            {
                "step": len(self.steps) + 1,
                "workflow": redact_cmd(workflow),
                "case": redact_cmd(case),
                "status": "did-not-run",
                "evidence_class": "Hosted",
                "owner_bead": owner_bead,
                "command": redact_cmd(command),
                "expected": "implemented public fos command",
                "observed": f"command does not exist ({safe_reason})",
                "first_divergence": f"missing command owned by {owner_bead}: {safe_reason}",
                "elapsed_ms": 0,
            }
        )

    def counts(self) -> dict[str, int]:
        passed = sum(1 for s in self.steps if s["status"] == "passed")
        failed = sum(1 for s in self.steps if s["status"] == "failed")
        dnr = sum(1 for s in self.steps if s["status"] == "did-not-run")
        return {
            "steps_total": len(self.steps),
            "steps_passed": passed,
            "steps_failed": failed,
            "steps_did_not_run": dnr,
        }

    def verdict_and_exit(self) -> tuple[str, int]:
        c = self.counts()
        if c["steps_failed"] > 0:
            return "failed", 1
        if c["steps_total"] == 0 or c["steps_did_not_run"] > 0:
            return "did-not-run", 2
        return "passed", 0

    def report(self, inputs: dict[str, Any], replay_cmd: str) -> tuple[dict[str, Any], int]:
        verdict, code = self.verdict_and_exit()
        first_div = next(
            (s["first_divergence"] for s in self.steps if s["status"] == "failed"),
            None,
        ) or next(
            (s["first_divergence"] for s in self.steps if s["first_divergence"] is not None),
            None,
        )
        doc = {
            "run_id": self.run_id,
            "source_tree": self.source_tree,
            "target": self.target,
            "evidence_class": "Hosted",
            "embedding": "Hosted",
            "inputs": redact_value(inputs),
            "replay_cmd": redact_cmd(replay_cmd),
            "verdict": verdict,
            "first_divergence": redact_value(first_div),
            "counts": self.counts(),
            "steps": self.steps,
        }
        return doc, code


class HostedPlaneSession:
    """Starts an isolated fresh profile + live `hosted-plane workspace-serve`."""

    def __init__(self, plane_bin: Path, tag: str) -> None:
        self.plane_bin = plane_bin
        self.root = Path("/tmp") / f"fwf-{os.getpid()}-{tag}-{uuid.uuid4().hex[:6]}"
        self.profile = self.root / "profile"
        self.workspace = self.root / "workspace"
        self.proc: subprocess.Popen[str] | None = None
        self.nerve_sock: Path | None = None
        self.tracked_pids: list[int] = []

    def __enter__(self) -> "HostedPlaneSession":
        self.profile.mkdir(parents=True, exist_ok=True)
        (self.workspace / "src").mkdir(parents=True, exist_ok=True)
        (self.workspace / "src" / "app.rs").write_text("pub fn answer() -> u32 { 42 }\n", encoding="utf-8")

        init = subprocess.run(
            [
                str(self.plane_bin),
                "workspace-init",
                "--profile",
                str(self.profile),
                "--workspace",
                str(self.workspace),
                "--budget",
                "1000",
                "--cleanup-reserve",
                "50",
                "--final-turn-reserve",
                "50",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if init.returncode != 0:
            raise RuntimeError(f"workspace-init failed ({init.returncode}): {init.stderr}")

        self.proc = subprocess.Popen(
            [
                str(self.plane_bin),
                "workspace-serve",
                "--profile",
                str(self.profile),
                "--workspace",
                str(self.workspace),
                "--timeout-secs",
                "120",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout is not None
        ready_line = self.proc.stdout.readline().strip()
        if not ready_line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"workspace-serve exited before ready line: {err}")
        ready = json.loads(ready_line)
        if ready.get("event") != "workspace.serve.ready":
            raise RuntimeError(f"unexpected ready payload: {ready_line}")
        self.nerve_sock = Path(ready["nerve_sock"])
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
                except Exception:
                    pass
        for pid in self.tracked_pids:
            if pid_is_running(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        shutil.rmtree(self.root, ignore_errors=True)


def run_fos(
    fos_bin: Path,
    nerve_sock: Path,
    cmd: str,
    *,
    stdin_text: str | None = None,
    timeout: int = 30,
) -> tuple[int, str, str, int]:
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(fos_bin), "--nerve-sock", str(nerve_sock), "-c", cmd],
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms


def run_fos_as_a_person(fos_bin: Path, nerve_sock: Path, cmd: str) -> tuple[int, str]:
    """The same at a terminal that no process of this test holds, as `--full` asks for."""
    scripts = str(Path(__file__).resolve().parent)
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    from test_fos_plane_e2e import at_another_terminal

    shown = at_another_terminal("", str(fos_bin.resolve()), "--nerve-sock", str(nerve_sock), "-c", cmd)
    return int(shown["code"]), str(shown["seen"]).replace("\r\n", "\n")


def agent_doctor_divergence(text: str, data: dict[str, Any]) -> str | None:
    """What is wrong with the short report: it names the failed check and who can see more, and offers no repair."""
    found = data.get("findings", [])
    bad = [f for f in found if f.get("check_id") == "atlas_witness_agreement" and f.get("status") == "failed"]
    if data.get("overall_status") != "failed" or not bad:
        return f"the doctor of an agent missed atlas_witness_agreement: {data}"
    if bad[0].get("repair_action") is not None or "fos doctor --full" not in str(bad[0].get("detail")):
        return f"the doctor of an agent has to point to a person at a terminal: {bad[0]}"
    if "doctor status=failed" not in text or "atlas_witness_agreement" not in text:
        return f"the text for an agent does not match --json: {text!r}"
    return None


def run_wf4(runner: StepRunner, fos_bin: Path, plane_bin: Path) -> None:
    """WF-4 (Hosted): `fos situation` (text + JSON), Atlas detail, hidden-object failure run, outside check."""
    with HostedPlaneSession(plane_bin, "wf4") as sess:
        assert sess.nerve_sock is not None
        sock = sess.nerve_sock

        # Step 1: start two services, crash `beta` from outside, issue one waiting approval.
        t0 = time.monotonic()
        rc_a, out_a, err_a, _ = run_fos(fos_bin, sock, "fos service start alpha --json")
        rc_b, out_b, err_b, _ = run_fos(fos_bin, sock, "fos service start beta --json")
        if rc_a != 0 or rc_b != 0:
            runner.record_failed(
                "WF-4",
                "wf4:setup-services-and-approval",
                "fos service start alpha --json && fos service start beta --json",
                {"rc_a": 0, "rc_b": 0},
                {"rc_a": rc_a, "rc_b": rc_b, "err_a": err_a, "err_b": err_b},
                "failed to start supervised services",
                int((time.monotonic() - t0) * 1000),
            )
            return

        alpha_pid = int(json.loads(out_a)["data"]["pid"])
        beta_pid = int(json.loads(out_b)["data"]["pid"])
        sess.tracked_pids.extend([alpha_pid, beta_pid])
        os.kill(beta_pid, signal.SIGKILL)
        beta_dead = wait_until_exited(beta_pid)

        chall_cmd = (
            "fos approval challenge op-wf4-wait service.fault "
            '\'{"name":"alpha"}\' rollback-by-start nonce-wf4-1 --json'
        )
        rc_c, out_c, err_c, _ = run_fos(fos_bin, sock, chall_cmd)
        elapsed = int((time.monotonic() - t0) * 1000)
        if not beta_dead or rc_c != 0:
            runner.record_failed(
                "WF-4",
                "wf4:setup-services-and-approval",
                chall_cmd,
                {"beta_dead": True, "challenge_rc": 0},
                {"beta_dead": beta_dead, "challenge_rc": rc_c, "err": err_c},
                "failed external crash or approval challenge setup",
                elapsed,
            )
            return
        runner.record_passed(
            "WF-4",
            "wf4:setup-services-and-approval",
            "fos service start alpha; fos service start beta; kill -9 <beta>; fos approval challenge op-wf4-wait ...",
            {"alpha_alive": True, "beta_killed": True, "approval_created": "op-wf4-wait"},
            {"alpha_pid": alpha_pid, "beta_pid": beta_pid, "challenge_ok": json.loads(out_c).get("ok")},
            elapsed,
        )

        # Step 2: `fos situation` (text + --json) must give one consistent answer.
        t0 = time.monotonic()
        rc_txt, sit_txt, err_txt, _ = run_fos(fos_bin, sock, "fos situation")
        rc_js, sit_js, err_js, _ = run_fos(fos_bin, sock, "fos situation --json")
        elapsed = int((time.monotonic() - t0) * 1000)
        div: str | None = None
        sit_data: dict[str, Any] = {}
        waiting_state: str | None = None
        # Every source answers, so the code is the one of `fos doctor`: 13, because `beta` is dead.
        if rc_txt != 13 or rc_js != 13:
            div = f"situation exit mismatch: text={rc_txt} json={rc_js} err_txt={err_txt!r} err_js={err_js!r}"
        else:
            env = json.loads(sit_js)
            sit_data = env.get("data", {})
            running = sit_data.get("running", {})
            degraded = sit_data.get("degraded", {})
            caller = sit_data.get("caller_may_do", {})
            waiting = sit_data.get("waiting_approvals", {})
            waiting_state = waiting.get("state")
            deg_names = [s.get("name") for s in (degraded.get("services") or [])]
            wait_ids = [w.get("operation_id") for w in (waiting.get("items") or [])]
            if not env.get("ok") or sit_data.get("plane", {}).get("state") != "known":
                div = "plane state not known in --json"
            elif running.get("services_ready") != 1 or running.get("services_total") != 2:
                div = f"running counts wrong: {running}"
            elif "beta" not in deg_names or (degraded.get("crashes", {}).get("count") or 0) < 1:
                div = f"degraded missing beta or crash: {degraded}"
            elif caller.get("capabilities", {}).get("state") != "unknown":
                div = f"caller capabilities should be honest unknown: {caller}"
            elif caller.get("posture", {}).get("session_mode") != "participates":
                div = f"caller session_mode missing or wrong: {caller}"
            elif waiting_state == "known" and (
                waiting.get("count") != 1
                or waiting.get("waiting_for_decision") != 1
                or "op-wf4-wait" not in wait_ids
            ):
                div = f"waiting_approvals known payload wrong: {waiting}"
            elif waiting_state == "unknown" and (
                "approval.list" not in (waiting.get("reason") or "")
                or waiting.get("items") is not None
            ):
                div = f"waiting_approvals unknown payload wrong: {waiting}"
            elif waiting_state not in ("known", "unknown"):
                div = f"waiting_approvals unexpected state: {waiting}"
            elif (
                "plane=connected" not in sit_txt
                or "running state=known services_ready=1/2" not in sit_txt
                or "beta:crashed" not in sit_txt
                or "session_mode=participates" not in sit_txt
                or f"waiting_approvals state={waiting_state}" not in sit_txt
                or "shell_local state=known" not in sit_txt
                or "shell_services_ready" in sit_txt
                or "shell_services_ready" in sit_js
            ):
                div = f"text output disagreed with --json: {sit_txt!r}"

        if div:
            runner.record_failed(
                "WF-4",
                "wf4:situation-both-forms",
                "fos situation && fos situation --json",
                {"services_ready": "1/2", "degraded": ["beta"], "waiting_state": "known|unknown"},
                {"text": sit_txt, "json_data_keys": sorted(sit_data.keys())},
                div,
                elapsed,
            )
        else:
            runner.record_passed(
                "WF-4",
                "wf4:situation-both-forms",
                "fos situation && fos situation --json",
                {"services_ready": "1/2", "degraded": ["beta"], "waiting_state": "known|unknown"},
                {
                    "services_ready": f"{sit_data['running']['services_ready']}/{sit_data['running']['services_total']}",
                    "degraded_count": sit_data["degraded"]["count"],
                    "waiting_state": waiting_state,
                    "waiting_count": sit_data["waiting_approvals"]["count"],
                    "capabilities_state": sit_data["caller_may_do"]["capabilities"]["state"],
                },
                elapsed,
            )

        if waiting_state != "known":
            runner.record_did_not_run(
                "WF-4",
                "wf4:waiting-approvals-list",
                "fos situation --json (approval.list)",
                "fos-w7zqs",
                "hosted-plane binary under test has no `approval.list` method yet (SEC.06 G2 / fos-w7zqs)",
            )

        # Step 3: Caller capability/grant inventory command does not exist yet on hosted-plane.
        runner.record_did_not_run(
            "WF-4",
            "wf4:caller-capability-inventory",
            "fos capability list --json",
            "fos-0s9g",
            "hosted-plane has no capability/grant listing method (SEC.03 G2 / fos-0s9g, parent fos-udk78)",
        )

        # Step 4: Ask Atlas and crash store for the detail behind the degraded entry (`beta`).
        t0 = time.monotonic()
        rc_at, out_at, err_at, _ = run_fos(fos_bin, sock, "fos atlas query --json")
        rc_cl, out_cl, err_cl, _ = run_fos(fos_bin, sock, "fos crash list --json")
        elapsed = int((time.monotonic() - t0) * 1000)
        crash_id: str | None = None
        div = None
        if rc_at != 0 or rc_cl != 0:
            div = f"atlas/crash query failed: atlas_rc={rc_at} crash_rc={rc_cl} err={err_at!r} {err_cl!r}"
        else:
            at_recs = json.loads(out_at)["data"].get("records", [])
            beta_starts = [
                r
                for r in at_recs
                if r.get("kind") == "OpCommit"
                and r.get("payload", {}).get("method") == "service.start"
                and r.get("payload", {}).get("receipt", {}).get("name") == "beta"
            ]
            crashes = json.loads(out_cl)["data"].get("crashes", [])
            beta_crashes = [c for c in crashes if c.get("component") == "service.beta"]
            if not beta_starts:
                div = "Atlas records missing service.start commit for degraded service beta"
            elif not beta_crashes:
                div = f"crash list missing service.beta: {crashes}"
            else:
                crash_id = beta_crashes[0]["crash_id"]
                rc_cv, out_cv, err_cv, _ = run_fos(
                    fos_bin, sock, f"fos crash view {crash_id} --clearance public --json"
                )
                if rc_cv != 0:
                    div = f"crash view failed: rc={rc_cv} err={err_cv!r}"
                else:
                    cv = json.loads(out_cv)["data"]
                    if cv.get("component") != "service.beta" or cv.get("signal") != 9:
                        div = f"crash view detail mismatch: {cv}"
                    elif "private_payload" in cv:
                        div = "public crash view leaked private_payload"

        if div:
            runner.record_failed(
                "WF-4",
                "wf4:atlas-detail-behind-degraded",
                "fos atlas query --json && fos crash list --json && fos crash view <id> --json",
                {"atlas_beta_start": True, "crash_component": "service.beta", "signal": 9},
                {"crash_id": crash_id},
                div,
                elapsed,
            )
        else:
            runner.record_passed(
                "WF-4",
                "wf4:atlas-detail-behind-degraded",
                "fos atlas query --json && fos crash list --json && fos crash view <id> --json",
                {"atlas_beta_start": True, "crash_component": "service.beta", "signal": 9},
                {"crash_id": crash_id, "public_private_payload_absent": True},
                elapsed,
            )

        # Step 5 (WF-4 Failure run): Hidden object shows as withheld and never appears in any count.
        t0 = time.monotonic()
        hidden_canary = "WF4_HIDDEN_SECRET_OBJECT_9911"
        r1 = run_fos(fos_bin, sock, "fos graph add-node wf4-root public degraded-root --json")
        r2 = run_fos(fos_bin, sock, f"fos graph add-node wf4-hidden secret {hidden_canary} --json")
        r3 = run_fos(fos_bin, sock, "fos graph add-edge wf4-root wf4-hidden owns_region secret --json")
        rc_gq, out_gq, err_gq, _ = run_fos(fos_bin, sock, "fos graph query wf4-root --scope public --json")
        rc_st, out_st, _, _ = run_fos(fos_bin, sock, "fos situation --clearance public")
        rc_sj, out_sj, _, _ = run_fos(fos_bin, sock, "fos situation --clearance public --json")
        elapsed = int((time.monotonic() - t0) * 1000)

        div = None
        withheld_keys: list[str] = []
        reachable_count = -1
        if any(r[0] != 0 for r in (r1, r2, r3)) or rc_gq != 0 or rc_st != 13 or rc_sj != 13:
            div = f"hidden-object setup/query failed: gq={rc_gq} st={rc_st} sj={rc_sj} err={err_gq!r}"
        else:
            gq = json.loads(out_gq)["data"]
            nodes = gq.get("reachable_nodes", [])
            reachable_count = len(nodes)
            sj = json.loads(out_sj)["data"]
            cap_fields = sj.get("caller_may_do", {}).get("capsule", {}).get("fields", {})
            withheld_keys = [k for k, v in cap_fields.items() if isinstance(v, dict) and v.get("state") == "withheld"]
            if not withheld_keys:
                div = f"public situation capsule had no withheld secret field: {cap_fields}"
            elif any("value" in cap_fields[k] for k in withheld_keys):
                div = f"withheld capsule field leaked value: {cap_fields}"
            elif ":withheld" not in out_st:
                div = f"text situation did not surface withheld field: {out_st!r}"
            elif "CAPSULE_SECRET_CANARY" in out_sj or "CAPSULE_SECRET_CANARY" in out_st:
                div = "capsule secret canary leaked into public situation"
            elif hidden_canary in out_gq or "wf4-hidden" in out_gq:
                div = f"hidden secret graph object leaked into public query: {out_gq}"
            elif reachable_count != 1:
                div = f"hidden secret node inflated public count: reachable_nodes={nodes}"
            elif sj.get("running", {}).get("services_total") != 2 or sj.get("waiting_approvals", {}).get("count") not in (None, 1):
                div = "hidden object altered situation counts"

        if div:
            runner.record_failed(
                "WF-4",
                "wf4:failure-hidden-object-withheld",
                "fos situation --clearance public --json && fos graph query wf4-root --scope public --json",
                {"withheld_present": True, "public_graph_nodes": 1, "canary_leaked": False},
                {"withheld_keys": withheld_keys, "reachable_count": reachable_count},
                div,
                elapsed,
            )
        else:
            runner.record_passed(
                "WF-4",
                "wf4:failure-hidden-object-withheld",
                "fos situation --clearance public --json && fos graph query wf4-root --scope public --json",
                {"withheld_present": True, "public_graph_nodes": 1, "canary_leaked": False},
                {"withheld_keys": withheld_keys, "public_graph_nodes": reachable_count},
                elapsed,
            )

        # Step 6: Outside-the-plane check (real OS PIDs, zero zombies, disk files, raw Witness log chain).
        t0 = time.monotonic()
        alpha_alive = pid_is_running(alpha_pid)
        beta_still_in_table = pid_exists(beta_pid)
        atlas_exists = (sess.profile / "atlas.view").is_file()
        chain_ok, chain_err, records = verify_witness_log_chain(sess.profile / "witness.log")
        elapsed = int((time.monotonic() - t0) * 1000)

        has_alpha = any(
            r.get("kind") == "OpCommit"
            and r.get("payload", {}).get("method") == "service.start"
            and r.get("payload", {}).get("receipt", {}).get("name") == "alpha"
            for r in records
        )
        has_beta = any(
            r.get("kind") == "OpCommit"
            and r.get("payload", {}).get("method") == "service.start"
            and r.get("payload", {}).get("receipt", {}).get("name") == "beta"
            for r in records
        )
        has_approval = any(
            r.get("kind") == "OpIntent"
            and r.get("payload", {}).get("method") == "approval.challenge"
            and r.get("payload", {}).get("operation_id") == "op-wf4-wait"
            for r in records
        )
        div = None
        if not alpha_alive or beta_still_in_table:
            div = f"OS process state mismatch: alpha_alive={alpha_alive} beta_still_in_table={beta_still_in_table}"
        elif not atlas_exists:
            div = "profile/atlas.view missing on disk"
        elif not chain_ok:
            div = f"witness.log chain invalid: {chain_err}"
        elif not (has_alpha and has_beta and has_approval):
            div = f"witness.log missing records: alpha={has_alpha} beta={has_beta} approval={has_approval}"

        if div:
            runner.record_failed(
                "WF-4",
                "wf4:outside-plane-check",
                "external check: os.kill(pid, 0) + profile/atlas.view + raw witness.log hash chain",
                {"alpha_alive": True, "beta_reaped": True, "witness_chain_ok": True},
                {"alpha_alive": alpha_alive, "beta_reaped": not beta_still_in_table, "witness_records": len(records)},
                div,
                elapsed,
            )
        else:
            runner.record_passed(
                "WF-4",
                "wf4:outside-plane-check",
                "external check: os.kill(pid, 0) + profile/atlas.view + raw witness.log hash chain",
                {"alpha_alive": True, "beta_reaped": True, "witness_chain_ok": True},
                {"alpha_alive": True, "beta_reaped": True, "witness_records": len(records)},
                elapsed,
            )


def run_wf6(runner: StepRunner, fos_bin: Path, plane_bin: Path) -> None:
    """WF-6 (Hosted): external service crash, restart, crash record, doctor fault + repair, undo gap, outside check."""
    with HostedPlaneSession(plane_bin, "wf6") as sess:
        assert sess.nerve_sock is not None
        sock = sess.nerve_sock

        # Step 1: start service `worker`, capture PID + token, kill PID from outside.
        t0 = time.monotonic()
        rc_s1, out_s1, err_s1, _ = run_fos(fos_bin, sock, "fos service start worker --json")
        rc_t1, out_t1, err_t1, _ = run_fos(fos_bin, sock, "fos service token worker")
        if rc_s1 != 0 or rc_t1 != 0:
            runner.record_failed(
                "WF-6",
                "wf6:start-and-external-crash",
                "fos service start worker --json && fos service token worker",
                {"start_rc": 0, "token_rc": 0},
                {"start_rc": rc_s1, "token_rc": rc_t1, "err": err_s1 + err_t1},
                "failed to start worker service",
                int((time.monotonic() - t0) * 1000),
            )
            return

        pid_1 = int(json.loads(out_s1)["data"]["pid"])
        token_1 = out_t1.strip()
        sess.tracked_pids.append(pid_1)
        alive_before = pid_is_running(pid_1)
        os.kill(pid_1, signal.SIGKILL)
        dead_after = wait_until_exited(pid_1)
        elapsed = int((time.monotonic() - t0) * 1000)
        if not alive_before or not dead_after:
            runner.record_failed(
                "WF-6",
                "wf6:start-and-external-crash",
                "fos service start worker --json && kill -9 <pid>",
                {"alive_before": True, "dead_after": True},
                {"pid_1": pid_1, "alive_before": alive_before, "dead_after": dead_after},
                "external SIGKILL check failed",
                elapsed,
            )
            return
        runner.record_passed(
            "WF-6",
            "wf6:start-and-external-crash",
            "fos service start worker --json && kill -9 <pid>",
            {"alive_before": True, "dead_after": True},
            {"pid_1": pid_1, "killed_externally": True},
            elapsed,
        )

        # Step 2: crash record is captured and service reports crashed.
        t0 = time.monotonic()
        rc_cl, out_cl, err_cl, _ = run_fos(fos_bin, sock, "fos crash list --json")
        rc_st, out_st, err_st, _ = run_fos(fos_bin, sock, "fos service status worker --json")
        elapsed = int((time.monotonic() - t0) * 1000)
        crash_id: str | None = None
        div: str | None = None
        if rc_cl != 0 or rc_st != 0:
            div = f"crash list / service status failed: cl={rc_cl} st={rc_st} err={err_cl!r} {err_st!r}"
        else:
            crashes = json.loads(out_cl)["data"].get("crashes", [])
            w_crashes = [c for c in crashes if c.get("component") == "service.worker"]
            st_data = json.loads(out_st)["data"]
            if st_data.get("state") != "crashed" or st_data.get("alive") is not False:
                div = f"worker status not crashed: {st_data}"
            elif not w_crashes:
                div = f"missing crash record for service.worker: {crashes}"
            else:
                crash_id = w_crashes[0]["crash_id"]
                rc_cv, out_cv, err_cv, _ = run_fos(fos_bin, sock, f"fos crash view {crash_id} --json")
                if rc_cv != 0 or json.loads(out_cv)["data"].get("signal") != 9:
                    div = f"crash view did not record SIGKILL signal=9: rc={rc_cv} out={out_cv!r} err={err_cv!r}"

        if div:
            runner.record_failed(
                "WF-6",
                "wf6:crash-record-present",
                "fos crash list --json && fos crash view <id> --json && fos service status worker --json",
                {"service_state": "crashed", "crash_component": "service.worker", "signal": 9},
                {"crash_id": crash_id},
                div,
                elapsed,
            )
        else:
            runner.record_passed(
                "WF-6",
                "wf6:crash-record-present",
                "fos crash list --json && fos crash view <id> --json && fos service status worker --json",
                {"service_state": "crashed", "crash_component": "service.worker", "signal": 9},
                {"crash_id": crash_id, "service_state": "crashed"},
                elapsed,
            )

        # Step 3: service is started again with a fresh PID, and old authority stays revoked.
        t0 = time.monotonic()
        rc_s2, out_s2, err_s2, _ = run_fos(fos_bin, sock, "fos service start worker --json")
        pid_2 = int(json.loads(out_s2)["data"]["pid"]) if rc_s2 == 0 else 0
        sess.tracked_pids.append(pid_2)
        rc_pg, out_pg, err_pg, _ = run_fos(fos_bin, sock, "fos service ping worker")
        rc_au, out_au, err_au, _ = run_fos(
            fos_bin, sock, "fos service check-auth worker", stdin_text=f"{token_1}\n"
        )
        elapsed = int((time.monotonic() - t0) * 1000)
        div = None
        if rc_s2 != 0 or pid_2 <= 0 or pid_2 == pid_1:
            div = f"restart failed or reused pid: rc={rc_s2} pid_1={pid_1} pid_2={pid_2} err={err_s2!r}"
        elif rc_pg != 0 or f"pong=worker pid={pid_2}" not in out_pg:
            div = f"ping of restarted worker failed: rc={rc_pg} out={out_pg!r} err={err_pg!r}"
        elif rc_au != 5 or "REVOKED_AUTHORITY" not in (out_au + err_au):
            div = f"old token not revoked after crash+restart: rc={rc_au} out={out_au!r} err={err_au!r}"

        if div:
            runner.record_failed(
                "WF-6",
                "wf6:service-started-again",
                "fos service start worker --json && fos service ping worker && fos service check-auth worker",
                {"new_pid_differs": True, "ping_ok": True, "old_token_revoked": True},
                {"pid_1": pid_1, "pid_2": pid_2, "check_auth_rc": rc_au},
                div,
                elapsed,
            )
        else:
            runner.record_passed(
                "WF-6",
                "wf6:service-started-again",
                "fos service start worker --json && fos service ping worker && fos service check-auth worker",
                {"new_pid_differs": True, "ping_ok": True, "old_token_revoked": True},
                {"pid_1": pid_1, "pid_2": pid_2, "old_token_revoked": True},
                elapsed,
            )

        # Step 4: `fos doctor` names what is wrong and offers a repair (zero writes, both forms agree).
        corrupted_bytes = b"corrupted-atlas-view-wf6\n"
        atlas_path = sess.profile / "atlas.view"
        atlas_path.write_bytes(corrupted_bytes)

        t0 = time.monotonic()
        rc_at, agent_txt, err_at, _ = run_fos(fos_bin, sock, "fos doctor")
        rc_aj, agent_js, err_aj, _ = run_fos(fos_bin, sock, "fos doctor --json")
        rc_dt, doc_txt = run_fos_as_a_person(fos_bin, sock, "fos doctor --full")
        rc_dj, doc_js = run_fos_as_a_person(fos_bin, sock, "fos doctor --full --json")
        elapsed = int((time.monotonic() - t0) * 1000)
        div = None
        repair_offered: str | None = None
        invariant_named: str | None = None
        if [rc_at, rc_aj, rc_dt, rc_dj] != [13] * 4:
            div = (
                f"fos doctor expected exit 13 (findings): agent={rc_at},{rc_aj} person={rc_dt},{rc_dj} "
                f"err={err_at!r} {err_aj!r} {doc_txt!r} {doc_js!r}"
            )
        elif div_agent := agent_doctor_divergence(agent_txt, json.loads(agent_js)["data"]):
            div = div_agent
        else:
            ddata = json.loads(doc_js)["data"]
            findings = ddata.get("findings", [])
            bad = [
                f
                for f in findings
                if f.get("check_id") == "atlas_witness_agreement" and f.get("status") == "failed"
            ]
            if ddata.get("overall_status") != "failed":
                div = f"doctor did not fail on corrupted atlas.view: {ddata}"
            elif as_nonneg_int(ddata.get("observed_writes")) != 0 or ddata.get("tree_unchanged") is not True:
                div = (
                    f"doctor was not read-only: writes={ddata.get('observed_writes')!r} "
                    f"unchanged={ddata.get('tree_unchanged')!r}"
                )
            elif not bad:
                div = f"doctor missed atlas_witness_agreement finding: {findings}"
            else:
                repair_offered = bad[0].get("repair_action")
                invariant_named = bad[0].get("invariant")
                if not repair_offered:
                    div = f"doctor finding offered no repair_action: {bad[0]}"
                elif (
                    "doctor status=failed" not in doc_txt
                    or "atlas_witness_agreement" not in doc_txt
                    or f"repair={repair_offered}" not in doc_txt
                ):
                    div = f"doctor text did not match --json finding/repair: {doc_txt!r}"

        if div:
            runner.record_failed(
                "WF-6",
                "wf6:doctor-names-fault-and-offers-repair",
                "fos doctor && fos doctor --json && fos doctor --full && fos doctor --full --json",
                {"status": "failed", "check": "atlas_witness_agreement", "writes": 0, "repair_offered": True},
                {"repair_offered": repair_offered, "invariant": invariant_named},
                div,
                elapsed,
            )
        else:
            runner.record_passed(
                "WF-6",
                "wf6:doctor-names-fault-and-offers-repair",
                "fos doctor && fos doctor --json && fos doctor --full && fos doctor --full --json",
                {"status": "failed", "check": "atlas_witness_agreement", "writes": 0, "repair_offered": True},
                {"invariant": invariant_named, "repair_action": repair_offered, "writes": 0},
                elapsed,
            )

        # Step 5: Applying a doctor repair plan with an undo token does not exist yet.
        runner.record_did_not_run(
            "WF-6",
            "wf6:doctor-apply-undoable-repair",
            "fos doctor --fix --json",
            "fos-1uovb",
            "no `fos doctor --fix` / `plane.doctor.repair` command returning a repair receipt and undo token exists yet (REL.05 G3 / fos-1uovb)",
        )

        # Step 6 (WF-6 Failure run): Undoing a doctor repair and verifying old state returns does not exist yet.
        runner.record_did_not_run(
            "WF-6",
            "wf6:failure-undo-doctor-repair",
            "fos doctor undo <undo_token> --json",
            "fos-acs9i",
            "no `fos doctor undo` command exists yet to roll back a doctor repair and restore prior state (REL.05 G3 / fos-acs9i)",
        )

        # Step 7: Outside-the-plane check (PIDs, zero zombies, unchanged corrupted atlas.view, raw Witness log chain).
        t0 = time.monotonic()
        pid1_in_table = pid_exists(pid_1)
        pid2_alive = pid_is_running(pid_2)
        atlas_unchanged = atlas_path.is_file() and atlas_path.read_bytes() == corrupted_bytes
        chain_ok, chain_err, records = verify_witness_log_chain(sess.profile / "witness.log")
        worker_starts = [
            r
            for r in records
            if r.get("kind") == "OpCommit"
            and r.get("payload", {}).get("method") == "service.start"
            and r.get("payload", {}).get("receipt", {}).get("name") == "worker"
        ]
        elapsed = int((time.monotonic() - t0) * 1000)
        div = None
        if pid1_in_table or not pid2_alive:
            div = f"OS process state wrong: pid1_in_table={pid1_in_table} pid2_alive={pid2_alive}"
        elif not atlas_unchanged:
            div = "atlas.view changed on disk despite read-only fos doctor"
        elif not chain_ok:
            div = f"witness.log chain invalid: {chain_err}"
        elif len(worker_starts) != 2:
            div = f"expected 2 worker service.start commits in witness.log, got {len(worker_starts)}"

        if div:
            runner.record_failed(
                "WF-6",
                "wf6:outside-plane-check",
                "external check: os.kill(pid, 0) + profile/atlas.view bytes + raw witness.log hash chain",
                {"pid1_reaped": True, "pid2_alive": True, "atlas_unchanged": True, "worker_starts": 2},
                {"pid1_reaped": not pid1_in_table, "pid2_alive": pid2_alive, "worker_starts": len(worker_starts)},
                div,
                elapsed,
            )
        else:
            runner.record_passed(
                "WF-6",
                "wf6:outside-plane-check",
                "external check: os.kill(pid, 0) + profile/atlas.view bytes + raw witness.log hash chain",
                {"pid1_reaped": True, "pid2_alive": True, "atlas_unchanged": True, "worker_starts": 2},
                {
                    "pid1_reaped": True,
                    "pid2_alive": True,
                    "atlas_unchanged": True,
                    "worker_starts": len(worker_starts),
                    "witness_records": len(records),
                },
                elapsed,
            )


def run_self_test() -> int:
    """Unit tests for StepRunner verdicts (fos-efmqq.1 acceptance criteria)."""
    # 1. Zero cases -> did-not-run, exit 2 (never passed).
    r0 = StepRunner("u0", "src", "target")
    assert r0.verdict_and_exit() == ("did-not-run", 2)

    # 2. All passed -> passed, exit 0.
    r1 = StepRunner("u1", "src", "target")
    r1.record_passed("WF-4", "a", "fos situation", 1, 1, 5)
    assert r1.verdict_and_exit() == ("passed", 0)
    assert r1.counts() == {"steps_total": 1, "steps_passed": 1, "steps_failed": 0, "steps_did_not_run": 0}

    # 3. Passed + did-not-run -> did-not-run, exit 2; did-not-run never increments passed.
    r2 = StepRunner("u2", "src", "target")
    r2.record_passed("WF-6", "a", "fos doctor", 1, 1, 5)
    r2.record_did_not_run("WF-6", "b", "fos doctor --fix", "fos-1uovb", "not built")
    assert r2.verdict_and_exit() == ("did-not-run", 2)
    assert r2.counts() == {"steps_total": 2, "steps_passed": 1, "steps_failed": 0, "steps_did_not_run": 1}

    # 4. Missing or invalid owner_bead on did-not-run -> ValueError.
    r3 = StepRunner("u3", "src", "target")
    for bad in ("", "unknown", "bd-123"):
        try:
            r3.record_did_not_run("WF-6", "bad", "fos x", bad, "missing")
            raise AssertionError(f"expected ValueError for owner_bead={bad!r}")
        except ValueError:
            pass

    # 5. Any failed overrides did-not-run -> failed, exit 1.
    r4 = StepRunner("u4", "src", "target")
    r4.record_passed("WF-4", "a", "fos situation", 1, 1, 2)
    r4.record_did_not_run("WF-4", "b", "fos cap", "fos-0s9g", "missing")
    r4.record_failed("WF-4", "c", "fos atlas", 1, 0, "mismatch", 3)
    assert r4.verdict_and_exit() == ("failed", 1)

    # 6. Secret token and session secret redaction across every StepRunner field (`fos-efmqq.1`).
    svc_tok = f"fos-service-{'0f' * 32}"
    sess_tok = f"fos-session-{'a5' * 32}"
    svc_tok_2 = f"fos-service-{'1e' * 32}"
    sess_tok_2 = f"fos-session-{'b6' * 32}"
    svc_tok_3 = f"fos-service-{'2d' * 32}"
    sess_tok_3 = f"fos-session-{'c7' * 32}"
    assert "<redacted-service-token>" in redact_cmd("echo svc:worker:r1:g1:deadbeef | fos service check-auth worker")
    assert "deadbeef" not in redact_cmd("echo svc:worker:r1:g1:deadbeef | fos service check-auth worker")
    assert redact_cmd(f"echo {svc_tok} | cat") == "echo <redacted-service-token> | cat"
    assert redact_cmd(f"echo {sess_tok} | cat") == "echo <redacted-session-secret> | cat"

    r5 = StepRunner(f"u5-{sess_tok_3}", f"src/{svc_tok_3}", f"target/{sess_tok_2}")
    r5.record_passed(
        f"WF-4-{svc_tok}",
        f"p-{sess_tok}",
        f"echo {svc_tok} | fos service check-auth worker",
        {"expected_tok": svc_tok_2, "plain_num": 1},
        {"observed_list": [sess_tok_2, "plain-ok"], sess_tok: "nested-val"},
        1,
    )
    r5.record_failed(
        f"WF-6-{sess_tok_2}",
        f"f-{svc_tok_2}",
        f"echo {sess_tok} | fos situation",
        f"want {svc_tok_3}",
        {"stderr": f"got {sess_tok_3} and svc:worker:r2:g2:feedface"},
        f"divergence saw {sess_tok_2} and {svc_tok_2}",
        2,
    )
    r5.record_did_not_run(
        "WF-6",
        "d",
        "echo svc:worker:r1:g1:cafebabe | fos doctor --fix",
        "fos-1uovb",
        f"not built for {sess_tok_3} / {svc_tok_3}",
    )
    r5.record_passed(
        "WF-4",
        "tuple-case",
        "fos situation",
        (svc_tok_2, ("plain-tuple", sess_tok_2)),
        ("ok",),
        1,
    )
    report5, code5 = r5.report(
        inputs={"plain": "keep-me", "secret_val": sess_tok_2, svc_tok_2: "key-secret"},
        replay_cmd=f"python3 test_wf_e2e.py --tok {svc_tok_3} --sess {sess_tok_3}",
    )
    assert code5 == 1
    wire5 = json.dumps(report5)
    for leaked in (
        svc_tok,
        sess_tok,
        svc_tok_2,
        sess_tok_2,
        svc_tok_3,
        sess_tok_3,
        "cafebabe",
        "feedface",
    ):
        assert leaked not in wire5, f"StepRunner report leaked secret {leaked!r}: {wire5}"
    assert "<redacted-service-token>" in wire5 and "<redacted-session-secret>" in wire5
    # Positive controls: non-secret values stay intact and nested tuples redact cleanly.
    assert report5["inputs"]["plain"] == "keep-me"
    assert report5["steps"][0]["expected"]["plain_num"] == 1
    assert "plain-ok" in report5["steps"][0]["observed"]["observed_list"]
    assert "plain-tuple" in wire5
    assert report5["steps"][-1]["expected"] == [
        "<redacted-service-token>",
        ["plain-tuple", "<redacted-session-secret>"],
    ]

    # Uppercase/mixed-case hex tokens must also be redacted.
    upper_svc = f"fos-service-{'0F' * 32}"
    upper_sess = f"fos-session-{'A5' * 32}"
    assert redact_cmd(f"echo {upper_svc} {upper_sess}") == (
        "echo <redacted-service-token> <redacted-session-secret>"
    )

    # `did-not-run`-only run with secrets in `reason` must redact `first_divergence` and tuples.
    r6 = StepRunner("u6", "src", "target")
    r6.record_did_not_run(
        "WF-6",
        "only-dnr",
        "fos x",
        "fos-1uovb",
        f"blocked by {sess_tok_3} and {svc_tok_3}",
    )
    rep6, code6 = r6.report({"pair": (svc_tok_3, "keep-tuple")}, "replay")
    assert code6 == 2 and rep6["verdict"] == "did-not-run"
    assert sess_tok_3 not in rep6["first_divergence"] and svc_tok_3 not in rep6["first_divergence"]
    assert "<redacted-session-secret>" in rep6["first_divergence"]
    assert "<redacted-service-token>" in rep6["first_divergence"]
    assert rep6["inputs"]["pair"] == ["<redacted-service-token>", "keep-tuple"]

    print(json.dumps({"self_test": "passed", "cases": 6}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hosted WF-4 and WF-6 end-to-end workflow harness (fos-efmqq.1)")
    parser.add_argument("--self-test", action="store_true", help="Run StepRunner verdict unit tests")
    parser.add_argument("--bin", help="Path to compiled fos-sh binary")
    parser.add_argument("--hosted-plane", help="Path to compiled hosted-plane binary")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.bin or not args.hosted_plane:
        print(json.dumps({"verdict": "did-not-run", "code": "MISSING_ARGS"}, indent=2))
        return 2
    fos_bin = Path(args.bin)
    plane_bin = Path(args.hosted_plane)
    if not fos_bin.is_file() or not plane_bin.is_file():
        print(
            json.dumps(
                {
                    "verdict": "did-not-run",
                    "code": "MISSING_BINARY",
                    "fos_sh": str(fos_bin),
                    "hosted_plane": str(plane_bin),
                },
                indent=2,
            )
        )
        return 2

    repo_root = str(Path(__file__).resolve().parents[1])
    target = f"{platform.machine()}/{platform.system().lower()}"
    run_id = f"wf4-wf6-{uuid.uuid4().hex[:10]}"
    runner = StepRunner(run_id, repo_root, target)

    run_wf4(runner, fos_bin, plane_bin)
    run_wf6(runner, fos_bin, plane_bin)

    report, exit_code = runner.report(
        inputs={
            "wf4_services": ["alpha", "beta"],
            "wf4_approval": "op-wf4-wait",
            "wf6_service": "worker",
            "wf6_seeded_fault": "corrupted atlas.view",
        },
        replay_cmd="python3 -IB scripts/test_wf_e2e.py --bin <fos-sh> --hosted-plane <hosted-plane>",
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
